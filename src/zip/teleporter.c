/* Pi-hole: A black hole for Internet advertisements
*  (c) 2023 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  Teleporter un-/compression routines
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */

#include "FTL.h"
// isalnum(), isdigit()
#include <ctype.h>
// inet_pton()
#include <arpa/inet.h>
// LONG_MAX
#include <limits.h>
// errno, ERANGE
#include <errno.h>
// open(), O_CREAT
#include <fcntl.h>
#include "zip/teleporter.h"
#include "config/config.h"
// hostname()
#include "daemon.h"
// get_timestr(), TIMESTR_SIZE
#include "log.h"
// directory_exists()
#include "files.h"
// DIR, dirent, opendir(), readdir(), closedir()
#include <dirent.h>
// PATH_MAX
#include <limits.h>
// sqlite3
#include "database/sqlite3.h"
// toml_parse()
#include "config/tomlc17/tomlc17.h"
// readFTLtoml()
#include "config/toml_reader.h"
// writeFTLtoml()
#include "config/toml_writer.h"
// write_dnsmasq_config()
#include "config/dnsmasq_config.h"
// lock_shm(), unlock_shm()
#include "shmem.h"
// cJSON
#include "webserver/cJSON/cJSON.h"
// set_event()
#include "events.h"
// JSON_KEY_TRUE
#include "webserver/json_macros.h"
// exit_code
#include "signals.h"
// sqliteBusyCallback()
#include "database/common.h"
// teleporter_encrypt()
#include "zip/teleporter_crypt.h"
// cluster_configured()
#include "cluster/cluster.h"
// reload_running_FTL()
#include "procps.h"
// open()
#include <fcntl.h>

#define ZIPNAME_TOML "etc/pihole/pihole.toml"
#define ZIPNAME_DHCPLEASES "etc/pihole/dhcp.leases"
#define ZIPNAME_GRAVITY "etc/pihole/gravity.db"
#define ZIPNAME_FTLDB "etc/pihole/pihole-FTL.db"

// Tables to copy from the gravity database to the Teleporter database
static const char *gravity_tables[] = {
	"group",
	"adlist",
	"adlist_by_group",
	"domainlist",
	"domainlist_by_group",
	"client",
	"client_by_group"
};

// Tables to copy from the FTL database to the Teleporter database
static const char *ftl_tables[] = {
	"message",
	"aliasclient",
	"network",
	"network_addresses"
};

// Copy a message into the ERRBUF_SIZE-sized hint buffer, always leaving it
// NUL-terminated (plain strncpy(hint, src, ERRBUF_SIZE) would not terminate
// when src is ERRBUF_SIZE bytes or longer, e.g. a long SQLite error message)
static void set_hint(char *hint, const char *src)
{
	if(src == NULL)
		src = "";
	strncpy(hint, src, ERRBUF_SIZE - 1);
	hint[ERRBUF_SIZE - 1] = '\0';
}

// ATTACH the database file at path as "disk". The path is bound, not spliced
// into the SQL, so SQLite never parses it, whatever characters it contains
static bool attach_disk(sqlite3 *db, const char *path)
{
	sqlite3_stmt *stmt = NULL;
	if(sqlite3_prepare_v2(db, "ATTACH DATABASE ? AS disk;", -1, &stmt, NULL) != SQLITE_OK)
		return false;

	const bool ok = sqlite3_bind_text(stmt, 1, path, -1, SQLITE_STATIC) == SQLITE_OK &&
	                sqlite3_step(stmt) == SQLITE_DONE;
	sqlite3_finalize(stmt);
	return ok;
}

// Create database in memory, copy selected tables to it, serialize and return a memory pointer to it
static bool create_teleporter_database(const char *filename, const char **tables, const unsigned int num_tables,
                                       void **buffer, size_t *size)
{
	// Open in-memory sqlite3 database
	sqlite3 *db;
	if(sqlite3_open_v2(":memory:", &db,
	                   SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOMUTEX, NULL) != SQLITE_OK)
	{
		log_warn("Failed to open in-memory database: %s", sqlite3_errmsg(db));
		return false;
	}
	char *err = NULL;

	// Set busy timeout to access the database in a
	// multi-threaded environment
	if(sqlite3_busy_handler(db, sqliteBusyCallback, NULL) != SQLITE_OK)
		log_warn("Failed to set busy timeout during creation of in-memory Teleporter database: %s", sqlite3_errmsg(db));

	// Attach the FTL database to the in-memory database
	if(!attach_disk(db, filename))
	{
		log_warn("Failed to attach database \"%s\" to in-memory database: %s", filename, sqlite3_errmsg(db));
		sqlite3_close(db);
		return false;
	}

	// One read transaction over all of them, not one per table. The tables
	// reference each other - a domain and the groups it belongs to live in
	// two of them - and every writer here spans several statements of its
	// own, so seven separate reads can catch an edit half way through and
	// produce an archive whose halves disagree. The cluster hands this
	// archive to its peers unattended, which is how such a copy would spread
	if(sqlite3_exec(db, "BEGIN DEFERRED;", NULL, NULL, &err) != SQLITE_OK)
	{
		log_warn("Failed to start the export transaction: %s", err);
		sqlite3_free(err);
		sqlite3_close(db);
		return false;
	}

	// Loop over the tables and copy them to the in-memory database
	for(unsigned int i = 0; i < num_tables; i++)
	{
		char create_stmt[128] = "";

		// Create in-memory table copy
		snprintf(create_stmt, sizeof(create_stmt), "CREATE TABLE \"%s\" AS SELECT * FROM disk.\"%s\";", tables[i], tables[i]);
		if(sqlite3_exec(db, create_stmt, NULL, NULL, &err) != SQLITE_OK)
		{
			log_warn("Failed to create %s in in-memory database: %s", tables[i], err);
			sqlite3_free(err);
			sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
			sqlite3_close(db);
			return false;
		}
	}

	if(sqlite3_exec(db, "COMMIT;", NULL, NULL, &err) != SQLITE_OK)
	{
		log_warn("Failed to finish the export transaction: %s", err);
		sqlite3_free(err);
		sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
		sqlite3_close(db);
		return false;
	}

	// Detach the FTL database from the in-memory database
	if(sqlite3_exec(db, "DETACH DATABASE 'disk';", NULL, NULL, &err) != SQLITE_OK)
	{
		log_warn("Failed to detach FTL database from in-memory database: %s", err);
		sqlite3_free(err);
		sqlite3_close(db);
		return false;
	}

	// Serialize the in-memory database to a buffer
	// The sqlite3_serialize(D,S,P,F) interface returns a pointer to memory that
	// is a serialization of the S database on database connection D. If P is
	// not a NULL pointer, then the size of the database in bytes is written
	// into *P.
	// For an ordinary on-disk database file, the serialization is just a copy
	// of the disk file. For an in-memory database or a "TEMP" database, the
	// serialization is the same sequence of bytes which would be written to
	// disk if that database where backed up to disk.
	// The usual case is that sqlite3_serialize() copies the serialization of
	// the database into memory obtained from sqlite3_malloc64() and returns a
	// pointer to that memory. The caller is responsible for freeing the
	// returned value to avoid a memory leak.
	sqlite3_int64 isize = 0;
	*buffer = sqlite3_serialize(db, "main", &isize, 0);
	*size = isize;
	if(*buffer == NULL)
	{
		log_warn("Failed to serialize in-memory database to buffer: %s", sqlite3_errmsg(db));
		sqlite3_close(db);
		return false;
	}

	// Close the in-memory database
	sqlite3_close(db);

	return true;
}

const char *generate_teleporter_zip(mz_zip_archive *zip, char filename[128], void **ptr, size_t *size)
{
	// Initialize ZIP archive
	memset(zip, 0, sizeof(*zip));

	// Start with 64KB allocation size (pihole.TOML is slightly larger than 32KB
	// at the time of writing thjs)
	if(!mz_zip_writer_init_heap(zip, 0, 64*1024))
	{
		return "Failed creating heap ZIP archive";
	}

	// Add pihole.toml to the ZIP archive
	const char *file_comment = "Pi-hole's configuration";
	const char *file_path = GLOBALTOMLPATH;
	if(!mz_zip_writer_add_file(zip, ZIPNAME_TOML, file_path, file_comment, (uint16_t)strlen(file_comment), MZ_BEST_COMPRESSION))
	{
		mz_zip_writer_end(zip);
		return "Failed to add "GLOBALTOMLPATH" to heap ZIP archive!";
	}

	// Add /etc/hosts to the ZIP archive
	file_comment = "System's HOSTS file";
	file_path = "/etc/hosts";
	if(!mz_zip_writer_add_file(zip, file_path+1, file_path, file_comment, (uint16_t)strlen(file_comment), MZ_BEST_COMPRESSION))
	{
		mz_zip_writer_end(zip);
		return "Failed to add /etc/hosts to heap ZIP archive!";
	}

	// Add the DHCP leases file to the ZIP archive if it exists
	file_comment = "DHCP leases file";
	file_path = DHCPLEASESFILE;
	if(file_exists(file_path) && !mz_zip_writer_add_file(zip, ZIPNAME_DHCPLEASES, file_path, file_comment, (uint16_t)strlen(file_comment), MZ_BEST_COMPRESSION))
	{
		mz_zip_writer_end(zip);
		return "Failed to add "DHCPLEASESFILE" to heap ZIP archive!";
	}

	const char *directory = "/etc/dnsmasq.d";
	if(directory_exists(directory))
	{
		// Loop over all files and add them to the ZIP archive
		DIR *dir;
		if((dir = opendir(directory)) != NULL)
		{
			// Loop over all files in the directory
			struct dirent *ent;
			while((ent = readdir(dir)) != NULL)
			{
				// Skip "." and ".."
				if(strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0)
					continue;

				// Construct full path to file
				char fullpath[128] = "";
				snprintf(fullpath, 128, "%s/%s", directory, ent->d_name);

				// Add file to ZIP archive
				file_comment = "dnsmasq configuration file";
				file_path = fullpath;

				if(!mz_zip_writer_add_file(zip, file_path+1, file_path, file_comment, (uint16_t)strlen(file_comment), MZ_BEST_COMPRESSION))
					continue;
			}
			closedir(dir);
		}
	}

	// Add (a reduced version of) the gravity database to the ZIP archive
	void *dbbuf = NULL;
	size_t dbsize = 0u;
	if(create_teleporter_database(config.files.gravity.v.s, gravity_tables, ArraySize(gravity_tables), &dbbuf, &dbsize))
	{
		// Add gravity database to ZIP archive
		file_comment = "Pi-hole's gravity database";
		if(!mz_zip_writer_add_mem_ex(zip, ZIPNAME_GRAVITY, dbbuf, dbsize, file_comment, (uint16_t)strlen(file_comment), MZ_BEST_COMPRESSION, 0, 0))
		{
			sqlite3_free(dbbuf);
			mz_zip_writer_end(zip);
			return "Failed to add gravity database to heap ZIP archive!";
		}
		sqlite3_free(dbbuf);
	}
	else
	{
		mz_zip_writer_end(zip);
		return "Failed to create gravity database for heap ZIP archive!";
	}

	if(create_teleporter_database(config.files.database.v.s, ftl_tables, ArraySize(ftl_tables), &dbbuf, &dbsize))
	{
		// Add FTL database to ZIP archive
		file_comment = "Pi-hole's FTL database";
		if(!mz_zip_writer_add_mem_ex(zip, ZIPNAME_FTLDB, dbbuf, dbsize, file_comment, (uint16_t)strlen(file_comment), MZ_BEST_COMPRESSION, 0, 0))
		{
			sqlite3_free(dbbuf);
			mz_zip_writer_end(zip);
			return "Failed to add FTL database to heap ZIP archive!";
		}
		sqlite3_free(dbbuf);
	}
	else
		// No import restores this file, so the archive is complete without it
		log_warn("Teleporter archive is created without %s", ZIPNAME_FTLDB);

	// Get the heap data so we can send it to the requesting client
	if(!mz_zip_writer_finalize_heap_archive(zip, ptr, size))
	{
		mz_zip_writer_end(zip);
		return "Failed to finalize heap ZIP archive!";
	}

	// Verify that the ZIP archive is valid
	mz_zip_error pErr;
	if(!mz_zip_validate_mem_archive(*ptr, *size, MZ_ZIP_FLAG_VALIDATE_LOCATE_FILE_FLAG, &pErr))
	{
		log_warn("Failed to validate generated Teleporter ZIP archive: %s",
		         mz_zip_get_error_string(pErr));
	}

	// Generate filename for ZIP archive (it has both the hostname and the
	// current datetime)
	char timestr[TIMESTR_SIZE];
	get_timestr(timestr, time(NULL), false, true);
	snprintf(filename, 128, "pi-hole_%s_teleporter_%s.zip", hostname(), timestr);

	// Everything worked well
	return NULL;
}

static const char *test_and_import_pihole_toml(void *ptr, size_t size, char * const hint,
                                              struct teleporter_result *result)
{
	// Check if the file is empty
	if(size == 0)
		return "File etc/pihole/pihole.toml in ZIP archive is empty";

	// Create a memory copy that is null-terminated
	char *buffer = calloc(size+1, sizeof(char));
	if(buffer == NULL)
		return "Failed to allocate memory for null-terminated copy of etc/pihole/pihole.toml in ZIP archive";
	memcpy(buffer, ptr, size);
	buffer[size] = '\0';

	// Check if the file is a valid TOML file
	toml_result_t toml = toml_parse(buffer, size);
	if(!toml.ok)
	{
		free(buffer);
		log_err("ZIP TOML file is not valid: %s", toml.errmsg);
		return "File etc/pihole/pihole.toml in ZIP archive is not a valid TOML file";
	}
	free(buffer);

	// Check if the file contains a valid configuration for Pi-hole by parsing it into
	// a temporary config struct (teleporter_config)
	struct config teleporter_config = { 0 };
	// Serialize this restore with --config from the initial merge through
	// installing the files derived from the new TOML.
	const char *error = NULL;
	bool saved = false, restart = false;
	lock_config();
	int fd;
	if(!lock_config_install(&fd, NULL, &restart))
	{
		error = "The Pi-hole configuration is read-only (misc.readOnly = true)";
		if(result != NULL)
			result->write_error = true;
		goto done;
	}

	duplicate_config(&teleporter_config, &config);
	// readFTLtoml() holds every value in the archive to the validator its config
	// item declares. An import is not a lesser path than PATCH /api/config: it
	// is reachable by anyone holding an admin session and installs a complete
	// configuration, so a value the API refuses must not get in this way either.
	char valerr[VALIDATOR_ERRBUF_LEN] = { 0 };
	if(!readFTLtoml(NULL, &teleporter_config, toml.toptab, true, NULL, 0, true, valerr))
	{
		free_config(&teleporter_config, false);
		if(valerr[0] == '\0')
			error = "File etc/pihole/pihole.toml in ZIP archive contains invalid TOML configuration";
		else
		{
			log_err("Teleporter: %s", valerr);
			set_hint(hint, valerr);
			error = "File etc/pihole/pihole.toml in ZIP archive contains an invalid value";
		}
		goto done;
	}

	if(!write_dnsmasq_config(&teleporter_config, DNSMASQ_TEST_ONLY, hint))
	{
		free_config(&teleporter_config, false);
		error = "File etc/pihole/pihole.toml in ZIP archive contains invalid dnsmasq configuration";
		goto done;
	}

	// Drop the success message from dnsmasq before reporting write errors.
	hint[0] = '\0';

	revoke_mcp_token_on_new_password(&teleporter_config);

	// The writer rotates a changed file once and takes ownership of the
	// candidate. The running config changes only after the save succeeds.
	saved = save_locked_config(&teleporter_config, true);
	if(!saved)
		error = "Could not save the restored pihole.toml";
	else
	{
		config_stamp_local_change();
		// The candidate passed the syntax check above. Leave the proxy's
		// current loopback addresses in place until the requested restart.
		if(!write_dnsmasq_config(&config, DNSMASQ_VALIDATED, hint))
			error = "Saved pihole.toml but could not update dnsmasq.conf";
		else if(!write_custom_list())
			error = "Saved pihole.toml but could not update custom.list";
	}

	if(error != NULL && result != NULL)
		result->write_error = true;

done:
	// Parsing a candidate also set its debug flags.
	set_debug_flags(&config);
	report_teleporter_skipped(saved);
	release_install_lock(&fd);
	unlock_config();
	toml_free(toml);
	if(result != NULL)
		result->restart = saved || restart;
	return error;
}

// Check one token of a lease record: not empty, not longer than dnsmasq reads
// and made of alphanumeric and the given characters only
static bool valid_lease_token(const char *tok, const size_t len, const size_t maxlen, const char *allowed)
{
	if(len == 0 || len > maxlen)
		return false;

	// strchr() would find a NUL byte in the terminator of allowed
	for(size_t i = 0; i < len; i++)
		if(tok[i] == '\0' ||
		   (!isalnum((unsigned char)tok[i]) && strchr(allowed, tok[i]) == NULL))
			return false;

	return true;
}

// Check a token dnsmasq runs through parse_hex(): hex digits separated by
// colons, with an optional "<type>-" in front, or "*" for "not set"
static bool valid_lease_hex(const char *tok, const size_t len, const size_t maxlen)
{
	if(len == 1 && tok[0] == '*')
		return true;
	if(len == 0 || len > maxlen)
		return false;

	for(size_t i = 0; i < len; i++)
		if(!isxdigit((unsigned char)tok[i]) && tok[i] != ':' && tok[i] != '-')
			return false;

	return true;
}

// Check that an imported DHCP lease database is one.
//
// The archive member is written verbatim to a well-known path dnsmasq parses,
// so every record has to be one dnsmasq writes itself: "duid <hex>",
// "vendorclass|agent-info <address> <data>" or
// "<expiry> <hwaddr|iaid> <address> <hostname|*> <clientid|*>"
bool valid_dhcp_leases(const char *data, const size_t size)
{
	size_t pos = 0;
	while(pos < size)
	{
		// Determine the extent of this line
		size_t eol = pos;
		while(eol < size && data[eol] != '\n')
			eol++;

		// Split the line into its tokens
		const char *tok[6] = { NULL };
		size_t toklen[6] = { 0 };
		unsigned int tokens = 0;
		size_t i = pos;
		while(i < eol)
		{
			while(i < eol && (data[i] == ' ' || data[i] == '\t'))
				i++;
			if(i == eol)
				break;

			// More tokens than any record has
			if(tokens == ArraySize(tok))
				return false;

			tok[tokens] = data + i;
			while(i < eol && data[i] != ' ' && data[i] != '\t')
				i++;
			toklen[tokens] = (size_t)(data + i - tok[tokens]);
			tokens++;
		}
		pos = eol + 1;

		// Accept empty lines
		if(tokens == 0)
			continue;

		if(toklen[0] == 4 && strncmp(tok[0], "duid", 4) == 0)
		{
			if(tokens != 2 || !valid_lease_hex(tok[1], toklen[1], 764))
				return false;
			continue;
		}

		if((toklen[0] == 11 && strncmp(tok[0], "vendorclass", 11) == 0) ||
		   (toklen[0] == 10 && strncmp(tok[0], "agent-info", 10) == 0))
		{
			if(tokens != 3 ||
			   !valid_lease_token(tok[1], toklen[1], 64, ".:") ||
			   !valid_lease_hex(tok[2], toklen[2], 764))
				return false;
			continue;
		}

		// A lease: the expiry is a number dnsmasq reads with atol(), the
		// address is one
		char addr[65] = { 0 }, expiry[24] = { 0 };
		struct in6_addr parsed;
		if(tokens != 5 || toklen[2] >= sizeof(addr) || toklen[0] >= sizeof(expiry))
			return false;
		for(size_t k = 0; k < toklen[0]; k++)
			if(!isdigit((unsigned char)tok[0][k]))
				return false;
		memcpy(expiry, tok[0], toklen[0]);
		errno = 0;
		const unsigned long long expires = strtoull(expiry, NULL, 10);
		if(errno == ERANGE || expires > LONG_MAX)
			return false;
		memcpy(addr, tok[2], toklen[2]);
		if(inet_pton(AF_INET, addr, &parsed) != 1 && inet_pton(AF_INET6, addr, &parsed) != 1)
			return false;
		// dnsmasq marks the IAID of a temporary DHCPv6 address with a "T"
		const bool temporary = toklen[1] > 1 && tok[1][0] == 'T' && strchr(addr, ':') != NULL;
		if(!valid_lease_hex(tok[1] + (temporary ? 1 : 0), toklen[1] - (temporary ? 1 : 0), 255) ||
		   !valid_lease_token(tok[3], toklen[3], 255, ".-_*") ||
		   !valid_lease_hex(tok[4], toklen[4], 764))
			return false;
	}

	return true;
}

static const char *import_dhcp_leases(const void *ptr, size_t size, char * const hint)
{
	// We do not check if the file is empty here, as an empty dhcp.leases file is valid

	// Check the content really is a lease database before overwriting the
	// current one - the bytes come straight from the uploaded archive.
	//
	// Skip the file rather than failing the import: pihole.toml is installed
	// earlier in the same archive, so returning an error here would report
	// failure for an import that has already changed the configuration. The
	// TAR.GZ importer skips the same file for the same reason.
	if(!valid_dhcp_leases(ptr, size))
	{
		log_warn("Not importing etc/pihole/dhcp.leases: not a DHCP lease database");
		return NULL;
	}

	// Rotate the current dhcp.leases file to keep a backup of the previous version

	// Rotate current dhcp.leases file
	rotate_files(DHCPLEASESFILE, NULL);

	// Write new dhcp.leases file to disk
	// Keep the inode a running dnsmasq has open, but do not follow a symlink
	int fd = open(DHCPLEASESFILE, O_WRONLY | O_TRUNC | O_NOFOLLOW | O_CLOEXEC);
	if(fd < 0 && (errno == ELOOP || errno == ENOENT))
		fd = create_new_file(DHCPLEASESFILE, 0644);
	FILE *fp = fd < 0 ? NULL : fdopen(fd, "w");
	if(fp == NULL)
	{
		set_hint(hint, strerror(errno));
		if(fd >= 0)
			close(fd);
		return "Failed to open dhcp.leases file for writing";
	}
	if(fwrite(ptr, 1, size, fp) != size)
	{
		set_hint(hint, strerror(errno));
		fclose(fp);
		return "Failed to write to dhcp.leases file";
	}
	fclose(fp);

	// FTL has to be able to write a file created by root
	if(geteuid() == 0)
		chown_pihole(DHCPLEASESFILE, NULL);

	return NULL;
}

// The columns a table has in both databases, quoted and comma-separated. False
// when the two share none, or the list does not fit.
//
// The archive can come from a Pi-hole that is not on this version, and a column
// added, dropped or reordered between the two lines the values up against the
// wrong columns whenever the counts still happen to match. Naming what both
// sides hold leaves anything only this node knows at its default, and drops
// anything only the archive carries
static bool shared_columns(sqlite3 *db, const char *table, char *out, const size_t outlen)
{
	sqlite3_stmt *stmt = NULL;
	const char *query = "SELECT s.name FROM pragma_table_info(?1, 'main') AS s "
	                    "JOIN pragma_table_info(?1, 'disk') AS d ON d.name = s.name "
	                    "ORDER BY s.cid;";

	if(sqlite3_prepare_v2(db, query, -1, &stmt, NULL) != SQLITE_OK)
		return false;

	sqlite3_bind_text(stmt, 1, table, -1, SQLITE_STATIC);

	size_t used = 0;
	bool ok = true;
	out[0] = '\0';
	while(sqlite3_step(stmt) == SQLITE_ROW)
	{
		const char *name = (const char *)sqlite3_column_text(stmt, 0);
		// Nothing in a gravity database has a quote in its name, and
		// one that did could not be written into this list safely
		if(name == NULL || strchr(name, '"') != NULL)
		{
			ok = false;
			break;
		}

		if(used + strlen(name) + 4 >= outlen)
		{
			ok = false;
			break;
		}

		used += (size_t)snprintf(out + used, outlen - used, "%s\"%s\"",
		                         used > 0 ? "," : "", name);
	}
	sqlite3_finalize(stmt);

	return ok && used > 0;
}

static const char *test_and_import_database(void *ptr, size_t size, const char *destination,
                                            const char **tables, const size_t num_tables,
                                            char * const hint)
{
	// Check if the file is empty
	// The first 100 bytes of the database file comprise the database file header.
	// See https://www.sqlite.org/fileformat.html, section 1.3
	if(size < 100)
	{
		return "File etc/pihole/gravity.db in ZIP archive is empty";
	}

	// Check file header to see if this is a SQLite3 database file
	// Every valid SQLite database file begins with the following 16 bytes (in
	// hex): 53 51 4c 69 74 65 20 66 6f 72 6d 61 74 20 33 00. This byte sequence
	// corresponds to the UTF-8 string "SQLite format 3" including the nul
	// terminator character at the end. The nul terminator character is not
	// included in the 16 bytes of the header.
	// See https://www.sqlite.org/fileformat.html, section 1.3.1
	if(memcmp(ptr, "SQLite format 3", 15) != 0)
	{
		return "File etc/pihole/gravity.db in ZIP archive is not a SQLite3 database file (no header)";
	}

	// Check if the file is a valid SQlite3 database
	// We do this by trying to deserialize the file into a SQLite3 database
	// object. If this fails, the file is not a valid SQlite3 database.
	sqlite3 *database = NULL;
	if(sqlite3_open_v2(":memory:", &database,
	                   SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOMUTEX, NULL) != SQLITE_OK)
	{
		set_hint(hint, sqlite3_errmsg(database));
		sqlite3_close(database);
		return "Failed to open temporary SQLite3 database";
	}

	// Wait for other readers and writers of the database attached below
	if(sqlite3_busy_handler(database, sqliteBusyCallback, NULL) != SQLITE_OK)
		log_warn("Failed to set busy timeout during Teleporter import: %s", sqlite3_errmsg(database));

	if(sqlite3_deserialize(database, "main", ptr, size, size, SQLITE_DESERIALIZE_READONLY) != SQLITE_OK)
	{
		set_hint(hint, sqlite3_errmsg(database));
		sqlite3_close(database);
		return "File etc/pihole/gravity.db in ZIP archive is not a valid SQLite3 database file";
	}

	// Run PRAGMA integrity_check on the database to check if the database is
	// valid. If the database is valid, the result of the PRAGMA integrity_check
	// is "ok". If the database is invalid, the result of the PRAGMA
	// integrity_check is a string describing the error.
	// See https://www.sqlite.org/pragma.html#pragma_integrity_check
	sqlite3_stmt *statement = NULL;
	if(sqlite3_prepare_v2(database, "PRAGMA integrity_check;", -1, &statement, NULL) != SQLITE_OK)
	{
		set_hint(hint, sqlite3_errmsg(database));
		sqlite3_finalize(statement);
		sqlite3_close(database);
		return "Failed to prepare PRAGMA integrity_check statement";
	}
	if(sqlite3_step(statement) != SQLITE_ROW)
	{
		set_hint(hint, sqlite3_errmsg(database));
		sqlite3_finalize(statement);
		sqlite3_close(database);
		return "Failed to execute PRAGMA integrity_check statement";
	}
	if(strcmp((const char *)sqlite3_column_text(statement, 0), "ok") != 0)
	{
		set_hint(hint, (const char *)sqlite3_column_text(statement, 0));
		sqlite3_finalize(statement);
		sqlite3_close(database);
		return "Database file in ZIP archive is not a valid SQLite3 database (integrity check failed)";
	}
	// Finalize statement
	sqlite3_finalize(statement);

	// When we reach this point, we know that the file is a valid SQLite3 database

	// ATTACH the database file to the in-memory database
	if(!attach_disk(database, destination))
	{
		set_hint(hint, sqlite3_errmsg(database));
		sqlite3_close(database);
		return "Failed to attach database file to in-memory SQLite3 database";
	}

	char *err = NULL;

	// Disable foreign key checks for import
	if(sqlite3_exec(database, "PRAGMA foreign_keys = 0;", NULL, NULL, &err) != SQLITE_OK)
	{
		set_hint(hint, err);
		sqlite3_free(err);
		sqlite3_close(database);
		return "Failed to disable foreign key checks for import";
	}

	// Start transaction
	if(sqlite3_exec(database, "BEGIN TRANSACTION;", NULL, NULL, &err) != SQLITE_OK)
	{
		set_hint(hint, err);
		sqlite3_free(err);
		sqlite3_close(database);
		return "Failed to start transaction";
	}

	// Loop over the tables
	for(unsigned int i = 0; i < num_tables; i++)
	{
		char stmt[256] = "";
		// Delete all rows in the disk table
		snprintf(stmt, sizeof(stmt), "DELETE FROM disk.\"%s\";", tables[i]);
		if(sqlite3_exec(database, stmt, NULL, NULL, &err) != SQLITE_OK)
		{
			set_hint(hint, err);
			sqlite3_free(err);
			sqlite3_close(database);
			return "Failed to delete from disk database table";
		}

		// Store the table in the disk database
		// We have to use INSERT OR REPLACE here, because the gravity database
		// has several triggers, e.g., immediately recreating the default group
		// on (accidental) deletion. This would cause the import to fail due to
		// a unique constraint violation.
		//
		// The source is named with its database. Unqualified, SQLite looks in
		// main and then in the attached one - so an archive that does not carry
		// this table would read it back out of the destination, which the line
		// above has just emptied, and the table would be silently wiped rather
		// than the import failing. That archive arrives from another node
		// without anybody looking at it
		//
		// The columns are named rather than taken as they come: the two
		// databases can be of different Pi-hole versions, and SELECT *
		// lines the values up by position
		char columns[1024] = "";
		if(!shared_columns(database, tables[i], columns, sizeof(columns)))
		{
			set_hint(hint, "no columns in common with this Pi-hole");
			sqlite3_close(database);
			return "Failed to insert into disk database table";
		}

		char *insert = sqlite3_mprintf("INSERT OR REPLACE INTO disk.\"%w\" (%s) SELECT %s FROM main.\"%w\";",
		                               tables[i], columns, columns, tables[i]);
		if(insert == NULL)
		{
			sqlite3_close(database);
			return "Failed to insert into disk database table";
		}

		const int rc = sqlite3_exec(database, insert, NULL, NULL, &err);
		sqlite3_free(insert);
		if(rc != SQLITE_OK)
		{
			set_hint(hint, err);
			sqlite3_free(err);
			sqlite3_close(database);
			return "Failed to insert into disk database table";
		}

		log_debug(DEBUG_DATABASE, "Replaced table %s in %s", tables[i], destination);
	}

	// End transaction
	if(sqlite3_exec(database, "END", NULL, NULL, &err) != SQLITE_OK)
	{
		set_hint(hint, err);
		sqlite3_free(err);
		sqlite3_close(database);
		return "Failed to commit transaction";
	}

	// Detach the database file from the in-memory database
	if(sqlite3_exec(database, "DETACH DATABASE disk;", NULL, NULL, &err) != SQLITE_OK)
	{
		set_hint(hint, err);
		sqlite3_free(err);
		sqlite3_close(database);
		return "Failed to detach database file from in-memory SQLite3 database";
	}

	// Close the database
	sqlite3_close(database);

	// Add event to reload gravity database
	set_event(RELOAD_GRAVITY);

	return NULL;
}

const char *read_teleporter_zip(uint8_t *buffer, const size_t buflen, const unsigned int max_entries, char * const hint, cJSON *import, cJSON *imported_files, struct teleporter_result *result)
{
	// Initialize ZIP archive
	mz_zip_archive zip = { 0 };
	memset(&zip, 0, sizeof(zip));

	log_debug(DEBUG_CONFIG, "Reading ZIP archive from memory buffer (size %zu)", buflen);

	// Open ZIP archive from memory buffer
	if(!mz_zip_reader_init_mem(&zip, buffer, buflen, 0))
	{
		set_hint(hint, mz_zip_get_error_string(mz_zip_get_last_error(&zip)));
		return "Failed to parse received ZIP archive";
	}

	// An archive can be built to hold a hundred thousand entries, and each one
	// that does not belong used to write a line with a name from it into the
	// log. The caller says how many are plausible for the archive it is
	// handing over - a cluster peer's holds one, an export from a Pi-hole with
	// a large /etc/dnsmasq.d rather more
	const mz_uint entries = mz_zip_reader_get_num_files(&zip);
	if(max_entries > 0 && entries > max_entries)
	{
		mz_zip_reader_end(&zip);
		set_hint(hint, "the archive holds more files than one of this kind can");
		return "Received ZIP archive holds too many files";
	}

	// Counted rather than named one by one, for the same reason
	unsigned int skipped = 0;

	// Loop over all files in the ZIP archive
	for(mz_uint i = 0; i < entries; i++)
	{
		// Get file information
		mz_zip_archive_file_stat file_stat;
		if(!mz_zip_reader_file_stat(&zip, i, &file_stat))
		{
			log_warn("Failed to get file information for file %u in ZIP archive: %s",
			         i, mz_zip_get_error_string(mz_zip_get_last_error(&zip)));
			continue;
		}

		// List of files to process from a Teleporter ZIP archive
		const char *extract_files[] = {
			ZIPNAME_TOML,
			ZIPNAME_DHCPLEASES,
			ZIPNAME_GRAVITY
		};

		// Check if this file is one of the files we want to extract and process
		// Which of the wanted files is this? Matched by name as well as
		// by path - the sender's files.gravity may sit somewhere else
		// than ours - and the answer is remembered, because the dispatch
		// below has to agree with it or the file is read and dropped
		int matched = -1;
		for(size_t j = 0; j < ArraySize(extract_files); j++)
		{
			const char *have = strrchr(file_stat.m_filename, '/');
			const char *want = strrchr(extract_files[j], '/');
			if(strcmp(file_stat.m_filename, extract_files[j]) == 0 ||
			   (have != NULL && want != NULL && strcmp(have, want) == 0))
			{
				matched = (int)j;
				break;
			}
		}
		// Up to v6.9 an archive stores the database under the path in
		// files.gravity. The configuration in it is imported already
		if(matched < 0)
		{
			lock_shm();
			const char *path = config.files.gravity.v.s;
			if(path[0] == '/' && strcmp(file_stat.m_filename, path + 1) == 0)
				matched = 2;
			unlock_shm();
		}
		if(matched < 0)
		{
			skipped++;
			continue;
		}

		// Reject an absurdly large (attacker-controlled) uncompressed size
		// before allocating, to avoid a memory-exhaustion DoS. This matches
		// the 256 MiB cap enforced on the gzip path.
		if(file_stat.m_uncomp_size > 0x10000000)
		{
			log_warn("Skipping file %u (%s) in ZIP archive: uncompressed size %llu is too large",
			         i, file_stat.m_filename, (unsigned long long)file_stat.m_uncomp_size);
			continue;
		}

		// Read file into its dedicated memory buffer
		void *ptr = malloc(file_stat.m_uncomp_size);
		if(ptr == NULL)
		{
			log_warn("Failed to allocate memory for file %u (%s) in ZIP archive: %s",
			         i, file_stat.m_filename, mz_zip_get_error_string(mz_zip_get_last_error(&zip)));
			continue;
		}
		if(!mz_zip_reader_extract_to_mem(&zip, i, ptr, file_stat.m_uncomp_size, 0))
		{
			log_warn("Failed to read file %u (%s) in ZIP archive: %s",
			         i, file_stat.m_filename, mz_zip_get_error_string(mz_zip_get_last_error(&zip)));
			free(ptr);
			continue;
		}

		log_debug(DEBUG_CONFIG, "Processing file %u (%s) in ZIP archive (%zu/%zu bytes, comment: \"%s\", timestamp: %lu)",
		          i, file_stat.m_filename, (size_t)file_stat.m_comp_size, (size_t)file_stat.m_uncomp_size,
		          file_stat.m_comment, (unsigned long)file_stat.m_time);

		// Process file
		const char *import_tables[ArraySize(gravity_tables)] = { NULL };
		size_t num_tables = 0u;
		// Is this "etc/pihole/pihole.toml" ?
		if(matched == 0)
		{
			// Check whether we should import this file
			if(import != NULL && !JSON_KEY_TRUE(import, "config"))
			{
				log_info("Ignoring file %s in Teleporter archive (not in import list)", file_stat.m_filename);
				free(ptr);
				continue;
			}

			// Import Pi-hole configuration
			memset(hint, 0, ERRBUF_SIZE);
			const char *err = test_and_import_pihole_toml(ptr, file_stat.m_uncomp_size, hint, result);
			if(err != NULL)
			{
				free(ptr);
				mz_zip_reader_end(&zip);
				return err;
			}
			log_debug(DEBUG_CONFIG, "Imported Pi-hole configuration: %s", file_stat.m_filename);
		}
		// Is this "etc/pihole/dhcp.leases"?
		else if(matched == 1)
		{
			// Check whether we should import this file
			if(import != NULL && !JSON_KEY_TRUE(import, "dhcp_leases"))
			{
				log_info("Ignoring file %s in Teleporter archive (not in import list)", file_stat.m_filename);
				free(ptr);
				continue;
			}

			// Import DHCP leases
			memset(hint, 0, ERRBUF_SIZE);
			const char *err = import_dhcp_leases(ptr, file_stat.m_uncomp_size, hint);
			if(err != NULL)
			{
				free(ptr);
				mz_zip_reader_end(&zip);
				return err;
			}
			log_debug(DEBUG_CONFIG, "Imported DHCP leases: %s", file_stat.m_filename);
		}
		// Is this "etc/pihole/gravity.db"?
		else if(matched == 2)
		{
			// Check whether we should import this file
			if(import != NULL && !cJSON_HasObjectItem(import, "gravity"))
			{
				log_info("Ignoring file %s in Teleporter archive (not in import list)", file_stat.m_filename);
				free(ptr);
				continue;
			}

			if(import == NULL)
			{
				// Import all tables
				num_tables = ArraySize(gravity_tables);
				memcpy(import_tables, gravity_tables, sizeof(gravity_tables));
			}
			else
			{
				// Get object at import.gravity
				cJSON *import_gravity = cJSON_GetObjectItem(import, "gravity");

				// Check if import.gravity is a JSON object
				if(import_gravity == NULL || !cJSON_IsObject(import_gravity))
				{
					log_warn("Ignoring file %s in Teleporter archive (import.gravity is not a JSON object)", file_stat.m_filename);
					free(ptr);
					continue;
				}

				// Import selected tables from import.gravity object
				for(size_t j = 0; j < ArraySize(gravity_tables); j++)
				{
					if(JSON_KEY_TRUE(import_gravity, gravity_tables[j]))
						import_tables[num_tables++] = gravity_tables[j];
					else
						log_info("Ignoring table %s in %s (not in import list)", gravity_tables[j], file_stat.m_filename);
				}
			}

			if(num_tables == 0)
			{
				free(ptr);
				continue;
			}

			// Import gravity database
			memset(hint, 0, ERRBUF_SIZE);
			// Copied out: this runs on a thread that does not hold the
			// configuration lock, and another one replaces the string
			// while the import is still using it
			char gravitydb[PATH_MAX] = "";
			lock_shm();
			strncpy(gravitydb, config.files.gravity.v.s, sizeof(gravitydb) - 1);
			unlock_shm();
			gravitydb[sizeof(gravitydb) - 1] = '\0';

			const char *err = test_and_import_database(ptr, file_stat.m_uncomp_size, gravitydb,
			                                           import_tables, num_tables, hint);
			if(err != NULL)
			{
				free(ptr);
				mz_zip_reader_end(&zip);
				return err;
			}
			if(result != NULL)
				result->lists = true;
			log_debug(DEBUG_CONFIG, "Imported database: %s", file_stat.m_filename);

			// Add filename of processed files to JSON array
			for(unsigned j = 0; j < num_tables; j++)
			{
				const size_t len = strlen(file_stat.m_filename) + 3 + strlen(import_tables[j]);
				char *tablename = calloc(len, sizeof(char));
				if(tablename == NULL)
				{
					// Only this name is missing. The buffer this loop
					// runs inside is freed once, below it - freeing it
					// here as well would free it twice
					log_err("Failed to allocate memory for table name");
					continue;
				}

				// Create imported pseudo file name in the
				// format "filename->table" and add it to the
				// JSON array
				snprintf(tablename, len, "%s->%s", file_stat.m_filename, import_tables[j]);
				if(imported_files != NULL && !cJSON_AddItemToArray(imported_files, cJSON_CreateString(tablename)))
					log_warn("Failed to add table %s to JSON array", tablename);
				free(tablename);
			}

			// Free allocated memory and skip to next file without
			// adding it to the JSON array again below
			free(ptr);
			continue;
		}
		else
		{
			skipped++;

			// Free allocated memory and skip to next file
			free(ptr);
			continue;
		}

		// Add filename of processed files to JSON array
		if(imported_files != NULL && !cJSON_AddItemToArray(imported_files, cJSON_CreateString(file_stat.m_filename)))
			log_warn("Failed to add file %s to JSON array", file_stat.m_filename);

		// Free allocated memory
		free(ptr);
	}

	// One line rather than one per file: the names come out of an archive
	// somebody else built, and there can be a great many of them. Not that
	// they do not belong there - Pi-hole's own export writes /etc/hosts, the
	// query database and every /etc/dnsmasq.d file into the archive, and the
	// import restores none of them
	if(skipped > 0)
		log_info("Skipped %u file%s in Teleporter archive that Pi-hole does not restore",
		         skipped, skipped == 1 ? "" : "s");

	// Close ZIP archive
	mz_zip_reader_end(&zip);

	// Everything worked well
	return NULL;
}

bool free_teleporter_zip(mz_zip_archive *zip)
{
	return mz_zip_writer_end(zip);
}

// Replace the finalized archive in *ptr by its encrypted form
const char *encrypt_teleporter_zip(char filename[128], void **ptr, size_t *size, const char *password)
{
	uint8_t *enc = NULL;
	size_t enclen = 0u;
	// The plaintext holds the secrets being protected, wipe it either way
	const char *error = teleporter_encrypt(*ptr, *size, password, &enc, &enclen);
	explicit_bzero(*ptr, *size);
	if(error != NULL)
		return error;

	free(*ptr);
	*ptr = enc;
	*size = enclen;
	strncat(filename, TELEPORTER_ENC_EXT, 127 - strlen(filename));
	return NULL;
}

bool write_teleporter_zip_to_disk(const bool password_stdin)
{
	char *password = teleporter_read_password(true, password_stdin);
	if(password == NULL)
		return false;
	if(password[0] == '\0')
	{
		free(password);
		password = NULL;
	}

	// Generate in-memory ZIP file
	mz_zip_archive zip = { 0 };
	void *ptr = NULL;
	size_t size = 0u;
	char filename[128] = "";
	const char *error = generate_teleporter_zip(&zip, filename, &ptr, &size);
	if(error != NULL)
	{
		log_err("Failed to create Teleporter ZIP file: %s", error);
		if(password != NULL)
			free(password);
		return false;
	}

	if(password != NULL)
	{
		error = encrypt_teleporter_zip(filename, &ptr, &size, password);
		explicit_bzero(password, strlen(password));
		free(password);
		if(error != NULL)
		{
			log_err("Failed to encrypt Teleporter ZIP file: %s", error);
			free_teleporter_zip(&zip);
			free(ptr);
			return false;
		}
	}

	// Write file to disk, readable by us only: it holds password hashes and
	// other secrets, encrypted or not
	const int fd = open(filename, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	FILE *fp = fd > -1 ? fdopen(fd, "w") : NULL;
	if(fp == NULL)
	{
		if(fd > -1)
			close(fd);
		log_err("Failed to open %s for writing: %s", filename, strerror(errno));
		free_teleporter_zip(&zip);
		free(ptr);
		return false;
	}
	if(fwrite(ptr, 1, size, fp) != size)
	{
		log_err("Failed to write %zu bytes to %s: %s", size, filename, strerror(errno));
		free_teleporter_zip(&zip);
		free(ptr);
		fclose(fp);
		return false;
	}
	fclose(fp);

	// Free allocated ZIP memory, including the archive buffer that
	// mz_zip_writer_finalize_heap_archive() handed over to us
	free_teleporter_zip(&zip);
	free(ptr);

	/* Output filename on successful creation */
	log_info("%s", filename);

	return true;
}

#define MAX_TELEPORTER_ZIP_SIZE (size_t)(128*1024*1024) // 128 MiB

bool read_teleporter_zip_from_disk(const char *filename, const bool password_stdin)
{
	// Refused like pihole-FTL --config, the archive replaces the configuration
	if(config.misc.readOnly.v.b)
	{
		log_err("Config is in read-only mode, changes are not allowed (misc.readOnly = true)");
		return false;
	}

	// Open ZIP archive
	FILE *fp = fopen(filename, "r");
	if(fp == NULL)
	{
		log_err("Failed to open %s for reading: %s",
		        filename, strerror(errno));
		return false;
	}

	// Get ZIP archive size
	fseek(fp, 0, SEEK_END);
	size_t size = (size_t)ftell(fp);
	fseek(fp, 0, SEEK_SET);
	if(size == 0 || size > MAX_TELEPORTER_ZIP_SIZE)
	{
		log_err("ZIP archive %s has an invalid size (%zu bytes, max. %zu bytes)",
		        filename, size, MAX_TELEPORTER_ZIP_SIZE);
		fclose(fp);
		return false;
	}

	// Read ZIP archive to memory
	void *ptr = calloc(size, sizeof(char));
	if(ptr == NULL)
	{
		log_err("Failed to allocate %zu bytes for ZIP archive", size);
		fclose(fp);
		return false;
	}
	if(fread(ptr, 1, size, fp) != size)
	{
		log_err("Failed to read %zu bytes from %s: %s",
		        size, filename, strerror(errno));
		fclose(fp);
		free(ptr);
		return false;
	}
	fclose(fp);

	// A password on stdin asks for an encrypted archive, never import
	// something else under it
	if(password_stdin && !teleporter_is_encrypted(ptr, size))
	{
		log_err("This Teleporter archive is not password-protected");
		free(ptr);
		return false;
	}

	if(teleporter_is_encrypted(ptr, size))
	{
		char *password = teleporter_read_password(false, password_stdin);
		if(password == NULL)
		{
			free(ptr);
			return false;
		}
		uint8_t *dec = NULL;
		size_t declen = 0u;
		const char *error = teleporter_decrypt(ptr, size, password, &dec, &declen);
		explicit_bzero(password, strlen(password));
		free(password);
		free(ptr);
		if(error != NULL)
		{
			log_err("Failed to decrypt Teleporter archive: %s", error);
			return false;
		}
		ptr = dec;
		size = declen;
	}

	// Process ZIP archive
	char hint[ERRBUF_SIZE] = "";
	cJSON *imported_files = cJSON_CreateArray();
	if(imported_files == NULL)
	{
		log_err("Failed to create JSON array for imported files");
		explicit_bzero(ptr, size);
		free(ptr);
		return false;
	}

	// The running FTL would not know about new lists and replace them by those
	// of the other nodes
	cJSON *import = NULL;
	if(cluster_configured(&config))
	{
		import = cJSON_CreateObject();
		cJSON_AddTrueToObject(import, "config");
		cJSON_AddTrueToObject(import, "dhcp_leases");
	}

	struct teleporter_result result = { 0 };
	const char *error = read_teleporter_zip(ptr, size, 0, hint, import, imported_files, &result);
	// May be the decrypted archive, do not leave it behind in freed memory
	explicit_bzero(ptr, size);
	free(ptr);

	// Output imported files, a later one may have failed
	for(cJSON *file = imported_files->child; file != NULL; file = file->next)
	{
		char *escaped = escape_control_chars(file->valuestring);
		log_info("Imported %s", escaped != NULL ? escaped : "(unable to display)");
		free(escaped);
	}
	cJSON_Delete(imported_files);

	if(import != NULL)
		log_warn("This node is part of a cluster. Import the lists through the web interface or the API");
	cJSON_Delete(import);

	if(error != NULL)
	{
		log_err("Failed to read Teleporter ZIP file: %s", error);
		log_err("Hint: %s", hint);
	}

	// Only this process has imported the lists so far
	if(result.lists)
		reload_running_FTL();

	return error == NULL;
}

// The list tables alone, for a cluster synchronizing them between its nodes.
// Deliberately not the full Teleporter archive: that one carries pihole.toml
// with the password hashes and the TOTP secret in it, which a peer has no
// business reading
const char *generate_cluster_zip(mz_zip_archive *zip, void **ptr, size_t *size)
{
	memset(zip, 0, sizeof(*zip));

	if(!mz_zip_writer_init_heap(zip, 0, 64*1024))
		return "Failed creating heap ZIP archive";

	// Copied out rather than pointed at: this runs on a webserver thread
	// answering a peer, and another thread replaces the configuration - and
	// frees this string - while the archive is being built
	char gravitydb[PATH_MAX] = "";
	lock_shm();
	strncpy(gravitydb, config.files.gravity.v.s, sizeof(gravitydb) - 1);
	unlock_shm();
	gravitydb[sizeof(gravitydb) - 1] = '\0';

	void *dbbuf = NULL;
	size_t dbsize = 0u;
	if(!create_teleporter_database(gravitydb, gravity_tables,
	                               ArraySize(gravity_tables), &dbbuf, &dbsize))
	{
		mz_zip_writer_end(zip);
		return "Failed to create gravity database for heap ZIP archive!";
	}

	// Under the name every receiver looks for, wherever files.gravity is here
	const char *file_comment = "Pi-hole's gravity database";
	if(!mz_zip_writer_add_mem_ex(zip, ZIPNAME_GRAVITY, dbbuf, dbsize, file_comment,
	                             (uint16_t)strlen(file_comment), MZ_BEST_COMPRESSION, 0, 0))
	{
		sqlite3_free(dbbuf);
		mz_zip_writer_end(zip);
		return "Failed to add gravity database to heap ZIP archive!";
	}
	sqlite3_free(dbbuf);

	if(!mz_zip_writer_finalize_heap_archive(zip, ptr, size))
	{
		mz_zip_writer_end(zip);
		return "Failed to finalize heap ZIP archive!";
	}

	return NULL;
}
