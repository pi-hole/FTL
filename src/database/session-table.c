/* Pi-hole: A black hole for Internet advertisements
*  (c) 2023 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  Sessions table database routines
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */

#include "FTL.h"
#include "database/session-table.h"
#include "database/common.h"
#include "config/config.h"
// SHA-256
#include <nettle/sha2.h>
#include <nettle/version.h>

// SHA-256 over the password, app password and 2FA secret. Only used at startup
// and shutdown, when no other thread can replace the configuration
static void credentials_fingerprint(uint8_t digest[SHA256_DIGEST_SIZE])
{
	struct sha256_ctx ctx;
	sha256_init(&ctx);
	for(unsigned int i = 0; i < CONFIG_ELEMENTS; i++)
	{
		const struct conf_item *item = get_conf_item(&config, i);
		if(!(item->f & FLAG_INVALIDATE_SESSIONS) || item->f & FLAG_PSEUDO_ITEM ||
		   (item->t != CONF_STRING && item->t != CONF_STRING_ALLOCATED))
			continue;
		// With the terminator, two values cannot be shifted into each other
		sha256_update(&ctx, strlen(item->v.s) + 1, (const uint8_t *)item->v.s);
	}
#if NETTLE_VERSION_MAJOR >= 4
	sha256_digest(&ctx, digest);
#else
	sha256_digest(&ctx, SHA256_DIGEST_SIZE, digest);
#endif
}

// Whether the fingerprint stored with the sessions matches the credentials,
// found tells whether there is a fingerprint at all
static bool stored_credentials_match(sqlite3 *db, bool *found)
{
	uint8_t digest[SHA256_DIGEST_SIZE];
	credentials_fingerprint(digest);

	*found = false;
	sqlite3_stmt *stmt = NULL;
	if(sqlite3_prepare_v2(db, "SELECT value FROM ftl WHERE id = ?;", -1, &stmt, 0) != SQLITE_OK)
	{
		log_err("SQL error in restore_db_sessions(): %s (%d)",
		        sqlite3_errmsg(db), sqlite3_errcode(db));
		return false;
	}

	bool match = false;
	if(sqlite3_bind_int(stmt, 1, DB_SESSIONS_CREDENTIALS) == SQLITE_OK &&
	   sqlite3_step(stmt) == SQLITE_ROW)
	{
		*found = true;
		const void *stored = sqlite3_column_blob(stmt, 0);
		match = stored != NULL && sqlite3_column_bytes(stmt, 0) == SHA256_DIGEST_SIZE &&
		        memcmp(stored, digest, SHA256_DIGEST_SIZE) == 0;
	}
	sqlite3_finalize(stmt);

	return match;
}

bool create_session_table(sqlite3 *db)
{
	// Start transaction of database update
	SQL_bool(db, "BEGIN TRANSACTION;");

	// Create session table
	SQL_bool(db, "CREATE TABLE session (id INTEGER PRIMARY KEY, "\
	                                   "login_at TIMESTAMP NOT NULL, "\
	                                   "valid_until TIMESTAMP NOT NULL, "\
	                                   "remote_addr TEXT NOT NULL, "\
	                                   "user_agent TEXT, "\
	                                   "sid TEXT NOT NULL, "\
	                                   "csrf TEXT NOT NULL, "\
	                                   "tls_login BOOL, "\
	                                   "tls_mixed BOOL);");

	// Update database version to 15
	if(!db_set_FTL_property(db, DB_VERSION, 15))
	{
		log_err("create_session_table(): Failed to update database version!");
		dbquery(db, "ROLLBACK");
		return false;
	}

	// Finish transaction
	SQL_bool(db, "END");

	return true;
}

bool add_session_app_column(sqlite3 *db)
{
	// Start transaction of database update
	SQL_bool(db, "BEGIN TRANSACTION;");

	// Create session table
	SQL_bool(db, "ALTER TABLE session ADD COLUMN app BOOL;");

	// Update database version to 16
	if(!db_set_FTL_property(db, DB_VERSION, 16))
	{
		log_err("add_session_app_column(): Failed to update database version!");
		dbquery(db, "ROLLBACK");
		return false;
	}

	// Finish transaction
	SQL_bool(db, "END");

	return true;
}

bool add_session_cli_column(sqlite3 *db)
{
	// Start transaction of database update
	SQL_bool(db, "BEGIN TRANSACTION;");

	// Create session table
	SQL_bool(db, "ALTER TABLE session ADD COLUMN cli BOOL;");

	// Update database version to 18
	if(!db_set_FTL_property(db, DB_VERSION, 18))
	{
		log_err("add_session_cli_column(): Failed to update database version!");
		dbquery(db, "ROLLBACK");
		return false;
	}

	// Finish transaction
	SQL_bool(db, "END");

	return true;
}

bool add_session_x_forwarded_for_column(sqlite3 *db)
{
	// Start transaction of database update
	SQL_bool(db, "BEGIN TRANSACTION;");

	// Create session table
	SQL_bool(db, "ALTER TABLE session ADD COLUMN x_forwarded_for TEXT;");

	// Update database version to 18
	if(!db_set_FTL_property(db, DB_VERSION, 19))
	{
		log_err("add_session_x_forwarded_for_column(): Failed to update database version!");
		dbquery(db, "ROLLBACK");
		return false;
	}

	// Finish transaction
	SQL_bool(db, "END");

	return true;
}

// Store all session in database
bool backup_db_sessions(struct session *sessions, const uint16_t max_sessions)
{
	if(!config.webserver.session.restore.v.b)
	{
		log_debug(DEBUG_API, "Session restore is disabled, not adding sessions to database");
		return true;
	}

	sqlite3 *db = dbopen(false, false);
	if(db == NULL)
	{
		log_warn("Failed to open database in backup_db_sessions()");
		return false;
	}

	// Insert session into database
	bool success = false;
	unsigned int api_sessions = 0;
	sqlite3_stmt *stmt = NULL;
	if(sqlite3_prepare_v2(db, "INSERT INTO session (login_at, valid_until, remote_addr, user_agent, sid, csrf, tls_login, tls_mixed, app, cli, x_forwarded_for) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);", -1, &stmt, 0) != SQLITE_OK)
	{
		log_err("SQL error in backup_db_sessions(): %s (%d)",
		        sqlite3_errmsg(db), sqlite3_errcode(db));
		goto backup_db_sessions_end;
	}

	for(unsigned int i = 0; i < max_sessions; i++)
	{
		// Get session
		struct session *sess = &sessions[i];

		// Skip unused sessions
		if(!sess->used)
			continue;

		// Bind values to statement
		// 1: login_at
		if(sqlite3_bind_int64(stmt, 1, sess->login_at) != SQLITE_OK)
		{
			log_err("Cannot bind login_at = %ld in backup_db_sessions(): %s (%d)",
			        (long int)sess->login_at, sqlite3_errmsg(db), sqlite3_errcode(db));
			goto backup_db_sessions_end;
		}
		// 2: valid_until
		if(sqlite3_bind_int64(stmt, 2, sess->valid_until) != SQLITE_OK)
		{
			log_err("Cannot bind valid_until = %ld in backup_db_sessions(): %s (%d)",
			        (long int)sess->valid_until, sqlite3_errmsg(db), sqlite3_errcode(db));
			goto backup_db_sessions_end;
		}
		// 3: remote_addr
		if(sqlite3_bind_text(stmt, 3, sess->remote_addr, -1, SQLITE_STATIC) != SQLITE_OK)
		{
			log_err("Cannot bind remote_addr = %s in backup_db_sessions(): %s (%d)",
			        sess->remote_addr, sqlite3_errmsg(db), sqlite3_errcode(db));
			goto backup_db_sessions_end;
		}
		// 4: user_agent
		if(sqlite3_bind_text(stmt, 4, sess->user_agent, -1, SQLITE_STATIC) != SQLITE_OK)
		{
			log_err("Cannot bind user_agent = %s in backup_db_sessions(): %s (%d)",
			        sess->user_agent, sqlite3_errmsg(db), sqlite3_errcode(db));
			goto backup_db_sessions_end;
		}
		// 5: sid
		if(sqlite3_bind_text(stmt, 5, sess->sid, -1, SQLITE_STATIC) != SQLITE_OK)
		{
			log_err("Cannot bind sid in backup_db_sessions(): %s (%d)",
			        sqlite3_errmsg(db), sqlite3_errcode(db));
			goto backup_db_sessions_end;
		}
		// 6: csrf
		if(sqlite3_bind_text(stmt, 6, sess->csrf, -1, SQLITE_STATIC) != SQLITE_OK)
		{
			log_err("Cannot bind csrf in backup_db_sessions(): %s (%d)",
			        sqlite3_errmsg(db), sqlite3_errcode(db));
			goto backup_db_sessions_end;
		}
		// 7: tls_login
		if(sqlite3_bind_int(stmt, 7, sess->tls.login ? 1 : 0) != SQLITE_OK)
		{
			log_err("Cannot bind tls_login = %d in backup_db_sessions(): %s (%d)",
			        sess->tls.login ? 1 : 0, sqlite3_errmsg(db), sqlite3_errcode(db));
			goto backup_db_sessions_end;
		}
		// 8: tls_mixed
		if(sqlite3_bind_int(stmt, 8, sess->tls.mixed ? 1 : 0) != SQLITE_OK)
		{
			log_err("Cannot bind tls_mixed = %d in backup_db_sessions(): %s (%d)",
			        sess->tls.mixed ? 1 : 0, sqlite3_errmsg(db), sqlite3_errcode(db));
			goto backup_db_sessions_end;
		}
		// 9: app
		if(sqlite3_bind_int(stmt, 9, sess->app ? 1 : 0) != SQLITE_OK)
		{
			log_err("Cannot bind app = %d in backup_db_sessions(): %s (%d)",
			        sess->app ? 1 : 0, sqlite3_errmsg(db), sqlite3_errcode(db));
			goto backup_db_sessions_end;
		}
		// 10: cli
		if(sqlite3_bind_int(stmt, 10, sess->cli ? 1 : 0) != SQLITE_OK)
		{
			log_err("Cannot bind cli = %d in backup_db_sessions(): %s (%d)",
			        sess->cli ? 1 : 0, sqlite3_errmsg(db), sqlite3_errcode(db));
			goto backup_db_sessions_end;
		}
		// 11: x_forwarded_for
		if(sqlite3_bind_text(stmt, 11, sess->x_forwarded_for, -1, SQLITE_STATIC) != SQLITE_OK)
		{
			log_err("Cannot bind x_forwarded_for = %s in backup_db_sessions(): %s (%d)",
			        sess->x_forwarded_for, sqlite3_errmsg(db), sqlite3_errcode(db));
			goto backup_db_sessions_end;
		}

		// Execute statement
		if(sqlite3_step(stmt) != SQLITE_DONE)
		{
			log_err("SQL error in backup_db_sessions(): %s (%d)",
			        sqlite3_errmsg(db), sqlite3_errcode(db));
			goto backup_db_sessions_end;
		}

		// Reset statement
		if(sqlite3_reset(stmt) != SQLITE_OK)
		{
			log_err("SQL error in backup_db_sessions(): %s (%d)",
			        sqlite3_errmsg(db), sqlite3_errcode(db));
			goto backup_db_sessions_end;
		}

		api_sessions++;
	}

	// Remember which credentials these sessions belong to
	sqlite3_finalize(stmt);
	stmt = NULL;
	uint8_t digest[SHA256_DIGEST_SIZE];
	credentials_fingerprint(digest);
	if(sqlite3_prepare_v2(db, "INSERT INTO ftl (id, value) VALUES (?, ?) ON CONFLICT (id) DO UPDATE SET value = excluded.value;", -1, &stmt, 0) != SQLITE_OK ||
	   sqlite3_bind_int(stmt, 1, DB_SESSIONS_CREDENTIALS) != SQLITE_OK ||
	   sqlite3_bind_blob(stmt, 2, digest, sizeof(digest), SQLITE_STATIC) != SQLITE_OK ||
	   sqlite3_step(stmt) != SQLITE_DONE)
	{
		log_err("SQL error in backup_db_sessions(): %s (%d)",
		        sqlite3_errmsg(db), sqlite3_errcode(db));
		goto backup_db_sessions_end;
	}

	success = true;
	log_info("Stored %u API session%s in the database",
	         api_sessions, api_sessions == 1 ? "" : "s");

backup_db_sessions_end:
	// Finalize statement and close database connection
	sqlite3_finalize(stmt);
	dbclose(&db);

	return success;
}

// Split from restore_db_sessions() so that every failure below returns through
// it and the connection is closed exactly once. SQL_bool() returns on failure
static bool restore_sessions_from_db(sqlite3 *db, struct session *sessions, const uint16_t max_sessions)
{
	// Remove expired sessions from database
	SQL_bool(db, "DELETE FROM session WHERE valid_until < unixepoch();");

	// A credential may have changed while FTL was not running
	bool have_fingerprint = false;
	const bool same_credentials = stored_credentials_match(db, &have_fingerprint);

	// Get all sessions from database
	sqlite3_stmt *stmt = NULL;
	if(sqlite3_prepare_v2(db, "SELECT login_at, valid_until, remote_addr, user_agent, sid, csrf, tls_login, tls_mixed, app, cli, x_forwarded_for FROM session;", -1, &stmt, 0) != SQLITE_OK)
	{
		log_err("SQL error in restore_db_sessions(): %s (%d)",
		        sqlite3_errmsg(db), sqlite3_errcode(db));
		return false;
	}

	// Iterate over all still valid sessions
	unsigned int i = 0, dropped = 0;
	while(sqlite3_step(stmt) == SQLITE_ROW && i < max_sessions)
	{
		if(!same_credentials)
		{
			dropped++;
			continue;
		}

		// Allocate memory for new session
		struct session *sess = &sessions[i];

		// Get values from database
		// 1: login_at
		sess->login_at = sqlite3_column_int64(stmt, 0);

		// 2: valid_until
		sess->valid_until = sqlite3_column_int64(stmt, 1);

		// 3: remote_addr
		const char *remote_addr = (const char *)sqlite3_column_text(stmt, 2);
		if(remote_addr != NULL)
		{
			strncpy(sess->remote_addr, remote_addr, sizeof(sess->remote_addr)-1);
			sess->remote_addr[sizeof(sess->remote_addr)-1] = '\0';
		}

		// 4: user_agent
		const char *user_agent = (const char *)sqlite3_column_text(stmt, 3);
		if(user_agent != NULL)
		{
			strncpy(sess->user_agent, user_agent, sizeof(sess->user_agent)-1);
			sess->user_agent[sizeof(sess->user_agent)-1] = '\0';
		}

		// 5: sid
		const char *sid = (const char *)sqlite3_column_text(stmt, 4);
		if(sid != NULL)
		{
			strncpy(sess->sid, sid, sizeof(sess->sid)-1);
			sess->sid[sizeof(sess->sid)-1] = '\0';
		}

		// 6: csrf
		const char *csrf = (const char *)sqlite3_column_text(stmt, 5);
		if(csrf != NULL)
		{
			strncpy(sess->csrf, csrf, sizeof(sess->csrf)-1);
			sess->csrf[sizeof(sess->csrf)-1] = '\0';
		}

		// 7: tls_login
		sess->tls.login = sqlite3_column_int(stmt, 6) == 1 ? true : false;

		// 8: tls_mixed
		sess->tls.mixed = sqlite3_column_int(stmt, 7) == 1 ? true : false;

		// 9: app
		sess->app = sqlite3_column_int(stmt, 8) == 1 ? true : false;

		// 10: cli
		sess->cli = sqlite3_column_int(stmt, 9) == 1 ? true : false;

		// 11: x_forwarded_for
		const char *x_forwarded_for = (const char *)sqlite3_column_text(stmt, 10);
		if(x_forwarded_for != NULL)
		{
			strncpy(sess->x_forwarded_for, x_forwarded_for, sizeof(sess->x_forwarded_for)-1);
			sess->x_forwarded_for[sizeof(sess->x_forwarded_for)-1] = '\0';
		}

		// Mark session as used
		sess->used = true;

		i++;
	}

	// Versions before the fingerprint stored none
	if(dropped > 0 && !have_fingerprint)
		log_info("Not restoring %u API session%s, they were stored by an older version of FTL",
		         dropped, dropped == 1 ? "" : "s");
	else if(dropped > 0)
		log_info("Not restoring %u API session%s, they were stored for a different password, app password or 2FA secret",
		         dropped, dropped == 1 ? "" : "s");
	log_info("Restored %u API session%s from the database",
	         i, i == 1 ? "" : "s");

	// Finalize statement
	if(sqlite3_finalize(stmt) != SQLITE_OK)
	{
		log_err("SQL error in restore_db_sessions(): %s (%d)",
		        sqlite3_errmsg(db), sqlite3_errcode(db));
		return false;
	}

	// Delete all sessions from database after restoring them
	// We use secure_delete to make sure the sessions are really gone
	// In this mode, SQLite overwrites the deleted content with zeros
	// (https://www.sqlite.org/pragma.html#pragma_secure_delete)
	SQL_bool(db, "PRAGMA secure_delete = ON;");
	SQL_bool(db, "DELETE FROM session;");
	SQL_bool(db, "PRAGMA secure_delete = OFF;");

	return true;
}

// Restore all sessions found in the database
bool restore_db_sessions(struct session *sessions, const uint16_t max_sessions)
{
	if(!config.webserver.session.restore.v.b)
	{
		log_debug(DEBUG_API, "Session restore is disabled, not restoring sessions from database");
		return true;
	}

	sqlite3 *db = dbopen(false, false);
	if(db == NULL)
	{
		log_warn("Failed to open database in restore_db_sessions()");
		return false;
	}

	const bool okay = restore_sessions_from_db(db, sessions, max_sessions);
	dbclose(&db);

	return okay;
}
