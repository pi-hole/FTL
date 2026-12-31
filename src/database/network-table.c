/* Pi-hole: A black hole for Internet advertisements
*  (c) 2017 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  Network table routines
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */

#include "FTL.h"
#include "network-table.h"
#include "common.h"
#include "shmem.h"
#include "log.h"
// timer_elapsed_msec()
#include "timers.h"
#include "config/config.h"
#include "datastructure.h"
// struct config
#include "config/config.h"
// resolve_this_name()
#include "resolve.h"
// killed
#include "signals.h"
// set_event()
#include "events.h"
// nlneigh(), nllinks(), nladdrs(), nladdr_local()
#include "tools/netlink.h"
// DHCPLEASESFILE
#include "config/dnsmasq_config.h"

#define MAXVENDORLEN 128
static bool getMACVendor(const char *hwaddr, char vendor[MAXVENDORLEN]);
// When the table was emptied last, protected by the SHM lock
static time_t network_flushed = 0;
enum arp_status { CLIENT_NOT_HANDLED, CLIENT_ARP_COMPLETE, CLIENT_ARP_INCOMPLETE } __attribute__ ((packed));

bool create_network_table(sqlite3 *db)
{
	// Return early if database is known to be broken
	if(FTLDBerror())
		return false;

	// Start transaction
	SQL_bool(db, "BEGIN");

	// Create network table in the database
	SQL_bool(db, "CREATE TABLE network ( id INTEGER PRIMARY KEY NOT NULL, " \
	                                    "ip TEXT NOT NULL, " \
	                                    "hwaddr TEXT NOT NULL, " \
	                                    "interface TEXT NOT NULL, " \
	                                    "name TEXT, " \
	                                    "firstSeen INTEGER NOT NULL, " \
	                                    "lastQuery INTEGER NOT NULL, " \
	                                    "numQueries INTEGER NOT NULL, " \
	                                    "macVendor TEXT);");

	// Update database version to 3
	if(!db_set_FTL_property(db, DB_VERSION, 3))
	{
		log_warn("create_network_table(): Failed to update database version!");
		return false;
	}

	// End transaction
	SQL_bool(db, "END");

	return true;
}

bool create_network_addresses_table(sqlite3 *db)
{
	// Return early if database is known to be broken
	if(FTLDBerror())
		return false;

	// Disable foreign key enforcement for this transaction
	// Otherwise, dropping the network table would not be allowed
	SQL_bool(db, "PRAGMA foreign_keys=OFF");

	// Begin new transaction
	SQL_bool(db, "BEGIN");

	// Create network_addresses table in the database
	SQL_bool(db, "CREATE TABLE network_addresses ( network_id INTEGER NOT NULL, "\
	                                              "ip TEXT NOT NULL, "\
	                                              "lastSeen INTEGER NOT NULL DEFAULT (cast(strftime('%%s', 'now') as int)), "\
	                                              "UNIQUE(network_id,ip), "\
	                                              "FOREIGN KEY(network_id) REFERENCES network(id));");

	// Create a network_addresses row for each entry in the network table
	// Ignore possible duplicates as they are harmless and can be skipped
	SQL_bool(db, "INSERT OR IGNORE INTO network_addresses (network_id,ip) SELECT id,ip FROM network;");

	// Remove IP column from network table.
	// As ALTER TABLE is severely limited, we have to do the column deletion manually.
	// Step 1: We create a new table without the ip column
	SQL_bool(db, "CREATE TABLE network_bck ( id INTEGER PRIMARY KEY NOT NULL, " \
	                                    "hwaddr TEXT UNIQUE NOT NULL, " \
	                                    "interface TEXT NOT NULL, " \
	                                    "name TEXT, " \
	                                    "firstSeen INTEGER NOT NULL, " \
	                                    "lastQuery INTEGER NOT NULL, " \
	                                    "numQueries INTEGER NOT NULL, " \
	                                    "macVendor TEXT);");

	// Step 2: Copy data (except ip column) from network into network_back
	//         The unique constraint on hwaddr is satisfied by grouping results
	//         by this field where we chose to take only the most recent entry
	SQL_bool(db, "INSERT INTO network_bck "\
	         "SELECT id, hwaddr, interface, name, firstSeen, "\
	                "lastQuery, numQueries, macVendor "\
	                "FROM network GROUP BY hwaddr HAVING max(lastQuery);");

	// Step 3: Drop the network table, the unique index will be automatically dropped
	SQL_bool(db, "DROP TABLE network;");

	// Step 4: Rename network_bck table to network table as last step
	SQL_bool(db, "ALTER TABLE network_bck RENAME TO network;");

	// Update database version to 5
	if(!db_set_FTL_property(db, DB_VERSION, 5))
	{
		log_warn("create_network_addresses_table(): Failed to update database version!");
		return false;
	}

	// Finish transaction
	SQL_bool(db, "END");

	// Re-enable foreign key enforcement
	SQL_bool(db, "PRAGMA foreign_keys=ON");

	return true;
}

bool create_network_addresses_with_names_table(sqlite3 *db)
{
	// Return early if database is known to be broken
	if(FTLDBerror())
		return false;

	// Disable foreign key enforcement for this transaction
	// Otherwise, dropping the network table would not be allowed
	SQL_bool(db, "PRAGMA foreign_keys=OFF");

	// Begin new transaction
	SQL_bool(db, "BEGIN");

	// Step 1: Create network_addresses table in the database
	SQL_bool(db, "CREATE TABLE network_addresses_bck ( network_id INTEGER NOT NULL, "
	                                                  "ip TEXT UNIQUE NOT NULL, "
	                                                  "lastSeen INTEGER NOT NULL DEFAULT (cast(strftime('%%s', 'now') as int)), "
	                                                  "name TEXT, "
	                                                  "nameUpdated INTEGER, "
	                                                  "FOREIGN KEY(network_id) REFERENCES network(id));");

	// Step 2: Copy data from network_addresses into network_addresses_bck
	//         name and nameUpdated are NULL at this point
	SQL_bool(db, "REPLACE INTO network_addresses_bck "
	             "(network_id,ip,lastSeen) "
	             "SELECT network_id,ip,lastSeen "
	                    "FROM network_addresses;");

	// Step 3: Drop the network_addresses table
	SQL_bool(db, "DROP TABLE network_addresses;");

	// Step 4: Drop the network_names table (if exists due to a previous v7 database update)
	SQL_bool(db, "DROP TABLE IF EXISTS network_names;");

	// Step 5: Rename network_addresses_bck table to network_addresses table as last step
	SQL_bool(db, "ALTER TABLE network_addresses_bck RENAME TO network_addresses;");

	// Remove name column from network table.
	// As ALTER TABLE is severely limited, we have to do the column deletion manually.
	// Step 1: We create a new table without the name column
	SQL_bool(db, "CREATE TABLE network_bck ( id INTEGER PRIMARY KEY NOT NULL, " \
	                                        "hwaddr TEXT UNIQUE NOT NULL, " \
	                                        "interface TEXT NOT NULL, " \
	                                        "firstSeen INTEGER NOT NULL, " \
	                                        "lastQuery INTEGER NOT NULL, " \
	                                        "numQueries INTEGER NOT NULL, " \
	                                        "macVendor TEXT);");

	// Step 2: Copy data (except name column) from network into network_back
	SQL_bool(db, "INSERT INTO network_bck "\
	             "SELECT id, hwaddr, interface, firstSeen, "\
	                    "lastQuery, numQueries, macVendor "\
	                    "FROM network;");

	// Step 3: Drop the network table, the unique index will be automatically dropped
	SQL_bool(db, "DROP TABLE network;");

	// Step 4: Rename network_bck table to network table as last step
	SQL_bool(db, "ALTER TABLE network_bck RENAME TO network;");

	// Update database version to 8
	if(!db_set_FTL_property(db, DB_VERSION, 8))
	{
		log_warn("create_network_addresses_with_names_table(): Failed to update database version!");
		return false;
	}

	// Finish transaction
	SQL_bool(db, "END");

	// Re-enable foreign key enforcement
	SQL_bool(db, "PRAGMA foreign_keys=ON");

	return true;
}

bool create_network_addresses_network_id_index(sqlite3 *db)
{
	// Return early if database is known to be broken
	if(FTLDBerror())
		return false;

	// Create index on network_id column in network_addresses table
	SQL_bool(db, "CREATE INDEX IF NOT EXISTS network_addresses_network_id_index ON network_addresses (network_id);");

	// Update database version to 20
	if(!db_set_FTL_property(db, DB_VERSION, 20))
	{
		log_warn("create_network_addresses_with_names_table(): Failed to update database version!");
		return false;
	}

	return true;
}

// Try to find device by recent usage of this IP address
static int find_device_by_recent_ip(sqlite3 *db, const char *ipaddr)
{
	// Return early if database is known to be broken
	if(FTLDBerror())
		return -1;

	const char *querystr = "SELECT network_id FROM network_addresses "
	                       "WHERE ip = ?1 AND "
	                       // Single %, this string goes to SQLite as it is
	                       // and is never run through a formatter
	                       "lastSeen > (cast(strftime('%s', 'now') as int)-86400) "
	                       "ORDER BY lastSeen DESC LIMIT 1;";

	// Perform SQL query
	int network_id = db_query_int_str(db, querystr, ipaddr);

	if(network_id == DB_FAILED)
	{
		// SQLite error
		return -1;
	}
	else if(network_id == DB_NODATA)
	{
		// No result found
		return -1;
	}

	log_debug(DEBUG_ARP, "APR: Identified device %s using most recently used IP address", ipaddr);

	// Found network_id
	return network_id;
}

// Try to find device by mock hardware address (generated from IP address)
static int find_device_by_mock_hwaddr(sqlite3 *db, const char *ipaddr)
{
	// Return early if database is known to be broken
	if(FTLDBerror())
		return DB_FAILED;

	const char *querystr = "SELECT id FROM network WHERE hwaddr = concat('ip-',?1)";

	// Perform SQL query
	return db_query_int_str(db, querystr, ipaddr);
}

// Try to find device by hardware address
static int find_device_by_hwaddr(sqlite3 *db, const char hwaddr[])
{
	// Return early if database is known to be broken
	if(FTLDBerror())
		return DB_FAILED;

	log_debug(DEBUG_ARP, "find_device_by_hwaddr(%s)", hwaddr);

	const char *querystr = "SELECT id FROM network WHERE hwaddr = ?1 COLLATE NOCASE;";

	// Perform SQL query
	return db_query_int_str(db, querystr, hwaddr);
}

// Try to find device by RECENT mock hardware address (generated from IP address)
static int find_recent_device_by_mock_hwaddr(sqlite3 *db, const char *ipaddr)
{
	// Return early if database is known to be broken
	if(FTLDBerror())
		return DB_FAILED;

	log_debug(DEBUG_ARP, "find_recent_device_by_mock_hwaddr(%s)", ipaddr);

	const char *querystr = "SELECT id FROM network WHERE "
	                       "hwaddr = concat('ip-',?1) AND "
	                       // Single %, this string goes to SQLite as it is
	                       // and is never run through a formatter
	                       "firstSeen > (cast(strftime('%s', 'now') as int)-3600)";

	// Perform SQL query
	return db_query_int_str(db, querystr, ipaddr);
}

/**
 * @brief Updates the name associated with a given IP address in the network database.
 *
 * @param db A pointer to the SQLite database connection.
 * @param ip The IP address whose associated name is to be updated.
 * @param name The new name to associate with the given IP address.
 * @return true if the operation was successful, false otherwise.
 */
static bool update_netDB_name(sqlite3 *db, const char *ip, const char *name)
{
	// Return early if database is known to be broken
	if(FTLDBerror())
		return false;

	// Skip if hostname is NULL or an empty string (= no result)
	if(name == NULL || strlen(name) < 1)
		return true;

	log_debug(DEBUG_ARP, "update_netDB_name(%s, \"%s\")", ip, name);

	bool success = false;
	sqlite3_stmt *query_stmt = NULL;
	const char querystr[] = "UPDATE network_addresses SET name = ?1, "
	                               "nameUpdated = (cast(strftime('%s', 'now') as int)) "
	                               "WHERE ip = ?2";

	int rc = sqlite3_prepare_v2(db, querystr, -1, &query_stmt, NULL);
	if(rc != SQLITE_OK)
	{
		log_err("update_netDB_name(%s, \"%s\") - SQL error prepare (%i): %s",
		        ip, name, rc, sqlite3_errstr(rc));
		goto update_netDB_name_end;
	}

	log_debug(DEBUG_DATABASE, "dbquery: \"%s\" with arguments 1 = \"%s\" and 2 = \"%s\"",
	          querystr, name, ip);


	// Bind name to prepared statement (1st argument)
	// We can do this as name has dynamic scope that exceeds that of the binding.
	if((rc = sqlite3_bind_text(query_stmt, 1, name, -1, SQLITE_STATIC)) != SQLITE_OK)
	{
		log_err("update_netDB_name(%s, \"%s\"): Failed to bind ip (error %d): %s",
		        ip, name, rc, sqlite3_errstr(rc));
		goto update_netDB_name_end;
	}
	// Bind ip (unique key) to prepared statement (2nd argument)
	// We can do this as name has dynamic scope that exceeds that of the binding.
	if((rc = sqlite3_bind_text(query_stmt, 2, ip, -1, SQLITE_STATIC)) != SQLITE_OK)
	{
		log_err("update_netDB_name(%s, \"%s\"): Failed to bind name (error %d): %s",
		        ip, name, rc, sqlite3_errstr(rc));
		goto update_netDB_name_end;
	}

	// Perform step
	if ((rc = sqlite3_step(query_stmt)) != SQLITE_DONE)
	{
		log_err("update_netDB_name(%s, \"%s\"): Failed to step (error %d): %s",
		        ip, name, rc, sqlite3_errstr(rc));
		goto update_netDB_name_end;
	}

	success = true;

update_netDB_name_end:
	if(!success)
		checkFTLDBrc(rc);

	// Finalize statement
	if(query_stmt != NULL)
		sqlite3_finalize(query_stmt);

	return success;
}

/**
 * @brief Updates the last query time for a specific network in the database.
 *
 * This function updates the `lastQuery` field for a network identified by `network_id`
 * in the database. It ensures that the `lastQuery` field is set to the maximum of its
 * current value and the provided `lastQuery` value.
 *
 * @param db Pointer to the SQLite database connection.
 * @param network_id The ID of the network to update.
 * @param lastQuery The new last query time to set.
 * @return true if the operation was successful, false otherwise.
 */
static bool update_netDB_lastQuery(sqlite3 *db, const int network_id, const time_t lastQuery)
{
	// Return early if database is known to be broken
	if(FTLDBerror())
		return false;

	// Check for invalid network ID
	if(network_id < 0)
		return false;

	// Return early if there is nothing to update
	if(lastQuery < 1)
		return true;

	log_debug(DEBUG_ARP, "update_netDB_lastQuery(%i, %lu)", network_id, (unsigned long)lastQuery);

	const int ret = dbquery(db, "UPDATE network "\
	                            "SET lastQuery = MAX(lastQuery, %lu) "\
	                            "WHERE id = %i;",
	                            (unsigned long)lastQuery, network_id);

	return ret == SQLITE_OK;
}

/**
 * @brief Updates the number of queries for a specific network entry in the database.
 *
 * @param db Pointer to the SQLite database connection.
 * @param dbID The ID of the network entry to update.
 * @param numQueries The number of queries to add to the current count.
 * @return true if the operation was successful, false otherwise.
 */
static bool update_netDB_numQueries(sqlite3 *db, const int dbID, const int numQueries)
{
	// Return early if database is known to be broken
	if(FTLDBerror())
		return false;

	// Return early if there is nothing to update
	if(numQueries < 1)
		return true;

	log_debug(DEBUG_ARP, "update_netDB_numQueries(%i, %i)", dbID, numQueries);

	const int ret = dbquery(db, "UPDATE network "
	                            "SET numQueries = numQueries + %i "
	                            "WHERE id = %i;",
	                            numQueries, dbID);

	return ret == SQLITE_OK;
}

/**
 * @brief Adds or updates a network address in the database.
 *
 * @param db Pointer to the SQLite database connection.
 * @param network_id The ID of the network to which the IP address belongs.
 * @param ip The IP address to be added or updated in the database.
 * @param moved Set to true if the address belonged to another device (may be NULL).
 * @param linked Set to true if the address was added or moved to a device with
 *        an alias-client, otherwise not changed (may be NULL).
 * @return true if the operation was successful or if there was nothing to be done, false otherwise.
 */
static bool add_netDB_network_address(sqlite3 *db, const int network_id, const char *ip, bool *moved, bool *linked)
{
	if(moved != NULL)
		*moved = false;

	// Return early if database is known to be broken
	if(FTLDBerror())
		return false;

	// Check for invalid network ID
	if(network_id < 0)
		return false;

	// Return early if there is nothing to be done in here
	if(ip == NULL || strlen(ip) == 0)
		return true;

	log_debug(DEBUG_ARP, "add_netDB_network_address(%i, \"%s\")", network_id, ip);

	bool success = false;
	int rc = SQLITE_OK;
	sqlite3_stmt *query_stmt = NULL;
	// Move the address to another device only when it changed, then insert it
	// or refresh lastSeen in place. Assigning a column rewrites its index
	// entries even when the value stays the same
	const char *querystrs[] = {
		// The name belongs to the previous owner and stays behind
		"UPDATE network_addresses SET network_id = ?1, name = NULL, nameUpdated = NULL "
		"WHERE ip = ?2 AND network_id IS NOT ?1;",
		"INSERT INTO network_addresses (network_id,ip,lastSeen) "
		"VALUES (?1,?2,(cast(strftime('%s', 'now') as int))) "
		"ON CONFLICT(ip) DO UPDATE SET lastSeen = excluded.lastSeen;"
	};

	for(unsigned int i = 0; i < ArraySize(querystrs); i++)
	{
		const char *querystr = querystrs[i];
		rc = sqlite3_prepare_v2(db, querystr, -1, &query_stmt, NULL);
		if(rc != SQLITE_OK)
		{
			log_err("add_netDB_network_address(%i, \"%s\") - SQL error prepare (%i): %s",
			        network_id, ip, rc, sqlite3_errstr(rc));
			goto add_netDB_network_address_end;
		}

		log_debug(DEBUG_DATABASE, "dbquery: \"%s\" with arguments ?1 = %i and ?2 = \"%s\"",
			     querystr, network_id, ip);

		// Bind network_id to prepared statement (1st argument)
		if((rc = sqlite3_bind_int(query_stmt, 1, network_id)) != SQLITE_OK)
		{
			log_err("add_netDB_network_address(%i, \"%s\"): Failed to bind network_id (error %d): %s",
			        network_id, ip, rc, sqlite3_errstr(rc));
			goto add_netDB_network_address_end;
		}
		// Bind ip to prepared statement (2nd argument)
		if((rc = sqlite3_bind_text(query_stmt, 2, ip, -1, SQLITE_STATIC)) != SQLITE_OK)
		{
			log_err("add_netDB_network_address(%i, \"%s\"): Failed to bind name (error %d): %s",
			        network_id, ip, rc, sqlite3_errstr(rc));
			goto add_netDB_network_address_end;
		}

		// Perform step. Refreshing an existing row does not set the last
		// inserted rowid
		sqlite3_set_last_insert_rowid(db, 0);
		if ((rc = sqlite3_step(query_stmt)) != SQLITE_DONE)
		{
			log_err("add_netDB_network_address(%i, \"%s\"): Failed to step (error %d): %s",
			        network_id, ip, rc, sqlite3_errstr(rc));
			goto add_netDB_network_address_end;
		}

		if(i == 0 && moved != NULL)
			*moved = sqlite3_changes(db) > 0;
		if(linked != NULL &&
		   (i == 0 ? sqlite3_changes(db) > 0 : sqlite3_last_insert_rowid(db) != 0) &&
		   db_query_int_int(db, "SELECT COUNT(*) FROM network WHERE id = ?1 AND aliasclient_id IS NOT NULL;", network_id) > 0)
			*linked = true;

		sqlite3_finalize(query_stmt);
		query_stmt = NULL;
	}

	success = true;

add_netDB_network_address_end:
	if(!success)
		checkFTLDBrc(rc);

	// Finalize statement
	if(query_stmt != NULL)
		sqlite3_finalize(query_stmt);

	return success;
}

// The address changed hands, so the name FTL holds for it is the previous
// owner's. It is not written back and stays only if the resolver confirms it
static void recheck_client_name(const char *ip)
{
	lock_shm();
	const int clientID = findClientID(ip, false, false, 0.0, false);
	clientsData *client = clientID < 0 ? NULL : getClient(clientID, true);
	// Even an unnamed client may have a lookup in progress
	const bool known = client != NULL && !client->flags.aliasclient;
	// The alias-client belongs to the previous owner, too
	const bool aliased = known && client->aliasclient_id > -1;
	if(known)
	{
		client->flags.nameFromDB = true;
		client->flags.new = true;
		client->flags.retry_name = false;
		client->flags.name_invalidated = true;
	}
	unlock_shm();

	if(known)
		set_event(RESOLVE_NEW_HOSTNAMES);
	if(aliased)
		set_event(REIMPORT_ALIASCLIENTS);
}

/**
 * @brief Inserts a network device record into the database.
 *
 * @param db Pointer to the SQLite database connection.
 * @param hwaddr Hardware address (MAC address) of the network device.
 * @param firstSeen Timestamp of when the device was first seen.
 * @param lastQuery Timestamp of the last query made to the device.
 * @param numQueriesARP Number of ARP queries made to the device.
 * @param macVendor Vendor of the MAC address.
 * @param new_id Pointer to store the new ID of the inserted device.
 * @return true if the insertion was successful, false otherwise.
 */
static bool insert_netDB_device(sqlite3 *db, const char *hwaddr, const time_t firstSeen, const time_t lastQuery,
                               const unsigned int numQueriesARP, const char *macVendor, int *new_id)
{
	// Return early if database is known to be broken
	if(FTLDBerror())
		return false;

	log_debug(DEBUG_ARP, "insert_netDB_device(\"%s\", %lu, %lu, %u, \"%s\")",
		      hwaddr, (unsigned long)firstSeen, (unsigned long)lastQuery, numQueriesARP, macVendor);

	bool success = false;
	sqlite3_stmt *query_stmt = NULL;
	const char querystr[] = "INSERT INTO network "\
	                        "(hwaddr,interface,firstSeen,lastQuery,numQueries,macVendor) "\
	                        "VALUES (?1,\'N/A\',?2,?3,?4,?5);";

	int rc = sqlite3_prepare_v2(db, querystr, -1, &query_stmt, NULL);
	if(rc != SQLITE_OK)
	{
		log_err("insert_netDB_device(\"%s\", %lu, %lu, %u, \"%s\") - SQL error prepare (%i): %s",
		        hwaddr, (unsigned long)firstSeen, (unsigned long)lastQuery, numQueriesARP, macVendor, rc, sqlite3_errstr(rc));
		goto insert_netDB_device_end;
	}

	log_debug(DEBUG_DATABASE, "dbquery: \"%s\" with arguments ?1-?5 = (\"%s\", %lu, %lu, %u, \"%s\")",
		      querystr, hwaddr, (unsigned long)firstSeen, (unsigned long)lastQuery, numQueriesARP, macVendor);

	// Bind hwaddr to prepared statement (1st argument)
	if((rc = sqlite3_bind_text(query_stmt, 1, hwaddr, -1, SQLITE_STATIC)) != SQLITE_OK)
	{
		log_err("insert_netDB_device(\"%s\", %lu, %lu, %u, \"%s\"): Failed to bind hwaddr (error %d): %s",
		        hwaddr, (unsigned long)firstSeen, (unsigned long)lastQuery, numQueriesARP, macVendor, rc, sqlite3_errstr(rc));
		goto insert_netDB_device_end;
	}

	// Bind firstSeen to prepared statement (2nd argument)
	if((rc = sqlite3_bind_int64(query_stmt, 2, firstSeen)) != SQLITE_OK)
	{
		log_err("insert_netDB_device(\"%s\",%lu, %lu, %u, \"%s\"): Failed to bind firstSeen (error %d): %s",
		        hwaddr, (unsigned long)firstSeen, (unsigned long)lastQuery, numQueriesARP, macVendor, rc, sqlite3_errstr(rc));
		goto insert_netDB_device_end;
	}

	// Bind lastQuery to prepared statement (3rd argument)
	if((rc = sqlite3_bind_int64(query_stmt, 3, lastQuery)) != SQLITE_OK)
	{
		log_err("insert_netDB_device(\"%s\",%lu, %lu, %u, \"%s\"): Failed to bind lastQuery (error %d): %s",
		        hwaddr, (unsigned long)firstSeen, (unsigned long)lastQuery, numQueriesARP, macVendor, rc, sqlite3_errstr(rc));
		goto insert_netDB_device_end;
	}

	// Bind numQueriesARP to prepared statement (4th argument)
	if((rc = sqlite3_bind_int(query_stmt, 4, numQueriesARP)) != SQLITE_OK)
	{
		log_err("insert_netDB_device(\"%s\",%lu, %lu, %u, \"%s\"): Failed to bind numQueriesARP (error %d): %s",
		        hwaddr, (unsigned long)firstSeen, (unsigned long)lastQuery, numQueriesARP, macVendor, rc, sqlite3_errstr(rc));
		goto insert_netDB_device_end;
	}

	// Bind macVendor to prepared statement (5th argument) - the macVendor can be NULL here
	if((rc = sqlite3_bind_text(query_stmt, 5, macVendor, -1, SQLITE_STATIC)) != SQLITE_OK)
	{
		log_err("insert_netDB_device(\"%s\",%lu, %lu, %u, \"%s\"): Failed to bind macVendor (error %d): %s",
		        hwaddr, (unsigned long)firstSeen, (unsigned long)lastQuery, numQueriesARP, macVendor, rc, sqlite3_errstr(rc));
		goto insert_netDB_device_end;
	}

	// Perform step
	if ((rc = sqlite3_step(query_stmt)) != SQLITE_DONE)
	{
		log_err("insert_netDB_device(\"%s\",%lu, %lu, %u, \"%s\"): Failed to step (error %d): %s",
		        hwaddr, (unsigned long)firstSeen, (unsigned long)lastQuery, numQueriesARP, macVendor, rc, sqlite3_errstr(rc));
		goto insert_netDB_device_end;
	}

	// Get the ID of the newly inserted row
	*new_id = sqlite3_last_insert_rowid(db);

	success = true;

insert_netDB_device_end:
	if(!success)
		checkFTLDBrc(rc);

	// Finalize statement
	if(query_stmt != NULL)
		sqlite3_finalize(query_stmt);

	return success;
}

/**
 * @brief Updates the network table in the database with the provided hardware address and MAC vendor.
 *
 * @param db A pointer to the SQLite database.
 * @param hwaddr The hardware address to update in the network table.
 * @param macVendor The MAC vendor to update in the network table. This can be NULL.
 * @param dbID The database ID of the entry to update.
 * @return true if the update is successful, false otherwise.
 */
static bool unmock_netDB_device(sqlite3 *db, const char *hwaddr, const char *macVendor, const int dbID)
{
	// Return early if database is known to be broken
	if(FTLDBerror())
		return false;

	// Check for invalid network ID
	if(dbID < 0)
		return false;

	log_debug(DEBUG_ARP, "unmock_netDB_device(\"%s\", \"%s\", %i)", hwaddr, macVendor, dbID);

	bool success = false;
	sqlite3_stmt *query_stmt = NULL;
	const char querystr[] = "UPDATE network SET "\
	                        "hwaddr = ?1, macVendor=?2 WHERE id = ?3;";

	int rc = sqlite3_prepare_v2(db, querystr, -1, &query_stmt, NULL);
	if(rc != SQLITE_OK)
	{
		log_err("unmock_netDB_device(\"%s\", \"%s\", %i) - SQL error prepare (%i): %s",
		        hwaddr, macVendor, dbID, rc, sqlite3_errstr(rc));
		goto unmock_netDB_device_end;
	}

	log_debug(DEBUG_DATABASE, "dbquery: \"%s\" with arguments ?1 = \"%s\", ?2 = \"%s\", ?3 = %i",
		     querystr, hwaddr, macVendor, dbID);

	// Bind hwaddr to prepared statement (1st argument)
	if((rc = sqlite3_bind_text(query_stmt, 1, hwaddr, -1, SQLITE_STATIC)) != SQLITE_OK)
	{
		log_err("unmock_netDB_device(\"%s\", \"%s\", %i): Failed to bind hwaddr (error %d): %s",
		        hwaddr, macVendor, dbID, rc, sqlite3_errstr(rc));
		goto unmock_netDB_device_end;
	}

	// Bind macVendor to prepared statement (2nd argument) - the macVendor can be NULL here
	if((rc = sqlite3_bind_text(query_stmt, 2, macVendor, -1, SQLITE_STATIC)) != SQLITE_OK)
	{
		log_err("unmock_netDB_device(\"%s\", \"%s\", %i): Failed to bind macVendor (error %d): %s",
		        hwaddr, macVendor, dbID, rc, sqlite3_errstr(rc));
		goto unmock_netDB_device_end;
	}

	// Bind now to prepared statement (3rd argument)
	if((rc = sqlite3_bind_int(query_stmt, 3, dbID)) != SQLITE_OK)
	{
		log_err("unmock_netDB_device(\"%s\", \"%s\", %i): Failed to bind now (error %d): %s",
		        hwaddr, macVendor, dbID, rc, sqlite3_errstr(rc));
		goto unmock_netDB_device_end;
	}

	// Perform step
	if ((rc = sqlite3_step(query_stmt)) != SQLITE_DONE)
	{
		log_err("unmock_netDB_device(\"%s\", \"%s\", %i): Failed to step (error %d): %s",
		        hwaddr, macVendor, dbID, rc, sqlite3_errstr(rc));
		goto unmock_netDB_device_end;
	}

	success = true;

unmock_netDB_device_end:
	if(!success)
		checkFTLDBrc(rc);

	// Finalize statement
	if(query_stmt != NULL)
		sqlite3_finalize(query_stmt);

	return success;
}

/**
 * @brief Updates the network interface in the database for a given network ID.
 *
 * @param db Pointer to the SQLite database connection.
 * @param network_id The ID of the network to update.
 * @param iface The new interface value to set.
 * @return true if the update was successful, false otherwise.
 */
static bool update_netDB_interface(sqlite3 *db, const int network_id, const char *iface)
{
	// Return early if database is known to be broken
	if(FTLDBerror())
		return false;

	// Check for invalid network ID
	if(network_id < 0)
		return false;

	// Return early if there is nothing to be done in here
	if(iface == NULL || strlen(iface) == 0)
		return true;

	log_debug(DEBUG_ARP, "update_netDB_interface(%i, \"%s\")", network_id, iface);

	bool success = false;
	sqlite3_stmt *query_stmt = NULL;
	const char querystr[] = "UPDATE network SET interface = ?1 WHERE id = ?2";

	int rc = sqlite3_prepare_v2(db, querystr, -1, &query_stmt, NULL);
	if(rc != SQLITE_OK)
	{
		log_err("update_netDB_interface(%i, \"%s\") - SQL error prepare (%i): %s",
		        network_id, iface, rc, sqlite3_errstr(rc));
		goto update_netDB_interface_end;
	}

	log_debug(DEBUG_DATABASE, "dbquery: \"%s\" with arguments ?1 = \"%s\" and ?2 = %i",
		     querystr, iface, network_id);

	// Bind iface to prepared statement (1st argument)
	if((rc = sqlite3_bind_text(query_stmt, 1, iface, -1, SQLITE_STATIC)) != SQLITE_OK)
	{
		log_err("update_netDB_interface(%i, \"%s\"): Failed to bind iface (error %d): %s",
		        network_id, iface, rc, sqlite3_errstr(rc));
		goto update_netDB_interface_end;
	}
	// Bind network_id to prepared statement (2nd argument)
	if((rc = sqlite3_bind_int(query_stmt, 2, network_id)) != SQLITE_OK)
	{
		log_err("update_netDB_interface(%i, \"%s\"): Failed to bind name (error %d): %s",
		        network_id, iface, rc, sqlite3_errstr(rc));
		goto update_netDB_interface_end;
	}

	// Perform step
	if ((rc = sqlite3_step(query_stmt)) != SQLITE_DONE)
	{
		log_err("update_netDB_interface(%i, \"%s\"): Failed to step (error %d): %s",
		        network_id, iface, rc, sqlite3_errstr(rc));
		goto update_netDB_interface_end;
	}

	success = true;

update_netDB_interface_end:
	if(!success)
		checkFTLDBrc(rc);

	// Finalize statement
	if(query_stmt != NULL)
		sqlite3_finalize(query_stmt);

	return success;
}

// Loop over all clients known to FTL and ensure we add them all to the database
static bool add_FTL_clients_to_network_table(sqlite3 *db, const enum arp_status *client_status,
                                             const unsigned int clients, const time_t now, unsigned int *additional_entries,
                                             cJSON *moved_ips, bool *linked)
{
	// Return early if database is known to be broken
	if(FTLDBerror())
		return false;

	log_debug(DEBUG_ARP, "Network table: Adding up to %u FTL clients to network table", clients);

	int rc = SQLITE_OK;
	char hwaddr[128];
	for(unsigned int clientID = 0; clientID < clients; clientID++)
	{
		// Check thread cancellation
		if(killed)
			break;

		// Not every variant below determines a hardware address
		hwaddr[0] = '\0';

		// Get client pointer
		lock_shm();
		clientsData *client = getClient(clientID, true);
		if(client == NULL)
		{
			log_debug(DEBUG_ARP, "Network table: Client %u returned NULL pointer", clientID);
			unlock_shm();
			continue;
		}

		// Silently skip alias-clients - they do not really exist - and
		// clients only hidden queries have counted
		if(client->flags.aliasclient || client->flags.hidden_only)
		{
			unlock_shm();
			continue;
		}

		// Get hostname and IP address of this client
		// A name we only inherited from network_addresses is left out:
		// writing it back would refresh the very timestamp
		// clean_network_table() uses to expire it, so it could never age
		// out. One that is about to be looked up again may be outdated.
		// A DHCP lease name found below still fills this in.
		char hostname[MAXHOSTNAMELEN] = { 0 }, ipaddr[INET6_ADDRSTRLEN], interface[MAXIFACESTRLEN];
		strncpy(ipaddr, getstr(client->ippos), sizeof(ipaddr) - 1);
		ipaddr[sizeof(ipaddr) - 1] = '\0';
		if(!client->flags.nameFromDB && !client->flags.local_name_removed && !client->flags.retry_name)
		{
			strncpy(hostname, getstr(client->namepos), sizeof(hostname) - 1);
			hostname[sizeof(hostname) - 1] = '\0';
		}
		strncpy(interface, getstr(client->ifacepos), sizeof(interface) - 1);
		interface[sizeof(interface) - 1] = '\0';

		// Skip if already handled above (first check against clients_array_size as we might have added
		// more clients to FTL's memory herein (those known only from the database))
		if(client_status[clientID] != CLIENT_NOT_HANDLED)
		{
			log_debug(DEBUG_ARP, "Network table: Client %s known through ARP/neigh cache",
			          ipaddr);
			unlock_shm();
			continue;
		}
		else
			log_debug(DEBUG_ARP, "Network table: %s NOT known through ARP/neigh cache", ipaddr);

		// Snapshot the client fields we need before the loop starts releasing
		// the SHM lock around the blocking DB/file work below. While unlocked
		// the client slot may be recycled (getClient() then returns NULL) or
		// even reused by a different client, so a re-fetched pointer can be
		// NULL or valid-but-wrong. Reading from this snapshot avoids both a
		// NULL dereference and cross-client contamination; the pointer is only
		// re-fetched (and NULL-checked) where we must write back to it.
		const int8_t snap_hwlen = client->hwlen;
		unsigned char snap_hwaddr[6] = { 0 };
		if(snap_hwlen == 6)
			memcpy(snap_hwaddr, client->hwaddr, sizeof(snap_hwaddr));
		const time_t snap_lastQuery = client->lastQuery;
		const time_t snap_firstSeen = client->firstSeen;
		const unsigned int snap_numQueries = client->count;
		const unsigned int snap_numQueriesARP = client->numQueriesARP;

		//
		// Variant 1: Try to find a device with an EDNS(0)-provided hardware address
		//
		int dbID = DB_NODATA;
		if(snap_hwlen == 6)
		{
			snprintf(hwaddr, sizeof(hwaddr), "%02X:%02X:%02X:%02X:%02X:%02X",
			         snap_hwaddr[0], snap_hwaddr[1],
			         snap_hwaddr[2], snap_hwaddr[3],
			         snap_hwaddr[4], snap_hwaddr[5]);
			hwaddr[6*2+5] = '\0';

			unlock_shm();
			dbID = find_device_by_hwaddr(db, hwaddr);
			lock_shm();

			if(dbID >= 0)
				log_debug(DEBUG_ARP, "Network table: Client with MAC %s is network ID %i", hwaddr, dbID);
		}
		else
		{
			//
			// Variant 2: Try to find a device using the same IP address within the last 24 hours
			// Only try this when there is no EDNS(0) MAC address available
			//
			unlock_shm();
			dbID = find_device_by_recent_ip(db, ipaddr);
			lock_shm();

			if(dbID > DB_NODATA)
			{
				log_debug(DEBUG_ARP, "Network table: Client with IP %s has no MAC info but was recently be seen for network ID %i",
				          ipaddr, dbID);
			}
		}

		//
		// Variant 3: Try to find MAC address from DHCP leases file
		// if DHCP server is enabled
		//
		bool dhcp_lease = false, lease_named = false;
		if (snap_hwlen != 6 && dbID == DB_NODATA && config.dhcp.active.v.b)
		{
			log_debug(DEBUG_ARP, "Network table: DHCP server enabled, checking leases for IP %s", ipaddr);
			FILE *fp = fopen(DHCPLEASESFILE, "r");
			if(fp != NULL)
			{
				char *line = NULL;
				size_t line_len = 0;
				ssize_t read;

				while((read = getline(&line, &line_len, fp)) != -1 && !dhcp_lease)
				{
					// Skip empty lines
					if(read == 0)
						continue;
					// DHCPv6 leases (IAID instead of a hardware address)
					// and extra lease info follow the duid line
					if(strncmp(line, "duid", 4) == 0)
						break;

					// Parse line
					unsigned long expires = 0;
					char lease_hwaddr[48] = { 0 };
					char lease_ip[INET6_ADDRSTRLEN] = { 0 };
					char lease_name[65] = { 0 };
					const int ret = sscanf(line, "%lu %47s %45s %64s",
			                       &expires, lease_hwaddr, lease_ip, lease_name);
					// Skip invalid lines and non-Ethernet hardware addresses
					if(ret != 4 || !isMAC(lease_hwaddr))
						continue;

					// Check if this lease matches our client's IP address
					if(strcmp(lease_ip, ipaddr) == 0)
					{
						// Found matching lease, use its MAC address
						strncpy(hwaddr, lease_hwaddr, sizeof(hwaddr) - 1);
						hwaddr[sizeof(hwaddr) - 1] = '\0';

						// Check if lease has a hostname recorded
						if(strcmp(lease_name, "*") != 0) {
							strncpy(hostname, lease_name, sizeof(hostname) -1);
							hostname[sizeof(hostname) -1] = '\0';
							lease_named = true;
						}

						log_debug(DEBUG_ARP, "Network table: Found MAC %s for IP %s in DHCP leases file",
						          hwaddr, ipaddr);

						unlock_shm();
						dbID = find_device_by_hwaddr(db, hwaddr);
						lock_shm();

						if(dbID >= 0)
							log_debug(DEBUG_ARP, "Network table: Client with MAC %s is network ID %i", hwaddr, dbID);
						dhcp_lease = true;
					}
				}
				free(line);
				fclose(fp);
			}
			else
			log_debug(DEBUG_ARP, "Network table: Unable to open dhcp.leases");
		}

		//
		// Variant 4: Try to find a device with mock IP address
		// Only try this when there is no EDNS(0) MAC address available
		// nor a corresponding DHCP lease
		//
		if (snap_hwlen != 6 && dbID < 0 && dhcp_lease == false)
		{
			unlock_shm();
			dbID = find_device_by_mock_hwaddr(db, ipaddr);
			lock_shm();

			if(dbID > DB_NODATA)
			{
				log_debug(DEBUG_ARP, "Network table: Client with IP %s has no MAC info but is known as mock-hwaddr client with network ID %i",
				          ipaddr, dbID);
			}

			// Create mock hardware address in the style of "ip-<IP address>", like "ip-127.0.0.1"
			strcpy(hwaddr, "ip-");
			strncpy(hwaddr+3, ipaddr, sizeof(hwaddr)-4);
			hwaddr[sizeof(hwaddr)-1] = '\0';
		}

		if(dbID == DB_FAILED)
		{
			// SQLite error - release the SHM lock still held here
			unlock_shm();
			break;
		}

		// Device not in database, add new entry
		else if(dbID == DB_NODATA)
		{
			char macVendor[MAXVENDORLEN] = { 0 };
			if(snap_hwlen == 6 || dhcp_lease)
			{
				// Normal client, MAC was likely obtained from EDNS(0) data
				// or from dhcp lease
				unlock_shm();
				getMACVendor(hwaddr, macVendor);
				lock_shm();
			}

			log_debug(DEBUG_ARP, "Network table: Creating new FTL device MAC = %s, IP = %s, hostname = \"%s\", vendor = \"%s\", interface = \"%s\"",
			          hwaddr, ipaddr, hostname, macVendor, interface);

			// Add new device to database (from the snapshot taken above)
			unlock_shm();
			if(!insert_netDB_device(db, hwaddr, snap_firstSeen, snap_lastQuery, snap_numQueries, macVendor, &dbID))
				break;

			lock_shm();

			// Reacquire client pointer and reset the ARP counter only if the
			// slot is still valid (it may have been recycled while unlocked)
			client = getClient(clientID, true);
			if(client != NULL)
				client->numQueriesARP = 0;
		}
		else	// Device already in database
		{
			log_debug(DEBUG_ARP, "Network table: Updating existing FTL device MAC = %s, IP = %s, hostname = \"%s\", interface = \"%s\"",
			          hwaddr, ipaddr, hostname, interface);

			// Update timestamp and query count from the snapshot taken above
			unlock_shm();
			if(!update_netDB_lastQuery(db, dbID, snap_lastQuery))
				break;

			// Update number of queries if applicable
			if(!update_netDB_numQueries(db, dbID, snap_numQueriesARP))
				break;

			lock_shm();
			// Reacquire client pointer and reset the ARP counter only if the
			// slot is still valid (it may have been recycled while unlocked)
			client = getClient(clientID, true);
			if(client != NULL)
				client->numQueriesARP = 0;
		}

		unlock_shm();

		// Break early if we failed to add the new device to the
		// database above, continuing is not possible anymore
		if(dbID < 0)
			break;

		// Add unique IP address / mock-MAC pair to network_addresses table
		// ipaddr is a local copy
		bool moved = false;
		if(!add_netDB_network_address(db, dbID, ipaddr, &moved, linked))
			break;

		// Unlike a lease name, the name in memory is the previous owner's
		if(moved)
		{
			cJSON_AddItemToArray(moved_ips, cJSON_CreateString(ipaddr));
			if(!lease_named)
				hostname[0] = '\0';
		}

		// Update hostname if available
		// hostname is a local copy
		if(!update_netDB_name(db, ipaddr, hostname))
			break;

		// Update interface if available
		// interface is a local copy
		if(!update_netDB_interface(db, dbID, interface))
			break;

		// Add to number of processed ARP cache entries
		(*additional_entries)++;
	}

	// Check for possible error in loop
	if(rc != SQLITE_OK)
	{
		const char *text;
		if( rc == SQLITE_BUSY )
			text = "WARNING";
		else
			text = "ERROR";

		log_err("%s: Storing devices in network table failed: %s", text, sqlite3_errstr(rc));
		checkFTLDBrc(rc);
		return false;
	}

	return true;
}

static bool add_local_interfaces_to_network_table(sqlite3 *db, time_t now, unsigned int *additional_entries)
{
	// Return early if database is known to be broken
	if(FTLDBerror())
		return false;

	log_debug(DEBUG_ARP, "Network table: Adding local interfaces to network table");
	cJSON *links = cJSON_CreateArray();
	if(!nllinks(links, false))
	{
		log_err("Failed to get links, cannot update network table");
		cJSON_Delete(links);
		return false;
	}
	log_debug(DEBUG_ARP, "Network table: Successfully read links with %i entries",
	          cJSON_GetArraySize(links));

	// Attach the IP addresses to their links
	if(!nladdrs(links, false))
	{
		log_err("Failed to get addresses, cannot update network table");
		cJSON_Delete(links);
		return false;
	}

	// Parse link information
	cJSON *link = NULL;
	cJSON_ArrayForEach(link, links)
	{
		// Skip if entry is invalid
		if(link == NULL)
			continue;

		char *iface = cJSON_GetStringValue(cJSON_GetObjectItem(link, "name"));
		char *hwaddr = cJSON_GetStringValue(cJSON_GetObjectItem(link, "address"));

		// Do not try to read IP addresses when the information above is incomplete
		if(iface == NULL || strlen(iface) == 0 ||
		   hwaddr == NULL || strlen(hwaddr) == 0)
			continue;

		cJSON *addr = NULL;
		cJSON_ArrayForEach(addr, cJSON_GetObjectItem(link, "addresses"))
		{
			// Skip if entry is invalid
			if(addr == NULL)
				continue;

			const char *ipaddr = nladdr_local(addr);
			if(ipaddr == NULL || strlen(ipaddr) == 0)
				continue;

			log_debug(DEBUG_ARP, "Network table: read interface details for interface %s (%s) with address %s",
			          iface, hwaddr, ipaddr);

			// Try to find the device we parsed above
			int dbID = find_device_by_hwaddr(db, hwaddr);
			if(dbID >= 0)
			{
				log_debug(DEBUG_ARP, "Network table (ip a): Client with MAC %s was recently be seen for network ID %i",
				          hwaddr, dbID);
			}

			// Break on SQLite error
			if(dbID == DB_FAILED)
			{
				// SQLite error
				break;
			}

			// Get vendor
			char macVendor[MAXVENDORLEN] = { 0 };
			getMACVendor(hwaddr, macVendor);

			// Device not in database, add new entry
			if(dbID == DB_NODATA)
			{

				log_debug(DEBUG_ARP, "Network table: Creating new ip a device MAC = %s, IP = %s, vendor = \"%s\", interface = \"%s\"",
				          hwaddr, ipaddr, macVendor, iface);

				// Try to import query data from a possibly previously existing mock-device
				int mockID = find_device_by_mock_hwaddr(db, ipaddr);
				time_t firstSeen = now, lastQuery = 0;
				int numQueries = 0;
				if(mockID >= 0)
				{
					lastQuery = db_query_int_int(db, "SELECT lastQuery from network where id = ?1", mockID);
					firstSeen = db_query_int_int(db, "SELECT firstSeen from network where id = ?1", mockID);
					numQueries = db_query_int_int(db, "SELECT numQueries from network where id = ?1", mockID);
				}

				// Add new device to database
				if(!insert_netDB_device(db, hwaddr, firstSeen, lastQuery, numQueries, macVendor, &dbID))
					break;
			}
			else
			{
				// Device already in database
				log_debug(DEBUG_ARP, "Network table: Updating existing ip a device MAC = %s, IP = %s, interface = \"%s\"",
				          hwaddr, ipaddr, iface);
			}

			// Add unique IP address / mock-MAC pair to network_addresses table
			if(!add_netDB_network_address(db, dbID, ipaddr, NULL, NULL))
				break;

			// Update interface if available
			if(!update_netDB_interface(db, dbID, iface))
				break;

			// Add to number of processed ARP cache entries
			(*additional_entries)++;
		}
	}

	// Free allocated memory
	cJSON_Delete(links);

	return true;
}

/**
 * @brief Cleans the network table in the database by removing outdated entries.
 *
 * This function performs two main tasks:
 * 1. Deletes IP addresses that have not been seen for more than a specified time.
 * 2. Sets the name field to NULL for entries where the name was last updated before a specified time.
 *
 * The time limit for these operations is determined by the configuration setting
 * `config.database.network.expire.v.ui`. If this setting is zero, the function
 * will not perform any cleaning and will return true immediately.
 *
 * @param db A pointer to the SQLite database connection.
 * @return true if the cleaning operations were successful or if cleaning is disabled.
 * @return false if any of the cleaning operations failed.
 */
static bool clean_network_table(sqlite3 *db)
{
	// Do not clean if disabled
	if(config.database.network.expire.v.ui == 0)
		return true;

	log_debug(DEBUG_ARP, "Cleaning network table");

	// Remove all but the most recent IP addresses not seen for more than a certain time
	const int64_t limit = (int64_t)time(NULL) - (int64_t)86400 * config.database.network.expire.v.ui;
	// Nothing is older than the epoch
	if(limit <= 0)
		return true;
	int rc = dbquery(db, "DELETE FROM network_addresses "
	                     "WHERE lastSeen < %"PRId64";", limit);
	if(rc != SQLITE_OK)
		return false;

	rc = dbquery(db, "UPDATE network_addresses SET name = NULL "
	                 "WHERE nameUpdated < %"PRId64";", limit);

	return rc == SQLITE_OK;
}

/**
 * @brief Removes devices whose hardware address is a DHCPv6 IAID ("1",
 * "T1") or the bare hardware type of an IPv4 lease without hardware address
 * ("01-"). Neither identifies a device, so such a row holds unrelated
 * clients. Their clients are added again like any other client.
 *
 * @param db A pointer to the SQLite database connection.
 * @return true on success, false if a query failed.
 */
static bool remove_lease_pseudo_devices(sqlite3 *db)
{
#define LEASE_PSEUDO_HWADDR "(((hwaddr GLOB '[0-9]*' OR hwaddr GLOB 'T[0-9]*') " \
                              "AND substr(hwaddr, 2) NOT GLOB '*[^0-9]*') " \
                             "OR hwaddr GLOB '[0-9a-fA-F][0-9a-fA-F]-')"
	int rc = dbquery(db, "DELETE FROM network_addresses WHERE network_id IN "
	                     "(SELECT id FROM network WHERE "LEASE_PSEUDO_HWADDR");");
	if(rc != SQLITE_OK)
		return false;

	rc = dbquery(db, "DELETE FROM network WHERE "LEASE_PSEUDO_HWADDR";");
#undef LEASE_PSEUDO_HWADDR

	return rc == SQLITE_OK;
}

/**
 * @brief Flushes the network table by removing all IP addresses and devices.
 *
 * This function opens the database, deletes all entries from the
 * `network_addresses` and `network` tables, and then closes the database.
 * The host names FTL holds in shared memory are kept, but not written
 * back, until the resolver confirms or drops them.
 *
 * @return true if the operation was successful, false otherwise.
 */
bool flush_network_table(void)
{
	sqlite3 *db = dbopen(false, false);
	if(db == NULL)
		return false;

	// The addresses, devices and decision to refresh client names must
	// agree even if the second deletion or the commit fails.
	if(dbquery(db, "BEGIN IMMEDIATE;"
	               "DELETE FROM network_addresses;"
	               "DELETE FROM network;"
	               "COMMIT;") != SQLITE_OK)
	{
		if(!sqlite3_get_autocommit(db))
			dbquery(db, "ROLLBACK;");
		dbclose(&db);
		return false;
	}

	// Close database
	dbclose(&db);

	// The host names we hold in shared memory survive the two DELETEs
	// above. They stay until the resolver confirms or drops them, but
	// are not mirrored back into the emptied table meanwhile
	lock_shm();
	network_flushed = time(NULL);
	for(unsigned int clientID = 0; clientID < counters->clients; clientID++)
	{
		clientsData *client = getClient(clientID, true);
		// An alias-client's name comes from the aliasclient table, which
		// the flush leaves alone, and the resolver never restores it
		if(client == NULL || client->flags.aliasclient)
			continue;

		client->flags.nameFromDB = true;
		client->flags.new = true;
		client->flags.retry_name = false;
		client->flags.name_invalidated = true;
	}
	unlock_shm();

	// Re-learn the names now rather than at the next hourly pass
	set_event(RESOLVE_NEW_HOSTNAMES);

	return true;
}

// Time of the last flush, 0 if there was none. Call with the SHM lock held
time_t __attribute__((pure)) network_flushed_at(void)
{
	return network_flushed;
}

// The loopback interface has an all-zero hardware address, also for the
// machine's own addresses on other interfaces
static bool __attribute__((pure)) usable_hwaddr(const char *hwaddr)
{
	return hwaddr != NULL && strlen(hwaddr) == 17 && strcmp(hwaddr, "00:00:00:00:00:00") != 0;
}

static bool neighbor_confirmed(const cJSON *entry)
{
	const cJSON *state = cJSON_GetObjectItem(entry, "state");
	return cJSON_IsNumber(state) &&
	       (state->valueint & (NUD_REACHABLE | NUD_DELAY | NUD_PROBE | NUD_PERMANENT)) != 0;
}

// The kernel lists an address once per interface, possibly with different
// hardware addresses. Is there a better entry than this one? A confirmed entry
// is preferred, then the current owner of the address, then the first entry
static bool neighbor_superseded(sqlite3 *db, const cJSON *neighbors, const cJSON *entry,
                                const char *ip, const char *hwaddr)
{
	const bool confirmed = neighbor_confirmed(entry);
	bool before = true;
	const cJSON *other = NULL;
	cJSON_ArrayForEach(other, neighbors)
	{
		if(other == entry)
		{
			before = false;
			continue;
		}

		const char *other_ip = cJSON_GetStringValue(cJSON_GetObjectItem(other, "ip"));
		if(other_ip == NULL || strcmp(other_ip, ip) != 0)
			continue;
		const char *other_hwaddr = cJSON_GetStringValue(cJSON_GetObjectItem(other, "mac"));
		if(!usable_hwaddr(other_hwaddr) || strcasecmp(other_hwaddr, hwaddr) == 0)
			continue;

		if(neighbor_confirmed(other) != confirmed)
		{
			if(!confirmed)
				return true;
			continue;
		}

		char owner[MAXMACLEN] = { 0 };
		getMACfromIP(db, owner, ip);
		if(strcasecmp(owner, other_hwaddr) == 0 ||
		   (before && strcasecmp(owner, hwaddr) != 0))
			return true;
	}

	return false;
}

// Parse kernel's neighbor cache
void parse_neighbor_cache(sqlite3 *db)
{
	// Prepare buffers
	int rc = SQLITE_OK;
	unsigned int entries = 0u, additional_entries = 0u;
	const time_t now = time(NULL);

	log_debug(DEBUG_ARP, "Parsing kernel's neighbor cache");

	// Start ARP timer
	if(config.debug.arp.v.b)
		timer_start(ARP_TIMER);

	// Start transaction to speed up database queries, to avoid that the
	// database is locked by other processes and to allow for a rollback in
	// case of an error
	if(dbquery(db, "BEGIN") != SQLITE_OK)
	{
		// dbquery() above already logs the reason for why the query failed
		log_warn("Starting first transaction failed during ARP parsing");
		return;
	}

	// Delete old entries from network table
	if(!clean_network_table(db))
	{
		dbquery(db, "ROLLBACK");
		return;
	}

	// Delete devices that were created from DHCP lease identifiers
	if(!remove_lease_pseudo_devices(db))
	{
		dbquery(db, "ROLLBACK");
		return;
	}

	// Initialize array of status for individual clients used to
	// remember the status of a client already seen in the neigh cache
	lock_shm();
	const int clients = counters->clients;
	unlock_shm();
	enum arp_status *client_status = calloc(clients, sizeof(enum arp_status));
	if(client_status == NULL)
	{
		log_err("parse_neighbor_cache(): Failed to allocate client_status array (%d entries)", clients);
		dbquery(db, "ROLLBACK");
		return;
	}
	for(int i = 0; i < clients; i++)
		client_status[i] = CLIENT_NOT_HANDLED;

	// Did a known client get an alias-client?
	bool linked = false;

	// Names of addresses that changed hands are rechecked only after the
	// commit, so the resolver cannot read the old rows
	cJSON *moved_ips = cJSON_CreateArray();
	if(moved_ips == NULL)
	{
		free(client_status);
		dbquery(db, "ROLLBACK");
		return;
	}

	// Try to access the kernel's neighbor cache
	if(config.database.network.parseARPcache.v.b)
	{
		// Parse ARP cache and add new entries to network table
		log_debug(DEBUG_ARP, "Network table: Calling Netlink to get ARP cache entries");
		cJSON *json = cJSON_CreateArray();
		if(!nlneigh(json))
		{
			log_err("Failed to read ARP cache, cannot update network table");
			cJSON_Delete(json);
			free(client_status);
			cJSON_Delete(moved_ips);
			dbquery(db, "ROLLBACK");
			return;
		}
		log_debug(DEBUG_ARP, "Network table: Successfully read ARP cache with %i entries",
		          cJSON_GetArraySize(json));

		// Read ARP cache line by line
		cJSON *entry = NULL;
		cJSON_ArrayForEach(entry, json)
		{
			// Skip if entry is invalid
			if(entry == NULL)
				continue;

			// Check thread cancellation
			if(killed)
				break;

			if(config.debug.arp.v.b)
			{
				// Get line from JSON object
				char *line = cJSON_Print(entry);
				if(line == NULL)
				{
					log_err("Failed to print ARP cache entry");
					continue;
				}

				log_debug(DEBUG_ARP, "Network table: Parsing ARP cache line: %s", line);
				free(line);
			}

			// Extract IP address, interface, and hardware address from JSON object
			char *ip = NULL, *iface = NULL, *hwaddr = NULL;
			if((ip = cJSON_GetStringValue(cJSON_GetObjectItem(entry, "ip"))) == NULL ||
			   (iface = cJSON_GetStringValue(cJSON_GetObjectItem(entry, "iface"))) == NULL ||
			   (hwaddr = cJSON_GetStringValue(cJSON_GetObjectItem(entry, "mac"))) == NULL)
			{
				log_err("Failed to extract ARP cache entry data");
				continue;
			}

			// Check if we want to process the line we just read
			if(!usable_hwaddr(hwaddr) ||	// MAC address must be 17 characters long and not zero
			   ip[0] == '\0' ||		// IP address must not be empty
			   iface[0] == '\0')		// Interface must not be empty
			{
				log_debug(DEBUG_ARP, "Network table: Skipping incomplete ARP cache entry: %s",
				          hwaddr[0] == '\0' ? "no MAC address" : "incomplete");
				if(hwaddr[0] == '\0')
				{
					// This line is incomplete, remember this to skip
					// mock-device creation after ARP processing
					// both false = do not create a new record if the client
					//              is unknown (only DNS requesting clients
					//              do this), the now value is ignored
					lock_shm();
					int clientID = findClientID(ip, false, false, 0.0, false);
					unlock_shm();
					if(clientID >= 0 && clientID < clients)
						client_status[clientID] = CLIENT_ARP_INCOMPLETE;
				}

				// Skip to the next row in the neigh cache rather when
				// marking as incomplete client
				continue;
			}

			if(neighbor_superseded(db, json, entry, ip, hwaddr))
			{
				log_debug(DEBUG_ARP, "Network table: Skipping %s on %s, there is a better entry for %s",
				          hwaddr, iface, ip);
				continue;
			}

			// Get ID of this device in our network database. If it cannot be
			// found, then this is a new device. We only use the hardware address
			// to uniquely identify clients and only use the first returned ID.
			//
			// Same MAC, two IPs: Non-deterministic (sequential) DHCP server, we
			// update the IP address to the last seen one.
			//
			// We can run this SELECT inside the currently active transaction as
			// only the changed to the database are collected for latter
			// commitment. Read-only access such as this SELECT command will be
			// executed immediately on the database.
			int dbID = find_device_by_hwaddr(db, hwaddr);

			if(dbID == DB_FAILED)
			{
				// Get SQLite error code and return early from loop
				rc = sqlite3_errcode(db);
				break;
			}

			// If we reach this point, we can check if this client
			// is known to pihole-FTL
			// both false = do not create a new record if the client
			//              is unknown (only DNS requesting clients
			//              do this), the now value is ignored
			lock_shm();
			const int clientID = findClientID(ip, false, false, 0.0, false);

			// Set default values for a new device, may be updated
			// below if the client is known to pihole-FTL
			char hostname[MAXHOSTNAMELEN] = { 0 };
			bool client_valid = false;
			time_t lastQuery = 0;
			time_t firstSeen = now;
			unsigned int numQueries = 0, totalQueries = 0;

			// This client is known (by its IP address) to pihole-FTL if
			// findClientID() returned a non-negative index
			if(clientID >= 0 && clientID < clients)
			{
				clientsData *client = getClient(clientID, true);
				if(!client)
				{
					unlock_shm();
					continue;
				}

				// Client is known to Pi-hole, update properties
				// with their real values
				client_valid = true;
				// See above: an inherited name is not written back
				if(!client->flags.nameFromDB && !client->flags.local_name_removed && !client->flags.retry_name)
				{
					strncpy(hostname, getstr(client->namepos), sizeof(hostname) - 1);
					hostname[sizeof(hostname) - 1] = '\0';
				}
				firstSeen = client->firstSeen;
				lastQuery = client->lastQuery;
				numQueries = client->numQueriesARP;
				totalQueries = client->count;
				client_status[clientID] = CLIENT_ARP_COMPLETE;

				// If the MAC the kernel reports for this IP
				// just appeared or changed since we last
				// resolved this client's group membership, the
				// client may be stuck in the wrong (often
				// default) group. FTL keys clients by IP, so an
				// external DHCP server handing the same device a
				// new IP creates a fresh client whose MAC is
				// only learned here - after the client's first
				// query already resolved it (to the default
				// group). Nothing would otherwise re-trigger
				// MAC-based group resolution (#2912).
				//
				// Detect that case by comparing the freshly
				// learned MAC against the one stored on the
				// client. If it differs, adopt the new MAC (so
				// get_client_groupids() matches it from the
				// in-memory ARP cache even before the
				// network_addresses table catches up) and clear
				// found_group so the client's next query
				// re-resolves its groups and picks up any
				// MAC-based group.
				unsigned char newhw[6] = { 0 };
				if(sscanf(hwaddr, "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx",
				          &newhw[0], &newhw[1], &newhw[2],
				          &newhw[3], &newhw[4], &newhw[5]) == 6 &&
				   (client->hwlen != 6 ||
				    memcmp(client->hwaddr, newhw, sizeof(newhw)) != 0))
				{
					log_debug(DEBUG_CLIENTS, "Network table: MAC behind %s changed to %s, re-resolving client groups",
					          ip, hwaddr);

					memcpy(client->hwaddr, newhw, sizeof(newhw));
					client->hwlen = sizeof(newhw);

					// Clearing found_group makes the next query
					// for this client re-resolve its groups via
					// get_client_groupids() (lazy re-resolution).
					client->flags.found_group = false;
				}
			}
			// else
			// {
				// Client is not known to Pi-hole, create a
				// mock-device with the default values set above
				// and an empty hostname
			// }
			unlock_shm();

			// Device not in database, add new entry
			if(client_valid && dbID == DB_NODATA)
			{
				// Try to obtain vendor from MAC database
				char macVendor[MAXVENDORLEN] = { 0 };
				getMACVendor(hwaddr, macVendor);

				// Check if we recently added a mock-device with the same IP address
				// and the ARP entry just came a bit delayed (reported by at least one user)
				dbID = find_recent_device_by_mock_hwaddr(db, ip);

				// Exception for the case where the device is
				// not yet in the database: Use total count of
				// queries as the number of queries for the new
				// device instead of the special ARP cache
				// counter to add also the number of queries in
				// the DNS history imported from the long-term
				// database
				numQueries = totalQueries;

				if(dbID == DB_NODATA)
				{
					// Device not known AND no recent mock-device found ---> create new device record
					log_debug(DEBUG_ARP, "Network table: Creating new ARP device MAC = %s, IP = %s, hostname = \"%s\", vendor = \"%s\"",
					          hwaddr, ip, hostname, macVendor);

					// Create new record (INSERT)
					if(!insert_netDB_device(db, hwaddr, firstSeen, lastQuery, numQueries, macVendor, &dbID))
						break;

					lock_shm();
					clientsData *client = getClient(clientID, true);
					if(client != NULL)
					{
						// Reset client ARP counter (we stored the entry in the database)
						client->numQueriesARP = 0;
					}
					unlock_shm();
				}
				else
				{
					// Device is ALREADY KNOWN ---> convert mock-device to a "real" one
					log_debug(DEBUG_ARP, "Network table: Un-mocking ARP device MAC = %s, IP = %s, hostname = \"%s\", vendor = \"%s\"",
					          hwaddr, ip, hostname, macVendor);

					// Update/replace important device properties
					if(!unmock_netDB_device(db, hwaddr, macVendor, dbID))
						break;

					// Keep the mock entry's name until the next regular
					// refresh of its name, count and last query timestamp.
					hostname[0] = '\0';
				}
			}
			// Device in database AND client known to Pi-hole
			else if(client_valid)
			{
				log_debug(DEBUG_ARP, "Network table: Updating existing ARP device MAC = %s, IP = %s, hostname = \"%s\"",
				          hwaddr, ip, hostname);

				// Update timestamp of last query if applicable
				if(!update_netDB_lastQuery(db, dbID, lastQuery))
					break;

				// Update number of queries if applicable
				if(!update_netDB_numQueries(db, dbID, numQueries))
					break;

				lock_shm();
				// Acquire client pointer
				clientsData *client = getClient(clientID, true);
				if(client != NULL)
				{
					// Reset client ARP counter (we stored the entry in the database)
					client->numQueriesARP = 0;
				}
				unlock_shm();
			}
			// else: Device in database but not known to Pi-hole

			// Store interface if available
			if(dbID > DB_NODATA && !update_netDB_interface(db, dbID, iface))
				break;

			// Add unique IP address / mock-MAC pair to network_addresses table
			bool moved = false;
			if(dbID > DB_NODATA && !add_netDB_network_address(db, dbID, ip, &moved,
			                                                   client_valid ? &linked : NULL))
				break;

			// A new address must exist before its name can be updated.
			// When an address changes hands, the name in memory still
			// belongs to its previous owner. Wait for a fresh lookup.
			if(moved)
				cJSON_AddItemToArray(moved_ips, cJSON_CreateString(ip));
			else if(hostname[0] != '\0' && !update_netDB_name(db, ip, hostname))
				break;

			// Count number of processed ARP cache entries
			entries++;
		}

		// Free allocated JSON array
		cJSON_Delete(json);

		log_debug(DEBUG_ARP, "Network table: Finished parsing ARP cache with %u entries", entries);

		if(rc != SQLITE_OK)
		{
			log_err("Database error in ARP cache processing loop");
			free(client_status);
			cJSON_Delete(moved_ips);
			dbquery(db, "ROLLBACK");
			return;
		}
	}

	// Check thread cancellation
	if(killed)
	{
		free(client_status);
		cJSON_Delete(moved_ips);
		dbquery(db, "ROLLBACK");
		return;
	}

	// Loop over all clients known to FTL and ensure we add them all to the
	// database
	if(!add_FTL_clients_to_network_table(db, client_status, clients, now, &additional_entries, moved_ips, &linked))
	{
		free(client_status);
		cJSON_Delete(moved_ips);
		dbquery(db, "ROLLBACK");
		return;
	}

	free(client_status);
	client_status = NULL;

	// Check thread cancellation
	if(killed)
	{
		cJSON_Delete(moved_ips);
		dbquery(db, "ROLLBACK");
		return;
	}

	// Finally, loop over the available interfaces to ensure we list the
	// IP addresses correctly (local addresses are NOT contained in the
	// ARP/neighbor cache).
	if(!add_local_interfaces_to_network_table(db, now, &additional_entries))
	{
		cJSON_Delete(moved_ips);
		dbquery(db, "ROLLBACK");
		return;
	}

	// Check thread cancellation
	if(killed)
	{
		cJSON_Delete(moved_ips);
		dbquery(db, "ROLLBACK");
		return;
	}

	// Ensure mock-devices which are not assigned to any addresses any more
	// (they have been converted to "real" devices), are removed at this point
	log_debug(DEBUG_ARP, "Network table: Cleaning up mock-devices");
	rc = dbquery(db, "DELETE FROM network WHERE id NOT IN "
	                                           "(SELECT network_id from network_addresses) "
	                                           "AND hwaddr LIKE 'ip-%%';");
	if(rc != SQLITE_OK)
	{
		log_err("Database error in mock-device cleaning statement");
		checkFTLDBrc(rc);
		cJSON_Delete(moved_ips);
		dbquery(db, "ROLLBACK");
		return;
	}

	// Actually update the database
	log_debug(DEBUG_ARP, "Network table: Committing changes to database");
	if((rc = dbquery(db, "END")) != SQLITE_OK)
	{
		if( rc == SQLITE_BUSY )
			log_warn("Storing devices in network table failed: %s", sqlite3_errstr(rc));
		else
			log_err("Storing devices in network table failed: %s", sqlite3_errstr(rc));

		checkFTLDBrc(rc);
		cJSON_Delete(moved_ips);
		dbquery(db, "ROLLBACK");
		return;
	}

	cJSON *moved_ip = NULL;
	cJSON_ArrayForEach(moved_ip, moved_ips)
		recheck_client_name(cJSON_GetStringValue(moved_ip));
	cJSON_Delete(moved_ips);

	if(linked)
		set_event(REIMPORT_ALIASCLIENTS);

	// Debug logging
	log_debug(DEBUG_ARP, "ARP table processing (%u entries from ARP, %u from FTL's cache) took %.1f ms",
	          entries, additional_entries, timer_elapsed_msec(ARP_TIMER));
}

// Loop over all entries in network table and unify entries by their hwaddr
// If we find duplicates, we keep the most recent entry, while
// - we replace the first-seen date by the earliest across all rows
// - we sum up the number of queries of all clients with the same hwaddr
bool unify_hwaddr(sqlite3 *db)
{
	// Return early if database is known to be broken
	if(FTLDBerror())
		return false;

	// We request sets of (id,hwaddr). They are GROUPed BY hwaddr to make
	// the set unique in hwaddr.
	// The grouping is constrained by the HAVING clause which is
	// evaluated once across all rows of a group to ensure the returned
	// set represents the most recent entry for a given hwaddr
	// Get only duplicated hwaddrs here (HAVING cnt > 1).
	const char querystr[] = "SELECT id,hwaddr,COUNT(*) cnt "
	                        "FROM network "
	                        "GROUP BY hwaddr "
	                        "HAVING MAX(lastQuery) "
	                        "AND cnt > 1;";

	// Start transaction
	SQL_bool(db, "BEGIN");

	// Perform SQL query
	bool success = false;
	sqlite3_stmt *stmt = NULL;
	int rc = sqlite3_prepare_v2(db, querystr, -1, &stmt, NULL);
	if(rc != SQLITE_OK)
	{
		log_err("unify_hwaddr(\"%s\") - SQL error prepare: %s", querystr, sqlite3_errstr(rc));
		checkFTLDBrc(rc);
		return false;
	}

	// Loop until no further (id,hwaddr) sets are available
	while((rc = sqlite3_step(stmt)) != SQLITE_DONE)
	{
		// Check if we ran into an error
		if(rc != SQLITE_ROW)
		{
			log_err("unify_hwaddr(\"%s\") - SQL error step: %s", querystr, sqlite3_errstr(rc));
			goto unify_hwaddr_end;
		}

		// Obtain id and hwaddr of the most recent entry for this particular client
		const int id = sqlite3_column_int(stmt, 0);
		const char *hwaddr = (char*)sqlite3_column_text(stmt, 1);

		// Update firstSeen with lowest value across all rows with the same hwaddr
		dbquery(db, "UPDATE network "\
		            "SET firstSeen = (SELECT MIN(firstSeen) FROM network WHERE hwaddr = \'%s\' COLLATE NOCASE) "\
		            "WHERE id = %i;", hwaddr, id);

		// Update numQueries with sum of all rows with the same hwaddr
		dbquery(db, "UPDATE network "\
		            "SET numQueries = (SELECT SUM(numQueries) FROM network WHERE hwaddr = \'%s\' COLLATE NOCASE) "\
		            "WHERE id = %i;", hwaddr, id);

		// Remove all other lines with the same hwaddr but a different id
		dbquery(db, "DELETE FROM network "\
		            "WHERE hwaddr = \'%s\' COLLATE NOCASE "\
		            "AND id != %i;", hwaddr, id);

		// Reset statement only after all queries using hwaddr have
		// executed as sqlite3_column_text() pointers are invalidated by
		// sqlite3_reset().
		sqlite3_reset(stmt);
	}

	// Update database version to 4
	if(!db_set_FTL_property(db, DB_VERSION, 4))
		goto unify_hwaddr_end;

	success = true;

unify_hwaddr_end:

	if(!success)
		checkFTLDBrc(rc);

	// Finalize statement
	if(stmt != NULL)
		sqlite3_finalize(stmt);

	// End transaction
	SQL_bool(db, "END");

	return success;
}

/**
 * @brief Retrieves the vendor name associated with a given MAC address.
 *
 * This function queries a local SQLite database to find the vendor name
 * corresponding to the provided MAC address. It handles special cases such as
 * loopback interfaces and invalid MAC addresses.
 *
 * @param hwaddr The MAC address to look up, in the format "XX:XX:XX:XX:XX:XX".
 * @return A dynamically allocated string containing the vendor name. The caller
 *         is responsible for freeing this string. If the vendor name is not found
 *         or an error occurs, an empty string is returned.
 *
 * Special cases:
 * - If the MAC address is "00:00:00:00:00:00", the function returns "virtual interface".
 * - If the MAC address is invalid (not 17 characters long or contains "ip-"), an empty string is returned.
 */
static bool getMACVendor(const char *hwaddr, char vendor[MAXVENDORLEN])
{
	// Special handling for the loopback interface
	if(strcmp(hwaddr, "00:00:00:00:00:00") == 0)
	{
		strncpy(vendor, "virtual interface", MAXVENDORLEN);
		return true;
	}

	log_debug(DEBUG_ARP, "getMACVendor(\"%s\")", hwaddr);

	struct stat st;
	if(stat(config.files.macvendor.v.s, &st) != 0)
	{
		// File does not exist
		log_debug(DEBUG_ARP, "getMACVendor(\"%s\"): %s does not exist", hwaddr, config.files.macvendor.v.s);
		return false;
	}
	else if(strlen(hwaddr) != 17 || strstr(hwaddr, "ip-") != NULL)
	{
		// MAC address is incomplete or mock address (for distant clients)
		log_debug(DEBUG_ARP, "getMACVendor(\"%s\"): MAC invalid (length %zu)", hwaddr, strlen(hwaddr));
		return false;
	}

	bool success = false;
	sqlite3 *macvendor_db = NULL;
	int rc = sqlite3_open_v2(config.files.macvendor.v.s, &macvendor_db,
	                         SQLITE_OPEN_READONLY | SQLITE_OPEN_NOMUTEX, NULL);
	if(rc != SQLITE_OK)
	{
		log_err("getMACVendor(\"%s\") - SQL error: %s", hwaddr, sqlite3_errstr(rc));
		dbclose_handle(macvendor_db);
		return false;
	}

	// Match the most specific IEEE assignment, not just the 24-bit OUI. Many
	// OUIs are sub-divided into smaller MA-M (/28) and MA-S / IAB (/36) blocks,
	// which the macvendor table stores in Wireshark manuf form (e.g.
	// "34:E1:D1:80/28", "00:1B:C5:00:00/36"); the 24-bit prefix of such a block
	// resolves only to "IEEE Registration Authority" (or to no row at all).
	// hwaddr is a 17-char colon MAC (guaranteed by the length check above), so
	// we reconstruct the candidate /24, /28 and /36 keys from it and let the
	// longest match win - additive, requiring no change to the database itself.
	const char querystr[] =
		"SELECT vendor FROM macvendor WHERE mac IN ("
		"substr(upper(?1),1,8),"                                   /* /24: 34:E1:D1        */
		"substr(upper(?1),1,9)||substr(upper(?1),10,1)||'0/28',"   /* /28: 34:E1:D1:80/28  */
		"substr(upper(?1),1,12)||substr(upper(?1),13,1)||'0/36'"   /* /36: 00:1B:C5:00:00/36 */
		") ORDER BY length(mac) DESC LIMIT 1;";

	sqlite3_stmt *stmt = NULL;
	rc = sqlite3_prepare_v2(macvendor_db, querystr, -1, &stmt, NULL);
	if(rc != SQLITE_OK)
	{
		log_err("getMACVendor(\"%s\") - SQL error prepare \"%s\": %s", hwaddr, querystr, sqlite3_errstr(rc));
		goto getMACVendor_end;
	}

	// Bind the full MAC; the candidate prefixes are derived in SQL above
	if((rc = sqlite3_bind_text(stmt, 1, hwaddr, -1, SQLITE_STATIC)) != SQLITE_OK)
	{
		log_err("getMACVendor(\"%s\"): Failed to bind hwaddr: %s",
		        hwaddr, sqlite3_errstr(rc));
		goto getMACVendor_end;
	}

	rc = sqlite3_step(stmt);
	if(rc == SQLITE_ROW)
	{
		strncpy(vendor, (char*)sqlite3_column_text(stmt, 0), MAXVENDORLEN);
		vendor[MAXVENDORLEN - 1] = '\0';
	}

	if(rc != SQLITE_DONE && rc != SQLITE_ROW)
	{
		// Error
		log_err("getMACVendor(\"%s\") - SQL error step: %s", hwaddr, sqlite3_errstr(rc));
	}
	else
		success = true;

getMACVendor_end:

	// No checkFTLDBrc() here: this is macvendor.db, a broken one says
	// nothing about the FTL database and must not take it out of service

	// Finalize statement and close database
	if(stmt != NULL)
		sqlite3_finalize(stmt);
	dbclose_handle(macvendor_db);

	log_debug(DEBUG_ARP, "MAC Vendor lookup for %s returned \"%s\"", hwaddr, vendor);

	return success;
}

/**
 * @brief Updates the MAC vendor records in the database
 *
 * @param db A pointer to the SQLite database.
 */
bool updateMACVendorRecords(sqlite3 *db)
{
	// Return early if database is known to be broken
	if(FTLDBerror())
		return false;

	log_debug(DEBUG_DATABASE, "Updating MAC vendor records");

	struct stat st;
	if(stat(config.files.macvendor.v.s, &st) != 0)
	{
		// File does not exist
		log_debug(DEBUG_ARP, "updateMACVendorRecords(): \"%s\" does not exist", config.files.macvendor.v.s);
		return false;
	}

	bool success = false;
	sqlite3_stmt *stmt = NULL, *stmt2 = NULL;
	const char *selectstr = "SELECT id,hwaddr FROM network;";
	int rc = sqlite3_prepare_v2(db, selectstr, -1, &stmt, NULL);
	if(rc != SQLITE_OK)
	{
		log_err("updateMACVendorRecords() - SQL error prepare \"%s\": %s", selectstr, sqlite3_errstr(rc));
		goto updateMACVendorRecords_end;
	}

	while((rc = sqlite3_step(stmt)) == SQLITE_ROW)
	{
		const int id = sqlite3_column_int(stmt, 0);

		// Get vendor for MAC, keep the stored one if the lookup failed
		char vendor[MAXVENDORLEN] = { 0 };
		if(!getMACVendor((char*)sqlite3_column_text(stmt, 1), vendor))
			continue;

		// Prepare statement
		const char *updatestr = "UPDATE network SET macVendor = ?1 WHERE id = ?2";
		rc = sqlite3_prepare_v2(db, updatestr, -1, &stmt2, NULL);
		if(rc != SQLITE_OK)
		{
			log_err("updateMACVendorRecords() - SQL error prepare \"%s\": %s", updatestr, sqlite3_errstr(rc));
			goto updateMACVendorRecords_end;
		}

		// Bind vendor to prepared statement
		if((rc = sqlite3_bind_text(stmt2, 1, vendor, -1, SQLITE_STATIC)) != SQLITE_OK)
		{
			log_err("updateMACVendorRecords() - Failed to bind vendor: %s", sqlite3_errstr(rc));
			goto updateMACVendorRecords_end;
		}

		// Bind id to prepared statement
		if((rc = sqlite3_bind_int(stmt2, 2, id)) != SQLITE_OK)
		{
			log_err("updateMACVendorRecords() - Failed to bind id: %s", sqlite3_errstr(rc));
			goto updateMACVendorRecords_end;
		}

		// Execute statement
		rc = sqlite3_step(stmt2);
		if(rc != SQLITE_DONE)
			goto updateMACVendorRecords_end;

		// Finalize statement2 for next iteration
		sqlite3_finalize(stmt2);
		stmt2 = NULL;

	}
	if(rc != SQLITE_DONE)
	{
		// Error
		log_err("updateMACVendorRecords() - SQL error step: %s", sqlite3_errstr(rc));
		goto updateMACVendorRecords_end;
	}

	success = true;

updateMACVendorRecords_end:
	if(!success)
		checkFTLDBrc(rc);

	// Finalize statement2
	if(stmt != NULL)
		sqlite3_finalize(stmt);
	if(stmt2 != NULL)
	sqlite3_finalize(stmt2);

	return success;
}

// Get hardware address of device identified by IP address
bool getMACfromIP(sqlite3 *db, char hwaddr[MAXMACLEN], const char *ipaddr)
{
	bool got_hwaddr = false;

	// Return early if database is known to be broken
	if(FTLDBerror())
		return false;

	// Open pihole-FTL.db database file if needed
	bool db_opened = false;
	if(db == NULL)
	{
		if((db = dbopen(false, false)) == NULL)
		{
			log_warn("getMACfromIP(\"%s\") - Failed to open DB", ipaddr);
			return false;
		}

		// Successful
		db_opened = true;
	}

	// Prepare SQLite statement
	// We request the most recent IP entry in case there an IP appears
	// multiple times in the network_addresses table
	sqlite3_stmt *stmt = NULL;
	const char *querystr = "SELECT hwaddr FROM network WHERE id = "
	                       "(SELECT network_id FROM network_addresses "
	                       "WHERE ip = ? GROUP BY ip HAVING max(lastSeen));";
	int rc = sqlite3_prepare_v2(db, querystr, -1, &stmt, NULL);
	if(rc != SQLITE_OK)
	{
		log_err("getMACfromIP(\"%s\") - SQL error prepare: %s",
		        ipaddr, sqlite3_errstr(rc));
		goto getMACfromIP_end;
	}

	// Bind ipaddr to prepared statement
	if((rc = sqlite3_bind_text(stmt, 1, ipaddr, -1, SQLITE_STATIC)) != SQLITE_OK)
	{
		log_err("getMACfromIP(\"%s\"): Failed to bind ip: %s",
		        ipaddr, sqlite3_errstr(rc));
		goto getMACfromIP_end;
	}

	rc = sqlite3_step(stmt);
	got_hwaddr = (rc == SQLITE_ROW);
	if(rc == SQLITE_ROW)
	{
		// Database record found (result might be empty)
		strncpy(hwaddr, (char*)sqlite3_column_text(stmt, 0), MAXMACLEN);
		hwaddr[MAXMACLEN - 1] = '\0'; // Ensure NULL termination
	}
	else if(rc != SQLITE_DONE)
	{
		log_err("getMACfromIP(\"%s\"): Failed step: %s",
		        ipaddr, sqlite3_errstr(rc));
		goto getMACfromIP_end;
	}

	if(got_hwaddr)
		log_debug(DEBUG_DATABASE, "Found database hardware address %s -> %s", ipaddr, hwaddr);

getMACfromIP_end:

	if(!got_hwaddr)
		checkFTLDBrc(rc);

	// Finalize statement and close database handle
	if(stmt != NULL)
		sqlite3_finalize(stmt);

	if(db_opened)
		dbclose(&db);

	// Return hardware address, may be NULL on error
	return got_hwaddr;
}

// Get aliasclient ID of device identified by IP address (if available)
int getAliasclientIDfromIP(sqlite3 *db, const char *ipaddr)
{
	// Return early if database is known to be broken
	if(FTLDBerror())
		return DB_FAILED;

	// Open pihole-FTL.db database file if needed
	bool db_opened = false;
	if(db == NULL)
	{
		if((db = dbopen(false, false)) == NULL)
		{
			log_warn("getAliasclientIDfromIP(\"%s\") - Failed to open DB", ipaddr);
			return DB_FAILED;
		}

		// Successful
		db_opened = true;
	}

	// Prepare SQLite statement
	// We request the most recent IP entry in case there an IP appears
	// multiple times in the network_addresses table
	bool success = false;
	sqlite3_stmt *stmt = NULL;
	int aliasclient_id = DB_FAILED;
	const char *querystr = "SELECT aliasclient_id FROM network "
	                       "WHERE aliasclient_id IS NOT NULL AND id = "
	                       "(SELECT network_id FROM network_addresses "
	                       "WHERE ip = ? GROUP BY ip HAVING max(lastSeen));";
	int rc = sqlite3_prepare_v2(db, querystr, -1, &stmt, NULL);
	if(rc != SQLITE_OK)
	{
		log_err("getAliasclientIDfromIP(\"%s\") - SQL error prepare: %s",
		        ipaddr, sqlite3_errstr(rc));
		goto getAliasclientIDfromIP_end;
	}

	// Bind ipaddr to prepared statement
	if((rc = sqlite3_bind_text(stmt, 1, ipaddr, -1, SQLITE_STATIC)) != SQLITE_OK)
	{
		log_warn("getAliasclientIDfromIP(\"%s\"): Failed to bind ip: %s",
		         ipaddr, sqlite3_errstr(rc));
		goto getAliasclientIDfromIP_end;
	}

	rc = sqlite3_step(stmt);
	if(rc == SQLITE_ROW)
	{
		// Database record found
		aliasclient_id = sqlite3_column_int(stmt, 0);
	}
	else if(rc != SQLITE_DONE)
	{
		// Error
		goto getAliasclientIDfromIP_end;
	}
	else
	{
		// Not found
		aliasclient_id = DB_NODATA;
	}

	log_debug(DEBUG_ALIASCLIENTS, "   Aliasclient ID %s -> %i%s", ipaddr, aliasclient_id,
	          aliasclient_id < 0 ? " (NOT FOUND)" : "");

	success = true;

getAliasclientIDfromIP_end:

	if(!success)
		checkFTLDBrc(rc);

	// Finalize statement and close database handle
	if(stmt != NULL)
		sqlite3_finalize(stmt);

	if(db_opened)
		dbclose(&db);

	return aliasclient_id;
}

// Drop the mirror of a deleted local PTR before trying the network table.
// Only the exact old name at this address is obsolete. A different name,
// including one learned on another address, is still a valid fallback.
// Called by the resolver without the SHM lock.
bool forget_local_name(const char *ipaddr, const char *name)
{
	sqlite3 *db = dbopen(false, false);
	if(db == NULL)
		return false;

	sqlite3_stmt *stmt = NULL;
	int rc = sqlite3_prepare_v2(db, "UPDATE network_addresses SET name = NULL, nameUpdated = NULL "
	                                "WHERE ip = ?1 AND name = ?2 COLLATE NOCASE", -1, &stmt, NULL);
	if(rc == SQLITE_OK)
		rc = sqlite3_bind_text(stmt, 1, ipaddr, -1, SQLITE_STATIC);
	if(rc == SQLITE_OK)
		rc = sqlite3_bind_text(stmt, 2, name, -1, SQLITE_STATIC);
	if(rc == SQLITE_OK)
		rc = sqlite3_step(stmt);
	if(rc != SQLITE_DONE)
	{
		log_warn("Cannot remove the old local name of %s: %s", ipaddr, sqlite3_errmsg(db));
		checkFTLDBrc(rc);
	}
	sqlite3_finalize(stmt);
	dbclose(&db);
	return rc == SQLITE_DONE;
}

// Get host name of device identified by IP address
bool getNameFromIP(sqlite3 *db, char hostn[MAXDOMAINLEN], const char *ipaddr)
{
	bool got_name = false;

	// Return early if database is known to be broken
	if(FTLDBerror())
		return false;
	log_debug(DEBUG_RESOLVER, "Trying to obtain host name of \"%s\" from network_addresses table", ipaddr);

	// Check if we want to resolve host names
	if(!resolve_this_name(ipaddr))
	{
		log_debug(DEBUG_RESOLVER, "getNameFromIP(\"%s\") - configured to not resolve host name", ipaddr);
		return false;
	}

	// Open pihole-FTL.db database file if needed
	bool db_opened = false;
	if(db == NULL)
	{
		if((db = dbopen(false, false)) == NULL)
		{
			log_warn("getNameFromIP(\"%s\") - Failed to open DB", ipaddr);
			return false;
		}

		// Successful
		db_opened = true;
	}

	// Check for a host name associated with the same IP address
	bool success = false;
	sqlite3_stmt *stmt = NULL;
	const char *querystr = "SELECT name FROM network_addresses WHERE name IS NOT NULL AND ip = ?;";
	int rc = sqlite3_prepare_v2(db, querystr, -1, &stmt, NULL);
	if(rc != SQLITE_OK)
	{
		log_err("getNameFromIP(\"%s\") - SQL error prepare: %s",
		        ipaddr, sqlite3_errstr(rc));
		goto getNameFromIP_end;
	}

	// Bind ipaddr to prepared statement
	if((rc = sqlite3_bind_text(stmt, 1, ipaddr, -1, SQLITE_STATIC)) != SQLITE_OK)
	{
		log_warn("getNameFromIP(\"%s\"): Failed to bind ip: %s",
		         ipaddr, sqlite3_errstr(rc));
		goto getNameFromIP_end;
	}

	log_debug(DEBUG_RESOLVER, "Check for a host name associated with IP address %s", ipaddr);

	rc = sqlite3_step(stmt);
	got_name = rc == SQLITE_ROW;
	if(rc == SQLITE_ROW)
	{
		// Database record found (result might be empty)
		strncpy(hostn, (char*)sqlite3_column_text(stmt, 0), MAXDOMAINLEN);
		hostn[MAXDOMAINLEN - 1] = '\0';

		log_debug(DEBUG_RESOLVER, "Found database host name (same address) %s -> %s", ipaddr, hostn);

		// Check if there are further host names for the same IP address
		// and log a warning if there are multiple different host names
		// for the same IP address
		while((rc = sqlite3_step(stmt)) == SQLITE_ROW)
		{
			char other_hostn[MAXDOMAINLEN];
			strncpy(other_hostn, (char*)sqlite3_column_text(stmt, 0), MAXDOMAINLEN);
			other_hostn[MAXDOMAINLEN - 1] = '\0';

			if(strcmp(hostn, other_hostn) != 0)
			{
				log_warn("Multiple different host names for the same IP address %s: \"%s\" and \"%s\"",
				         ipaddr, hostn, other_hostn);
			}
		}
	}
	else if(rc != SQLITE_DONE)
	{
		// Error
		log_err("getNameFromIP(\"%s\") - SQL error step: %s",
		        ipaddr, sqlite3_errstr(rc));
		goto getNameFromIP_end;
	}

	// Finalize statement
	if(stmt != NULL)
		sqlite3_finalize(stmt);

	// Return here if we found the name
	if(got_name)
	{
		if(db_opened)
			dbclose(&db);

		// Return early
		return true;
	}

	log_debug(DEBUG_RESOLVER, " ---> not found");

	// Nothing found for the exact IP address
	// Check for a host name associated with the same device (but another IP address)
	querystr = "SELECT name FROM network_addresses "
	                       "WHERE name IS NOT NULL AND "
	                             "network_id = (SELECT network_id FROM network_addresses "
	                                                             "WHERE ip = ?) "
	                       "ORDER BY lastSeen DESC LIMIT 1";
	rc = sqlite3_prepare_v2(db, querystr, -1, &stmt, NULL);
	if(rc != SQLITE_OK)
	{
		log_err("getNameFromIP(\"%s\") - SQL error prepare: %s",
		        ipaddr, sqlite3_errstr(rc));
		goto getNameFromIP_end;
	}

	// Bind ipaddr to prepared statement
	if((rc = sqlite3_bind_text(stmt, 1, ipaddr, -1, SQLITE_STATIC)) != SQLITE_OK)
	{
		log_warn("getNameFromIP(\"%s\"): Failed to bind ip: %s",
		         ipaddr, sqlite3_errstr(rc));
		goto getNameFromIP_end;
	}

	log_debug(DEBUG_RESOLVER, "Checking for a host name associated with the same device (but another IP address)");

	rc = sqlite3_step(stmt);
	got_name = rc == SQLITE_ROW;
	if(rc == SQLITE_ROW)
	{
		// Database record found (result might be empty)
		strncpy(hostn, (char*)sqlite3_column_text(stmt, 0), MAXDOMAINLEN);
		hostn[MAXDOMAINLEN - 1] = '\0';

		if(config.debug.resolver.v.b)
			log_debug(DEBUG_RESOLVER, "Found database host name (same device) %s -> %s",
			          ipaddr, hostn);
	}
	else if(rc == SQLITE_DONE)
	{
		// Not found
		if(config.debug.resolver.v.b)
			log_debug(DEBUG_RESOLVER, " ---> not found");
	}
	else
	{
		// Error
		log_err("getNameFromIP(\"%s\") - SQL error step: %s",
		        ipaddr, sqlite3_errstr(rc));
		goto getNameFromIP_end;
	}

	success = true;

getNameFromIP_end:

	if(!success)
		checkFTLDBrc(rc);

	// Finalize statement and close database handle (if opened)
	if(stmt != NULL)
		sqlite3_finalize(stmt);

	if(db_opened)
		dbclose(&db);

	return got_name;
}

// Get most recently seen host name of device identified by MAC address
// db may be NULL, in which case a connection is opened just for this lookup
bool getNameFromMAC(sqlite3 *db, const char *client, char hostn[MAXDOMAINLEN])
{
	bool got_name = false;

	// Return early if database is known to be broken
	if(FTLDBerror())
		return false;

	// Check if we want to obtain names from MAC addresses at all
	if(!config.resolver.macNames.v.b)
	{
		log_debug(DEBUG_RESOLVER, "getNameFromMAC(\"%s\") - configured to not obtain host name from MAC", client);
		return false;
	}

	// Open pihole-FTL.db database file if needed
	bool db_opened = false;
	if(db == NULL)
	{
		if((db = dbopen(false, false)) == NULL)
		{
			log_warn("getNameFromMAC(\"%s\") - Failed to open DB", client);
			return false;
		}

		// Successful
		db_opened = true;
	}

	// Check for a host name associated with the given client as MAC address
	// COLLATE NOCASE: Case-insensitive comparison
	const char *querystr = "SELECT name FROM network_addresses "
	                               "WHERE name IS NOT NULL AND "
	                                     "network_id = (SELECT id FROM network WHERE hwaddr = ? COLLATE NOCASE) "
	                               "ORDER BY lastSeen DESC LIMIT 1";
	sqlite3_stmt *stmt = NULL;
	int rc = sqlite3_prepare_v2(db, querystr, -1, &stmt, NULL);
	if(rc != SQLITE_OK)
	{
		log_err("getNameFromMAC(\"%s\") - SQL error prepare: %s",
		        client, sqlite3_errstr(rc));
		goto getNameFromMAC_end;
	}

	// Bind client to prepared statement
	if((rc = sqlite3_bind_text(stmt, 1, client, -1, SQLITE_STATIC)) != SQLITE_OK)
	{
		log_warn("getNameFromMAC(\"%s\"): Failed to bind ip: %s",
		         client, sqlite3_errstr(rc));
		goto getNameFromMAC_end;
	}

	log_debug(DEBUG_RESOLVER, "Check for a host name associated with MAC address %s", client);

	rc = sqlite3_step(stmt);
	got_name = (rc == SQLITE_ROW);
	if(rc == SQLITE_ROW)
	{
		// Database record found (result might be empty)
		strncpy(hostn, (char*)sqlite3_column_text(stmt, 0), MAXDOMAINLEN);
		hostn[MAXDOMAINLEN - 1] = '\0';

		if(config.debug.resolver.v.b)
			log_debug(DEBUG_RESOLVER, "Found database host name (by MAC) %s -> %s",
			          client, hostn);
	}
	else if(rc == SQLITE_DONE)
	{
		// Not found
		if(config.debug.resolver.v.b)
			log_debug(DEBUG_RESOLVER, " ---> not found");
	}
	else
	{
		// Error
		log_err("getNameFromMAC(\"%s\") - SQL error step: %s",
		        client, sqlite3_errstr(rc));
		goto getNameFromMAC_end;
	}

getNameFromMAC_end:

	if(!got_name)
		checkFTLDBrc(rc);

	// Finalize statement and close database handle (if opened)
	if(stmt != NULL)
		sqlite3_finalize(stmt);

	if(db_opened)
		dbclose(&db);

	return got_name;
}

// Get interface of device identified by IP address
bool getIfaceFromIP(sqlite3 *db, char iface[MAXIFACESTRLEN], const char *ipaddr)
{
	bool got_iface = false;

	// Return early if database is known to be broken
	if(FTLDBerror())
		return false;

	// Open pihole-FTL.db database file if needed
	bool db_opened = false;
	if(db == NULL)
	{
		if((db = dbopen(false, false)) == NULL)
		{
			log_warn("getIfaceFromIP(\"%s\") - Failed to open DB", ipaddr);
			return false;
		}

		// Successful
		db_opened = true;
	}

	// Prepare SQLite statement
	sqlite3_stmt *stmt = NULL;
	const char *querystr = "SELECT interface FROM network "
	                               "JOIN network_addresses "
	                                    "ON network_addresses.network_id = network.id "
	                               "WHERE network_addresses.ip = ? AND "
	                                     "interface != 'N/A' AND "
	                                     "interface IS NOT NULL;";
	int rc = sqlite3_prepare_v2(db, querystr, -1, &stmt, NULL);
	if(rc != SQLITE_OK)
	{
		log_err("getIfaceFromIP(\"%s\") - SQL error prepare: %s",
		        ipaddr, sqlite3_errstr(rc));
		goto getIfaceFromIP_end;
	}

	log_debug(DEBUG_DATABASE, "getIfaceFromIP(): \"%s\" with ? = \"%s\"",
	          querystr, ipaddr);

	// Bind ipaddr to prepared statement
	if((rc = sqlite3_bind_text(stmt, 1, ipaddr, -1, SQLITE_STATIC)) != SQLITE_OK)
	{
		log_warn("getIfaceFromIP(\"%s\"): Failed to bind ip: %s",
		         ipaddr, sqlite3_errstr(rc));
		goto getIfaceFromIP_end;
	}

	rc = sqlite3_step(stmt);
	got_iface = (rc == SQLITE_ROW);
	if(rc == SQLITE_ROW)
	{
		// Database record found (result might be empty)
		strncpy(iface, (char*)sqlite3_column_text(stmt, 0), MAXIFACESTRLEN);
		iface[MAXIFACESTRLEN - 1] = '\0';
	}
	else if(rc != SQLITE_DONE)
	{
		// Error
		log_err("getIfaceFromIP(\"%s\") - SQL error step: %s",
		        ipaddr, sqlite3_errstr(rc));
		goto getIfaceFromIP_end;
	}

	if(iface != NULL)
		log_debug(DEBUG_DATABASE, "Found database interface %s -> %s", ipaddr, iface);

getIfaceFromIP_end:

	if(!got_iface)
		checkFTLDBrc(rc);

	// Finalize statement and close database handle
	if(stmt != NULL)
		sqlite3_finalize(stmt);

	if(db_opened)
		dbclose(&db);

	return got_iface;
}

// Select records from the network table
bool networkTable_readDevices(sqlite3 *db, sqlite3_stmt **read_stmt, const char **message)
{
	// Prepare SQLite statement
	const char *querystr = "SELECT id,hwaddr,interface,firstSeen,lastQuery,numQueries,macVendor FROM network ORDER BY lastQuery DESC;";
	const int rc = sqlite3_prepare_v2(db, querystr, -1, read_stmt, NULL);
	if(rc != SQLITE_OK){
		*message = sqlite3_errstr(rc);
		log_err("networkTable_readDevices() - SQL error prepare (%i): %s",
		        rc, *message);
		return false;
	}

	return true;
}

// Get a record from the network table
bool networkTable_readDevicesGetRecord(sqlite3_stmt *read_stmt, network_record *network, const char **message)
{
	// Perform step
	const int rc = sqlite3_step(read_stmt);

	// Valid row
	if(rc == SQLITE_ROW)
	{
		network->id = sqlite3_column_int(read_stmt, 0);
		network->hwaddr = (char*)sqlite3_column_text(read_stmt, 1);
		network->iface = (char*)sqlite3_column_text(read_stmt, 2);
		network->firstSeen = sqlite3_column_int64(read_stmt, 3);
		network->lastQuery = sqlite3_column_int64(read_stmt, 4);
		network->numQueries = sqlite3_column_int(read_stmt, 5);
		network->macVendor = (char*)sqlite3_column_text(read_stmt, 6);
		return true;
	}

	// Check for error. An error happened when the result is neither
	// SQLITE_ROW (we returned earlier in this case), nor
	// SQLITE_DONE (we are finished reading the table)
	if(rc != SQLITE_DONE)
	{
		*message = sqlite3_errstr(rc);
		log_err("networkTable_readDevicesGetRecord() - SQL error step (%i): %s",
		        rc, *message);
		return false;
	}

	// Finished reading, nothing to get here
	return false;
}

// Finalize statement of a gravity database transaction
void networkTable_readDevicesFinalize(sqlite3_stmt *read_stmt)
{
	// Finalize statement
	sqlite3_finalize(read_stmt);
}

// Select records from the network table (IPs)
bool networkTable_readIPs(sqlite3 *db, sqlite3_stmt **read_stmt, const int id, const char **message)
{
	// Prepare SQLite statement
	const char *querystr = "SELECT ip,lastSeen,name,nameUpdated FROM network_addresses WHERE network_id = ? ORDER BY lastSeen DESC;";
	int rc = sqlite3_prepare_v2(db, querystr, -1, read_stmt, NULL);
	if( rc != SQLITE_OK ){
		*message = sqlite3_errstr(rc);
		log_err("networkTable_readIPs(%i) - SQL error prepare (%i): %s",
		        id, rc, *message);
		return false;
	}

	// Bind ipaddr to prepared statement
	if((rc = sqlite3_bind_int(*read_stmt, 1, id)) != SQLITE_OK)
	{
		*message = sqlite3_errstr(rc);
		log_err("networkTable_readIPs(%i): Failed to bind domain (error %d) - %s",
		        id, rc, *message);
		sqlite3_finalize(*read_stmt);
		*read_stmt = NULL;
		return false;
	}

	return true;
}

// Get a record from the network_addresses table (IPs)
bool networkTable_readIPsGetRecord(sqlite3_stmt *read_stmt, network_addresses_record *network_addresses, const char **message)
{
	// Perform step
	const int rc = sqlite3_step(read_stmt);

	// Valid row
	if(rc == SQLITE_ROW)
	{
		network_addresses->ip = (char*)sqlite3_column_text(read_stmt, 0);
		network_addresses->lastSeen = sqlite3_column_int64(read_stmt, 1);
		network_addresses->name = (char*)sqlite3_column_text(read_stmt, 2);
		network_addresses->nameUpdated = sqlite3_column_int64(read_stmt, 3);
		return true;
	}

	// Check for error. An error happened when the result is neither
	// SQLITE_ROW (we returned earlier in this case), nor
	// SQLITE_DONE (we are finished reading the table)
	if(rc != SQLITE_DONE)
	{
		*message = sqlite3_errstr(rc);
		log_err("networkTable_readDevicesGetIP() - SQL error step (%i): %s",
		        rc, *message);
		return false;
	}

	// Finished reading, nothing to get here
	return false;
}

// Finalize statement of a gravity database transaction
void networkTable_readIPsFinalize(sqlite3_stmt *read_stmt)
{
	// Finalize statement
	sqlite3_finalize(read_stmt);
}

// Delete a device from the network table
bool networkTable_deleteDevice(sqlite3 *db, const int id, int *deleted, const char **message)
{
	// First step: Delete all associated IPs of this device
	// Prepare SQLite statement
	const char *querystr = "DELETE FROM network_addresses WHERE network_id = ?;";
	bool success = false;
	sqlite3_stmt *stmt = NULL;
	int rc = sqlite3_prepare_v2(db, querystr, -1, &stmt, NULL);
	if( rc != SQLITE_OK ){
		*message = sqlite3_errstr(rc);
		log_err("networkTable_deleteDevice(%i) - SQL error prepare (%i): %s",
		        id, rc, *message);
		return false;
	}

	// Bind id to prepared statement
	if((rc = sqlite3_bind_int(stmt, 1, id)) != SQLITE_OK)
	{
		*message = sqlite3_errstr(rc);
		log_err("networkTable_deleteDevice(%i): Failed to bind id (error %d) - %s",
		        id, rc, *message);
		goto networkTable_deleteDevice_end;
	}

	// Execute statement
	rc = sqlite3_step(stmt);
	if(rc != SQLITE_DONE)
	{
		*message = sqlite3_errstr(rc);
		log_err("networkTable_deleteDevice(%i) - SQL error step (%i): %s",
		        id, rc, *message);
		goto networkTable_deleteDevice_end;
	}

	// Check if we deleted any rows
	*deleted += sqlite3_changes(db);

	// Finalize statement
	sqlite3_finalize(stmt);

	// Second step: Delete the device itself
	querystr = "DELETE FROM network WHERE id = ?;";
	rc = sqlite3_prepare_v2(db, querystr, -1, &stmt, NULL);
	if( rc != SQLITE_OK ){
		*message = sqlite3_errstr(rc);
		log_err("networkTable_deleteDevice(%i) - SQL error prepare (%i): %s",
		        id, rc, *message);
		goto networkTable_deleteDevice_end;
	}

	// Bind id to prepared statement
	if((rc = sqlite3_bind_int(stmt, 1, id)) != SQLITE_OK)
	{
		*message = sqlite3_errstr(rc);
		log_err("networkTable_deleteDevice(%i): Failed to bind id (error %d) - %s",
		        id, rc, *message);
		goto networkTable_deleteDevice_end;
	}

	// Execute statement
	rc = sqlite3_step(stmt);
	if(rc != SQLITE_DONE)
	{
		*message = sqlite3_errstr(rc);
		log_err("networkTable_deleteDevice(%i) - SQL error step (%i): %s",
		        id, rc, *message);
		goto networkTable_deleteDevice_end;
	}

	// Check if we deleted any rows
	*deleted += sqlite3_changes(db);

	success = true;

networkTable_deleteDevice_end:

	// Finalize statement
	if(stmt != NULL)
		sqlite3_finalize(stmt);

	return success;
}

// Counting number of occurrences of a specific char in a string
static size_t __attribute__ ((pure)) count_char(const char *haystack, const char needle)
{
	size_t count = 0u;
	while(*haystack)
		if (*haystack++ == needle)
			++count;
	return count;
}

// Identify MAC addresses using a set of suitable criteria
bool __attribute__ ((pure)) isMAC(const char *input)
{
	if(input != NULL &&                // Valid input
	   strlen(input) == 17u &&         // MAC addresses are always 17 chars long (6 bytes + 5 colons)
	   count_char(input, ':') == 5u && // MAC addresses always have 5 colons
	   strstr(input, "::") == NULL)    // No double-colons (IPv6 address abbreviation)
	   {
		// This is a MAC address of the form AA:BB:CC:DD:EE:FF
		return true;
	   }

	// Not a MAC address
	return false;
}
