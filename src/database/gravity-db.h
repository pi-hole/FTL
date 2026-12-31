/* Pi-hole: A black hole for Internet advertisements
*  (c) 2019 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  gravity database prototypes
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */
#ifndef GRAVITY_H
#define GRAVITY_H

// clients data structure
#include "datastructure.h"
// Definition of struct regexData
#include "regex_r.h"
// SQLite3
#include "database/sqlite3.h"

// Table row record, not all fields are used by all tables
typedef struct {
	bool enabled;
	bool keep_comment;
	int type_int;
	int number;
	int invalid_domains;
	int abp_entries;
	int status;
	const char *name;
	const char *domain;
	const char *address;
	const char *type;
	const char *kind;
	const char *comment;
	const char *group_ids;
	const char *client;
	const char *item;
	cJSON *items;
	long id;
	time_t date_added;
	time_t date_modified;
	time_t date_updated;
} tablerow;

bool gravityDB_reopen(void);
int gravityDB_blocking_target(enum blocking_scope scope, const char *name, int32_t id, char **label, int64_t *added);
void gravityDB_forked(void);
void gravityDB_reload_groups(clientsData *client);
bool gravityDB_prepare_client_statements(clientsData *client);
void gravityDB_ensure_client_groups(clientsData *client);
void gravityDB_close(void);
bool gravityDB_getTable(unsigned char list);
const char* gravityDB_getDomain(int *rowid);
const char *gravityDB_getGroups(void);
char* get_client_names_from_ids(const char *group_ids) __attribute__ ((malloc));
void gravityDB_finalizeTable(void);
int gravityDB_count(const enum gravity_tables list, const bool total);
void check_inaccessible_adlists(void);
void check_restored_gravity(void);
bool gravity_updated(const bool check_timestamp);

cJSON *gen_abp_patterns(const char *domain);

// Stack-based ABP pattern structure used on the hot query path to avoid
// heap-allocating a cJSON array per cache-miss query. Only the suffix start
// offsets into the original domain are stored; the actual ABP strings are built
// on the fly right before the SQLite bind call.
#define ABP_MAX_SUFFIXES 128
struct abp_patterns {
	unsigned int offsets[ABP_MAX_SUFFIXES];
	unsigned int lengths[ABP_MAX_SUFFIXES];
	unsigned int count;
	bool generated;
};

enum db_result in_gravity(const char *domain, struct abp_patterns *abp, clientsData *client, const bool antigravity, int *domain_id);
enum db_result in_denylist(const char *domain, DNSCacheData *dns_cache, clientsData *client);
enum db_result in_allowlist(const char *domain, DNSCacheData *dns_cache, clientsData *client);


sqlite3 *gravityDB_open_RO(void);
void gravityDB_close_RO(sqlite3 *db);
char *gravityDB_exact_domain(const char *domain, int *error);
bool gravityDB_readTable(sqlite3 *db, const enum gravity_list_type listtype, const char *filter,
                         const char **message, const bool exact, const char *ids,
                         sqlite3_stmt **stmt);
bool gravityDB_readTableGetRow(const enum gravity_list_type listtype, tablerow *row, const char **message,
                               sqlite3_stmt *stmt);
void gravityDB_readTableFinalize(sqlite3_stmt *stmt);
sqlite3 *gravityDB_write_open(const char **message);
bool gravityDB_write_begin(sqlite3 *db);
void gravityDB_write_close(sqlite3 *db);
char *strip_url_userinfo(const char *url) __attribute__((malloc));
bool gravityDB_addToTable(sqlite3 *db, const enum gravity_list_type listtype, tablerow *row,
                          const char **message, const enum http_method method);
bool gravityDB_delFromTable(const enum gravity_list_type listtype, const cJSON* array, unsigned int *deleted, const char **message);
bool gravityDB_edit_groups(sqlite3 *db, const enum gravity_list_type listtype, cJSON *groups,
                           const tablerow *row, const char **message);

time_t gravity_last_updated(void);

void gravityDB_dump_perf_stats(void);

#endif //GRAVITY_H
