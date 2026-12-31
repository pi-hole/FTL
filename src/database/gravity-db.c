/* Pi-hole: A black hole for Internet advertisements
*  (c) 2017 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  Gravity database routines
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */

#include "FTL.h"
// set_event()
#include "events.h"
#include "sqlite3.h"
#include "gravity-db.h"
// idn2_to_ascii_lz()
#include <idn2.h>
// struct config
#include "config/config.h"
// logging routines
#include "log.h"
// getstr()
#include "shmem.h"
// sqlite3_carray_bind() is in sqlite3.h (included above)
// log_subnet_warning()
// logg_inaccessible_adlist
#include "message-table.h"
// getMACfromIP()
#include "network-table.h"
// struct DNSCacheData
#include "datastructure.h"
// reset_aliasclient()
#include "aliasclients.h"
// Definition of struct regexData
#include "regex_r.h"
// file_readable()
#include "files.h"
// sqliteBusyCallback()
#include "common.h"
// pthread_mutex_t
#include <pthread.h>
// sleepms()
#include "timers.h"
// main_pid()
#include "signals.h"

// Prefix of interface names in the client table
#define INTERFACE_SEP ":"

// How long a domain lookup waits for a busy database, and in which steps [ms]
#define GRAVITY_BUSY_WAIT 100u
#define GRAVITY_BUSY_STEP 5u
// How long lookups do not wait again after a wait was in vain [s]
#define GRAVITY_BUSY_BACKOFF 1

// Process-private prepared statements are used to support multiple forks (might
// be TCP workers) to use the database simultaneously without corrupting the
// gravity database
// Shared prepared statements — one per process, reused across all clients
// by rebinding the group_id array via carray() before each call.
static sqlite3_stmt *gravity_shared_stmt = NULL;
static sqlite3_stmt *antigravity_shared_stmt = NULL;
static sqlite3_stmt *allowlist_shared_stmt = NULL;
static sqlite3_stmt *denylist_shared_stmt = NULL;

// Per-statement cache of the last-bound carray groupspos. Since addintarray()
// deduplicates, clients sharing the same group set share the same groupspos.
// Most installations have all clients in the default group, so after the first
// DNS query every subsequent query skips the carray rebind (which would
// otherwise allocate/free an internal carray_bind struct each time).
// Reset to 0 in gravityDB_close() when statements are finalized.
static size_t last_bound_gravity = 0;
static size_t last_bound_antigravity = 0;
static size_t last_bound_allowlist = 0;
static size_t last_bound_denylist = 0;

// The offset above is not sufficient to detect a stale bind on its own: when
// shm_intarrays is remapped and MOVED (mremap MREMAP_MAYMOVE), groupspos stays
// the same while the backing pointer changes. carray was bound with
// SQLITE_STATIC, so SQLite would keep dereferencing the old (freed) address.
// Cache the last-bound pointer alongside the offset and rebind when either one
// differs.
static const int32_t *last_ptr_gravity = NULL;
static const int32_t *last_ptr_antigravity = NULL;
static const int32_t *last_ptr_allowlist = NULL;
static const int32_t *last_ptr_denylist = NULL;

// Private variables
static sqlite3 *gravity_db = NULL;
// Used by helper paths that prepare/step/finalize via gravityDB_finalizeTable().
// Must be per-thread because civetweb workers execute API handlers concurrently.
// A process-global statement pointer lets one worker overwrite/finalize another
// worker's active statement, leading to use-after-free and random SIGSEGV.
static _Thread_local sqlite3_stmt* table_stmt = NULL;
bool gravityDB_opened = false;
// List generation (counters->regex_change) a forked TCP worker's connection
// was opened at
static unsigned int gravity_generation = 0;
static bool gravity_abp_format = false;
static bool gravity_has_antigravity = false;
static bool gravity_has_exact_allowlist = false;
static bool gravity_has_exact_denylist = false;

// Bind a client's group_id carray to a statement, skipping the bind when
// the same array is already bound (common case: consecutive queries from
// the same client). Returns the group_ids pointer, or NULL on error.
//
// Lifetime contract: group_ids points into the SHM integer-array region
// managed by getintarray(). That region is stable for the lifetime of
// the statement step, so SQLITE_STATIC is correct. If getintarray() is
// ever changed to return heap-allocated or short-lived storage, this
// MUST switch to SQLITE_TRANSIENT (or the caller must explicitly
// re-bind before each step). The assert() below is a cheap guard
// against a future refactor returning a NULL-but-non-empty array.
static inline const int32_t *bind_client_groups(sqlite3_stmt *stmt,
                                                size_t groupspos,
                                                size_t *last_bound,
                                                const int32_t **last_ptr)
{
	int group_count = 0;
	const int32_t *group_ids = getintarray(groupspos, &group_count);
	if(group_ids == NULL || group_count == 0)
		return NULL;

	// Rebind when either the offset OR the backing pointer changed. The
	// pointer check catches an mremap() move of shm_intarrays that leaves
	// groupspos unchanged but invalidates the previously bound address.
	if(groupspos != *last_bound || group_ids != *last_ptr)
	{
		assert(group_ids != NULL);
		sqlite3_carray_bind(stmt, 2, (void*)group_ids, group_count,
		                    SQLITE_CARRAY_INT32, SQLITE_STATIC);
		*last_bound = groupspos;
		*last_ptr = group_ids;
	}

	return group_ids;
}

// Gravity lookup performance statistics.
// All lookups happen under the SHM lock, so no atomic operations are needed.
// Counters are reset each time gravityDB_dump_perf_stats() is called (every 5 min).
#define GRAVITY_STATS_GRAVITY         0
#define GRAVITY_STATS_ANTIGRAVITY     1
#define GRAVITY_STATS_GRAVITY_ABP     2
#define GRAVITY_STATS_ANTIGRAVITY_ABP 3
#define GRAVITY_STATS_DENYLIST        4
#define GRAVITY_STATS_ALLOWLIST       5
// Slot 6 measures the wrapper work inside in_gravity() around
// domain_in_list() (client group re-check, per-client statement
// prepare, carray bind). The slots 0–5 above already cover the
// SQL step itself; the slot below captures everything in
// in_gravity() that is *not* a domain_in_list() call. Useful for
// localizing the 1–2 ms tail seen in CDB_GRAVITY which cannot be
// the step (which tops out in the ~200 µs range in slot 0/1).
#define GRAVITY_STATS_IG_WRAPPER      6
#define GRAVITY_STATS_COUNT           7
static struct {
	uint64_t calls;    // number of invocations
	uint64_t total_us; // cumulative microseconds
	uint64_t max_us;   // single-call maximum in us
	uint64_t slow;     // calls that took more than 1 ms
} gravity_perf[GRAVITY_STATS_COUNT];

// Wrap a single domain_in_list() call with wall-clock timing.
// result_var must be a writable lvalue; slot is one of GRAVITY_STATS_*.
// Note: slot is evaluated multiple times — pass a constant or simple variable.
// When debug.performance is disabled the macro reduces to a plain call with
// no overhead — no clock_gettime(), no counter updates, no branches.
#define GRAVITY_TIMED_LOOKUP(result_var, call_expr, slot) \
do { \
	if(config.debug.performance.v.b) \
	{ \
		struct timespec _ts0, _ts1; \
		clock_gettime(CLOCK_MONOTONIC, &_ts0); \
		(result_var) = (call_expr); \
		clock_gettime(CLOCK_MONOTONIC, &_ts1); \
		const int64_t _ns = (int64_t)(_ts1.tv_sec - _ts0.tv_sec) * 1000000000LL \
		                  + (int64_t)(_ts1.tv_nsec - _ts0.tv_nsec); \
		const uint64_t _us = (uint64_t)(_ns / 1000); \
		gravity_perf[(slot)].calls++; \
		gravity_perf[(slot)].total_us += _us; \
		if(_us > gravity_perf[(slot)].max_us) gravity_perf[(slot)].max_us = _us; \
		if(_us > 1000u) gravity_perf[(slot)].slow++; \
	} \
	else \
		(result_var) = (call_expr); \
} while(0)

// Span-style counterpart to GRAVITY_TIMED_LOOKUP: start a timer with
// GRAVITY_PERF_START, stop it with GRAVITY_PERF_END(slot). Same gating
// on config.debug.performance.v.b, same gravity_perf[] target array.
// Used to time wrapper code that isn't a single-expression call.
#define GRAVITY_PERF_START(ts_var) \
	struct timespec ts_var = {0}; \
	if(config.debug.performance.v.b) \
		clock_gettime(CLOCK_MONOTONIC, &(ts_var))
#define GRAVITY_PERF_END(ts_var, slot) \
	if(config.debug.performance.v.b) { \
		struct timespec _gpe; \
		clock_gettime(CLOCK_MONOTONIC, &_gpe); \
		const int64_t _ns = (int64_t)(_gpe.tv_sec - (ts_var).tv_sec) * 1000000000LL \
		                  + (int64_t)(_gpe.tv_nsec - (ts_var).tv_nsec); \
		const uint64_t _us = (uint64_t)(_ns / 1000); \
		gravity_perf[(slot)].calls++; \
		gravity_perf[(slot)].total_us += _us; \
		if(_us > gravity_perf[(slot)].max_us) gravity_perf[(slot)].max_us = _us; \
		if(_us > 1000u) gravity_perf[(slot)].slow++; \
	}

// Variables memorizing the parent gravity database connection and prepared
// statements to avoid valgrind warnings about memory leaks
static sqlite3 *parent_gravity_db __attribute__((unused)) = NULL;
static sqlite3_stmt *parent_gravity_shared_stmt __attribute__((unused)) = NULL;
static sqlite3_stmt *parent_antigravity_shared_stmt __attribute__((unused)) = NULL;
static sqlite3_stmt *parent_allowlist_shared_stmt __attribute__((unused)) = NULL;
static sqlite3_stmt *parent_denylist_shared_stmt __attribute__((unused)) = NULL;

// Private prototypes
static bool gravityDB_open(void);
static int gravity_step(sqlite3_stmt *stmt);
static void gravity_remember_open(const struct stat *st);

// Table names corresponding to the enum defined in gravity-db.h
static const char* tablename[] = { "vw_gravity", "antigravity", "vw_denylist", "vw_allowlist", "vw_regex_denylist", "vw_regex_allowlist", "client", "group", "adlist", "denied_domains", "allowed_domains", "" };

// Prototypes from functions in dnsmasq's source
extern void rehash(int size);

// SQLite remembers per device and inode which locks its process holds. None of
// them came along to a fork, another device number gives it a record of its own
static int fstat_forked(int fd, struct stat *st)
{
	const int rc = fstat(fd, st);
	if(rc == 0)
		st->st_dev = ~st->st_dev;
	return rc;
}

// Initialize gravity subroutines
void gravityDB_forked(void)
{
	// See "How To Corrupt An SQLite Database File"
	// (https://www.sqlite.org/howtocorrupt.html):
	// 2.6. Carrying an open database connection across a fork()
	//
	// Do not open an SQLite database connection, then fork(), then try to
	// use that database connection in the child process. All kinds of
	// locking problems will result and you can easily end up with a corrupt
	// database. SQLite is not designed to support that kind of behavior.
	// Any database connection that is used in a child process must be
	// opened in the child process, not inherited from the parent.
	//
	// Do not even call sqlite3_close() on a database connection from a
	// child process if the connection was opened in the parent. It is safe
	// to close the underlying file descriptor, but the sqlite3_close()
	// interface might invoke cleanup activities that will delete content
	// out from under the parent, leading to errors and perhaps even
	// database corruption.
	//
	// Hence, we pretend that we did not open the database so far
	// NOTE: Yes, this will leak memory into the forks, however, there isn't
	// much we can do about this. The "proper" solution would be to close
	// the finalize the prepared gravity database statements and close the
	// database connection *before* forking and re-open and re-prepare them
	// afterwards (independently once in the parent, once in the fork). It
	// is clear that this in not what we want to do as this is a slow
	// process and many TCP queries could lead to a DoS attack.
	gravityDB_opened = false;
	parent_gravity_db = gravity_db;
	gravity_db = NULL;

	// Also pretend we have not yet prepared the list statements
	parent_gravity_shared_stmt = gravity_shared_stmt;
	gravity_shared_stmt = NULL;
	parent_antigravity_shared_stmt = antigravity_shared_stmt;
	antigravity_shared_stmt = NULL;
	parent_allowlist_shared_stmt = allowlist_shared_stmt;
	allowlist_shared_stmt = NULL;
	parent_denylist_shared_stmt = denylist_shared_stmt;
	denylist_shared_stmt = NULL;

	// Reset carray bind cache for the new process
	last_bound_gravity = 0;
	last_bound_antigravity = 0;
	last_bound_allowlist = 0;
	last_bound_denylist = 0;
	last_ptr_gravity = NULL;
	last_ptr_antigravity = NULL;
	last_ptr_allowlist = NULL;
	last_ptr_denylist = NULL;

	sqlite3_vfs *vfs = sqlite3_vfs_find(NULL);
	if(vfs != NULL && vfs->iVersion >= 3)
		vfs->xSetSystemCall(vfs, "fstat", (sqlite3_syscall_ptr)fstat_forked);

	// Open the database, remembering the list generation it reflects
	gravity_generation = counters->regex_change;
	gravityDB_open();
}

static void gravity_check_ABP_format(void)
{
	// Check if we have a valid ABP format
	// We do this by checking the "abp_domains" property in the "info" table

	// Prepare statement
	sqlite3_stmt *stmt = NULL;
	int rc = sqlite3_prepare_v2(gravity_db,
	                            "SELECT value FROM info WHERE property = 'abp_domains';",
	                            -1, &stmt, NULL);

	if( rc != SQLITE_OK )
	{
		log_warn("gravity_check_ABP_format() - SQL error prepare: %s", sqlite3_errstr(rc));
		return;
	}

	// Execute statement
	rc = gravity_step(stmt);
	if( rc != SQLITE_ROW )
	{
		// No result, an error does not disable the ABP lookups
		gravity_abp_format = rc != SQLITE_DONE;
		sqlite3_finalize(stmt);
		return;
	}

	// Get result (SQLite3 stores 1 for TRUE, 0 for FALSE)
	gravity_abp_format = sqlite3_column_int(stmt, 0) != 0;

	// Finalize statement
	sqlite3_finalize(stmt);
}

// Helper: check if a table/view has any rows. An error counts as rows, so the
// table is looked at for every query and a failure is noticed there
static bool gravity_table_has_entries(const char *table)
{
	char query[128];
	snprintf(query, sizeof(query), "SELECT EXISTS(SELECT 1 FROM %s LIMIT 1);", table);
	sqlite3_stmt *stmt = NULL;
	int rc = sqlite3_prepare_v2(gravity_db, query, -1, &stmt, NULL);
	if(rc != SQLITE_OK)
		return true;
	rc = gravity_step(stmt);
	const bool has = rc != SQLITE_ROW || sqlite3_column_int(stmt, 0) != 0;
	sqlite3_finalize(stmt);
	return has;
}

// Check which optional list tables have entries so that empty-list lookups can
// be skipped at query time, saving one SQLite bind/step/reset per cache-miss
// query for each empty table.
static void gravity_check_list_presence(void)
{
	gravity_has_antigravity = gravity_table_has_entries("antigravity");
	log_debug(DEBUG_DATABASE, "Antigravity table has entries: %s", gravity_has_antigravity ? "yes" : "no");

	gravity_has_exact_allowlist = gravity_table_has_entries("vw_allowlist");
	log_debug(DEBUG_DATABASE, "Exact allowlist has entries: %s", gravity_has_exact_allowlist ? "yes" : "no");

	gravity_has_exact_denylist = gravity_table_has_entries("vw_denylist");
	log_debug(DEBUG_DATABASE, "Exact denylist has entries: %s", gravity_has_exact_denylist ? "yes" : "no");
}

// Connection settings every gravity connection gets. They live in one place
// because a pragma added to one opener and forgotten in the other does not fail
// anywhere, it just makes that connection slower - which is how the search
// connection ended up without them
static const struct gravity_pragma {
	const char *sql;
	bool required;
} gravity_pragmas[] = {
	// Temporary tables, indices and views are read from memory rather than disk
	{ "PRAGMA temp_store = MEMORY", true },
	// Read B-tree pages straight from the kernel page cache by virtual address
	// instead of pread() plus a copy. gravity.db is effectively read-only at
	// runtime (journal_mode = OFF, "pihole -g" swaps in a new file), 256 MiB
	// covers every real-world gravity, and SQLite falls back to regular I/O
	// where mmap is unavailable. The in-process page cache is raised globally
	// via -DSQLITE_DEFAULT_CACHE_SIZE, so no cache_size pragma here
	{ "PRAGMA mmap_size = 268435456", false },
};

// Returns false only when a required pragma failed
static bool gravity_apply_pragmas(sqlite3 *db, const char *func)
{
	for(unsigned int i = 0; i < ArraySize(gravity_pragmas); i++)
	{
		const struct gravity_pragma *p = &gravity_pragmas[i];
		char *zErrMsg = NULL;
		if(sqlite3_exec(db, p->sql, NULL, NULL, &zErrMsg) == SQLITE_OK)
			continue;

		if(p->required)
			log_err("%s(%s) - SQL error: %s", func, p->sql, zErrMsg);
		else
			log_warn("%s(%s) - SQL error: %s", func, p->sql, zErrMsg);
		sqlite3_free(zErrMsg);

		if(p->required)
			return false;
	}

	return true;
}

// The last time waiting for a list write was in vain
static time_t last_busy_timeout = 0;

// Perform the first step of a statement. A list write from the API holds the
// database only while it commits, so wait that out. This runs under the SHM
// lock, so after one wait was in vain the next ones do not wait again for
// GRAVITY_BUSY_BACKOFF seconds
static int gravity_step(sqlite3_stmt *stmt)
{
	int rc = sqlite3_step(stmt);
	if(rc != SQLITE_BUSY || time(NULL) - last_busy_timeout < GRAVITY_BUSY_BACKOFF)
		return rc;

	for(unsigned int waited = 0; rc == SQLITE_BUSY && waited < GRAVITY_BUSY_WAIT; waited += GRAVITY_BUSY_STEP)
	{
		sqlite3_reset(stmt);
		sleepms(GRAVITY_BUSY_STEP);
		rc = sqlite3_step(stmt);
	}
	if(rc == SQLITE_BUSY)
		last_busy_timeout = time(NULL);

	return rc;
}

// Open gravity database (read-write mode)
static bool gravityDB_open(void)
{
	struct stat st;
	if(stat(config.files.gravity.v.s, &st) != 0)
	{
		// File does not exist
		log_warn("gravityDB_open(): %s does not exist", config.files.gravity.v.s);
		return false;
	}

	if(gravityDB_opened && gravity_db != NULL)
	{
		log_debug(DEBUG_DATABASE, "gravityDB_open(): Database already connected");
		return true;
	}

	log_debug(DEBUG_DATABASE, "gravityDB_open(): Trying to open %s in read-write mode", config.files.gravity.v.s);
	int rc = sqlite3_open_v2(config.files.gravity.v.s, &gravity_db, SQLITE_OPEN_READWRITE, NULL);
	if( rc != SQLITE_OK )
	{
		log_err("gravityDB_open() - SQL error: %s", sqlite3_errstr(rc));
		// gravityDB_close() returns early while gravityDB_opened is false,
		// so release the handle sqlite3_open_v2() allocated ourselves
		sqlite3_close_v2(gravity_db);
		gravity_db = NULL;
		return false;
	}

	// Database connection is now open
	gravityDB_opened = true;

	log_debug(DEBUG_DATABASE, "gravityDB_open(): Applying connection pragmas");
	if(!gravity_apply_pragmas(gravity_db, "gravityDB_open"))
	{
		gravityDB_close();
		return false;
	}

	// Pre-warm: advise kernel to read gravity.db into page cache
	// asynchronously. This eliminates cold-start page faults for the
	// first DNS queries after restart or after `pihole -g`.
	//
	// Programs can use posix_fadvise() to announce an intention to access
	// file data in a specific pattern in the future, thus allowing the
	// kernel to perform appropriate optimizations.
	//
	// POSIX_FADV_WILLNEED indicates specified data will be accessed in the
	// near future. It initiates a nonblocking read of the specified region
	// into the page cache. The amount of data read may be decreased by the
	// kernel depending on virtual memory load. (A few megabytes will
	// usually be fully satisfied, and more is rarely useful.)
	{
		int warmup_fd = open(config.files.gravity.v.s, O_RDONLY);
		if(warmup_fd >= 0)
		{
			struct stat warmup_st;
			if(fstat(warmup_fd, &warmup_st) == 0)
				posix_fadvise(warmup_fd, 0, warmup_st.st_size, POSIX_FADV_WILLNEED);
			close(warmup_fd);
		}
	}

	// Preparing the first statement reads the schema, which has to wait for a
	// list write like the lookups do, see gravity_step()
	if(time(NULL) - last_busy_timeout >= GRAVITY_BUSY_BACKOFF)
		sqlite3_busy_timeout(gravity_db, GRAVITY_BUSY_WAIT);

	// Prepare shared statements using carray() for group filtering.
	// One statement per process, reused across all clients by rebinding
	// the carray parameter before each call. EXISTS scans the few groups of
	// the client directly, IN would build a temporary index on every match.
	//
	// IMPORTANT: All queries go through views (vw_gravity, vw_antigravity,
	// vw_allowlist, vw_denylist) rather than hitting base tables directly.
	// The views' JOINs live-check adlist.enabled, group.enabled, and
	// group assignments on every query. This is critical for correctness:
	// users can modify groups, adlists, and their assignments at runtime
	// (via the API or directly in gravity.db), and those changes must take
	// effect immediately without requiring a full gravity reload.
	//
	// Pre-computing adlist IDs per client and querying the base gravity
	// table directly was tried (bypassing view JOINs for a ~4x speedup)
	// but rejected: cached IDs become stale when users disable a group,
	// toggle an adlist, or change group assignments without triggering
	// RELOAD_GRAVITY — the info.updated timestamp only changes on
	// "pihole -g", not on individual table modifications.
	struct { sqlite3_stmt **stmt; const char *sql; const char *name; } shared_stmts[] = {
		{ &gravity_shared_stmt,
		  "SELECT adlist_id FROM vw_gravity WHERE domain = ?1 AND EXISTS (SELECT 1 FROM carray(?2) WHERE value = group_id);",
		  "gravity" },
		{ &antigravity_shared_stmt,
		  "SELECT adlist_id FROM vw_antigravity WHERE domain = ?1 AND EXISTS (SELECT 1 FROM carray(?2) WHERE value = group_id);",
		  "antigravity" },
		{ &allowlist_shared_stmt,
		  "SELECT id FROM vw_allowlist WHERE domain = ?1 AND EXISTS (SELECT 1 FROM carray(?2) WHERE value = group_id);",
		  "allowlist" },
		{ &denylist_shared_stmt,
		  "SELECT id FROM vw_denylist WHERE domain = ?1 AND EXISTS (SELECT 1 FROM carray(?2) WHERE value = group_id);",
		  "denylist" },
	};
	for(unsigned int i = 0; i < sizeof(shared_stmts)/sizeof(shared_stmts[0]); i++)
	{
		if(*shared_stmts[i].stmt == NULL)
		{
			rc = sqlite3_prepare_v3(gravity_db, shared_stmts[i].sql, -1,
			                        SQLITE_PREPARE_PERSISTENT, shared_stmts[i].stmt, NULL);
			if(rc != SQLITE_OK)
			{
				log_err("gravityDB_open(): Failed to prepare %s statement: %s",
				        shared_stmts[i].name, sqlite3_errstr(rc));
				if(rc == SQLITE_BUSY)
					last_busy_timeout = time(NULL);
				gravityDB_close();
				return false;
			}
		}
	}

	// Explicitly set busy handler to zero milliseconds for gravity
	log_debug(DEBUG_DATABASE, "gravityDB_open(): Unsetting busy handler");
	rc = sqlite3_busy_handler(gravity_db, NULL, NULL);
	if(rc != SQLITE_OK)
		log_err("gravityDB_open() - Cannot set busy handler: %s", sqlite3_errstr(rc));

	// Check (and remember in global variable) if there are any ABP-style
	// entries in the database
	gravity_check_ABP_format();

	// Check (and remember in global variable) if the antigravity table has
	// any entries, allowing us to skip the antigravity check when it's
	// empty
	gravity_check_list_presence();

	gravity_remember_open(&st);

	log_debug(DEBUG_DATABASE, "gravityDB_open(): Successfully opened gravity.db");

	return true;
}

bool gravityDB_reopen(void)
{
	// We call this routine when reloading the cache.
	gravityDB_close();

	// Re-open gravity database
	return gravityDB_open();
}

// Longest wait between two attempts to reopen a shut gravity database
#define GRAVITY_REOPEN_BACKOFF_MAX 60

// Make sure the gravity database is open before a lookup gives up on it.
//
// A reload whose reopen failed leaves the database shut and the four shared
// statements NULL. The lookups test those statements before they reach
// gravityDB_prepare_client_statements(), which holds the only other retry on
// that path, so without this one nothing reopens until the next
// RELOAD_GRAVITY and, on the default dns.replyWhenBusy, nothing is blocked
// meanwhile.
//
// Attempts back off from a second up to GRAVITY_REOPEN_BACKOFF_MAX, doubling
// after each failure and resetting once the database is back. A failed
// gravityDB_open() stats the file and warns, and gravity.db can be away for
// minutes at a time - a gravity run rebuilding it - so a fixed retry would fill
// the log from a path that used to say nothing at all
static bool gravity_ensure_open(void)
{
	// A forked TCP worker opens its connection, and computes the
	// gravity_has_* flags, once at fork time and may live for minutes.
	// Reopen when the main process has reloaded the lists since
	if(gravityDB_opened && main_pid() != getpid() &&
	   gravity_generation != counters->regex_change)
	{
		log_debug(DEBUG_DATABASE, "Reopening gravity database after a list reload");
		gravity_generation = counters->regex_change;
		gravityDB_reopen();
	}

	if(gravityDB_opened)
		return true;

	static time_t next_attempt = 0;
	static unsigned int backoff = 1;
	const time_t now = time(NULL);
	// An attempt further away dates from before a backwards clock step
	if(now < next_attempt && next_attempt - now <= GRAVITY_REOPEN_BACKOFF_MAX)
		return false;

	if(!gravityDB_open())
	{
		next_attempt = now + backoff;
		backoff = backoff < GRAVITY_REOPEN_BACKOFF_MAX / 2
		        ? backoff * 2
		        : GRAVITY_REOPEN_BACKOFF_MAX;
		return false;
	}

	backoff = 1;
	next_attempt = 0;

	// The reopen brings back the statements and the gravity_has_exact_*
	// flags; the reload brings back the regexes, the counters->database.*
	// fields and the per-client domain cache
	set_event(RELOAD_GRAVITY);

	return true;
}

// Resolve an exact API identifier to a gravity row, or look up a row by
// ID for the status response and gravity reload. The caller holds the SHM
// lock, so use the resolver's non-waiting connection. Never expand a single
// address to a matching subnet or a client on the same interface. IPv6 and
// MAC addresses match regardless of their case, preferably as given.
int gravityDB_blocking_target(const enum blocking_scope scope, const char *name,
                              const int32_t id, char **label, int64_t *added)
{
	if(!gravity_ensure_open())
		return -2;

	const bool group = scope == BLOCKING_GROUP;
	const char *sql = name != NULL
	                  ? (group ? "SELECT id, name, date_added FROM \"group\" WHERE name = ?"
	                           : "SELECT id, ip, date_added FROM client WHERE ip = ?1 COLLATE NOCASE ORDER BY ip = ?1 DESC LIMIT 1")
	                  : (group ? "SELECT id, name, date_added FROM \"group\" WHERE id = ?"
	                           : "SELECT id, ip, date_added FROM client WHERE id = ?");
	sqlite3_stmt *stmt = NULL;
	int rc = sqlite3_prepare_v2(gravity_db, sql, -1, &stmt, NULL);
	if(rc == SQLITE_OK)
		rc = name != NULL ? sqlite3_bind_text(stmt, 1, name, -1, SQLITE_STATIC)
		                  : sqlite3_bind_int(stmt, 1, id);
	if(rc == SQLITE_OK)
		rc = sqlite3_step(stmt);

	// Only a definite miss (-1) may remove an override on reload. A busy
	// database or an ID that does not fit the SHM representation is an error.
	int result = rc == SQLITE_DONE ? -1 : -2;
	if(rc == SQLITE_ROW)
	{
		const sqlite3_int64 row = sqlite3_column_int64(stmt, 0);
		if(row >= 0 && row <= INT32_MAX)
			result = (int)row;
		if(added != NULL)
			*added = sqlite3_column_int64(stmt, 2);
		if(label != NULL)
		{
			const char *text = (const char *)sqlite3_column_text(stmt, 1);
			if(text == NULL || (*label = strdup(text)) == NULL)
				result = -2;
		}
	}
	sqlite3_finalize(stmt);
	return result;
}

// Determine whether to show IP or hardware address
static const char *show_client_string(const char *hwaddr, const char *hostname,
                                      const char *ip)
{
	if(hostname != NULL && strlen(hostname) > 0)
	{
		// Valid hostname address, display it
		return hostname;
	}
	else if(hwaddr != NULL && strncasecmp(hwaddr, "ip-", 3) != 0)
	{
		// Valid hardware address and not a mock-device
		return hwaddr;
	}

	// Fallback: display IP address
	return ip;
}

// Get associated groups for this client (if defined)
// ftl_db is an open pihole-FTL.db handle to use for the network table
// lookups, or NULL to have each lookup open its own
static bool get_client_groupids(clientsData *client, sqlite3 *ftl_db)
{
	const char *ip = getstr(client->ippos);
	client->flags.found_group = false;
	client->flags.groups_looked_up = true;
	client->groupspos = 0u;
	client->gravity_id = -1;
	update_blocking_exemption(client);

	// Do not proceed when database is not available
	if(!gravityDB_opened && !gravityDB_open())
	{
		log_warn("get_client_groupids(): Gravity database not available");
		return false;
	}

	log_debug(DEBUG_DATABASE, "Querying gravity database for client with IP %s...", ip);

	// Check if client is configured through the client table
	// This will return nothing if the client is unknown/unconfigured
	const char *querystr = "SELECT count(id) matching_count, "
	                       "max(id) chosen_match_id, "
	                       "ip chosen_match_text, "
	                       "group_concat(id) matching_ids, "
	                       "subnet_match(ip,?) matching_bits FROM client "
	                       "WHERE matching_bits > 0 "
	                       "GROUP BY matching_bits "
	                       "ORDER BY matching_bits DESC LIMIT 1;";

	// Prepare query
	int rc = sqlite3_prepare_v2(gravity_db, querystr, -1, &table_stmt, NULL);
	if(rc != SQLITE_OK)
	{
		log_err("get_client_groupids(\"%s\") - SQL error prepare: %s",
		        ip, sqlite3_errstr(rc));
		return false;
	}

	// Bind ipaddr to prepared statement
	if((rc = sqlite3_bind_text(table_stmt, 1, ip, -1, SQLITE_STATIC)) != SQLITE_OK)
	{
		log_err("get_client_groupids(\"%s\"): Failed to bind ip: %s",
		        ip, sqlite3_errstr(rc));
		gravityDB_finalizeTable();
		return false;
	}

	// Perform query
	rc = gravity_step(table_stmt);
	int matching_count = 0, chosen_match_id = -1, matching_bits = 0;
	const char *matching_ids = NULL, *chosen_match_text = NULL;
	if(rc == SQLITE_ROW)
	{
		// There is a record for this client in the database,
		// extract the result (there can be at most one line)
		matching_count = sqlite3_column_int(table_stmt, 0);
		chosen_match_id = sqlite3_column_int(table_stmt, 1);
		chosen_match_text = (const char*)sqlite3_column_text(table_stmt, 2);
		matching_ids = (const char*)sqlite3_column_text(table_stmt, 3);
		matching_bits = sqlite3_column_int(table_stmt, 4);

		if(matching_count == 1)
			// Case matching_count > 1 handled below using logg_subnet_warning()
			log_debug(DEBUG_CLIENTS, "--> Found record for %s in the client table (group ID %d)", ip, chosen_match_id);
	}
	else if(rc == SQLITE_DONE)
	{
		log_debug(DEBUG_CLIENTS, "--> No record for %s in the client table", ip);
	}
	else
	{
		// Error
		log_err("get_client_groupids(\"%s\") - SQL error step: %s",
		        ip, sqlite3_errstr(rc));
		gravityDB_finalizeTable();
		return false;
	}

	if(matching_count > 1)
	{
		// There is more than one configured subnet that matches to current device
		// with the same number of subnet mask bits. This is likely unintended by
		// the user so we issue a warning so they can address it.
		// Example:
		//   Device 10.8.0.22
		//   Client 1: 10.8.0.0/24
		//   Client 2: 10.8.1.0/24
		logg_subnet_warning(ip, matching_count, matching_ids, matching_bits, chosen_match_text, chosen_match_id);
	}

	// Finalize statement
	gravityDB_finalizeTable();

	// If we didn't find an IP address match above, try with MAC address matches
	// 1. Look up MAC address of this client
	//   1.1. Use the MAC known in-memory (kernel neighbor cache, EDNS(0) or
	//        the last neighbor cache parse) if there is one
	//   1.2. Otherwise look up the IP address in the network_addresses
	//        table and get the MAC address from this network_id
	// 2. If found -> Get groups by looking up MAC address in client table
	char hwaddr[MAXMACLEN] = { 0 };
	bool got_hwaddr = false;
	if(chosen_match_id < 0 && config.resolver.macNames.v.b && client->hwlen == 6)
	{
		// The in-memory MAC is updated as soon as a new one is seen, the
		// network_addresses table only when the neighbor cache parse that
		// saw it commits, so it is the fresher of the two
		snprintf(hwaddr, sizeof(hwaddr), "%02X:%02X:%02X:%02X:%02X:%02X",
		         client->hwaddr[0], client->hwaddr[1], client->hwaddr[2],
		         client->hwaddr[3], client->hwaddr[4], client->hwaddr[5]);
		got_hwaddr = true;

		log_debug(DEBUG_CLIENTS, "--> Obtained %s from internal ARP cache", hwaddr);
	}
	else if(chosen_match_id < 0 && config.resolver.macNames.v.b)
	{
		log_debug(DEBUG_CLIENTS, "Querying gravity database for MAC address of %s...", ip);

		// Do the lookup
		got_hwaddr = getMACfromIP(ftl_db, hwaddr, ip);

		if(!got_hwaddr)
		{
			log_debug(DEBUG_CLIENTS, "--> No result.");
		}
		else if(strlen(hwaddr) > 3 && strncasecmp(hwaddr, "ip-", 3) == 0)
		{
			// This is a mock device hardware address, clear it
			memset(hwaddr, 0, sizeof(hwaddr));
			log_debug(DEBUG_CLIENTS, "Skipping mock-device hardware address lookup");
			got_hwaddr = false;
		}

		// Set MAC address from database information as no MAC address is
		// known in-memory so far
		else
		{
			// Proper MAC parsing
			unsigned char data[6];
			const int n = sscanf(hwaddr, "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx",
			                     &data[0], &data[1], &data[2],
			                     &data[3], &data[4], &data[5]);

			// Set hwlen only if we got data
			if(n == 6)
			{
				memcpy(client->hwaddr, data, sizeof(data));
				client->hwlen = sizeof(data);
			}
		}
	}

	// Check if we received a valid MAC address
	// This ensures we skip mock hardware addresses such as "ip-127.0.0.1"
	if(got_hwaddr)
	{
		log_debug(DEBUG_CLIENTS, "--> Querying client table for %s", hwaddr);

		// Check if client is configured through the client table
		// This will return nothing if the client is unknown/unconfigured
		// We use COLLATE NOCASE to ensure the comparison is done case-insensitive
		querystr = "SELECT id FROM client WHERE ip = ? COLLATE NOCASE";

		// Prepare query
		rc = sqlite3_prepare_v2(gravity_db, querystr, -1, &table_stmt, NULL);
		if(rc != SQLITE_OK)
		{
			log_err("get_client_groupids(%s) - SQL error prepare: %s",
			        querystr, sqlite3_errstr(rc));
			return false;
		}

		// Bind hwaddr to prepared statement
		if((rc = sqlite3_bind_text(table_stmt, 1, hwaddr, -1, SQLITE_STATIC)) != SQLITE_OK)
		{
			log_err("get_client_groupids(\"%s\", \"%s\"): Failed to bind hwaddr: %s",
			        ip, hwaddr, sqlite3_errstr(rc));
			gravityDB_finalizeTable();
			return false;
		}

		// Perform query
		rc = gravity_step(table_stmt);
		if(rc == SQLITE_ROW)
		{
			// There is a record for this client in the database,
			// extract the result (there can be at most one line)
			chosen_match_id = sqlite3_column_int(table_stmt, 0);

			log_debug(DEBUG_CLIENTS, "--> Found record for %s in the client table (group ID %d)", hwaddr, chosen_match_id);
		}
		else if(rc == SQLITE_DONE)
		{
			log_debug(DEBUG_CLIENTS, "--> There is no record for %s in the client table", hwaddr);
		}
		else
		{
			// Error
			log_err("get_client_groupids(\"%s\", \"%s\") - SQL error step: %s",
			        ip, hwaddr, sqlite3_errstr(rc));
			gravityDB_finalizeTable();
			return false;
		}

		// Finalize statement and free allocated memory
		gravityDB_finalizeTable();
	}

	// If we did neither find an IP nor a MAC address match above, we try to look
	// up the client using its host name
	// 1. Look up host name address of this client
	// 2. If found -> Get groups by looking up host name in client table
	char hostname[MAXDOMAINLEN] = { 0 };
	bool got_name = false;
	if(chosen_match_id < 0)
	{
		// Prefer the host name resolved in-memory for this client. The
		// resolver thread fills client->namepos asynchronously and clears
		// found_group when it changes (see resolveClients()), so reading
		// it here avoids the one-DBinterval lag of the network_addresses
		// table and re-resolves against the new name on the next query.
		const char *clientName = getstr(client->namepos);
		if(clientName != NULL && clientName[0] != '\0')
		{
			strncpy(hostname, clientName, sizeof(hostname) - 1);
			hostname[sizeof(hostname) - 1] = '\0';
			got_name = true;
			log_debug(DEBUG_CLIENTS, "Using in-memory host name \"%s\" of %s", hostname, ip);
		}
		else
		{
			// Fall back to the network table for clients FTL only knows
			// from imported history (no live query yet, so no name)
			log_debug(DEBUG_CLIENTS, "Querying gravity database for host name of %s...", ip);

			got_name = getNameFromIP(ftl_db, hostname, ip);
			if(!got_name)
				log_debug(DEBUG_CLIENTS, "--> No result.");

			if(got_name && hostname[0] == '\0')
			{
				log_debug(DEBUG_CLIENTS, "Skipping empty host name lookup");
				got_name = false;
			}
		}
	}

	// Check if we received a valid host name
	if(got_name)
	{
		log_debug(DEBUG_CLIENTS, "--> Querying client table for %s", hostname);

		// Check if client is configured through the client table
		// This will return nothing if the client is unknown/unconfigured
		// We use COLLATE NOCASE to ensure the comparison is done case-insensitive
		querystr = "SELECT id FROM client WHERE ip = ? COLLATE NOCASE;";

		// Prepare query
		rc = sqlite3_prepare_v2(gravity_db, querystr, -1, &table_stmt, NULL);
		if(rc != SQLITE_OK)
		{
			log_err("get_client_groupids(%s) - SQL error prepare: %s",
			        querystr, sqlite3_errstr(rc));
			return false;
		}

		// Bind hostname to prepared statement
		if((rc = sqlite3_bind_text(table_stmt, 1, hostname, -1, SQLITE_STATIC)) != SQLITE_OK)
		{
			log_err("get_client_groupids(\"%s\", \"%s\"): Failed to bind hostname: %s",
			        ip, hostname, sqlite3_errstr(rc));
			gravityDB_finalizeTable();
			return false;
		}

		// Perform query
		rc = gravity_step(table_stmt);
		if(rc == SQLITE_ROW)
		{
			// There is a record for this client in the database,
			// extract the result (there can be at most one line)
			chosen_match_id = sqlite3_column_int(table_stmt, 0);

			log_debug(DEBUG_CLIENTS, "--> Found record for %s in the client table (group ID %d)", hostname, chosen_match_id);
		}
		else if(rc == SQLITE_DONE)
		{
			log_debug(DEBUG_CLIENTS, "--> There is no record for %s in the client table", hostname);
		}
		else
		{
			// Error
			log_err("get_client_groupids(\"%s\", \"%s\") - SQL error step: %s",
			        ip, hostname, sqlite3_errstr(rc));
			gravityDB_finalizeTable();
			return false;
		}

		// Finalize statement and free allocated memory
		gravityDB_finalizeTable();
	}

	// If we did neither find an IP nor a MAC address and also no host name
	// match above, we try to look up the client using its interface
	// 1. Look up the interface of this client (FTL isn't aware of it
	//    when creating the client from history data!)
	// 2. If found -> Get groups by looking up interface in client table
	char interface[MAXIFACESTRLEN] = { 0 };
	bool got_iface = false;
	if(chosen_match_id < 0)
	{
		// Prefer the interface the client's queries actually arrive on.
		// It is recorded in-memory on the client's very first query (see
		// _FTL_new_query()), so it is already available here without the
		// one-DBinterval lag of the network_addresses table and lets
		// interface-based group assignment apply from the first query on.
		const char *clientIface = getstr(client->ifacepos);
		if(clientIface != NULL && clientIface[0] != '\0')
		{
			strncpy(interface, clientIface, sizeof(interface) - 1);
			interface[sizeof(interface) - 1] = '\0';
			got_iface = true;
			log_debug(DEBUG_CLIENTS, "Using in-memory interface "INTERFACE_SEP"%s of %s", interface, ip);
		}
		else
		{
			// Fall back to the network table for clients FTL only knows
			// from imported history (no live query yet, so no interface)
			log_debug(DEBUG_CLIENTS, "Querying gravity database for interface of %s...", ip);

			got_iface = getIfaceFromIP(ftl_db, interface, ip);

			if(!got_iface)
				log_debug(DEBUG_CLIENTS, "--> No result.");

			if(got_iface && interface[0] == '\0')
				log_debug(DEBUG_CLIENTS, "Skipping empty interface lookup");
		}
	}

	// Check if we received a valid interface
	if(got_iface)
	{
		log_debug(DEBUG_CLIENTS, "Querying client table for interface "INTERFACE_SEP"%s", interface);

		// Check if client is configured through the client table using its interface
		// This will return nothing if the client is unknown/unconfigured
		// We use the SQLite concatenate operator || to prepace the queried interface by ":"
		// We use COLLATE NOCASE to ensure the comparison is done case-insensitive
		querystr = "SELECT id FROM client WHERE ip = '"INTERFACE_SEP"' || ? COLLATE NOCASE;";

		// Prepare query
		rc = sqlite3_prepare_v2(gravity_db, querystr, -1, &table_stmt, NULL);
		if(rc != SQLITE_OK)
		{
			log_err("get_client_groupids(%s) - SQL error prepare: %s",
			        querystr, sqlite3_errstr(rc));
			return false;
		}

		// Bind interface to prepared statement
		if((rc = sqlite3_bind_text(table_stmt, 1, interface, -1, SQLITE_STATIC)) != SQLITE_OK)
		{
			log_err("get_client_groupids(\"%s\", \"%s\"): Failed to bind interface: %s",
			        ip, interface, sqlite3_errstr(rc));
			gravityDB_finalizeTable();
			return false;
		}

		// Perform query
		rc = gravity_step(table_stmt);
		if(rc == SQLITE_ROW)
		{
			// There is a record for this client in the database,
			// extract the result (there can be at most one line)
			chosen_match_id = sqlite3_column_int(table_stmt, 0);

			log_debug(DEBUG_CLIENTS, "--> Found record for interface "INTERFACE_SEP"%s in the client table (group ID %d)", interface, chosen_match_id);
		}
		else if(rc == SQLITE_DONE)
		{
			log_debug(DEBUG_CLIENTS, "--> There is no record for interface "INTERFACE_SEP"%s in the client table", interface);
		}
		else
		{
			// Error
			log_err("get_client_groupids(\"%s\", \"%s\") - SQL error step: %s",
			        ip, interface, sqlite3_errstr(rc));
			gravityDB_finalizeTable();
			return false;
		}

		// Finalize statement and free allocated memory
		gravityDB_finalizeTable();
	}

	// We use the default group and return early here
	// if above lookups didn't return any results
	// (the client is not configured through the client table)
	if(chosen_match_id < 0)
	{
		log_debug(DEBUG_CLIENTS, "Gravity database: Client %s not found. Using default group.",
		          show_client_string(hwaddr, hostname, ip));

		const int32_t default_group = 0;
		client->groupspos = addintarray(&default_group, 1);
		if(client->groupspos == SIZE_MAX)
		{
			client->groupspos = 0;
			return false;
		}
		client->flags.found_group = true;
		client->gravity_id = chosen_match_id;
		update_blocking_exemption(client);

		return true;
	}

	// Query individual group IDs for this client and store as int array
	querystr = "SELECT group_id FROM client_by_group WHERE client_id = ?;";

	log_debug(DEBUG_CLIENTS, "Querying gravity database for client %s (getting groups)", ip);

	// Prepare query
	rc = sqlite3_prepare_v2(gravity_db, querystr, -1, &table_stmt, NULL);
	if(rc != SQLITE_OK)
	{
		log_err("get_client_groupids(\"%s\", \"%s\", %d) - SQL error prepare: %s",
		        ip, hwaddr, chosen_match_id, sqlite3_errstr(rc));
		sqlite3_finalize(table_stmt);
		return false;
	}

	// Bind client_id to prepared statement
	if((rc = sqlite3_bind_int(table_stmt, 1, chosen_match_id)) != SQLITE_OK)
	{
		log_err("get_client_groupids(\"%s\", \"%s\", %d): Failed to bind chosen_match_id: %s",
		        ip, hwaddr, chosen_match_id, sqlite3_errstr(rc));
		gravityDB_finalizeTable();
		return false;
	}

	// Collect group IDs into a temporary array
	int cap = 4;
	int count = 0;
	int32_t *group_ids = calloc((size_t)cap, sizeof(int32_t));
	if(group_ids == NULL)
	{
		gravityDB_finalizeTable();
		return false;
	}

	while((rc = gravity_step(table_stmt)) == SQLITE_ROW)
	{
		if(count >= cap)
		{
			cap *= 2;
			int32_t *tmp = realloc(group_ids, (size_t)cap * sizeof(int32_t));
			if(tmp == NULL) { free(group_ids); gravityDB_finalizeTable(); return false; }
			group_ids = tmp;
		}
		group_ids[count++] = sqlite3_column_int(table_stmt, 0);
	}

	if(rc == SQLITE_DONE)
	{
		// Store the group IDs in shared memory as an int array
		client->groupspos = addintarray(group_ids, count);
		if(client->groupspos == SIZE_MAX)
		{
			client->groupspos = 0;
			free(group_ids);
			gravityDB_finalizeTable();
			return false;
		}
		client->flags.found_group = true;
		client->gravity_id = chosen_match_id;
		update_blocking_exemption(client);
	}
	else
	{
		log_err("get_client_groupids(\"%s\", \"%s\", %d) - SQL error step: %s",
		        ip, hwaddr, chosen_match_id, sqlite3_errstr(rc));
		free(group_ids);
		gravityDB_finalizeTable();
		return false;
	}
	free(group_ids);
	// Finalize statement
	gravityDB_finalizeTable();

	// Debug logging
	if(config.debug.clients.v.b)
	{
		if(got_iface)
		{
			log_debug(DEBUG_CLIENTS, "Gravity database: Client %s found (identified by interface %s). Using groups (%s)",
			          show_client_string(hwaddr, hostname, ip), interface, fmt_intarray(client->groupspos, (char[256]){0}, 256));
		}
		else
		{
			log_debug(DEBUG_CLIENTS, "Gravity database: Client %s found. Using groups (%s)",
			          show_client_string(hwaddr, hostname, ip), fmt_intarray(client->groupspos, (char[256]){0}, 256));
		}
	}

	// Return success
	return true;
}

// This function is a helper, only called from message-table:logg_subnet_warning()
// Using heap allocations here doesn't matter performance-wise
char *__attribute__ ((malloc)) get_client_names_from_ids(const char *group_ids)
{
	// Build query string to get concatenated groups
	char *querystr = NULL;
	if(asprintf(&querystr, "SELECT GROUP_CONCAT(ip) FROM client "
	                       "WHERE id IN (%s);", group_ids) < 1)
	{
		log_err("group_names(%s) - asprintf() error", group_ids);
		return NULL;
	}

	log_debug(DEBUG_DATABASE, "Querying group names for IDs (%s)", group_ids);

	// Prepare query. Use a dedicated statement instead of the shared
	// thread-local table_stmt: our caller get_client_groupids() still has
	// its own table_stmt query open when it calls us, so reusing it would
	// leak that statement and clobber the shared pointer.
	sqlite3_stmt *stmt = NULL;
	int rc = sqlite3_prepare_v2(gravity_db, querystr, -1, &stmt, NULL);
	if(rc != SQLITE_OK){
		log_err("get_client_groupids(%s) - SQL error prepare: %s",
		        querystr, sqlite3_errstr(rc));
		free(querystr);
		return strdup("N/A");
	}

	// Perform query
	char *result = NULL;
	rc = sqlite3_step(stmt);
	if(rc == SQLITE_ROW)
	{
		// There is a record for this client in the database
		result = strdup((const char*)sqlite3_column_text(stmt, 0));
		if(result == NULL)
			result = strdup("N/A");
	}
	else if(rc == SQLITE_DONE)
	{
		// Found no record for this client in the database
		// -> No associated groups
		result = strdup("N/A");
	}
	else
	{
		log_err("group_names(%s) - SQL error step: %s",
		        querystr, sqlite3_errstr(rc));
		sqlite3_finalize(stmt);
		free(querystr);
		return strdup("N/A");
	}
	// Finalize statement
	sqlite3_finalize(stmt);
	free(querystr);
	return result;
}

// Prepare statements for scanning allow- and denylist as well as gravit for one client
bool gravityDB_prepare_client_statements(clientsData *client)
{
	// Return early if gravity database is not available
	if(!gravityDB_opened && !gravityDB_open())
		return false;

	const char *clientip = getstr(client->ippos);

	log_debug(DEBUG_DATABASE, "Initializing gravity statements for %s", clientip);

	// Get associated groups for this client (if defined)
	if(!client->flags.found_group)
	{
		const size_t old_groupspos = client->groupspos;
		const bool first_lookup = !client->flags.groups_looked_up;
		if(!get_client_groupids(client, NULL))
			return false;

		// Decisions cached for this client were taken with its previous
		// groups, which a first lookup does not have. addintarray()
		// deduplicates, so an unchanged group set keeps its position
		if(!first_lookup && client->groupspos != old_groupspos)
			FTL_reset_client_domain_data(client->id);
	}

	return true;
}

// Finalize non-NULL prepared statements and set them to NULL for a given client
static inline void gravityDB_finalize_client_statements(clientsData *client)
{
	log_debug(DEBUG_DATABASE, "Finalizing gravity data for %s", getstr(client->ippos));

	// Unset group found property to trigger a check next time the
	// client sends a query
	client->flags.found_group = false;
}

// Close gravity database connection
void gravityDB_close(void)
{
	// Return early if gravity database is not available
	if(!gravityDB_opened)
		return;

	// Finalize prepared list statements for all clients. The client data
	// lives in shared memory and is owned by the main process, a forked
	// TCP worker closing its private connection leaves it untouched
	if(main_pid() == getpid())
	{
		for(unsigned int clientID = 0; clientID < counters->clients; clientID++)
		{
			clientsData *client = getClient(clientID, true);
			if(client != NULL)
				gravityDB_finalize_client_statements(client);
		}
	}

	// Reset carray bind cache (statements are about to be finalized)
	last_bound_gravity = 0;
	last_bound_antigravity = 0;
	last_bound_allowlist = 0;
	last_bound_denylist = 0;
	last_ptr_gravity = NULL;
	last_ptr_antigravity = NULL;
	last_ptr_allowlist = NULL;
	last_ptr_denylist = NULL;

	// Finalize all shared statements
	sqlite3_stmt **shared[] = {
		&gravity_shared_stmt, &antigravity_shared_stmt,
		&allowlist_shared_stmt, &denylist_shared_stmt,
	};
	for(unsigned int i = 0; i < sizeof(shared)/sizeof(shared[0]); i++)
	{
		if(*shared[i] != NULL)
		{
			sqlite3_finalize(*shared[i]);
			*shared[i] = NULL;
		}
	}

	// Close table
	log_debug(DEBUG_ANY, "Closing gravity database");
	// Only the shared statements are finalized above, a table cursor handed to
	// an API thread by gravityDB_readTable() may still be open. dbclose_handle()
	// would finalize it under that thread's feet, and sqlite3_close() would
	// refuse and leave us with a connection - and its mmap - nobody can release.
	// _v2 hands the connection over: it goes away once that cursor is finalized
	const int rc = sqlite3_close_v2(gravity_db);
	if(rc != SQLITE_OK)
		log_err("gravityDB_close() - Cannot close gravity database: %s", sqlite3_errstr(rc));
	gravity_db = NULL;
	gravityDB_opened = false;
}

// Prepare a SQLite3 statement which can be used by gravityDB_getDomain() to get
// blocking domains from a table which is specified when calling this function
bool gravityDB_getTable(const unsigned char list)
{
	if(!gravityDB_opened && !gravityDB_open())
	{
		log_err("gravityDB_getTable(%u): Gravity database not available", list);
		return false;
	}

	// Checking for smaller than GRAVITY_LIST is omitted due to list being unsigned
	if(list >= UNKNOWN_TABLE)
	{
		log_warn("gravityDB_getTable(%u): Requested list is not known!", list);
		return false;
	}

	const char *querystr = NULL;
	// Build correct query string to be used depending on list to be read
	// We GROUP BY id as the view also includes the group_id leading to possible duplicates
	// when domains are included in more than one group
	if(list == GRAVITY_TABLE)
		querystr = "SELECT DISTINCT domain FROM vw_gravity";
	else if(list == ANTIGRAVITY_TABLE)
		querystr = "SELECT DISTINCT domain FROM vw_antigravity";
	else if(list == EXACT_DENY_TABLE)
		querystr = "SELECT domain, id FROM vw_denylist GROUP BY id";
	else if(list == EXACT_ALLOW_TABLE)
		querystr = "SELECT domain, id FROM vw_allowlist GROUP BY id";
	else if(list == REGEX_DENY_TABLE)
		querystr = "SELECT domain, id, group_concat(group_id) FROM vw_regex_denylist GROUP BY id";
	else if(list == REGEX_ALLOW_TABLE)
		querystr = "SELECT domain, id, group_concat(group_id) FROM vw_regex_allowlist GROUP BY id";

	// Prepare SQLite3 statement
	int rc = sqlite3_prepare_v2(gravity_db, querystr, -1, &table_stmt, NULL);
	if(rc != SQLITE_OK)
	{
		log_err("readGravity(%s) - SQL error prepare: %s", querystr, sqlite3_errstr(rc));
		gravityDB_close();
		return false;
	}

	// Free allocated memory and return success
	return true;
}

// Get a single domain from a running SELECT operation
// This function returns a pointer to a string as long as there are domains
// available. Once we reached the end of the table, it returns NULL. It also
// returns NULL when it encounters an error (e.g., on reading errors). Errors
// are logged to FTL.log
// This function is performance critical as it might be called millions of times
// for large blocking lists
inline const char* gravityDB_getDomain(int *rowid)
{
	// Perform step
	const int rc = gravity_step(table_stmt);

	// Valid row
	if(rc == SQLITE_ROW)
	{
		const char* domain = (char*)sqlite3_column_text(table_stmt, 0);
		if(rowid != NULL)
			*rowid = sqlite3_column_int(table_stmt, 1);
		return domain;
	}

	// Check for error. An error happened when the result is neither
	// SQLITE_ROW (we returned earlier in this case), nor
	// SQLITE_DONE (we are finished reading the table)
	if(rc != SQLITE_DONE)
	{
		log_err("gravityDB_getDomain() - SQL error step: %s", sqlite3_errstr(rc));
		if(rowid != NULL)
			*rowid = -1;
		return NULL;
	}

	// Finished reading, nothing to get here
	if(rowid != NULL)
		*rowid = -1;
	return NULL;
}

// Get the comma-separated groups of the regex last returned by
// gravityDB_getDomain(), NULL if it is in no group
const char *gravityDB_getGroups(void)
{
	return (const char*)sqlite3_column_text(table_stmt, 2);
}

// Finalize statement of a gravity database transaction
void gravityDB_finalizeTable(void)
{
	if(!gravityDB_opened || table_stmt == NULL)
		return;

	// Finalize statement
	sqlite3_finalize(table_stmt);
	table_stmt = NULL;
}

// Get number of domains in a specified table of the gravity database We return
// the constant DB_FAILED and log to FTL.log if we encounter any error
int gravityDB_count(const enum gravity_tables list, const bool total)
{
	if(!gravityDB_opened && !gravityDB_open())
	{
		log_warn("gravityDB_count(%d): Gravity database not available", list);
		return DB_FAILED;
	}

	const char *querystr = NULL;
	// Build query string to be used depending on list to be read
	switch (list)
	{
		case GRAVITY_TABLE:
			// We get the number of unique gravity domains as counted and stored by gravity. Counting the number
			// of distinct domains in the gravity table may take up to several minutes for very large blocking lists on
			// very low-end devices such as the Raspierry Pi Zero
			querystr = "SELECT value FROM info WHERE property = 'gravity_count';";
			break;
		case ANTIGRAVITY_TABLE:
			// We get the number of unique antigravity domains as counted and stored by gravity
			querystr = "SELECT value FROM info WHERE property = 'antigravity_count';";
			break;
		case EXACT_DENY_TABLE:
			querystr = total ? "SELECT COUNT(*) FROM domainlist WHERE type = 1"
			                 : "SELECT COUNT(*) FROM domainlist WHERE type = 1 AND enabled = 1";
			break;
		case EXACT_ALLOW_TABLE:
			querystr = total ? "SELECT COUNT(*) FROM domainlist WHERE type = 0"
			                 : "SELECT COUNT(*) FROM domainlist WHERE type = 0 AND enabled = 1";
			break;
		case REGEX_DENY_TABLE:
			querystr = total ? "SELECT COUNT(*) FROM domainlist WHERE type = 3"
			                 : "SELECT COUNT(*) FROM domainlist WHERE type = 3 AND enabled = 1";
			break;
		case REGEX_ALLOW_TABLE:
			querystr = total ? "SELECT COUNT(*) FROM domainlist WHERE type = 2"
			                 : "SELECT COUNT(*) FROM domainlist WHERE type = 2 AND enabled = 1";
			break;
		case CLIENTS_TABLE:
			querystr = "SELECT COUNT(1) FROM client";
			break;
		case GROUPS_TABLE:
			querystr = "SELECT COUNT(1) FROM \"group\" WHERE enabled != 0";
			break;
		case ADLISTS_TABLE:
			querystr = "SELECT COUNT(1) FROM adlist WHERE enabled != 0";
			break;
		case UNKNOWN_TABLE:
			log_err("List type %u unknown!", list);
			gravityDB_close();
			return DB_FAILED;
	}

	// Prepare query
	int rc = sqlite3_prepare_v2(gravity_db, querystr, -1, &table_stmt, NULL);
	if(rc != SQLITE_OK){
		log_err("gravityDB_count(%s) - SQL error prepare %s", querystr, sqlite3_errstr(rc));
		gravityDB_finalizeTable();
		gravityDB_close();
		return DB_FAILED;
	}

	// Perform query
	rc = gravity_step(table_stmt);
	if(rc != SQLITE_ROW){
		log_err("gravityDB_count(%s) - SQL error step %s", querystr, sqlite3_errstr(rc));

		if(list == GRAVITY_TABLE)
			log_warn("Count of gravity domains not available. Please run pihole -g");

		gravityDB_finalizeTable();
		gravityDB_close();
		return DB_FAILED;
	}

	// Get result when there was no error
	const int result = sqlite3_column_int(table_stmt, 0);
	log_debug(DEBUG_DATABASE, "Found %d distinct rows in gravity table %s", result, tablename[list]);

	// Finalize statement
	gravityDB_finalizeTable();

	// Return result
	return result;
}

static enum db_result domain_in_list(const char *domain, sqlite3_stmt *stmt, const char *listname, int *domain_id)
{
	// Do not try to bind text to statement when database is not available
	if(!gravityDB_opened && !gravityDB_open())
	{
		log_err("domain_in_list(\"%s\", %p, %s): Gravity database not available",
		        domain, stmt, listname);
		return LIST_NOT_AVAILABLE;
	}

	int rc;
	// Bind domain to prepared statement
	// SQLITE_STATIC: Use the string without first duplicating it internally.
	// We can do this as domain has dynamic scope that exceeds that of the binding.
	// We need to bind the domain only once:
	//     When the same named SQL parameter is used more than once, second and
	//     subsequent occurrences have the same index as the first occurrence.
	//     (https://www.sqlite.org/c3ref/bind_blob.html)
	if((rc = sqlite3_bind_text(stmt, 1, domain, -1, SQLITE_STATIC)) != SQLITE_OK)
	{
		log_err("domain_in_list(\"%s\", %p, %s): Failed to bind domain: %s",
		        domain, stmt, listname, sqlite3_errstr(rc));
		return LIST_NOT_AVAILABLE;
	}

	// Perform step
	rc = gravity_step(stmt);
	if(rc == SQLITE_BUSY)
	{
		// Database is busy
		log_warn("domain_in_list(\"%s\", %p, %s): Database is busy, assuming domain is NOT on list",
		         domain, stmt, listname);
		sqlite3_reset(stmt);
		return LIST_NOT_AVAILABLE;
	}
	else if(rc != SQLITE_ROW && rc != SQLITE_DONE)
	{
		// Any return code that is neither SQLITE_BUSY not SQLITE_ROW
		// is a real error we should log
		log_err("domain_in_list(\"%s\", %p, %s): Failed to perform step: %s",
		        domain, stmt, listname, sqlite3_errstr(rc));
		sqlite3_reset(stmt);
		return LIST_NOT_AVAILABLE;
	}

	// Get result of query (if available)
	const int result = (rc == SQLITE_ROW) ? sqlite3_column_int(stmt, 0) : -1;
	if(domain_id != NULL)
		*domain_id = result;

	log_debug(DEBUG_DATABASE, "domain_in_list(\"%s\", %p, %s): %d", domain, stmt, listname, result);

	// The sqlite3_reset() function is called to reset a prepared statement
	// object back to its initial state, ready to be re-executed. Note: Any SQL
	// statement variables that had values bound to them using the
	// sqlite3_bind_*() API retain their values.
	sqlite3_reset(stmt);

	// Return if domain was found in current table
	return (rc == SQLITE_ROW) ? FOUND : NOT_FOUND;
}

void gravityDB_reload_groups(clientsData *client)
{
	// Re-resolve the client's groups. finalize clears found_group so
	// prepare re-runs get_client_groupids() for the (possibly different)
	// group set.
	gravityDB_finalize_client_statements(client);
	gravityDB_prepare_client_statements(client);
}

// Re-resolve the client's groups if an identity change cleared found_group.
// in_allowlist() and in_denylist() return early when their list is empty, so
// this must run before the regex checks, which match the client's groups
void gravityDB_ensure_client_groups(clientsData *client)
{
	if(client->flags.found_group || !gravity_ensure_open())
		return;

	gravityDB_prepare_client_statements(client);
}

enum db_result in_allowlist(const char *domain, DNSCacheData *dns_cache, clientsData *client)
{
	// Before anything else: the flags and statements checked below are set
	// up by gravityDB_open(), so a database that is shut has to be given a
	// chance to come back rather than being read as "no entries"
	if(!gravity_ensure_open())
		return LIST_NOT_AVAILABLE;

	// Skip when no exact allowlist entries exist (common for most users)
	if(!gravity_has_exact_allowlist)
		return NOT_FOUND;

	// Check shared statement availability
	if(allowlist_shared_stmt == NULL)
		return LIST_NOT_AVAILABLE;

	// Ensure client's groups are resolved
	if(!client->flags.found_group && !gravityDB_prepare_client_statements(client))
	{
		log_err("Gravity database not available (allowlist)");
		return LIST_NOT_AVAILABLE;
	}

	// Bind client's group_id array via carray (skips rebind for same client)
	sqlite3_stmt *stmt = allowlist_shared_stmt;
	if(bind_client_groups(stmt, client->groupspos, &last_bound_allowlist, &last_ptr_allowlist) == NULL)
		return NOT_FOUND;
	enum db_result result;
	GRAVITY_TIMED_LOOKUP(result, domain_in_list(domain, stmt, "allowlist", &dns_cache->list_id),
	                     GRAVITY_STATS_ALLOWLIST);
	return result;
}

cJSON *gen_abp_patterns(const char *domain)
{
	// Return early if ABP patterns are not used
	if(!gravity_abp_format)
		return NULL;

	// Make a private copy of the domain we will slowly truncate while
	// extracting the individual components below
	char domainBuf[256];
	strncpy(domainBuf, domain, sizeof(domainBuf) - 1);
	domainBuf[sizeof(domainBuf) - 1] = '\0';

	// Buffer to hold the constructed (sub)domain in ABP format
	// NOTE: the leading "@@" must be removed for gravity matches when used
	//       in other functions
	const char abp_template[] = "@@||";
	const size_t intro_len = sizeof(abp_template) - 1;
	char abpDomain[512];
	// Prime abp matcher with minimal content
	strncpy(abpDomain, abp_template, sizeof(abpDomain) - 1);
	abpDomain[sizeof(abpDomain) - 1] = '\0';

	// Get number of domain parts (equals the number of dots + 1)
	unsigned int N = 1u;
	for(const char *p = domainBuf; *p != '\0'; p++)
		if(*p == '.')
			N++;

	// Loop over domain parts, building matcher from the TLD
	// going down into domain and subdomains one by one
	cJSON *patterns = cJSON_CreateArray();
	while(N-- > 0)
	{
		// Get domain to the *last* occurrence of '.'
		char *ptr = strrchr(domainBuf, '.');

		// If there are no '.' left in the domain buffer, we use the
		// remainder which is the left-most domain component
		if(ptr == NULL)
			ptr = domainBuf;

		// Get size of this component...
		const size_t component_size = strlen(ptr);
		// ... and use it to create a "gap" of the right size in our ABP
		// format buffer
		// Insert the domain component into the gap
		if(ptr[0] == '.')
		{
			// If the component starts with a dot, we need
			// to skip it when copying it into the ABP buffer
			// Move excluding initial "(@@)||" but including final \0 (strlen-intro_len+1 = strlen-1)
			// Example: We need to insert "defg." into "||abc^:
			//                111
			//      0123456789012
			//      @@||abc^
			// to:  @@||_____abc^ (_ = space made by memmove), because strlen("defg.") = 5
			memmove(abpDomain + intro_len + (component_size - 1), abpDomain + intro_len, strlen(abpDomain) - (intro_len - 1));
			// Copy component bytes, we use component_size - 1
			// because we exclude the trailing null-byte (we insert
			// in the middle of the other string)
			// Example: We need to insert "defg." into "||___abc^:
			//                111
			//      0123456789012
			//      @@||_____abc^
			// to:  @@||defg.abc^
			memcpy(abpDomain + intro_len, ptr + 1, component_size - 1);
		}
		else
		{
			// Otherwise, we copy the component as-is
			// Example: We need to insert "abc" into "||^:
			//                1
			//      01234567890
			//      @@||^
			// to:  @@||___^ (_ = space made by memmove), because strlen("abc") = 3
			memmove(abpDomain + intro_len + component_size, abpDomain + intro_len, strlen(abpDomain) - (intro_len - 1));
			// Copy component bytes (excl. trailing null-byte)
			// Example: We need to insert "abc" into "||___^:
			//                1
			//      01234567890
			//      @@||___^
			// to:  @@||abc^
			memcpy(abpDomain + intro_len, ptr, component_size);
		}

		// Append final "^" to the pattern
		const size_t final_pos = strlen(abpDomain);
		if(final_pos > 0 && abpDomain[final_pos - 1] != '^')
		{
			log_debug(DEBUG_QUERIES, "Appending ^ to \"%s\"", abpDomain);
			abpDomain[final_pos] = '^';
			abpDomain[final_pos + 1] = '\0';
		}

		// Add the current ABP domain to the list of patterns
		cJSON_AddItemToArray(patterns, cJSON_CreateString(abpDomain));
		log_debug(DEBUG_QUERIES, "ABP pattern matcher %u: \"%s\"", N, abpDomain);

		// Truncate the domain buffer to the left of the
		// last dot, effectively removing the last component
		const ssize_t truncate_pos = strlen(domainBuf) - component_size;
		if(truncate_pos < 1)
			// This was already the last iteration
			break;

		// Put a null-byte at the truncation position
		domainBuf[truncate_pos] = '\0';

		// Move the ABP buffer to the right by one byte ...
		memmove(abpDomain + intro_len + 1, abpDomain + intro_len, strlen(abpDomain));
		// ... and insert '.' for the next iteration
		abpDomain[intro_len] = '.';
	}

	return patterns;
}

// Lazily compute the ABP suffix offsets for the given domain. Each offset
// points to the start of a domain suffix (TLD-first order).
// Example: "ads.tracking.example.com" yields offsets for
//   "com", "example.com", "tracking.example.com", "ads.tracking.example.com"
static void gen_abp_offsets(const char *domain, struct abp_patterns *abp)
{
	abp->generated = true;

	if(!gravity_abp_format)
	{
		abp->count = 0;
		return;
	}

	// First pass: collect suffix start positions in forward order
	// (full-domain first, then after each dot)
	const size_t domain_len = strlen(domain);
	unsigned int fwd[ABP_MAX_SUFFIXES];
	unsigned int n = 0;
	fwd[n++] = 0; // full domain
	for(const char *p = domain; *p != '\0' && n < ABP_MAX_SUFFIXES; p++)
	{
		if(*p == '.')
			fwd[n++] = (unsigned int)(p - domain + 1);
	}

	// Reverse to TLD-first order (matching original gen_abp_patterns
	// behaviour); pre-compute each suffix length from the single strlen above.
	abp->count = n;
	for(unsigned int i = 0; i < n; i++)
	{
		abp->offsets[i] = fwd[n - 1 - i];
		abp->lengths[i] = (unsigned int)(domain_len - fwd[n - 1 - i]);
	}
}

enum db_result in_gravity(const char *domain, struct abp_patterns *abp, clientsData *client, const bool antigravity, int *domain_id)
{
	// See in_allowlist()
	if(!gravity_ensure_open())
		return LIST_NOT_AVAILABLE;

	// Skip antigravity check entirely when no allow-adlists exist
	if(antigravity && !gravity_has_antigravity)
		return NOT_FOUND;

	// Shared statements must be available
	if(gravity_shared_stmt == NULL || antigravity_shared_stmt == NULL)
		return LIST_NOT_AVAILABLE;

	// Time the non-step wrapper work (group re-check, per-client statement
	// prepare, carray bind). The step itself is already timed separately
	// by GRAVITY_TIMED_LOOKUP below. This slot closes the accounting gap
	// between CDB_GRAVITY (whole-function) and the step measurement so
	// we can localize the 1-2 ms tail seen in production.
	GRAVITY_PERF_START(_ig_setup_ts);

	// Get list name for debug logging and domain_in_list()
	const char *listname = antigravity ? "antigravity" : "gravity";

	// Ensure client's groups are resolved
	if(!client->flags.found_group && !gravityDB_prepare_client_statements(client))
	{
		log_err("Gravity database not available (%s)", listname);
		return LIST_NOT_AVAILABLE;
	}

	// Bind client's group_id array via carray (skips rebind for same client).
	// The view's JOINs live-check adlist.enabled and group.enabled on every query.
	sqlite3_stmt *stmt = antigravity ? antigravity_shared_stmt : gravity_shared_stmt;
	size_t *last = antigravity ? &last_bound_antigravity : &last_bound_gravity;
	const int32_t **last_p = antigravity ? &last_ptr_antigravity : &last_ptr_gravity;
	if(bind_client_groups(stmt, client->groupspos, last, last_p) == NULL)
		return NOT_FOUND;

	GRAVITY_PERF_END(_ig_setup_ts, GRAVITY_STATS_IG_WRAPPER);

	// Check if domain is exactly in gravity list
	enum db_result exact_match;
	const unsigned int _slot = antigravity ? GRAVITY_STATS_ANTIGRAVITY : GRAVITY_STATS_GRAVITY;
	GRAVITY_TIMED_LOOKUP(exact_match, domain_in_list(domain, stmt, listname, domain_id), _slot);
	log_debug(DEBUG_QUERIES, "Checking if \"%s\" is in %s (exact): %s",
	          domain, listname, exact_match == FOUND ? "yes" : "no");
	// Return for anything else than "not found" (e.g. "found" or "list not available")
	if(exact_match != NOT_FOUND)
		return exact_match;

	// Return early if we are not supposed to check for ABP-style regex
	// matches. This needs to be enabled in the config file as it is
	// computationally expensive and not needed in most cases (HOSTS lists).
	if(!gravity_abp_format)
		return NOT_FOUND;

	// Lazily compute suffix offsets on first need. This avoids any work
	// when the exact match above already decided the result.
	if(!abp->generated)
		gen_abp_offsets(domain, abp);

	// Check each ABP-style suffix pattern against the (anti)gravity list.
	// Patterns are built on the fly in a stack buffer, avoiding any heap
	// allocation that the old cJSON-based approach required.
	const char *prefix = antigravity ? "@@||" : "||";
	const size_t prefix_len = antigravity ? 4u : 2u;
	for(unsigned int i = 0; i < abp->count; i++)
	{
		char pattern[MAXDOMAINLEN + 8]; // "@@||" + domain + "^" + NUL
		// Build pattern manually: prefix + domain-suffix + "^" + NUL
		// Avoids snprintf format-string overhead for this tight inner loop.
		const size_t suffix_len = abp->lengths[i];
		memcpy(pattern, prefix, prefix_len);
		memcpy(pattern + prefix_len, domain + abp->offsets[i], suffix_len);
		pattern[prefix_len + suffix_len] = '^';
		pattern[prefix_len + suffix_len + 1] = '\0';

		log_debug(DEBUG_QUERIES, "Checking if \"%s\" is in %s (ABP)",
		          pattern, listname);

		// Check domain pattern against database
		const unsigned int _abp_slot = antigravity ? GRAVITY_STATS_ANTIGRAVITY_ABP : GRAVITY_STATS_GRAVITY_ABP;
		enum db_result abp_match;
		GRAVITY_TIMED_LOOKUP(abp_match, domain_in_list(pattern, stmt, listname, domain_id), _abp_slot);
		if(abp_match != NOT_FOUND)
			return abp_match;
	}

	// Domain not found in gravity list
	return NOT_FOUND;
}

enum db_result in_denylist(const char *domain, DNSCacheData *dns_cache, clientsData *client)
{
	// See in_allowlist()
	if(!gravity_ensure_open())
		return LIST_NOT_AVAILABLE;

	// Skip when no exact denylist entries exist (common for most users)
	if(!gravity_has_exact_denylist)
		return NOT_FOUND;

	// Check shared statement availability
	if(denylist_shared_stmt == NULL)
		return LIST_NOT_AVAILABLE;

	// Ensure client's groups are resolved
	if(!client->flags.found_group && !gravityDB_prepare_client_statements(client))
	{
		log_err("Gravity database not available (denylist)");
		return LIST_NOT_AVAILABLE;
	}

	// Bind client's group_id array via carray (skips rebind for same client)
	sqlite3_stmt *stmt = denylist_shared_stmt;
	if(bind_client_groups(stmt, client->groupspos, &last_bound_denylist, &last_ptr_denylist) == NULL)
		return NOT_FOUND;

	enum db_result result;
	GRAVITY_TIMED_LOOKUP(result, domain_in_list(domain, stmt, "denylist", &dns_cache->list_id),
	                     GRAVITY_STATS_DENYLIST);
	return result;
}

// Dump per-operation gravity lookup statistics to the log (INFO level) and
// reset the counters. Intended to be called every 5 minutes from the DB thread.
void gravityDB_dump_perf_stats(void)
{
	const char * const names[GRAVITY_STATS_COUNT] = {
	                                "gravity (exact)", "antigravity (exact)",
	                                "gravity (ABP)", "antigravity (ABP)",
	                                "denylist", "allowlist",
	                                "in_gravity wrapper (non-step)" };
	for(unsigned int i = 0; i < GRAVITY_STATS_COUNT; i++)
	{
		if(gravity_perf[i].calls == 0)
		{
			log_debug(DEBUG_PERFORMANCE, "Gravity lookup stats [%s]: no calls in last 5 minutes", names[i]);
			continue;
		}
		log_debug(DEBUG_PERFORMANCE,
		          "Gravity lookup stats [%s]: %"PRIu64" calls, "
		          "avg %.1f us, max %.1f us, "
		          "%"PRIu64" slow (>1ms, %.1f%%)",
		          names[i],
		          gravity_perf[i].calls,
		          (double)gravity_perf[i].total_us / (double)gravity_perf[i].calls,
		          (double)gravity_perf[i].max_us,
		          gravity_perf[i].slow,
		          100.0 * (double)gravity_perf[i].slow / (double)gravity_perf[i].calls);
	}
	// Reset counters for the next 5-minute window
	memset(gravity_perf, 0, sizeof(gravity_perf));
}

// Writes get their own connection. sqlite3_busy_handler() is a property of the
// connection, and the shared one is deliberately left without one so a DNS
// lookup never waits for the database (see gravityDB_open()). A write does want
// to wait: the database thread reads gravity.db once per second in
// gravity_updated(), and a COMMIT meeting that reader fails outright otherwise
sqlite3 *gravityDB_write_open(const char **message)
{
	sqlite3 *db = NULL;
	const int rc = sqlite3_open_v2(config.files.gravity.v.s, &db, SQLITE_OPEN_READWRITE, NULL);
	if(rc != SQLITE_OK || db == NULL)
	{
		log_err("gravityDB_write_open() - SQL error open: %s", sqlite3_errstr(rc));
		if(message != NULL)
			*message = "Cannot open gravity database for writing";
		sqlite3_close(db);
		return NULL;
	}

	if(sqlite3_busy_handler(db, sqliteBusyCallback, NULL) != SQLITE_OK)
		log_err("gravityDB_write_open() - Cannot set busy handler: %s", sqlite3_errmsg(db));

	return db;
}

// Called with SHM locked. Wait for other writers without blocking DNS, the
// RESERVED lock still lets the resolver read. SHM is taken back before any
// page is written, as a spill or COMMIT locks the resolver out
bool gravityDB_write_begin(sqlite3 *db)
{
	unlock_shm();
	const int rc = sqlite3_exec(db, "BEGIN IMMEDIATE TRANSACTION;", NULL, NULL, NULL);
	lock_shm();
	return rc == SQLITE_OK;
}

// A copy of url without any user:pass@ to be freed, NULL when out of memory
char *strip_url_userinfo(const char *url)
{
	const char *host = url != NULL ? strstr(url, "://") : NULL;
	if(host == NULL)
		return url != NULL ? strdup(url) : NULL;
	host += 3;
	const char *at = NULL;
	for(const char *p = host; *p && *p != '/' && *p != '?' && *p != '#'; p++)
		if(*p == '@')
			at = p;
	if(at == NULL)
		return strdup(url);

	const size_t prefix = host - url;
	char *clean = calloc(prefix + strlen(at + 1) + 1, 1);
	if(clean != NULL)
	{
		memcpy(clean, url, prefix);
		strcat(clean, at + 1);
	}
	return clean;
}

// Return the spelling an exact domain is stored in: Punycode, lowercase. Rows
// written by other tools may have a different one. The caller frees the result
char *gravityDB_exact_domain(const char *domain, int *error)
{
	char *stored = NULL;
	bool ascii = true;
	for(const char *p = domain; *p && ascii; p++)
		ascii = (unsigned char)*p <= 0x7f;

	int rc = IDN2_OK;
	if(!ascii)
		rc = idn2_to_ascii_lz(domain, &stored, IDN2_NFC_INPUT | IDN2_NONTRANSITIONAL);
	else if((stored = strdup(domain)) == NULL)
		rc = IDN2_MALLOC;

	if(error != NULL)
		*error = rc;
	if(rc != IDN2_OK)
		return NULL;

	for(char *p = stored; *p; p++)
		*p = tolower((unsigned char)*p);
	return stored;
}

static bool addToTable(sqlite3 *db, const enum gravity_list_type listtype, tablerow *row,
                       const char **message, const enum http_method method)
{
	if(db == NULL)
	{
		*message = "Database not available";
		return false;
	}

	switch (listtype)
	{
		case GRAVITY_DOMAINLIST_ALLOW_EXACT:
			row->type_int = 0;
			break;
		case GRAVITY_DOMAINLIST_DENY_EXACT:
			row->type_int = 1;
			break;
		case GRAVITY_DOMAINLIST_ALLOW_REGEX:
			row->type_int = 2;
			break;
		case GRAVITY_DOMAINLIST_DENY_REGEX:
			row->type_int = 3;
			break;
		case GRAVITY_GRAVITY:
			row->type_int = 0;
			break;
		case GRAVITY_ANTIGRAVITY:
			row->type_int = 1;
			break;

		// Nothing to be done for these tables
		case GRAVITY_GROUPS:
		case GRAVITY_ADLISTS:
		case GRAVITY_ADLISTS_BLOCK:
		case GRAVITY_ADLISTS_ALLOW:
		case GRAVITY_CLIENTS:
			break;

		// Aggregate types are not handled by this routine
		case GRAVITY_DOMAINLIST_ALLOW_ALL:
		case GRAVITY_DOMAINLIST_DENY_ALL:
		case GRAVITY_DOMAINLIST_ALL_EXACT:
		case GRAVITY_DOMAINLIST_ALL_REGEX:
		case GRAVITY_DOMAINLIST_ALL_ALL:
			return false;
	}

	// Prepare SQLite statement
	sqlite3_stmt* stmt = NULL;
	const char *querystr;
	if(method == HTTP_POST) // Create NEW entry, error if existing
	{
		// The item is the item for all POST requests
		if(listtype == GRAVITY_GROUPS)
		{
			querystr = "INSERT INTO \"group\" (name,enabled,description) VALUES (:item,:enabled,:comment);";
		}
		else if(listtype == GRAVITY_ADLISTS ||
		        listtype == GRAVITY_ADLISTS_BLOCK ||
		        listtype == GRAVITY_ADLISTS_ALLOW)
		{
			querystr = "INSERT INTO adlist (address,enabled,comment,type) VALUES (:item,:enabled,:comment,:type);";
		}
		else if(listtype == GRAVITY_CLIENTS)
		{
			querystr = "INSERT INTO client (ip,comment) VALUES (:item,:comment);";
		}
		else // domainlist
		{
			querystr = "INSERT INTO domainlist (domain,type,enabled,comment) VALUES (:item,:type,:enabled,:comment);";
		}
	}
	else
	{	// Create new or replace existing entry, no error if existing
		// We UPSERT here to avoid violating FOREIGN KEY constraints
		if(listtype == GRAVITY_GROUPS)
			if(row->name == NULL || strcmp(row->name, row->item) == 0)
			{
				// Name is not to be changed
				querystr = "INSERT INTO \"group\" (name,enabled,description) VALUES (:item,:enabled,:comment) "
				           "ON CONFLICT(name) DO UPDATE SET enabled = :enabled, description = CASE WHEN :keep THEN description ELSE :comment END;";
			}
			else
			{
				querystr = "UPDATE \"group\" SET name = :name, enabled = :enabled, description = :comment "
				           "WHERE name = :item";
			}
		else if(listtype == GRAVITY_ADLISTS ||
		        listtype == GRAVITY_ADLISTS_BLOCK ||
		        listtype == GRAVITY_ADLISTS_ALLOW)
			querystr = "INSERT INTO adlist (address,enabled,comment,type) VALUES (:item,:enabled,:comment,:type) "\
			           "ON CONFLICT(address,type) DO UPDATE SET enabled = :enabled, comment = CASE WHEN :keep THEN comment ELSE :comment END, type = :type;";
		else if(listtype == GRAVITY_CLIENTS)
			querystr = "INSERT INTO client (ip,comment) VALUES (:item,:comment) "\
			           "ON CONFLICT(ip) DO UPDATE SET comment = CASE WHEN :keep THEN comment ELSE :comment END;";
		else if(row->type != NULL || row->kind != NULL)
			// A move changes both parts of the key on the existing row.
			// Keep its ID, creation time and group memberships. A row
			// spelled as requested wins over the usual spelling.
			querystr = "UPDATE domainlist SET domain = :item, type = :type, enabled = :enabled, "
			           "comment = CASE WHEN :keep THEN comment ELSE :comment END "
			           "WHERE id = (SELECT id FROM domainlist WHERE type = :oldtype AND domain IN (:olditem, :oldexact) "
			           "ORDER BY domain = :olditem DESC LIMIT 1);";
		else
			querystr = "INSERT INTO domainlist (domain,type,enabled,comment) VALUES (:item,:type,:enabled,:comment) "
			           "ON CONFLICT(domain,type) DO UPDATE SET enabled = :enabled, comment = CASE WHEN :keep THEN comment ELSE :comment END;";
	}

	int rc = sqlite3_prepare_v2(db, querystr, -1, &stmt, NULL);
	if( rc != SQLITE_OK )
	{
		*message = sqlite3_errmsg(db);
		log_err("gravityDB_addToTable(%d, %s) - SQL error prepare (%i): %s",
		        row->type_int, row->item, rc, *message);
		return false;
	}

	// Bind item to prepared statement (if requested)
	const int item_idx = sqlite3_bind_parameter_index(stmt, ":item");
	if(item_idx > 0 && (rc = sqlite3_bind_text(stmt, item_idx, row->item, -1, SQLITE_STATIC)) != SQLITE_OK)
	{
		*message = sqlite3_errmsg(db);
		log_err("gravityDB_addToTable(%d, %s): Failed to bind item (error %d) - %s",
		        row->type_int, row->item, rc, *message);
		sqlite3_finalize(stmt);
		return false;
	}

	// Bind name to prepared statement (if requested)
	const int name_idx = sqlite3_bind_parameter_index(stmt, ":name");
	if(name_idx > 0 && (rc = sqlite3_bind_text(stmt, name_idx, row->name, -1, SQLITE_STATIC)) != SQLITE_OK)
	{
		*message = sqlite3_errmsg(db);
		log_err("gravityDB_addToTable(%d, %s): Failed to bind name (error %d) - %s",
		        row->type_int, row->item, rc, *message);
		sqlite3_finalize(stmt);
		return false;
	}

	// Bind type to prepared statement (if requested)
	const int type_idx = sqlite3_bind_parameter_index(stmt, ":type");
	if(type_idx > 0 && (rc = sqlite3_bind_int(stmt, type_idx, row->type_int)) != SQLITE_OK)
	{
		*message = sqlite3_errmsg(db);
		log_err("gravityDB_addToTable(%d, %s): Failed to bind type (error %d) - %s",
		        row->type_int, row->item, rc, *message);
		sqlite3_finalize(stmt);
		return false;
	}

	// Bind oldtype to prepared statement (if requested)
	const int oldtype_idx = sqlite3_bind_parameter_index(stmt, ":oldtype");
	int oldtype = -1;
	if(oldtype_idx > 0)
	{
		if(row->type == NULL)
		{
			// Error, one is not meaningful without the other
			*message = "Field type missing from request";
			log_err("gravityDB_addToTable(%d, %s): type missing",
			        row->type_int, row->item);
			sqlite3_finalize(stmt);
			return false;
		}
		else if(row->kind == NULL)
		{
			// Error, one is not meaningful without the other
			*message = "Field oldkind missing from request";
			log_err("gravityDB_addToTable(%d, %s): Oldkind missing",
			        row->type_int, row->item);
			sqlite3_finalize(stmt);
			return false;
		}
		else
		{
			if(strcasecmp("allow", row->type) == 0 &&
			   strcasecmp("exact", row->kind) == 0)
			        oldtype = 0;
			else if(strcasecmp("deny", row->type) == 0 &&
					strcasecmp("exact", row->kind) == 0)
			        oldtype = 1;
			else if(strcasecmp("allow", row->type) == 0 &&
					strcasecmp("regex", row->kind) == 0)
			        oldtype = 2;
			else if(strcasecmp("deny", row->type) == 0 &&
			        strcasecmp("regex", row->kind) == 0)
				oldtype = 3;
			else
			{
				*message = "Cannot interpret type/kind";
				log_err("gravityDB_addToTable(%d, %s): Failed to identify type=\"%s\", kind=\"%s\"",
				        row->type_int, row->item, row->type, row->kind);
				sqlite3_finalize(stmt);
				return false;
			}
		}

		// Bind the source spelling and list type.
		char *exact = oldtype < 2 ? gravityDB_exact_domain(row->domain, NULL) : NULL;
		if((rc = sqlite3_bind_text(stmt, sqlite3_bind_parameter_index(stmt, ":olditem"), row->domain, -1, SQLITE_STATIC)) == SQLITE_OK &&
		   (rc = sqlite3_bind_text(stmt, sqlite3_bind_parameter_index(stmt, ":oldexact"), exact, -1, SQLITE_TRANSIENT)) == SQLITE_OK)
			rc = sqlite3_bind_int(stmt, oldtype_idx, oldtype);
		if(exact != NULL)
			free(exact);
		if(rc != SQLITE_OK)
		{
			*message = sqlite3_errmsg(db);
			log_err("gravityDB_addToTable(%d, %s): Failed to bind source (error %d) - %s",
			        row->type_int, row->item, rc, *message);
			sqlite3_finalize(stmt);
			return false;
		}
	}

	// Bind enabled boolean to prepared statement (if requested)
	const int enabled_idx = sqlite3_bind_parameter_index(stmt, ":enabled");
	if(enabled_idx > 0 && (rc = sqlite3_bind_int(stmt, enabled_idx, row->enabled ? 1 : 0)) != SQLITE_OK)
	{
		*message = sqlite3_errmsg(db);
		log_err("gravityDB_addToTable(%d, %s): Failed to bind enabled (error %d) - %s",
		        row->type_int, row->item, rc, *message);
		sqlite3_finalize(stmt);
		return false;
	}

	// Preserve an omitted comment atomically, without reading the old row.
	// Ordinary REST PUTs still replace the comment, including with NULL.
	const int keep_idx = sqlite3_bind_parameter_index(stmt, ":keep");
	if(keep_idx > 0 && sqlite3_bind_int(stmt, keep_idx, row->keep_comment) != SQLITE_OK)
	{
		*message = sqlite3_errmsg(db);
		sqlite3_finalize(stmt);
		return false;
	}

	// Bind comment string to prepared statement (if requested)
	const int comment_idx = sqlite3_bind_parameter_index(stmt, ":comment");
	if(comment_idx > 0 && (rc = sqlite3_bind_text(stmt, comment_idx, row->comment, -1, SQLITE_STATIC)) != SQLITE_OK)
	{
		*message = sqlite3_errmsg(db);
		log_err("gravityDB_addToTable(%d, %s): Failed to bind comment (error %d) - %s",
		        row->type_int, row->item, rc, *message);
		sqlite3_finalize(stmt);
		return false;
	}

	// Perform step
	bool okay = false;
	if((rc = sqlite3_step(stmt)) == SQLITE_DONE)
	{
		// A rename updates the group named in the URI, so a statement
		// that changed no row found no such group
		if(name_idx > 0 && sqlite3_changes(db) == 0)
			*message = "Group not found";
		else
			okay = true;
	}
	else
	{
		if(rc == SQLITE_CONSTRAINT)
			*message = "The item is already present";
		else
			*message = sqlite3_errmsg(db);
	}

	// Finalize statement and close database handle
	sqlite3_finalize(stmt);

	// PUT is still an upsert if no source row exists. Retry once as a
	// plain destination PUT within the same savepoint.
	if(okay && oldtype_idx > 0 && sqlite3_changes(db) == 0)
	{
		tablerow target = *row;
		target.type = target.kind = NULL;
		return addToTable(db, listtype, &target, message, method);
	}

	// Debug output
	if(config.debug.api.v.b)
	{
		log_debug(DEBUG_API, "SQL: %s", querystr);
		if(item_idx > 0)
		{
			// Credentials in a subscription URL stay out of the log
			const bool adlists = listtype == GRAVITY_ADLISTS ||
			                     listtype == GRAVITY_ADLISTS_BLOCK ||
			                     listtype == GRAVITY_ADLISTS_ALLOW;
			char *item = adlists ? strip_url_userinfo(row->item) : NULL;
			log_debug(DEBUG_API, "     :item = \"%s\"", !adlists ? row->item :
			          item != NULL ? item : "(unable to display)");
			if(item != NULL)
				free(item);
		}
		if(type_idx > 0)
			log_debug(DEBUG_API, "     :type = %i", row->type_int);
		if(oldtype_idx > 0)
			log_debug(DEBUG_API, "     :oldtype = %i", oldtype);
		if(comment_idx > 0)
			log_debug(DEBUG_API, "     :comment = \"%s\"", row->comment);
		if(enabled_idx > 0)
			log_debug(DEBUG_API, "     :enabled = %i", row->enabled ? 1 : 0);
	}

	return okay;
}

// sqlite3_errmsg() hands back a string owned by the connection, and the
// wrappers below close that connection before their caller ever reads the
// message. Copy it somewhere that outlives the handle. Thread-local because
// the API answers several requests at once, and only called on failure: a
// success leaves *message as an earlier iteration set it, which would make
// this copy a string onto itself
static const char *keep_message(const char *message)
{
	static _Thread_local char kept[256];

	if(message == NULL)
		return NULL;

	strncpy(kept, message, sizeof(kept) - 1);
	kept[sizeof(kept) - 1] = '\0';

	return kept;
}

void gravityDB_write_close(sqlite3 *db)
{
	if(db != NULL)
		dbclose_handle(db);
}

bool gravityDB_addToTable(sqlite3 *db, const enum gravity_list_type listtype, tablerow *row,
                          const char **message, const enum http_method method)
{
	const bool ret = addToTable(db, listtype, row, message, method);
	if(!ret && message != NULL)
		*message = keep_message(*message);
	return ret;
}

static bool delFromTable(sqlite3 *db, const enum gravity_list_type listtype, const cJSON* array, unsigned int *deleted, const char **message)
{
	// Return early if database is not available
	if(db == NULL)
	{
		*message = "Database not available";
		return false;
	}

	// Return early if passed JSON argument is not an array
	if(!cJSON_IsArray(array))
	{
		*message = "Argument is not an array";
		log_err("gravityDB_delFromTable(%d): %s",
		        listtype, *message);
		return false;
	}

	const bool adlists = listtype == GRAVITY_ADLISTS ||
	                     listtype == GRAVITY_ADLISTS_BLOCK ||
	                     listtype == GRAVITY_ADLISTS_ALLOW;
	const bool hasType = listtype == GRAVITY_DOMAINLIST_ALLOW_EXACT ||
	                     listtype == GRAVITY_DOMAINLIST_DENY_EXACT ||
	                     listtype == GRAVITY_DOMAINLIST_ALLOW_REGEX ||
	                     listtype == GRAVITY_DOMAINLIST_DENY_REGEX ||
	                     listtype == GRAVITY_DOMAINLIST_ALL_ALL ||
	                     adlists;

	// A deleted list leaves its domains behind (see below), which their
	// foreign key would refuse. The connection is opened for this deletion only
	if(adlists && sqlite3_exec(db, "PRAGMA foreign_keys = OFF;", NULL, NULL, NULL) != SQLITE_OK)
	{
		*message = sqlite3_errmsg(db);
		log_err("gravityDB_delFromTable(%d): Cannot disable foreign keys: %s",
		        listtype, *message);
		return false;
	}

	// IMMEDIATE waits for other writers here, outside of the SHM lock
	if(!gravityDB_write_begin(db))
	{
		*message = sqlite3_errmsg(db);
		log_err("gravityDB_delFromTable(%d): Cannot begin transaction: %s",
		        listtype, *message);
		return false;
	}

	const char *querystr;
	int rc;
	// Create temporary table for JSON argument
	if(hasType)
		// Create temporary table for domains to be deleted
		querystr = "CREATE TEMPORARY TABLE deltable (type INT, item TEXT);";
	else
		querystr = "CREATE TEMPORARY TABLE deltable (item TEXT);";

	sqlite3_stmt* stmt = NULL;
	rc = sqlite3_prepare_v2(db, querystr, -1, &stmt, NULL);
	if( rc != SQLITE_OK )
	{
		*message = sqlite3_errmsg(db);
		log_err("gravityDB_delFromTable(%d) - SQL error prepare(\"%s\"): %s",
		        listtype, querystr, *message);

		// Rollback transaction
		querystr = "ROLLBACK TRANSACTION;";
		sqlite3_exec(db, querystr, NULL, NULL, NULL);

		return false;
	}

	// Execute statement
	if((rc = sqlite3_step(stmt)) != SQLITE_DONE)
	{
		*message = sqlite3_errmsg(db);
		log_err("gravityDB_delFromTable(%d) - SQL error step(\"%s\"): %s",
		        listtype, querystr, *message);
		sqlite3_finalize(stmt);

		// Rollback transaction
		querystr = "ROLLBACK TRANSACTION;";
		sqlite3_exec(db, querystr, NULL, NULL, NULL);

		return false;
	}

	// Finalize statement
	sqlite3_finalize(stmt);

	// Prepare statement for inserting items into virtual table
	if(hasType && !adlists)
		// A row spelled as requested wins over the usual spelling
		querystr = "INSERT INTO deltable (type, item) SELECT type, domain FROM domainlist "
		           "WHERE type = :type AND domain IN (:item, :exact) ORDER BY domain = :item DESC LIMIT 1;";
	else if(hasType)
		querystr = "INSERT INTO deltable (type, item) VALUES (:type, :item);";
	else
		querystr = "INSERT INTO deltable (item) VALUES (:item);";

	rc = sqlite3_prepare_v2(db, querystr, -1, &stmt, NULL);
	if( rc != SQLITE_OK )
	{
		*message = sqlite3_errmsg(db);
		log_err("gravityDB_delFromTable(%d) - SQL error prepare(\"%s\"): %s",
		        listtype, querystr, *message);

		// Rollback transaction
		querystr = "ROLLBACK TRANSACTION;";
		sqlite3_exec(db, querystr, NULL, NULL, NULL);

		return false;
	}

	// Loop over all domains in the JSON array
	cJSON *it = NULL;
	cJSON_ArrayForEach(it, array)
	{
		// Bind type to prepared statement
		cJSON *type = cJSON_GetObjectItemCaseSensitive(it, "type");
		int type_int = cJSON_IsNumber(type) ? type->valueint : -1;
		if(listtype == GRAVITY_ADLISTS_BLOCK)
			type_int = ADLIST_BLOCK;
		else if(listtype == GRAVITY_ADLISTS_ALLOW)
			type_int = ADLIST_ALLOW;
		else if(listtype == GRAVITY_ADLISTS && cJSON_IsString(type))
		{
			if(strcasecmp(type->valuestring, "block") == 0)
				type_int = ADLIST_BLOCK;
			else if(strcasecmp(type->valuestring, "allow") == 0)
				type_int = ADLIST_ALLOW;
		}
		const int type_idx = sqlite3_bind_parameter_index(stmt, ":type");
		if(type_idx > 0 && (rc = sqlite3_bind_int(stmt, type_idx, type_int)) != SQLITE_OK)
		{
			*message = sqlite3_errmsg(db);
			log_err("gravityDB_delFromTable(%d): Failed to bind type (error %d) - %s",
			        type_int, rc, *message);
			sqlite3_finalize(stmt);

			// Rollback transaction
			querystr = "ROLLBACK TRANSACTION;";
			sqlite3_exec(db, querystr, NULL, NULL, NULL);

			return false;
		}

		// Bind item to prepared statement
		cJSON *item = cJSON_GetObjectItemCaseSensitive(it, "item");
		const int item_idx = sqlite3_bind_parameter_index(stmt, ":item");
		if(item_idx > 0 && (!cJSON_IsString(item) || (rc = sqlite3_bind_text(stmt, item_idx, item->valuestring, -1, SQLITE_STATIC)) != SQLITE_OK))
		{
			*message = sqlite3_errmsg(db);
			log_err("gravityDB_delFromTable(%d): Failed to bind item (error %d) - %s",
			        listtype, rc, *message);
			sqlite3_finalize(stmt);

			// Rollback transaction
			querystr = "ROLLBACK TRANSACTION;";
			sqlite3_exec(db, querystr, NULL, NULL, NULL);

			return false;
		}

		// Bind the usual spelling of an exact domain
		const int exact_idx = sqlite3_bind_parameter_index(stmt, ":exact");
		if(exact_idx > 0)
		{
			char *exact = type_int == 0 || type_int == 1 ? gravityDB_exact_domain(item->valuestring, NULL) : NULL;
			rc = sqlite3_bind_text(stmt, exact_idx, exact, -1, SQLITE_TRANSIENT);
			if(exact != NULL)
				free(exact);
		}

		// Execute statement
		if(rc != SQLITE_OK || (rc = sqlite3_step(stmt)) != SQLITE_DONE)
		{
			*message = sqlite3_errmsg(db);
			log_err("gravityDB_delFromTable(%d) - SQL error step(\"%s\"): %s",
			        listtype, querystr, *message);
			sqlite3_finalize(stmt);

			// Rollback transaction
			querystr = "ROLLBACK TRANSACTION;";
			sqlite3_exec(db, querystr, NULL, NULL, NULL);

			return false;
		}

		// Reset statement
		sqlite3_reset(stmt);

		// Debug output
		if(config.debug.api.v.b)
		{
			log_debug(DEBUG_API, "SQL: %s", querystr);
			if(item_idx > 0)
			{
				char *clean = adlists ? strip_url_userinfo(item->valuestring) : NULL;
				char *escaped = escape_control_chars(adlists ? clean : item->valuestring);
				log_debug(DEBUG_API, "     :item = \"%s\"",
				          escaped != NULL ? escaped : "(unable to display)");
				free(escaped);
				if(clean != NULL)
					free(clean);
			}
			if(type_idx > 0)
				log_debug(DEBUG_API, "     :type = %i", cJSON_IsNumber(type) ? type->valueint : -1);
		}
	}

	// Finalize statement
	sqlite3_finalize(stmt);

	// Prepare SQL for deleting items from the requested table
	const char *querystrs[4] = {NULL, NULL, NULL, NULL};
	if(listtype == GRAVITY_GROUPS)
		querystrs[0] = "DELETE FROM \"group\" WHERE name IN (SELECT item FROM deltable);";
	else if(adlists)
	{
		// Only the lists are deleted. Deleting their domains would scan the
		// whole gravity table, which has no index on adlist_id. The views skip
		// domains whose list is gone, and the next gravity run drops them
		querystrs[0] = "DELETE FROM adlist WHERE address IN (SELECT item FROM deltable WHERE type = 0) AND type = 0;";
		querystrs[1] = "DELETE FROM adlist WHERE address IN (SELECT item FROM deltable WHERE type = 1) AND type = 1;";
	}
	else if(listtype == GRAVITY_CLIENTS)
		querystrs[0] = "DELETE FROM client WHERE ip IN (SELECT item FROM deltable);";
	else // domainlist
	{
		querystrs[0] = "DELETE FROM domainlist WHERE domain IN (SELECT item FROM deltable WHERE type = 0) AND type = 0;";
		querystrs[1] = "DELETE FROM domainlist WHERE domain IN (SELECT item FROM deltable WHERE type = 1) AND type = 1;";
		querystrs[2] = "DELETE FROM domainlist WHERE domain IN (SELECT item FROM deltable WHERE type = 2) AND type = 2;";
		querystrs[3] = "DELETE FROM domainlist WHERE domain IN (SELECT item FROM deltable WHERE type = 3) AND type = 3;";
	}

	for(unsigned int i = 0; i < ArraySize(querystrs); i++)
	{
		// Finish if no more queries
		if(querystrs[i] == NULL)
			break;

		// Execute statement
		rc = sqlite3_exec(db, querystrs[i], NULL, NULL, NULL);
		if(rc != SQLITE_OK)
		{
			*message = sqlite3_errmsg(db);
			log_err("gravityDB_delFromTable(%d): SQL error exec(\"%s\"): %s",
			        listtype, querystrs[i], *message);

			// Rollback transaction
			querystr = "ROLLBACK TRANSACTION;";
			sqlite3_exec(db, querystr, NULL, NULL, NULL);

			return false;
		}

		// Add number of deleted rows
		*deleted += sqlite3_changes(db);
	}

	// Drop temporary table
	querystr = "DROP TABLE deltable;";
	rc = sqlite3_exec(db, querystr, NULL, NULL, NULL);
	if(rc != SQLITE_OK)
	{
		*message = sqlite3_errmsg(db);
		log_err("gravityDB_delFromTable(%d): SQL error exec(\"%s\"): %s",
		        listtype, querystr, *message);

		// Rollback transaction
		querystr = "ROLLBACK TRANSACTION;";
		sqlite3_exec(db, querystr, NULL, NULL, NULL);

		return false;
	}

	// Commit transaction
	querystr = "COMMIT TRANSACTION;";
	rc = sqlite3_exec(db, querystr, NULL, NULL, NULL);
	if(rc != SQLITE_OK)
	{
		*message = sqlite3_errmsg(db);
		log_err("gravityDB_delFromTable(%d): SQL error exec(\"%s\"): %s",
		        listtype, querystr, *message);

		// Rollback transaction
		querystr = "ROLLBACK TRANSACTION;";
		sqlite3_exec(db, querystr, NULL, NULL, NULL);

		return false;
	}

	return true;
}

bool gravityDB_delFromTable(const enum gravity_list_type listtype, const cJSON* array, unsigned int *deleted, const char **message)
{
	sqlite3 *db = gravityDB_write_open(message);
	if(db == NULL)
		return false;

	const bool ret = delFromTable(db, listtype, array, deleted, message);
	if(!ret && message != NULL)
		*message = keep_message(*message);
	dbclose_handle(db);
	return ret;
}

// A read-only connection of its own, for reads too long to run on the shared
// one. Holding the SHM lock across such a read would stall DNS for its whole
// duration, and without the lock a reload could close the shared connection
// underneath it
sqlite3 *gravityDB_open_RO(void)
{
	sqlite3 *db = NULL;
	const int rc = sqlite3_open_v2(config.files.gravity.v.s, &db,
	                               SQLITE_OPEN_READONLY | SQLITE_OPEN_NOMUTEX, NULL);
	if(rc != SQLITE_OK || db == NULL)
	{
		log_err("gravityDB_open_RO() - SQL error open: %s", sqlite3_errstr(rc));
		sqlite3_close_v2(db);
		return NULL;
	}

	if(sqlite3_busy_handler(db, sqliteBusyCallback, NULL) != SQLITE_OK)
		log_err("gravityDB_open_RO() - Cannot set busy handler: %s", sqlite3_errmsg(db));

	if(!gravity_apply_pragmas(db, "gravityDB_open_RO"))
	{
		sqlite3_close_v2(db);
		return NULL;
	}

	return db;
}

void gravityDB_close_RO(sqlite3 *db)
{
	if(db == NULL)
		return;

	const int rc = sqlite3_close_v2(db);
	if(rc != SQLITE_OK)
		log_err("gravityDB_close_RO() - Cannot close gravity database: %s", sqlite3_errstr(rc));
}

bool gravityDB_readTable(sqlite3 *db, const enum gravity_list_type listtype,
                         const char *item, const char **message,
                         const bool exact, const char *ids,
                         sqlite3_stmt **read_stmt_p)
{
	// NULL means the shared connection. Passing one in pins it for the whole
	// read: we take the global here and only prepare on it further below, and a
	// reload landing in that window frees the handle right there - an open
	// cursor keeps it alive (see gravityDB_close()), but between two calls
	// there is none. A caller making several calls also wants them to see one
	// gravity, not one per reload
	if(db == NULL)
		db = gravity_db;

	if(db == NULL)
	{
		*message = "Database not available";
		return false;
	}

	// Get filter string for the requested list type
	const char *type = "N/A";
	switch (listtype)
	{
		case GRAVITY_DOMAINLIST_ALLOW_EXACT:
			type = "0";
			break;
		case GRAVITY_DOMAINLIST_ALLOW_REGEX:
			type = "2";
			break;
		case GRAVITY_DOMAINLIST_ALLOW_ALL:
			type = "0,2";
			break;
		case GRAVITY_DOMAINLIST_DENY_EXACT:
			type = "1";
			break;
		case GRAVITY_DOMAINLIST_DENY_REGEX:
			type = "3";
			break;
		case GRAVITY_DOMAINLIST_DENY_ALL:
			type = "1,3";
			break;
		case GRAVITY_DOMAINLIST_ALL_EXACT:
			type = "0,1";
			break;
		case GRAVITY_DOMAINLIST_ALL_REGEX:
			type = "2,3";
			break;
		case GRAVITY_DOMAINLIST_ALL_ALL:
			type = "0,1,2,3";
			break;

		// No type required for these tables
		case GRAVITY_GRAVITY:
		case GRAVITY_ANTIGRAVITY:
		case GRAVITY_GROUPS:
		case GRAVITY_CLIENTS:
		case GRAVITY_ADLISTS:
		// Type is set in the SQL query directly
		case GRAVITY_ADLISTS_BLOCK:
		case GRAVITY_ADLISTS_ALLOW:
			break;
	}

	// Build query statement
	const size_t buflen = 512u + (ids != NULL ? strlen(ids) : 0u);
	char *querystr = calloc(buflen, sizeof(char));
	if(querystr == NULL)
	{
		*message = "Failed to allocate memory for query string";
		return false;
	}
	// like_name is the caller's item until we build a LIKE pattern of our own.
	// The free() calls below have to follow the allocation, not just !exact:
	// an empty non-exact item skips the allocation and would otherwise make
	// this function free a string it never owned
	char *like_name = (char*)item;
	bool like_name_allocated = false;
	if(!exact && item != NULL && item[0] != '\0')
	{
		// Build LIKE string (% + item + %)
		// 2 for '%' at start and end, 1 for null terminator
		const size_t LIKE_PATTERN_EXTRA_CHARS = 3;
		const size_t maxlen = 2*strlen(item) + LIKE_PATTERN_EXTRA_CHARS;
		like_name = calloc(maxlen, sizeof(char));
		if(like_name == NULL)
		{
			log_err("Failed to allocate memory for like_name");
			*message = "Failed to allocate memory for like_name";
			free(querystr);
			return false;
		}
		snprintf(like_name, maxlen, "%%%s%%", item);
		like_name_allocated = true;
	}
	const char *filter = "";
	if(listtype == GRAVITY_GROUPS)
	{
		if(item != NULL && item[0] != '\0')
		{
			if(exact)
				filter = " WHERE name = :item";
			else
				filter = " WHERE name LIKE :item ESCAPE '\\'";
		}
		snprintf(querystr, buflen, "SELECT id,name,enabled,date_added,date_modified,description AS comment FROM \"group\"%s;", filter);
	}
	else if(listtype == GRAVITY_ADLISTS ||
	        listtype == GRAVITY_ADLISTS_BLOCK ||
	        listtype == GRAVITY_ADLISTS_ALLOW)
	{
		if(listtype == GRAVITY_ADLISTS_BLOCK)
			filter = "type = 0";
		else if(listtype == GRAVITY_ADLISTS_ALLOW)
			filter = "type = 1";
		else
			filter = "TRUE";

		const char *filter2 = "";
		if(item != NULL && item[0] != '\0')
		{
			if(exact)
				filter2 = " AND address = :item";
			else
				filter2 = " AND address LIKE :item ESCAPE '\\'";
		}
		snprintf(querystr, buflen, "SELECT id,type,address,enabled,date_added,date_modified,comment,"
		                                     "(SELECT GROUP_CONCAT(group_id) FROM adlist_by_group g WHERE g.adlist_id = a.id) AS group_ids,"
		                                     "date_updated,number,invalid_domains,status,abp_entries "
		                                     "FROM adlist a WHERE %s%s;", filter, filter2);
	}
	else if(listtype == GRAVITY_CLIENTS)
	{
		if(item != NULL && item[0] != '\0')
		{
			if(exact)
				filter = " WHERE ip = :item";
			else
				filter = " WHERE ip LIKE :item ESCAPE '\\'";
		}
		snprintf(querystr, buflen, "SELECT id,ip AS client,date_added,date_modified,comment,"
		                                     "(SELECT GROUP_CONCAT(group_id) FROM client_by_group g WHERE g.client_id = c.id) AS group_ids "
		                                     "FROM client c%s;", filter);
	}
	else if(listtype == GRAVITY_GRAVITY || listtype == GRAVITY_ANTIGRAVITY)
	{
		if(item != NULL && item[0] != '\0')
		{
			if(exact)
				filter = " WHERE g.domain = :item";
			else
				filter = " WHERE g.domain LIKE :item ESCAPE '\\'";
		}
		const char *table = listtype == GRAVITY_GRAVITY ? "gravity" : "antigravity";
		snprintf(querystr, buflen, "SELECT domain,a.id,a.address,a.enabled,a.date_added,a.date_modified,a.comment,a.date_updated,a.number,a.invalid_domains,a.status,a.abp_entries,a.type,"
		                                     "(SELECT GROUP_CONCAT(group_id) FROM adlist_by_group ag WHERE ag.adlist_id = g.adlist_id) AS group_ids "
		                                     "FROM %s g JOIN adlist a ON a.id = g.adlist_id %s;", table, filter);
	}
	else // domainlist
	{
		if(item != NULL && item[0] != '\0')
		{
			if(exact)
				filter = " AND (domain = :item OR (d.type IN (0,1) AND domain = :exact))";
			else if(ids != NULL)
				// Compiled regex matches follow the textual matches. Exclude
				// their intersection here, even beyond the response limit.
				filter = " AND domain NOT LIKE :item ESCAPE '\\'";
			else
				filter = " AND domain LIKE :item ESCAPE '\\'";
		}

		snprintf(querystr, buflen, "SELECT id,domain,type,enabled,date_added,date_modified,comment,"
		                                     "(SELECT GROUP_CONCAT(group_id) FROM domainlist_by_group g WHERE g.domainlist_id = d.id) AS group_ids "
		                                     "FROM domainlist d WHERE d.type IN (%s)%s", type, filter);

		// Append id array filter to query string
		// We have to do it this way as binding a sequence of int via a prepared
		// statement isn't possible in SQLite3
		if(ids != NULL)
			snprintf(querystr+strlen(querystr), buflen-strlen(querystr), " AND id IN (%s)", ids);
	}

	// Prepare SQLite statement
	*read_stmt_p = NULL;
	int rc = sqlite3_prepare_v2(db, querystr, -1, read_stmt_p, NULL);
	if( rc != SQLITE_OK ){
		*message = keep_message(sqlite3_errmsg(db));
		log_err("gravityDB_readTable(%d => (%s)) - SQL error prepare (%i): %s => %s",
		        listtype, type, rc, querystr, *message);
		if(like_name_allocated)
			free(like_name);
		free(querystr);
		return false;
	}

	// Bind item to prepared statement (if requested)
	int idx = sqlite3_bind_parameter_index(*read_stmt_p, ":item");
	if(idx > 0)
		rc = sqlite3_bind_text(*read_stmt_p, idx, like_name, -1, SQLITE_TRANSIENT);
	idx = sqlite3_bind_parameter_index(*read_stmt_p, ":exact");
	if(rc == SQLITE_OK && idx > 0)
	{
		char *domain = gravityDB_exact_domain(item, NULL);
		rc = sqlite3_bind_text(*read_stmt_p, idx, domain, -1, SQLITE_TRANSIENT);
		if(domain != NULL)
			free(domain);
	}
	if(rc != SQLITE_OK)
	{
		*message = keep_message(sqlite3_errmsg(db));
		log_err("gravityDB_readTable(%d => (%s), %s): Failed to bind item (error %d) - %s",
		        listtype, type, like_name, rc, *message);
		sqlite3_finalize(*read_stmt_p);
		*read_stmt_p = NULL;
		if(like_name_allocated)
			free(like_name);
		free(querystr);
		return false;
	}

	// Bind ids to prepared statement (if requested)
	idx = sqlite3_bind_parameter_index(*read_stmt_p, ":ids");
	if(idx > 0 && (rc = sqlite3_bind_text(*read_stmt_p, idx, ids, -1, SQLITE_STATIC)) != SQLITE_OK)
	{
		*message = keep_message(sqlite3_errmsg(db));
		log_err("gravityDB_readTable(%d => (%s), %s): Failed to bind ids (error %d) - %s",
		        listtype, type, like_name, rc, *message);
		sqlite3_finalize(*read_stmt_p);
		*read_stmt_p = NULL;
		if(like_name_allocated)
			free(like_name);
		free(querystr);
		return false;
	}

	// Debug output
	if(config.debug.api.v.b)
	{
		log_debug(DEBUG_API, "SQL: %s", querystr);
		log_debug(DEBUG_API, "     :item = \"%s\"", like_name);
		log_debug(DEBUG_API, "     :ids = \"%s\"", ids);
	}

	// Free memory
	free(querystr);
	if(like_name_allocated)
		free(like_name);

	return true;
}

bool gravityDB_readTableGetRow(const enum gravity_list_type listtype, tablerow *row, const char **message,
                               sqlite3_stmt *read_stmt)
{
	// Perform step
	const int rc = sqlite3_step(read_stmt);

	// Valid row
	if(rc == SQLITE_ROW)
	{
		// Callers that only count rows pass NULL and skip decoding them
		if(row == NULL)
			return true;

		memset(row, 0, sizeof(*row));
		const int cols = sqlite3_column_count(read_stmt);
		for(int c = 0; c < cols; c++)
		{
			const char *cname = sqlite3_column_name(read_stmt, c);
			if(strcasecmp(cname, "id") == 0)
				row->id = sqlite3_column_int(read_stmt, c);

			else if(strcasecmp(cname, "type") == 0)
			{
				// Get raw type
				row->type_int = sqlite3_column_int(read_stmt, c);

				// Convert to string
				if(listtype == GRAVITY_DOMAINLIST_ALLOW_EXACT ||
				   listtype == GRAVITY_DOMAINLIST_ALLOW_REGEX ||
				   listtype == GRAVITY_DOMAINLIST_ALLOW_ALL ||
				   listtype == GRAVITY_DOMAINLIST_DENY_EXACT ||
				   listtype == GRAVITY_DOMAINLIST_DENY_REGEX ||
				   listtype == GRAVITY_DOMAINLIST_DENY_ALL ||
				   listtype == GRAVITY_DOMAINLIST_ALL_EXACT ||
				   listtype == GRAVITY_DOMAINLIST_ALL_REGEX ||
				   listtype == GRAVITY_DOMAINLIST_ALL_ALL)
				{
					switch(row->type_int)
					{
						case 0:
							row->type = "allow";
							row->kind = "exact";
							break;
						case 1:
							row->type = "deny";
							row->kind = "exact";
							break;
						case 2:
							row->type = "allow";
							row->kind = "regex";
							break;
						case 3:
							row->type = "deny";
							row->kind = "regex";
							break;
						default:
							row->type = "unknown";
							row->kind = "unknown";
							break;
					}
				}
				else if(listtype == GRAVITY_ADLISTS ||
				        listtype == GRAVITY_ADLISTS_ALLOW ||
				        listtype == GRAVITY_ADLISTS_BLOCK ||
				        listtype == GRAVITY_GRAVITY ||
				        listtype == GRAVITY_ANTIGRAVITY)
				{
					switch(row->type_int)
					{
						case 0:
							row->type = "block";
							break;
						case 1:
							row->type = "allow";
							break;
						default:
							row->type = "unknown";
							break;
					}
				}
				else
				{
					row->type = "unknown";
				}
			}

			else if(strcasecmp(cname, "domain") == 0)
				row->domain = (char*)sqlite3_column_text(read_stmt, c);

			else if(strcasecmp(cname, "address") == 0)
				row->address = (char*)sqlite3_column_text(read_stmt, c);

			else if(strcasecmp(cname, "enabled") == 0)
				row->enabled = sqlite3_column_int(read_stmt, c) != 0;

			else if(strcasecmp(cname, "date_added") == 0)
				row->date_added = sqlite3_column_int64(read_stmt, c);

			else if(strcasecmp(cname, "date_modified") == 0)
				row->date_modified = sqlite3_column_int64(read_stmt, c);

			else if(strcasecmp(cname, "comment") == 0)
				row->comment = (char*)sqlite3_column_text(read_stmt, c);

			else if(strcasecmp(cname, "group_ids") == 0)
				row->group_ids = (char*)sqlite3_column_text(read_stmt, c);

			else if(strcasecmp(cname, "address") == 0)
				row->address = (char*)sqlite3_column_text(read_stmt, c);

			else if(strcasecmp(cname, "name") == 0)
				row->name = (char*)sqlite3_column_text(read_stmt, c);

			else if(strcasecmp(cname, "client") == 0)
				row->client = (char*)sqlite3_column_text(read_stmt, c);

			else if(strcasecmp(cname, "date_updated") == 0)
				row->date_updated = sqlite3_column_int64(read_stmt, c);

			else if(strcasecmp(cname, "number") == 0)
				row->number = sqlite3_column_int(read_stmt, c);

			else if(strcasecmp(cname, "type") == 0)
				row->type_int = sqlite3_column_int(read_stmt, c);

			else if(strcasecmp(cname, "invalid_domains") == 0)
				row->invalid_domains = sqlite3_column_int(read_stmt, c);

			else if(strcasecmp(cname, "status") == 0)
				row->status = sqlite3_column_int(read_stmt, c);

			else if(strcasecmp(cname, "abp_entries") == 0)
				row->abp_entries = sqlite3_column_int(read_stmt, c);

			else
				log_err("API: Encountered unknown column %s", cname);
		}
		return true;
	}

	// Check for error. An error happened when the result is neither
	// SQLITE_ROW (we returned earlier in this case), nor
	// SQLITE_DONE (we are finished reading the table)
	if(rc != SQLITE_DONE)
	{
		*message = keep_message(sqlite3_errmsg(sqlite3_db_handle(read_stmt)));
		log_err("gravityDB_readTableGetRow() - SQL error step (%i): %s",
		        rc, *message);
		return false;
	}

	// Finished reading, nothing to get here
	return false;
}

// Finalize statement of a gravity database transaction
void gravityDB_readTableFinalize(sqlite3_stmt *read_stmt)
{
	// Finalize statement
	sqlite3_finalize(read_stmt);
}

static bool edit_groups(sqlite3 *db, const enum gravity_list_type listtype, cJSON *groups,
                        const tablerow *row, const char **message)
{
	if(db == NULL)
	{
		*message = "Database not available";
		return false;
	}

	// Prepare SQLite statements
	const char *get_querystr, *del_querystr, *add_querystr;
	if(listtype == GRAVITY_GROUPS)
		return false;
	else if(listtype == GRAVITY_CLIENTS)
	{
		get_querystr = "SELECT id FROM client WHERE ip = :item";
		del_querystr = "DELETE FROM client_by_group WHERE client_id = :id;";
		add_querystr = "INSERT INTO client_by_group (client_id,group_id) VALUES (:id,:gid);";
	}
	else if(listtype == GRAVITY_ADLISTS ||
	        listtype == GRAVITY_ADLISTS_BLOCK ||
	        listtype == GRAVITY_ADLISTS_ALLOW)
	{
		if(listtype == GRAVITY_ADLISTS)
			get_querystr = "SELECT id FROM adlist WHERE address = :item";
		else
			get_querystr = "SELECT id FROM adlist WHERE address = :item AND type = :type";
		del_querystr = "DELETE FROM adlist_by_group WHERE adlist_id = :id;";
		add_querystr = "INSERT INTO adlist_by_group (adlist_id,group_id) VALUES (:id,:gid);";
	}
	else // domainlist
	{
		get_querystr = "SELECT id FROM domainlist WHERE domain = :item AND type = :type";
		del_querystr = "DELETE FROM domainlist_by_group WHERE domainlist_id = :id;";
		add_querystr = "INSERT INTO domainlist_by_group (domainlist_id,group_id) VALUES (:id,:gid);";
	}

	// First step: Get ID of the item to modify
	sqlite3_stmt* stmt = NULL;
	int rc = sqlite3_prepare_v2(db, get_querystr, -1, &stmt, NULL);
	if( rc != SQLITE_OK )
	{
		*message = sqlite3_errmsg(db);
		log_err("gravityDB_edit_groups(%d) - SQL error prepare SELECT (%i): %s",
		        listtype, rc, *message);
		return false;
	}

	// Bind item string to prepared statement (if requested)
	int idx = sqlite3_bind_parameter_index(stmt, ":item");
	if(idx > 0 && (rc = sqlite3_bind_text(stmt, idx, row->item, -1, SQLITE_STATIC)) != SQLITE_OK)
	{
		*message = sqlite3_errmsg(db);
		log_err("gravityDB_edit_groups(%d): Failed to bind item SELECT (error %d) - %s",
		        listtype, rc, *message);
		sqlite3_finalize(stmt);
		return false;
	}

	// Bind type to prepared statement (if requested)
	idx = sqlite3_bind_parameter_index(stmt, ":type");
	if(idx > 0 && (rc = sqlite3_bind_int(stmt, idx, row->type_int)) != SQLITE_OK)
	{
		*message = sqlite3_errmsg(db);
		log_err("gravityDB_edit_groups(%d): Failed to bind type SELECT (error %d) - %s",
		        listtype, rc, *message);
		sqlite3_finalize(stmt);
		return false;
	}

	// Perform step
	bool okay = false;
	int id = -1;
	if((rc = sqlite3_step(stmt)) == SQLITE_ROW)
	{
		// Get ID of domain
		id = sqlite3_column_int(stmt, 0);
		okay = true;
	}
	else
	{
		*message = sqlite3_errmsg(db);
	}

	// Debug output
	if(config.debug.api.v.b)
	{
		log_debug(DEBUG_API, "SQL: %s", get_querystr);
		const bool adlists = listtype == GRAVITY_ADLISTS ||
		                     listtype == GRAVITY_ADLISTS_BLOCK ||
		                     listtype == GRAVITY_ADLISTS_ALLOW;
		char *item = adlists ? strip_url_userinfo(row->item) : NULL;
		log_debug(DEBUG_API, "     :item = \"%s\"", !adlists ? row->item :
		          item != NULL ? item : "(unable to display)");
		if(item != NULL)
			free(item);
		log_debug(DEBUG_API, "     :type = \"%d\"", row->type_int);
	}

	// Finalize statement
	sqlite3_finalize(stmt);

	// Return early if getting the ID failed
	if(!okay)
		return false;

	// Second step: Delete all existing group associations for this item
	rc = sqlite3_prepare_v2(db, del_querystr, -1, &stmt, NULL);
	if( rc != SQLITE_OK )
	{
		*message = sqlite3_errmsg(db);
		log_err("gravityDB_edit_groups(%d) - SQL error prepare DELETE (%i): %s",
		        listtype, rc, *message);
		return false;
	}

	// Bind id to prepared statement (if requested)
	idx = sqlite3_bind_parameter_index(stmt, ":id");
	if(idx > 0 && (rc = sqlite3_bind_int(stmt, idx, id)) != SQLITE_OK)
	{
		*message = sqlite3_errmsg(db);
		log_err("gravityDB_edit_groups(%d): Failed to bind id DELETE (error %d) - %s",
		        listtype, rc, *message);
		sqlite3_finalize(stmt);
		return false;
	}

	// Perform step
	if((rc = sqlite3_step(stmt)) == SQLITE_DONE)
	{
		// All groups deleted
	}
	else
	{
		okay = false;
		*message = sqlite3_errmsg(db);
	}

	// Debug output
	if(config.debug.api.v.b)
	{
		log_debug(DEBUG_API, "SQL: %s", del_querystr);
		log_debug(DEBUG_API, "     :id = \"%d\"", id);
	}

	// Finalize statement
	sqlite3_finalize(stmt);

	// Return early if deleting the existing group associations failed
	if(!okay)
		return false;

	// Third step: Create new group associations for this item
	rc = sqlite3_prepare_v2(db, add_querystr, -1, &stmt, NULL);
	if( rc != SQLITE_OK )
	{
		*message = sqlite3_errmsg(db);
		log_err("gravityDB_edit_groups(%d) - SQL error prepare INSERT (%i): %s",
		        listtype, rc, *message);
		return false;
	}

	// Bind id to prepared statement (if requested)
	idx = sqlite3_bind_parameter_index(stmt, ":id");
	if(idx > 0 && (rc = sqlite3_bind_int(stmt, idx, id)) != SQLITE_OK)
	{
		*message = sqlite3_errmsg(db);
		log_err("gravityDB_edit_groups(%d): Failed to bind id INSERT (error %d) - %s",
		        listtype, rc, *message);
		sqlite3_finalize(stmt);
		return false;
	}

	// Loop over all loops in array
	const int groupcount = cJSON_GetArraySize(groups);
	log_debug(DEBUG_API, "groupscount = %d", groupcount);
	cJSON *group = NULL;
	cJSON_ArrayForEach(group, groups)
	{
		if(group == NULL || !cJSON_IsNumber(group))
			continue;

		idx = sqlite3_bind_parameter_index(stmt, ":gid");
		if(idx > 0 && (rc = sqlite3_bind_int(stmt, idx, group->valueint)) != SQLITE_OK)
		{
			*message = sqlite3_errmsg(db);
			log_err("gravityDB_edit_groups(%d): Failed to bind gid INSERT (error %d) - %s",
			listtype, rc, *message);
			sqlite3_finalize(stmt);
			return false;
		}

		// Perform step
		if((rc = sqlite3_step(stmt)) != SQLITE_DONE)
		{
			okay = false;
			*message = sqlite3_errmsg(db);
			break;
		}

		// Debug output
		if(config.debug.api.v.b)
		{
			log_debug(DEBUG_API, "INSERT: %i -> (%i,%i)", rc, id, group->valueint);
			log_debug(DEBUG_API, "SQL: %s", add_querystr);
			log_debug(DEBUG_API, "     :id = \"%d\"", id);
			log_debug(DEBUG_API, "     :gid = \"%d\"", group->valueint);
		}

		// Reset before next iteration, this will not clear the id binding
		sqlite3_reset(stmt);
	}

	// Finalize statement
	sqlite3_finalize(stmt);

	return okay;
}

bool gravityDB_edit_groups(sqlite3 *db, const enum gravity_list_type listtype, cJSON *groups,
                           const tablerow *row, const char **message)
{
	const bool ret = edit_groups(db, listtype, groups, row, message);
	if(!ret && message != NULL)
		*message = keep_message(*message);
	return ret;
}

void check_inaccessible_adlists(void)
{
	// Check if any adlist was inaccessible in the last gravity run
	// If so, gravity stored `status` in the adlist table with
	// "3": List unavailable, Pi-hole used a local copy
	// "4": List unavailable, there is no local copy available

	// Do not proceed when database is not available
	if(!gravityDB_opened && !gravityDB_open())
	{
		log_err("check_inaccessible_adlists(): Gravity database not available");
		return;
	}

	const char *querystr = "SELECT id, address FROM adlist WHERE status IN (3,4) AND enabled=1";

	// Prepare query
	sqlite3_stmt *query_stmt;
	int rc = sqlite3_prepare_v2(gravity_db, querystr, -1, &query_stmt, NULL);
	if(rc != SQLITE_OK){
		log_err("check_inaccessible_adlists(): %s - SQL error prepare: %s", querystr, sqlite3_errstr(rc));
		gravityDB_close();
		return;
	}

	// Perform query
	while((rc = sqlite3_step(query_stmt)) == SQLITE_ROW)
	{
		int id = sqlite3_column_int(query_stmt, 0);
		const char *address = (const char*)sqlite3_column_text(query_stmt, 1);

		// log to the message table
		logg_inaccessible_adlist(id, address);
	}

	// Finalize statement
	sqlite3_finalize(query_stmt);
}

/**
 * @brief Check if gravity was restored from a local backup.
 *
 * This function checks the "gravity_restored" property in the "info" table of the gravity database.
 * If the property value is "false", it means gravity was not restored and the function returns.
 * Any other value indicates that gravity was restored, and a log entry is created.
 *
 * @note If the gravity database is not available or an SQL error occurs during query preparation,
 *       an error message is logged and the function returns.
 */
void check_restored_gravity(void)
{
	// Do not proceed when database is not available
	if(!gravityDB_opened && !gravityDB_open())
	{
		log_err("check_restored_gravity(): Gravity database not available");
		return;
	}

	const char *querystr = "SELECT value FROM info WHERE property = 'gravity_restored'";
	sqlite3_stmt *query_stmt = NULL;
	int rc = sqlite3_prepare_v2(gravity_db, querystr, -1, &query_stmt, NULL);
	if(rc != SQLITE_OK){
		log_err("check_restored_gravity(): %s - SQL error prepare: %s", querystr, sqlite3_errstr(rc));
		gravityDB_close();
		return;
	}

	// Perform query
	if((rc = sqlite3_step(query_stmt)) == SQLITE_ROW)
	{
		const char *restored = (const char*)sqlite3_column_text(query_stmt, 0);
		if(strcmp(restored, "false") != 0)
		{
			// log to the message table
			log_gravity_restored(restored);
		}
	}

	// Finalize statement
	sqlite3_finalize(query_stmt);
}

// The gravity database last loaded, or last reacted to. Shared between the DB
// thread, the lookups opening the database and API/status readers
static struct {
	dev_t dev;
	ino_t ino;
	sqlite3_int64 updated;
} gravity_file = { 0, 0, -1 };
static pthread_mutex_t gravity_file_lock = PTHREAD_MUTEX_INITIALIZER;

// Remember the database gravityDB_open() has just opened, st is its path's stat()
static void gravity_remember_open(const struct stat *st)
{
	// Forked TCP workers do not poll, and must not take a lock their
	// parent's DB thread may have held at fork time
	if(main_pid() != getpid())
		return;

	sqlite3_int64 updated = 0;
	sqlite3_stmt *stmt = NULL;
	if(sqlite3_prepare_v2(gravity_db, "SELECT value FROM info WHERE property = 'updated';",
	                      -1, &stmt, NULL) == SQLITE_OK && sqlite3_step(stmt) == SQLITE_ROW)
		updated = sqlite3_column_int64(stmt, 0);
	sqlite3_finalize(stmt);

	pthread_mutex_lock(&gravity_file_lock);
	gravity_file.dev = st->st_dev;
	gravity_file.ino = st->st_ino;
	gravity_file.updated = updated;
	pthread_mutex_unlock(&gravity_file_lock);
}

// Check if the gravity database at the configured path is not the one loaded.
// A different file is detected on every call, a changed timestamp only with
// check_timestamp as that needs opening the database
bool gravity_updated(const bool check_timestamp)
{
	bool changed = false;
	sqlite3 *db = NULL;
	sqlite3_stmt *query_stmt = NULL;

	// The file as of the last timestamp check, once its time is old enough to trust
	static struct timespec checked_mtime = { 0 };
	static off_t checked_size = -1;

	// pihole -g swaps in a new file, whatever its timestamp says
	struct stat st;
	const bool have_stat = stat(config.files.gravity.v.s, &st) == 0;
	if(have_stat)
	{
		pthread_mutex_lock(&gravity_file_lock);
		const bool replaced = gravity_file.ino != 0 &&
		                      (st.st_dev != gravity_file.dev || st.st_ino != gravity_file.ino);
		if(replaced)
		{
			gravity_file.dev = st.st_dev;
			gravity_file.ino = st.st_ino;
		}
		pthread_mutex_unlock(&gravity_file_lock);

		if(replaced)
		{
			log_info("Gravity database has been replaced, reloading now");
			return true;
		}
	}

	if(!check_timestamp)
		return false;

	// Every committed write changes the file, so an unchanged one cannot hold
	// a new timestamp and need not be opened
	if(have_stat && st.st_size == checked_size &&
	   st.st_mtim.tv_sec == checked_mtime.tv_sec && st.st_mtim.tv_nsec == checked_mtime.tv_nsec)
		return false;

	// Check if database is a readable file
	if(file_readable(config.files.gravity.v.s) == false)
	{
		log_err("Cannot read gravity database at %s - file does not exist or is not readable",
		        config.files.gravity.v.s);
		return false;
	}

	// Open database
	int rc = sqlite3_open_v2(config.files.gravity.v.s, &db,
	                         SQLITE_OPEN_READONLY | SQLITE_OPEN_NOMUTEX, NULL);
	if(db == NULL || rc != SQLITE_OK)
	{
		log_err("gravity_updated(): %s - SQL error open: %s", config.files.gravity.v.s, sqlite3_errstr(rc));
		return false;
	}

	// Set busy timeout to access the database in a
	// multi-threaded environment and other threads may be writing to the
	// database (e.g. Teleporter restoring a backup)
	rc = sqlite3_busy_handler(db, sqliteBusyCallback, NULL);
	if(rc != SQLITE_OK)
	{
		log_err("gravity_updated(): %s - Cannot set busy handler: %s", config.files.gravity.v.s, sqlite3_errstr(rc));
		sqlite3_close(db);
		return false;
	}

	// Get *updated* timestamp from gravity database
	const char *querystr = "SELECT value FROM info WHERE property = 'updated';";
	rc = sqlite3_prepare_v2(db, querystr, -1, &query_stmt, NULL);
	if(rc != SQLITE_OK){
		// Ignore SQLITE_BUSY errors, as this is not a critical error
		// We will just try again later
		if(rc != SQLITE_BUSY)
			log_warn("gravity_updated(): %s - SQL error prepare: %s", querystr, sqlite3_errstr(rc));
		sqlite3_close(db);
		return false;
	}

	// Perform query
	rc = sqlite3_step(query_stmt);
	if(rc != SQLITE_ROW)
	{
		// As above, try again later if the database is busy
		if(rc != SQLITE_BUSY)
			log_err("gravity_updated(): %s - SQL error step: %s", querystr, sqlite3_errstr(rc));
		sqlite3_finalize(query_stmt);
		sqlite3_close(db);
		return false;
	}

	// Get timestamp from database
	const sqlite3_int64 updated = sqlite3_column_int64(query_stmt, 0);

	// File times come from a coarse clock, a write right after this check
	// may keep the same one. Only a modification time that is already a few
	// seconds old is trusted to skip the next checks
	if(have_stat && st.st_mtim.tv_sec < time(NULL) - 2)
	{
		checked_mtime = st.st_mtim;
		checked_size = st.st_size;
	}
	else
		checked_size = -1;

	// Check if timestamp differs from the database loaded
	pthread_mutex_lock(&gravity_file_lock);
	if(updated != gravity_file.updated)
	{
		gravity_file.updated = updated;
		changed = true;
		log_info("Gravity database has been updated, reloading now");
	}
	pthread_mutex_unlock(&gravity_file_lock);

	// Finalize statement
	sqlite3_finalize(query_stmt);

	// Close database
	sqlite3_close(db);

	return changed;
}

// Thread-safe getter for the last updated timestamp of the gravity database
time_t gravity_last_updated(void)
{
	pthread_mutex_lock(&gravity_file_lock);
	const sqlite3_int64 updated = gravity_file.updated;
	pthread_mutex_unlock(&gravity_file_lock);
	return updated > 0 ? (time_t)updated : 0;
}
