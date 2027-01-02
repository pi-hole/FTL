/* Pi-hole: A black hole for Internet advertisements
*  (c) 2018 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  Shared memory header
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */

#ifndef SHARED_MEMORY_SERVER_H
#define SHARED_MEMORY_SERVER_H
#include <sys/mman.h>        /* For shm_* functions */
#include <sys/stat.h>        /* For mode constants */
#include <fcntl.h>           /* For O_* constants */
#include <stdbool.h>

// Fixed epoch for DNSCacheData::expires (stored as uint32_t offset from this
// value). Chosen to be recent enough that the offset fits comfortably in
// uint32_t until ~2160, avoiding the Y2038 problem on all supported platforms.
#define SHM_TIME_EPOCH 1767225600u  // 2026-01-01 00:00:00 UTC
// Convert between absolute time_t and the stored uint32_t offset
#define ABS_TO_SHM_TIME(t) ((uint32_t)((time_t)(t) - (time_t)SHM_TIME_EPOCH))
#define SHM_TO_ABS_TIME(t) ((time_t)(t) + (time_t)SHM_TIME_EPOCH)

// TYPE_MAX
#include "datastructure.h"

typedef struct {
	char *name;
	size_t size;
	void *ptr;
	int fd;
	struct flock lock;
} SharedMemory;

typedef struct {
	double expires; // Monotonic deadline in seconds, zero for no expiration
	union {
		int64_t added; // Creation time of the gravity row, survives a rename
		struct {
			uint32_t target; // String positions, the domain is zero for none
			uint32_t domain;
		} names; // What a waiting override is for
	};
	int32_t id; // Gravity ID, or a pinned SHM client ID for BLOCKING_ADDRESS
	int32_t domain_id; // Pinned SHM domain ID of an allowed domain, -1 otherwise
	enum blocking_scope scope:2;
	bool enabled:1;
	bool local:1; // Not shared with the other cluster members
	bool waiting:1; // Has names instead of IDs, FTL does not know the target yet
} blocking_override;

typedef struct {
	blocking_override overrides[256];
	unsigned int count:9; // Includes the full table (256)
	unsigned int waiting:9; // How many of them are waiting
	bool master_disabled:1; // Also visible to already forked TCP workers
	bool global_exempt:1;
} blocking_overrides;

typedef struct {
	int version;
	pid_t pid;
	unsigned int global_shm_counter;
	size_t next_str_pos;
	size_t next_intarray_pos;
	unsigned int qps[QPS_AVGLEN];
	blocking_overrides blocking;
} ShmSettings;

typedef struct {
	unsigned int queries;
	unsigned int queries_offset;
	// Database ID the next new query gets, see _FTL_new_query()
	int64_t next_query_id;
	// The newest timestamp in the queries array, how far a query's may
	// fall behind it and the ID of the query that set this bound, see
	// track_query_time()
	double newest_query_time;
	double query_time_disorder;
	int64_t query_time_disorder_id;
	// Queries recorded at the maximum privacy level, the query log leaves
	// them out
	unsigned int queries_maxprivacy;
	unsigned int upstreams;
	// Array lengths (recycled slots are reused) and the number of clients
	// and domains in use
	unsigned int clients;
	unsigned int domains;
	unsigned int clients_total;
	unsigned int domains_total;
	unsigned int queries_MAX;
	unsigned int upstreams_MAX;
	unsigned int clients_MAX;
	unsigned int domains_MAX;
	unsigned int strings_MAX;
	unsigned int reply_NODATA;
	unsigned int reply_NXDOMAIN;
	unsigned int reply_CNAME;
	unsigned int reply_IP;
	unsigned int reply_domain;
	unsigned int dns_cache_size;
	unsigned int dns_cache_MAX;
	unsigned int clients_lookup_MAX;
	unsigned int clients_lookup_size;
	unsigned int domains_lookup_MAX;
	unsigned int domains_lookup_size;
	unsigned int dns_cache_lookup_MAX;
	unsigned int dns_cache_lookup_size;
	unsigned int intarrays_MAX;
	unsigned int regex_change;
	unsigned int aliasclients; // rows of the last alias-client import
	// Special domains that are blocked. Forked TCP workers read them here, as
	// their copy of the configuration is as old as the fork
	struct {
		bool mozillaCanary;
		bool iCloudPrivateRelay;
		unsigned char designatedResolver; // enum designated_resolver_mode
	} blocking;
	struct {
		int gravity;
		int antigravity;
		int clients;
		int groups;
		int lists;
		struct {
			struct {
				struct {
					int total;
					int enabled;
				} exact;
				struct {
					int total;
					int enabled;
				} regex;
			} allowed;
			struct {
				struct {
					int total;
					int enabled;
				} exact;
				struct {
					int total;
					int enabled;
				} regex;
			} denied;
		} domains;
	} database;
	unsigned int querytype[TYPE_MAX];
	unsigned int status[QUERY_STATUS_MAX];
	unsigned int reply[QUERY_REPLY_MAX];
} countersStruct;

extern countersStruct *counters;
extern blocking_overrides *blocking_rules;

// Called under the SHM lock. The timer and group lookup paths have already
// resolved any overlapping overrides, including the master switch.
static inline bool blocking_exempts(const clientsData *client)
{
	return client != NULL ? client->flags.exempt : blocking_rules->global_exempt;
}

// Number of elements in the recycle arrays
// Default: 65535 (which is 2^16 - 1)
// Total RAM estimate of struct recycler_tables is ~ RECYCLE_ARRAY_LEN * 12 bytes
// (roughly 786 KB for the default value)
#define RECYCLE_ARRAY_LEN 65535u

#ifdef SHMEM_PRIVATE
/// Create shared memory
///
/// \param name the name of the shared memory
/// \param sharedMemory the shared memory object to fill
/// \param size the size to allocate
/// No return value as the function will exit on failure
static bool create_shm(const char *name, SharedMemory *sharedMemory, const size_t size);

/// Reallocate shared memory
///
/// \param sharedMemory the shared memory struct
/// \param size1 the new size (factor 1)
/// \param size2 the new size (factor 2)
/// \param resize whether the object should be resized (true) or only remapped (false)
/// \return if reallocation was successful
static bool realloc_shm(SharedMemory *sharedMemory, const size_t size1, const size_t size2, const bool resize);

/// Disconnect from shared memory. If there are no other connections to shared memory, it will be deleted.
///
/// \param sharedMemory the shared memory struct
static void delete_shm(SharedMemory *sharedMemory);

/**
 * struct recycle_table - Structure to hold recycling information.
 * @var recycle_table::size: The size of the recycle table.
 * @var recycle_table::id: An array of recycled IDs.
 */
struct recycle_table {
	unsigned int count;
	unsigned int id[RECYCLE_ARRAY_LEN];
};


/**
 * struct recycler_table - Structure to hold multiple recycle tables.
 * @var recycler_tables::client: Recycle table for clients.
 * @var recycler_tables::domain: Recycle table for domains.
 * @var recycler_tables::DNScache: Recycle table for DNS cache.
 */
struct recycler_tables {
	struct recycle_table client;
	struct recycle_table domain;
	struct recycle_table dns_cache;
};
#endif

#if defined(SHMEM_PRIVATE) || defined(LOOKUP_TABLE_PRIVATE)
extern struct lookup_table *clients_lookup;
extern struct lookup_table *domains_lookup;
extern struct lookup_table *dns_cache_lookup;
#endif

/// Block until a lock can be obtained
#define lock_shm() _lock_shm(__FUNCTION__, __LINE__, __FILE__)
void _lock_shm(const char* func, const int line, const char* file);
#define lock_shm_reader() _lock_shm_reader(__FUNCTION__, __LINE__, __FILE__)
void _lock_shm_reader(const char* func, const int line, const char* file);
void shm_ensure_client_size(void);

// Return if the current mutex locked the SHM lock
bool is_our_lock(void);

// Reset the cached lock-owner PID/TID. Must be called by the child after a
// fork() so it does not report the parent's IDs.
void reset_lock_owner_cache(void);

/// Unlock the lock. Only call this if there is an active lock.
#define unlock_shm() _unlock_shm(__FUNCTION__, __LINE__, __FILE__)
void _unlock_shm(const char* func, const int line, const char* file);

bool init_shmem(void);
void destroy_shmem(void);
void init_queries_shm_sz(void);
void report_shm_shortage(void);
size_t get_shm_room(void);
bool is_shm_running_full(void) __attribute__((pure));
#define addstr(str) _addstr(str, __FUNCTION__, __LINE__, __FILE__)
size_t _addstr(const char *str, const char *func, const int line, const char *file);
#define getstr(pos) _getstr(pos, __FUNCTION__, __LINE__, __FILE__)
const char *_getstr(const size_t pos, const char *func, const int line, const char *file);
void compact_strings(void);
unsigned int get_strings_generation(void) __attribute__((pure));
// Integer array SHM storage — packed as [count:int32, data[0]:int32, ...]
// Position 0 is reserved for "empty array" (count=0).
#define addintarray(ids, count) _addintarray(ids, count, __FUNCTION__, __LINE__, __FILE__)
size_t _addintarray(const int32_t *ids, int count, const char *func, const int line, const char *file);
#define getintarray(pos, count) _getintarray(pos, count, __FUNCTION__, __LINE__, __FILE__)
const int32_t *_getintarray(const size_t pos, int *count, const char *func, const int line, const char *file);
// Format an int array from SHM as comma-separated string for logging
const char *fmt_intarray(const size_t pos, char *buf, const size_t bufsz);

// Change ownership of shared memory objects
void chown_all_shmem(struct passwd *ent_pw);

// Per-client regex buffer storing whether or not a specific regex is enabled for a particular client

// Used in dnsmasq/utils.c
int is_shm_fd(const int fd);

void update_qps(const time_t timestamp);
void reset_qps(const time_t timestamp);
double get_qps(void) __attribute__((pure));

void track_query_time(const queriesData *query);
void retrack_query_times(void);

// Recycler table functions
bool set_next_recycled_ID(const enum memory_type type, const unsigned int id);
bool get_next_recycled_ID(const enum memory_type type, unsigned int *id);
void print_recycle_list_fullness(void);

void dump_strings(void);

#endif //SHARED_MEMORY_SERVER_H
