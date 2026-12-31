/* Pi-hole: A black hole for Internet advertisements
*  (c) 2017 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  Garbage collection routines
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */

#include "FTL.h"
#include "gc.h"
// Access to lookup table arrays (clients_lookup, etc.)
#define LOOKUP_TABLE_PRIVATE
#include "shmem.h"
#include "timers.h"
#include "config/config.h"
#include "overTime.h"
#include "database/common.h"
#include "log.h"
// global variable killed
#include "signals.h"
// data getter functions
#include "datastructure.h"
// get_export_index()
#include "database/query-table.h"
// logg_rate_limit_message()
#include "database/message-table.h"
// get_nprocs()
#include <sys/sysinfo.h>
// get_path_usage()
#include "files.h"
// void calc_cpu_usage()
#include "daemon.h"
// create_inotify_watcher()
#include "config/inotify.h"
// lookup_find_hash_collisions(), struct lookup_table, lookup table arrays
#include "lookup-table.h"
// get_and_clear_event()
#include "events.h"
// name_history_gc()
#include "name-history.h"

// Resource checking interval
// default: 300 seconds
#define RCinterval 300

// CPU usage calculation interval
// default: 10 seconds
#define CPU_AVERAGE_INTERVAL 10

// Global boolean indicating whether garbage collection is requested at the next
// opportunity
bool doGC = false;

// Set when shared memory runs full, the next garbage collection then shortens
// the history kept in memory and recycles what no query refers to anymore
static bool shm_pressure = false;

// Queries younger than this [seconds] are kept even under memory pressure, as
// they may still be waiting for a reply or for being stored in the database
#define SHM_PRESSURE_MIN_AGE 60

void request_pressure_gc(void)
{
	shm_pressure = true;
	doGC = true;
}

// The garbage collection interval [seconds]
// Default: 600 seconds (10 minutes)
static unsigned int GCinterval = 600;
// Delay applied to the garbage collecting [seconds]
// Default: 60 seconds (one minute before the end of the interval set above)
// The delay is applied to the garbage collection interval to avoid
// garbage collection to run on, e.g., a full hour boundary when other
// tasks are scheduled to run on the host (e.g., cron-jobs) as - during
// garbage collection - DNS resolution may be delayed for up to few
// seconds on really slow systems
static unsigned int GCdelay = 60;

// The DB thread publishes completion to the API, GC and main threads.
_Atomic bool db_import_done = false;

// Recycle old clients and domains in our internal data structure
// This has the side-effect of recycling intermediate domains
// seen during CNAME inspection, too, as they are never referenced
// by any query (only head and tail of the CNAME chain are)
static void recycle(const bool pressure)
{
	// Get current time
	const double now = double_time();
	const double twentyfour_hrs_ago = now - 24*3600;

	// Recycle clients
	// A client can be recycled when no active query references it,
	// which is indicated by client->count == 0 (maintained incrementally
	// during query creation and GC removal).
	// We iterate over the lookup table and compact in-place: entries
	// whose backing data is recycled are dropped, surviving entries are
	// shifted forward to maintain sorted order for binary search.
	unsigned int clients_recycled = 0;
	unsigned int cwrite = 0;
	for(unsigned int i = 0; i < counters->clients_lookup_size; i++)
	{
		const unsigned int clientID = clients_lookup[i].id;
		clientsData *client = getClient(clientID, true);
		if(client == NULL)
			continue;

		// Skip if still referenced by at least one query, hidden or not
		if(client->count > 0)
			goto keep_client;
		if(client->hiddencount > 0)
		{
			// Only hidden queries are left, so this client is no statistic
			client->flags.hidden_only = true;
			goto keep_client;
		}

		// Never recycle aliasclients (they are not counted above but
		// are only indirectly referenced by other clients)
		if(client->flags.aliasclient)
			goto keep_client;

		// Keep the rate limit of a client until reset_rate_limiting()
		// ends it, rate-limited queries are not counted above
		if(client->flags.rate_limited || client->rate_limit > 0)
			goto keep_client;

		// An address override pins this slot until the pause is removed.
		// Reusing its ID would apply it to an unrelated IP address.
		if(has_address_override(clientID, true))
			goto keep_client;

		// A full recycle table would lose the slot for good, keep the
		// client for a later run instead
		if(!set_next_recycled_ID(CLIENTS, clientID))
			goto keep_client;

		if(config.debug.gc.v.b)
		{
			char timestring[TIMESTR_SIZE];
			get_timestr(timestring, client->lastQuery, true, false);

			log_debug(DEBUG_GC, "Recycling client %s (ID %u, last query was %s)",
			          getstr(client->ippos), clientID, timestring);
		}

		// Wipe client's memory
		memset(client, 0, sizeof(clientsData));

		clients_recycled++;
		continue;

keep_client:
		if(cwrite != i)
			clients_lookup[cwrite] = clients_lookup[i];
		cwrite++;
	}
	if(clients_recycled > 0)
	{
		memset(clients_lookup + cwrite, 0,
		       (counters->clients_lookup_size - cwrite) * sizeof(*clients_lookup));
		counters->clients_lookup_size = cwrite;

		// The total counts the clients FTL knows, a client coming back
		// later is counted again when it is created anew
		counters->clients_total -= clients_recycled < counters->clients_total ?
		                           clients_recycled : counters->clients_total;
	}

	// Recycle domains
	// A domain can be recycled when no active query references it either
	// directly (domain->count == 0) or via CNAME chain
	// (domain->cname_refcount == 0), and its last query was > 24h ago.
	unsigned int domains_recycled = 0;
	unsigned int dwrite = 0;
	for(unsigned int i = 0; i < counters->domains_lookup_size; i++)
	{
		const unsigned int domainID = domains_lookup[i].id;
		domainsData *domain = getDomain(domainID, true);
		if(domain == NULL)
			continue;

		// Skip if still referenced by any query or CNAME chain
		// or if it is temporarily allowed for a client
		if(domain->count > 0 || domain->cname_refcount > 0 || domain->allowances > 0)
			goto keep_domain;
		if(domain->hiddencount > 0)
		{
			// Only hidden queries are left, see the clients above
			domain->flags.hidden_only = true;
			goto keep_domain;
		}

		// Only recycle domains when their last query was more than 24
		// hours ago. This ensures that we do not recycle domains that
		// have recently been seen but which are not part of any query
		// (e.g., intermediate domains during CNAME inspection), unless
		// shared memory runs full
		if(!pressure && domain->lastQuery > twentyfour_hrs_ago)
			goto keep_domain;

		// A full recycle table would lose the slot for good, keep the
		// domain for a later run instead
		if(!set_next_recycled_ID(DOMAINS, domainID))
			goto keep_domain;

		if(config.debug.gc.v.b)
		{
			char timestring[TIMESTR_SIZE];
			get_timestr(timestring, domain->lastQuery, true, false);

			log_debug(DEBUG_GC, "Recycling domain %s (ID %u, last query was %s)",
			          getstr(domain->domainpos), domainID, timestring);
		}

		// Wipe domain's memory
		memset(domain, 0, sizeof(domainsData));

		domains_recycled++;
		continue;

keep_domain:
		if(dwrite != i)
			domains_lookup[dwrite] = domains_lookup[i];
		dwrite++;
	}
	if(domains_recycled > 0)
	{
		memset(domains_lookup + dwrite, 0,
		       (counters->domains_lookup_size - dwrite) * sizeof(*domains_lookup));
		counters->domains_lookup_size = dwrite;

		// Same for the domains
		counters->domains_total -= domains_recycled < counters->domains_total ?
		                           domains_recycled : counters->domains_total;

		// Cached CNAME addinfo row IDs are keyed on domain IDs that
		// may now be handed out to other domains
		clear_addinfo_id_cache();
	}

	// Recycle cache records
	// A cache entry can be recycled when no active query references it,
	// which is indicated by cache->refcount == 0 (maintained
	// incrementally).
	unsigned int cache_recycled = 0;
	unsigned int kwrite = 0;
	for(unsigned int i = 0; i < counters->dns_cache_lookup_size; i++)
	{
		const unsigned int cacheID = dns_cache_lookup[i].id;
		DNSCacheData *cache = getDNSCache(cacheID, true);
		if(cache == NULL)
			continue;

		// Skip if still referenced by at least one query
		if(cache->refcount > 0)
			goto keep_cache;

		// A full recycle table would lose the slot for good, keep the
		// entry and its CNAME reference for a later run instead. Its
		// verdict is dropped, the domain and client IDs may be reused
		if(!set_next_recycled_ID(DNS_CACHE, cacheID))
		{
			reset_dns_cache_entry(cache);
			goto keep_cache;
		}

		// If this cache entry held a CNAME domain reference, decrement
		// that domain's cname_refcount. CNAME_domainID is initialized
		// to (unsigned int)-1 in findCacheID() and only set to a valid
		// value when cname_refcount is incremented
		// (dnsmasq_interface.c, CNAME chain blocking). We check the
		// sentinel rather than blocking_status because gravity reloads
		// can reset blocking_status to QUERY_UNKNOWN without clearing
		// CNAME_domainID.
		if(cache->CNAME_domainID != (unsigned int)-1)
		{
			domainsData *cname_domain = getDomain(cache->CNAME_domainID, true);
			if(cname_domain != NULL)
				cname_domain->cname_refcount--;
		}

		log_debug(DEBUG_GC, "Recycling cache entry with ID %u", cacheID);

		// Wipe cache entry's memory
		memset(cache, 0, sizeof(DNSCacheData));

		cache_recycled++;
		continue;

keep_cache:
		if(kwrite != i)
			dns_cache_lookup[kwrite] = dns_cache_lookup[i];
		kwrite++;
	}
	if(cache_recycled > 0)
	{
		memset(dns_cache_lookup + kwrite, 0,
		       (counters->dns_cache_lookup_size - kwrite) * sizeof(*dns_cache_lookup));
		counters->dns_cache_lookup_size = kwrite;
	}

	// The string pool only grows otherwise, drop the strings of what was
	// recycled
	if(pressure)
		compact_strings();

	// Scan number of recycled clients, domains, and cache entries if in
	// debug mode
	if(config.debug.gc.v.b)
	{
		unsigned int free_domains = 0, free_clients = 0, free_cache = 0;
		for(unsigned int clientID = 0; clientID < counters->clients; clientID++)
		{
			// Do not check magic to avoid skipping recycled clients
			const clientsData *client = getClient(clientID, false);
			if(client == NULL)
				continue;
			if(client->magic == 0x00)
				free_clients++;
		}
		for(unsigned int domainID = 0; domainID < counters->domains; domainID++)
		{
			// Do not check magic to avoid skipping recycled domains
			const domainsData *domain = getDomain(domainID, false);
			if(domain == NULL)
				continue;
			if(domain->magic == 0x00)
				free_domains++;
		}
		for(unsigned int cacheID = 0; cacheID < counters->dns_cache_size; cacheID++)
		{
			// Do not check magic to avoid skipping recycled cache entries
			const DNSCacheData *cache = getDNSCache(cacheID, false);
			if(cache == NULL)
				continue;
			if(cache->magic == 0x00)
				free_cache++;
		}

		log_debug(DEBUG_GC, "%u/%u clients, %u/%u domains and %u/%u cache records are free",
		          counters->clients_MAX + free_clients - counters->clients, counters->clients_MAX,
		          counters->domains_MAX + free_domains - counters->domains, counters->domains_MAX,
		          counters->dns_cache_MAX + free_cache - counters->dns_cache_size, counters->dns_cache_MAX);

		log_debug(DEBUG_GC, "Recycled %u clients, %u domains, and %u cache records (scanned %u queries)",
		          clients_recycled, domains_recycled, cache_recycled, counters->queries);
	}
}

/**
 * @brief Computes the maximum overtime slot to send.
 *
 * Round up the history in seconds. A 15-minute window, for example,
 * can touch three ten-minute intervals including the current one.
 *
 * @return The maximum overtime slot as an unsigned integer.
 */
unsigned int __attribute__((pure)) get_max_overtime_slot(void)
{
	const unsigned int history = min(config.webserver.api.maxHistory.v.ui, MAXLOGAGE * 3600);
	return (history + OVERTIME_INTERVAL - 1) / OVERTIME_INTERVAL;
}

// Subtract rate-limitation count from individual client counters
// As long as client->rate_limit is still larger than the allowed
// maximum count, the rate-limitation will just continue
static void reset_rate_limiting(void)
{
	for(unsigned int clientID = 0; clientID < counters->clients; clientID++)
	{
		clientsData *client = getClient(clientID, true);
		if(!client)
			continue;

		// Check if we are currently rate-limiting this client
		if(client->flags.rate_limited)
		{
			const char *clientIP = getstr(client->ippos);

			// Check if we want to continue rate limiting
			if(client->rate_limit > config.dns.rateLimit.count.v.ui)
			{
				log_info("Still rate-limiting %s as it made additional %u queries", clientIP, client->rate_limit);
			}
			// or if rate-limiting ends for this client now
			else
			{
				log_info("Ending rate-limitation of %s", clientIP);
				         client->flags.rate_limited = false;
			}
		}

		// Reset counter
		client->rate_limit = 0;
	}
}

static time_t lastRateLimitCleaner = 0;
// Returns how many more seconds until the current rate-limiting interval is over
int get_rate_limit_turnaround(const unsigned int rate_limit_count)
{
	const unsigned int how_often = rate_limit_count/config.dns.rateLimit.count.v.ui;
	return (int)((long)config.dns.rateLimit.interval.v.ui * how_often) - (time(NULL) - lastRateLimitCleaner);
}

static int check_space(const char *file, unsigned int LastUsage)
{
	if(config.misc.check.disk.v.ui == 0)
		return 0;

	unsigned int perc = 0;
	char buffer[64] = { 0 };
	// Warn if space usage at the device holding the corresponding file
	// exceeds the configured threshold and current usage is higher than
	// usage in the last run (to prevent log spam)
	perc = get_path_usage(file, buffer);
	log_debug(DEBUG_GC, "Checking free space at %s: %u%% %s %u%%", file, perc,
	          perc > config.misc.check.disk.v.ui ? ">" : "<=",
	          config.misc.check.disk.v.ui);
	if(perc > config.misc.check.disk.v.ui && perc > LastUsage && perc <= 100.0)
		log_resource_shortage(-1.0, 0, -1, perc, file, buffer);

	return perc;
}

static void check_load(void)
{
	if(!config.misc.check.load.v.b)
		return;

	// Get CPU load averages
	double load[3];
	if(get_load_averages(load) == -1)
		return;

	// Get total number of CPU cores
	const int nprocs = get_present_cpus();

	// Warn if 15 minute average of load exceeds number of available
	// processors
	if(load[2] > nprocs)
		log_resource_shortage(load[2], nprocs, -1, -1, NULL, NULL);
}


// Total number of queries removed from the front of the queries array. Every
// logical query index shifts down by the same amount, so a thread holding an
// index across an unlocked section can rebase it. Guarded by the SHM lock
static unsigned int queries_removed = 0;
unsigned int __attribute__((pure)) get_queries_removed(void)
{
	return queries_removed;
}

void runGC(const time_t now, time_t *lastGCrun, const bool flush)
{
	// Don't run GC when the async database import is not done yet. The run
	// stays due and is done once the import is
	if(!db_import_done)
		return;

	doGC = false;

	// Under pressure, queries the periodic export has not stored yet may be
	// removed below. Store those that are ready first
	if(shm_pressure && !flush)
		export_queries_to_disk(false);

	// Update lastGCrun timer
	if(lastGCrun != NULL)
		*lastGCrun = now + GCdelay - (now + GCdelay)%GCinterval;

	// Lock FTL's data structure, since it is likely that it will be changed here
	// Requests should not be processed/answered when data is about to change
	if(!flush)
		lock_shm();

	// Get minimum timestamp to keep
	time_t mintime = now;
	// Start of the over-time window after this run
	time_t window_start = now;
	// Index of the first query the export has not stored yet
	unsigned int keep_from = counters->queries;
	if(!flush)
	{
		// Normal GC run. Signed, maxHistory may be smaller than GCdelay
		mintime += (time_t)GCdelay - (time_t)config.webserver.api.maxHistory.v.ui;

		// Align the start time of this GC run to the GCinterval. Unless one of
		// the limits below applies, this also aligns with the oldest overTime
		// interval after GC is done.
		mintime -= mintime % GCinterval;

		// Keep the queries that may still receive a reply
		if(mintime > now - REPLY_TIMEOUT)
			mintime = now - REPLY_TIMEOUT;

		// The over-time window follows this cutoff. A query kept past it for
		// the export below may lie before the window when it is removed, no
		// slot is counted down for it then
		window_start = mintime;

		// Keep the queries the export has not stored yet, but no longer than
		// a day past the cutoff. Nothing is stored with a broken database,
		// database.maxDBdays 0 or a query database that could not be opened,
		// nor queries recorded at the maximum privacy level or hidden by
		// dns.ignoreLocalhost
		if(!FTLDBerror() && config.database.maxDBdays.v.ui > 0)
		{
			const time_t drop_until = mintime - (time_t)(MAXLOGAGE*3600);
			keep_from = get_export_index();
			for(unsigned int i = keep_from; i < counters->queries; i++)
			{
				const queriesData *query = getQuery(i, true);
				if(query == NULL || query->flags.hidden ||
				   query->privacylevel >= PRIVACY_MAXIMUM ||
				   query->timestamp <= drop_until)
					continue;
				if(query->timestamp <= mintime)
					mintime = (time_t)query->timestamp - 1;
				break;
			}
		}
	}

	// When shared memory runs full, remove the older half of the queries
	// in memory, too, but none younger than SHM_PRESSURE_MIN_AGE. This does
	// not wait for an export that fails, FTL cannot run without room
	const bool pressure = shm_pressure && !flush;
	shm_pressure = false;
	time_t removetime = mintime;
	const queriesData *oldest = pressure && counters->queries > 0 ? getQuery(0, true) : NULL;
	if(oldest != NULL)
	{
		time_t half = (time_t)oldest->timestamp + (now - (time_t)oldest->timestamp) / 2;
		if(half > now - SHM_PRESSURE_MIN_AGE)
			half = now - SHM_PRESSURE_MIN_AGE;
		if(half > removetime)
			removetime = half;

		char timestring[TIMESTR_SIZE];
		get_timestr(timestring, removetime, false, false);
		log_warn("Shared memory is running full, keeping only queries after %s in memory", timestring);
	}

	if(config.debug.gc.v.b)
	{
		timer_start(GC_TIMER);
		char timestring[TIMESTR_SIZE];
		get_timestr(timestring, mintime, false, false);
		log_debug(DEBUG_GC, "GC starting, mintime: %s (%lu), counters->queries = %u",
		          timestring, (unsigned long)mintime, counters->queries);
	}

	// Process all queries
	unsigned int removed = 0, dropped = 0;
	int64_t last_removed_id = -1;
	for(unsigned int i = 0; i < counters->queries; i++)
	{
		queriesData *query = getQuery(i, true);
		if(query == NULL)
			continue;

		// An explicit flush removes every query present under the lock.
		// Query times have fractional seconds and can be out of order,
		// so the integer GC cutoff cannot delimit a flush.
		if(!flush)
		{
			if(query->timestamp > removetime)
				break;

			// Under pressure, remove no more queries than the recycle
			// table takes the domains and cache entries of in one run.
			if(query->timestamp > mintime && removed >= RECYCLE_ARRAY_LEN)
				break;
		}

		// A hidden query never entered any statistic, so nothing has to be
		// given back here either - only the references that keep its client,
		// domain and cache record alive (below) were taken for it
		const bool hidden = query->flags.hidden;

		// Not stored for a day, or removed early under pressure
		if(i >= keep_from && !hidden && query->privacylevel < PRIVACY_MAXIMUM)
			dropped++;

		// Check if this query is blocked
		const bool blocked = !hidden && is_blocked(query->status);

		// Adjust client counter (total and overTime)
		const int timeidx = getOverTimeID(query->timestamp);
		clientsData *client = getClient(query->clientID, true);
		if(client != NULL)
			change_clientcount(client, -1, blocked ? -1 : 0, timeidx, -1, hidden);

		// Adjust domain counter (no overTime information)
		domainsData *domain = getDomain(query->domainID, true);
		if(domain != NULL)
		{
			if(hidden)
				domain->hiddencount--;
			else
				domain->count--;
			if(blocked)
				domain->blockedcount--;
		}

		// Adjust upstream counter (no overTime information)
		// Only if this query still holds a count. query_blocked() hands
		// it back when a forwarded query turns out to be blocked, and
		// the query keeps its upstreamID after that. A hidden query never
		// took one
		if(query->flags.upstream_counted && !hidden && query->upstreamID > -1)
		{
			upstreamsData *upstream = getUpstream(query->upstreamID, true);
			if(upstream != NULL)
				// Adjust upstream counter
				upstream->count--;

			query->flags.upstream_counted = false;
		}

		// Adjust cache refcount
		if(query->cacheID > -1)
		{
			DNSCacheData *cache = getDNSCache(query->cacheID, true);
			if(cache != NULL)
				cache->refcount--;
		}

		// Adjust CNAME domain refcount
		if(query->CNAME_domainID > -1)
		{
			domainsData *cname_domain = getDomain(query->CNAME_domainID, true);
			if(cname_domain != NULL)
				cname_domain->cname_refcount--;
		}

		if(hidden)
		{
			counters->hidden_queries--;
		}
		else
		{
			// Update reply counters
			counters->reply[query->reply]--;
			log_debug(DEBUG_STATUS, "reply type %u removed (GC), ID = %d, new count = %u", query->reply, query->id, counters->reply[query->reply]);

			// Update type counters
			counters->querytype[query->type]--;
			log_debug(DEBUG_STATUS, "query type %u removed (GC), ID = %d, new count = %u", query->type, query->id, counters->querytype[query->type]);

			// Subtract UNKNOWN from the counters before
			// setting the status if different.
			// Minus one here and plus one below = net zero
			counters->status[QUERY_UNKNOWN]--;
			log_debug(DEBUG_STATUS, "status %d removed (GC), ID = %d, new count = %u", QUERY_UNKNOWN, query->id, counters->status[QUERY_UNKNOWN]);

			// Set query again to UNKNOWN to reset the counters
			query_set_status(query, QUERY_UNKNOWN);
		}

		if(!hidden && query->privacylevel >= PRIVACY_MAXIMUM)
			counters->queries_maxprivacy--;

		// Count removed queries
		removed++;
		last_removed_id = query->db;
	}

	if(dropped > 0 && pressure)
		log_warn("Removed %u queries from memory before they were stored in %s",
		         dropped, config.files.database.v.s);
	else if(dropped > 0)
		log_warn("Removed %u queries from memory that could not be stored in %s for a day",
		         dropped, config.files.database.v.s);

	// Only perform memory operations when we actually removed queries
	if(removed > 0)
	{
		// Instead of memmove-ing all surviving queries to the front
		// (which copies potentially millions of entries under the SHM lock),
		// we simply advance the queries_offset. The _getQuery() function
		// adds this offset when translating logical indices to physical
		// array positions, so all code transparently sees the correct data.
		//
		// Dead space at the front [0..offset-1] is reclaimed lazily:
		// shm_ensure_size() compacts (memmove + reset offset) only when
		// the physical array actually runs out of room.
		counters->queries_offset += removed;
		counters->queries -= removed;
		queries_removed += removed;

		// Invalidate the query ID cache since all logical indices shifted
		queryIDMap_clear();

		// The bound of how far query timestamps fall out of order may be
		// smaller without the query that set it. IDs grow with the
		// position, so it is gone if its ID is not above the last one
		// removed
		if(counters->query_time_disorder > 0.0 &&
		   counters->query_time_disorder_id <= last_removed_id)
			retrack_query_times();
	}

	// Drop unused client names before recycle() compacts the string pool
	oldest = counters->queries > 0 ? getQuery(0, true) : NULL;
	if(counters->queries == 0 || oldest != NULL)
		name_history_gc(oldest != NULL ? oldest->db : counters->next_query_id);

	// Recycle old clients and domains
	recycle(pressure);

	// Determine if overTime memory needs to get moved. A flush keeps the
	// current window, the removed queries were already subtracted above
	if(!flush)
		moveOverTimeMemory(window_start);

	log_debug(DEBUG_GC, "GC removed %u queries (took %.2f ms)", removed, timer_elapsed_msec(GC_TIMER));

	// Release thread lock
	if(!flush)
		unlock_shm();

	// dump_strings() takes the lock only to copy the string table. A log
	// flush runs with the lock held by its caller and writes no dump
	if(!flush && config.debug.gc.v.b)
		dump_strings();
}

static bool check_files_on_same_device(const char *path1, const char *path2)
{
	struct stat s1, s2;
	if(stat(path1, &s1) != 0 || stat(path2, &s2) != 0)
	{
		log_warn("check_files_on_same_device(): stat() failed: %s", strerror(errno));
		return false;
	}

	return s1.st_dev == s2.st_dev;
}

/**
 * @brief Set the garbage collection interval dynamically based on the
 *        webserver.api.maxHistory configuration.
 *
 * This function adjusts the garbage collection (GC) interval depending on the
 * value of `webserver.api.maxHistory`. The default GC interval is ten minutes.
 * However, if `webserver.api.maxHistory` is set to zero, indicating that the
 * user wants to keep as few queries as possible in the history, the GC interval
 * is reduced to one minute. Despite this reduction, a small number of queries
 * are still retained to correlate replies with their corresponding queries. We
 * also set the GC delay to ten seconds to ensure that the GC thread does not
 * run at the top of the hour, which is a common time for other tasks to run on
 * the host.
 *
 * This function is called during the initialization of the FTL engine by
 * initOverTime()
 *
 * @return The current, possibly altered, GC interval in seconds.
 */
unsigned int set_gc_interval(void)
{
	if(config.webserver.api.maxHistory.v.ui == 0)
	{
		GCinterval = 60;
		GCdelay = 10;
	}

	return GCinterval;
}

void *GC_thread(void *val)
{
	(void)val; // Mark parameter as unused

	// Set thread name
	prctl(PR_SET_NAME, thread_names[GC], 0, 0, 0);

	lastRateLimitCleaner = time(NULL);
	// Continue from the interval the over-time window ends with, the clock may
	// have passed it since initOverTime()
	time_t lastGCrun = overTime[get_max_overtime_slot()].timestamp - OVERTIME_INTERVAL / 2;
	time_t lastResourceCheck = 0;
	time_t lastCPUcheck = 0;

	// Remember disk usage
	unsigned int LastLogStorageUsage = 0;
	unsigned int LastDBStorageUsage = 0;

	// Whether an external tracer has been detected
	bool is_debugged = false;

	bool db_and_log_on_same_dev = false;
	db_and_log_on_same_dev = check_files_on_same_device(config.files.database.v.s, config.files.log.ftl.v.s);

	// Create inotify watcher for pihole.toml config file
	watch_config(true);

	// The watcher above reports only what follows it, so compare the file
	// against the loaded configuration once to pick up anything written
	// during startup
	reread_config();

	// Run as long as this thread is not canceled
	while(!killed)
	{
		const time_t now = time(NULL);
		const double time_start = double_time();
		if(config.dns.rateLimit.interval.v.ui > 0 &&
		   (unsigned int)(now - lastRateLimitCleaner) >= config.dns.rateLimit.interval.v.ui)
		{
			lastRateLimitCleaner = now;
			lock_shm();
			reset_rate_limiting();
			unlock_shm();
		}

		// Intermediate cancellation-point
		if(killed)
			break;

		// Calculate average CPU usage
		// This is done once every ten seconds to get averaged values
		// A time in the future dates from before a backwards clock step
		if(now < lastCPUcheck || now - lastCPUcheck >= CPU_AVERAGE_INTERVAL)
		{
			lastCPUcheck = now;
			calc_cpu_usage(CPU_AVERAGE_INTERVAL);
		}

		// Check available resources
		if(now < lastResourceCheck || now - lastResourceCheck >= RCinterval)
		{
			// Check load averages
			check_load();

			// Check disk space of database file
			LastDBStorageUsage = check_space(config.files.database.v.s, LastDBStorageUsage);

			// Check disk space of log file only if they are not on
			// the same file system
			if(!db_and_log_on_same_dev)
				LastLogStorageUsage = check_space(config.files.log.ftl.v.s, LastLogStorageUsage);

			lastResourceCheck = now;
		}

		// Warn about shared memory running full
		report_shm_shortage();

		// Show a failed write to pihole.log in the web interface
		report_dnsmasq_log_error();

		// Intermediate cancellation-point
		if(killed)
			break;

		if(now + (time_t)GCdelay < lastGCrun || now + GCdelay - lastGCrun >= GCinterval || doGC)
			runGC(now, &lastGCrun, false);

		// Intermediate cancellation-point
		if(killed)
			break;

		// Check if pihole.toml has been modified or a reread is pending
		if(check_inotify_event() || reread_config_deferred())
		{
			// Reload config
			reread_config();
		}

		// Intermediate cancellation-point
		if(killed)
			break;

		// Reset the queries-per-second counter
		lock_shm();
		reset_qps(now);
		unlock_shm();

		// Intermediate cancellation-point
		if(killed)
			break;

		// Check if we need to search for hash collisions
		if(get_and_clear_event(SEARCH_LOOKUP_HASH_COLLISIONS))
		{
			lock_shm();
			lookup_find_hash_collisions();
			print_recycle_list_fullness();
			unlock_shm();
		}

		// Intermediate cancellation-point
		if(killed)
			break;

		// Check if FTL is being debugged and set dnsmasq's debug mode
		// accordingly
		const pid_t dpid = debugger();
		if((dpid > 0) != is_debugged)
		{
			is_debugged = dpid > 0;
			set_dnsmasq_debug(is_debugged, dpid);
		}

		// Intermediate cancellation-point
		if(killed)
			break;

		// Check if a configuration change asked for a restart and enough
		// time has passed for further changes to have arrived
		check_pending_restart();

		// Check if we need to terminate/restart FTL but this has been
		// postponed because of an ongoing gravity run
		check_if_want_terminate();

		// Sleep for the remaining time of the interval (if any)
		const double time_end = double_time();
		const double time_diff = time_end - time_start;
		const double sleep_time = 1.0 - time_diff; // 1.0 second interval

		if(sleep_time > 0)
			thread_sleepms(GC, (unsigned int)(sleep_time*1000));
	}

	// Close inotify watcher
	watch_config(false);

	log_info("Terminating GC thread");
	return NULL;
}
