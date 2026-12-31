/* Pi-hole: A black hole for Internet advertisements
*  (c) 2017 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  Query processing routines
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */

#include "FTL.h"
#include "datastructure.h"
#include "shmem.h"
#include "timers.h"
#include "log.h"
// enum REGEX
#include "regex_r.h"
// gravityDB_reopen()
#include "database/gravity-db.h"
// hold_messages()
#include "database/message-table.h"
// bool startup
#include "main.h"
// reset_aliasclient()
#include "database/aliasclients.h"
// config struct
#include "config/config.h"
// dotdoh_uri_for_listener()
#include "dotdoh/proxy.h"
// set_event(RESOLVE_NEW_HOSTNAMES)
#include "events.h"
// overTime array
#include "overTime.h"
// short_path()
#include "files.h"
// lookup_insert
#include "lookup-table.h"
// client_name_at()
#include "name-history.h"

// converts upper to lower case, and leaves other characters unchanged
// Optimized version using pointer arithmetic for better performance
void strtolower(char *str)
{
	for(; *str; ++str)
		*str = tolower(*str);
}

// copies src to dst while converting to lower case, ensuring null-termination
// and avoiding buffer overflows
void strcpy_tolower(char *dst, const char *src, size_t dstsize)
{
	const char *end = dst + dstsize - 1;
	for(; *src && dst < end; ++src, ++dst)
		// DNS domain names are pure ASCII. Use a branchless bit-trick
		// instead of the locale-aware tolower() from <ctype.h>, which
		// on glibc involves a two-pointer-dereference table lookup and
		// on musl may be an actual function call. The '| 0x20' trick
		// converts uppercase A-Z to lowercase a-z by setting bit 5;
		// for all other ASCII characters the result is identical.
		*dst = (*src >= 'A' && *src <= 'Z') ? (*src | 0x20) : *src;
	*dst = '\0';
}

/**
 * @brief Computes a hash value for a given string using the FNV-1a hash
 * algorithm.
 *
 * This function is marked as pure, indicating that it has no side effects and
 * its return value depends only on the input parameters.
 *
 * @param s The input string to be hashed.
 * @return The computed hash value as a 32-bit unsigned integer.
 *
 * @note FNV-1a (Fowler-Noll-Vo) is a non-cryptographic hash function with good
 *       distribution for short ASCII strings such as domain names and IP
 *       addresses. It uses 2 dependent operations per byte (xor + multiply)
 *       with no finalization step, making it faster than Jenkins' One-at-a-Time
 *       (3 ops/byte + 3-op finalization) for the typical input lengths seen in
 *       DNS resolution. More details can be found at:
 *       http://www.isthe.com/chongo/tech/comp/fnv/
 */
uint32_t __attribute__ ((pure)) hashStr(const char *s)
{
	// FNV-1a hash: XOR each byte into the hash, then multiply by the FNV
	// prime. The offset basis and prime are defined by the FNV specification
	// for 32-bit hashes.
	uint32_t hash = 2166136261u; // FNV offset basis
	for(; *s; ++s)
	{
		hash ^= (unsigned char)*s;
		hash *= 16777619u; // FNV prime
	}
	return hash;
}

/**
 * @brief Computes a hash value for the cache IDs using a simple XOR operation.
 *
 * This function is marked as pure, indicating that it has no side effects and
 * its return value depends only on the input parameters.
 *
 * @param a The first unsigned integer (domain ID).
 * @param b The second unsigned integer (client ID).
 * @param c The third unsigned integer (enum query_type ID).
 * @return The computed hash value as a 32-bit unsigned integer.
 */
static uint32_t __attribute__ ((pure)) hashCacheIDs(const unsigned int domainID,
                                                    const unsigned int clientID,
                                                    const enum query_type query_type)
{
	// We distribute the available bits as follows:
	// - 16 bits for the domain ID (2^16 = 65536 unique domains)
	// - 11 bits for the client ID (2^11 = 2048 unique clients)
	// -  	5 bits for the query type (2^5 = 32 unique query types)
	//
	// It is unlikely that we will ever reach these number of unique domains
	// or clients due to recycling, so this hash function should always
	// return unique hash values.
	//
	// Even if more than 65536 domains or more than 2048 clients are used,
	// the hash works as our binsearch implementation handles collisions
	// gracefully. Furthermore, it is rather unlikely that collisions will
	// ever really occur in practice even if the numbers above are exceeded
	// as not every single domain will be queried by every single client for
	// every possible query type.
	//
	// We use the XOR operation to combine the three values into a single
	// hash value. XOR uses less transistors than other operations, making
	// it possibly slightly more efficient on embedded systems. Both XOR and
	// addition happen faster than a single clock cycle on pretty much every
	// CPU, so the performance difference is negligible.

	return (((uint32_t)domainID) << 16) ^ ((uint32_t)(clientID) << 5) ^ query_type;
}

// Process-local direct-mapped cache: dnsmasq query ID -> query index
// Provides O(1) lookup in findQueryID() instead of O(MAXITER) linear scan.
// Since dnsmasq IDs are an incrementing counter, a direct-mapped cache works
// perfectly: each new ID naturally evicts the oldest entry at its slot, giving
// a sliding window of the last QUERY_ID_MAP_SIZE IDs. Cleared after GC memmove
// (which shifts all query indices).
#define QUERY_ID_MAP_SIZE 4096u  // Must be power of 2
#define QUERY_ID_MAP_MASK (QUERY_ID_MAP_SIZE - 1u)

static struct {
	int dnsmasq_id;
	int query_index;
} query_id_map[QUERY_ID_MAP_SIZE];

void queryIDMap_insert(const int dnsmasq_id, const int query_index)
{
	const unsigned int slot = (unsigned int)dnsmasq_id & QUERY_ID_MAP_MASK;
	query_id_map[slot].dnsmasq_id = dnsmasq_id;
	query_id_map[slot].query_index = query_index;
}

void queryIDMap_clear(void)
{
	memset(query_id_map, 0, sizeof(query_id_map));
}

int findQueryID(const int id)
{
	// Queries imported from the database carry no dnsmasq ID (-1)
	if(id < 0 || counters->queries == 0)
		return -1;

	// Try O(1) direct-mapped cache lookup
	const unsigned int slot = (unsigned int)id & QUERY_ID_MAP_MASK;
	if(query_id_map[slot].dnsmasq_id == id)
	{
		const int qi = query_id_map[slot].query_index;
		// Validate against shared memory (index may be stale after GC)
		if(qi >= 0 && qi < (int)counters->queries)
		{
			const queriesData *query = getQuery(qi, true);
			if(query != NULL && query->id == id)
				return qi;
		}
	}

	// Nothing to scan - probing the array anyway would read an empty slot
	// and log a spurious magic byte error
	if(counters->queries == 0)
		return -1;

	// Fallback: reverse linear scan up to MAXITER queries
	const unsigned int until = counters->queries > MAXITER ? counters->queries - MAXITER : 0;
	const unsigned int start = counters->queries > 0 ? counters->queries - 1 : 0;

	// Check UUIDs of queries
	for(unsigned int i = start; i >= until; i--)
	{
		const queriesData *query = getQuery(i, true);

		// Check if the returned pointer is valid before trying to access it
		if(query != NULL && query->id == id)
			return i;

		// If we reached the beginning of the array, we can stop
		if(i == 0)
			break;
	}

	// If not found
	return -1;
}

int _findUpstreamID(const char *upstreamString, const in_port_t port, int line, const char *func, const char *file)
{
	// Encrypted upstreams are forwarded to an internal loopback proxy tuple
	// (127.47.11.N#port). Record the real configured upstream instead, so every
	// consumer (all API endpoints, PADD, the query database, ...) sees it and
	// not the internal address. Cheap for plaintext upstreams: the prefix check
	// inside short-circuits before any config walk.
	in_port_t eff_port = port;
	char dotdoh_uri[512];
	int dotdoh_port = 0;
	if(dotdoh_uri_for_listener(upstreamString, port, dotdoh_uri, sizeof(dotdoh_uri), &dotdoh_port))
	{
		upstreamString = dotdoh_uri;
		eff_port = (in_port_t)dotdoh_port;
	}

	// Go through already knows upstream servers and see if we used one of those
	for(unsigned int upstreamID = 0; upstreamID < counters->upstreams; upstreamID++)
	{
		// Get upstream pointer
		const upstreamsData *upstream = _getUpstream(upstreamID, true, line, func, file);

		// Check if the returned pointer is valid before trying to access it
		if(upstream == NULL)
			continue;

		if(strcmp(getstr(upstream->ippos), upstreamString) == 0 && upstream->port == eff_port)
			return upstreamID;
	}
	// This upstream server is not known
	// Store ID
	const unsigned int upstreamID = counters->upstreams;
	log_debug(DEBUG_GC, "New upstream server: %s:%u (ID %u)", upstreamString, eff_port, upstreamID);

	// Get upstream pointer
	upstreamsData *upstream = _getUpstream(upstreamID, false, line, func, file);
	if(upstream == NULL)
	{
		log_err("Encountered serious memory error in findupstreamID()");
		return -1;
	}

	// Set magic byte
	upstream->magic = MAGICBYTE;
	// Save upstream destination IP address
	upstream->ippos = addstr(upstreamString);
	upstream->failed = 0;
	// Initialize upstream hostname
	// Due to the nature of us being the resolver,
	// the actual resolving of the host name has
	// to be done separately to be non-blocking
	upstream->flags.new = true;
	upstream->namepos = 0; // 0 -> string with length zero
	// Initialize response time values
	upstream->rtime = 0.0;
	upstream->rtuncertainty = 0.0;
	upstream->responses = 0u;
	// This is a new upstream server
	set_event(RESOLVE_NEW_HOSTNAMES);
	upstream->lastQuery = 0.0;
	// Store port
	upstream->port = eff_port;
	// Increase counter by one
	counters->upstreams++;

	return upstreamID;
}

static int get_next_free_domainID(void)
{
	// First, try to obtain a previously recycled domain ID
	unsigned int domainID = 0;
	if(get_next_recycled_ID(DOMAINS, &domainID))
		return domainID;

	// If we did not return until here, then we need to allocate a new domain ID
	return counters->domains;
}

static bool cmp_domain(const struct lookup_table *entry, const struct lookup_data *lookup_data)
{
	// Get domain pointer
	const domainsData *domain = getDomain(entry->id, true);

	// Check if the returned pointer is valid before trying to access it
	if(domain == NULL)
		return false;

	// Compare domain strings
	return strcmp(getstr(domain->domainpos), lookup_data->domain) == 0;
}

// Get the ID of a known domain without creating a record, -1 if unknown
int lookupDomainID(const char *domainString)
{
	const struct lookup_data lookup_data = { .domain = domainString };
	unsigned int domainID = 0;
	if(lookup_find_id(DOMAINS_LOOKUP, hashStr(domainString), &lookup_data, &domainID, cmp_domain))
		return domainID;

	return -1;
}

int _findDomainID(const char *domainString, const bool count, const bool hidden, int line, const char *func, const char *file)
{
	// Get domain hash
	const uint32_t hash = hashStr(domainString);

	// Use lookup table to speed up domain lookups
	const struct lookup_data lookup_data = { .domain = domainString	};
	unsigned int domainID = 0;
	if(lookup_find_id(DOMAINS_LOOKUP, hash, &lookup_data, &domainID, cmp_domain))
	{
		// Get domain pointer
		domainsData *domain = getDomain(domainID, true);

		// Check if the returned pointer is valid before trying to access it
		if(domain == NULL)
			return -1;

		// Add one if count == true (do not add one, e.g., during CNAME inspection)
		if(count) { if(hidden) domain->hiddencount++; else domain->count++; }
		if(!hidden)
			domain->flags.hidden_only = false;
		return domainID;
	}

	// If we did not return until here, then this domain is not known and we
	// need to create a new domain entry

	// Get new domain ID
	domainID = get_next_free_domainID();

	// Get domain pointer
	domainsData *domain = _getDomain(domainID, false, line, func, file);
	if(domain == NULL)
	{
		log_err("Encountered serious memory error in findDomainID()");
		return -1;
	}

	log_debug(DEBUG_GC, "New domain: %s (ID %u)", domainString, domainID);

	// Insert domain into lookup table
	lookup_insert(DOMAINS_LOOKUP, domainID, hash);

	// Set magic byte
	domain->magic = MAGICBYTE;
	// Set ID
	domain->id = domainID;
	// Set its counter to 1 only if this domain is to be counted
	// Domains only encountered during CNAME inspection are NOT counted here
	domain->count = count && !hidden ? 1 : 0;
	domain->hiddencount = count && hidden ? 1 : 0;
	domain->flags.hidden_only = hidden;
	// Set blocked counter to zero
	domain->blockedcount = 0;
	// Store domain name - no need to check for NULL here as it doesn't harm
	domain->domainpos = addstr(domainString);
	// Store pre-computed hash for faster lookups later on
	domain->hash = hash;
	domain->lastQuery = 0.0;
	// Count the slot only if it is a new one at the end, a recycled one is
	// below and counted already
	if((unsigned int)domainID == counters->domains)
		counters->domains++;
	counters->domains_total++;

	return domainID;
}

static int get_next_free_clientID(void)
{
	// First, try to obtain a previously recycled client ID
	unsigned int clientID = 0;
	if(get_next_recycled_ID(CLIENTS, &clientID))
		return clientID;

	// If we did not return until here, then we need to allocate a new client ID
	return counters->clients;
}

static bool cmp_client(const struct lookup_table *entry, const struct lookup_data *lookup_data)
{
	// Get client pointer
	const clientsData *client = getClient(entry->id, true);

	// Check if the returned pointer is valid before trying to access it
	if(client == NULL)
		return false;

	// Compare client strings
	return strcmp(getstr(client->ippos), lookup_data->client) == 0;
}

int _findClientID(const char *clientIP, const bool count, const bool aliasclient,
                  const double now, const bool hidden, int line, const char *func, const char *file)
{
	// Get client hash
	const uint32_t hash = hashStr(clientIP);

	// Use lookup table to speed up domain lookups
	const struct lookup_data lookup_data = { .client = clientIP };
	unsigned int clientID = 0;
	if(lookup_find_id(CLIENTS_LOOKUP, hash, &lookup_data, &clientID, cmp_client))
	{
		// Get client pointer
		clientsData *client = getClient(clientID, true);

		// Check if the returned pointer is valid before trying to access it
		if(client == NULL)
			return -1;

		// Add one if count == true (do not add one, e.g., during ARP table processing)
		if(count && !aliasclient)
		{
			change_clientcount(client, 1, 0, -1, 0, hidden);
			if(!hidden)
				client->flags.hidden_only = false;
		}
		return clientID;
	}

	// Return -1 (= not found) if count is false because we do not want to create a new client here
	// Proceed if we are looking for a alias-client because we want to create a new record
	if(!count && !aliasclient)
		return -1;

	// If we did not return until here, then this client is definitely new
	// Get new client ID
	clientID = get_next_free_clientID();

	// Get client pointer
	clientsData *client = _getClient(clientID, false, line, func, file);
	if(client == NULL)
	{
		log_err("Encountered serious memory error in findClientID()");
		return -1;
	}

	log_debug(DEBUG_GC, "New client: %s (ID %u)", clientIP, clientID);

	// Insert domain into lookup table
	lookup_insert(CLIENTS_LOOKUP, clientID, hash);

	// Set magic byte
	client->magic = MAGICBYTE;
	// Set its counter to 1
	client->count = (count && !aliasclient && !hidden) ? 1 : 0;
	client->hiddencount = (count && !aliasclient && hidden) ? 1 : 0;
	client->flags.hidden_only = count && !aliasclient && hidden;
	// Initialize blocked count to zero
	client->blockedcount = 0;
	// Store client IP - no need to check for NULL here as it doesn't harm
	client->ippos = addstr(clientIP);
	// Store pre-computed hash for faster lookups later on
	client->hash = hash;
	// Initialize client hostname
	// Due to the nature of us being the resolver,
	// the actual resolving of the host name has
	// to be done separately to be non-blocking
	client->flags.new = true;
	client->namepos = 0;
	set_event(RESOLVE_NEW_HOSTNAMES);
	// No query seen so far
	client->lastQuery = 0.0;
	client->numQueriesARP = client->count;
	// Configured groups are yet unknown
	client->flags.found_group = false;
	client->flags.groups_looked_up = false;
	client->gravity_id = -1;
	client->flags.exempt = blocking_exempts(NULL);
	client->groupspos = 0u;
	client->firstSeen = now;
	// Interface is not yet known
	client->ifacepos = 0;
	// Set all MAC address bytes to zero
	client->hwlen = -1;
	memset(client->hwaddr, 0, sizeof(client->hwaddr));
	client->lastMACLookup = 0;
	// This may be an alias-client, the ID is set elsewhere
	client->flags.aliasclient = aliasclient;
	client->aliasclient_id = -1;

	// Initialize client-specific overTime data
	memset(client->overTime, 0, sizeof(client->overTime));

	// Store client ID
	client->id = clientID;

	// Count the slot only if it is a new one at the end, a recycled one is
	// below and counted already
	if((unsigned int)clientID == counters->clients)
		counters->clients++;
	counters->clients_total++;

	// Check if this client is managed by a alias-client
	if(!aliasclient)
		reset_aliasclient(NULL, client);

	return clientID;
}

/**
 * @brief Updates the client count, blocked count, and overtime data for a given
 * client.
 *
 * This function modifies the client's count and blocked count by the specified
 * amounts. Additionally, if a valid overtime index is provided, it updates the
 * overtime data for the client and the global overtime array. This update can
 * be avoided by setting overTimeIdx to -1.
 *
 * @param client Pointer to the clientsData structure representing the client.
 * @param total The amount to add to the client's count.
 * @param blocked The amount to add to the client's blocked count.
 * @param overTimeIdx The index of the overtime slot to update. Must be between
 * 0 and OVERTIME_SLOTS - 1 or -1 to skip updating the overtime data.
 * @param overTimeMod The amount to add to the specified overtime slot.
 * @param hidden Book the change on the client's hidden counter instead. Hidden
 * queries are no statistic, so they never touch overTime data either.
 */
void change_clientcount(clientsData *client, const int total, const int blocked,
                        const int overTimeIdx, const int overTimeMod, const bool hidden)
{
		if(hidden)
		{
			client->hiddencount += total;
			return;
		}

		client->count += total;
		client->blockedcount += blocked;
		if(overTimeIdx > -1 && (unsigned int)overTimeIdx < OVERTIME_SLOTS)
		{
			overTime[overTimeIdx].total += overTimeMod;
			log_debug(DEBUG_OVERTIME, "overTime[%d].total += %d = %d",
			          overTimeIdx, overTimeMod, overTime[overTimeIdx].total);
			client->overTime[overTimeIdx] += overTimeMod;
		}

		// Also add counts to the connected alias-client (if any)
		if(client->flags.aliasclient)
		{
			log_warn("Should not add to alias-client directly (client \"%s\" (%s))!",
			         getstr(client->namepos), getstr(client->ippos));
			return;
		}
		if(client->aliasclient_id > -1)
		{
			clientsData *aliasclient = getClient(client->aliasclient_id, true);
			if(aliasclient == NULL)
				return;
			aliasclient->count += total;
			aliasclient->blockedcount += blocked;
			if(overTimeIdx > -1 && (unsigned int)overTimeIdx < OVERTIME_SLOTS)
				aliasclient->overTime[overTimeIdx] += overTimeMod;
		}
}

static int get_next_free_cacheID(void)
{
	// First, try to obtain a previously recycled cache ID
	unsigned int cacheID = 0;
	if(get_next_recycled_ID(DNS_CACHE, &cacheID))
		return cacheID;

	// If we did not return until here, then we need to allocate a new cache ID
	return counters->dns_cache_size;
}

static bool cmp_cache(const struct lookup_table *entry, const struct lookup_data *lookup_data)
{
	// Get cache pointer
	const DNSCacheData *cache = getDNSCache(entry->id, true);

	// Check if the returned pointer is valid before trying to access it
	if(cache == NULL)
		return false;

	// Compare cache data
	return cache->domainID == lookup_data->domainID &&
	       cache->clientID == lookup_data->clientID &&
	       cache->query_type == lookup_data->query_type;
}

int _findCacheID(const unsigned int domainID, const unsigned int clientID, const enum query_type query_type,
                 const bool create_new, const char *func, int line, const char *file)
{
	// Get cache hash
	const uint32_t hash = hashCacheIDs(domainID, clientID, query_type);

	// Use lookup table to speed up cache lookups
	const struct lookup_data lookup_data = { .domainID = domainID, .clientID = clientID, .query_type = query_type };
	unsigned int cacheID = 0;
	if(lookup_find_id(DNS_CACHE_LOOKUP, hash, &lookup_data, &cacheID, cmp_cache))
	{
		// Get cache pointer
		DNSCacheData *cache = getDNSCache(cacheID, true);

		// Check if the returned pointer is valid before trying to access it
		if(cache == NULL)
			return -1;

		return cacheID;
	}

	if(!create_new)
		return -1;

	// Get ID of new cache entry
	cacheID = get_next_free_cacheID();

	// Get client pointer
	DNSCacheData *dns_cache = _getDNSCache(cacheID, false, line, func, file);

	if(dns_cache == NULL)
	{
		log_err("Encountered serious memory error in findCacheID()");
		return -1;
	}

	log_debug(DEBUG_GC, "New cache entry: domainID %u, clientID %u, query_type %u (ID %u)",
	          domainID, clientID, query_type, cacheID);

	// Insert cache into lookup table
	lookup_insert(DNS_CACHE_LOOKUP, cacheID, hash);

	// Initialize cache entry
	dns_cache->magic = MAGICBYTE;
	dns_cache->blocking_status = QUERY_UNKNOWN;
	dns_cache->expires = 0;
	dns_cache->hash = hash;
	dns_cache->domainID = domainID;
	dns_cache->clientID = clientID;
	dns_cache->query_type = query_type;
	dns_cache->force_reply = 0u;
	dns_cache->CNAME_domainID = (unsigned int)-1; // not set
	dns_cache->list_id = -1; // -1 = not set

	// Count the slot only if it is a new one at the end, a recycled one is
	// below and counted already
	if((unsigned int)cacheID == counters->dns_cache_size)
		counters->dns_cache_size++;

	return cacheID;
}

bool isValidIPv4(const char *addr)
{
	struct sockaddr_in sa;
	return inet_pton(AF_INET, addr, &(sa.sin_addr)) != 0;
}

bool isValidIPv6(const char *addr)
{
	struct sockaddr_in6 sa;
	return inet_pton(AF_INET6, addr, &(sa.sin6_addr)) != 0;
}

// Privacy-level sensitive subroutine that returns the domain name
// only when appropriate for the requested query
const char *getDomainString(const queriesData *query)
{
	// Check if the returned pointer is valid before trying to access it
	if(query == NULL)
		return "";

	if(query->privacylevel < PRIVACY_HIDE_DOMAINS)
	{
		// Get domain pointer
		const domainsData *domain = getDomain(query->domainID, true);

		// Check if the returned pointer is valid before trying to access it
		if(domain == NULL)
			return "";

		// Return string
		return getstr(domain->domainpos);
	}
	else
		return HIDDEN_DOMAIN;
}

// Privacy-level sensitive subroutine that returns the domain name
// only when appropriate for the requested query
const char *getCNAMEDomainString(const queriesData *query)
{
	// Check if the returned pointer is valid before trying to access it
	if(query == NULL || query->CNAME_domainID < 0)
		return "";

	if(query->privacylevel < PRIVACY_HIDE_DOMAINS)
	{
		// Get domain pointer
		const domainsData *domain = getDomain(query->CNAME_domainID, true);

		// Check if the returned pointer is valid before trying to access it
		if(domain == NULL)
			return "";

		// Return string
		return getstr(domain->domainpos);
	}
	else
		return HIDDEN_DOMAIN;
}

// Privacy-level sensitive subroutine that returns the client IP
// only when appropriate for the requested query
const char *getClientIPString(const queriesData *query)
{
	// Check if the returned pointer is valid before trying to access it
	if(query == NULL)
		return "";

	if(query->privacylevel < PRIVACY_HIDE_DOMAINS_CLIENTS)
	{
		// Get client pointer
		const clientsData *client = getClient(query->clientID, true);

		// Check if the returned pointer is valid before trying to access it
		if(client == NULL)
			return "";

		// Return string
		return getstr(client->ippos);
	}
	else
		return HIDDEN_CLIENT;
}

// Privacy-level sensitive subroutine that returns the client host name
// only when appropriate for the requested query
const char *getClientNameString(const queriesData *query)
{
	// Check if the returned pointer is valid before trying to access it
	if(query == NULL)
		return "";

	if(query->privacylevel < PRIVACY_HIDE_DOMAINS_CLIENTS)
	{
		// Get client pointer
		const clientsData *client = getClient(query->clientID, true);

		// Check if the returned pointer is valid before trying to access it
		if(client == NULL)
			return "";

		// The name the client had when the query was made
		return getstr(client_name_at(query->clientID, client->namepos, query->db));
	}
	else
		return HIDDEN_CLIENT;
}

// Extended DNS error code (0 - 65535) of a query, -1 (EDE_UNSET) if it has none
int __attribute__((pure)) query_get_ede(const queriesData *query)
{
	return query->flags.has_ede ? query->ede : -1;
}

void query_set_ede(queriesData *query, const int ede)
{
	query->flags.has_ede = ede >= 0;
	query->ede = (uint16_t)(ede >= 0 ? ede : 0);
}

// Forget the blocking decision cached in one per-client DNS cache entry
void reset_dns_cache_entry(DNSCacheData *dns_cache)
{
	// Reset blocking status
	dns_cache->blocking_status = QUERY_UNKNOWN;
	dns_cache->flags.allowed = false;
	// Reset expiry
	dns_cache->expires = 0;
	// Reset domainlist ID
	dns_cache->list_id = -1;
	// Reset forced reply and CNAME target of a former regex match
	dns_cache->force_reply = REPLY_UNKNOWN;
	dns_cache->cname_strpos = 0;
}

void FTL_reset_per_client_domain_data(void)
{
	log_debug(DEBUG_DATABASE, "Resetting per-client DNS cache, size is %u", counters->dns_cache_size);

	for(unsigned int cacheID = 0; cacheID < counters->dns_cache_size; cacheID++)
	{
		// Get cache pointer
		DNSCacheData *dns_cache = getDNSCache(cacheID, true);

		// Check if the returned pointer is valid before trying to access it
		if(dns_cache == NULL)
			continue;

		reset_dns_cache_entry(dns_cache);
	}
}

// Forget the blocking decisions cached for one client, they were taken with
// groups the client is no longer in
void FTL_reset_client_domain_data(const unsigned int clientID)
{
	log_debug(DEBUG_DATABASE, "Resetting per-client DNS cache for client ID %u", clientID);

	for(unsigned int cacheID = 0; cacheID < counters->dns_cache_size; cacheID++)
	{
		DNSCacheData *dns_cache = getDNSCache(cacheID, true);
		if(dns_cache != NULL && dns_cache->clientID == clientID)
			reset_dns_cache_entry(dns_cache);
	}
}

// Reloads all domainlists and performs a few extra tasks such as cleaning the
// message table
// May only be called from the database thread, or before that is started
void FTL_reload_all_domainlists(void)
{
	// Warnings about the lists are stored after releasing the lock, DNS
	// lookups can already use the new lists while this waits
	hold_messages();
	lock_shm();

	// (Re-)open gravity database connection. A warning rather than an error:
	// gravityDB_open() has already said its piece, and before the first
	// pihole -g the file is simply not there yet
	if(!gravityDB_reopen())
		log_warn("Reloading the domainlists failed: gravity database could not be reopened");

	// Group resolution below applies live overrides to the new membership.
	if(blocking_rules->count > 0)
		expire_blocking_overrides(blocking_now(), true);

	// Get size of gravity, number of domains, groups, clients, and lists
	counters->database.gravity = gravityDB_count(GRAVITY_TABLE, false);
	counters->database.antigravity = gravityDB_count(ANTIGRAVITY_TABLE, false);
	counters->database.groups = gravityDB_count(GROUPS_TABLE, false);
	counters->database.clients = gravityDB_count(CLIENTS_TABLE, false);
	counters->database.lists = gravityDB_count(ADLISTS_TABLE, false);

	counters->database.domains.allowed.exact.total = gravityDB_count(EXACT_ALLOW_TABLE, true);
	counters->database.domains.allowed.exact.enabled = gravityDB_count(EXACT_ALLOW_TABLE, false);

	counters->database.domains.denied.exact.total = gravityDB_count(EXACT_DENY_TABLE, true);
	counters->database.domains.denied.exact.enabled = gravityDB_count(EXACT_DENY_TABLE, false);

	counters->database.domains.allowed.regex.total = gravityDB_count(REGEX_ALLOW_TABLE, true);
	counters->database.domains.allowed.regex.enabled = gravityDB_count(REGEX_ALLOW_TABLE, false);

	counters->database.domains.denied.regex.total = gravityDB_count(REGEX_DENY_TABLE, true);
	counters->database.domains.denied.regex.enabled = gravityDB_count(REGEX_DENY_TABLE, false);

	// Advance the shared regex generation so that other forks reload
	// their regex on their next lookup, then read and compile possible
	// regex filters (only after having called gravityDB_reopen())
	counters->regex_change++;
	read_regex_from_database();

	// Look up the CNAME targets of the new regex (if any)
	set_event(RESOLVE_NEW_HOSTNAMES);

	// Check for inaccessible adlist URLs
	check_inaccessible_adlists();

	// Check for restored gravity database
	check_restored_gravity();

	// Reset FTL's internal DNS cache storing whether a specific domain
	// has already been validated for a specific user
	FTL_reset_per_client_domain_data();

	unlock_shm();
	write_held_messages();
}

const char *get_query_type_str(const enum query_type type, const queriesData *query, char buffer[20])
{
	switch (type)
	{
		case TYPE_NONE:
			return "NONE";
		case TYPE_A:
			return "A";
		case TYPE_AAAA:
			return "AAAA";
		case TYPE_ANY:
			return "ANY";
		case TYPE_SRV:
			return "SRV";
		case TYPE_SOA:
			return "SOA";
		case TYPE_PTR:
			return "PTR";
		case TYPE_TXT:
			return "TXT";
		case TYPE_NAPTR:
			return "NAPTR";
		case TYPE_MX:
			return "MX";
		case TYPE_DS:
			return "DS";
		case TYPE_RRSIG:
			return "RRSIG";
		case TYPE_DNSKEY:
			return "DNSKEY";
		case TYPE_NS:
			return "NS";
		case TYPE_OTHER:
			if(query != NULL && buffer != NULL)
			{
				// Build custom query type string in buffer
				sprintf(buffer, "TYPE%d", query->qtype);
				return buffer;
			}
			else
			{
				// Used, e.g., for regex type matching
				return "OTHER";
			}
		case TYPE_SVCB:
			return "SVCB";
		case TYPE_HTTPS:
			return "HTTPS";
		case TYPE_MAX:
		default:
			return "N/A";
	}
}

const char * __attribute__ ((const)) get_query_status_str(const enum query_status status)
{
	switch (status)
	{
		case QUERY_UNKNOWN:
			return "UNKNOWN";
		case QUERY_GRAVITY:
			return "GRAVITY";
		case QUERY_FORWARDED:
			return "FORWARDED";
		case QUERY_CACHE:
			return "CACHE";
		case QUERY_REGEX:
			return "REGEX";
		case QUERY_DENYLIST:
			return "DENYLIST";
		case QUERY_EXTERNAL_BLOCKED_IP:
			return "EXTERNAL_BLOCKED_IP";
		case QUERY_EXTERNAL_BLOCKED_NULL:
			return "EXTERNAL_BLOCKED_NULL";
		case QUERY_EXTERNAL_BLOCKED_NXRA:
			return "EXTERNAL_BLOCKED_NXRA";
		case QUERY_GRAVITY_CNAME:
			return "GRAVITY_CNAME";
		case QUERY_REGEX_CNAME:
			return "REGEX_CNAME";
		case QUERY_DENYLIST_CNAME:
			return "DENYLIST_CNAME";
		case QUERY_RETRIED:
			return "RETRIED";
		case QUERY_RETRIED_DNSSEC:
			return "RETRIED_DNSSEC";
		case QUERY_IN_PROGRESS:
			return "IN_PROGRESS";
		case QUERY_DBBUSY:
			return "DBBUSY";
		case QUERY_SPECIAL_DOMAIN:
			return "SPECIAL_DOMAIN";
		case QUERY_CACHE_STALE:
			return "CACHE_STALE";
		case QUERY_EXTERNAL_BLOCKED_EDE15:
			return "EXTERNAL_BLOCKED_EDE15";
		case QUERY_STATUS_MAX:
		default:
			return "INVALID";
	}
}

const char * __attribute__ ((const)) get_query_reply_str(const enum reply_type reply)
{
	switch (reply)
	{
		case REPLY_UNKNOWN:
			return "UNKNOWN";
		case REPLY_NODATA:
			return "NODATA";
		case REPLY_NXDOMAIN:
			return "NXDOMAIN";
		case REPLY_CNAME:
			return "CNAME";
		case REPLY_IP:
			return "IP";
		case REPLY_DOMAIN:
			return "DOMAIN";
		case REPLY_RRNAME:
			return "RRNAME";
		case REPLY_SERVFAIL:
			return "SERVFAIL";
		case REPLY_REFUSED:
			return "REFUSED";
		case REPLY_NOTIMP:
			return "NOTIMP";
		case REPLY_OTHER:
			return "OTHER";
		case REPLY_DNSSEC:
			return "DNSSEC";
		case REPLY_NONE:
			return "NONE";
		case REPLY_BLOB:
			return "BLOB";
		case QUERY_REPLY_MAX:
		default:
			return "N/A";
	}
}

const char * __attribute__ ((const)) get_query_dnssec_str(const enum dnssec_status dnssec)
{
	switch (dnssec)
	{
		case DNSSEC_UNKNOWN:
			return "UNKNOWN";
		case DNSSEC_SECURE:
			return "SECURE";
		case DNSSEC_INSECURE:
			return "INSECURE";
		case DNSSEC_BOGUS:
			return "BOGUS";
		case DNSSEC_ABANDONED:
			return "ABANDONED";
		case DNSSEC_TRUNCATED:
			return "TRUNCATED";
		case DNSSEC_MAX:
		default:
			return "N/A";
	}
}

const char * __attribute__ ((const)) get_refresh_hostnames_str(const enum refresh_hostnames refresh)
{
	switch (refresh)
	{
		case REFRESH_ALL:
			return "ALL";
		case REFRESH_IPV4_ONLY:
			return "IPV4_ONLY";
		case REFRESH_UNKNOWN:
			return "UNKNOWN";
		case REFRESH_NONE:
			return "NONE";
		case REFRESH_MAX:
		default:
			return "N/A";
	}
}

int __attribute__ ((pure)) get_refresh_hostnames_val(const char *refresh_hostnames)
{
	if(strcasecmp(refresh_hostnames, "ALL") == 0)
		return REFRESH_ALL;
	else if(strcasecmp(refresh_hostnames, "IPV4_ONLY") == 0)
		return REFRESH_IPV4_ONLY;
	else if(strcasecmp(refresh_hostnames, "UNKNOWN") == 0)
		return REFRESH_UNKNOWN;
	else if(strcasecmp(refresh_hostnames, "NONE") == 0)
		return REFRESH_NONE;

	// Invalid value
	return -1;
}

const char * __attribute__ ((const)) get_blocking_mode_str(const enum blocking_mode mode)
{
	switch (mode)
	{
		case MODE_IP:
			return "IP";
		case MODE_NX:
			return "NX";
		case MODE_NULL:
			return "NULL";
		case MODE_IP_NODATA_AAAA:
			return "IP_NODATA_AAAA";
		case MODE_NODATA:
			return "NODATA";
		case MODE_MAX:
		default:
			return "N/A";
	}
}

int __attribute__ ((pure)) get_blocking_mode_val(const char *blocking_mode)
{
	if(strcasecmp(blocking_mode, "IP") == 0)
		return MODE_IP;
	else if(strcasecmp(blocking_mode, "NX") == 0)
		return MODE_NX;
	else if(strcasecmp(blocking_mode, "NULL") == 0)
		return MODE_NULL;
	else if(strcasecmp(blocking_mode, "IP_NODATA_AAAA") == 0)
		return MODE_IP_NODATA_AAAA;
	else if(strcasecmp(blocking_mode, "NODATA") == 0)
		return MODE_NODATA;

	// Invalid value
	return -1;
}

const char * __attribute__ ((const)) get_designated_resolver_mode_str(const enum designated_resolver_mode mode)
{
	switch (mode)
	{
		case DESIGNATED_RESOLVER_FORWARD:
			return "FORWARD";
		case DESIGNATED_RESOLVER_BLOCK:
			return "BLOCK";
		case DESIGNATED_RESOLVER_SYNTHESIZE:
			return "SYNTHESIZE";
		case DESIGNATED_RESOLVER_MAX:
		default:
			return "N/A";
	}
}

int __attribute__ ((pure)) get_designated_resolver_mode_val(const char *mode)
{
	if(strcasecmp(mode, "FORWARD") == 0)
		return DESIGNATED_RESOLVER_FORWARD;
	else if(strcasecmp(mode, "BLOCK") == 0)
		return DESIGNATED_RESOLVER_BLOCK;
	else if(strcasecmp(mode, "SYNTHESIZE") == 0)
		return DESIGNATED_RESOLVER_SYNTHESIZE;
	// Accept legacy boolean values with the same mapping as the TOML migration
	else if(strcasecmp(mode, "true") == 0)
		return DESIGNATED_RESOLVER_BLOCK;
	else if(strcasecmp(mode, "false") == 0)
		return DESIGNATED_RESOLVER_FORWARD;

	// Invalid value
	return -1;
}

const char * __attribute__ ((const)) get_blocking_status_str(const enum blocking_status blocking)
{
	switch(blocking)
	{
		case BLOCKING_ENABLED:
			return "enabled";
		case BLOCKING_DISABLED:
			return "disabled";
		case DNS_FAILED:
			return "failure";
		case BLOCKING_UNKNOWN:
		default:
			return "unknown";
	}
}

bool __attribute__ ((const)) is_blocked(const enum query_status status)
{
	switch (status)
	{
		case QUERY_UNKNOWN:
		case QUERY_FORWARDED:
		case QUERY_CACHE:
		case QUERY_RETRIED:
		case QUERY_RETRIED_DNSSEC:
		case QUERY_IN_PROGRESS:
		case QUERY_CACHE_STALE:
		case QUERY_STATUS_MAX:
		default:
			return false;

		case QUERY_GRAVITY:
		case QUERY_REGEX:
		case QUERY_DENYLIST:
		case QUERY_EXTERNAL_BLOCKED_IP:
		case QUERY_EXTERNAL_BLOCKED_NULL:
		case QUERY_EXTERNAL_BLOCKED_NXRA:
		case QUERY_EXTERNAL_BLOCKED_EDE15:
		case QUERY_GRAVITY_CNAME:
		case QUERY_REGEX_CNAME:
		case QUERY_DENYLIST_CNAME:
		case QUERY_DBBUSY:
		case QUERY_SPECIAL_DOMAIN:
			return true;
	}
}

bool __attribute__ ((const)) is_forwarded(const enum query_status status)
{
	switch (status)
	{
		case QUERY_UNKNOWN:
		case QUERY_GRAVITY:
		case QUERY_CACHE:
		case QUERY_REGEX:
		case QUERY_DENYLIST:
		case QUERY_EXTERNAL_BLOCKED_IP:
		case QUERY_EXTERNAL_BLOCKED_NULL:
		case QUERY_EXTERNAL_BLOCKED_NXRA:
		case QUERY_EXTERNAL_BLOCKED_EDE15:
		case QUERY_GRAVITY_CNAME:
		case QUERY_REGEX_CNAME:
		case QUERY_DENYLIST_CNAME:
		case QUERY_DBBUSY:
		case QUERY_SPECIAL_DOMAIN:
		case QUERY_IN_PROGRESS:
		case QUERY_CACHE_STALE:
		case QUERY_STATUS_MAX:
		default:
			return false;

		case QUERY_FORWARDED:
		case QUERY_RETRIED:
		case QUERY_RETRIED_DNSSEC:
			return true;
	}
}

static char blocked_list[32] = { 0 };
const char * __attribute__ ((pure)) get_blocked_statuslist(void)
{
	if(blocked_list[0] != '\0')
		return blocked_list;

	// Build a list of blocked query statuses
	unsigned int first = 0;
	// Open parenthesis
	blocked_list[0] = '(';
	size_t pos = 1;  // Track current position instead of calling strlen repeatedly
	for(enum query_status status = 0; status < QUERY_STATUS_MAX; status++)
		if(is_blocked(status))
		{
			int written = snprintf(blocked_list + pos, sizeof(blocked_list) - pos,
			                      "%s%d", first++ < 1 ? "" : ",", status);
			if(written > 0 && (size_t)written < sizeof(blocked_list) - pos)
				pos += written;
		}

	// Close parenthesis
	blocked_list[pos] = ')';
	blocked_list[pos + 1] = '\0';
	return blocked_list;
}

static char cached_list[32] = { 0 };
const char * __attribute__ ((pure)) get_cached_statuslist(void)
{
	if(cached_list[0] != '\0')
		return cached_list;

	// Build a list of cached query statuses
	unsigned int first = 0;
	// Open parenthesis
	cached_list[0] = '(';
	size_t pos = 1;  // Track current position instead of calling strlen repeatedly
	for(enum query_status status = 0; status < QUERY_STATUS_MAX; status++)
		if(is_cached(status))
		{
			int written = snprintf(cached_list + pos, sizeof(cached_list) - pos,
			                      "%s%d", first++ < 1 ? "" : ",", status);
			if(written > 0 && (size_t)written < sizeof(cached_list) - pos)
				pos += written;
		}

	// Close parenthesis
	cached_list[pos] = ')';
	cached_list[pos + 1] = '\0';
	return cached_list;
}

static char permitted_list[32] = { 0 };
const char * __attribute__ ((pure)) get_permitted_statuslist(void)
{
	if(permitted_list[0] != '\0')
		return permitted_list;

	// Build a list of permitted query statuses
	unsigned int first = 0;
	// Open parenthesis
	permitted_list[0] = '(';
	size_t pos = 1;  // Track current position instead of calling strlen repeatedly
	for(enum query_status status = 0; status < QUERY_STATUS_MAX; status++)
		if(!is_blocked(status))
		{
			int written = snprintf(permitted_list + pos, sizeof(permitted_list) - pos,
			                      "%s%d", first++ < 1 ? "" : ",", status);
			if(written > 0 && (size_t)written < sizeof(permitted_list) - pos)
				pos += written;
		}

	// Close parenthesis
	permitted_list[pos] = ')';
	permitted_list[pos + 1] = '\0';
	return permitted_list;
}

// During startup, counters->queries includes empty slots reserved for the
// import. Only queries already in the statistics have a status.
unsigned int __attribute__ ((pure)) get_query_count(void)
{
	unsigned int total = 0;
	for(enum query_status status = 0; status < QUERY_STATUS_MAX; status++)
		total += counters->status[status];

	return total;
}

// Clients and domains that only hidden queries have counted are no statistic,
// they would not exist without dns.ignoreLocalhost
unsigned int get_visible_client_count(void)
{
	unsigned int hidden = 0;
	for(unsigned int clientID = 0; clientID < counters->clients; clientID++)
	{
		const clientsData *client = getClient(clientID, true);
		if(client != NULL && client->flags.hidden_only)
			hidden++;
	}
	return counters->clients_total - hidden;
}

unsigned int get_visible_domain_count(void)
{
	unsigned int hidden = 0;
	for(unsigned int domainID = 0; domainID < counters->domains; domainID++)
	{
		const domainsData *domain = getDomain(domainID, true);
		if(domain != NULL && domain->flags.hidden_only)
			hidden++;
	}
	return counters->domains_total - hidden;
}

unsigned int __attribute__ ((pure)) get_blocked_count(void)
{
	int blocked = 0;
	for(enum query_status status = 0; status < QUERY_STATUS_MAX; status++)
		if(is_blocked(status))
			blocked += counters->status[status];

	return blocked;
}

unsigned int __attribute__ ((pure)) get_forwarded_count(void)
{
	return counters->status[QUERY_FORWARDED] +
	       counters->status[QUERY_RETRIED] +
	       counters->status[QUERY_RETRIED_DNSSEC];
}

unsigned int __attribute__ ((pure)) get_cached_count(void)
{
	return counters->status[QUERY_CACHE] + counters->status[QUERY_CACHE_STALE];
}

bool __attribute__ ((const)) is_cached(const enum query_status status)
{
	switch (status)
	{
		case QUERY_CACHE:
		case QUERY_CACHE_STALE:
			return true;

		case QUERY_UNKNOWN:
		case QUERY_FORWARDED:
		case QUERY_RETRIED:
		case QUERY_RETRIED_DNSSEC:
		case QUERY_IN_PROGRESS:
		case QUERY_STATUS_MAX:
		case QUERY_GRAVITY:
		case QUERY_REGEX:
		case QUERY_DENYLIST:
		case QUERY_EXTERNAL_BLOCKED_IP:
		case QUERY_EXTERNAL_BLOCKED_NULL:
		case QUERY_EXTERNAL_BLOCKED_NXRA:
		case QUERY_EXTERNAL_BLOCKED_EDE15:
		case QUERY_GRAVITY_CNAME:
		case QUERY_REGEX_CNAME:
		case QUERY_DENYLIST_CNAME:
		case QUERY_DBBUSY:
		case QUERY_SPECIAL_DOMAIN:
		default:
			return false;
	}
}

static const char* __attribute__ ((const)) query_status_str(const enum query_status status)
{
	switch (status)
	{
		case QUERY_UNKNOWN:
			return "UNKNOWN";
		case QUERY_GRAVITY:
			return "GRAVITY";
		case QUERY_FORWARDED:
			return "FORWARDED";
		case QUERY_CACHE:
			return "CACHE";
		case QUERY_REGEX:
			return "REGEX";
		case QUERY_DENYLIST:
			return "DENYLIST";
		case QUERY_EXTERNAL_BLOCKED_IP:
			return "EXTERNAL_BLOCKED_IP";
		case QUERY_EXTERNAL_BLOCKED_NULL:
			return "EXTERNAL_BLOCKED_NULL";
		case QUERY_EXTERNAL_BLOCKED_NXRA:
			return "EXTERNAL_BLOCKED_NXRA";
		case QUERY_GRAVITY_CNAME:
			return "GRAVITY_CNAME";
		case QUERY_REGEX_CNAME:
			return "REGEX_CNAME";
		case QUERY_DENYLIST_CNAME:
			return "DENYLIST_CNAME";
		case QUERY_RETRIED:
			return "RETRIED";
		case QUERY_RETRIED_DNSSEC:
			return "RETRIED_DNSSEC";
		case QUERY_IN_PROGRESS:
			return "IN_PROGRESS";
		case QUERY_DBBUSY:
			return "DBBUSY";
		case QUERY_SPECIAL_DOMAIN:
			return "SPECIAL_DOMAIN";
		case QUERY_CACHE_STALE:
			return "CACHE_STALE";
		case QUERY_EXTERNAL_BLOCKED_EDE15:
			return "EXTERNAL_BLOCKED_EDE15";
		case QUERY_STATUS_MAX:
			return NULL;
	}
	return NULL;
}

void _query_set_status(queriesData *query, const enum query_status new_status, const bool init,
                       const char *func, const int line, const char *file)
{
	// Debug logging
	if(config.debug.status.v.b)
	{
		if(init)
		{
			const char *newstr = new_status < QUERY_STATUS_MAX ? query_status_str(new_status) : "INVALID";
			log_debug(DEBUG_STATUS, "Query %i: status initialized: %s (%d) in %s() (%s:%i)",
			          query->id, newstr, new_status, func, short_path(file), line);
		}
		else if(query->status == new_status)
		{
			const char *oldstr = query->status < QUERY_STATUS_MAX ? query_status_str(query->status) : "INVALID";
			log_debug(DEBUG_STATUS, "Query %i: status unchanged: %s (%d) in %s() (%s:%i)",
			          query->id, oldstr, query->status, func, short_path(file), line);
		}
		else
		{
			const char *oldstr = query->status < QUERY_STATUS_MAX ? query_status_str(query->status) : "INVALID";
			const char *newstr = new_status < QUERY_STATUS_MAX ? query_status_str(new_status) : "INVALID";
			log_debug(DEBUG_STATUS, "Query %i: status changed: %s (%d) -> %s (%d) in %s() (%s:%i)",
			          query->id, oldstr, query->status, newstr, new_status, func, short_path(file), line);
		}
	}

	// Sanity check
	if(new_status >= QUERY_STATUS_MAX)
		return;

	const enum query_status old_status = query->status;
	if(old_status == new_status && !init)
	{
		// Nothing to do
		return;
	}

	// Memorize this in the DNS cache if blocked due to the response
	// We do not cache intermittent statuses as they are subject to change
	const bool unchecked = query->flags.unchecked &&
	                       (new_status == QUERY_FORWARDED ||
	                        new_status == QUERY_CACHE ||
	                        new_status == QUERY_CACHE_STALE);
	// A reply to a query made during a pause may arrive after it ended.
	// Keep the last filtered verdict intact, even for these late replies.
	if(!init && !unchecked && !query->flags.exempt &&
	   new_status != QUERY_UNKNOWN &&
	   new_status != QUERY_DBBUSY &&
	   new_status != QUERY_IN_PROGRESS &&
	   new_status != QUERY_RETRIED &&
	   new_status != QUERY_RETRIED_DNSSEC)
	{
		const unsigned int cacheID = query->cacheID > -1 ? query->cacheID : findCacheID(query->domainID, query->clientID, query->type, true);
		DNSCacheData *dns_cache = getDNSCache(cacheID, true);
		if(dns_cache != NULL && dns_cache->blocking_status != new_status)
		{
			// Memorize blocking status DNS cache for the domain/client combination
			dns_cache->blocking_status = new_status;

			// Set expiration time for this cache entry (if applicable)
			// We set this only if not already set to avoid extending the TTL of an
			// existing entry
			if(config.dns.cache.upstreamBlockedTTL.v.ui > 0 &&
			   dns_cache->expires == 0 &&
			   (new_status == QUERY_EXTERNAL_BLOCKED_NXRA ||
			    new_status == QUERY_EXTERNAL_BLOCKED_NULL ||
			    new_status == QUERY_EXTERNAL_BLOCKED_IP ||
			    new_status == QUERY_EXTERNAL_BLOCKED_EDE15))
			{
				// Set expiration time for this cache entry
				dns_cache->expires = ABS_TO_SHM_TIME((time_t)query->timestamp + config.dns.cache.upstreamBlockedTTL.v.ui);
			}

			if(config.debug.queries.v.b)
			{
				// Debug logging
				const char *qtype = get_query_type_str(dns_cache->query_type, NULL, NULL);
				const char *domain = getDomainString(query);
				const char *clientstr = getClientIPString(query);
				const char *statusstr = get_query_status_str(new_status);

				if(dns_cache->expires > 0)
				{
					log_debug(DEBUG_QUERIES, "DNS cache: %s/%s/%s -> %s, expires in %lis",
					          qtype, clientstr, domain, statusstr,
					          (long)(SHM_TO_ABS_TIME(dns_cache->expires) - time(NULL)));
				}
				else
				{
					log_debug(DEBUG_QUERIES, "DNS cache: %s/%s/%s -> %s, no expiry",
					          qtype, clientstr, domain, statusstr);
				}
			}
		}
	}

	// Hidden queries stop here: the DNS cache above is a blocking decision
	// cache and has to stay up to date, but the query itself is not recorded
	// anywhere and must not move any counter
	if(query->flags.hidden)
	{
		query->status = new_status;
		return;
	}

	// else: update global counters, ...
	if(!init)
	{
		counters->status[old_status]--;
		log_debug(DEBUG_STATUS, "status %d removed (!init), ID = %d, new count = %u", old_status, query->id, counters->status[old_status]);
	}
	counters->status[new_status]++;
	log_debug(DEBUG_STATUS, "status %d set, ID = %d, new count = %u", new_status, query->id, counters->status[new_status]);

	// ... update overTime counters unless the query lies before the over-time
	// window, ...
	const int timeidx = getOverTimeID(query->timestamp);
	const bool in_window = timeidx > -1;
	if(in_window && is_blocked(old_status) && !init)
	{
		overTime[timeidx].blocked--;
		log_debug(DEBUG_OVERTIME, "overTime[%d].blocked-- = %d (old_status = %s), ID = %d",
		          timeidx, overTime[timeidx].blocked, get_query_status_str(old_status), query->id);
	}
	if(in_window && is_blocked(new_status))
	{
		overTime[timeidx].blocked++;
		log_debug(DEBUG_OVERTIME, "overTime[%d].blocked++ = %d (new_status = %s), ID = %d",
		          timeidx, overTime[timeidx].blocked, get_query_status_str(new_status), query->id);
	}

	if(in_window && (old_status == QUERY_CACHE || old_status == QUERY_CACHE_STALE) && !init)
	{
		overTime[timeidx].cached--;
		log_debug(DEBUG_OVERTIME, "overTime[%d].cached-- = %d (old_status = %s), ID = %d",
		          timeidx, overTime[timeidx].cached, get_query_status_str(old_status), query->id);
	}
	if(in_window && (new_status == QUERY_CACHE || new_status == QUERY_CACHE_STALE))
	{
		overTime[timeidx].cached++;
		log_debug(DEBUG_OVERTIME, "overTime[%d].cached++ = %d (new_status = %s), ID = %d",
		          timeidx, overTime[timeidx].cached, get_query_status_str(new_status), query->id);
	}

	if(in_window && is_forwarded(old_status) && !init)
	{
		overTime[timeidx].forwarded--;
		log_debug(DEBUG_OVERTIME, "overTime[%d].forwarded-- = %d (old_status = %s), ID = %d",
		          timeidx, overTime[timeidx].forwarded, get_query_status_str(old_status), query->id);
	}
	if(in_window && is_forwarded(new_status))
	{
		overTime[timeidx].forwarded++;
		log_debug(DEBUG_OVERTIME, "overTime[%d].forwarded++ = %d (new_status = %s), ID = %d",
		          timeidx, overTime[timeidx].forwarded, get_query_status_str(new_status), query->id);
	}

	// ... and set new status
	query->status = new_status;
}

const char * __attribute__ ((const)) get_ptr_type_str(const enum ptr_type piholePTR)
{
	switch(piholePTR)
	{
		case PTR_PIHOLE:
			return "PI.HOLE";
		case PTR_HOSTNAME:
			return "HOSTNAME";
		case PTR_HOSTNAMEFQDN:
			return "HOSTNAMEFQDN";
		case PTR_NONE:
			return "NONE";
		case PTR_MAX:
		default:
			return NULL;
	}
}

int __attribute__ ((pure)) get_ptr_type_val(const char *piholePTR)
{
	if(strcasecmp(piholePTR, "pi.hole") == 0)
		return PTR_PIHOLE;
	else if(strcasecmp(piholePTR, "hostname") == 0)
		return PTR_HOSTNAME;
	else if(strcasecmp(piholePTR, "hostnamefqdn") == 0)
		return PTR_HOSTNAMEFQDN;
	else if(strcasecmp(piholePTR, "none") == 0 ||
		strcasecmp(piholePTR, "false") == 0)
		return PTR_NONE;

	// Invalid value
	return -1;
}

const char * __attribute__ ((const)) get_busy_reply_str(const enum busy_reply replyWhenBusy)
{
	switch(replyWhenBusy)
	{
		case BUSY_BLOCK:
			return "BLOCK";
		case BUSY_ALLOW:
			return "ALLOW";
		case BUSY_REFUSE:
			return "REFUSE";
		case BUSY_DROP:
			return "DROP";
		case BUSY_MAX:
		default:
			return NULL;
	}
}

int __attribute__ ((pure)) get_busy_reply_val(const char *replyWhenBusy)
{
	if(strcasecmp(replyWhenBusy, "BLOCK") == 0)
		return BUSY_BLOCK;
	else if(strcasecmp(replyWhenBusy, "ALLOW") == 0)
		return BUSY_ALLOW;
	else if(strcasecmp(replyWhenBusy, "REFUSE") == 0)
		return BUSY_REFUSE;
	else if(strcasecmp(replyWhenBusy, "DROP") == 0)
		return BUSY_DROP;

	// Invalid value
	return -1;
}

const char * __attribute__ ((const)) get_listeningMode_str(const enum listening_mode listeningMode)
{
	switch(listeningMode)
	{
		case LISTEN_LOCAL:
			return "LOCAL";
		case LISTEN_ALL:
			return "ALL";
		case LISTEN_SINGLE:
			return "SINGLE";
		case LISTEN_BIND:
			return "BIND";
		case LISTEN_NONE:
			return "NONE";
		case LISTEN_MAX:
		default:
			return NULL;
	}
}

int __attribute__ ((pure)) get_listeningMode_val(const char *listeningMode)
{
	if(strcasecmp(listeningMode, "LOCAL") == 0)
		return LISTEN_LOCAL;
	else if(strcasecmp(listeningMode, "ALL") == 0)
		return LISTEN_ALL;
	else if(strcasecmp(listeningMode, "SINGLE") == 0)
		return LISTEN_SINGLE;
	else if(strcasecmp(listeningMode, "BIND") == 0)
		return LISTEN_BIND;
	else if(strcasecmp(listeningMode, "NONE") == 0)
		return LISTEN_NONE;

	// Invalid value
	return -1;
}

const char * __attribute__ ((const)) get_temp_unit_str(const enum temp_unit temp_unit)
{
	switch(temp_unit)
	{
		case TEMP_UNIT_C:
			return "C";
		case TEMP_UNIT_F:
			return "F";
		case TEMP_UNIT_K:
			return "K";
		case TEMP_UNIT_MAX:
		default:
			return NULL;
	}
}

int __attribute__ ((pure)) get_temp_unit_val(const char *temp_unit)
{
	if(strcasecmp(temp_unit, "C") == 0)
		return TEMP_UNIT_C;
	else if(strcasecmp(temp_unit, "F") == 0)
		return TEMP_UNIT_F;
	else if(strcasecmp(temp_unit, "K") == 0)
		return TEMP_UNIT_K;

	// Invalid value
	return -1;
}

const char * __attribute__ ((const)) get_tls_version_str(const enum tls_version tls_version)
{
	switch(tls_version)
	{
		case TLS_VERSION_1_2:
			return "1.2";
		case TLS_VERSION_1_3:
			return "1.3";
		case TLS_VERSION_MAX:
		default:
			return NULL;
	}
}

int __attribute__ ((pure)) get_tls_version_val(const char *tls_version)
{
	if(strcmp(tls_version, "1.2") == 0)
		return TLS_VERSION_1_2;
	else if(strcmp(tls_version, "1.3") == 0)
		return TLS_VERSION_1_3;

	// Invalid value
	return -1;
}

const char * __attribute__ ((const)) get_edns_mode_str(const enum edns_mode edns_mode)
{
	switch(edns_mode)
	{
		case EDNS_MODE_NONE:
			return "NONE";
		case EDNS_MODE_CODE:
			return "CODE";
		case EDNS_MODE_TEXT:
			return "TEXT";
		case EDNS_MODE_MAX:
		default:
			return NULL;
	}
}

int __attribute__ ((pure)) get_edns_mode_val(const char *edns_mode)
{
	if(strcasecmp(edns_mode, "NONE") == 0)
		return EDNS_MODE_NONE;
	else if(strcasecmp(edns_mode, "CODE") == 0)
		return EDNS_MODE_CODE;
	else if(strcasecmp(edns_mode, "TEXT") == 0)
		return EDNS_MODE_TEXT;

	// Invalid value
	return -1;
}
