/* Pi-hole: A black hole for Internet advertisements
*  (c) 2026 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  Query log read from the queries in shared memory
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */

#include "FTL.h"
#include "api/queries.h"
#include "api/dns_findings.h"
#include "datastructure.h"
#include "shmem.h"
// get_queries_removed()
#include "gc.h"
// sqlite3_strlike()
#include "database/sqlite3.h"
// client_name_at()
#include "name-history.h"

/*
 * The query log from shared memory gives the answers of the SQL query in
 * queries_from_sql(): the filters behave like its WHERE clause, the order is
 * SQLite's (NULL first, text bytewise) and rows with equal keys come in ID
 * order in the direction of the sort. The SHM lock is taken per chunk of
 * rows, so positions are absolute (index plus the queries the garbage
 * collector has removed), no pointer into shared memory is kept across an
 * unlock, and a heap row is only taken if the query at its position still
 * has its ID.
 */

// Rows per hold of the SHM lock. Measured with 2M queries in memory on amd64
// (FTL pinned to its own cores): FTL's own time, and the p99 of 1000 DNS
// queries/s while one client pages through the middle of a sort by domain
//
//   rows   status sort, first page   domain search "co"   DNS p99
//     16          28 ms                     44 ms           0.36 ms
//     32          24 ms                     42 ms           0.54 ms
//     64          23 ms                     40 ms           0.86 ms
//    128          21 ms                     38 ms           2.7 ms
//    256          20 ms                     38 ms           63 ms
//   1024          20 ms                     38 ms           233 ms
//
// Larger chunks make full scans a little faster. But once a deep page keeps a
// large heap, every chunk holds the lock long enough for DNS queries to queue
// behind it. 64 rows is the largest size that keeps the p99 below 1 ms with
// 100k, 500k and 2M queries alike
#define QLOG_CHUNK 64

// Rows per hold once the heap holds QLOG_DEEP_HEAP rows. A DNS query takes
// the lock about ten times, waiting for a chunk each time, so at higher rates
// a deep page needs shorter holds. Middle page of the domain sort, 2M queries,
// same machine, DNS p99 with 64 and with 8 rows:
//
//   queries/s     64 rows               8 rows
//      6000       57 ms, 9 % lost       0.21 ms, none lost
//     10000       65 ms, 24 % lost      0.56 ms, none lost
#define QLOG_CHUNK_DEEP 8
// First pages stay below it, the middle page with 100k queries (a heap of
// 50000 rows) needs it: with 65536 its DNS p99 stayed at 7 to 10 ms
#define QLOG_DEEP_HEAP 4096u

// A sorted request whose heap would hold more rows than this is counted
// first, to see whether its page is in the back half of the result
#define QLOG_FLIP_MIN 10000u

// Size of the first block of string copies, each further one is twice as
// large, up to the second size
#define QLOG_BLOCK_MIN (64u*1024u)
#define QLOG_BLOCK_MAX (1024u*1024u)

// One query log scan at a time: each holds its heap and its string copies.
// This serializes all query log requests read from shared memory, so one that
// takes a second (a deep page of a sort over millions of queries) makes the
// query log of every other client wait for it
static pthread_mutex_t qlog_gate = PTHREAD_MUTEX_INITIALIZER;

// Sort key, ID and absolute position of a matching query
struct qlog_key {
	union {
		double num;
		const char *str; // NULL = SQL NULL
	} k;
	int64_t id;
	unsigned int pos;
	bool null; // numeric key is SQL NULL
};

// Result of the domain, client or upstream part of the filters per ID: 0 =
// not evaluated, 1 = no match, 2 = match. The string pool positions it was
// evaluated for detect recycled IDs and renamed clients
struct qlog_cache {
	unsigned char *state;
	size_t *pos1, *pos2;
	unsigned int n;
};

// Private copy of a string of the shared string pool, by position within
// one generation of the pool
struct qlog_str {
	size_t pos;
	const char *str;
};

// Block of string copies. Blocks are allocated between two chunks and never
// move, so the heap and the rows can point into them
struct qlog_block {
	struct qlog_block *prev;
	size_t used, size;
	char buf[];
};

struct impact_client {
	const char *ip, *name;
	unsigned int count, slow, failed, pending, blocked, cached;
	unsigned int burst, names;
	double start;
};

struct slow_lookup {
	unsigned int client, domain, source;
	double time, duration;
};

struct validation_event {
	const char *domain, *host;
	double time;
	unsigned int source, lookups, last_ds;
	int ede;
	enum query_type type;
	bool internal, bogus, insecure, missing, error, cached, matched;
};

struct blocked_key {
	unsigned int count, gravity;
	const char *domain, *client, *status;
	double time;
};

struct qlog_scan {
	struct blocked_key blocked_keys[2];
	const struct qlog_request *scope;
	struct validation_event *validation;
	size_t n_validation, cap_validation;
	unsigned int servfail, refused, nxdomain;
	double *timings;
	unsigned int capacity;
	struct impact_client *impact_clients;
	struct slow_lookup *events;
	double *last_fast;
	size_t n_events, cap_events;
	const struct qlog_request *req;
	bool heap_mode;  // keep the first rows in a heap instead of reading in order
	bool count_only; // only count the matching queries
	bool count_matches; // the cursor bound alone cannot tell us the count
	bool flip;       // in the opposite order, see queries_from_shm()
	bool desc;       // read the array newest first
	double disorder; // see track_query_time()
	struct qlog_cache domains, clients, upstreams;
	// Results for queries hiding their domain or client, -1 = not evaluated
	signed char hidden_domain, hidden_client;
	// "ip#port" of each upstream that exists when the request arrives
	const char **upstream_str;
	unsigned int n_upstream_str;
	// Open addressing, power of two, at most half full
	struct qlog_str *strs;
	unsigned int n_strs, cap_strs;
	unsigned int strings_generation;
	// The string copies, newest block first. A pool string takes at most
	// str_max bytes with its terminator, the strings of one position at most
	// room bytes
	struct qlog_block *block;
	size_t str_max, room;
	// Max-heap of the first k rows in the requested order, last on top. The
	// page is [ws, we) of them
	struct qlog_key *heap;
	unsigned int n_heap, cap_heap;
	uint64_t k, ws, we;
	// The rows of the reply
	struct qlog_row *page;
	unsigned int n_page;
	// Filter evaluations in the current chunk that ran exclusion regexes
	unsigned int evals;
	// Matching queries
	unsigned int counted;
	bool done, oom;
};

/* ---------------------------------------------------------------------------
 * Strings
 * ------------------------------------------------------------------------- */

static bool str_table_resize(struct qlog_scan *s, const unsigned int cap)
{
	struct qlog_str *table = calloc(cap, sizeof(*table));
	if(table == NULL)
		return false;

	for(unsigned int i = 0; i < s->cap_strs; i++)
	{
		if(s->strs[i].str == NULL)
			continue;
		unsigned int j = (unsigned int)(s->strs[i].pos * 2654435761u) & (cap - 1);
		while(table[j].str != NULL)
			j = (j + 1) & (cap - 1);
		table[j] = s->strs[i];
	}
	if(s->strs != NULL)
		free(s->strs);
	s->strs = table;
	s->cap_strs = cap;
	return true;
}

// Room for n more strings, so pool_str() never grows the table while the
// SHM lock is held
static bool str_table_reserve(struct qlog_scan *s, const unsigned int n)
{
	unsigned int cap = s->cap_strs > 0 ? s->cap_strs : 1024;
	while(2 * (s->n_strs + n) > cap)
		cap *= 2;
	return cap == s->cap_strs || str_table_resize(s, cap);
}

// Free bytes in the newest string block
static size_t block_free(const struct qlog_scan *s)
{
	return s->block != NULL ? s->block->size - s->block->used : 0;
}

// A new string block unless the newest one has room for the strings of one
// more position
static bool block_reserve(struct qlog_scan *s)
{
	if(block_free(s) >= s->room)
		return true;
	size_t size = s->block != NULL ? 2 * s->block->size : QLOG_BLOCK_MIN;
	if(size > QLOG_BLOCK_MAX)
		size = QLOG_BLOCK_MAX;
	if(size < 2 * s->room)
		size = 2 * s->room;
	struct qlog_block *block = malloc(sizeof(*block) + size);
	if(block == NULL)
		return false;
	block->prev = s->block;
	block->used = 0;
	block->size = size;
	s->block = block;
	return true;
}

// size bytes in the newest string block for a copy, which the caller adds to
// used. Fails only if a reservation was too small. Called with the SHM lock
// held
static char *block_space(struct qlog_scan *s, const size_t size)
{
	if(block_free(s) < size)
	{
		s->oom = true;
		return NULL;
	}
	return s->block->buf + s->block->used;
}

// Private copy of the pool string at pos. Called with the SHM lock held, the
// table and the block have room for it (see scan_reserve())
static const char *pool_str(struct qlog_scan *s, const size_t pos)
{
	// The empty string is at position 0
	if(pos == 0)
		return "";
	// Full only if a reservation was too small
	if(2 * s->n_strs >= s->cap_strs)
	{
		s->oom = true;
		return "";
	}

	unsigned int j = (unsigned int)(pos * 2654435761u) & (s->cap_strs - 1);
	while(s->strs[j].str != NULL)
	{
		if(s->strs[j].pos == pos)
			return s->strs[j].str;
		j = (j + 1) & (s->cap_strs - 1);
	}

	// addstr() stores no string longer than str_max - 1 bytes
	const char *str = getstr(pos);
	const size_t len = strnlen(str, s->str_max - 1);
	char *copy = block_space(s, len + 1);
	if(copy == NULL)
		return "";
	memcpy(copy, str, len);
	copy[len] = '\0';
	s->block->used += len + 1;

	s->strs[j].pos = pos;
	s->strs[j].str = copy;
	s->n_strs++;
	return copy;
}

// The strings of a query as they are stored, privacy levels included. pos is
// 0 for the strings that are not taken from the pool
static const char *query_domain(const queriesData *query, size_t *pos)
{
	*pos = 0;
	if(query->privacylevel >= PRIVACY_HIDE_DOMAINS)
		return HIDDEN_DOMAIN;
	const domainsData *domain = getDomain(query->domainID, true);
	if(domain == NULL)
		return "";
	*pos = domain->domainpos;
	return *pos > 0 ? getstr(*pos) : "";
}

static const char *query_client_ip(const queriesData *query, size_t *pos)
{
	*pos = 0;
	if(query->privacylevel >= PRIVACY_HIDE_DOMAINS_CLIENTS)
		return HIDDEN_CLIENT;
	const clientsData *client = getClient(query->clientID, true);
	if(client == NULL)
		return "";
	*pos = client->ippos;
	return *pos > 0 ? getstr(*pos) : "";
}

static const char *query_client_name(const queriesData *query, size_t *pos)
{
	*pos = 0;
	if(query->privacylevel >= PRIVACY_HIDE_DOMAINS_CLIENTS)
		return HIDDEN_CLIENT;
	const clientsData *client = getClient(query->clientID, true);
	if(client == NULL)
		return "";
	// The name the client had when the query was made
	*pos = client_name_at(query->clientID, client->namepos, query->db);
	return *pos > 0 ? getstr(*pos) : "";
}

// The address of the alias-client managing the client of a query, empty if none
static const char *query_alias_ip(const queriesData *query)
{
	const clientsData *client = getClient(query->clientID, true);
	if(client == NULL || client->aliasclient_id < 0)
		return "";
	const clientsData *alias = getClient(client->aliasclient_id, true);
	return alias != NULL ? getstr(alias->ippos) : "";
}

// "ip#port" of the upstream a query was forwarded to, NULL if none, in the
// newest string block. Built once per upstream that exists when the request
// arrives, each time for a newer one. Called with the SHM lock held
static const char *query_upstream(struct qlog_scan *s, const queriesData *query)
{
	if(query->upstreamID < 0)
		return NULL;
	const upstreamsData *upstream = getUpstream(query->upstreamID, true);
	if(upstream == NULL)
		return NULL;

	const unsigned int id = (unsigned int)query->upstreamID;
	if(id < s->n_upstream_str && s->upstream_str[id] != NULL)
		return s->upstream_str[id];

	// The IP, '#', up to five digits of the port and the terminator
	const char *ip = getstr(upstream->ippos);
	const size_t len = strnlen(ip, s->str_max - 1);
	char *str = block_space(s, len + 7);
	if(str == NULL)
		return NULL;
	const int n = snprintf(str, len + 7, "%.*s#%u", (int)len, ip, (unsigned int)upstream->port);
	s->block->used += (n > 0 ? (size_t)n : 0) + 1;
	if(id < s->n_upstream_str)
		s->upstream_str[id] = str;
	return str;
}

// The ID of the list that blocked or allowed the query
static bool query_list_id(const queriesData *query, int *list_id)
{
	*list_id = query->list_id;
	return *list_id != -1;
}

// Stored query type: the enum value of a mapped type, 100 + the DNS type of
// any other
static int query_type(const queriesData *query)
{
	return query->type != TYPE_OTHER ? query->type : 100 + query->qtype;
}

/* ---------------------------------------------------------------------------
 * Filters
 * ------------------------------------------------------------------------- */

// The = or LIKE of a filter parameter, LIKE with '\' as escape character
static bool filter_matches(const char *pattern, const bool like, const char *str)
{
	return like ? sqlite3_strlike(pattern, str, '\\') == 0 : strcmp(pattern, str) == 0;
}

// A column search, LIKE with '\' as escape character
static bool search_matches(const char *pattern, const char *str)
{
	return sqlite3_strlike(pattern, str, '\\') == 0;
}

static bool cache_init(struct qlog_cache *c, const unsigned int n, const bool two)
{
	c->n = n;
	c->state = calloc(n, 1);
	c->pos1 = calloc(n, sizeof(size_t));
	c->pos2 = two ? calloc(n, sizeof(size_t)) : NULL;
	return c->state != NULL && c->pos1 != NULL && (!two || c->pos2 != NULL);
}

static void cache_free(struct qlog_cache *c)
{
	if(c->state != NULL)
		free(c->state);
	if(c->pos1 != NULL)
		free(c->pos1);
	if(c->pos2 != NULL)
		free(c->pos2);
}

// Cached result for an ID: -1 if not evaluated for these pool positions
static int cache_get(const struct qlog_cache *c, const unsigned int id, const size_t pos1, const size_t pos2)
{
	if(id >= c->n || c->state[id] == 0 || c->pos1[id] != pos1 ||
	   (c->pos2 != NULL && c->pos2[id] != pos2))
		return -1;
	return c->state[id] == 2;
}

static void cache_set(struct qlog_cache *c, const unsigned int id, const size_t pos1, const size_t pos2,
                      const bool match)
{
	// IDs above the size the cache got at the start are evaluated each time
	if(id >= c->n)
		return;
	c->state[id] = match ? 2 : 1;
	c->pos1[id] = pos1;
	if(c->pos2 != NULL)
		c->pos2[id] = pos2;
}

// Domain filter, domain search and domain exclusion regexes
static bool domain_passes(const struct qlog_request *req, const char *domain)
{
	if(req->has_domain && !filter_matches(req->domain, req->domain_like, domain))
		return false;
	if(req->has_domain_search && !search_matches(req->domain_search, domain))
		return false;
	return !qlog_domain_excluded(req, domain);
}

// Client filters, client search and client exclusion regexes. A client
// without a name has an empty one, alias is the address of its alias-client
static bool client_passes(const struct qlog_request *req, const char *ip, const char *name, const char *alias)
{
	if(req->has_client_ip && !filter_matches(req->client_ip, req->client_ip_like, req->client_ip_alias ? alias : ip))
		return false;
	if(req->has_client_name && !filter_matches(req->client_name, req->client_name_like, name))
		return false;
	if(req->has_client_search && !search_matches(req->client_search, ip) &&
	   !search_matches(req->client_search, name))
		return false;
	return !qlog_client_excluded(req, ip, name[0] != '\0' ? name : NULL);
}

// Does a query match the request? Called with the SHM lock held
static bool query_matches(struct qlog_scan *s, const queriesData *query)
{
	const struct qlog_request *req = s->req;

	// Neither queries after the cursor nor those recorded at the maximum
	// privacy level are shown
	if(query->db > (int64_t)req->cursor || query->privacylevel >= PRIVACY_MAXIMUM)
		return false;
	if(req->has_from && !(query->timestamp >= req->from))
		return false;
	if(req->has_until && !(query->timestamp < req->until))
		return false;
	if(req->has_type && (req->type_other ? query_type(query) < 100 : query_type(query) != req->type))
		return false;
	if(req->has_status && (int)query->status != req->status)
		return false;
	if(req->has_reply && (int)query->reply != req->reply)
		return false;
	if(req->has_dnssec && (int)query->dnssec != req->dnssec)
		return false;
	switch(req->upstream)
	{
		case QLOG_UPSTREAM_BLOCKLIST:
			if(!is_blocked(query->status))
				return false;
			break;
		case QLOG_UPSTREAM_CACHE:
			if(!is_cached(query->status))
				return false;
			break;
		case QLOG_UPSTREAM_PERMITTED:
			if(is_blocked(query->status))
				return false;
			break;
		case QLOG_UPSTREAM_NAME:
		{
			// A query that was not forwarded matches no upstream
			if(query->upstreamID < 0)
				return false;
			const unsigned int id = (unsigned int)query->upstreamID;
			int match = cache_get(&s->upstreams, id, 0, 0);
			if(match < 0)
			{
				const char *upstream = query_upstream(s, query);
				match = upstream != NULL && filter_matches(req->upstreamname, req->upstream_like, upstream);
				cache_set(&s->upstreams, id, 0, 0, match);
			}
			if(!match)
				return false;
			break;
		}
		case QLOG_UPSTREAM_NONE:
			break;
	}

	// Domain part, evaluated once per domain
	if(req->has_domain || req->has_domain_search || req->N_regex_domains > 0)
	{
		int match;
		if(query->privacylevel >= PRIVACY_HIDE_DOMAINS)
		{
			if(s->hidden_domain < 0)
				s->hidden_domain = domain_passes(req, HIDDEN_DOMAIN);
			match = s->hidden_domain;
		}
		else
		{
			size_t pos = 0;
			const char *domain = query_domain(query, &pos);
			if((match = cache_get(&s->domains, query->domainID, pos, 0)) < 0)
			{
				match = domain_passes(req, domain);
				if(req->N_regex_domains > 0)
					s->evals++;
				cache_set(&s->domains, query->domainID, pos, 0, match);
			}
		}
		if(!match)
			return false;
	}

	// Client part, evaluated once per client and name
	if(req->has_client_ip || req->has_client_name || req->has_client_search || req->N_regex_clients > 0)
	{
		int match;
		if(query->privacylevel >= PRIVACY_HIDE_DOMAINS_CLIENTS)
		{
			if(s->hidden_client < 0)
				s->hidden_client = client_passes(req, HIDDEN_CLIENT, HIDDEN_CLIENT, "");
			match = s->hidden_client;
		}
		else
		{
			size_t ippos = 0, namepos = 0;
			const char *ip = query_client_ip(query, &ippos);
			// Finding the name is a search in the name history, done only for
			// the filters that look at it
			const char *name = "";
			if(req->has_client_name || req->has_client_search || req->N_regex_clients > 0)
				name = query_client_name(query, &namepos);
			if((match = cache_get(&s->clients, query->clientID, ippos, namepos)) < 0)
			{
				match = client_passes(req, ip, name, query_alias_ip(query));
				if(req->N_regex_clients > 0)
					s->evals++;
				cache_set(&s->clients, query->clientID, ippos, namepos, match);
			}
		}
		if(!match)
			return false;
	}

	return true;
}

/* ---------------------------------------------------------------------------
 * Order
 * ------------------------------------------------------------------------- */

// SQLite's order of two values of the sort column: NULL first, numbers by
// value, text bytewise (BINARY)
static int cmp_keys(const struct qlog_scan *s, const struct qlog_key *a, const struct qlog_key *b)
{
	switch(s->req->sort)
	{
		case QLOG_SORT_DOMAIN:
		case QLOG_SORT_CLIENT_IP:
		case QLOG_SORT_CLIENT_NAME:
		case QLOG_SORT_UPSTREAM:
			if(a->k.str == NULL || b->k.str == NULL)
				return (a->k.str != NULL) - (b->k.str != NULL);
			return strcmp(a->k.str, b->k.str);
		case QLOG_SORT_ID:
		case QLOG_SORT_TIME:
		case QLOG_SORT_TYPE:
		case QLOG_SORT_STATUS:
		case QLOG_SORT_REPLY:
		case QLOG_SORT_REPLY_TIME:
		case QLOG_SORT_DNSSEC:
		case QLOG_SORT_LIST_ID:
		case QLOG_SORT_EDE:
		default:
			if(a->null || b->null)
				return (!a->null) - (!b->null);
			return (a->k.num > b->k.num) - (a->k.num < b->k.num);
	}
}

// < 0 if row a comes before row b in the reply. Rows with equal keys in ID
// order, both in the direction of the sort
static int cmp_rows(const struct qlog_scan *s, const struct qlog_key *a, const struct qlog_key *b)
{
	int c = cmp_keys(s, a, b);
	if(c == 0)
		c = (a->id > b->id) - (a->id < b->id);
	return s->req->sort_desc != s->flip ? -c : c;
}

// Sort key of a query. Text from the string pool points into shared memory,
// its pool position is returned in strpos. Called with the SHM lock held
static void query_key(struct qlog_scan *s, const queriesData *query, const unsigned int pos,
                      struct qlog_key *key, size_t *strpos)
{
	*strpos = 0;
	memset(key, 0, sizeof(*key));
	key->id = query->db;
	key->pos = pos;

	switch(s->req->sort)
	{
		case QLOG_SORT_DOMAIN:
			key->k.str = query_domain(query, strpos);
			break;
		case QLOG_SORT_CLIENT_IP:
			key->k.str = query_client_ip(query, strpos);
			break;
		case QLOG_SORT_CLIENT_NAME:
			key->k.str = query_client_name(query, strpos);
			break;
		case QLOG_SORT_UPSTREAM:
			key->k.str = query_upstream(s, query);
			break;
		case QLOG_SORT_TIME:
			key->k.num = query->timestamp;
			break;
		case QLOG_SORT_TYPE:
			key->k.num = query_type(query);
			break;
		case QLOG_SORT_STATUS:
			key->k.num = query->status;
			break;
		case QLOG_SORT_REPLY:
			key->k.num = query->reply;
			break;
		case QLOG_SORT_REPLY_TIME:
			key->null = !query->flags.response_calculated;
			key->k.num = query->response;
			break;
		case QLOG_SORT_DNSSEC:
			key->k.num = query->dnssec;
			break;
		case QLOG_SORT_LIST_ID:
		{
			int list_id = -1;
			key->null = !query_list_id(query, &list_id);
			key->k.num = list_id;
			break;
		}
		case QLOG_SORT_EDE:
			key->k.num = query_get_ede(query);
			break;
		case QLOG_SORT_ID:
		default:
			key->k.num = (double)query->db;
			break;
	}
}

static void heap_swap(struct qlog_key *a, struct qlog_key *b)
{
	const struct qlog_key t = *a;
	*a = *b;
	*b = t;
}

// Restore the max-heap property below entry i of the first n entries
static void heap_sift_down(const struct qlog_scan *s, unsigned int i, const unsigned int n)
{
	for(;;)
	{
		const unsigned int l = 2 * i + 1, r = l + 1;
		unsigned int m = i;
		if(l < n && cmp_rows(s, &s->heap[l], &s->heap[m]) > 0)
			m = l;
		if(r < n && cmp_rows(s, &s->heap[r], &s->heap[m]) > 0)
			m = r;
		if(m == i)
			return;
		heap_swap(&s->heap[i], &s->heap[m]);
		i = m;
	}
}

// Keep the first k rows in a max-heap. Called with the SHM lock held, the
// heap has room for one more row (see scan())
static void heap_offer(struct qlog_scan *s, const queriesData *query, const unsigned int pos)
{
	struct qlog_key key;
	size_t strpos = 0;
	query_key(s, query, pos, &key, &strpos);
	if(s->n_heap >= s->k && cmp_rows(s, &key, &s->heap[0]) >= 0)
		return;

	// A key that goes into the heap outlives the lock
	if(strpos > 0)
		key.k.str = pool_str(s, strpos);

	if(s->n_heap < s->k)
	{
		unsigned int i = s->n_heap++;
		s->heap[i] = key;
		while(i > 0 && cmp_rows(s, &s->heap[(i - 1) / 2], &s->heap[i]) < 0)
		{
			heap_swap(&s->heap[(i - 1) / 2], &s->heap[i]);
			i = (i - 1) / 2;
		}
	}
	else
	{
		s->heap[0] = key;
		heap_sift_down(s, 0, s->n_heap);
	}
}

// Sort the heap into the order of the reply
static void heap_sort(struct qlog_scan *s)
{
	for(unsigned int n = s->n_heap; n > 1; n--)
	{
		heap_swap(&s->heap[0], &s->heap[n - 1]);
		heap_sift_down(s, 0, n - 1);
	}
}

/* ---------------------------------------------------------------------------
 * The scan
 * ------------------------------------------------------------------------- */

// What the reply shows of a query, with private copies of the strings.
// Called with the SHM lock held
static void query_row(struct qlog_scan *s, const queriesData *query, struct qlog_row *row)
{
	size_t pos = 0;
	memset(row, 0, sizeof(*row));
	row->id = query->db;
	row->time = query->timestamp;
	row->type = query_type(query);
	row->status = query->status;
	row->reply = query->reply;
	row->reply_time = query->flags.response_calculated ? query->response : 0.0;
	row->dnssec = query->dnssec;
	row->has_list_id = query_list_id(query, &row->list_id);
	row->ede = query_get_ede(query);

	const char *str = query_domain(query, &pos);
	row->domain = pos > 0 ? pool_str(s, pos) : str;
	row->upstream = query_upstream(s, query);
	str = query_client_ip(query, &pos);
	row->client_ip = pos > 0 ? pool_str(s, pos) : str;
	str = query_client_name(query, &pos);
	row->client_name = pos > 0 ? pool_str(s, pos) : str;
	// A client without a name has none in the database
	if(row->client_name[0] == '\0')
		row->client_name = NULL;

	// The domain that was blocked inside the CNAME chain
	if((query->status == QUERY_GRAVITY_CNAME || query->status == QUERY_REGEX_CNAME ||
	    query->status == QUERY_DENYLIST_CNAME) && query->CNAME_domainID > -1)
	{
		const domainsData *cname = getDomain(query->CNAME_domainID, true);
		if(query->privacylevel >= PRIVACY_HIDE_DOMAINS)
			row->cname = HIDDEN_DOMAIN;
		else if(cname != NULL)
			row->cname = pool_str(s, cname->domainpos);
	}
}

// The positions [lo, hi) that can hold queries of the request: up to the
// cursor and, with a time range, near it. Called with the SHM lock held,
// returns indices
static void scan_bounds(const struct qlog_request *req, unsigned int *lo, unsigned int *hi)
{
	const double disorder = counters->query_time_disorder;
	*lo = 0;
	*hi = counters->queries;

	// IDs grow with the position: the first one after the cursor
	unsigned int a = *lo, b = *hi;
	while(a < b)
	{
		const unsigned int mid = a + (b - a) / 2;
		const queriesData *query = getQuery(mid, true);
		if(query != NULL && query->db > (int64_t)req->cursor)
			b = mid;
		else
			a = mid + 1;
	}
	*hi = a;

	// No query in front of one older than (from - disorder) is in range
	if(req->has_from)
	{
		a = *lo;
		b = *hi;
		while(a < b)
		{
			const unsigned int mid = a + (b - a) / 2;
			const queriesData *query = getQuery(mid, true);
			if(query == NULL || query->timestamp < req->from - disorder)
				a = mid + 1;
			else
				b = mid;
		}
		*lo = a;
	}

	// No query after one at (until + disorder) or newer is in range
	if(req->has_until)
	{
		a = *lo;
		b = *hi;
		while(a < b)
		{
			const unsigned int mid = a + (b - a) / 2;
			const queriesData *query = getQuery(mid, true);
			if(query != NULL && query->timestamp >= req->until + disorder)
				b = mid;
			else
				a = mid + 1;
		}
		*hi = a;
	}
}

// Validation questions belong to the internal client, often at a parent
// name. Apply exclusions to every row, then apply the exact investigation
// filters to the original lookups only. Never count a dependency as a client.
static bool validation_lookup(struct qlog_scan *s, const queriesData *q)
{
	const struct qlog_request *scope = s->scope;
	size_t pos;
	const bool selected = (!scope->has_client_ip || strcmp(query_client_ip(q, &pos), scope->client_ip) == 0) &&
	                      (!scope->has_domain || strcmp(query_domain(q, &pos), scope->domain) == 0);
	if(selected)
	{
		s->servfail += q->reply == REPLY_SERVFAIL;
		s->refused += q->reply == REPLY_REFUSED;
		s->nxdomain += q->reply == REPLY_NXDOMAIN;
	}
	const bool key = q->type == TYPE_DS || q->type == TYPE_DNSKEY;
	const bool bogus = q->dnssec == DNSSEC_BOGUS;
	if((!key && (!selected || !bogus)) || q->privacylevel >= PRIVACY_HIDE_DOMAINS)
		return selected;

	const bool internal = key && strcmp(query_client_ip(q, &pos), "::") == 0;
	// A filtering Pi-hole sees incoming DS/DNSKEY requests as ordinary
	// client traffic, even when another resolver uses them for validation.
	const bool gravity = q->status == QUERY_GRAVITY || q->status == QUERY_GRAVITY_CNAME;
	const bool blocked = selected && key && !internal &&
	                     (gravity || q->status == QUERY_REGEX || q->status == QUERY_REGEX_CNAME ||
	                      q->status == QUERY_DENYLIST || q->status == QUERY_DENYLIST_CNAME);
	if(!internal && !blocked && (!selected || !bogus))
		return selected;
	const char *domain = query_domain(q, &pos);
	if(!pos || !*domain || strcmp(domain, HIDDEN_DOMAIN) == 0 || strchr(domain, '*'))
		return selected;
	if(blocked)
	{
		struct blocked_key *b = &s->blocked_keys[q->type == TYPE_DNSKEY];
		b->count++;
		b->gravity += gravity;
		if(q->timestamp > b->time)
		{
			b->time = q->timestamp;
			b->status = get_query_status_str(q->status);
			b->domain = pool_str(s, pos);
			query_client_ip(q, &pos);
			if(scope->impact->clients)
				b->client = pool_str(s, pos);
		}
		if(!bogus)
			return selected;
	}
	const upstreamsData *up = q->upstreamID >= 0 ? getUpstream(q->upstreamID, true) : NULL;
	struct validation_event *e = &s->validation[s->n_validation++];
	*e = (struct validation_event){
		.domain = pool_str(s, pos), .time = q->timestamp, .type = q->type,
		.source = up && (unsigned int)q->upstreamID < s->n_upstream_str ? (unsigned int)q->upstreamID + 1 : 0,
		.host = up ? pool_str(s, up->namepos) : "", .internal = internal, .bogus = bogus,
		.ede = query_get_ede(q), .insecure = q->flags.insecure_ds,
		.missing = lookup_unanswered(q->dnssec, q->reply) &&
		           q->timestamp <= scope->until - 30,
		.error = q->reply == REPLY_SERVFAIL || q->reply == REPLY_REFUSED,
		.cached = is_cached(q->status) || query_get_ede(q) == 13 // Cached Error
	};
	if(e->source)
		query_upstream(s, q);
	return selected;
}

// Checks first, sorted by name and time. Original failures follow in time
// order so overlapping one-second intervals can share a check only once.
static int validation_order(const void *a, const void *b)
{
	const struct validation_event *x = a, *y = b;
	if(x->internal != y->internal)
		return x->internal ? -1 : 1;
	const int cmp = x->internal ? strcasecmp(x->domain, y->domain) : 0;
	return cmp ? cmp : (x->time > y->time) - (x->time < y->time);
}

static void match_checks(struct validation_event *events, const size_t checks, const struct validation_event *q)
{
	bool linked = false;
	for(const char *name = q->domain; name && *name; )
	{
		const struct validation_event target = { .domain = name, .internal = true, .time = q->time + 1 };
		size_t lo = 0, hi = checks;
		while(lo < hi)
		{
			const size_t mid = lo + (hi - lo) / 2;
			if(validation_order(&events[mid], &target) <= 0)
				lo = mid + 1;
			else
				hi = mid;
		}
		// Prefer the most specific parent. Attribute each failed lookup
		// at most once, even when several checks overlap in a burst.
		if(!linked && lo && events[lo-1].last_ds)
		{
			struct validation_event *ds = events + events[lo-1].last_ds - 1;
			if(ds->time >= q->time && !strcasecmp(ds->domain, name))
			{
				ds->lookups++;
				linked = true;
			}
		}
		while(lo)
		{
			struct validation_event *e = &events[--lo];
			if(e->matched || e->time < q->time || strcasecmp(e->domain, name) != 0)
				break;
			e->matched = true;
		}
		name = strchr(name, '.');
		if(name)
			name++;
	}
}

struct ds_group {
	const char *domain;
	unsigned int source, checks, lookups;
};

// Keep only repeated failures. The output is bounded even when every
// query has a different parent. Ties retain the existing order.
#define DS_GROUPS 5
static void rank_ds(struct ds_group *top, struct ds_group g)
{
	if(g.checks < 2 || !g.lookups)
		return;
	for(unsigned int i = 0; i < DS_GROUPS; i++)
		if(g.lookups > top[i].lookups)
		{
			const struct ds_group old = top[i];
			top[i] = g;
			g = old;
		}
}

struct validation_source {
	struct ds_group group;
	const char *host, *last_name;
	unsigned int ds, dnskey, ds_failed, dnskey_failed, names, missing, errors, insecure;
	double last;
};

static void add_resolver(cJSON *row, const char *addr)
{
	if(addr)
	{
		// Do not expose paths or parameters from encrypted server URIs.
		const char *scheme = strstr(addr, "://");
		if(scheme)
		{
			char safe[512];
			snprintf(safe, sizeof(safe), "%.*s", (int)(scheme + 3 - addr + strcspn(scheme + 3, "/?#")), addr);
			cJSON_AddStringToObject(row, "upstream", safe);
		}
		else
			cJSON_AddStringToObject(row, "upstream", addr);
	}
	else
		cJSON_AddNullToObject(row, "upstream");
}

// These are incoming requests blocked locally, distinct from the internal
// key checks that Pi-hole sends to a resolver when validating an answer.
static void add_blocked_keys(cJSON *out, const struct qlog_scan *s)
{
	cJSON *blocks = cJSON_AddArrayToObject(out, "blocked");
	for(unsigned int i = 0; i < 2; i++)
	{
		const struct blocked_key *b = &s->blocked_keys[i];
		if(!b->count)
			continue;
		cJSON *row = cJSON_CreateObject();
		cJSON_AddStringToObject(row, "type", i ? "DNSKEY" : "DS");
		cJSON_AddNumberToObject(row, "count", b->count);
		cJSON_AddNumberToObject(row, "gravity", b->gravity);
		cJSON_AddStringToObject(row, "status", b->status);
		cJSON_AddStringToObject(row, "example", b->domain);
		cJSON_AddNumberToObject(row, "last", b->time);
		if(b->client)
			cJSON_AddStringToObject(row, "client", b->client);
		cJSON_AddItemToArray(blocks, row);
	}
}

static void add_validation_sources(cJSON *out, const struct qlog_scan *s,
                                   const struct validation_source *sources, struct ds_group *top)
{
	cJSON *rows = cJSON_AddArrayToObject(out, "sources");
	for(unsigned int i = 0; i <= s->n_upstream_str; i++)
	{
		const struct validation_source *src = &sources[i];
		if(!src->ds && !src->dnskey)
			continue;
		// Each resolver still has its last group when the sorted scan ends.
		rank_ds(top, src->group);
		cJSON *row = cJSON_CreateObject();
		const char *addr = i ? s->upstream_str[i - 1] : NULL;
		add_resolver(row, addr);
		cJSON_AddStringToObject(row, "host", i ? src->host : "");
		cJSON_AddStringToObject(row, "example", src->last_name ? src->last_name : "");
#define ADD(field) cJSON_AddNumberToObject(row, #field, src->field)
		ADD(ds);
		ADD(dnskey);
		ADD(ds_failed);
		ADD(dnskey_failed);
		ADD(names);
		ADD(last);
		ADD(missing);
		ADD(errors);
		ADD(insecure);
#undef ADD
		cJSON_AddItemToArray(rows, row);
	}
	cJSON *groups = cJSON_AddArrayToObject(out, "parents");
	for(unsigned int i = 0; i < DS_GROUPS && top[i].checks; i++)
	{
		const struct ds_group *g = top + i;
		cJSON *row = cJSON_CreateObject();
		add_resolver(row, g->source ? s->upstream_str[g->source - 1] : NULL);
		cJSON_AddStringToObject(row, "domain", g->domain);
		cJSON_AddNumberToObject(row, "checks", g->checks);
		cJSON_AddNumberToObject(row, "lookups", g->lookups);
		cJSON_AddItemToArray(groups, row);
	}
}

static void validation_results(struct qlog_scan *s)
{
	struct validation_source *sources = calloc((size_t)s->n_upstream_str + 1, sizeof(*sources));
	if(!sources)
	{
		s->oom = true;
		return;
	}
	cJSON *out = s->scope->impact->validation;
	const bool scoped = s->scope->has_domain || s->scope->has_client_ip;
	cJSON_AddBoolToObject(out, "related", scoped);
	cJSON_AddNumberToObject(out, "servfail", s->servfail);
	cJSON_AddNumberToObject(out, "refused", s->refused);
	cJSON_AddNumberToObject(out, "nxdomain", s->nxdomain);
	add_blocked_keys(out, s);

	// Sort internal checks ahead of client failures. The index of the last
	// failed DS check lets match_checks skip unrelated keys in a burst.
	struct validation_event *events = s->validation;
	if(s->n_validation)
		qsort(events, s->n_validation, sizeof(*events), validation_order);
	size_t checks = 0;
	unsigned int last_ds = 0;
	bool has_ds = false;
	while(checks < s->n_validation && events[checks].internal)
	{
		struct validation_event *e = events + checks;
		if(e->bogus && e->type == TYPE_DS)
		{
			last_ds = checks + 1;
			has_ds = true;
		}
		e->last_ds = last_ds;
		checks++;
	}
	struct ds_group top[DS_GROUPS] = { 0 };

	// Keep the defined Extended DNS Errors separate from the internal
	// failure counts. One failed check can affect many original lookups.
	unsigned int cached = 0, names = 0, reasons[30] = { 0 };
	const char *last = NULL;
	for(size_t i = checks; i < s->n_validation; i++)
	{
		if(scoped || has_ds)
			match_checks(events, checks, &events[i]);
		cached += events[i].cached;
		if(events[i].ede >= 0 && events[i].ede < 30)
			reasons[events[i].ede]++;
	}
	// For a client or domain filter, only include checks linked to a
	// selected lookup. A check shared by several lookups still counts once.
	for(size_t i = 0; i < checks; i++)
	{
		const struct validation_event *e = &events[i];
		if(scoped && !e->matched)
			continue;
		struct validation_source *src = &sources[e->source];
		src->host = e->host;
		src->ds += e->type == TYPE_DS;
		src->dnskey += e->type == TYPE_DNSKEY;
		src->missing += e->missing && !e->bogus;
		src->errors += e->error && !e->bogus;
		if(!e->bogus)
			continue;
		if(e->type == TYPE_DS)
		{
			if(!src->group.domain || strcasecmp(src->group.domain, e->domain))
			{
				rank_ds(top, src->group);
				src->group = (struct ds_group){ .domain = e->domain, .source = e->source };
			}
			src->group.checks++;
			src->group.lookups += e->lookups;
		}
		src->ds_failed += e->type == TYPE_DS;
		src->dnskey_failed += e->type == TYPE_DNSKEY;
		src->insecure += e->insecure;
		if(src->last < e->time)
			src->last = e->time;
		if(!src->last_name || strcasecmp(src->last_name, e->domain))
			src->names++;
		if(!last || strcasecmp(last, e->domain))
			names++;
		last = src->last_name = e->domain;
	}

	cJSON_AddNumberToObject(out, "failed", s->n_validation - checks);
	cJSON_AddNumberToObject(out, "cached", cached);
	cJSON_AddNumberToObject(out, "names", names);
	cJSON *codes = cJSON_AddArrayToObject(out, "reasons");
	for(unsigned int i = 0; i < 30; i++)
		if(reasons[i])
		{
			cJSON *code = cJSON_CreateObject();
			cJSON_AddNumberToObject(code, "ede", i);
			cJSON_AddNumberToObject(code, "count", reasons[i]);
			cJSON_AddItemToArray(codes, code);
		}
	add_validation_sources(out, s, sources, top);
	free(sources);
}

// Keep the same population as the interactive client drill-down. Exclusions
// and privacy masking are applied by the same code as for the Query Log.
static void measure_lookup(struct qlog_scan *s, const queriesData *q)
{
	// A truncated UDP reply can prompt a separate TCP lookup. Only the
	// latter can tell us how the lookup finished.
	if(q->dnssec == DNSSEC_TRUNCATED)
		return;
	if(q->type != TYPE_A && q->type != TYPE_AAAA && q->type != TYPE_HTTPS)
		return;

	size_t pos;
	const char *ip = query_client_ip(q, &pos);
	if(!*ip || strcmp(ip, HIDDEN_CLIENT) == 0 || strcmp(ip, "::") == 0 ||
	   strcmp(ip, "::1") == 0 || strncmp(ip, "127.", 4) == 0)
		return;

	struct dns_impact *m = s->req->impact;
	const bool blocked = is_blocked(q->status);
	if(!blocked && q->status != QUERY_FORWARDED && q->status != QUERY_CACHE && q->status != QUERY_CACHE_STALE)
		return;

	struct impact_client *client = NULL;
	if(s->impact_clients != NULL && q->clientID < s->clients.n)
	{
		client = &s->impact_clients[q->clientID];
		if(client->ip == NULL)
		{
			client->ip = pool_str(s, pos);
			query_client_name(q, &pos);
			client->name = pool_str(s, pos);
		}
	}

	if(blocked)
	{
		m->blocked++;
		if(client != NULL)
			client->blocked++;
		return;
	}

	const bool failed = validation_failed(q->dnssec) || q->reply == REPLY_SERVFAIL || q->reply == REPLY_REFUSED;
	// A truncated UDP reply is followed by a TCP retry, and recent lookups
	// may still be in flight. Neither is a missing reply.
	const bool pending = lookup_unanswered(q->dnssec, q->reply) && q->timestamp <= s->req->until - 30;
	m->failed += failed;
	m->pending += pending;
	m->negative += q->reply == REPLY_NXDOMAIN;
	m->addresses += q->reply == REPLY_IP && (q->type == TYPE_A || q->type == TYPE_AAAA);
	if(client != NULL)
	{
		client->failed += failed;
		client->pending += pending;
	}
	if(pending || !q->flags.response_calculated || !(q->response > 0.0))
		return;

	// Fill the buffer from both ends so the two populations need no extra allocation.
	const bool cached = q->status != QUERY_FORWARDED;
	const bool slow = q->response > 0.1;
	const unsigned int slot = cached ? m->cached : s->capacity - 1 - (m->count - m->cached);
	s->timings[slot] = q->response;
	m->count++;
	if(q->response > m->maximum)
		m->maximum = q->response;
	m->slow += slow;
	m->cached_slow += slow && cached;
	m->cached += cached;
	m->optimized += q->status == QUERY_CACHE_STALE;
	if(client != NULL)
	{
		client->count++;
		client->slow += slow;
		client->cached += cached;
	}

	if(q->privacylevel >= PRIVACY_HIDE_DOMAINS || q->domainID >= s->domains.n)
		return;
	unsigned int source = 0;
	if(s->last_fast && !cached && q->upstreamID >= 0 && (unsigned int)q->upstreamID < s->n_upstream_str)
	{
		if(!slow && !failed && q->timestamp > s->last_fast[q->upstreamID])
			s->last_fast[q->upstreamID] = q->timestamp;
		if(q->response >= 1 && query_upstream(s, q))
			source = (unsigned int)q->upstreamID + 1;
	}
	if((client && slow) || (source && !s->impact_clients))
		s->events[s->n_events++] = (struct slow_lookup){
			.client = q->clientID, .domain = q->domainID, .source = source,
			.time = q->timestamp, .duration = q->response
		};
}

static int event_order(const void *a, const void *b)
{
	const struct slow_lookup *x = a, *y = b;
	if(x->client != y->client)
		return x->client > y->client ? 1 : -1;
	return (x->time > y->time) - (x->time < y->time);
}

// Find the strongest rolling minute per client, counting different names.
// A, AAAA and HTTPS for one page alone cannot trigger a cross-domain incident.
static void client_bursts(struct qlog_scan *s)
{
	if(s->n_events < 3)
		return;
	unsigned int *seen = calloc(s->domains.n, sizeof(*seen));
	if(seen == NULL)
	{
		s->oom = true;
		return;
	}
	qsort(s->events, s->n_events, sizeof(*s->events), event_order);
	size_t first = 0;
	unsigned int names = 0;
	for(size_t i = 0; i < s->n_events; i++)
	{
		const struct slow_lookup *e = &s->events[i];
		while(first < i && (s->events[first].client != e->client || s->events[first].time <= e->time - 60))
			if(--seen[s->events[first++].domain] == 0)
				names--;
		if(seen[e->domain]++ == 0)
			names++;
		struct impact_client *c = &s->impact_clients[e->client];
		if(names >= 3 && i + 1 - first > c->burst)
		{
			c->burst = i + 1 - first;
			c->names = names;
			c->start = s->events[first].time;
		}
	}
	free(seen);
}

static int incident_order(const void *a, const void *b)
{
	const struct slow_lookup *x = a, *y = b;
	if(x->source != y->source)
		return x->source > y->source ? 1 : -1;
	return (x->time > y->time) - (x->time < y->time);
}

// Merge only intersecting waits for the same resolver. Their union measures
// time spent waiting, not downtime: other connections can still succeed.
static void incident_results(struct qlog_scan *s)
{
	if(!s->n_events)
		return;
	unsigned int *seen = calloc(s->domains.n, sizeof(*seen));
	if(!seen)
	{
		s->oom = true;
		return;
	}
	qsort(s->events, s->n_events, sizeof(*s->events), incident_order);
	const struct slow_lookup *events = s->events;
	// Keep the newest 32 incidents across all resolvers, independent of order.
	cJSON *rows[32] = { 0 };
	double starts[ArraySize(rows)] = { 0 };
	unsigned int used = 0;
	for(size_t i = 0; i < s->n_events; )
	{
		const unsigned int source = events[i].source;
		if(!source)
		{
			i++;
			continue;
		}
		const size_t first = i;
		const double start = events[i].time;
		double end = start, longest = 0;
		unsigned int names = 0;
		do
		{
			const struct slow_lookup *e = &events[i++];
			if(seen[e->domain]++ == 0)
				names++;
			if(e->duration > longest)
				longest = e->duration;
			if(e->time + e->duration > end)
				end = e->time + e->duration;
		} while(i < s->n_events && events[i].source == source && events[i].time < end);
		for(size_t j = first; j < i; j++)
			seen[events[j].domain] = 0;
		if(end - start < 4)
			continue;

		unsigned int pos = used;
		if(pos == ArraySize(rows))
		{
			if(start <= starts[pos-1])
				continue;
			cJSON_Delete(rows[--pos]);
		}
		else
			used++;
		while(pos && starts[pos-1] < start)
		{
			rows[pos] = rows[pos-1];
			starts[pos] = starts[pos-1];
			pos--;
		}
		starts[pos] = start;
		cJSON *row = rows[pos] = cJSON_CreateObject();
		add_resolver(row, s->upstream_str[source-1]);
		cJSON_AddNumberToObject(row, "start", start);
		cJSON_AddNumberToObject(row, "end", end);
		cJSON_AddNumberToObject(row, "longest", longest);
		cJSON_AddNumberToObject(row, "count", i - first);
		cJSON_AddNumberToObject(row, "names", names);
		cJSON_AddBoolToObject(row, "recovered", s->last_fast[source-1] >= end);
	}
	for(unsigned int i = 0; i < used; i++)
		cJSON_AddItemToArray(s->req->impact->incidents, rows[i]);
	free(seen);
}

static void client_results(struct qlog_scan *s)
{
	for(unsigned int i = 0; i < s->clients.n; i++)
	{
		const struct impact_client *c = &s->impact_clients[i];
		if(c->ip == NULL)
			continue;
		cJSON *row = cJSON_CreateObject();
		cJSON_AddStringToObject(row, "ip", c->ip);
		cJSON_AddStringToObject(row, "name", c->name);
#define ADD(field) cJSON_AddNumberToObject(row, #field, c->field)
		ADD(count);
		ADD(cached);
		ADD(slow);
		ADD(failed);
		ADD(pending);
		ADD(blocked);
		ADD(burst);
		ADD(names);
		ADD(start);
#undef ADD
		cJSON_AddItemToArray(s->req->impact->clients, row);
	}
}

static int timing_order(const void *a, const void *b)
{
	const double x = *(const double *)a, y = *(const double *)b;
	return (x > y) - (x < y);
}

static double percentile95(double *times, const unsigned int n)
{
	qsort(times, n, sizeof(*times), timing_order);
	// Nearest rank: ceil(0.95 * n) == n - floor(n / 20).
	return times[n - n / 20 - 1] * 1000.0;
}

// Only retain visible evidence. When an exact domain is selected, keep
// neighboring lookups for the same client as context, never as matches.
static void capture_finding(struct qlog_scan *s, const queriesData *q, const bool selected)
{
	const struct qlog_request *req = s->scope ? s->scope : s->req;
	struct dns_findings *f = req->findings;
	size_t ippos, pos;
	const char *ip = query_client_ip(q, &ippos);
	const char *name = query_domain(q, &pos);
	if(!pos || !ippos || !*ip || !*name || !strcmp(ip, HIDDEN_CLIENT) ||
	   !strcmp(name, HIDDEN_DOMAIN) || strchr(name, '*'))
		return;
	// Parent-zone checks belong to Pi-hole, even in a device-specific
	// investigation. Keep them as context without changing client totals.
	const bool key = q->status == QUERY_FORWARDED && (q->type == TYPE_DS || q->type == TYPE_DNSKEY) &&
	                 !strcmp(ip, "::");
	if(!selected && !key && (!req->has_domain || (req->has_client_ip && strcmp(ip, req->client_ip))))
		return;
	if(f->mode == WAITING)
	{
		if(!lookup_unanswered(q->dnssec, q->reply) || (q->type != TYPE_A && q->type != TYPE_AAAA && q->type != TYPE_HTTPS) ||
		   !strcmp(ip, "::") || !strcmp(ip, "::1") || !strncmp(ip, "127.", 4) ||
		   f->now - q->timestamp < 4 || f->now - q->timestamp >= 30)
			return;
		// Count every match but copy only five examples.
		if(++f->waiting > 5)
			return;
	}
	if(f->n >= f->capacity)
	{
		f->limited = true;
		return;
	}
	f->rows[f->n++] = (struct observation){
		.ip = pool_str(s, ippos), .name = pool_str(s, pos),
		.up = f->mode == WAITING ? NULL : query_upstream(s, q),
		.time = q->timestamp, .duration = q->flags.response_calculated ? q->response : 0,
		.type = query_type(q), .status = q->status, .reply = q->reply,
		.dnssec = q->dnssec, .selected = selected
	};
}

// One position of the scan. Called with the SHM lock held
static void scan_query(struct qlog_scan *s, const unsigned int idx, const unsigned int pos)
{
	const queriesData *query = getQuery(idx, true);
	if(query == NULL || !query_matches(s, query))
		return;
	const bool selected = !s->scope || validation_lookup(s, query);
	if(s->req->findings && s->req->findings->mode != PRIOR)
		capture_finding(s, query, selected);
	if(!selected)
		return;
	s->counted++;

	if(s->req->impact != NULL)
	{
		measure_lookup(s, query);
		return;
	}
	if(s->count_only || s->req->findings)
		return;
	if(s->heap_mode)
	{
		heap_offer(s, query, pos);
		// In time order, no query further on can enter a full heap once
		// one is more than the disorder bound past its last row
		if(s->req->sort == QLOG_SORT_TIME && !s->count_matches && s->n_heap == s->k &&
		   (s->desc ? query->timestamp + s->disorder < s->heap[0].k.num :
		              query->timestamp - s->disorder > s->heap[0].k.num))
			s->done = true;
		return;
	}

	// In order: skip start rows, take length. Without a filter there is
	// nothing to count after that
	if(s->counted <= s->req->start)
		return;
	if(s->n_page < (unsigned int)s->req->length)
		query_row(s, query, &s->page[s->n_page++]);
	else if(!s->count_matches)
		s->done = true;
}

// Room for the rows and strings of one more chunk: the heap, the string
// table and a string block, so the scan allocates none of them while the SHM
// lock is held. The block has room for the strings of one more position, a
// chunk ends early once it has less
static bool scan_reserve(struct qlog_scan *s)
{
	// Reserve a whole chunk outside the lock, even if every query is slow.
	if(s->scope && s->cap_validation - s->n_validation < QLOG_CHUNK)
	{
		const size_t cap = s->cap_validation + s->cap_validation / 2 + QLOG_CHUNK;
		if(cap > SIZE_MAX / sizeof(*s->validation))
			return false;
		struct validation_event *events = realloc(s->validation, cap * sizeof(*events));
		if(!events)
			return false;
		s->validation = events;
		s->cap_validation = cap;
	}
	if((s->impact_clients || s->last_fast) && s->cap_events - s->n_events < QLOG_CHUNK)
	{
		const size_t cap = s->cap_events + s->cap_events / 2 + QLOG_CHUNK;
		if(cap > SIZE_MAX / sizeof(*s->events))
			return false;
		struct slow_lookup *events = realloc(s->events, cap * sizeof(*events));
		if(events == NULL)
			return false;
		s->events = events;
		s->cap_events = cap;
	}
	if(s->heap_mode && !s->count_only && s->cap_heap < s->k && s->cap_heap < s->n_heap + QLOG_CHUNK)
	{
		uint64_t cap = s->cap_heap > 0 ? 2 * (uint64_t)s->cap_heap : 4096;
		if(cap > s->k)
			cap = s->k;
		struct qlog_key *heap = realloc(s->heap, cap * sizeof(*heap));
		if(heap == NULL)
			return false;
		s->heap = heap;
		s->cap_heap = (unsigned int)cap;
	}
	// A row interns up to four strings, a heap key one
	return str_table_reserve(s, (s->heap_mode ? 1 : 4) * QLOG_CHUNK) && block_reserve(s);
}

// Compaction between chunks can give an old position to a different string.
// Drop the position lookups outside the lock, retaining the copies the heap
// and page point into. The upstream cache is keyed only by upstream ID.
static void relock_scan(struct qlog_scan *s)
{
	lock_shm_reader();
	if(s->strings_generation == get_strings_generation())
		return;

	unlock_shm();
	if(s->strs != NULL)
		memset(s->strs, 0, s->cap_strs * sizeof(*s->strs));
	s->n_strs = 0;
	memset(s->domains.state, 0, s->domains.n);
	memset(s->clients.state, 0, s->clients.n);
	lock_shm_reader();
	s->strings_generation = get_strings_generation();
}

// Read the positions [lo, hi) of the array in the scan's direction, the SHM
// lock taken per chunk of them. Called and returns with the SHM lock held
static void scan(struct qlog_scan *s, const unsigned int lo, const unsigned int hi)
{
	unsigned int next = s->desc ? hi : lo;
	unsigned int chunk = QLOG_CHUNK;
	for(unsigned int n = QLOG_CHUNK; !s->done && !s->oom; n++)
	{
		// A chunk also ends after each filter evaluation that ran exclusion
		// regexes, as one runs all of them (20 take ~6 us)
		if(n >= chunk || block_free(s) < s->room || s->evals > 0)
		{
			chunk = s->n_heap >= QLOG_DEEP_HEAP ? QLOG_CHUNK_DEEP : QLOG_CHUNK;
			s->evals = 0;
			// Let DNS in between two chunks, make room for the next
			unlock_shm();
			const bool ok = scan_reserve(s);
			relock_scan(s);
			if(!ok)
			{
				s->oom = true;
				break;
			}
			n = 0;
		}

		// Queries the garbage collector removed meanwhile are gone.
		// Positions are compared by their difference, they wrap around
		const unsigned int removed = get_queries_removed();
		if(s->desc)
		{
			if(next == lo || (int)(next - removed) <= 0)
			{
				if(next != lo && s->req->findings)
					s->req->findings->limited = true;
				break;
			}
			next--;
		}
		else
		{
			if((int)(next - removed) < 0)
				next = removed;
			if((int)(hi - next) <= 0)
				break;
		}
		scan_query(s, next - removed, next);
		if(!s->desc)
			next++;
	}
}

// Read the rows [ws, we) of the sorted heap. A query the garbage collector
// removed in the meantime is left out, never replaced by another. Called and
// returns with the SHM lock held
static void read_page(struct qlog_scan *s)
{
	unsigned int n = QLOG_CHUNK;
	for(uint64_t i = s->ws; i < s->we && i < s->n_heap && !s->oom; i++, n++)
	{
		// Chunks as in scan()
		if(n == QLOG_CHUNK || block_free(s) < s->room)
		{
			unlock_shm();
			const bool ok = str_table_reserve(s, 4 * QLOG_CHUNK) && block_reserve(s);
			relock_scan(s);
			if(!ok)
			{
				s->oom = true;
				break;
			}
			n = 0;
		}
		const struct qlog_key *key = &s->heap[i];
		const unsigned int removed = get_queries_removed();
		const queriesData *query = (int)(key->pos - removed) >= 0 ? getQuery(key->pos - removed, true) : NULL;
		if(query != NULL && query->db == key->id)
			query_row(s, query, &s->page[s->n_page++]);
	}
}

// The newest query ID and the number of queries in the query log when a
// request arrives
void shm_query_log_counts(sqlite3_int64 *newest_id, sqlite3_int64 *total)
{
	lock_shm();
	*total = get_query_count() - counters->queries_maxprivacy;
	*newest_id = *total > 0 ? counters->next_query_id - 1 : -1;
	unlock_shm();
}

// The highest query ID assigned so far, -1 if there is none
sqlite3_int64 shm_last_query_id(void)
{
	lock_shm();
	const sqlite3_int64 id = counters->next_query_id - 1;
	unlock_shm();
	return id;
}

// Fill the queries array from shared memory and count the matching queries.
// Returns 0, or the status of the error reply it sent
int queries_from_shm(struct ftl_conn *api, const struct qlog_request *req, cJSON *queries,
                     unsigned int *records)
{
	struct qlog_scan s = { 0 };
	s.req = req;
	struct qlog_request unfiltered;
	if(req->impact && req->impact->validation)
	{
		unfiltered = *req;
		unfiltered.has_domain = unfiltered.has_client_ip = false;
		s.scope = req;
		s.req = &unfiltered;
	}
	s.hidden_domain = s.hidden_client = -1;
	s.heap_mode = req->sort != QLOG_SORT_ID;
	s.k = (uint64_t)req->start + (uint64_t)req->length;
	// addstr() stores strings of up to a page. A position copies at most
	// six: the domain and its CNAME, the client's IP and name, and the
	// upstream with "#port", twice if it is newer than the request (for the
	// filter and the row)
	s.str_max = (size_t)getpagesize();
	s.room = 6 * (s.str_max + 6);

	pthread_mutex_lock(&qlog_gate);
	lock_shm_reader();

	// The time order is the array order while no timestamp is out of it
	s.disorder = counters->query_time_disorder;
	if(req->sort == QLOG_SORT_TIME && s.disorder <= 0.0)
		s.heap_mode = false;
	// The heap fills fastest with the rows that win among equal keys
	s.desc = (s.heap_mode || req->sort == QLOG_SORT_TIME) ? req->sort_desc : true;
	unsigned int lo = 0, hi = 0;
	scan_bounds(req, &lo, &hi);
	// With only a cursor, hi already counts the queries up to that ID.
	// Keep it before converting to absolute positions for the scan.
	const unsigned int available = hi;
	// Without a supplied cursor the total already excludes hidden queries.
	s.count_matches = req->filtering || (req->cursor_set && counters->queries_maxprivacy > 0);
	const unsigned int removed = get_queries_removed();
	lo += removed;
	hi += removed;
	// Waiting needs only a few examples. Skip the ID-sized match caches
	// and evaluate filters on the outstanding candidates directly.
	const bool live = req->findings && req->findings->mode == WAITING;
	const unsigned int n_domains = live ? 0 : counters->domains, n_clients = live ? 0 : counters->clients,
	                   n_upstreams = live ? 0 : counters->upstreams;
	unlock_shm();

	if(req->findings && hi != lo)
	{
		struct dns_findings *f = req->findings;
		if(hi - lo > MAX_FINDING_ROWS)
		{
			lo = hi - MAX_FINDING_ROWS;
			f->limited = true;
		}
		f->capacity = f->mode == WAITING ? 5 : hi - lo;
		if(f->mode != PRIOR)
			f->rows = calloc(f->capacity, sizeof(*f->rows));
		if(f->mode != PRIOR && !f->rows)
			s.oom = true;
	}

	// Each absolute position is visited at most once. Allocate outside the
	// resolver lock, inside the query log gate, only for aggregate requests.
	if(req->impact != NULL && hi != lo)
	{
		s.capacity = hi - lo;
		s.timings = calloc(s.capacity, sizeof(*s.timings));
		if(req->impact->incidents && n_upstreams)
		{
			s.last_fast = calloc(n_upstreams, sizeof(*s.last_fast));
			if(!s.last_fast)
				s.oom = true;
		}
		if(req->impact->clients != NULL && n_clients > 0)
		{
			s.impact_clients = calloc(n_clients, sizeof(*s.impact_clients));
			if(s.impact_clients == NULL)
				s.oom = true;
		}
		if(s.timings == NULL)
			s.oom = true;
	}

	// Caches for the IDs that exist now, newer ones are evaluated each time
	if(!live && (!cache_init(&s.domains, n_domains, false) || !cache_init(&s.clients, n_clients, true) ||
	   !cache_init(&s.upstreams, n_upstreams, false) ||
	   (s.upstream_str = calloc(n_upstreams, sizeof(*s.upstream_str))) == NULL ||
	   (s.page = calloc(req->length, sizeof(*s.page))) == NULL))
		s.oom = true;
	else
		s.n_upstream_str = n_upstreams;

	lock_shm_reader();
	s.strings_generation = get_strings_generation();

	// A page in the back half of a sorted result is the mirrored page of the
	// opposite order, read backwards. With the ID as the last key, the order
	// is total, so this is exact and needs a smaller heap. Without a filter,
	// and while no query of the maximum privacy level is in memory, every
	// query up to the cursor is in the result. Otherwise count first
	s.ws = req->start;
	s.we = s.k;
	if(s.heap_mode && s.k > QLOG_FLIP_MIN && !s.oom)
	{
		const int left = (int)(hi - get_queries_removed());
		uint64_t total = left > 0 ? (uint64_t)left : 0;
		if(req->filtering || counters->queries_maxprivacy > 0)
		{
			s.count_only = true;
			scan(&s, lo, hi);
			s.count_only = false;
			total = s.counted;
		}
		if(s.ws >= total)
			s.done = true;
		else if(total - s.ws < s.we)
		{
			const uint64_t end = s.we < total ? s.we : total;
			s.flip = true;
			s.desc = !s.desc;
			s.ws = total - end;
			s.we = s.k = total - req->start;
		}
		if(!s.done)
			s.counted = 0;
	}
	if(!s.oom)
		scan(&s, lo, hi);

	// The page is part of the heap, sorted without the lock
	if(s.heap_mode && !s.oom)
	{
		unlock_shm();
		heap_sort(&s);
		lock_shm_reader();
		read_page(&s);
		for(unsigned int i = 0; s.flip && i < s.n_page / 2; i++)
		{
			const struct qlog_row row = s.page[i];
			s.page[i] = s.page[s.n_page - 1 - i];
			s.page[s.n_page - 1 - i] = row;
		}
	}
	unlock_shm();
	if(s.timings != NULL)
	{
		const unsigned int n = req->impact->count;
		if(n > 0 && !s.oom)
		{
			struct dns_impact *m = req->impact;
			const unsigned int cached = m->cached, forwarded = n - cached;
			double *upstream = s.timings + s.capacity - forwarded;
			if(cached > 0)
				m->cached_p95 = percentile95(s.timings, cached);
			if(forwarded > 0)
				m->forwarded_p95 = percentile95(upstream, forwarded);
			if(cached && forwarded)
			{
				memmove(s.timings + cached, upstream, forwarded * sizeof(*upstream));
				m->p95 = percentile95(s.timings, n);
			}
			else
				m->p95 = cached ? m->cached_p95 : m->forwarded_p95;
		}
		free(s.timings);
	}
	if(s.events != NULL)
	{
		if(!s.oom && s.last_fast)
			incident_results(&s);
		if(!s.oom && s.impact_clients)
			client_bursts(&s);
		free(s.events);
	}
	if(s.last_fast != NULL)
		free(s.last_fast);
	if(s.scope && !s.oom)
		validation_results(&s);
	if(s.validation != NULL)
		free(s.validation);
	// The scan gate bounds concurrent scratch space. No resolver lock
	// is held during sorting, grouping, or JSON generation.
	if(req->findings)
	{
		if(!s.oom && req->findings->mode != PRIOR && !dns_findings_results(req))
			s.oom = true;
		if(req->findings->rows)
			free(req->findings->rows);
	}
	pthread_mutex_unlock(&qlog_gate);
	if(s.impact_clients != NULL)
	{
		if(!s.oom)
			client_results(&s);
		free(s.impact_clients);
	}

	// Build the reply without the lock
	int ret = 0;
	for(unsigned int i = 0; i < s.n_page && !s.oom && ret == 0; i++)
		ret = add_query_item(api, queries, &s.page[i]);
	*records = s.count_matches ? s.counted : available;

	// Release everything the scan owns
	while(s.block != NULL)
	{
		struct qlog_block *prev = s.block->prev;
		free(s.block);
		s.block = prev;
	}
	if(s.strs != NULL)
		free(s.strs);
	if(s.upstream_str != NULL)
		free(s.upstream_str);
	if(s.heap != NULL)
		free(s.heap);
	if(s.page != NULL)
		free(s.page);
	cache_free(&s.domains);
	cache_free(&s.clients);
	cache_free(&s.upstreams);

	if(ret != 0)
		return ret;
	if(s.oom)
		return send_json_error(api, 500,
		                       "internal_error",
		                       "Internal server error, out of memory while reading the query log",
		                       NULL);
	return 0;
}
