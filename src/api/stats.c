/* Pi-hole: A black hole for Internet advertisements
*  (c) 2019 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  API Implementation
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */

#include "FTL.h"
#include "webserver/http-common.h"
#include "webserver/json_macros.h"
#include "api/api.h"
#include "shmem.h"
#include "datastructure.h"
// FORWARD_UPSTREAM_MAX
#include "database/common.h"
// logging routines
#include "log.h"
// config struct
#include "config/config.h"
// overTime data
#include "overTime.h"
// enum REGEX
#include "regex_r.h"
// sqrt()
#include <math.h>

struct top_entries {
	int count;
	unsigned int responses;
	in_port_t port;
	size_t namepos;
	size_t ippos;
	double rtime;
	double rtuncertainty;

};

/* qsort comparison function (count field), sort ASC
static int __attribute__((pure)) cmpasc(const void *a, const void *b)
{
	const int *elem1 = (int*)a;
	const int *elem2 = (int*)b;

	if (elem1[1] < elem2[1])
		return -1;
	else if (elem1[1] > elem2[1])
		return 1;
	else
		return 0;
} */

// qsort subroutine, sort DESC
int __attribute__((pure)) cmpdesc(const void *a, const void *b)
{
	const int *elem1 = (int*)a;
	const int *elem2 = (int*)b;

	if (elem1[1] > elem2[1])
		return -1;
	else if (elem1[1] < elem2[1])
		return 1;
	else
		return 0;
}

// qsort subroutine, sort DESC
static int __attribute__((pure)) cmpdesc_te(const void *a, const void *b)
{
	const struct top_entries *elem1 = (struct top_entries*)a;
	const struct top_entries *elem2 = (struct top_entries*)b;

	if (elem1->count > elem2->count)
		return -1;
	else if (elem1->count < elem2->count)
		return 1;
	else
		return 0;
}

// Min-heap sift-down for top-K selection: maintain the smallest element at the
// root so it can be replaced when a larger one is found
static void heap_sift_down(struct top_entries *heap, const unsigned int size, unsigned int i)
{
	for(;;)
	{
		unsigned int min = i;
		const unsigned int l = 2*i + 1, r = 2*i + 2;
		if(l < size && heap[l].count < heap[min].count)
			min = l;
		if(r < size && heap[r].count < heap[min].count)
			min = r;
		if(min == i)
			break;
		const struct top_entries tmp = heap[i];
		heap[i] = heap[min];
		heap[min] = tmp;
		i = min;
	}
}

// Add an entry to the top-K selection: append until the heap is full, then
// replace the smallest entry whenever a larger one comes along
static void heap_add(struct top_entries *heap, unsigned int *size, const unsigned int cap,
                     bool *ready, const struct top_entries *entry)
{
	if(*size < cap)
	{
		// Heap not full yet, append directly
		heap[(*size)++] = *entry;
		return;
	}

	// Build min-heap once on first overflow
	if(!*ready)
	{
		for(int j = (int)(*size / 2) - 1; j >= 0; j--)
			heap_sift_down(heap, *size, (unsigned int)j);
		*ready = true;
	}

	// Replace root (minimum) if this entry is larger
	if(entry->count > heap[0].count)
	{
		heap[0] = *entry;
		heap_sift_down(heap, *size, 0);
	}
}

// Domain or client which still has to be checked against the exclude filters
struct top_candidate {
	unsigned int id;
	int count;
	size_t namepos;
	size_t ippos;
};

// Check whether a string matches any of the compiled exclude filters. This can
// take long and must not be done while holding the SHM lock
static bool matches_filter(const regex_t *regex, const unsigned int N_regex, const char *str)
{
	if(str == NULL)
		return false;

	for(unsigned int j = 0; j < N_regex; j++)
		if(regexec(&regex[j], str, 0, NULL, 0) == 0)
			return true;

	return false;
}

static int get_query_types_obj(struct ftl_conn *api, cJSON *types, const unsigned int *counts)
{
	for(unsigned int i = TYPE_A; i < TYPE_MAX; i++)
	{
		// We add the collective OTHER type at the end
		if(i == TYPE_OTHER)
			continue;
		JSON_ADD_NUMBER_TO_OBJECT(types, get_query_type_str(i, NULL, NULL), counts[i]);
	}
	JSON_ADD_NUMBER_TO_OBJECT(types, "OTHER", counts[TYPE_OTHER]);

	return 0;
}

// shmem needs to be locked while calling this function
unsigned int get_active_clients(void)
{
	unsigned int activeclients = 0;
	for(unsigned int clientID=0; clientID < counters->clients; clientID++)
	{
		// Get client pointer
		const clientsData *client = getClient(clientID, true);
		// Alias-clients repeat the queries of their members
		if(client == NULL || client->flags.aliasclient)
			continue;

		if(client->count > 0)
			activeclients++;
	}

	return activeclients;
}

int api_stats_summary(struct ftl_conn *api)
{
	// Lock shared memory
	lock_shm();

	const unsigned int total = get_query_count();
	const int blocked = get_blocked_count();
	const int forwarded = get_forwarded_count();
	const int cached = get_cached_count();
	const countersStruct snapshot = *counters;

	// Count clients that have been active within the most recent 24 hours
	unsigned int activeclients = get_active_clients();

	// Unlock shared memory
	unlock_shm();

	// Calculate percentage of blocked queries
	float percent_blocked = 0.0f;
	// Avoid 1/0 condition
	if(total > 0)
		percent_blocked = 1e2f*blocked/total;

	cJSON *queries = JSON_NEW_OBJECT();
	JSON_ADD_NUMBER_TO_OBJECT(queries, "total", total);
	JSON_ADD_NUMBER_TO_OBJECT(queries, "blocked", blocked);
	JSON_ADD_NUMBER_TO_OBJECT(queries, "percent_blocked", percent_blocked);
	JSON_ADD_NUMBER_TO_OBJECT(queries, "unique_domains", snapshot.domains_total);
	JSON_ADD_NUMBER_TO_OBJECT(queries, "forwarded", forwarded);
	JSON_ADD_NUMBER_TO_OBJECT(queries, "cached", cached);

	JSON_ADD_NUMBER_TO_OBJECT(queries, "frequency", get_qps());

	cJSON *types = JSON_NEW_OBJECT();
	int ret = get_query_types_obj(api, types, snapshot.querytype);
	if(ret != 0)
		return ret;
	JSON_ADD_ITEM_TO_OBJECT(queries, "types", types);

	cJSON *statuses = JSON_NEW_OBJECT();
	for(enum query_status status = 0; status < QUERY_STATUS_MAX; status++)
		JSON_ADD_NUMBER_TO_OBJECT(statuses, get_query_status_str(status), snapshot.status[status]);
	JSON_ADD_ITEM_TO_OBJECT(queries, "status", statuses);

	cJSON *replies = JSON_NEW_OBJECT();
	for(enum reply_type reply = 0; reply <QUERY_REPLY_MAX; reply++)
		JSON_ADD_NUMBER_TO_OBJECT(replies, get_query_reply_str(reply), snapshot.reply[reply]);
	JSON_ADD_ITEM_TO_OBJECT(queries, "replies", replies);

	cJSON *clients = JSON_NEW_OBJECT();
	JSON_ADD_NUMBER_TO_OBJECT(clients, "active", activeclients);
	JSON_ADD_NUMBER_TO_OBJECT(clients, "total", snapshot.clients_total);

	cJSON *gravity = JSON_NEW_OBJECT();
	JSON_ADD_NUMBER_TO_OBJECT(gravity, "domains_being_blocked", snapshot.database.gravity);
	JSON_ADD_NUMBER_TO_OBJECT(gravity, "last_update", gravity_last_updated());

	cJSON *json = JSON_NEW_OBJECT();
	JSON_ADD_ITEM_TO_OBJECT(json, "queries", queries);
	JSON_ADD_ITEM_TO_OBJECT(json, "clients", clients);
	JSON_ADD_ITEM_TO_OBJECT(json, "gravity", gravity);
	JSON_SEND_OBJECT(json);
}

cJSON *get_top_domains(struct ftl_conn *api, const int count,
                       const bool blocked, const bool domains_only)
{
	// Exit before processing any data if requested via config setting
	if(config.misc.privacylevel.v.privacy_level >= PRIVACY_HIDE_DOMAINS)
	{
		log_web_debug(DEBUG_API, "Not returning top domains: Privacy level is set to %i",
		          config.misc.privacylevel.v.privacy_level);

		// Minimum structure is
		// {"top_domains":[]}
		if(domains_only)
			return cJSON_CreateArray();

		cJSON *json = cJSON_CreateObject();
		cJSON_AddItemToObject(json, "domains", cJSON_CreateArray());
		cJSON_AddNumberToObject(json, "total_queries", -1);
		cJSON_AddNumberToObject(json, "blocked_queries", -1);
		return json;
	}

	// Get domains which the user doesn't want to see
	regex_t *regex_domains = NULL;
	unsigned int N_regex_domains = 0;
	// NULL: this function returns a cJSON object and cannot carry an HTTP
	// status, so compile_filter_regex() logs a bad regex rather than
	// answering the request behind our back
	compile_filter_regex(api, &config.webserver.api.excludeDomains,
	                     &regex_domains, &N_regex_domains, NULL);

	// Lock shared memory
	lock_shm();

	// As on the long-term endpoint, count=0 requests only the totals.
	const unsigned int k = count > 0 ? (unsigned int)count : 0u;
	const unsigned int domains = k > 0 ? counters->domains : 0u;
	const unsigned int total_queries = get_query_count();
	const unsigned int blocked_count = get_blocked_count();

	// Heap-based top-K selection: allocate only for the top entries
	// rather than for all domains, reducing memory from O(N) to O(K).
	const unsigned int heap_cap = (k <= domains / 4) ? k * 4 : domains;
	struct top_entries *top_domains = heap_cap > 0 ? calloc(heap_cap, sizeof(struct top_entries)) : NULL;
	if(heap_cap > 0 && top_domains == NULL)
	{
		log_err("Memory allocation failed in %s()", __FUNCTION__);
		unlock_shm();
		free_filter_regex(regex_domains, N_regex_domains);
		return NULL;
	}

	// Matching the exclude filters can take long and would delay DNS replies if
	// done under the lock. When filtering, only collect the candidates and a
	// copy of their strings here and do everything else after unlocking
	const bool filtering = N_regex_domains > 0 && heap_cap > 0;
	struct top_candidate *candidates = NULL;
	char *string_copy = NULL;
	unsigned int num_candidates = 0;
	if(filtering)
	{
		candidates = calloc(domains, sizeof(*candidates));
		string_copy = copy_string_pool();
		if(candidates == NULL || string_copy == NULL)
		{
			log_err("Memory allocation failed in %s()", __FUNCTION__);
			unlock_shm();
			// FTL's free() warns about NULL pointers
			if(candidates != NULL)
				free(candidates);
			if(string_copy != NULL)
				free(string_copy);
			free(top_domains);
			free_filter_regex(regex_domains, N_regex_domains);
			return NULL;
		}
	}

	unsigned int heap_size = 0;
	bool heap_ready = false;
	for(unsigned int domainID = 0; domainID < domains; domainID++)
	{
		// Get domain pointer
		const domainsData *domain = getDomain(domainID, true);
		if(domain == NULL)
			continue;

		// Skip recycled domains
		if(domain->domainpos == 0)
		{
			log_debug(DEBUG_API, "Skipping domain %u because it is recycled", domainID);
			continue;
		}

		const char *domain_name = getstr(domain->domainpos);

		// Hidden domain, probably due to privacy level. Skip this in the top lists
		if(strcmp(domain_name, HIDDEN_DOMAIN) == 0)
			continue;

		// Use either blocked or total count based on request string
		const int entry_count = blocked ? domain->blockedcount : domain->count - domain->blockedcount;

		// Skip zero-count entries early
		if(entry_count < 1)
			continue;

		// An entry too small for the full heap needs no filtering
		if(heap_ready && entry_count <= top_domains[0].count)
			continue;

		if(filtering)
		{
			candidates[num_candidates].count = entry_count;
			candidates[num_candidates].namepos = domain->domainpos;
			num_candidates++;
			continue;
		}

		const struct top_entries entry = { .count = entry_count, .namepos = domain->domainpos };
		heap_add(top_domains, &heap_size, heap_cap, &heap_ready, &entry);
	}

	// Positions are only valid until the string pool is compacted. Read them
	// from the copy when filtering, otherwise the lock stays held to the end
	const char *strings = filtering ? string_copy : getstr(0);
	if(filtering)
		unlock_shm();

	for(unsigned int i = 0; i < num_candidates; i++)
	{
		// An entry too small for the full heap needs no filtering
		if(heap_ready && candidates[i].count <= top_domains[0].count)
			continue;

		// Skip domains the user does not want to see. We filter here,
		// before the heap, so excluded domains cannot occupy heap capacity
		// and evict genuine top entries (see issue #2946)
		if(matches_filter(regex_domains, N_regex_domains, strings + candidates[i].namepos))
			continue;

		const struct top_entries entry = { .count = candidates[i].count, .namepos = candidates[i].namepos };
		heap_add(top_domains, &heap_size, heap_cap, &heap_ready, &entry);
	}

	// Sort the small heap array descending
	if(heap_size > 1)
		qsort(top_domains, heap_size, sizeof(*top_domains), cmpdesc_te);

	int n = 0;
	cJSON *jtop_domains = cJSON_CreateArray();

	for(unsigned int i = 0; i < heap_size; i++)
	{
		const char *domain = strings + top_domains[i].namepos;

		if(top_domains[i].count < 1)
			continue;

		if(domains_only)
		{
			cJSON_AddStringToArray(jtop_domains, domain);
		}
		else
		{
			cJSON *domain_item = cJSON_CreateObject();
			cJSON_AddStringToObject(domain_item, "domain", domain);
			cJSON_AddNumberToObject(domain_item, "count", top_domains[i].count);
			cJSON_AddItemToArray(jtop_domains, domain_item);
		}

		// Only count entries that are actually sent and return when we have send enough data
		if(++n >= count)
			break;
	}

	// Unlock shared memory, this has already happened when filtering
	if(filtering)
	{
		free(candidates);
		free(string_copy);
	}
	else
		unlock_shm();

	// Free temporary array
	if(top_domains != NULL)
		free(top_domains);

	// Free regexes
	free_filter_regex(regex_domains, N_regex_domains);

	if(domains_only)
	{
		// Return the array of domains only
		return jtop_domains;
	}

	// else: Build and return full object
	cJSON *json = cJSON_CreateObject();
	cJSON_AddItemToObject(json, "domains", jtop_domains);
	cJSON_AddNumberToObject(json, "total_queries", total_queries);
	cJSON_AddNumberToObject(json, "blocked_queries", blocked_count);
	return json;
}

int api_stats_top_domains(struct ftl_conn *api)
{
	bool blocked = false; // Can be overwritten by query string
	int count = 10;
	// /api/stats/top_domains?blocked=true
	if(api->request->query_string != NULL)
	{
		// Should blocked domains be shown?
		get_bool_var(api->request->query_string, "blocked", &blocked);

		// Does the user request a non-default number of replies?
		get_int_var(api->request->query_string, "count", &count);
	}

	cJSON *json = get_top_domains(api, count, blocked, false);
	JSON_SEND_OBJECT(json);
}

cJSON *get_top_clients(struct ftl_conn *api, const int count,
                       const bool blocked, const bool clients_only,
                       const bool names_only, const bool ip_if_no_name)
{
	// Exit before processing any data if requested via config setting
	if(config.misc.privacylevel.v.privacy_level >= PRIVACY_HIDE_DOMAINS_CLIENTS)
	{
		log_web_debug(DEBUG_API, "Not returning top clients: Privacy level is set to %i",
		          config.misc.privacylevel.v.privacy_level);

		// Minimum structure is
		// {"top_clients":[]}
		if(clients_only)
			return cJSON_CreateArray();

		cJSON *json = cJSON_CreateObject();
		cJSON_AddItemToObject(json, "clients", cJSON_CreateArray());
		cJSON_AddNumberToObject(json, "total_queries", -1);
		cJSON_AddNumberToObject(json, "blocked_queries", -1);
		return json;
	}

	// Get clients which the user doesn't want to see
	regex_t *regex_clients = NULL;
	unsigned int N_regex_clients = 0;
	// NULL for the same reason as in get_top_domains() above
	compile_filter_regex(api, &config.webserver.api.excludeClients,
	                     &regex_clients, &N_regex_clients, NULL);

	// Lock shared memory
	lock_shm();

	const bool require_name = clients_only && names_only && !ip_if_no_name;
	// As on the long-term endpoint, count=0 requests only the totals.
	const unsigned int k = count > 0 ? (unsigned int)count : 0u;
	const unsigned int clients = k > 0 ? counters->clients : 0u;
	const int total_queries = get_query_count();
	const int blocked_count = get_blocked_count();

	// Heap-based top-K selection: allocate only for the top entries
	// rather than for all clients, reducing memory from O(N) to O(K).
	const unsigned int heap_cap = (k <= clients / 4) ? k * 4 : clients;
	struct top_entries *top_clients = heap_cap > 0 ? calloc(heap_cap, sizeof(struct top_entries)) : NULL;
	if(heap_cap > 0 && top_clients == NULL)
	{
		log_err("Memory allocation failed in %s()", __FUNCTION__);
		unlock_shm();
		free_filter_regex(regex_clients, N_regex_clients);
		return 0;
	}

	// Matching the exclude filters can take long and would delay DNS replies if
	// done under the lock. When filtering, only collect the candidates and a
	// copy of their strings here and do everything else after unlocking
	const bool filtering = N_regex_clients > 0 && heap_cap > 0;
	struct top_candidate *candidates = NULL;
	char *string_copy = NULL;
	unsigned int num_candidates = 0;
	if(filtering)
	{
		candidates = calloc(clients, sizeof(*candidates));
		string_copy = copy_string_pool();
		if(candidates == NULL || string_copy == NULL)
		{
			log_err("Memory allocation failed in %s()", __FUNCTION__);
			unlock_shm();
			// FTL's free() warns about NULL pointers
			if(candidates != NULL)
				free(candidates);
			if(string_copy != NULL)
				free(string_copy);
			free(top_clients);
			free_filter_regex(regex_clients, N_regex_clients);
			return 0;
		}
	}

	unsigned int heap_size = 0;
	bool heap_ready = false;
	for(unsigned int clientID = 0; clientID < clients; clientID++)
	{
		// Get client pointer
		const clientsData *client = getClient(clientID, true);

		// Skip invalid clients and also those managed by alias clients
		if(client == NULL || (!client->flags.aliasclient && client->aliasclient_id >= 0))
		{
			log_web_debug(DEBUG_API, "Skipping client %u because %s", clientID,
			          client == NULL ? "it is invalid" : "it is an alias client");
			continue;
		}

		// Skip recycled clients
		if(client->ippos == 0)
		{
			log_web_debug(DEBUG_API, "Skipping client %u because it is recycled", clientID);
			continue;
		}

		const char *client_ip = getstr(client->ippos);
		// Hidden client, probably due to privacy level. Skip this in the top lists
		if(strcmp(client_ip, HIDDEN_CLIENT) == 0)
		{
			log_web_debug(DEBUG_API, "Skipping client %u because it is hidden", clientID);
			continue;
		}

		// Use either blocked or total count based on request string
		const int entry_count = blocked ? client->blockedcount : client->count;

		// Skip zero-count entries early
		if(entry_count < 1)
			continue;

		// An entry too small for the full heap needs no filtering
		if(heap_ready && entry_count <= top_clients[0].count)
			continue;

		// Unnamed clients cannot supply name suggestions. They still
		// qualify for IP suggestions, PADD and the dashboard.
		const char *client_name = getstr(client->namepos);
		if(require_name && client_name[0] == '\0')
			continue;

		if(filtering)
		{
			candidates[num_candidates].id = clientID;
			candidates[num_candidates].count = entry_count;
			candidates[num_candidates].ippos = client->ippos;
			candidates[num_candidates].namepos = client->namepos;
			num_candidates++;
			continue;
		}

		const struct top_entries entry = { .count = entry_count, .ippos = client->ippos, .namepos = client->namepos };
		heap_add(top_clients, &heap_size, heap_cap, &heap_ready, &entry);
	}

	// As in get_top_domains()
	const char *strings = filtering ? string_copy : getstr(0);
	if(filtering)
		unlock_shm();

	for(unsigned int i = 0; i < num_candidates; i++)
	{
		// An entry too small for the full heap needs no filtering
		if(heap_ready && candidates[i].count <= top_clients[0].count)
			continue;

		// Skip clients the user does not want to see. We filter here,
		// before the heap, so excluded clients cannot occupy heap capacity
		// and evict genuine top entries (see issue #2946)
		if(matches_filter(regex_clients, N_regex_clients, strings + candidates[i].ippos) ||
		   matches_filter(regex_clients, N_regex_clients, strings + candidates[i].namepos))
		{
			log_debug(DEBUG_API, "Skipping client %u because it matches a filter", candidates[i].id);
			continue;
		}

		const struct top_entries entry = { .count = candidates[i].count, .ippos = candidates[i].ippos,
		                                   .namepos = candidates[i].namepos };
		heap_add(top_clients, &heap_size, heap_cap, &heap_ready, &entry);
	}

	log_web_debug(DEBUG_API, "Found %u clients (heap selected from %u)", heap_size, clients);

	// Sort the small heap array descending
	if(heap_size > 1)
		qsort(top_clients, heap_size, sizeof(*top_clients), cmpdesc_te);

	int n = 0;
	cJSON *jtop_clients = JSON_NEW_ARRAY();

	for(unsigned int i = 0; i < heap_size; i++)
	{
		const char *client_ip = strings + top_clients[i].ippos;
		const char *client_name = strings + top_clients[i].namepos;

		if(top_clients[i].count < 1)
		{
			log_web_debug(DEBUG_API, "Skipping client %s because it has no queries", client_ip);
			continue;
		}

		if(clients_only)
		{
			if(ip_if_no_name)
			{
				if(strlen(client_name) > 0)
					cJSON_AddStringToArray(jtop_clients, client_name);
				else
					cJSON_AddStringToArray(jtop_clients, client_ip);
			}
			else if(names_only)
				cJSON_AddStringToArray(jtop_clients, client_name);
			else
				cJSON_AddStringToArray(jtop_clients, client_ip);
		}
		else
		{
			cJSON *client_item = cJSON_CreateObject();
			cJSON_AddStringToObject(client_item, "name", client_name);
			cJSON_AddStringToObject(client_item, "ip", client_ip);
			cJSON_AddNumberToObject(client_item, "count", top_clients[i].count);
			cJSON_AddItemToArray(jtop_clients, client_item);
		}

		if(++n == count)
			break;
	}

	// Unlock shared memory, this has already happened when filtering
	if(filtering)
	{
		free(candidates);
		free(string_copy);
	}
	else
		unlock_shm();

	// Free temporary array
	if(top_clients != NULL)
		free(top_clients);

	// Free regexes
	free_filter_regex(regex_clients, N_regex_clients);

	if(clients_only)
	{
		// Return the array of clients only
		return jtop_clients;
	}

	// else: Build and return full object
	cJSON *json = cJSON_CreateObject();
	cJSON_AddItemToObject(json, "clients", jtop_clients);
	cJSON_AddNumberToObject(json, "total_queries", total_queries);
	cJSON_AddNumberToObject(json, "blocked_queries", blocked_count);
	return json;
}

int api_stats_top_clients(struct ftl_conn *api)
{
	bool blocked = false; // Can be overwritten by query string
	int count = 10;
	// /api/stats/top_clients?blocked=true
	if(api->request->query_string != NULL)
	{
		// Should blocked clients be shown?
		get_bool_var(api->request->query_string, "blocked", &blocked);

		// Does the user request a non-default number of replies?
		get_int_var(api->request->query_string, "count", &count);
	}

	cJSON *json = get_top_clients(api, count, blocked, false, false, false);
	JSON_SEND_OBJECT(json);
}

cJSON *get_top_upstreams(struct ftl_conn *api, const bool upstreams_only)
{
	// Totals, the upstream set and their counts must describe the
	// same snapshot, including queries added while waiting for the lock.
	lock_shm();

	const int upstreams = counters->upstreams;
	const int forwarded_count = get_forwarded_count();
	const int total_queries = get_query_count();
	struct top_entries *top_upstreams = calloc(upstreams, sizeof(struct top_entries));
	if(top_upstreams == NULL)
	{
		unlock_shm();
		log_err("Memory allocation failed in api_stats_upstreams()");
		return NULL;
	}

	unsigned int added_upstreams = 0;
	for(int upstreamID = 0; upstreamID < upstreams; upstreamID++)
	{
		// Get upstream pointer
		const upstreamsData *upstream = getUpstream(upstreamID, true);
		if(upstream == NULL)
			continue;

		top_upstreams[added_upstreams].count = upstream->count;
		top_upstreams[added_upstreams].ippos = upstream->ippos;
		top_upstreams[added_upstreams].namepos = upstream->namepos;
		top_upstreams[added_upstreams].port = upstream->port;
		top_upstreams[added_upstreams].responses = upstream->responses;
		top_upstreams[added_upstreams].rtime = upstream->rtime;
		top_upstreams[added_upstreams].rtuncertainty = upstream->rtuncertainty;

		added_upstreams++;
	}

	// Sort temporary array in descending order. The lock stays held, the
	// string positions in it are only valid until the string pool is compacted
	qsort(top_upstreams, added_upstreams, sizeof(*top_upstreams), cmpdesc_te);

	// Loop over available forward destinations
	cJSON *jtop_upstreams = JSON_NEW_ARRAY();

	for(int i = -2; i < (int)added_upstreams; i++)
	{
		int count = 0;
		const char* ip, *name;
		int port = -1; // Need signed data type here as -1 means: no port applicable
		double responsetime = 0.0, uncertainty = 0.0;

		if(i == -2)
		{
			// Blocked queries (local lists)
			ip = "blocklist";
			name = ip;
			count = get_blocked_count();
		}
		else if(i == -1)
		{
			// Local cache
			ip = "cache";
			name = ip;
			count = get_cached_count();
		}
		else
		{
			// Regular upstream destination
			ip = getstr(top_upstreams[i].ippos);
			name = getstr(top_upstreams[i].namepos);
			port = top_upstreams[i].port;
			count = top_upstreams[i].count;

			// Compute average response time and uncertainty (unit: seconds)
			if(top_upstreams[i].responses > 0)
			{
				// Simple average of the response times
				responsetime = top_upstreams[i].rtime / top_upstreams[i].responses;
			}
			if(top_upstreams[i].responses > 1)
			{
				// The actual value will be somewhere in a neighborhood around the mean value.
				// This neighborhood of values is the uncertainty in the mean.
				uncertainty = sqrt(top_upstreams[i].rtuncertainty / top_upstreams[i].responses / (top_upstreams[i].responses-1));
			}
		}

		// Send data:
		// - always if i < 0 (special upstreams: blocklist and cache)
		// - only if there are any queries for all others (i > 0)
		if(count < 1 && i >= 0)
			continue;

		if(upstreams_only)
		{
			// Build a string in the format <ip>#<port> (<name if available>)
			if(port < 0)
			{
				// No port available, just use name
				// This is the case for special upstreams like
				// blocklist and cache
				cJSON_AddStringToArray(jtop_upstreams, name);
			}
			else if(name == NULL || strlen(name) == 0)
			{
				// Encrypted upstreams use the configured URI instead of
				// a bare IP. Keep the whole URI and the final #port.
				char ip_port[FORWARD_UPSTREAM_MAX + 6];
				snprintf(ip_port, sizeof(ip_port), "%s#%d", ip, port);
				cJSON_AddStringToArray(jtop_upstreams, ip_port);
			}
			else
			{
				// Use IP, port and name
				char ip_port_name[INET6_ADDRSTRLEN + 6 + 256]; // Enough space for IPv6 address, port and name
				snprintf(ip_port_name, sizeof(ip_port_name), "%s#%d (%s)", ip, port, name);
				cJSON_AddStringToArray(jtop_upstreams, ip_port_name);
			}
		}
		else
		{
			cJSON *upstream = JSON_NEW_OBJECT();
			cJSON_AddStringToObject(upstream, "ip", ip);
			cJSON_AddStringToObject(upstream, "name", name);
			cJSON_AddNumberToObject(upstream, "port", port);
			cJSON_AddNumberToObject(upstream, "count", count);
			cJSON *statistics = JSON_NEW_OBJECT();
			cJSON_AddNumberToObject(statistics, "response", responsetime);
			cJSON_AddNumberToObject(statistics, "variance", uncertainty);
			cJSON_AddItemToObject(upstream, "statistics", statistics);
			cJSON_AddItemToArray(jtop_upstreams, upstream);
		}
	}

	// Unlock shared memory
	unlock_shm();

	// Free temporary array
	free(top_upstreams);

	if(upstreams_only)
	{
		// Return the array of upstreams only
		return jtop_upstreams;
	}

	// else: Build and return full object
	cJSON *json = cJSON_CreateObject();
	cJSON_AddItemToObject(json, "upstreams", jtop_upstreams);
	cJSON_AddNumberToObject(json, "total_queries", total_queries);
	cJSON_AddNumberToObject(json, "forwarded_queries", forwarded_count);

	return json;
}

int api_stats_upstreams(struct ftl_conn *api)
{
	cJSON *json = get_top_upstreams(api, false);
	JSON_SEND_OBJECT(json);
}

int api_stats_query_types(struct ftl_conn *api)
{
	// Lock shared memory
	lock_shm();

	cJSON *types = JSON_NEW_OBJECT();
	int ret = get_query_types_obj(api, types, counters->querytype);
	if(ret != 0)
	{
		unlock_shm();
		return ret;
	}

	// Unlock shared memory
	unlock_shm();

	cJSON *json = JSON_NEW_OBJECT();
	JSON_ADD_ITEM_TO_OBJECT(json, "types", types);

	// Send response
	JSON_SEND_OBJECT(json);
}

int api_stats_recentblocked(struct ftl_conn *api)
{
	// Exit before processing any data if requested via config setting
	if(config.misc.privacylevel.v.privacy_level >= PRIVACY_HIDE_DOMAINS)
	{
		// Minimum structure is
		// {"blocked":[]}
		cJSON *json = JSON_NEW_OBJECT();
		cJSON *blocked = JSON_NEW_ARRAY();
		JSON_ADD_ITEM_TO_OBJECT(json, "blocked", blocked);
		JSON_SEND_OBJECT(json);
	}

	unsigned int count = 1;
	if(api->request->query_string != NULL)
	{
		// Does the user request a non-default number of replies?
		get_uint_var(api->request->query_string, "count", &count);
	}

	// Lock shared memory
	lock_shm();

	// Find most recently blocked query
	unsigned int found = 0;
	cJSON *blocked = JSON_NEW_ARRAY();
	for(int queryID = counters->queries - 1; queryID >= 0 && found < count; queryID--)
	{
		const queriesData *query = getQuery(queryID, true);
		if(query == NULL)
			continue;

		if(query->flags.blocked)
		{
			// Ask subroutine for domain. It may return "hidden" depending on
			// the privacy settings at the time the query was made
			const char *domain = getDomainString(query);
			if(domain == NULL)
				continue;

			// Must COPY, not reference: the SHM strings buffer can
			// be relocated by mremap(MREMAP_MAYMOVE) in another
			// thread after we release the lock below, which would
			// leave a dangling pointer if we used
			// JSON_REF_STR_IN_ARRAY here (see #2786)
			// The JSON_* macros cannot be used while we hold the
			// lock, as their early return would leave it taken for
			// good
			cJSON *item = cJSON_CreateString(domain);
			if(item == NULL)
			{
				log_err("api_stats_recentblocked(): Failed to allocate JSON string");
				cJSON_Delete(blocked);
				unlock_shm();
				send_http_internal_error(api);
				return 500;
			}
			cJSON_AddItemToArray(blocked, item);

			// Only count when added successfully
			found++;
		}
	}

	// Unlock shared memory
	unlock_shm();

	cJSON *json = JSON_NEW_OBJECT();
	JSON_ADD_ITEM_TO_OBJECT(json, "blocked", blocked);
	JSON_SEND_OBJECT(json);
}
