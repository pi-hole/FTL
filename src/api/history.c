/* Pi-hole: A black hole for Internet advertisements
*  (c) 2021 Pi-hole, LLC (https://pi-hole.net)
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
#include "api.h"
#include "shmem.h"
#include "datastructure.h"
// overTime data
#include "overTime.h"
// config struct
#include "config/config.h"
// get_max_overtime_slot()
#include "gc.h"

int api_history(struct ftl_conn *api)
{
	lock_shm();

	cJSON *history = JSON_NEW_ARRAY();
	const unsigned int max_slot = get_max_overtime_slot();
	// Loop over all overTime slots and add them to the array. The JSON_*
	// macros cannot be used while we hold the lock, as their early return
	// would leave it taken for good
	for(unsigned int slot = 0; slot <= max_slot; slot++)
	{
		cJSON *item = JSON_NEW_OBJECT();
		if(cJSON_AddNumberToObject(item, "timestamp", overTime[slot].timestamp) == NULL ||
		   cJSON_AddNumberToObject(item, "total", overTime[slot].total) == NULL ||
		   cJSON_AddNumberToObject(item, "cached", overTime[slot].cached) == NULL ||
		   cJSON_AddNumberToObject(item, "blocked", overTime[slot].blocked) == NULL ||
		   cJSON_AddNumberToObject(item, "forwarded", overTime[slot].forwarded) == NULL)
		{
			log_err("api_history(): Failed to allocate JSON item");
			cJSON_Delete(item);
			cJSON_Delete(history);
			unlock_shm();
			send_http_internal_error(api);
			return 500;
		}
		JSON_ADD_ITEM_TO_ARRAY(history, item);
	}

	// Unlock already here to avoid keeping the lock during JSON generation
	// This is safe because we don't access any shared memory after this
	// point. All numbers in the JSON are copied
	unlock_shm();

	// Minimum structure is
	// {"history":[]}
	cJSON *json = JSON_NEW_OBJECT();
	JSON_ADD_ITEM_TO_OBJECT(json, "history", history);
	JSON_SEND_OBJECT(json);
}

// Copy the IP address and name of the first N clients, one after another, so
// that the exclude filters can be matched without holding the SHM lock
static bool copy_client_strings(const unsigned int N, char **strings)
{
	size_t len = 0;
	for(unsigned int clientID = 0; clientID < N; clientID++)
	{
		const clientsData *client = getClient(clientID, true);
		if(client != NULL)
			len += strlen(getstr(client->ippos)) + strlen(getstr(client->namepos));
		len += 2;
	}
	if(len == 0)
		return true;

	*strings = malloc(len);
	if(*strings == NULL)
		return false;

	char *p = *strings;
	for(unsigned int clientID = 0; clientID < N; clientID++)
	{
		const clientsData *client = getClient(clientID, true);
		const char *str[] = { client != NULL ? getstr(client->ippos) : "",
		                      client != NULL ? getstr(client->namepos) : "" };
		for(unsigned int j = 0; j < ArraySize(str); j++)
		{
			const size_t n = strlen(str[j]) + 1;
			memcpy(p, str[j], n);
			p += n;
		}
	}

	return true;
}

static unsigned int build_client_temparray(int *temparray, const int slot, const bool *excluded,
                                           const unsigned int N_excluded)
{
	// Clear temporary array
	memset(temparray, 0, 2 * counters->clients * sizeof(int));

	unsigned int num_clients = 0;
	for(unsigned int clientID = 0; clientID < counters->clients; clientID++)
	{
		// Get client pointer
		const clientsData *client = getClient(clientID, true);

		// Skip invalid (recycled) clients and those only hidden queries
		// have counted
		if(client == NULL || client->flags.hidden_only)
			continue;

		// Skip clients matching webserver.api.excludeClients, and those
		// that arrived after the filters were matched
		if(excluded != NULL && (clientID >= N_excluded || excluded[clientID]))
			continue;

		// If this client is managed by an alias-client, we substitute
		// -1 for the total count
		if(!client->flags.aliasclient && client->aliasclient_id > -1)
		{
			log_web_debug(DEBUG_API, "Skipping client (ID %u) contained in alias-client with ID %d",
			          clientID, client->aliasclient_id);
			continue;
		}
		else

		// Store clientID and number of queries in temporary array
		// If the slot is -1, we return the total number of queries.
		// Otherwise, we return the number of queries in the given time
		// slot
		temparray[2*num_clients + 0] = clientID;
		temparray[2*num_clients + 1] = slot < 0 ? client->count : client->overTime[slot];

		// Increase number of clients by one
		num_clients++;
	}

	return num_clients;
}

int api_history_clients(struct ftl_conn *api)
{
	// Exit before processing any data if requested via config setting
	if(config.misc.privacylevel.v.privacy_level >= PRIVACY_HIDE_DOMAINS_CLIENTS)
	{
		// Minimum structure is
		// {"history":[], "clients":{}}
		cJSON *json = JSON_NEW_OBJECT();
		cJSON *history = JSON_NEW_ARRAY();
		JSON_ADD_ITEM_TO_OBJECT(json, "history", history);
		cJSON *clients = JSON_NEW_OBJECT();
		JSON_ADD_ITEM_TO_OBJECT(json, "clients", clients);
		JSON_SEND_OBJECT(json);
	}

	unsigned int Nc = 0;
	const bool requested = get_uint_var(api->request->query_string, "N", &Nc);

	// Filter out the clients the user does not want to see, as Top Clients
	// does. A bad regex is logged and filters nothing, as in get_top_clients()
	regex_t *regex_clients = NULL;
	unsigned int N_regex_clients = 0;
	compile_filter_regex(api, &config.webserver.api.excludeClients,
	                     &regex_clients, &N_regex_clients, NULL);

	// Match the filters once, on copies of the client strings, as this must
	// not be done while holding the SHM lock
	char *strings = NULL;
	bool *excluded = NULL;
	unsigned int N_excluded = 0;
	bool okay = true;
	if(N_regex_clients > 0)
	{
		lock_shm();
		N_excluded = counters->clients;
		okay = copy_client_strings(N_excluded, &strings);
		unlock_shm();

		excluded = calloc(N_excluded, sizeof(bool));
		okay = okay && excluded != NULL;
		const char *p = strings;
		for(unsigned int clientID = 0; okay && clientID < N_excluded; clientID++)
		{
			const char *ip = p, *name = ip + strlen(ip) + 1;
			p = name + strlen(name) + 1;
			excluded[clientID] = matches_exclude_filter(regex_clients, N_regex_clients, ip) ||
			                     matches_exclude_filter(regex_clients, N_regex_clients, name);
		}
	}
	free_filter_regex(regex_clients, N_regex_clients);

	lock_shm();

	// Resolve the limit against the same snapshot used for ranking. New
	// clients may have arrived while waiting for the lock during import.
	if(!requested)
		Nc = config.webserver.api.maxClients.v.u16;
	if(Nc == 0)
		Nc = counters->clients;

	// Allocate memory for the temporary buffer for ranking our clients
	int *temparray = calloc(counters->clients, 2 * sizeof(int));
	if(temparray == NULL || !okay)
	{
		unlock_shm();
		if(temparray != NULL)
			free(temparray);
		if(excluded != NULL)
			free(excluded);
		if(strings != NULL)
			free(strings);
		return send_json_error(api, 500,
		                       "internal_error",
		                       "Failed to allocate memory for temporary array",
		                       NULL);
	}

	// Leave out clients whose address or name changed after the filters were
	// matched, as it is unknown whether they match now
	const char *p = strings;
	for(unsigned int clientID = 0; excluded != NULL && clientID < N_excluded && clientID < counters->clients; clientID++)
	{
		const char *ip = p, *name = ip + strlen(ip) + 1;
		p = name + strlen(name) + 1;
		const clientsData *client = getClient(clientID, true);
		if(client != NULL && (strcmp(ip, getstr(client->ippos)) != 0 || strcmp(name, getstr(client->namepos)) != 0))
			excluded[clientID] = true;
	}
	if(strings != NULL)
		free(strings);

	// Get MAX_CLIENTS clients with the highest number of queries
	// Skip clients included in others (in alias-clients)
	unsigned int num_clients = build_client_temparray(temparray, -1, excluded, N_excluded);

	if(config.webserver.api.client_history_global_max.v.b)
	{
		// Sort temporary array. Even when the array itself has <counters.clients>
		// elements, we only sort the first <clients> elements to avoid sorting
		// the whole array (the final elements are not used when clients have been
		// skipped above, e.g. alias-clients or recycled clients)
		qsort(temparray, num_clients, sizeof(int[2]), cmpdesc);
	}

	// Main return loop
	int others_total = 0;
	// Whether any client was actually folded into the "others" series. The
	// label below has to follow this and not a separate count, or a client
	// disappears into an unlabelled bucket
	bool folded_others = false;

	// The JSON_* macros cannot be used below while we hold the lock, as
	// their early return would leave it taken for good. Everything that
	// still has to be released is tracked in these pointers, so the cleanup
	// at the end of this function can run from any point
	cJSON *history = JSON_NEW_ARRAY();
	cJSON *clients = NULL, *item = NULL, *data = NULL;
	const unsigned int max_slot = get_max_overtime_slot();
	for(unsigned int slot = 0; slot <= max_slot; slot++)
	{
		item = JSON_NEW_OBJECT();
		if(cJSON_AddNumberToObject(item, "timestamp", overTime[slot].timestamp) == NULL)
			goto oom;

		// If we are not in global-max mode, we need to build the temporary
		// client array for each slot individually
		if(!config.webserver.api.client_history_global_max.v.b)
		{
			// Collect global client data
			num_clients = build_client_temparray(temparray, slot, excluded, N_excluded);

			// Sort temporary array. Even when the array itself has <counters.clients>
			// elements, we only sort the first <clients> elements to avoid sorting
			// the whole array (the final elements are not used when clients have been
			// skipped above, e.g. alias-clients or recycled clients)
			qsort(temparray, num_clients, sizeof(int[2]), cmpdesc);
		}

		// Loop over clients to generate output to be sent to the client
		int others = 0;
		data = JSON_NEW_OBJECT();
		for(unsigned int arrayID = 0; arrayID < num_clients; arrayID++)
		{

			// Get client pointer
			const int clientID = temparray[2*arrayID + 0];

			// All clientIDs will be valid because we only added
			// valid clients to the temparray
			const clientsData *client = getClient(clientID, true);

			// Skip further clients when we reached the maximum
			// number of clients to return They are summed together
			// under the special "other" client
			// -1 because of the special "other" client we add below
			// This is disabled when Nc is 0, which means we want to return
			// all clients
			// Fold only when there are more clients than fit. Folding
			// on arrayID alone also swallowed the lowest-ranked client
			// when every client fits, which is the normal case
			if(num_clients > Nc && arrayID >= Nc - 1)
			{
				others += client->overTime[slot];
				folded_others = true;
				continue;
			}

			// Add client to the array
			cJSON_AddNumberToObject(data, getstr(client->ippos), client->overTime[slot]);
		}
		// Add others as last element in the array
		others_total += others;
		if(cJSON_AddNumberToObject(data, "others", others) == NULL)
			goto oom;

		JSON_ADD_ITEM_TO_OBJECT(item, "data", data);
		data = NULL;
		JSON_ADD_ITEM_TO_ARRAY(history, item);
		item = NULL;
	}

	// Loop over clients to generate output to be sent to the client
	clients = JSON_NEW_OBJECT();
	for(unsigned int arrayID = 0; arrayID < num_clients; arrayID++)
	{
		// Get client pointer
		const int clientID = temparray[2*arrayID + 0];

		// All clientIDs will be valid because we only added
		// valid clients to the temparray
		const clientsData *client = getClient(clientID, true);

		// Break once we reached the maximum number of clients to return
		// -1 because of the special "other" client we add below
		// This is disabled when
		// - N is 0, which means we want to return all clients, or
		// - when we are NOT in global-max mode as we need to return all
		//   clients in that case
		if(config.webserver.api.client_history_global_max.v.b &&
		   num_clients > Nc && arrayID >= Nc - 1)
			break;

		// Get client name and IP address
		const char *client_ip = getstr(client->ippos);
		const char *client_name = client->namepos != 0 ? getstr(client->namepos) : NULL;

		// Create JSON object for this client
		item = JSON_NEW_OBJECT();
		// Must COPY, not reference: the SHM strings buffer can be
		// relocated by mremap(MREMAP_MAYMOVE) in another thread after
		// we release the lock below, which would leave a dangling
		// pointer if we referenced the string here (see #2786)
		cJSON *name = client_name != NULL ? cJSON_CreateString(client_name) : cJSON_CreateNull();
		if(name == NULL)
			goto oom;
		cJSON_AddItemToObject(item, "name", name);
		if(cJSON_AddNumberToObject(item, "total", client->count) == NULL)
			goto oom;
		JSON_ADD_ITEM_TO_OBJECT(clients, client_ip, item);
		item = NULL;
	}

	// Unlock here to avoid keeping the lock during JSON generation.
	// All shared memory strings used above are either copied into cJSON
	// (via JSON_COPY_STR_TO_OBJECT) or used as cJSON object keys (which
	// cJSON_AddItemToObject always duplicates), so no dangling pointers
	// can occur if the strings SHM segment is remapped by another thread.
	unlock_shm();

	// Add the "others" client exactly when the loop above folded something
	// into that series
	if(folded_others)
	{
		item = JSON_NEW_OBJECT();
		cJSON *name = cJSON_CreateStringReference("other clients");
		if(name == NULL)
			goto oom_unlocked;
		cJSON_AddItemToObject(item, "name", name);
		if(cJSON_AddNumberToObject(item, "total", others_total) == NULL)
			goto oom_unlocked;
		JSON_ADD_ITEM_TO_OBJECT(clients, "others", item);
		item = NULL;
	}

	// Free memory
	free(temparray);
	if(excluded != NULL)
		free(excluded);

	cJSON *json = JSON_NEW_OBJECT();
	JSON_ADD_ITEM_TO_OBJECT(json, "history", history);
	JSON_ADD_ITEM_TO_OBJECT(json, "clients", clients);
	JSON_SEND_OBJECT(json);

	// Common cleanup for the allocation failures above
oom:
	unlock_shm();
oom_unlocked:
	log_err("api_history_clients(): Failed to allocate JSON object");
	cJSON_Delete(data);
	cJSON_Delete(item);
	cJSON_Delete(history);
	cJSON_Delete(clients);
	free(temparray);
	if(excluded != NULL)
		free(excluded);
	send_http_internal_error(api);
	return 500;
}
