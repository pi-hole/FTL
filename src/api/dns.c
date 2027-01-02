/* Pi-hole: A black hole for Internet advertisements
*  (c) 2019 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  API Implementation /api/dns
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */

#include "FTL.h"
#include "webserver/http-common.h"
#include "webserver/json_macros.h"
#include "api.h"
#include "config/config.h"
#include "database/gravity-db.h"
#include "daemon.h"
#include "timers.h"
#include <math.h>

// Report seconds remaining from a single snapshot. The monotonic clock's
// origin has no meaning to an API client.
static bool add_timer(cJSON *json, const double expires, const double now)
{
	return (expires > now ? cJSON_AddNumberToObject(json, "timer", expires - now)
	                      : cJSON_AddNullToObject(json, "timer")) != NULL;
}

// Add the host name of a client, null if there is none
static bool add_name(cJSON *json, const int clientID)
{
	const clientsData *client = clientID < 0 ? NULL : getClient(clientID, true);
	const char *name = client == NULL ? "" : getstr(client->namepos);
	return (*name != '\0' ? cJSON_AddStringToObject(json, "name", name)
	                      : cJSON_AddNullToObject(json, "name")) != NULL;
}

static bool add_allowance(cJSON *allowances, const blocking_override *rule, const double now)
{
	const clientsData *client = rule->waiting ? NULL : getClient(rule->id, true);
	const domainsData *domain = rule->waiting ? NULL : getDomain(rule->domain_id, true);
	cJSON *item = JSON_NEW_OBJECT();
	if((rule->waiting || (client != NULL && domain != NULL)) && item != NULL &&
	   cJSON_AddStringToObject(item, "client", getstr(rule->waiting ? rule->names.target : client->ippos)) &&
	   cJSON_AddStringToObject(item, "domain", getstr(rule->waiting ? rule->names.domain : domain->domainpos)) &&
	   add_timer(item, rule->expires, now) &&
	   add_name(item, rule->id) &&
	   cJSON_AddItemToArray(allowances, item))
		return true;

	JSON_DELETE(item);
	return false;
}

// Keep the top-level status global so existing consumers never mistake a
// pause for one device for a network-wide pause. Caller holds the SHM lock.
static cJSON *blocking_snapshot(void)
{
	const double now = blocking_now();
	expire_blocking_overrides(now, false);
	cJSON *json = JSON_NEW_OBJECT();
	if(json == NULL)
		return NULL;

	cJSON *overrides = cJSON_AddArrayToObject(json, "overrides");
	cJSON *allowances = cJSON_AddArrayToObject(json, "allowances");
	if(overrides == NULL || allowances == NULL)
		goto fail;

	double expires = 0;
	for(unsigned int i = 0; i < blocking_rules->count; i++)
	{
		const blocking_override *rule = &blocking_rules->overrides[i];
		if(rule->scope == BLOCKING_GLOBAL)
		{
			expires = rule->expires;
			continue;
		}

		if(rule->domain_id >= 0 || (rule->waiting && rule->names.domain != 0))
		{
			if(!add_allowance(allowances, rule, now))
				goto fail;
			continue;
		}

		char *label = NULL;
		int clientID = -1;
		if(rule->waiting)
			label = strdup(getstr(rule->names.target));
		else if(rule->scope == BLOCKING_ADDRESS)
		{
			clientID = rule->id;
			const clientsData *client = getClient(clientID, true);
			if(client != NULL)
				label = strdup(getstr(client->ippos));
		}
		else
		{
			// The global status has to stay available without the name
			const int id = gravityDB_blocking_target(rule->scope, NULL, rule->id, &label, NULL);
			if(id == -2)
				log_warn("Cannot read the name of a blocking override from the gravity database");
			if(id < 0)
			{
				if(label != NULL)
					free(label);
				continue;
			}
			if(rule->scope == BLOCKING_CLIENT)
				clientID = findClientID(label, false, false, 0);
		}

		if(label == NULL)
			goto fail;
		cJSON *item = JSON_NEW_OBJECT();
		const char *key = rule->scope == BLOCKING_GROUP ? "group" : "client";
		const bool ok = item != NULL && cJSON_AddStringToObject(item, key, label) &&
		                cJSON_AddBoolToObject(item, "blocking", rule->enabled) &&
		                add_timer(item, rule->expires, now) &&
		                (rule->scope == BLOCKING_GROUP || add_name(item, clientID)) &&
		                cJSON_AddItemToArray(overrides, item);
		free(label);
		if(!ok)
		{
			JSON_DELETE(item);
			goto fail;
		}
	}

	const char *status = get_blocking_status_str(get_blockingstatus());
	if(cJSON_AddStringToObject(json, "blocking", status) &&
	   add_timer(json, expires, now))
		return json;
fail:
	JSON_DELETE(json);
	return NULL;
}

// Bring an IP address into the form FTL stores it in. Returns false for
// anything else
static bool normalize_ip(const char *name, char ip[INET6_ADDRSTRLEN])
{
	unsigned char addr[sizeof(struct in6_addr)];
	const int family = strchr(name, ':') == NULL ? AF_INET : AF_INET6;
	return inet_pton(family, name, addr) == 1 && inet_ntop(family, addr, ip, INET6_ADDRSTRLEN) != NULL;
}

// A configured client is identified just as in /api/clients. For an
// unconfigured IP only use a client already seen by FTL, never create a
// client record as a side effect of a request or exempt its whole subnet.
static int resolve_target(enum blocking_scope *scope, const char *name, int64_t *added)
{
	int clientID = -1;
	if(*scope == BLOCKING_CLIENT || *scope == BLOCKING_ADDRESS)
	{
		char ip[INET6_ADDRSTRLEN];
		if(normalize_ip(name, ip))
			clientID = findClientID(ip, false, false, 0);
	}

	// A domain is allowed for one address, never for all hidden clients
	if(*scope == BLOCKING_ADDRESS)
	{
		const clientsData *client = clientID < 0 ? NULL : getClient(clientID, true);
		return client == NULL || strcmp(getstr(client->ippos), HIDDEN_CLIENT) == 0 ? -1 : clientID;
	}

	// An address may have been added to gravity while its timer was running.
	if(clientID < 0 || !has_address_override(clientID, false))
	{
		const int id = gravityDB_blocking_target(*scope, name, 0, NULL, added);
		if(id != -1 || clientID < 0)
			return id;
	}
	*scope = BLOCKING_ADDRESS;
	return clientID;
}

static int set_blocking(struct ftl_conn *api)
{
	if(dnsmasq_failed)
		return send_json_error(api, 500, "dns_failure", "DNS resolver is not running", NULL);

	const int ret = check_json_payload(api);
	if(ret != 0)
		return ret;

	const cJSON *body = api->payload.json;
	const cJSON *client = cJSON_GetObjectItemCaseSensitive(body, "client");
	const cJSON *group = cJSON_GetObjectItemCaseSensitive(body, "group");
	const cJSON *domain = cJSON_GetObjectItemCaseSensitive(body, "domain");
	const cJSON *target = client != NULL ? client : group;
	const cJSON *state = cJSON_GetObjectItemCaseSensitive(body, "blocking");
	const cJSON *duration = cJSON_GetObjectItemCaseSensitive(body, "timer");

	// The session ID may be part of the payload, too
	const bool has_sid = cJSON_GetObjectItemCaseSensitive(body, "sid") != NULL;
	const int known = (state != NULL) + (target != NULL) + (domain != NULL) + (duration != NULL) + has_sid;

	// Never silently apply a misspelled or ambiguous target globally.
	if((client != NULL && group != NULL) ||
	   (target != NULL && (!cJSON_IsString(target) || target->valuestring[0] == '\0')) ||
	   cJSON_GetArraySize(body) != known)
		return send_json_error(api, 400, "body_error", "Invalid request: expected at most one client or group", NULL);

	if(!cJSON_IsBool(state) && !cJSON_IsNull(state))
		return send_json_error(api, 400, "body_error", "Expected a \"blocking\" boolean or null", NULL);

	if(duration != NULL && !cJSON_IsNull(duration) &&
	   (!cJSON_IsNumber(duration) || !isfinite(duration->valuedouble) ||
	    duration->valuedouble < 0 || cJSON_IsNull(state)))
		return send_json_error(api, 400, "body_error", "Invalid request: invalid timer", NULL);

	const double delay = cJSON_IsNumber(duration) ? duration->valuedouble : 0;
	char name[MAXDOMAINLEN] = "";
	if(domain != NULL)
	{
		if(client == NULL || !cJSON_IsString(domain) || cJSON_IsTrue(state) ||
		   (cJSON_IsFalse(state) && delay <= 0))
			return send_json_error(api, 400, "body_error", "Invalid request: a domain can only be allowed for a client and with a timer", NULL);

		// Queries are stored in lower case and without the trailing dot
		size_t len = strlen(domain->valuestring);
		if(len > 0 && domain->valuestring[len - 1] == '.')
			len--;
		if(len == 0 || len >= sizeof(name))
			return send_json_error(api, 400, "body_error", "Invalid request: invalid domain", NULL);
		strcpy_tolower(name, domain->valuestring, len + 1);
	}

	if(target == NULL && !cJSON_IsNull(state))
	{
		set_blockingstatus(cJSON_IsTrue(state), delay);
		log_web_debug(DEBUG_API, "%sd Pi-hole for %f seconds (0 = permanently)", cJSON_IsTrue(state) ? "Enable" : "Disable", delay);
		return 0;
	}

	enum blocking_scope scope = domain != NULL ? BLOCKING_ADDRESS :
	                            client != NULL ? BLOCKING_CLIENT :
	                            group != NULL ? BLOCKING_GROUP : BLOCKING_GLOBAL;
	const enum blocking_status status = cJSON_IsNull(state) ? BLOCKING_UNKNOWN :
	                                    cJSON_IsTrue(state) ? BLOCKING_ENABLED : BLOCKING_DISABLED;
	lock_shm();
	expire_blocking_overrides(blocking_now(), false);

	// One taken from another cluster member may still wait for its target
	resolve_waiting_overrides(true);
	char ip[INET6_ADDRSTRLEN];
	if(target != NULL && blocking_rules->waiting > 0 &&
	   set_waiting_override(scope, client != NULL && normalize_ip(target->valuestring, ip) ? ip : target->valuestring,
	                        name, status, delay))
	{
		unlock_shm();
		return 0;
	}

	int64_t added = 0;
	const int id = target == NULL ? 0 : resolve_target(&scope, target->valuestring, &added);
	const bool local = target != NULL && blocking_target_is_local(scope, target->valuestring);
	const int domain_id = domain == NULL || strcmp(name, HIDDEN_DOMAIN) == 0 ? -1 : lookupDomainID(name);
	const bool unknown = domain != NULL && domain_id < 0;
	const bool ok = id >= 0 && !unknown && set_blocking_override(scope, id, domain_id, added, status, delay, local);
	unlock_shm();

	if(id == -1 || unknown)
		return send_json_error(api, 404, "not_found", "Not found: unknown blocking target", NULL);
	if(id < 0)
		return send_json_error(api, 500, "database_error", "Could not read blocking target", NULL);
	if(!ok)
		return send_json_error(api, 409, "override_limit", "Too many blocking overrides", NULL);
	return 0;
}

int api_dns_blocking(struct ftl_conn *api)
{
	if(api->method == HTTP_POST)
	{
		// A global change may write pihole.toml and install a config.
		// Always take the config lock before the SHM lock.
		lock_config();
		const int ret = set_blocking(api);
		unlock_config();
		if(ret != 0)
			return ret;
	}
	else if(api->method != HTTP_GET)
		return send_json_error(api, 405, "method_not_allowed", "Method not allowed", NULL);

	lock_shm();
	cJSON *json = blocking_snapshot();
	unlock_shm();
	if(json == NULL)
		return send_http_internal_error(api);
	JSON_SEND_OBJECT(json);
}
