/* Pi-hole: A black hole for Internet advertisements
*  (c) 2017 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  Timing routines
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */

#include "FTL.h"
#include "timers.h"
#include "log.h"
// killed
#include "signals.h"
// Persistent blocking switch
#include "config/config.h"
#include "database/gravity-db.h"
// CLUSTER_MAX_CLOCK_OFFSET
#include "cluster/cluster.h"
// inet_pton()
#include <arpa/inet.h>
#include <math.h>

static struct timespec t0[NUMTIMERS];

void timer_start(const enum timers i)
{
	if(i >= NUMTIMERS)
	{
		log_crit("Timer %i not defined in timer_start().", i);
		exit(EXIT_FAILURE);
	}
	clock_gettime(CLOCK_MONOTONIC, &t0[i]);
}

static struct timespec diff(struct timespec start, struct timespec end)
{
	struct timespec diff;
	if(end.tv_nsec-start.tv_nsec < 0L)
	{
		diff.tv_sec = end.tv_sec - start.tv_sec - 1; // subtract one second here...
		diff.tv_nsec = end.tv_nsec - start.tv_nsec + 1000000000L; // ...we have to add it here
	}
	else
	{
		diff.tv_sec = end.tv_sec - start.tv_sec;
		diff.tv_nsec = end.tv_nsec - start.tv_nsec;
	}
	return diff;
}


/**
 * @brief Calculates the difference in seconds between two timespec values.
 *
 * @param start The starting timespec value.
 * @param end   The ending timespec value.
 * @return The time difference in seconds as a double.
 */
double __attribute__((const)) time_diff(struct timespec start, struct timespec end)
{
	struct timespec td = diff(start, end);
	return td.tv_sec + td.tv_nsec * 1e-9;
}

double timer_elapsed_msec(const enum timers i)
{
	if(i >= NUMTIMERS)
	{
		log_crit("Timer %i not defined in timer_elapsed_msec().", i);
		exit(EXIT_FAILURE);
	}
	struct timespec t1, td;
	clock_gettime(CLOCK_MONOTONIC, &t1);
	td = diff(t0[i], t1);
	return td.tv_sec * 1e3 + td.tv_nsec * 1e-6;
}

void sleepms(const int milliseconds)
{
	struct timeval tv;
	tv.tv_sec = milliseconds / 1000;
	tv.tv_usec = (milliseconds % 1000) * 1000;
	select(0, NULL, NULL, NULL, &tv);
}

// The caller holds the SHM lock for all override operations. Store absolute
// deadlines so a delayed timer thread never extends a pause by missing ticks.
double blocking_now(void)
{
	struct timespec now;
	clock_gettime(CLOCK_MONOTONIC, &now);
	return now.tv_sec + now.tv_nsec * 1e-9;
}

static blocking_override * __attribute__((pure)) find_override(const enum blocking_scope scope, const int32_t id, const int32_t domain_id)
{
	for(unsigned int i = 0; i < blocking_rules->count; i++)
	{
		blocking_override *rule = &blocking_rules->overrides[i];
		if(!rule->waiting && rule->scope == scope && rule->id == id && rule->domain_id == domain_id)
			return rule;
	}
	return NULL;
}

// When the shared overrides were last changed, here or on the member they were
// taken from. Zero after a start, so a running list is taken from the others
static double shared_changed = 0.0;
// How often that happened here. Read without the lock
static volatile unsigned int shared_generation = 0;

double blocking_changed(void)
{
	// A clock that was set back leaves a stamp from the future behind, which
	// no other member accepts
	const double now = double_time();
	if(shared_changed > now + CLUSTER_MAX_CLOCK_OFFSET)
		shared_changed = now;
	return shared_changed;
}

// Later than the list this one replaces, which may be from a member with a
// clock slightly ahead. JSON does not carry steps below a microsecond
static void stamp_shared_change(void)
{
	shared_changed = fmax(double_time(), blocking_changed() + 0.001);
	shared_generation++;
}

unsigned int blocking_generation(void)
{
	return shared_generation;
}

// A loopback client is a different machine on every cluster member
bool blocking_target_is_local(const enum blocking_scope scope, const char *name)
{
	if(scope != BLOCKING_CLIENT && scope != BLOCKING_ADDRESS)
		return false;
	if(strcasecmp(name, "localhost") == 0 || strcasecmp(name, ":lo") == 0)
		return true;

	// An address or a subnet in CIDR notation
	char ip[INET6_ADDRSTRLEN] = "";
	const char *slash = strchr(name, '/');
	const size_t len = slash != NULL ? (size_t)(slash - name) : strlen(name);
	if(len >= sizeof(ip))
		return false;
	memcpy(ip, name, len);
	const int bits = slash != NULL ? atoi(slash + 1) : 128;

	struct in_addr addr4;
	if(inet_pton(AF_INET, ip, &addr4) == 1)
		return bits >= 8 && (ntohl(addr4.s_addr) >> 24) == IN_LOOPBACKNET;

	struct in6_addr addr6;
	if(inet_pton(AF_INET6, ip, &addr6) != 1)
		return false;
	return (bits == 128 && IN6_IS_ADDR_LOOPBACK(&addr6)) ||
	       (bits >= 104 && IN6_IS_ADDR_V4MAPPED(&addr6) && addr6.s6_addr[12] == IN_LOOPBACKNET);
}

bool domain_allowed(const unsigned int clientID, const unsigned int domainID)
{
	return find_override(BLOCKING_ADDRESS, clientID, domainID) != NULL;
}

// Allowed domains need the client's slot, too, but say nothing about the
// other queries of this client
bool has_address_override(const unsigned int clientID, const bool include_domains)
{
	for(unsigned int i = 0; i < blocking_rules->count; i++)
	{
		const blocking_override *rule = &blocking_rules->overrides[i];
		if(!rule->waiting && rule->scope == BLOCKING_ADDRESS && rule->id == (int32_t)clientID &&
		   (include_domains || rule->domain_id < 0))
			return true;
	}
	return false;
}

// Evaluate only when the client's identity, groups or overrides change.
// An individual address wins over a configured client (e.g. a subnet).
// Among conflicting group overrides an explicit enable wins, independent
// of the order in which the overrides were created or expired.
void update_blocking_exemption(clientsData *client)
{
	client->flags.exempt = blocking_exempts(NULL);
	if(blocking_rules->master_disabled || blocking_rules->count == 0)
		return;

	const blocking_override *rule = find_override(BLOCKING_ADDRESS, client->id, -1);
	if(rule == NULL && client->gravity_id >= 0)
		rule = find_override(BLOCKING_CLIENT, client->gravity_id, -1);
	if(rule != NULL)
	{
		client->flags.exempt = !rule->enabled;
		return;
	}

	int count = 0;
	const int32_t *groups = getintarray(client->groupspos, &count);
	for(int i = 0; i < count; i++)
	{
		rule = find_override(BLOCKING_GROUP, groups[i], -1);
		if(rule == NULL)
			continue;

		client->flags.exempt = !rule->enabled;
		if(rule->enabled)
			break;
	}
}

void refresh_blocking(void)
{
	const bool before = blocking_exempts(NULL);
	const blocking_override *global = find_override(BLOCKING_GLOBAL, 0, -1);
	// A global timer masks the configured status in either direction
	blocking_rules->master_disabled = global == NULL && !config.dns.blocking.active.v.b;
	blocking_rules->global_exempt = global != NULL ? !global->enabled : blocking_rules->master_disabled;

	for(unsigned int i = 0; i < counters->clients; i++)
	{
		clientsData *client = getClient(i, true);
		if(client != NULL)
			update_blocking_exemption(client);
	}

	// Retain the global cache flush on re-enable. Scoped changes leave
	// other clients' caches alone, exempt queries never cache a verdict.
	if(before && !blocking_exempts(NULL))
		raise(SIGHUP);
	else if(!before && blocking_exempts(NULL))
		log_info("Blocking status is disabled");
}

static void remove_override(blocking_override *rule)
{
	domainsData *domain = rule->domain_id < 0 ? NULL : getDomain(rule->domain_id, true);
	if(domain != NULL)
		domain->allowances--;
	if(rule->waiting)
		blocking_rules->waiting--;
	*rule = blocking_rules->overrides[--blocking_rules->count];
}

// Returns an unused slot, NULL if there is none
static blocking_override *new_override(const enum blocking_scope scope)
{
	// Keep a slot for the global timer, it has to work at any time
	const unsigned int reserve = scope != BLOCKING_GLOBAL && find_override(BLOCKING_GLOBAL, 0, -1) == NULL ? 1 : 0;
	if(blocking_rules->count + reserve >= ArraySize(blocking_rules->overrides))
		return NULL;
	return &blocking_rules->overrides[blocking_rules->count++];
}

// Unordered, densely packed table. Replacing a timer works even at capacity.
static bool store_override(const enum blocking_scope scope, const int32_t id, const int32_t domain_id,
                           const int64_t added, const bool enabled, const double delay, const bool local)
{
	blocking_override *rule = find_override(scope, id, domain_id);
	if(rule == NULL)
	{
		domainsData *domain = domain_id < 0 ? NULL : getDomain(domain_id, true);
		if((domain_id >= 0 && domain == NULL) || (rule = new_override(scope)) == NULL)
			return false;
		if(domain != NULL)
			domain->allowances++;
	}
	*rule = (blocking_override){ .scope = scope, .id = id, .domain_id = domain_id, .added = added,
	                            .enabled = enabled, .local = local,
	                            .expires = delay > 0 ? blocking_now() + delay : 0 };
	return true;
}

bool set_blocking_override(const enum blocking_scope scope, const int32_t id, const int32_t domain_id,
                           const int64_t added, const enum blocking_status status, const double delay,
                           const bool local)
{
	if(status == BLOCKING_UNKNOWN)
	{
		blocking_override *rule = find_override(scope, id, domain_id);
		if(rule != NULL)
		{
			if(!rule->local)
				stamp_shared_change();
			remove_override(rule);
		}
	}
	else
	{
		if(!store_override(scope, id, domain_id, added, status == BLOCKING_ENABLED, delay, local))
			return false;
		if(!local)
			stamp_shared_change();
	}
	// An allowed domain does not change what applies to the client
	if(domain_id < 0)
		refresh_blocking();
	return true;
}

// Change or end an override that is waiting for its target, known by its names
// only. Returns false if there is none
bool set_waiting_override(const enum blocking_scope scope, const char *target, const char *domain,
                          const enum blocking_status status, const double delay)
{
	for(unsigned int i = 0; i < blocking_rules->count; i++)
	{
		blocking_override *rule = &blocking_rules->overrides[i];
		if(!rule->waiting || (rule->scope == BLOCKING_GROUP) != (scope == BLOCKING_GROUP) ||
		   strcmp(getstr(rule->names.domain), domain) != 0)
			continue;

		// Group names are case-sensitive, client identifiers are not
		const char *name = getstr(rule->names.target);
		if((scope == BLOCKING_GROUP ? strcmp(name, target) : strcasecmp(name, target)) != 0)
			continue;

		if(status == BLOCKING_UNKNOWN)
			remove_override(rule);
		else
		{
			rule->enabled = status == BLOCKING_ENABLED;
			rule->expires = delay > 0 ? blocking_now() + delay : 0;
		}
		stamp_shared_change();
		return true;
	}
	return false;
}

// Look up what an override is for. Returns false if FTL does not know it yet
static bool find_target(const enum blocking_scope scope, const char *target, const char *domain,
                        int32_t *id, int32_t *domain_id, int64_t *added)
{
	*id = scope == BLOCKING_ADDRESS ? findClientID(target, false, false, 0) :
	                                  gravityDB_blocking_target(scope, target, 0, NULL, added);
	*domain_id = *domain == '\0' ? -1 : lookupDomainID(domain);
	return *id >= 0 && (*domain == '\0' || *domain_id >= 0);
}

// Apply the overrides whose target is known by now. Only clients and domains
// seen in queries unless gravity is set, that needs no database access
void resolve_waiting_overrides(const bool gravity)
{
	if(blocking_rules->waiting == 0)
		return;

	bool refresh = false;
	for(unsigned int i = blocking_rules->count; i > 0; i--)
	{
		blocking_override *rule = &blocking_rules->overrides[i-1];
		if(!rule->waiting || (!gravity && rule->scope != BLOCKING_ADDRESS))
			continue;

		int32_t id = -1, domain_id = -1;
		int64_t added = 0;
		if(!find_target(rule->scope, getstr(rule->names.target), getstr(rule->names.domain),
		                &id, &domain_id, &added))
			continue;

		// Another override for the same target is newer than this one
		domainsData *domain = domain_id < 0 ? NULL : getDomain(domain_id, true);
		if(find_override(rule->scope, id, domain_id) != NULL || (domain_id >= 0 && domain == NULL))
		{
			remove_override(rule);
			continue;
		}

		if(domain != NULL)
			domain->allowances++;
		rule->waiting = false;
		rule->id = id;
		rule->domain_id = domain_id;
		rule->added = added;
		blocking_rules->waiting--;
		refresh |= domain_id < 0;
	}
	if(refresh)
		refresh_blocking();
}

static const char * const scope_names[] = {
	[BLOCKING_GLOBAL] = "global",
	[BLOCKING_GROUP] = "group",
	[BLOCKING_CLIENT] = "client",
	[BLOCKING_ADDRESS] = "address"
};

// IDs differ between the members, so this has names only. NULL on error
cJSON *shared_blocking_overrides(void)
{
	const double now = blocking_now();
	expire_blocking_overrides(now, false);
	cJSON *list = cJSON_CreateArray();
	for(unsigned int i = 0; list != NULL && i < blocking_rules->count; i++)
	{
		const blocking_override *rule = &blocking_rules->overrides[i];
		if(rule->local)
			continue;

		char *label = NULL;
		const char *target = "", *domain = "";
		if(rule->waiting)
		{
			target = getstr(rule->names.target);
			domain = getstr(rule->names.domain);
		}
		else if(rule->scope == BLOCKING_ADDRESS)
		{
			const clientsData *client = getClient(rule->id, true);
			const domainsData *allowed = rule->domain_id < 0 ? NULL : getDomain(rule->domain_id, true);
			if(client == NULL || (rule->domain_id >= 0 && allowed == NULL))
				goto fail;
			target = getstr(client->ippos);
			if(allowed != NULL)
				domain = getstr(allowed->domainpos);
		}
		else if(rule->scope != BLOCKING_GLOBAL)
		{
			// The next reload drops this override if its row is gone
			const int id = gravityDB_blocking_target(rule->scope, NULL, rule->id, &label, NULL);
			if(id == -1)
				continue;
			if(id < 0 || label == NULL)
			{
				if(label != NULL)
					free(label);
				goto fail;
			}
			target = label;
		}

		cJSON *item = cJSON_CreateObject();
		const bool ok = item != NULL &&
		                cJSON_AddStringToObject(item, "scope", scope_names[rule->scope]) != NULL &&
		                cJSON_AddStringToObject(item, "target", target) != NULL &&
		                cJSON_AddStringToObject(item, "domain", domain) != NULL &&
		                cJSON_AddBoolToObject(item, "blocking", rule->enabled) != NULL &&
		                cJSON_AddNumberToObject(item, "timer", rule->expires > 0 ? rule->expires - now : 0) != NULL &&
		                cJSON_AddItemToArray(list, item);
		if(label != NULL)
			free(label);
		if(!ok)
		{
			cJSON_Delete(item);
			goto fail;
		}
	}
	return list;
fail:
	cJSON_Delete(list);
	return NULL;
}

// Add one override of another member, by name if its target is not known here
static bool add_shared_override(const cJSON *item, bool *full)
{
	const cJSON *scope_item = cJSON_GetObjectItemCaseSensitive(item, "scope");
	const char *target = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(item, "target"));
	const char *domain = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(item, "domain"));
	const cJSON *blocking = cJSON_GetObjectItemCaseSensitive(item, "blocking");
	const cJSON *timer = cJSON_GetObjectItemCaseSensitive(item, "timer");
	if(!cJSON_IsString(scope_item) || target == NULL || domain == NULL || !cJSON_IsBool(blocking) ||
	   !cJSON_IsNumber(timer) || !isfinite(timer->valuedouble) || timer->valuedouble < 0)
		return false;

	unsigned int scope = 0;
	while(scope < ArraySize(scope_names) && strcmp(scope_names[scope], scope_item->valuestring) != 0)
		scope++;
	const bool enabled = cJSON_IsTrue(blocking);
	const double delay = timer->valuedouble;

	// Only the global status has no target, and it always has a timer. So has
	// an allowed domain, which is for a single address
	if(scope >= ArraySize(scope_names) || (scope == BLOCKING_GLOBAL) != (*target == '\0') ||
	   (scope == BLOCKING_GLOBAL && delay <= 0) || strlen(domain) >= MAXDOMAINLEN ||
	   (*domain != '\0' && (scope != BLOCKING_ADDRESS || enabled || delay <= 0)))
		return false;

	// That is a different machine there
	if(blocking_target_is_local(scope, target))
		return true;

	int32_t id = 0, domain_id = -1;
	int64_t added = 0;
	if(scope == BLOCKING_GLOBAL || find_target(scope, target, domain, &id, &domain_id, &added))
	{
		*full |= !store_override(scope, id, domain_id, added, enabled, delay, false);
		return true;
	}

	const size_t target_pos = addstr(target), domain_pos = addstr(domain);
	blocking_override *rule = target_pos == 0 || target_pos > UINT32_MAX || domain_pos > UINT32_MAX ||
	                          (*domain != '\0' && domain_pos == 0) ? NULL : new_override(scope);
	if(rule == NULL)
	{
		*full = true;
		return true;
	}
	*rule = (blocking_override){ .scope = scope, .id = -1, .domain_id = -1,
	                            .names = { .target = target_pos, .domain = domain_pos },
	                            .enabled = enabled, .waiting = true,
	                            .expires = delay > 0 ? blocking_now() + delay : 0 };
	blocking_rules->waiting++;
	return true;
}

// Replace the shared overrides by those of another member. Returns false if
// they are not newer than the ones here
bool take_shared_blocking_overrides(const cJSON *list, const double changed)
{
	if(!cJSON_IsArray(list) || changed <= blocking_changed())
		return false;

	for(unsigned int i = blocking_rules->count; i > 0; i--)
		if(!blocking_rules->overrides[i-1].local)
			remove_override(&blocking_rules->overrides[i-1]);

	bool full = false;
	unsigned int invalid = 0;
	const cJSON *item = NULL;
	cJSON_ArrayForEach(item, list)
		if(!add_shared_override(item, &full))
			invalid++;

	shared_changed = changed;
	refresh_blocking();

	if(full)
		log_warn("Too many blocking overrides, not all of the cluster apply here");
	if(invalid > 0)
		log_info("Ignored %u invalid blocking override%s of another cluster member", invalid, invalid == 1 ? "" : "s");
	return true;
}

// An imported gravity table may use the ID for another client or group
static bool target_is_gone(const blocking_override *rule)
{
	if(rule->waiting || (rule->scope != BLOCKING_CLIENT && rule->scope != BLOCKING_GROUP))
		return false;

	int64_t added = 0;
	const int id = gravityDB_blocking_target(rule->scope, NULL, rule->id, NULL, &added);
	return id == -1 || (id >= 0 && added != rule->added);
}

// Remove all elapsed timers in one pass. On gravity reload also discard
// overrides whose configured clients or groups no longer exist.
void expire_blocking_overrides(const double now, const bool reload)
{
	bool refresh = false;
	for(unsigned int i = blocking_rules->count; i > 0; i--)
	{
		blocking_override *rule = &blocking_rules->overrides[i-1];
		if((rule->expires > 0 && rule->expires <= now) ||
		   (reload && target_is_gone(rule)))
		{
			refresh |= rule->domain_id < 0;
			remove_override(rule);
		}
	}
	if(refresh)
		refresh_blocking();
}

void *timer(void *val)
{
	(void)val;
	prctl(PR_SET_NAME, thread_names[TIMER], 0, 0, 0);

	while(!killed)
	{
		lock_shm();
		if(blocking_rules->count > 0)
			expire_blocking_overrides(blocking_now(), false);
		unlock_shm();
		thread_sleepms(TIMER, 100);
	}

	log_info("Terminating timer thread");
	return NULL;
}
