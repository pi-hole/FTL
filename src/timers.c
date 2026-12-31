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
		if(rule->scope == scope && rule->id == id && rule->domain_id == domain_id)
			return rule;
	}
	return NULL;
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
		if(rule->scope == BLOCKING_ADDRESS && rule->id == (int32_t)clientID &&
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
	*rule = blocking_rules->overrides[--blocking_rules->count];
}

// Unordered, densely packed table. Replacing a timer works even at capacity.
bool set_blocking_override(const enum blocking_scope scope, const int32_t id, const int32_t domain_id,
                           const int64_t added, const enum blocking_status status, const double delay)
{
	blocking_override *rule = find_override(scope, id, domain_id);
	if(status == BLOCKING_UNKNOWN)
	{
		if(rule != NULL)
			remove_override(rule);
	}
	else
	{
		if(rule == NULL)
		{
			// Keep a slot for the global timer, it has to work at any time
			const unsigned int reserve = scope != BLOCKING_GLOBAL && find_override(BLOCKING_GLOBAL, 0, -1) == NULL ? 1 : 0;
			if(blocking_rules->count + reserve >= ArraySize(blocking_rules->overrides))
				return false;
			if(domain_id >= 0)
			{
				domainsData *domain = getDomain(domain_id, true);
				if(domain == NULL)
					return false;
				domain->allowances++;
			}
			rule = &blocking_rules->overrides[blocking_rules->count++];
		}
		*rule = (blocking_override){ .scope = scope, .id = id, .domain_id = domain_id, .added = added,
		                            .enabled = status == BLOCKING_ENABLED,
		                            .expires = delay > 0 ? blocking_now() + delay : 0 };
	}
	// An allowed domain does not change what applies to the client
	if(domain_id < 0)
		refresh_blocking();
	return true;
}

// An imported gravity table may use the ID for another client or group
static bool target_is_gone(const blocking_override *rule)
{
	if(rule->scope != BLOCKING_CLIENT && rule->scope != BLOCKING_GROUP)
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
