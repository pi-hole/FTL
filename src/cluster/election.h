/* Pi-hole: A black hole for Internet advertisements
 * (c) 2026 Pi-hole, LLC (https://pi-hole.net)
 * Licensed under the EUPL, see LICENSE. */

#ifndef CLUSTER_ELECTION_H
#define CLUSTER_ELECTION_H

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

struct cluster_priority {
	uint16_t priority;
	bool supported, preempt, load_aware, avoid_gravity, gravity;
	bool overloaded, healthy, cooldown;
	// Negative means unavailable. PSI values are percentages of time stalled.
	double load, cpu, memory, io, dns_ms;
};

struct cluster_candidate {
	const char *id;
	const struct cluster_priority *policy;
	bool incumbent, confirmed;
};

struct cluster_pressure {
	bool overloaded;
	unsigned int samples;
	double since, last;
};

// Require both sustained contention and a slow local answer. A missing sample
// proves neither overload nor recovery. Never count time asleep as samples.
static inline void cluster_measure(struct cluster_pressure *state, struct cluster_priority *p,
                                   const double now, const unsigned int interval)
{
	const bool known = p->load >= 0 || p->cpu >= 0 || p->memory >= 0 || p->io >= 0;
	const bool busy = p->load >= 1.5 || p->cpu >= 25 || p->memory >= 10 || p->io >= 20;
	const bool quiet = p->load < 1.0 && p->cpu < 15 && p->memory < 5 && p->io < 10;
	const bool slow = busy && p->dns_ms >= 20;
	const bool fast = known && quiet && p->dns_ms >= 0 && p->dns_ms < 10;

	if(now - state->last > 3.0 * interval || now < state->last)
		state->samples = 0;
	state->last = now;
	if(state->overloaded ? fast : slow)
	{
		if(state->samples++ == 0)
			state->since = now;
		if(state->samples >= 3 && now - state->since >= (state->overloaded ? 300 : 60))
		{
			state->overloaded = !state->overloaded;
			state->samples = 0;
		}
	}
	else
		state->samples = 0;

	p->overloaded = state->overloaded;
	p->healthy = !p->overloaded && fast;
}

// Rank the same candidates for a vacancy and for a voluntary move. Otherwise
// the node that takes a vacated address might be the one that just released it.
static inline unsigned int cluster_elect(const struct cluster_candidate *nodes,
                                         const unsigned int count, const bool compatible,
                                         const bool preempt, const bool load_aware,
                                         const bool avoid_gravity)
{
	unsigned int best = 0, owner = count, holders = 0;
	for(unsigned int i = 0; i < count; i++)
	{
		const struct cluster_candidate *a = &nodes[i], *b = &nodes[best];
		if(a->incumbent)
		{
			holders++;
			// Resolve conflicting holders by identity even during upgrades
			if(owner == count || strcmp(a->id, nodes[owner].id) < 0)
				owner = i;
		}

		bool better = strcmp(a->id, b->id) < 0;
		if(compatible)
		{
			if(avoid_gravity && a->policy->gravity != b->policy->gravity)
				better = !a->policy->gravity;
			else if(load_aware && a->policy->overloaded != b->policy->overloaded)
				better = !a->policy->overloaded;
			else if(a->policy->priority != b->policy->priority)
				better = a->policy->priority > b->policy->priority;
		}
		if(better)
			best = i;
	}

	if(!holders)
		return best;
	if(!compatible || holders > 1 || best == owner || !nodes[best].confirmed)
		return owner;

	const struct cluster_priority *current = nodes[owner].policy, *next = nodes[best].policy;
	if((avoid_gravity && next->gravity) || (load_aware && !next->healthy))
		return owner;
	if(avoid_gravity && current->gravity)
		return best;
	if(load_aware && current->cooldown)
		return owner;
	if(load_aware && current->overloaded)
		return best;
	return preempt && next->priority > current->priority ? best : owner;
}

#endif
