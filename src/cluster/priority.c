/* Pi-hole: A black hole for Internet advertisements
 * (c) 2026 Pi-hole, LLC (https://pi-hole.net)
 * Licensed under the EUPL, see LICENSE. */

#include "FTL.h"
#include "cluster/cluster.h"
#include "daemon.h"
#include "cluster/sync.h"
#include "log.h"
#include <arpa/inet.h>
#include <math.h>
#include <poll.h>

// Written and read by the cluster thread only. API readers use the published
// copy under the cluster lock, never an in-progress measurement.
struct cluster_priority local_policy;
bool compatible_policy;

const struct cluster_priority *peer_policy(const struct cluster_peer *peer)
{
	return peer->reachable ? &peer->policy : &peer->relayed_policy;
}

static double monotonic_seconds(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (double)ts.tv_sec + 1e-9 * (double)ts.tv_nsec;
}

static double pressure(const char *path)
{
	FILE *file = fopen(path, "r");
	if(file == NULL)
		return -1;
	double value;
	const int n = fscanf(file, "some avg10=%lf", &value);
	fclose(file);
	return n == 1 && value >= 0 && value <= 100 ? value : -1;
}

// A pi.hole IN A question on loopback exercises the local resolver without
// timing an upstream or adding a query to the user's statistics. A connected
// socket accepts replies only from the configured local DNS port.
static double probe_dns(void)
{
	const struct sockaddr_in dest = {
		.sin_family = AF_INET, .sin_port = htons(config.dns.port.v.u16),
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK)
	};
	if(dest.sin_port == 0)
		return -1;
	const int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if(fd < 0)
		return -1;

	static const unsigned char question[] = {
		0x46, 0x54, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
		2, 'p', 'i', 4, 'h', 'o', 'l', 'e', 0, 0, 1, 0, 1
	};
	double ms = -1;
	static bool answered = false;
	const double start = monotonic_seconds();
	if(connect(fd, (const struct sockaddr *)&dest, sizeof(dest)) == 0 &&
	   send(fd, question, sizeof(question), 0) == (ssize_t)sizeof(question))
	{
		struct pollfd wait = { .fd = fd, .events = POLLIN };
		const int result = poll(&wait, 1, 250);
		unsigned char reply[512];
		if(result > 0 && recv(fd, reply, sizeof(reply), 0) >= (ssize_t)sizeof(question) &&
		   memcmp(reply, question, 2) == 0 && (reply[2] & 0x80) &&
		   (reply[3] & 15) == 0 && (reply[6] || reply[7]) &&
		   memcmp(reply + 12, question + 12, sizeof(question) - 12) == 0)
		{
			ms = 1000 * (monotonic_seconds() - start);
			answered = true;
		}
		else if(result == 0 && answered)
			ms = 250;
	}
	close(fd);
	return ms;
}

void cluster_priority_sample(struct cluster_priority *p, const unsigned int interval, const bool held)
{
	static struct cluster_pressure state = { 0 };
	static double cooldown_until = 0;
	static bool was_held = false, previous_owner = false;
	const double now = monotonic_seconds();
	*p = (struct cluster_priority){
		.supported = true, .priority = config.cluster.priority.v.u16,
		.preempt = config.cluster.preempt.v.b, .load_aware = config.cluster.loadAware.v.b,
		.load = -1, .cpu = -1, .memory = -1, .io = -1, .dns_ms = -1
	};
	p->avoid_gravity = config.cluster.avoidGravity.v.b;
	p->gravity = p->avoid_gravity && (gravity_running || cluster_gravity_elsewhere());
	if(!p->load_aware)
	{
		if(p->avoid_gravity)
		{
			p->dns_ms = probe_dns();
			p->healthy = p->dns_ms >= 0 && p->dns_ms < 250;
		}
		state = (struct cluster_pressure){ 0 };
		cooldown_until = 0;
		previous_owner = false;
		was_held = held;
		return;
	}

	// The initial placement is not a handover. Start the cooldown only
	// when we have actually observed this address on another member.
	if(!held)
	{
		cluster_lock();
		const struct cluster_state *published = cluster_state();
		for(unsigned int i = 0; i < published->num_peers; i++)
			if(!published->peers[i].is_self && published->peers[i].vip_held)
				previous_owner = true;
		cluster_unlock();
	}
	else if(!was_held)
	{
		cooldown_until = previous_owner ? now + 600 : 0;
		previous_owner = false;
	}
	was_held = held;
	p->cooldown = held && now < cooldown_until;

	double load[3];
	const int cpus = get_present_cpus();
	if(cpus > 0 && get_load_averages(load) == 0)
		p->load = load[0] / cpus;
	p->cpu = pressure("/proc/pressure/cpu");
	p->memory = pressure("/proc/pressure/memory");
	p->io = pressure("/proc/pressure/io");
	p->dns_ms = probe_dns();

	const bool old = state.overloaded;
	cluster_measure(&state, p, now, interval);
	if(old != p->overloaded)
		log_info("cluster: %s DNS priority after sustained %s",
		         p->overloaded ? "lowering" : "restoring", p->overloaded ? "overload" : "recovery");
}

static void metric(cJSON *json, const char *name, const double value)
{
	if(value >= 0)
		cJSON_AddNumberToObject(json, name, value);
	else
		cJSON_AddNullToObject(json, name);
}

void cluster_priority_json(cJSON *object, const struct cluster_priority *p)
{
	if(!p->supported)
		return;
	cJSON *json = cJSON_AddObjectToObject(object, "election");
	if(json == NULL)
		return;
	cJSON_AddNumberToObject(json, "priority", p->priority);
	cJSON_AddNumberToObject(json, "effective_priority", (p->overloaded || p->gravity) ? 0 : p->priority);
	cJSON_AddBoolToObject(json, "preempt", p->preempt);
	cJSON_AddBoolToObject(json, "load_aware", p->load_aware);
	cJSON_AddBoolToObject(json, "avoid_gravity", p->avoid_gravity);
	cJSON_AddBoolToObject(json, "gravity", p->gravity);
	cJSON_AddBoolToObject(json, "overloaded", p->overloaded);
	cJSON_AddBoolToObject(json, "healthy", p->healthy);
	cJSON_AddBoolToObject(json, "cooldown", p->cooldown);
	metric(json, "load_per_cpu", p->load);
	metric(json, "cpu_pressure", p->cpu);
	metric(json, "memory_pressure", p->memory);
	metric(json, "io_pressure", p->io);
	metric(json, "dns_ms", p->dns_ms);
}

static double reading(const cJSON *json, const char *key)
{
	const cJSON *item = cJSON_GetObjectItem(json, key);
	return cJSON_IsNumber(item) && isfinite(item->valuedouble) && item->valuedouble >= 0 ?
	       item->valuedouble : -1;
}

void cluster_priority_read(const cJSON *object, struct cluster_priority *p)
{
	*p = (struct cluster_priority){ 0 };
	const cJSON *json = cJSON_GetObjectItem(object, "election");
	const double priority = reading(json, "priority");
	if(priority < 0 || priority > UINT16_MAX || priority > floor(priority))
		return;

	p->supported = true;
	p->priority = (uint16_t)priority;
	p->preempt = cJSON_IsTrue(cJSON_GetObjectItem(json, "preempt"));
	p->load_aware = cJSON_IsTrue(cJSON_GetObjectItem(json, "load_aware"));
	p->avoid_gravity = cJSON_IsTrue(cJSON_GetObjectItem(json, "avoid_gravity"));
	p->gravity = p->avoid_gravity && cJSON_IsTrue(cJSON_GetObjectItem(json, "gravity"));
	p->overloaded = p->load_aware && cJSON_IsTrue(cJSON_GetObjectItem(json, "overloaded"));
	p->cooldown = cJSON_IsTrue(cJSON_GetObjectItem(json, "cooldown"));
	p->load = reading(json, "load_per_cpu");
	p->cpu = reading(json, "cpu_pressure");
	p->memory = reading(json, "memory_pressure");
	p->io = reading(json, "io_pressure");
	p->dns_ms = reading(json, "dns_ms");
	p->healthy = !p->overloaded && p->dns_ms >= 0 && p->dns_ms < 250 &&
	             cJSON_IsTrue(cJSON_GetObjectItem(json, "healthy"));
}
