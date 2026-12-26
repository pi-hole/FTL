/* Pi-hole: A black hole for Internet advertisements
*  (c) 2026 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  DNS performance statistics
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */

#include "FTL.h"
#include "api/api.h"
#include "webserver/json_macros.h"
#include "datastructure.h"
#include "shmem.h"
#include "metrics.h"
#include "log.h"
#include "timers.h"
#include "dotdoh/proxy.h"
#include "dotdoh/tls_client.h"

// Build the response outside the resolver lock. Each row is a coherent sample.
static cJSON *upstream_stats(const struct dns_stats *s, const uint64_t hour)
{
	cJSON *row = JSON_NEW_OBJECT();
#define ADD(field) cJSON_AddNumberToObject(row, #field, s->field)
	ADD(sent);
	ADD(replies);
	ADD(last_at);
	ADD(last_success);
	ADD(slow);
	ADD(total_ms);
	ADD(max_ms);
	ADD(last_ms);
	ADD(servfail);
	ADD(refused);
	ADD(nxdomain);
	ADD(other_error);
	ADD(bogus);
	ADD(truncated);
	ADD(retries);
	ADD(connection_errors);
	ADD(consecutive);
	ADD(recoveries);
	ADD(refresh_sent);
	ADD(refresh_replies);
	ADD(refresh_positive);
	ADD(refresh_short);
	ADD(refresh_zero);
	ADD(refresh_expired);
	ADD(refresh_errors);
	ADD(refresh_bogus);
	ADD(refresh_nxdomain);
	ADD(refresh_slow);
	ADD(refresh_ms);
	ADD(stale);
#undef ADD
	cJSON *latency = cJSON_AddArrayToObject(row, "latency");
	for(unsigned int i = 0; i < ArraySize(s->latency); i++)
		JSON_ADD_NUMBER_TO_ARRAY(latency, s->latency[i]);
	cJSON *ttl = cJSON_AddArrayToObject(row, "ttl");
	for(unsigned int i = 0; i < ArraySize(s->ttl); i++)
		JSON_ADD_NUMBER_TO_ARRAY(ttl, s->ttl[i]);
	cJSON *history = cJSON_AddArrayToObject(row, "history");
	for(unsigned int i = 0; i < DNS_HISTORY_HOURS; i++)
	{
		const uint64_t at = hour - (DNS_HISTORY_HOURS - 1 - i);
		const struct dns_hour *h = &s->history[at % DNS_HISTORY_HOURS];
		if(h->hour != at || h->replies == 0)
			continue;
		cJSON *item = JSON_NEW_OBJECT();
		cJSON_AddNumberToObject(item, "timestamp", at * 3600);
		cJSON_AddNumberToObject(item, "replies", h->replies);
		cJSON_AddNumberToObject(item, "total_ms", h->total_ms);
		cJSON_AddItemToArray(history, item);
	}
	return row;
}

static cJSON *encrypted_stats(void)
{
	cJSON *array = JSON_NEW_ARRAY();
	for(int i = 0; ; i++)
	{
		struct upstream_uri uri;
		struct dotdoh_stats s = { 0 };
		const char *transport;
		bool active;
		if(!dotdoh_snapshot(i, &uri, &transport, &active, &s))
			break;
		cJSON *row = JSON_NEW_OBJECT();
		cJSON_AddStringToObject(row, "transport", transport);
		cJSON_AddStringToObject(row, "name", uri.verify_name);
		cJSON_AddStringToObject(row, "host", uri.connect_host);
		cJSON_AddNumberToObject(row, "port", uri.port);
		cJSON_AddBoolToObject(row, "active", active);
#define ADD(field) cJSON_AddNumberToObject(row, #field, s.field)
		ADD(queries_total);
		ADD(queries_reused);
		ADD(failed);
		ADD(timeouts);
		ADD(setup_failed);
		ADD(setup_ms);
		ADD(sessions_closed);
		ADD(queries_per_session_sum);
		ADD(queries_per_session_max);
		ADD(handshakes_resumed);
		ADD(handshakes_fresh_cold);
		ADD(handshakes_full_fallback);
		ADD(conns_opened);
		ADD(conns_reaped_idle);
		ADD(conns_dead_on_reuse);
#undef ADD
		cJSON_AddItemToArray(array, row);
	}
	return array;
}

int api_stats_dns(struct ftl_conn *api)
{
	cJSON *json = JSON_NEW_OBJECT();
	const uint64_t now = time(NULL);
	struct metrics m;
	copy_dnsmasq_metrics(&m);
	cJSON_AddBoolToObject(json, "all_servers", m.dns.all_servers);
	cJSON *resolver = cJSON_AddObjectToObject(json, "resolver");
	cJSON_AddNumberToObject(resolver, "cache_size", m.dns.cache.size);
	cJSON_AddNumberToObject(resolver, "optimizer", m.dns.cache.optimizer);
	cJSON_AddNumberToObject(resolver, "forwarded", m.dns.forwarded_queries);
	cJSON_AddNumberToObject(resolver, "local", m.dns.local_answered);
	cJSON_AddNumberToObject(resolver, "stale", m.dns.stale_answered);
	cJSON_AddNumberToObject(resolver, "unanswered", m.dns.unanswered_queries);
	cJSON_AddNumberToObject(resolver, "inserted", m.dns.cache.inserted);
	cJSON_AddNumberToObject(resolver, "evicted", m.dns.cache.live_freed);
	cJSON *latency = cJSON_AddArrayToObject(json, "latency_limits");
	for(unsigned int i = 0; i < ArraySize(dns_latency_limits); i++)
		JSON_ADD_NUMBER_TO_ARRAY(latency, dns_latency_limits[i]);
	cJSON *ttl = cJSON_AddArrayToObject(json, "ttl_limits");
	for(unsigned int i = 0; i < ArraySize(dns_ttl_limits); i++)
		JSON_ADD_NUMBER_TO_ARRAY(ttl, dns_ttl_limits[i]);

	cJSON *servers = cJSON_AddArrayToObject(json, "upstreams");
	lock_shm_reader();
	const unsigned int count = counters->upstreams;
	// Use disjoint query statuses from the same interval. dnsmasq's
	// local and forwarded counters overlap during background refreshes.
	const unsigned int cached = get_cached_count();
	const unsigned int optimized = counters->status[QUERY_CACHE_STALE];
	const unsigned int forwarded = get_forwarded_count();
	unlock_shm();
	cJSON *recent = cJSON_AddObjectToObject(json, "recent");
	cJSON_AddNumberToObject(recent, "cached", cached);
	cJSON_AddNumberToObject(recent, "optimized", optimized);
	cJSON_AddNumberToObject(recent, "forwarded", forwarded);
	cJSON_AddNumberToObject(recent, "window", config.webserver.api.maxHistory.v.ui);

	for(unsigned int i = 0; i < count; i++)
	{
		lock_shm_reader();
		const upstreamsData *up = getUpstream(i, true);
		if(!up || (!up->stats.sent && !up->stats.connection_errors && !up->stats.replies))
		{
			unlock_shm();
			continue;
		}
		const struct dns_stats s = up->stats;
		const int port = up->port;
		char endpoint[512];
		snprintf(endpoint, sizeof(endpoint), "%s", getstr(up->ippos));
		unlock_shm();

		// Omit the path and query string of encrypted endpoints.
		char *scheme = strstr(endpoint, "://");
		if(scheme)
			scheme[3 + strcspn(scheme + 3, "/?#")] = '\0';
		cJSON *row = upstream_stats(&s, now / 3600);
		cJSON_AddStringToObject(row, "endpoint", endpoint);
		cJSON_AddNumberToObject(row, "port", port);
		cJSON_AddItemToArray(servers, row);
	}
	cJSON_AddItemToObject(json, "encryption", encrypted_stats());
	// Sample the clock after reading the rows so a concurrent reply
	// cannot appear newer than the snapshot.
	cJSON_AddNumberToObject(json, "now", double_time());
	cJSON_AddNumberToObject(json, "uptime", timer_elapsed_msec(EXIT_TIMER) / 1000.0);
	JSON_SEND_OBJECT(json);
}
