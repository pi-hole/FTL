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
#include "api/queries.h"
#include "api/dns_findings.h"
#include "database/query-table.h"
#include "database/dns-insights.h"
#include "database/attempts.h"
#include "gc.h"
#include "webserver/json_macros.h"
#include "datastructure.h"
#include "shmem.h"
#include "metrics.h"
#include "log.h"
#include "timers.h"
#include "dotdoh/proxy.h"
#include "dotdoh/tls_client.h"

#include <ifaddrs.h>
#include <net/if.h>

// Only local hardware exposed to this process. A bridge, VPN or container
// interface cannot describe the physical link, let alone a client's radio.
static cJSON *local_links(void)
{
	cJSON *links = cJSON_CreateArray();
	struct ifaddrs *list = NULL;
	if(getifaddrs(&list) != 0)
		return links;

	FILE *wireless = fopen("/proc/net/wireless", "r");
	for(const struct ifaddrs *it = list; it; it = it->ifa_next)
	{
		if(!it->ifa_addr || it->ifa_addr->sa_family != AF_PACKET ||
		   !(it->ifa_flags & IFF_UP) || (it->ifa_flags & IFF_LOOPBACK))
			continue;
		const char *name = it->ifa_name;
		char path[128];
		snprintf(path, sizeof(path), "/sys/class/net/%s/device", name);
		if(access(path, F_OK) != 0)
			continue;

		cJSON *row = cJSON_CreateObject();
		cJSON_AddStringToObject(row, "name", name);
		cJSON_AddBoolToObject(row, "running", (it->ifa_flags & IFF_RUNNING) != 0);
		snprintf(path, sizeof(path), "/sys/class/net/%s/wireless", name);
		const bool wifi = access(path, F_OK) == 0;
		cJSON_AddBoolToObject(row, "wifi", wifi);
		const char *files[] = { "carrier_changes", "statistics/rx_errors", "statistics/tx_errors" };
		for(size_t i = 0; i < ArraySize(files); i++)
		{
			snprintf(path, sizeof(path), "/sys/class/net/%s/%s", name, files[i]);
			FILE *f = fopen(path, "r");
			if(!f)
				continue;
			unsigned long long count;
			if(fscanf(f, "%llu", &count) == 1)
			{
				const char *key = strrchr(files[i], '/');
				cJSON_AddNumberToObject(row, key ? key + 1 : files[i], count);
			}
			fclose(f);
		}
		if(wifi && wireless)
		{
			rewind(wireless);
			char line[512], iface[IFNAMSIZ];
			while(fgets(line, sizeof(line), wireless))
			{
				int level;
				// Some drivers report only a relative quality score. Never
				// interpret a nonnegative score as a signal level in dBm.
				if(sscanf(line, " %15[^:]: %*s %*s %d", iface, &level) == 2 &&
				   strcmp(iface, name) == 0 && level < 0 && level >= -120)
					cJSON_AddNumberToObject(row, "dbm", level);
			}
		}
		cJSON_AddItemToArray(links, row);
	}
	if(wireless)
		fclose(wireless);
	freeifaddrs(list);
	return links;
}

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
	ADD(upstream_servfail);
	ADD(abandoned);
	ADD(paired);
	ADD(first_ms);
	ADD(result_ms);
	ADD(secure_fallbacks);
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
	ADD(refresh_compared);
	ADD(refresh_changed);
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
		cJSON *events = cJSON_AddArrayToObject(row, "failure_seconds");
		for(size_t j = 0; j < ArraySize(s.failures); j++)
		{
			const struct exchange_failure *event = &s.failures[j];
			if(!event->at)
				continue;
			cJSON *item = cJSON_CreateObject();
			cJSON_AddNumberToObject(item, "at", event->at);
			cJSON_AddNumberToObject(item, "setup", event->setup);
			cJSON_AddNumberToObject(item, "exchanges", event->exchanges);
			cJSON_AddItemToArray(events, item);
		}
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
	cJSON_AddItemToObject(json, "attempts", attempt_snapshot());
	cJSON_AddItemToObject(json, "links", local_links());
	cJSON_AddItemToObject(json, "encryption", encrypted_stats());
	cJSON_AddItemToObject(json, "insights", dns_insights_history(now / 3600));
	// Sample the clock after reading the rows so a concurrent reply
	// cannot appear newer than the snapshot.
	cJSON_AddNumberToObject(json, "now", double_time());
	cJSON_AddNumberToObject(json, "uptime", timer_elapsed_msec(EXIT_TIMER) / 1000.0);
	JSON_SEND_OBJECT(json);
}

// Timestamps are whole seconds. Reject fractional or malformed bounds rather
// than silently truncating them and changing the period.
static bool read_bound(const char *qs, const char *name, uint64_t *value)
{
	if(qs == NULL)
		return true;
	char buf[12];
	const int n = GET_VAR(name, buf, qs);
	if(n == -1)
		return true;
	if(n <= 0 || strspn(buf, "0123456789") != (size_t)n)
		return false;
	*value = strtoull(buf, NULL, 10);
	return true;
}

// These optional switches accept only the literal values true and false.
static bool read_switch(const char *qs, const char *name, bool *value)
{
	char text[8];
	const int n = GET_VAR(name, text, qs);
	*value = n == 4 && !strcmp(text, "true");
	return n == -1 || *value || (n == 5 && !strcmp(text, "false"));
}

// A table drill-down selects one outcome. An upstream can narrow that
// selection, but on its own it does not identify which column was clicked.
static bool read_correlation(const char *qs, struct qlog_request *req, const bool compare)
{
	char reply[16], dnssec[16];
	const int r = GET_VAR("reply", reply, qs);
	const int d = GET_VAR("dnssec", dnssec, qs);
	const int up = GET_VAR("upstream", req->upstreamname, qs);
	if(r == -1 && d == -1)
		return up == -1;
	if(compare || (r != -1 && d != -1))
		return false;

	if(up != -1)
	{
		if(up <= 0 || (size_t)up != strlen(req->upstreamname))
			return false;
		req->upstream = QLOG_UPSTREAM_NAME;
	}
	if(d != -1)
	{
		if(d != 5 || strcmp(dnssec, "BOGUS"))
			return false;
		req->has_dnssec = true;
		req->dnssec = DNSSEC_BOGUS;
	}
	else
	{
		if(r <= 0 || (size_t)r != strlen(reply))
			return false;
		if(!strcmp(reply, "NXDOMAIN"))
			req->reply = REPLY_NXDOMAIN;
		else if(!strcmp(reply, "REFUSED"))
			req->reply = REPLY_REFUSED;
		else if(!strcmp(reply, "SERVFAIL"))
			req->reply = REPLY_SERVFAIL;
		else
			return false;
		req->has_reply = true;
	}

	req->findings->mode = CORRELATE;
	req->impact = NULL;
	return true;
}

// Use the recent Query Log, including imported rows. Bounds are Unix seconds,
// inclusive at the start and exclusive at the end so adjacent windows never overlap.
static int measure_dns(struct ftl_conn *api, struct dns_findings *f)
{
	const bool live = f && f->mode == WAITING;
	bool compare = false;
	if(f)
		f->now = double_time();
	const uint64_t now = time(NULL);
	uint64_t until = now, from = 0;
	const char *qs = api->request->query_string;
	if(!read_bound(qs, "until", &until) || until > now || until == 0)
		return send_json_error(api, 400, "bad_request", "Invalid end of measurement period", NULL);
	from = until > 3600 ? until - 3600 : 0;
	if(!read_bound(qs, "from", &from) || from >= until || until - from > 86400)
		return send_json_error(api, 400, "bad_request", "Expected a positive interval of at most 24 hours", NULL);
	if(!db_import_done)
		return send_json_error(api, 503, "not_ready", "Query Log import in progress", NULL);

	struct dns_impact impact = { 0 };
	struct qlog_request req = {
		.impact = &impact, .cursor = INT64_MAX, .length = 1, .filtering = true,
		.has_from = true, .from = from, .has_until = true, .until = until
	};
	req.findings = f;
	// Live polling only needs unresolved forwards from the last 30 seconds.
	// Skip the impact histograms and database history check on this path.
	if(live)
	{
		req.from = f->now - 30;
		req.until = f->now;
		req.has_status = req.has_reply = true;
		req.status = QUERY_FORWARDED;
		req.reply = REPLY_UNKNOWN;
		req.impact = NULL;
	}
	bool clients = false, validation = false, incidents = false;
	if(qs != NULL)
	{
		const int ip = GET_VAR("client_ip", req.client_ip, qs);
		const int domain = GET_VAR("domain", req.domain, qs);
		struct in6_addr address;
		if(ip != -1)
		{
			int family = AF_INET;
			if(ip > 0 && (size_t)ip == strlen(req.client_ip) && inet_pton(family, req.client_ip, &address) != 1)
				family = AF_INET6;
			if(ip <= 0 || (size_t)ip != strlen(req.client_ip) || inet_pton(family, req.client_ip, &address) != 1)
				return send_json_error(api, 400, "bad_request", "Expected an exact client IP", NULL);
			// Compare in the form FTL stores, e.g., ::1 for 0:0:0:0:0:0:0:1
			inet_ntop(family, &address, req.client_ip, sizeof(req.client_ip));
			req.has_client_ip = true;
		}
		if(domain != -1)
		{
			if(domain <= 0 || domain > 253 || (size_t)domain != strlen(req.domain) || strchr(req.domain, '*') != NULL)
				return send_json_error(api, 400, "bad_request", "Expected an exact domain", NULL);
			// Domains are stored in lowercase
			strtolower(req.domain);
			req.has_domain = true;
		}
		if(!read_switch(qs, "clients", &clients))
			return send_json_error(api, 400, "bad_request", "Expected a boolean clients parameter", NULL);
		if(!read_switch(qs, "validation", &validation))
			return send_json_error(api, 400, "bad_request", "Expected a boolean validation parameter", NULL);
		if(!read_switch(qs, "incidents", &incidents))
			return send_json_error(api, 400, "bad_request", "Expected a boolean incidents parameter", NULL);
		if(f && !live)
		{
			if(!read_switch(qs, "compare", &compare))
				return send_json_error(api, 400, "bad_request", "Expected a boolean compare parameter", NULL);
			if(compare && (until - from > 43200 || from < until - from))
				return send_json_error(api, 400, "bad_request", "Expected two periods of at most 12 hours each", NULL);
			if(!read_correlation(qs, &req, compare))
				return send_json_error(api, 400, "bad_request", "Expected a single response or validation filter", NULL);
		}
	}
	if(f)
	{
		clients = validation = incidents = f->mode == INVESTIGATE;
		f->out = cJSON_CreateObject();
		if(!f->out)
			return send_http_internal_error(api);
	}
	struct dns_impact previous = { 0 };
	unsigned int prior_records = 0;
	if(clients)
		impact.clients = cJSON_CreateArray();

	unsigned int records = 0;
	int ret = 0;
	double earliest = 0;
	const bool hidden = config.misc.privacylevel.v.privacy_level >= PRIVACY_HIDE_DOMAINS_CLIENTS ||
	                    ((req.has_domain || f) && config.misc.privacylevel.v.privacy_level >= PRIVACY_HIDE_DOMAINS);
	if(incidents && config.misc.privacylevel.v.privacy_level < PRIVACY_HIDE_DOMAINS)
		impact.incidents = cJSON_CreateArray();
	if(validation && !hidden && config.misc.privacylevel.v.privacy_level < PRIVACY_HIDE_DOMAINS)
		impact.validation = cJSON_CreateObject();
	if(!hidden)
	{
		if(!live)
			get_db_info(false, NULL, &earliest);
		compile_filter_regex(api, &config.webserver.api.excludeDomains,
		                     &req.regex_domains, &req.N_regex_domains, &ret);
		if(ret == 0)
			compile_filter_regex(api, &config.webserver.api.excludeClients,
			                     &req.regex_clients, &req.N_regex_clients, &ret);
		if(ret == 0)
			ret = queries_from_shm(api, &req, NULL, &records);
		if(ret == 0 && compare)
		{
			// Reuse the same filters for the preceding interval. PRIOR only
			// collects totals, so examples stay in the current interval.
			struct qlog_request prior = req;
			struct dns_findings cap = { .mode = PRIOR };
			prior.findings = &cap;
			prior.impact = &previous;
			prior.from = from - (until - from);
			prior.until = from;
			ret = queries_from_shm(api, &prior, NULL, &prior_records);
			if(cap.limited)
				f->limited = true;
		}
		free_filter_regex(req.regex_domains, req.N_regex_domains);
		free_filter_regex(req.regex_clients, req.N_regex_clients);
		if(ret != 0)
		{
			if(f)
				cJSON_Delete(f->out);
			cJSON_Delete(impact.clients);
			cJSON_Delete(impact.validation);
			cJSON_Delete(impact.incidents);
			return ret;
		}
	}

	// A window reaching past startup is complete only if the imported
	// Query Log covers its start. Suppress deltas if either window has gaps.
	const double startup = double_time() - timer_elapsed_msec(EXIT_TIMER) / 1000.0;
	const bool partial = hidden || (f && f->limited) || now - from > config.webserver.api.maxHistory.v.ui ||
	                     (from < startup && (earliest <= 0 || earliest > from));
	cJSON *json = JSON_NEW_OBJECT();
	if(f)
	{
		JSON_ADD_ITEM_TO_OBJECT(json, "findings", f->out);
		cJSON_AddBoolToObject(json, "limited", f->limited);
		cJSON_AddBoolToObject(json, "hidden", hidden);
		JSON_ADD_NUMBER_TO_OBJECT(json, "now", f->now);
		if(live)
		{
			JSON_ADD_NUMBER_TO_OBJECT(json, "count", f->waiting);
			cJSON_AddBoolToObject(json, "partial", hidden || f->limited);
			JSON_SEND_OBJECT(json);
		}
	}
	JSON_ADD_NUMBER_TO_OBJECT(json, "from", from);
	JSON_ADD_NUMBER_TO_OBJECT(json, "until", until);
	JSON_ADD_NUMBER_TO_OBJECT(json, "records", records);
	cJSON_AddBoolToObject(json, "partial", partial);
	if(f && f->mode == CORRELATE)
		JSON_SEND_OBJECT(json);
	if(f)
		JSON_ADD_NUMBER_TO_OBJECT(json, "max_ms", impact.maximum * 1000);
	if(compare)
	{
		const uint64_t start = from - (until - from);
		cJSON *p = cJSON_AddObjectToObject(json, "previous");
		cJSON_AddNumberToObject(p, "from", start);
		cJSON_AddNumberToObject(p, "until", from);
		const bool incomplete = hidden || f->limited || now - start > config.webserver.api.maxHistory.v.ui ||
		                        (start < startup && (earliest <= 0 || earliest > start));
		cJSON_AddBoolToObject(p, "partial", incomplete);
		if(!partial && !incomplete && impact.count && previous.count)
		{
			cJSON *delta = cJSON_AddObjectToObject(json, "comparison");
			cJSON_AddNumberToObject(delta, "slow_points", 100.0 *
			    ((double)impact.slow / impact.count - (double)previous.slow / previous.count));
			cJSON_AddNumberToObject(delta, "cache_points", 100.0 *
			    ((double)impact.cached / impact.count - (double)previous.cached / previous.count));
			cJSON_AddNumberToObject(delta, "volume_ratio", (double)impact.count / previous.count);
		}
		cJSON_AddNumberToObject(p, "records", prior_records);
		cJSON_AddNumberToObject(p, "count", previous.count);
		cJSON_AddNumberToObject(p, "slow", previous.slow);
		cJSON_AddNumberToObject(p, "cached", previous.cached);
		cJSON_AddNumberToObject(p, "optimized", previous.optimized);
		cJSON_AddNumberToObject(p, "failed", previous.failed);
		cJSON_AddNumberToObject(p, "pending", previous.pending);
		if(previous.count)
			cJSON_AddNumberToObject(p, "p95", previous.p95);
		else
			cJSON_AddNullToObject(p, "p95");
	}
	JSON_ADD_NUMBER_TO_OBJECT(json, "count", impact.count);
	JSON_ADD_NUMBER_TO_OBJECT(json, "slow", impact.slow);
	JSON_ADD_NUMBER_TO_OBJECT(json, "failed", impact.failed);
	JSON_ADD_NUMBER_TO_OBJECT(json, "pending", impact.pending);
	JSON_ADD_NUMBER_TO_OBJECT(json, "cached", impact.cached);
	JSON_ADD_NUMBER_TO_OBJECT(json, "optimized", impact.optimized);
	JSON_ADD_NUMBER_TO_OBJECT(json, "blocked", impact.blocked);
	JSON_ADD_NUMBER_TO_OBJECT(json, "negative", impact.negative);
	JSON_ADD_NUMBER_TO_OBJECT(json, "addresses", impact.addresses);
	JSON_ADD_NUMBER_TO_OBJECT(json, "cached_slow", impact.cached_slow);
	if(impact.clients != NULL)
		JSON_ADD_ITEM_TO_OBJECT(json, "clients", impact.clients);
	if(impact.incidents != NULL)
		JSON_ADD_ITEM_TO_OBJECT(json, "incidents", impact.incidents);
	if(impact.validation != NULL)
		JSON_ADD_ITEM_TO_OBJECT(json, "validation", impact.validation);
	if(impact.cached)
		JSON_ADD_NUMBER_TO_OBJECT(json, "cached_p95", impact.cached_p95);
	else
		JSON_ADD_NULL_TO_OBJECT(json, "cached_p95");
	if(impact.count > impact.cached)
		JSON_ADD_NUMBER_TO_OBJECT(json, "forwarded_p95", impact.forwarded_p95);
	else
		JSON_ADD_NULL_TO_OBJECT(json, "forwarded_p95");
	if(impact.count)
		JSON_ADD_NUMBER_TO_OBJECT(json, "p95", impact.p95);
	else
		JSON_ADD_NULL_TO_OBJECT(json, "p95");
	JSON_SEND_OBJECT(json);
}

int api_stats_dns_impact(struct ftl_conn *api)
{
	return measure_dns(api, NULL);
}

int api_stats_dns_findings(struct ftl_conn *api)
{
	struct dns_findings f = { .mode = INVESTIGATE };
	return measure_dns(api, &f);
}

int api_stats_dns_waiting(struct ftl_conn *api)
{
	struct dns_findings f = { .mode = WAITING };
	return measure_dns(api, &f);
}
