/* Pi-hole FTL, (c) 2026 Pi-hole, LLC. Licensed under the EUPL.
 * Query Log evidence for DNS Insights. No DNS requests or persistent state. */
#include "FTL.h"
#include "api/dns_findings.h"
#include "config/config.h"
#include <arpa/inet.h>
#include <math.h>

typedef struct observation event;

static bool remote(const event *q)
{
	return strcmp(q->ip, "::") && strcmp(q->ip, "::1") && strncmp(q->ip, "127.", 4);
}

static bool internal(const event *q)
{
	return !strcmp(q->ip, "::") && (q->type == TYPE_DS || q->type == TYPE_DNSKEY);
}

static bool missing(const event *q)
{
	return lookup_unanswered(q->dnssec, q->reply);
}

static bool failed(const event *q)
{
	return validation_failed(q->dnssec) || q->reply == REPLY_SERVFAIL || q->reply == REPLY_REFUSED;
}

// A missing key, reverse record or service label is often a normal
// discovery result. Keep genuine resolver and validation errors visible.
static bool routine(const event *q)
{
	if(q->reply != REPLY_NXDOMAIN || failed(q))
		return false;
	if(q->type == TYPE_DS || q->type == TYPE_DNSKEY || q->type == TYPE_PTR)
		return true;
	const char *proto = q->name[0] == '_' ? strchr(q->name, '.') : NULL;
	return proto && proto > q->name+1 && proto[1] == '_' && proto[2] && proto[2] != '.';
}

static bool address(const event *q)
{
	return q->type == TYPE_A || q->type == TYPE_AAAA;
}

static bool resolved(const event *q)
{
	return q->status == QUERY_FORWARDED || q->status == QUERY_CACHE || q->status == QUERY_CACHE_STALE;
}

static bool positive(const event *q)
{
	return q->dnssec != DNSSEC_TRUNCATED && address(q) && resolved(q) && q->reply == REPLY_IP && !failed(q);
}

static bool within(const char *name, const char *zone)
{
	const size_t n = strlen(name), z = strlen(zone);
	return z && n >= z && (n == z || name[n-z-1] == '.') && !strcasecmp(name+n-z, zone);
}

static int chronological(const void *p, const void *r)
{
	const event *a = p, *b = r;
	return (a->time > b->time) - (a->time < b->time);
}

static int identity(const void *p, const void *r)
{
	const event *a = p, *b = r;
	int cmp = a->ip == b->ip ? 0 : strcmp(a->ip, b->ip);
	if(!cmp && a->name != b->name)
		cmp = strcasecmp(a->name, b->name);
	if(!cmp)
		cmp = a->type - b->type;
	return cmp ? cmp : chronological(a, b);
}

static int by_name(const void *p, const void *r)
{
	const event *a = p, *b = r;
	return strcasecmp(a->name, b->name);
}

static int by_time(const void *p, const void *r)
{
	const double a = *(const double *)p, b = *(const double *)r;
	return (a > b) - (a < b);
}

// Replace sorted timestamps with sorted gaps. Call after counting repeats.
static unsigned int cadence(double *times, unsigned int n)
{
	if(n < 4)
		return 0;
	n--;
	for(unsigned int i = 0; i < n; i++)
		times[i] = times[i+1] - times[i];
	qsort(times, n, sizeof(*times), by_time);
	const double median = (times[n/2] + times[(n-1)/2]) * 0.5;
	unsigned int regular = 0;
	for(unsigned int i = 0; i < n; i++)
		regular += fabs(times[i] - median) <= median * 0.15;
	return median >= 1 && regular * 4 >= n * 3 ? (unsigned int)(median + 0.5) : 0;
}

// Keep the Query Log shape for the few visible examples. Copy strings
// before queries_from_shm() releases its private pool.
static cJSON *example(const event *q)
{
	char buf[20] = { 0 };
	queriesData query = { 0 };
	query.type = q->type >= 100 ? TYPE_OTHER : q->type;
	query.qtype = q->type >= 100 ? q->type - 100 : 0;
	cJSON *o = cJSON_CreateObject();
	cJSON_AddNumberToObject(o, "time", q->time);
	cJSON_AddStringToObject(o, "domain", q->name);
	cJSON_AddStringToObject(o, "type", get_query_type_str(query.type, &query, buf));
	cJSON_AddStringToObject(o, "status", get_query_status_str(q->status));
	cJSON_AddStringToObject(o, "dnssec", get_query_dnssec_str(q->dnssec));
	if(q->up)
	{
		const char *scheme = strstr(q->up, "://");
		if(scheme)
		{
			// A DoH path or query string can contain private parameters.
			const char *port = strrchr(q->up, '#');
			char safe[512];
			snprintf(safe, sizeof(safe), "%.*s%s", (int)(scheme+3-q->up+strcspn(scheme+3, "/?#")),
			         q->up, port ? port : "");
			cJSON_AddStringToObject(o, "upstream", safe);
		}
		else
			cJSON_AddStringToObject(o, "upstream", q->up);
	}
	cJSON_AddStringToObject(cJSON_AddObjectToObject(o, "client"), "ip", q->ip);
	cJSON *reply = cJSON_AddObjectToObject(o, "reply");
	cJSON_AddStringToObject(reply, "type", get_query_reply_str(q->reply));
	cJSON_AddNumberToObject(reply, "time", q->duration);
	return o;
}

struct route {
	char zone[256], target[262];
};

static bool external(const char *up)
{
	if(!up)
		return false;
	const char *host = strstr(up, "://");
	host = host ? host + 3 : up;
	const char *at = strchr(host, '@');
	host = at ? at + 1 : host;
	if(*host == '[')
		host++;
	const size_t n = strcspn(host, "]#%/");
	char ip[INET6_ADDRSTRLEN];
	if(!n || n >= sizeof(ip))
		return false;
	memcpy(ip, host, n);
	ip[n] = 0;
	struct in6_addr v6;
	if(inet_pton(AF_INET6, ip, &v6) == 1)
		return (v6.s6_addr[0] & 0xe0) == 0x20;
	struct in_addr v4;
	if(inet_pton(AF_INET, ip, &v4) != 1)
		return false;
	const unsigned int a = ntohl(v4.s_addr) >> 24, b = (ntohl(v4.s_addr) >> 16) & 255;
	return a && a < 224 && a != 10 && a != 127 && !(a == 172 && b >= 16 && b <= 31) &&
	       !(a == 192 && b == 168) && !(a == 169 && b == 254) && !(a == 100 && b >= 64 && b < 128);
}

static int route_order(const void *p, const void *r)
{
	const struct route *a = p, *b = r;
	const int cmp = strcasecmp(a->zone, b->zone);
	return cmp ? cmp : strcasecmp(a->target, b->target);
}

static int zone_order(const void *p, const void *r)
{
	const struct route *rule = r;
	return strcasecmp(p, rule->zone);
}

// Longest suffix wins. Search by label, then distinguish multiple
// destinations for the same zone without walking every rule per query.
static const struct route *match(const event *q, const struct route *rules, unsigned int n, bool *hit)
{
	*hit = false;
	for(const char *name = q->name; n && name && *name; )
	{
		const struct route *zone = bsearch(name, rules, n, sizeof(*rules), zone_order);
		if(zone)
		{
			if(!q->up || strlen(q->up) >= sizeof(zone->target))
				return zone;
			struct route key;
			strcpy(key.zone, zone->zone);
			strcpy(key.target, q->up);
			const struct route *same = bsearch(&key, rules, n, sizeof(*rules), route_order);
			if(!same)
			{
				char *port = strrchr(key.target, '#');
				if(port && !strcmp(port, "#53"))
				{
					*port = 0;
					same = bsearch(&key, rules, n, sizeof(*rules), route_order);
				}
			}
			*hit = same != NULL;
			return same ? same : zone;
		}
		name = strchr(name, '.');
		if(name)
			name++;
	}
	return NULL;
}

static void add_route(cJSON *o, const struct route *r)
{
	if(r)
	{
		cJSON_AddStringToObject(o, "zone", r->zone);
		cJSON_AddStringToObject(o, "target", r->target);
	}
}

enum reason {
	SEARCH_SUFFIX, KEY_FAILURE, VALIDATION, NO_UPSTREAM, PTR_ERROR,
	LOCAL_MISS, LOCAL_ERROR, LOCAL_SERVFAIL, MULTICAST, SHORT_EXTERNAL, SHORT_NAME, WRONG_ROUTE,
	MISSING_ROUTE, NEGATIVE, RESOLVER_ERROR, ABANDONED, REASONS
};

static const char *const codes[REASONS] = {
	"search_suffix", "internal_dnssec", "dnssec", "no_upstream", "ptr_error",
	"conditional_missing", "conditional_error", "conditional_servfail", "multicast", "short_external", "short_name",
	"route_mismatch", "local_external", "nxdomain", "resolver_error", "validation_abandoned"
};

struct failure {
	unsigned int count;
	const event *examples[3];
	const struct route *routes[3];
};

struct pattern {
	const event *first, *last, *recovery;
	unsigned int count, interval, attempts, issue;
};

struct analysis {
	const struct qlog_request *req;
	event *rows;
	unsigned int n, nrules;
	struct route *rules;
	struct failure failures[REASONS];
	struct pattern misses[5], repeats[5], incidents[3];
	unsigned int patterns;
	double *times;
};

static void rank_pattern(struct pattern *top, unsigned int size, struct pattern item)
{
	for(unsigned int i = 0; i < size; i++)
		if(item.count > top[i].count)
		{
			memmove(top+i+1, top+i, (size-i-1)*sizeof(*top));
			top[i] = item;
			return;
		}
}

// The index of positive answers is a subsequence of the identity sort.
// Seek an exact name and time per address family, or a full first label.
static const event *lower_bound(const event **answers, unsigned int n, const event *key)
{
	unsigned int lo = 0, hi = n;
	while(lo < hi)
	{
		const unsigned int mid = lo + (hi-lo)/2;
		if(identity(answers[mid], key) < 0)
			lo = mid + 1;
		else
			hi = mid;
	}
	return lo < n && !strcmp(answers[lo]->ip, key->ip) ? answers[lo] : NULL;
}

static bool has_answer(const event **answers, unsigned int n, const event *q, const char *base, bool label)
{
	event key = { .ip = q->ip, .name = base, .time = label ? 0 : q->time - 1 };
	if(label)
	{
		const event *hit = lower_bound(answers, n, &key);
		if(hit && !strcasecmp(hit->name, base))
			return true;
		char prefix[256];
		if(strlen(base) > sizeof(prefix)-2)
			return false;
		snprintf(prefix, sizeof(prefix), "%s.", base);
		key.name = prefix;
		hit = lower_bound(answers, n, &key);
		return hit && !strncasecmp(hit->name, prefix, strlen(prefix));
	}
	const int types[] = { TYPE_A, TYPE_AAAA };
	for(unsigned int i = 0; i < ArraySize(types); i++)
	{
		key.type = types[i];
		const event *hit = lower_bound(answers, n, &key);
		if(hit && hit->type == key.type && !strcasecmp(hit->name, base) && hit->time <= q->time + 1)
			return true;
	}
	return false;
}

static enum reason classify(const event *q, const struct route *r, bool hit)
{
	const bool nx = q->reply == REPLY_NXDOMAIN;
	if(q->dnssec == DNSSEC_ABANDONED)
		return ABANDONED;
	// SERVFAIL from a conditional resolver can also carry BOGUS.
	// Keep the recorded validation status without assigning it as the cause.
	if(hit && !internal(q) && q->reply == REPLY_SERVFAIL && q->dnssec == DNSSEC_BOGUS)
		return LOCAL_SERVFAIL;
	if(q->dnssec == DNSSEC_BOGUS)
		return internal(q) ? KEY_FAILURE : VALIDATION;
	if(!nx && !q->up && !r && !cJSON_GetArraySize(config.dns.upstreams.v.json))
		return NO_UPSTREAM;
	if(q->type == TYPE_PTR)
		return PTR_ERROR;
	if(hit)
		return nx ? LOCAL_MISS : LOCAL_ERROR;
	if(within(q->name, "local"))
		return MULTICAST;
	const bool outside = q->status == QUERY_FORWARDED && external(q->up);
	if(!strchr(q->name, '.'))
		return outside ? SHORT_EXTERNAL : SHORT_NAME;
	if(outside && r)
		return WRONG_ROUTE;
	if(outside && (within(q->name, config.dns.domain.name.v.s) || within(q->name, "home.arpa") ||
	   within(q->name, "lan") || within(q->name, "home") || within(q->name, "internal") || within(q->name, "fritz.box")))
		return MISSING_ROUTE;
	return nx ? NEGATIVE : RESOLVER_ERROR;
}

static void failure(struct analysis *a, const event *q, const event *forward,
                    const event **answers, unsigned int n)
{
	if(routine(q) ||
	   (!strcmp(q->ip, "::") && !(internal(q) && validation_failed(q->dnssec))) ||
	   (!failed(q) && q->reply != REPLY_NXDOMAIN) ||
	   (!resolved(q) && q->status != QUERY_IN_PROGRESS && q->status != QUERY_SPECIAL_DOMAIN && q->status != QUERY_UNKNOWN))
		return;
	bool hit;
	const struct route *r = match(q, a->rules, a->nrules, &hit);
	enum reason reason = classify(q, r, hit);
	if(q->status == QUERY_IN_PROGRESS && !q->up && forward && q->time - forward->time <= 1)
		r = match(forward, a->rules, a->nrules, &hit);
	if(hit && remote(q) && !validation_failed(q->dnssec) && (address(q) || q->type == TYPE_HTTPS) &&
	   (q->status == QUERY_FORWARDED || q->status == QUERY_IN_PROGRESS))
	{
		char base[254];
		const size_t len = strlen(q->name), z = strlen(r->zone);
		if(len > z + 1 && len-z-1 < sizeof(base))
		{
			memcpy(base, q->name, len-z-1);
			base[len-z-1] = 0;
			if(strchr(base, '.') && has_answer(answers, n, q, base, false))
				reason = SEARCH_SUFFIX;
		}
	}
	struct failure *g = &a->failures[reason];
	g->count++;
	// Newest example per name, then newest three names.
	for(unsigned int i = 0; i < ArraySize(g->examples); i++)
		if(g->examples[i] && !strcasecmp(g->examples[i]->name, q->name))
		{
			if(g->examples[i]->time >= q->time)
				return;
			g->examples[i] = q;
			g->routes[i] = r;
			return;
		}
	unsigned int slot = 0;
	for(unsigned int i = 1; i < ArraySize(g->examples); i++)
		if(!g->examples[i] || (g->examples[slot] && g->examples[i]->time < g->examples[slot]->time))
			slot = i;
	if(!g->examples[slot] || q->time > g->examples[slot]->time)
	{
		g->examples[slot] = q;
		g->routes[slot] = r;
	}
}

enum issue { NO_ISSUE, NO_REPLY, FAILED, ABSENT, SLOW };

static enum issue issue(const event *q, double until)
{
	if(q->status != QUERY_FORWARDED || q->dnssec == DNSSEC_TRUNCATED || routine(q))
		return NO_ISSUE;
	if(missing(q))
		return until - q->time >= 30 ? NO_REPLY : NO_ISSUE;
	if(failed(q))
		return FAILED;
	if(q->reply == REPLY_NXDOMAIN)
		return ABSENT;
	return q->duration > 0.1 ? SLOW : NO_ISSUE;
}

static unsigned int by_type(struct analysis *a, event *rows, unsigned int n,
                            const event **answers, unsigned int hits, const bool listed)
{
	const event *forward[QUERY_REPLY_MAX] = { 0 };
	unsigned int fast = 0, repeated = 0;
	struct pattern patterns[SLOW+1] = { 0 };
	for(unsigned int i = 0; i < n; i++)
	{
		const event *q = rows+i;
		if(q->dnssec == DNSSEC_TRUNCATED || q->reply >= QUERY_REPLY_MAX)
			continue;
		if(q->status == QUERY_FORWARDED)
			forward[q->reply] = q;
		if(!listed || !address(q) || q->reply != REPLY_NXDOMAIN || failed(q))
			failure(a, q, forward[q->reply], answers, hits);
		if(!remote(q))
			continue;
		if(positive(q) && q->duration > 0 && q->duration <= 0.1)
		{
			if(fast)
			{
				const double gap = q->time - a->times[fast-1];
				repeated += gap >= 0.5 && gap <= 3;
			}
			a->times[fast++] = q->time;
		}
		const enum issue kind = issue(q, a->req->until);
		if(kind)
		{
			struct pattern *p = patterns+kind;
			if(!p->count++)
				p->first = q;
			p->last = q;
			p->issue = kind;
		}
	}
	if(repeated && cadence(a->times, fast))
		repeated = 0;
	for(enum issue kind = NO_REPLY; kind <= SLOW; kind++)
	{
		struct pattern p = patterns[kind];
		if(p.count < (kind == FAILED ? 2u : 3u))
			continue;
		unsigned int k = 0;
		for(unsigned int i = 0; i < n; i++)
		{
			const event *q = rows+i;
			if(issue(q, a->req->until) == kind)
				a->times[k++] = q->time;
			if(q->time > p.last->time && q->status == QUERY_FORWARDED && q->dnssec != DNSSEC_TRUNCATED && !missing(q) &&
			   !failed(q) && q->reply != REPLY_NXDOMAIN &&
			   (kind != SLOW || (q->duration > 0 && q->duration <= 0.1)))
			{
				p.recovery = q;
				break;
			}
		}
		p.interval = cadence(a->times, k);
		a->patterns++;
		rank_pattern(a->incidents, ArraySize(a->incidents), p);
	}
	return repeated;
}

static void short_names(struct analysis *a, const event *rows, unsigned int n,
                        const event **answers, unsigned int hits)
{
	if(n < 6 || !remote(rows) || strchr(rows->name, '.') ||
	   has_answer(answers, hits, rows, rows->name, true))
		return;
	struct pattern p = { 0 };
	for(unsigned int i = 0; i < n; i++)
	{
		const event *q = rows+i;
		if(address(q) && q->reply == REPLY_NXDOMAIN && q->dnssec != DNSSEC_TRUNCATED && !failed(q) &&
		   (resolved(q) || q->status == QUERY_SPECIAL_DOMAIN))
		{
			if(!p.first || q->time < p.first->time)
				p.first = q;
			a->times[p.count++] = q->time;
		}
	}
	if(p.count < 6)
		return;
	qsort(a->times, p.count, sizeof(double), by_time);
	for(unsigned int i = 0; i < p.count; i++)
		if(!p.attempts || a->times[i] - a->times[p.attempts-1] >= 1)
			a->times[p.attempts++] = a->times[i];
	if(p.attempts >= 5 && a->times[p.attempts-1] - a->times[0] >= 60)
	{
		p.interval = cadence(a->times, p.attempts);
		rank_pattern(a->misses, ArraySize(a->misses), p);
	}
}

static void patterns(struct analysis *a, const event **answers, unsigned int hits)
{
	// Rank before grouping so only pairs actually shown in the short-name
	// table are omitted from the negative-answer groups.
	for(unsigned int i = 0; i < a->n; )
	{
		const unsigned int start = i++;
		while(i < a->n && !strcmp(a->rows[i].ip, a->rows[start].ip) &&
		      !strcasecmp(a->rows[i].name, a->rows[start].name))
			i++;
		if(a->rows[start].selected)
			short_names(a, a->rows+start, i-start, answers, hits);
	}

	for(unsigned int i = 0; i < a->n; )
	{
		struct pattern repeats = { .first = a->rows+i };
		while(i < a->n && !strcmp(a->rows[i].ip, repeats.first->ip))
		{
			const unsigned int start = i;
			unsigned int count = 0;
			bool listed = false;
			for(unsigned int j = 0; j < ArraySize(a->misses) && a->misses[j].first; j++)
				if(!strcmp(a->misses[j].first->ip, repeats.first->ip) &&
				   !strcasecmp(a->misses[j].first->name, a->rows[start].name))
					listed = true;
			while(i < a->n && !strcmp(a->rows[i].ip, repeats.first->ip) &&
			      !strcasecmp(a->rows[i].name, a->rows[start].name))
			{
				const unsigned int first = i++;
				while(i < a->n && a->rows[i].type == a->rows[first].type &&
				      !strcmp(a->rows[i].ip, repeats.first->ip) &&
				      !strcasecmp(a->rows[i].name, a->rows[start].name))
					i++;
				if(a->rows[first].selected)
					count += by_type(a, a->rows+first, i-first, answers, hits, listed);
			}
			repeats.count += count;
			repeats.attempts += count > 0;
		}
		if(repeats.count >= 5 && repeats.attempts >= 3)
			rank_pattern(a->repeats, ArraySize(a->repeats), repeats);
	}
}

static int pointer_time(const void *p, const void *r)
{
	return chronological(*(const event *const *)p, *(const event *const *)r);
}

// The three displayed patterns can each be matched in one pass over the
// ordered key checks. Each check contributes at most once to each pattern.
static void related(const struct analysis *a, const struct pattern *p, const event **keys,
                    unsigned int n, cJSON *out)
{
	unsigned int found = 0, nearby = 0, missing_keys = 0, checks = 0;
	const event *next = p->first, *latest = NULL;
	cJSON *examples = cJSON_AddArrayToObject(out, "keys");
	for(unsigned int i = 0; i < n; i++)
	{
		const event *key = keys[i];
		if(key->time < p->first->time || key->time > p->last->time + 10 ||
		   !within(p->first->name, key->name))
			continue;
		while(next <= p->last && next->time <= key->time)
		{
			if(issue(next, a->req->until) == p->issue)
				latest = next;
			next++;
		}
		if(!latest || latest->time < key->time - 10)
			continue;
		checks++;
		if(latest->time >= key->time-1)
		{
			nearby++;
			missing_keys += missing(key);
			if(nearby == 1 || (key->dnssec == DNSSEC_BOGUS && cJSON_GetArraySize(examples) < 4))
				cJSON_AddItemToArray(examples, example(key));
		}
	}
	unsigned int k = 0;
	for(const event *q = p->first; q <= p->last; q++)
	{
		if(issue(q, a->req->until) != p->issue)
			continue;
		while(k < n && (keys[k]->time < q->time || !within(q->name, keys[k]->name)))
			k++;
		found += k < n && keys[k]->time <= q->time + 1;
	}
	cJSON_AddNumberToObject(out, "matches", found);
	cJSON_AddNumberToObject(out, "nearby", nearby);
	cJSON_AddNumberToObject(out, "missing", missing_keys);
	cJSON_AddNumberToObject(out, "within_ten_seconds", checks);
}

static void results(const struct analysis *a, const event **keys, unsigned int n, cJSON *out)
{
	cJSON *groups = cJSON_AddArrayToObject(out, "groups");
	for(unsigned int i = 0; i < REASONS; i++)
	{
		const struct failure *g = a->failures+i;
		if(!g->count)
			continue;
		cJSON *o = cJSON_CreateObject();
		cJSON_AddItemToArray(groups, o);
		cJSON_AddStringToObject(o, "kind", codes[i]);
		cJSON_AddNumberToObject(o, "count", g->count);
		cJSON *examples = cJSON_AddArrayToObject(o, "examples");
		for(unsigned int j = 0; j < ArraySize(g->examples); j++)
		{
			const event *q = g->examples[j];
			if(!q)
				continue;
			cJSON *item = example(q);
			cJSON_AddItemToArray(examples, item);
			const struct route *r = g->routes[j];
			if(i == SEARCH_SUFFIX || i == LOCAL_MISS || i == LOCAL_ERROR || i == LOCAL_SERVFAIL || i == WRONG_ROUTE)
				add_route(item, r);
			if((i == SHORT_NAME || i == SHORT_EXTERNAL) && a->nrules &&
			   !strcasecmp(a->rules[0].zone, a->rules[a->nrules-1].zone))
				cJSON_AddStringToObject(item, "zone", a->rules[0].zone);
			if(i == SEARCH_SUFFIX && r)
			{
				char base[254];
				const size_t len = strlen(q->name)-strlen(r->zone)-1;
				if(len < sizeof(base))
				{
					memcpy(base, q->name, len);
					base[len] = 0;
					cJSON_AddStringToObject(item, "base", base);
				}
			}
		}
	}
	cJSON *misses = cJSON_AddArrayToObject(out, "misses");
	for(unsigned int i = 0; i < ArraySize(a->misses) && a->misses[i].count; i++)
	{
		const struct pattern *p = a->misses + i;
		cJSON *o = cJSON_CreateObject();
		cJSON_AddItemToArray(misses, o);
		cJSON_AddItemToObject(o, "first", example(p->first));
		cJSON_AddNumberToObject(o, "count", p->count);
		cJSON_AddNumberToObject(o, "attempts", p->attempts);
		cJSON_AddNumberToObject(o, "interval", p->interval);
	}
	cJSON *repeats = cJSON_AddArrayToObject(out, "repeats");
	for(unsigned int i = 0; i < ArraySize(a->repeats) && a->repeats[i].count; i++)
	{
		const struct pattern *p = a->repeats + i;
		cJSON *o = cJSON_CreateObject();
		cJSON_AddItemToArray(repeats, o);
		cJSON_AddStringToObject(o, "ip", p->first->ip);
		cJSON_AddNumberToObject(o, "count", p->count);
		cJSON_AddNumberToObject(o, "names", p->attempts);
	}
	cJSON_AddNumberToObject(out, "patterns", a->patterns);
	cJSON *incidents = cJSON_AddArrayToObject(out, "recurring");
	const char *const labels[] = { "", "missing", "failure", "nxdomain", "slow" };
	for(unsigned int i = 0; i < ArraySize(a->incidents) && a->incidents[i].count; i++)
	{
		const struct pattern *p = a->incidents + i;
		cJSON *o = cJSON_CreateObject();
		cJSON_AddItemToArray(incidents, o);
		cJSON_AddItemToObject(o, "first", example(p->first));
		cJSON_AddItemToObject(o, "last", example(p->last));
		if(p->recovery)
			cJSON_AddItemToObject(o, "recovery", example(p->recovery));
		cJSON_AddStringToObject(o, "kind", labels[p->issue]);
		cJSON_AddNumberToObject(o, "count", p->count);
		cJSON_AddNumberToObject(o, "interval", p->interval);
		bool hit;
		const struct route *r = match(p->first, a->rules, a->nrules, &hit);
		if(hit)
			add_route(o, r);
		related(a, p, keys, n, cJSON_AddObjectToObject(o, "related"));
	}
}

static void site(const struct analysis *a, cJSON *out)
{
	cJSON *latest = cJSON_AddArrayToObject(out, "latest");
	cJSON *nearby = cJSON_AddArrayToObject(out, "nearby");
	const event *anchor = NULL;
	const event *recent[10] = { 0 };
	for(unsigned int i = 0; i < a->n; i++)
	{
		const event *q = a->rows+i;
		if(!q->selected)
			continue;
		for(unsigned int j = 0; j < ArraySize(recent); j++)
			if(!recent[j] || q->time > recent[j]->time)
			{
				memmove(recent+j+1, recent+j, (ArraySize(recent)-j-1)*sizeof(*recent));
				recent[j] = q;
				break;
			}
		if(strcmp(q->ip, "::") && (!anchor || (!address(anchor) && address(q)) ||
		   (address(anchor) == address(q) && q->time > anchor->time)))
			anchor = q;
	}
	for(unsigned int i = 0; i < ArraySize(recent) && recent[i]; i++)
		cJSON_AddItemToArray(latest, example(recent[i]));
	if(!anchor)
		return;
	cJSON_AddItemToObject(out, "anchor", example(anchor));
	const event *closest[12] = { 0 };
	for(unsigned int i = 0; i < a->n; i++)
	{
		const event *q = a->rows+i;
		if(q->selected || strcmp(anchor->ip, q->ip) || fabs(floor(q->time) - floor(anchor->time)) > 5)
			continue;
		for(unsigned int j = 0; j < ArraySize(closest); j++)
			if(!closest[j] || fabs(q->time - anchor->time) < fabs(closest[j]->time - anchor->time))
			{
				memmove(closest+j+1, closest+j, (ArraySize(closest)-j-1)*sizeof(*closest));
				closest[j] = q;
				break;
			}
	}
	for(unsigned int i = 0; i < ArraySize(closest) && closest[i]; i++)
		cJSON_AddItemToArray(nearby, example(closest[i]));
}

static void timeline(const struct analysis *a, cJSON *out)
{
	struct bin { unsigned int count, slow, failed, negative, missing; } bins[12] = { 0 };
	const double from = a->req->from, until = a->req->until;
	const double width = ceil((until - from) / ArraySize(bins));
	unsigned int forwarded = 0, checks = 0, incomplete = 0;
	for(unsigned int i = 0; i < a->n; i++)
	{
		const event *q = a->rows+i;
		if(!q->selected || q->status != QUERY_FORWARDED)
			continue;
		forwarded++;
		if(internal(q))
		{
			checks++;
			incomplete += missing(q);
		}
		if(!remote(q) || !issue(q, until))
			continue;
		const unsigned int j = (q->time-from)/width;
		if(j >= ArraySize(bins))
			continue;
		struct bin *b = bins+j;
		b->count++;
		b->missing += missing(q);
		b->failed += failed(q);
		b->slow += !missing(q) && q->duration > 0.1;
		b->negative += q->reply == REPLY_NXDOMAIN;
	}
	cJSON_AddNumberToObject(out, "forwarded", forwarded);
	cJSON_AddNumberToObject(out, "checks", checks);
	cJSON_AddNumberToObject(out, "incomplete", incomplete);
	cJSON *array = cJSON_AddArrayToObject(out, "timeline");
	for(unsigned int i = 0; i < ArraySize(bins); i++)
	{
		const struct bin *b = bins+i;
		if(!b->count)
			continue;
		cJSON *o = cJSON_CreateObject();
		cJSON_AddItemToArray(array, o);
		cJSON_AddNumberToObject(o, "start", from+i*width);
		cJSON_AddNumberToObject(o, "end", fmin(until, from+(i+1)*width));
		cJSON_AddNumberToObject(o, "count", b->count);
		cJSON_AddNumberToObject(o, "missing", b->missing);
		cJSON_AddNumberToObject(o, "failed", b->failed);
		cJSON_AddNumberToObject(o, "slow", b->slow);
		cJSON_AddNumberToObject(o, "negative", b->negative);
	}
}

static void correlate(struct analysis *a, cJSON *out)
{
	unsigned int clients = 0, names = 0, reverse = 0, overlap = 0, ds = 0, dnskey = 0;
	const struct route *common = NULL;
	for(unsigned int i = 0; i < a->n; i++)
	{
		const event *q = a->rows+i;
		if(strcmp(q->ip, "::") && (!i || strcmp(q->ip, q[-1].ip)))
			clients++;
		reverse += q->type == TYPE_PTR;
		overlap += q->dnssec == DNSSEC_BOGUS && q->reply == REPLY_SERVFAIL;
		ds += internal(q) && q->type == TYPE_DS;
		dnskey += internal(q) && q->type == TYPE_DNSKEY;
		if(!i || common)
		{
			bool hit;
			const struct route *r = match(q, a->rules, a->nrules, &hit);
			common = hit && !internal(q) && (!i || common == r) ? r : NULL;
		}
	}
	add_route(out, common);
	if(a->n)
		qsort(a->rows, a->n, sizeof(event), by_name);
	for(unsigned int i = 0; i < a->n; )
	{
		const unsigned int first = i++;
		names++;
		while(i < a->n && !strcasecmp(a->rows[first].name, a->rows[i].name))
			i++;
		if(i-first > a->n/2)
		{
			cJSON_AddStringToObject(out, "majority", a->rows[first].name);
			cJSON_AddNumberToObject(out, "hits", i-first);
		}
	}
	cJSON_AddNumberToObject(out, "visible", a->n);
	cJSON_AddNumberToObject(out, "clients", clients);
	cJSON_AddNumberToObject(out, "names", names);
	cJSON_AddNumberToObject(out, "reverse", reverse);
	cJSON_AddNumberToObject(out, "overlap", overlap);
	cJSON_AddNumberToObject(out, "ds", ds);
	cJSON_AddNumberToObject(out, "dnskey", dnskey);
}

// Site analysis needs the surrounding traffic. Once it is complete,
// retain only the selected names, key checks and successful lookups
// that could explain a search suffix in either direction.
static void filter_site(struct analysis *a, cJSON *out)
{
	site(a, out);
	const char *domain = a->req->domain;
	const size_t len = strlen(domain);
	const bool single = !strchr(domain, '.');
	unsigned int keep = 0;
	for(unsigned int i = 0; i < a->n; i++)
	{
		const event *q = a->rows + i;
		if(!q->selected && !internal(q))
		{
			if(!positive(q))
				continue;
			const size_t n = strlen(q->name);
			const bool shorter = n < len && domain[n] == '.' && !strncasecmp(q->name, domain, n);
			const bool longer = single && n > len && q->name[len] == '.' && !strncasecmp(q->name, domain, len);
			if(!shorter && !longer)
				continue;
		}
		a->rows[keep++] = *q;
	}
	a->n = keep;
}

bool dns_findings_results(const struct qlog_request *req)
{
	struct dns_findings *f = req->findings;
	cJSON *out = f->out;
	if(f->mode == WAITING)
	{
		cJSON *rows = cJSON_AddArrayToObject(out, "waiting");
		for(unsigned int i = 0; i < f->n; i++)
			cJSON_AddItemToArray(rows, example(f->rows+i));
		return true;
	}

	struct analysis a = { .rows = f->rows, .n = f->n, .req = req };
	// Parse configured routes once. Never infer a missing rule from an
	// incomplete rule set.
	const unsigned int max_rules = (unsigned int)cJSON_GetArraySize(config.dns.revServers.v.json) + 1U;
	struct route *rules = calloc(max_rules, sizeof(*rules));
	if(!rules)
		return false;
	a.rules = rules;
	const cJSON *rule;
	cJSON_ArrayForEach(rule, config.dns.revServers.v.json)
	{
		if(!cJSON_IsString(rule) || strncmp(rule->valuestring, "true,", 5))
			continue;
		const char *server = strchr(rule->valuestring+5, ',');
		if(!server)
			continue;
		server++;
		const char *zone = strchr(server, ',');
		if(!zone || !zone[1] || zone == server)
			continue;
		if(a.nrules == max_rules || (size_t)(zone-server) >= sizeof(rules->target) ||
		   strlen(zone+1) >= sizeof(rules->zone))
		{
			f->limited = true;
			free(rules);
			return true;
		}
		struct route *r = rules + a.nrules++;
		memcpy(r->target, server, zone-server);
		r->target[zone-server] = 0;
		strcpy(r->zone, zone+1);
		const size_t len = strlen(r->zone);
		if(r->zone[len-1] == '.')
			r->zone[len-1] = 0;
	}
	if(a.nrules > 1)
		qsort(rules, a.nrules, sizeof(*rules), route_order);
	if(req->has_domain && f->mode == INVESTIGATE)
		filter_site(&a, out);
	if(a.n)
		qsort(a.rows, a.n, sizeof(event), identity);
	if(f->mode == CORRELATE)
	{
		correlate(&a, out);
		free(rules);
		return true;
	}
	cJSON_AddBoolToObject(out, "domain_needed", config.dns.domainNeeded.v.b);
	timeline(&a, out);
	const event **index = calloc(a.n+1, sizeof(*index));
	a.times = calloc(a.n+1, sizeof(*a.times));
	const bool ok = index && a.times;
	if(ok)
	{
		// Successful answers and forwarded key checks are disjoint, so
		// both indexes fit in one array. Only the keys need time ordering.
		unsigned int hits = 0, keys = 0;
		for(unsigned int i = 0; i < a.n; i++)
		{
			const event *q = a.rows+i;
			if(positive(q))
				index[hits++] = q;
			else if(internal(q) && q->status == QUERY_FORWARDED)
				index[a.n-++keys] = q;
		}
		patterns(&a, index, hits);
		const event **checks = index + a.n - keys;
		qsort(checks, keys, sizeof(*checks), pointer_time);
		results(&a, checks, keys, out);
	}
	free(rules);
	if(index)
		free(index);
	if(a.times)
		free(a.times);
	return ok;
}
