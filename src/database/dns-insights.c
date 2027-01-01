/* Pi-hole: A black hole for Internet advertisements
*  (c) 2026 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  Hourly DNS Insights checkpoints
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */

#include "FTL.h"
#include "database/dns-insights.h"
#include "database/common.h"
#include "config/config.h"
#include "datastructure.h"
#include "shmem.h"
#include "dotdoh/proxy.h"
#include "dotdoh/tls_client.h"
#include <stdatomic.h>
#include <math.h>

// A client query can have zero or several exchanges and can finish before
// its refresh. Keep observations at the point where they were measured.
// A nonempty transport denotes an encrypted pool, not a selected DNS reply.
struct bucket {
	struct dns_hour dns;
	uint64_t reused, timeouts;
};

struct source {
	char endpoint[FORWARD_UPSTREAM_MAX], transport[8], name[UURI_HOST_MAX];
	int port;
	struct bucket bins[DNS_HISTORY_HOURS];
};

// Bound memory even with repeated reconfiguration. Paths and query strings
// are private. Pools with identical visible identities share a history.
struct history {
	unsigned int count;
	bool partial, restored;
	struct source rows[128];
};

// Written at most once, before the first save. Always add this process's absolute
// counters to the same baseline, never to the last periodic checkpoint.
static struct history prior;
static pthread_mutex_t prior_lock = PTHREAD_MUTEX_INITIALIZER;
static atomic_bool failed;
// Never replace the database with an incomplete baseline on a read error.
static bool loaded;

static bool enabled(void)
{
	return config.database.insightsHistory.v.b && config.database.maxDBdays.v.ui &&
	       config.database.DBimport.v.b &&
	       config.misc.privacylevel.v.privacy_level < PRIVACY_MAXIMUM &&
	       config.webserver.api.maxHistory.v.ui >= 3600;
}

static unsigned int history_hours(void)
{
	const unsigned int hours = config.webserver.api.maxHistory.v.ui / 3600;
	return hours < DNS_HISTORY_HOURS ? hours : DNS_HISTORY_HOURS;
}

static bool retained(const uint64_t hour, const uint64_t now)
{
	return hour <= now && now - hour < history_hours();
}

bool create_dns_insights(sqlite3 *db)
{
	SQL_bool(db, "BEGIN");
	SQL_bool(db, "CREATE TABLE dns_insights ("
	             "hour INTEGER NOT NULL, endpoint TEXT NOT NULL, port INTEGER NOT NULL, "
	             "transport TEXT NOT NULL, name TEXT NOT NULL, replies INTEGER NOT NULL, "
	             "total_ms REAL NOT NULL, max_ms REAL NOT NULL, slow INTEGER NOT NULL, "
	             "errors INTEGER NOT NULL, bogus INTEGER NOT NULL, refresh INTEGER NOT NULL, "
	             "compared INTEGER NOT NULL, changed INTEGER NOT NULL, reused INTEGER NOT NULL, "
	             "timeouts INTEGER NOT NULL, latency TEXT NOT NULL, ttl TEXT NOT NULL, "
	             "PRIMARY KEY(hour,endpoint,port,transport,name)) WITHOUT ROWID");
	// A send is an observation in its own right. Late or missing replies
	// cannot be represented by the single forward column of a client query.
	SQL_bool(db, "CREATE TABLE upstream_attempts ("
	             "sent_us INTEGER NOT NULL, query_id INTEGER NOT NULL, attempt INTEGER NOT NULL, "
	             "exchange_id INTEGER NOT NULL, upstream TEXT NOT NULL, port INTEGER NOT NULL, "
	             "purpose TEXT NOT NULL, parallel INTEGER NOT NULL, selected INTEGER NOT NULL, "
	             "result TEXT NOT NULL, duration_us INTEGER, rcode INTEGER, "
	             "PRIMARY KEY(sent_us,query_id,attempt)) WITHOUT ROWID");
	if(!db_set_FTL_property(db, DB_VERSION, 23))
		return false;
	SQL_bool(db, "COMMIT");
	return true;
}

static struct source *source_for(struct history *history, const char *endpoint, const int port,
                                 const char *transport, const char *name)
{
	for(unsigned int i = 0; i < history->count; i++)
	{
		struct source *s = &history->rows[i];
		if(s->port == port && !strcmp(s->endpoint, endpoint) &&
		   !strcmp(s->transport, transport) && !strcmp(s->name, name))
			return s;
	}
	if(history->count >= ArraySize(history->rows))
	{
		history->partial = true;
		return NULL;
	}
	struct source *s = &history->rows[history->count++];
	snprintf(s->endpoint, sizeof(s->endpoint), "%s", endpoint);
	snprintf(s->name, sizeof(s->name), "%s", name);
	snprintf(s->transport, sizeof(s->transport), "%s", transport);
	s->port = port;
	return s;
}

// Use portable JSON arrays for the fixed histogram bins, never native structs.
static bool read_bins(sqlite3_stmt *stmt, int col, uint32_t *bins, size_t count)
{
	if(sqlite3_column_type(stmt, col) != SQLITE_TEXT || sqlite3_column_bytes(stmt, col) > 256)
		return false;
	cJSON *array = cJSON_Parse((const char *)sqlite3_column_text(stmt, col));
	bool ok = cJSON_IsArray(array) && cJSON_GetArraySize(array) == (int)count;
	for(size_t i = 0; ok && i < count; i++)
	{
		const double n = cJSON_GetNumberValue(cJSON_GetArrayItem(array, (int)i));
		ok = n >= 0 && n <= UINT32_MAX && !isgreater(n, floor(n));
		if(ok)
			bins[i] = (uint32_t)n;
	}
	if(array)
		cJSON_Delete(array);
	return ok;
}

static bool trim(sqlite3 *db, const uint64_t hour)
{
	if(!config.database.maxDBdays.v.ui || config.misc.privacylevel.v.privacy_level >= PRIVACY_MAXIMUM)
		return dbquery(db, "DELETE FROM dns_insights") == SQLITE_OK;
	return dbquery(db, "DELETE FROM dns_insights WHERE hour <= %lld OR hour > %lld",
	               (long long)hour - history_hours(),
	               (long long)hour) == SQLITE_OK;
}

void load_dns_insights(sqlite3 *db)
{
	const uint64_t now = time(NULL) / 3600;
	// This setting restarts FTL. Clear the two histories together before
	// importing any counters, leaving the ordinary Query Log untouched.
	if(!config.database.insightsHistory.v.b)
	{
		failed = dbquery(db, "BEGIN") != SQLITE_OK ||
		         dbquery(db, "DELETE FROM upstream_attempts") != SQLITE_OK ||
		         dbquery(db, "DELETE FROM dns_insights") != SQLITE_OK ||
		         dbquery(db, "COMMIT") != SQLITE_OK;
		if(failed)
		{
			log_warn("Could not clear DNS Insights history: %s", sqlite3_errmsg(db));
			sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
		}
		return;
	}
	failed = !trim(db, now);
	if(!config.database.maxDBdays.v.ui || config.misc.privacylevel.v.privacy_level >= PRIVACY_MAXIMUM)
		failed |= dbquery(db, "DELETE FROM upstream_attempts") != SQLITE_OK;
	if(failed || !enabled())
		return;
	sqlite3_stmt *stmt = NULL;
	int rc = sqlite3_prepare_v2(db, "SELECT hour,endpoint,port,transport,name,replies,total_ms,"
	                            "max_ms,slow,errors,bogus,refresh,compared,changed,reused,timeouts,"
	                            "latency,ttl FROM dns_insights ORDER BY hour DESC", -1, &stmt, NULL);
	if(rc != SQLITE_OK)
	{
		failed = true;
		log_warn("Could not open DNS Insights: %s", sqlite3_errmsg(db));
		return;
	}
	pthread_mutex_lock(&prior_lock);
	while((rc = sqlite3_step(stmt)) == SQLITE_ROW)
	{
		const uint64_t t = sqlite3_column_int64(stmt, 0);
		const char *endpoint = (const char *)sqlite3_column_text(stmt, 1);
		const char *transport = (const char *)sqlite3_column_text(stmt, 3);
		const char *name = (const char *)sqlite3_column_text(stmt, 4);
		if(!endpoint || !transport || !name || !retained(t, now) ||
		   strlen(endpoint) >= FORWARD_UPSTREAM_MAX || strlen(name) >= UURI_HOST_MAX ||
		   strlen(transport) >= sizeof(prior.rows[0].transport))
		{
			prior.partial = true;
			continue;
		}
		struct source *s = source_for(&prior, endpoint, sqlite3_column_int(stmt, 2), transport, name);
		if(!s)
			continue;
		struct bucket *b = &s->bins[t % DNS_HISTORY_HOURS];
		struct dns_hour *h = &b->dns;
		if(!read_bins(stmt, 16, h->latency, ArraySize(h->latency)) ||
		   !read_bins(stmt, 17, h->ttl, ArraySize(h->ttl)))
		{
			prior.partial = true;
			continue;
		}
		h->hour = t;
		h->replies = sqlite3_column_int64(stmt, 5);
		h->total_ms = sqlite3_column_double(stmt, 6);
		h->max_ms = sqlite3_column_double(stmt, 7);
		h->slow = sqlite3_column_int64(stmt, 8);
		h->errors = sqlite3_column_int64(stmt, 9);
		h->bogus = sqlite3_column_int64(stmt, 10);
		h->refresh = sqlite3_column_int64(stmt, 11);
		h->compared = sqlite3_column_int64(stmt, 12);
		h->changed = sqlite3_column_int64(stmt, 13);
		b->reused = sqlite3_column_int64(stmt, 14);
		b->timeouts = sqlite3_column_int64(stmt, 15);
	}
	pthread_mutex_unlock(&prior_lock);
	sqlite3_finalize(stmt);
	loaded = rc == SQLITE_DONE;
	failed = !loaded;
	if(!loaded)
		log_warn("Could not read DNS Insights: %s", sqlite3_errmsg(db));
}

static void accumulate(struct bucket *b, const struct bucket *part)
{
	struct dns_hour *h = &b->dns;
	const struct dns_hour *p = &part->dns;
	h->replies += p->replies;
	h->total_ms += p->total_ms;
	if(p->max_ms > h->max_ms)
		h->max_ms = p->max_ms;
	h->slow += p->slow;
	h->errors += p->errors;
	h->bogus += p->bogus;
	h->refresh += p->refresh;
	h->compared += p->compared;
	h->changed += p->changed;
	b->reused += part->reused;
	b->timeouts += part->timeouts;
	for(unsigned int j = 0; j < ArraySize(h->latency); j++)
		h->latency[j] += p->latency[j];
	for(unsigned int j = 0; j < ArraySize(h->ttl); j++)
		h->ttl[j] += p->ttl[j];
}

static void merge(struct history *out, const struct bucket *part, const uint64_t now,
                  const char *endpoint, const int port, const char *transport, const char *name)
{
	const uint64_t t = part->dns.hour;
	if((!part->dns.replies && !part->dns.errors) || !retained(t, now))
		return;
	struct source *s = source_for(out, endpoint, port, transport, name);
	if(!s)
		return;
	struct bucket *b = &s->bins[t % DNS_HISTORY_HOURS];
	b->dns.hour = t;
	accumulate(b, part);
}

static struct history *snapshot(const uint64_t now)
{
	struct history *out = calloc(1, sizeof(*out));
	if(!out)
		return NULL;
	lock_shm_reader();
	const unsigned int count = counters->upstreams;
	unlock_shm();
	for(unsigned int i = 0; i < count; i++)
	{
		char endpoint[FORWARD_UPSTREAM_MAX];
		struct dns_hour bins[DNS_HISTORY_HOURS];
		lock_shm_reader();
		const upstreamsData *up = getUpstream(i, true);
		if(!up || !up->stats.replies)
		{
			unlock_shm();
			continue;
		}
		const int port = up->port;
		snprintf(endpoint, sizeof(endpoint), "%s", getstr(up->ippos));
		memcpy(bins, up->stats.history, sizeof(bins));
		unlock_shm();
		char *scheme = strstr(endpoint, "://");
		if(scheme)
			scheme[3 + strcspn(scheme + 3, "/?#")] = '\0';
		for(unsigned int j = 0; j < ArraySize(bins); j++)
			merge(out, &(struct bucket){ .dns = bins[j] }, now, endpoint, port, "", "");
	}
	for(int i = 0; ; i++)
	{
		struct upstream_uri uri;
		struct dotdoh_stats stats = { 0 };
		const char *transport;
		bool active;
		if(!dotdoh_snapshot(i, &uri, &transport, &active, &stats))
			break;
		if(!active)
			continue;
		for(unsigned int j = 0; j < ArraySize(stats.history); j++)
		{
			const struct exchange_hour *h = &stats.history[j];
			const struct bucket part = { .dns = { .hour = h->hour, .replies = h->successful, .errors = h->failed },
			                             .reused = h->reused, .timeouts = h->timeouts };
			merge(out, &part, now, uri.connect_host, uri.port, transport, uri.verify_name);
		}
	}
	pthread_mutex_lock(&prior_lock);
	out->partial |= prior.partial;
	for(unsigned int i = 0; i < prior.count && enabled(); i++)
	{
		const struct source *s = &prior.rows[i];
		for(unsigned int j = 0; j < ArraySize(s->bins); j++)
		{
			const struct bucket *b = &s->bins[j];
			if(!retained(b->dns.hour, now))
				continue;
			out->restored = true;
			merge(out, b, now, s->endpoint, s->port, s->transport, s->name);
		}
	}
	pthread_mutex_unlock(&prior_lock);
	return out;
}

static cJSON *histogram(const uint32_t *values, const size_t count)
{
	cJSON *array = cJSON_CreateArray();
	for(size_t i = 0; i < count; i++)
		cJSON_AddItemToArray(array, cJSON_CreateNumber(values[i]));
	return array;
}

static bool bind_bins(sqlite3_stmt *stmt, int col, const uint32_t *values, size_t count)
{
	cJSON *array = histogram(values, count);
	char *text = cJSON_PrintUnformatted(array);
	cJSON_Delete(array);
	return text && sqlite3_bind_text(stmt, col, text, -1, cJSON_free) == SQLITE_OK;
}

static bool write_row(sqlite3_stmt *stmt, const struct source *s, const struct bucket *b)
{
	const struct dns_hour *h = &b->dns;
	return sqlite3_reset(stmt) == SQLITE_OK &&
	       sqlite3_bind_int64(stmt, 1, h->hour) == SQLITE_OK &&
	       sqlite3_bind_text(stmt, 2, s->endpoint, -1, SQLITE_STATIC) == SQLITE_OK &&
	       sqlite3_bind_int(stmt, 3, s->port) == SQLITE_OK &&
	       sqlite3_bind_text(stmt, 4, s->transport, -1, SQLITE_STATIC) == SQLITE_OK &&
	       sqlite3_bind_text(stmt, 5, s->name, -1, SQLITE_STATIC) == SQLITE_OK &&
	       sqlite3_bind_int64(stmt, 6, h->replies) == SQLITE_OK &&
	       sqlite3_bind_double(stmt, 7, h->total_ms) == SQLITE_OK &&
	       sqlite3_bind_double(stmt, 8, h->max_ms) == SQLITE_OK &&
	       sqlite3_bind_int64(stmt, 9, h->slow) == SQLITE_OK &&
	       sqlite3_bind_int64(stmt, 10, h->errors) == SQLITE_OK &&
	       sqlite3_bind_int64(stmt, 11, h->bogus) == SQLITE_OK &&
	       sqlite3_bind_int64(stmt, 12, h->refresh) == SQLITE_OK &&
	       sqlite3_bind_int64(stmt, 13, h->compared) == SQLITE_OK &&
	       sqlite3_bind_int64(stmt, 14, h->changed) == SQLITE_OK &&
	       sqlite3_bind_int64(stmt, 15, b->reused) == SQLITE_OK &&
	       sqlite3_bind_int64(stmt, 16, b->timeouts) == SQLITE_OK &&
	       bind_bins(stmt, 17, h->latency, ArraySize(h->latency)) &&
	       bind_bins(stmt, 18, h->ttl, ArraySize(h->ttl)) &&
	       sqlite3_step(stmt) == SQLITE_DONE;
}

// Called under the query export mutex on each database interval and at shutdown.
bool save_dns_insights(sqlite3 *db)
{
	const uint64_t now = time(NULL) / 3600;
	if(!enabled())
		return trim(db, now);
	// The history can be enabled at runtime. Read the stored hours before
	// the first write so they are added to, not replaced.
	if(!loaded)
		load_dns_insights(db);
	if(!loaded)
		return false;
	struct history *out = snapshot(now);
	if(!out)
	{
		failed = true;
		return false;
	}
	sqlite3_stmt *stmt = NULL;
	const char *sql = "INSERT INTO dns_insights VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
	                  "ON CONFLICT DO UPDATE SET replies=excluded.replies,total_ms=excluded.total_ms,"
	                  "max_ms=excluded.max_ms,slow=excluded.slow,errors=excluded.errors,bogus=excluded.bogus,"
	                  "refresh=excluded.refresh,compared=excluded.compared,changed=excluded.changed,"
	                  "reused=excluded.reused,timeouts=excluded.timeouts,latency=excluded.latency,ttl=excluded.ttl "
	                  "WHERE replies!=excluded.replies OR errors!=excluded.errors";
	// Only the two most recent hours can still change after a successful
	// checkpoint. Include the preceding hour for replies crossing a boundary.
	static uint64_t last_save;
	const uint64_t first = last_save && last_save <= now ? last_save - 1 : 0;
	bool ok = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK &&
	          dbquery(db, "BEGIN") == SQLITE_OK && trim(db, now);
	for(unsigned int i = 0; ok && i < out->count; i++)
	{
		const struct source *s = &out->rows[i];
		for(unsigned int j = 0; ok && j < ArraySize(s->bins); j++)
			if(s->bins[j].dns.hour && s->bins[j].dns.hour >= first)
				ok = write_row(stmt, s, &s->bins[j]);
	}
	sqlite3_finalize(stmt);
	free(out);
	if(ok)
		ok = dbquery(db, "COMMIT") == SQLITE_OK;
	if(!ok && !sqlite3_get_autocommit(db))
		dbquery(db, "ROLLBACK");
	if(ok)
		last_save = now;
	failed = !ok;
	return ok;
}

cJSON *dns_insights_history(const uint64_t hour)
{
	cJSON *json = cJSON_CreateObject();
	struct history *out = snapshot(hour);
	cJSON_AddNumberToObject(json, "hours", history_hours());
	cJSON_AddBoolToObject(json, "configured", config.database.insightsHistory.v.b);
	cJSON_AddBoolToObject(json, "enabled", enabled() && !FTLDBerror());
	cJSON_AddBoolToObject(json, "restored", out && out->restored);
	cJSON_AddBoolToObject(json, "partial", !out || out->partial || failed);
	cJSON *upstreams = cJSON_AddArrayToObject(json, "upstreams");
	cJSON *encryption = cJSON_AddArrayToObject(json, "encryption");
	if(!out)
		return json;
	for(unsigned int i = 0; i < out->count; i++)
	{
		const struct source *s = &out->rows[i];
		const bool pool = s->transport[0] != '\0';
		struct bucket total = { 0 };
		cJSON *row = cJSON_CreateObject();
		cJSON_AddItemToArray(pool ? encryption : upstreams, row);
		cJSON_AddNumberToObject(row, "port", s->port);
		cJSON *hours = pool ? NULL : cJSON_AddArrayToObject(row, "history");
		for(unsigned int j = 0; j < DNS_HISTORY_HOURS; j++)
		{
			const struct bucket *b = &s->bins[(hour + 1 + j) % DNS_HISTORY_HOURS];
			if(!b->dns.hour)
				continue;
			accumulate(&total, b);
			if(pool)
				continue;
			cJSON *item = cJSON_CreateObject();
			cJSON_AddItemToArray(hours, item);
			cJSON_AddNumberToObject(item, "timestamp", b->dns.hour * 3600);
			cJSON_AddNumberToObject(item, "replies", b->dns.replies);
			cJSON_AddNumberToObject(item, "total_ms", b->dns.total_ms);
		}
		const struct dns_hour *h = &total.dns;
		if(pool)
		{
			cJSON_AddStringToObject(row, "transport", s->transport);
			cJSON_AddStringToObject(row, "host", s->endpoint);
			cJSON_AddStringToObject(row, "name", s->name);
			cJSON_AddNumberToObject(row, "queries_total", h->replies);
			cJSON_AddNumberToObject(row, "queries_reused", total.reused);
			cJSON_AddNumberToObject(row, "failed", h->errors);
			cJSON_AddNumberToObject(row, "timeouts", total.timeouts);
			continue;
		}
		cJSON_AddStringToObject(row, "endpoint", s->endpoint);
		cJSON_AddNumberToObject(row, "replies", h->replies);
		cJSON_AddNumberToObject(row, "total_ms", h->total_ms);
		cJSON_AddNumberToObject(row, "max_ms", h->max_ms);
		cJSON_AddNumberToObject(row, "slow", h->slow);
		cJSON_AddNumberToObject(row, "errors", h->errors);
		cJSON_AddNumberToObject(row, "bogus", h->bogus);
		cJSON_AddNumberToObject(row, "refresh_replies", h->refresh);
		cJSON_AddNumberToObject(row, "refresh_compared", h->compared);
		cJSON_AddNumberToObject(row, "refresh_changed", h->changed);
		cJSON_AddItemToObject(row, "latency", histogram(h->latency, ArraySize(h->latency)));
		cJSON_AddItemToObject(row, "ttl", histogram(h->ttl, ArraySize(h->ttl)));
	}
	free(out);
	return json;
}
