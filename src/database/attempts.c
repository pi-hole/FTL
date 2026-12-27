/* Pi-hole FTL, (c) 2026 Pi-hole, LLC. Licensed under the EUPL.
 * Upstream observations. No packet contents, client addresses or names. */
#include "FTL.h"
#include "database/attempts.h"
#include "database/common.h"
#include "config/config.h"
#include "datastructure.h"
#include "shmem.h"
#include <pthread.h>
#include <time.h>

// Only the UDP event loop submits sends. The proxy and database run in
// other threads. Never hold this lock during SQLite work, I/O or SHM lookup.
#define ATTEMPT_CAPACITY 32768
#define SETTLE_US 30000000ULL
struct attempt {
	uint64_t ticket, previous, start, sent, exchange, duration;
	sqlite3_int64 query;
	int upstream, code;
	unsigned int number;
	enum attempt_kind kind;
	bool parallel, selected, truncated, failed, ended;
};

struct destination {
	char address[INET6_ADDRSTRLEN + 1], endpoint[512];
	int port, real_port;
};

static struct destination destinations[128];
static struct attempt ring[ATTEMPT_CAPACITY];
static uint64_t latest[UINT16_MAX + 1U], issued, saved, dropped;
static pthread_mutex_t guard = PTHREAD_MUTEX_INITIALIZER;

static uint64_t monotonic_us(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
}

static struct attempt *find(const uint64_t ticket)
{
	struct attempt *a = &ring[ticket % ATTEMPT_CAPACITY];
	return ticket && a->ticket == ticket ? a : NULL;
}

// dnsmasq allocates a unique wire ID among outstanding UDP forwards.
// Each retry starts a new round. Never match new traffic by wire ID alone
// after dnsmasq has released the forward.
void attempt_retry(const uint16_t wire)
{
	pthread_mutex_lock(&guard);
	struct attempt *a = find(latest[wire]);
	if(a)
		a->ended = true;
	pthread_mutex_unlock(&guard);
}

// Called under the SHM lock. Upstream IDs are stable until process exit.
uint64_t attempt_sent(const uint16_t wire, const sqlite3_int64 query, const int upstream,
                      const enum attempt_kind kind, const char *address, const int port,
                      const int fd, const double now)
{
	(void)fd;
	if(upstream < 0 || (unsigned int)upstream >= ArraySize(destinations))
	{
		pthread_mutex_lock(&guard);
		dropped++;
		latest[wire] = 0;
		pthread_mutex_unlock(&guard);
		return 0;
	}
	struct destination *d = &destinations[upstream];
	if(!d->port)
	{
		const upstreamsData *up = getUpstream(upstream, true);
		if(!up)
			return 0;
		snprintf(d->address, sizeof(d->address), "%s", address);
		snprintf(d->endpoint, sizeof(d->endpoint), "%s", getstr(up->ippos));
		char *scheme = strstr(d->endpoint, "://");
		if(scheme)
			scheme[3 + strcspn(scheme + 3, "/?#")] = '\0';
		d->real_port = up->port;
		d->port = port;
	}

	const uint64_t sent = (uint64_t)(now * 1000000);
	const uint64_t start = monotonic_us();
	pthread_mutex_lock(&guard);
	const uint64_t ticket = ++issued;
	struct attempt *a = &ring[ticket % ATTEMPT_CAPACITY];
	struct attempt *prev = find(latest[wire]);
	if(prev == a || (prev && (prev->query != query || prev->ended)))
		prev = NULL;
	if(prev)
		prev->parallel = true;
	if(a->ticket > saved)
		dropped++;
	*a = (struct attempt){
		.ticket = ticket, .previous = prev ? prev->ticket : 0,
		.query = query, .exchange = prev ? prev->exchange : sent,
		.sent = sent, .start = start, .upstream = upstream, .kind = kind,
		.number = prev ? prev->number + 1 : 1, .parallel = prev != NULL, .code = -1
	};
	latest[wire] = ticket;
	pthread_mutex_unlock(&guard);
	return ticket;
}

// reply_query has verified the outstanding question, socket and source.
// The log ID is assigned later, so use the still-live wire ID here.
void attempt_received(const uint16_t wire, const char *address, const int port,
                      const int code, const bool truncated)
{
	const uint64_t now = monotonic_us();
	pthread_mutex_lock(&guard);
	for(struct attempt *a = find(latest[wire]); a; a = find(a->previous))
	{
		const struct destination *d = &destinations[a->upstream];
		if(d->port == port && !strcmp(d->address, address))
		{
			if(a->code < 0 && !a->ended)
			{
				a->duration = now - a->start;
				a->code = code;
				a->truncated = truncated;
			}
			break;
		}
	}
	pthread_mutex_unlock(&guard);
}

void attempt_selected(const uint64_t ticket, const int upstream)
{
	pthread_mutex_lock(&guard);
	for(struct attempt *a = find(ticket); a; a = find(a->previous))
		if(a->upstream == upstream && a->code >= 0)
		{
			a->selected = true;
			break;
		}
	pthread_mutex_unlock(&guard);
}

static bool write_attempt(sqlite3_stmt *stmt, const struct attempt *a)
{
	const struct destination *d = &destinations[a->upstream];
	const char *purpose = a->kind == ATT_REFRESH ? "refresh" :
	                      a->kind == ATT_VALIDATION ? "validation" : "client";
	const char *result = a->failed ? "transport" : a->code < 0 ? "unobserved" :
	                     a->truncated ? "truncated" : "reply";
	return sqlite3_reset(stmt) == SQLITE_OK && sqlite3_clear_bindings(stmt) == SQLITE_OK &&
	       sqlite3_bind_int64(stmt, 1, a->sent) == SQLITE_OK &&
	       sqlite3_bind_int64(stmt, 2, a->query) == SQLITE_OK &&
	       sqlite3_bind_int(stmt, 3, a->number) == SQLITE_OK &&
	       sqlite3_bind_int64(stmt, 4, a->exchange) == SQLITE_OK &&
	       sqlite3_bind_text(stmt, 5, d->endpoint, -1, SQLITE_STATIC) == SQLITE_OK &&
	       sqlite3_bind_int(stmt, 6, d->real_port) == SQLITE_OK &&
	       sqlite3_bind_text(stmt, 7, purpose, -1, SQLITE_STATIC) == SQLITE_OK &&
	       sqlite3_bind_int(stmt, 8, a->parallel) == SQLITE_OK &&
	       sqlite3_bind_int(stmt, 9, a->selected) == SQLITE_OK &&
	       sqlite3_bind_text(stmt, 10, result, -1, SQLITE_STATIC) == SQLITE_OK &&
	       (!(a->failed || a->code >= 0) || sqlite3_bind_int64(stmt, 11, a->duration) == SQLITE_OK) &&
	       (a->code < 0 || sqlite3_bind_int(stmt, 12, a->code) == SQLITE_OK) &&
	       sqlite3_step(stmt) == SQLITE_DONE;
}

// The database worker owns the export cursor. On a failed transaction
// leave it in place. Wraparound loses samples, never stalls forwarding.
bool save_attempts(sqlite3 *db, const bool final)
{
	const bool enabled = config.database.maxDBdays.v.ui &&
	                     config.misc.privacylevel.v.privacy_level < PRIVACY_MAXIMUM;
	const long long now = (long long)time(NULL) * 1000000;
	const long long retention = config.webserver.api.maxHistory.v.ui;
	const long long cutoff = now - (retention < 86400 ? retention : 86400) * 1000000;
	const uint64_t at = monotonic_us();
	pthread_mutex_lock(&guard);
	const uint64_t end = issued;
	uint64_t pos = saved;
	pthread_mutex_unlock(&guard);
	sqlite3_stmt *stmt = NULL;
	if(dbquery(db, "BEGIN") != SQLITE_OK)
		return false;
	bool ok = dbquery(db, "DELETE FROM upstream_attempts WHERE sent_us < %lld",
	                  enabled ? cutoff : (long long)INT64_MAX) == SQLITE_OK;
	if(ok && enabled && pos < end)
		ok = sqlite3_prepare_v2(db, "INSERT INTO upstream_attempts VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
		                        -1, &stmt, NULL) == SQLITE_OK;
	while(ok && enabled && pos < end)
	{
		struct attempt batch[64];
		size_t n = 0;
		bool wait = false;
		pthread_mutex_lock(&guard);
		if(issued - pos > ATTEMPT_CAPACITY)
			pos = issued - ATTEMPT_CAPACITY;
		while(pos < end && n < ArraySize(batch))
		{
			const struct attempt *a = find(pos + 1);
			if(!a || (!final && a->start + SETTLE_US > at))
			{
				wait = true;
				break;
			}
			batch[n++] = *a;
			pos++;
		}
		pthread_mutex_unlock(&guard);
		for(size_t i = 0; ok && i < n; i++)
			if(batch[i].sent >= (uint64_t)cutoff)
				ok = write_attempt(stmt, &batch[i]);
		if(wait)
			break;
	}
	sqlite3_finalize(stmt);
	if(!ok || dbquery(db, "COMMIT") != SQLITE_OK)
	{
		sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
		return false;
	}
	pthread_mutex_lock(&guard);
	saved = enabled && pos < end ? pos : end;
	pthread_mutex_unlock(&guard);
	return true;
}
