/* Pi-hole FTL, (c) 2026 Pi-hole, LLC. Licensed under the EUPL.
 * Upstream observations. No packet contents, client addresses or names. */
#include "FTL.h"
#include "database/attempts.h"
#include "database/common.h"
#include "config/config.h"
#include "datastructure.h"
#include "shmem.h"
#include "dotdoh/proxy.h"
#include "dotdoh/registry.h"
#include "log.h"
#include <pthread.h>
#include <time.h>

// The UDP event loop and proxy workers submit events. The database runs in
// other threads. Never hold this lock during SQLite work, I/O or SHM lookup.
#define INITIAL_CAPACITY 32768
#define MAX_CAPACITY (UINT16_MAX + 1U)
#define SETTLE_US (REPLY_TIMEOUT * 1000000ULL)
struct attempt {
	uint64_t ticket, start, sent, exchange, duration;
	sqlite3_int64 query;
	// A previous send can only be linked while it is still in the ring.
	uint32_t back, number;
	uint16_t source, udp_fd;
	uint8_t upstream;
	uint8_t kind:7, rejected:1;
	int8_t code; // Four-bit header RCODE or -1
	bool parallel:1, selected:1, truncated:1, failed:1, ended:1, timeout:1, claimed:1, more:1;
};

struct destination {
	char address[INET6_ADDRSTRLEN + 1], endpoint[512];
	int port, real_port;
};

#define MAX_RESOLVERS 128
static struct destination destinations[MAX_RESOLVERS + DOTDOH_MAX_UPSTREAMS];
_Static_assert(ArraySize(destinations) <= UINT8_MAX + 1U, "Upstream index too small");
// Linux backs the extra slots on first use. A ticket-to-slot index lets
// the ring grow after wrapping without copying live entries under guard.
static struct attempt ring[MAX_CAPACITY];
static uint16_t slots[MAX_CAPACITY];
static unsigned int capacity = INITIAL_CAPACITY;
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
	struct attempt *a = &ring[slots[ticket % MAX_CAPACITY]];
	return ticket && a->ticket == ticket ? a : NULL;
}

static struct attempt *previous(const struct attempt *a)
{
	return a->back ? find(a->ticket - a->back) : NULL;
}

// Called with guard held. Reuse an exported slot whenever possible. A
// burst can grow the live window, but ordinary turnover never does.
static struct attempt *reserve_attempt(const uint64_t ticket)
{
	unsigned int index = ticket - 1;
	if(ticket > capacity)
	{
		const uint64_t oldest = ticket - capacity;
		index = slots[oldest % MAX_CAPACITY];
		if(oldest > saved && config.database.insightsHistory.v.b && config.database.maxDBdays.v.ui &&
		   config.misc.privacylevel.v.privacy_level < PRIVACY_MAXIMUM)
		{
			if(capacity < MAX_CAPACITY)
				index = capacity++;
			else
				dropped++;
		}
	}
	slots[ticket % MAX_CAPACITY] = index;
	return &ring[index];
}

// The proxy can wake before the post-send logging hook. Retain the
// worker's observation briefly in that case, even if it already finished.
// Never wait for the other thread. A collision discards the observation.
#define EARLY (UINT64_C(1) << 63)
static struct early_exchange {
	uint64_t token, ticket, start, end;
	char address[INET_ADDRSTRLEN];
	uint16_t wire, source;
	int port, code;
	bool truncated, timeout;
} early[512];
static uint64_t generation;

static void complete(struct attempt *a, const uint64_t now, const int code,
                     const bool truncated, const bool timeout)
{
	a->duration = now - a->start;
	a->code = code;
	a->truncated = truncated;
	a->failed = code < 0;
	a->timeout = a->failed && timeout;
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
	if(upstream < 0 || upstream >= MAX_RESOLVERS)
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

	// Only encrypted forwards need a source port to pair the loopback
	// request. No extra system call for ordinary plaintext DNS.
	struct sockaddr_in local = { 0 };
	socklen_t len = sizeof(local);
	const bool encrypted = strstr(d->endpoint, "://") != NULL;
	if(fd >= 0 && encrypted &&
	   getsockname(fd, (struct sockaddr *)&local, &len) != 0)
		local.sin_port = 0;

	const uint64_t sent = (uint64_t)(now * 1000000);
	const uint64_t start = monotonic_us();
	pthread_mutex_lock(&guard);
	const uint64_t ticket = ++issued;
	struct attempt *a = reserve_attempt(ticket);
	struct attempt *prev = find(latest[wire]);
	if(prev == a || (prev && (prev->query != query || prev->ended)))
		prev = NULL;
	if(prev)
		prev->parallel = prev->more = true;
	*a = (struct attempt){
		.ticket = ticket, .back = prev ? ticket - prev->ticket : 0,
		.query = query, .exchange = prev ? prev->exchange : sent,
		.sent = sent, .start = start, .upstream = upstream, .kind = kind,
		.source = ntohs(local.sin_port),
		.udp_fd = fd >= 0 && fd < UINT16_MAX && !encrypted ? fd : UINT16_MAX,
		.number = prev ? prev->number + 1 : 1, .parallel = prev != NULL, .code = -1
	};
	if(a->source)
	{
		struct early_exchange *e = &early[(wire ^ a->source ^ port) % ArraySize(early)];
		if(e->token && !e->ticket && e->wire == wire && e->source == a->source &&
		   e->port == port && !strcmp(e->address, address) && start <= e->start + 100000)
		{
			a->claimed = true;
			if(e->start < start)
				a->start = e->start;
			e->ticket = ticket;
			if(e->end)
				complete(a, e->end, e->code, e->truncated, e->timeout);
		}
	}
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
	for(struct attempt *a = find(latest[wire]); a; a = previous(a))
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

// Only the current round can own a socket. Bind the observation to the
// send now, before dnsmasq can reuse either the wire ID or the descriptor.
uint64_t attempt_late_ticket(const uint64_t ticket, const int fd)
{
	uint64_t match = 0;
	pthread_mutex_lock(&guard);
	for(struct attempt *a = find(ticket); a && a->parallel && !a->ended; a = previous(a))
		if(a->udp_fd == fd && fd < UINT16_MAX)
		{
			if(a->code < 0 && a->ticket > saved)
				match = a->ticket;
			break;
		}
	pthread_mutex_unlock(&guard);
	return match;
}

// Return the first observed packet time of this round only when we can
// also match its selected reply. Proxy timeouts are not packets.
uint64_t attempt_selected(const uint64_t ticket, const int upstream, const bool rejected)
{
	pthread_mutex_lock(&guard);
	uint64_t first = 0;
	bool selected = false;
	for(struct attempt *a = find(ticket); a; a = previous(a))
	{
		if(a->code < 0 || a->ended)
			continue;
		if(!first || first > a->start + a->duration)
			first = a->start + a->duration;
		if(!selected && a->upstream == upstream)
		{
			a->selected = selected = true;
			a->rejected = rejected;
		}
	}
	pthread_mutex_unlock(&guard);
	return selected ? first : 0;
}

// Bind the ticket before the exchange. A later wire ID reuse cannot
// redirect completion to a new request after a different server won.
uint64_t attempt_proxy_start(const uint16_t wire, const char *address, const int port,
                             const uint16_t source)
{
	uint64_t ticket = 0;
	pthread_mutex_lock(&guard);
	for(struct attempt *a = find(latest[wire]); a; a = previous(a))
	{
		const struct destination *d = &destinations[a->upstream];
		if(d->port == port && !strcmp(d->address, address) && a->source == source &&
		   source && !a->claimed && !a->ended && a->code < 0 && a->ticket > saved)
		{
			a->claimed = true;
			ticket = a->ticket;
			break;
		}
	}
	if(!ticket && source)
	{
		const unsigned int index = (wire ^ source ^ port) % ArraySize(early);
		ticket = EARLY | (++generation * ArraySize(early)) | index;
		struct early_exchange *e = &early[index];
		*e = (struct early_exchange){ .token = ticket, .wire = wire, .port = port,
		                              .source = source, .start = monotonic_us() };
		snprintf(e->address, sizeof(e->address), "%s", address);
	}
	pthread_mutex_unlock(&guard);
	return ticket;
}

// TCP forwards are logged by dnsmasq after the exchange. Keep the
// measured proxy leg separate, with no guessed client or selection.
uint64_t attempt_stream(const int index, const char *address, const int port)
{
	if(index < 0 || index >= DOTDOH_MAX_UPSTREAMS ||
	   config.misc.privacylevel.v.privacy_level >= PRIVACY_MAXIMUM)
		return 0;
	const unsigned int upstream = MAX_RESOLVERS + index;
	struct destination *d = &destinations[upstream];
	const uint64_t sent = (uint64_t)(double_time() * 1000000);
	pthread_mutex_lock(&guard);
	if(!d->port)
	{
		if(!dotdoh_uri_for_listener(address, port, d->endpoint, sizeof(d->endpoint), &d->real_port))
		{
			pthread_mutex_unlock(&guard);
			return 0;
		}
		char *scheme = strstr(d->endpoint, "://");
		if(scheme)
			scheme[3 + strcspn(scheme + 3, "/?#")] = '\0';
		d->port = port;
	}
	const uint64_t ticket = ++issued;
	struct attempt *a = reserve_attempt(ticket);
	*a = (struct attempt){ .ticket = ticket, .query = -1, .kind = ATT_STREAM,
	                       .exchange = sent, .sent = sent, .start = monotonic_us(), .upstream = upstream,
	                       .code = -1, .number = 1 };
	pthread_mutex_unlock(&guard);
	return ticket;
}

void attempt_finish(const uint64_t ticket, const int code, const bool truncated, const bool timeout)
{
	const uint64_t now = monotonic_us();
	pthread_mutex_lock(&guard);
	uint64_t linked = ticket;
	if(ticket & EARLY)
	{
		struct early_exchange *e = &early[ticket % ArraySize(early)];
		linked = 0;
		if(e->token == ticket)
		{
			e->end = now;
			e->code = code;
			e->truncated = truncated;
			e->timeout = timeout;
			linked = e->ticket;
		}
	}
	struct attempt *a = find(linked);
	if(a && linked > saved)
		complete(a, now, code, truncated, timeout);
	pthread_mutex_unlock(&guard);
}

static bool write_attempt(sqlite3_stmt *stmt, const struct attempt *a)
{
	const struct destination *d = &destinations[a->upstream];
	const char *purpose = a->kind == ATT_REFRESH ? "refresh" :
	                      a->kind == ATT_VALIDATION ? "validation" :
	                      a->kind == ATT_STREAM ? "proxy_tcp" : "client";
	const char *result = a->timeout ? "timeout" : a->failed ? "transport" : a->code < 0 ? "unobserved" :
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
		// Proxy rows share query and attempt numbers. A rare duplicate
		// send time must not stall the export cursor.
		ok = sqlite3_prepare_v2(db, "INSERT OR IGNORE INTO upstream_attempts VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
		                        -1, &stmt, NULL) == SQLITE_OK;
	while(ok && enabled && pos < end)
	{
		struct attempt batch[64];
		size_t n = 0;
		bool wait = false;
		pthread_mutex_lock(&guard);
		if(issued - pos > capacity)
			pos = issued - capacity;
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

struct totals {
	unsigned int sent, replies, selected, parallel, pending, unobserved, failed, timeouts;
	unsigned int compared, earlier, different, peer_failed;
	uint64_t total, max;
};

// Only compare two distinct destinations in one forwarding round.
static void compare_pair(const struct attempt *a, const struct attempt *b, struct totals *rows)
{
	if(!b || a->kind != ATT_CLIENT || b->kind != ATT_CLIENT || a->upstream == b->upstream ||
	   a->selected == b->selected || a->truncated || b->truncated || a->ended)
		return;
	const struct attempt *chosen = a->selected ? a : b;
	const struct attempt *other = a->selected ? b : a;
	struct totals *t = &rows[chosen->upstream];
	if(other->code >= 0 && chosen->code != other->code)
		t->different++;
	// Keep wire-code differences visible. A reply rejected by local
	// validation cannot establish a timing benefit for the client.
	else if(!chosen->rejected && (chosen->code == 0 || chosen->code == 3))
	{
		if(other->failed)
			t->peer_failed++;
		else if(other->code == chosen->code)
		{
			t->compared++;
			t->earlier += chosen->start + chosen->duration + 100000 < other->start + other->duration;
		}
	}
}

// Work is bounded independently of Query Log size. Release the lock
// between batches. No allocation, JSON or database calls under the lock.
cJSON *attempt_snapshot(void)
{
	cJSON *out = cJSON_CreateObject();
	cJSON *servers = cJSON_AddArrayToObject(out, "servers");
	struct totals totals[ArraySize(destinations)] = { 0 };
	const uint64_t now = monotonic_us();
	pthread_mutex_lock(&guard);
	const uint64_t end = issued, lost = dropped;
	const unsigned int limit = capacity;
	pthread_mutex_unlock(&guard);
	const uint64_t first = end > limit ? end - limit : 0;
	bool partial = first || lost;
	for(uint64_t pos = first; pos < end; )
	{
		pthread_mutex_lock(&guard);
		const uint64_t stop = pos + 64 < end ? pos + 64 : end;
		while(pos < stop)
		{
			const struct attempt *a = find(++pos);
			if(!a)
			{
				partial = true;
				continue;
			}
			struct totals *t = &totals[a->upstream];
			t->sent++;
			t->parallel += a->parallel;
			t->selected += a->selected;
			if(a->failed)
			{
				t->failed++;
				t->timeouts += a->timeout;
			}
			else if(a->code >= 0)
			{
				t->replies++;
				t->total += a->duration;
				if(a->duration > t->max)
					t->max = a->duration;
			}
			else if(a->start + SETTLE_US > now)
				t->pending++;
			else
				t->unobserved++;
			if(a->number == 2 && !a->more && a->back && a->ticket - a->back > first)
				compare_pair(a, previous(a), totals);
		}
		pthread_mutex_unlock(&guard);
	}
	cJSON_AddNumberToObject(out, "capacity", limit);
	cJSON_AddNumberToObject(out, "dropped", lost);
	cJSON_AddBoolToObject(out, "partial", partial);
	for(unsigned int i = 0; i < ArraySize(destinations); i++)
	{
		const struct totals *t = &totals[i];
		if(!t->sent)
			continue;
		cJSON *row = cJSON_CreateObject();
		cJSON_AddItemToArray(servers, row);
		cJSON_AddStringToObject(row, "endpoint", destinations[i].endpoint);
		cJSON_AddNumberToObject(row, "port", destinations[i].real_port);
		cJSON_AddBoolToObject(row, "tcp", i >= MAX_RESOLVERS);
#define FIELD(name) cJSON_AddNumberToObject(row, #name, t->name)
		FIELD(sent);
		FIELD(replies);
		FIELD(selected);
		FIELD(parallel);
		FIELD(pending);
		FIELD(unobserved);
		FIELD(failed);
		FIELD(timeouts);
		FIELD(compared);
		FIELD(earlier);
		FIELD(different);
		FIELD(peer_failed);
#undef FIELD
		cJSON_AddNumberToObject(row, "total_ms", t->total / 1000.0);
		cJSON_AddNumberToObject(row, "max_ms", t->max / 1000.0);
	}
	return out;
}
