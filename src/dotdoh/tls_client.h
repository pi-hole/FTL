/* Pi-hole: A black hole for Internet advertisements
*  (c) 2026 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  Outbound TLS client for encrypted upstreams (DoT/DoH)
*
*  Public interface of the strict, fail-closed OpenSSL client that talks to the
*  real upstream resolver and never falls back to plaintext. Each upstream owns a
*  connection pool that serves many concurrent exchanges over a bounded set of
*  keep-alive connections, with TLS 1.3 session resumption.
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */

#ifndef DOTDOH_TLS_CLIENT_H
#define DOTDOH_TLS_CLIENT_H

#include <stdbool.h>
#include <stdint.h>
#include <time.h>
#include <stddef.h>
#include <stdatomic.h>
#include <sys/types.h>

#include "upstream_uri.h"

// Per-upstream connection pool. Opaque: all the connection, session and
// concurrency state lives inside the implementation.
struct tls_pool; // opaque

// Exchange outcomes by UTC hour, independent of the DNS reply selected by FTL.
struct exchange_hour {
	uint64_t hour, successful, failed, reused, timeouts;
};

// Diagnostic counters, one set per upstream pool. Snapshotted under debug.dotdoh
// to assess keep-alive effectiveness and how often the session-resumption edge
// case (a full handshake despite an available ticket) actually happens.
struct dotdoh_stats {
	unsigned long long queries_reused; // successful exchanges after the first
	unsigned long long failed;         // exhausted exchanges, including timeouts
	unsigned long long timeouts;       // budget expired on a failed exchange
	unsigned long long setup_failed;   // attempts, possibly more than one per exchange
	unsigned long long setup_ms;       // connection through verified handshake, successes only
	unsigned long long queries_total;             // exchanges that succeeded
	unsigned long long sessions_closed;           // connections torn down
	unsigned long long queries_per_session_sum;   // sum of per-conn served counts
	unsigned long long queries_per_session_max;   // deepest single-conn reuse
	unsigned long long handshakes_resumed;         // SSL_session_reused() == 1
	unsigned long long handshakes_fresh_cold;      // full, no ticket to try (expected)
	unsigned long long handshakes_full_fallback;   // full despite a ticket (edge case)
	unsigned long long conns_opened;               // fresh connections established
	unsigned long long conns_reaped_idle;          // closed as (likely) idle-dead
	unsigned long long conns_dead_on_reuse;        // reuse hit a dead connection
	struct exchange_hour history[24];
	// Sparse samples for comparison with Query Log times, local to this run.
	struct exchange_failure {
		time_t at;
		unsigned int setup, exchanges;
	} failures[32];
	unsigned int latest;
};

// Called under the same pool lock as the totals. Track attempts separately
// from completed failures: a retry can succeed within the same exchange.
static inline struct exchange_failure *failure_second(struct dotdoh_stats *stats, const time_t now)
{
	struct exchange_failure *event = &stats->failures[stats->latest];
	if(event->at != now)
	{
		stats->latest = (stats->latest + 1) % (sizeof(stats->failures) / sizeof(*stats->failures));
		event = &stats->failures[stats->latest];
		*event = (struct exchange_failure){ .at = now };
	}
	return event;
}

static inline void record_setup_failure(struct dotdoh_stats *stats)
{
	stats->setup_failed++;
	failure_second(stats, time(NULL))->setup++;
}

// A worker handles one exchange at a time. Pool counters cannot identify
// which worker hit its deadline when exchanges overlap.
extern _Thread_local bool exchange_timed_out;

// Called with the pool locked, once per exchange, after any internal retries.
static inline void record_exchange(struct dotdoh_stats *stats, const bool success,
                                   const bool reused, const bool timeout)
{
	exchange_timed_out = timeout;
	const time_t now = time(NULL);
	if(!success)
		failure_second(stats, now)->exchanges++;
	const uint64_t hour = (uint64_t)now / 3600;
	struct exchange_hour *h = &stats->history[hour % (sizeof(stats->history) / sizeof(*stats->history))];
	if(h->hour != hour)
		*h = (struct exchange_hour){ .hour = hour };
	stats->queries_total += success;
	stats->queries_reused += reused;
	stats->failed += !success;
	stats->timeouts += timeout;
	h->successful += success;
	h->reused += reused;
	h->failed += !success;
	h->timeouts += timeout;
}

// Failed connection attempts to one upstream, logged at most once a minute.
// Zeroed memory is a valid initial state.
struct upstream_failures {
	_Atomic uint32_t last;        // when a failure was logged last (monotonic seconds)
	_Atomic unsigned int skipped; // failures not logged since then
	atomic_bool failing;          // a failure was logged and no attempt succeeded since
};
void upstream_failed(struct upstream_failures *f, const char *format, ...) __attribute__((format(printf, 2, 3)));
void upstream_connected(struct upstream_failures *f, const struct upstream_uri *u);

// Build the shared, read-only-after-init SSL_CTX: trust store (ca_file NULL
// selects the system bundle), fail-closed verification and the client session
// cache used for resumption. Returns true on success. Idempotent.
bool tls_client_global_init(const char *ca_file);
void tls_client_global_free(void);

// Why the handshake on this connection failed, for the log
struct ssl_st;
const char *tls_handshake_error(const struct ssl_st *ssl, bool timed_out);

// Create / destroy a per-upstream pool. max_conns bounds the concurrent
// connections to this upstream. The pool copies *u.
struct tls_pool *tls_pool_new(const struct upstream_uri *u, int max_conns) __attribute__((malloc));
void tls_pool_free(struct tls_pool *p);

// Perform one DNS exchange for this pool's upstream, borrowing (or establishing)
// a connection. query/qlen is the DNS wire message; the answer is written into
// answer[answer_sz]. Returns the answer length, or -1 on any failure (the caller
// drops the query so dnsmasq fails over). Thread-safe: many workers may call this
// on the same pool concurrently. Fail-closed.
ssize_t tls_pool_exchange(struct tls_pool *p, const uint8_t *query, size_t qlen,
                          uint8_t *answer, size_t answer_sz);

// Snapshot this pool's diagnostic counters into *out.
void tls_pool_get_stats(struct tls_pool *p, struct dotdoh_stats *out);

#endif // DOTDOH_TLS_CLIENT_H
