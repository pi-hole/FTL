/* Pi-hole: A black hole for Internet advertisements
*  (c) 2026 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  Inbound DoQ (DNS-over-QUIC, RFC 9250) listener - event-driven
*
*  DoQ carries DNS on QUIC streams with the same 2-byte length prefix DoT uses,
*  one query per client-initiated bidirectional stream. It is neither HTTP nor
*  TCP, so it gets its own listener on UDP/853 next to the DoT listener on
*  TCP/853 (different transports may share a port number).
*
*  Like the DoT listener this is a single-threaded event loop: OpenSSL owns the
*  QUIC transport (handshake, loss recovery, flow control, address validation)
*  while every in-flight query is a small non-blocking state machine (read query
*  -> resolve over a non-blocking loopback socket -> write answer -> FIN),
*  multiplexed with poll(). A slow resolve therefore never stalls another
*  connection, and a flood costs a bounded state record rather than a thread.
*
*  The decrypted query is resolved through the shared loopback handoff to dnsmasq
*  (the same private-EDNS attribution as the DoT and DoH paths) and the answer is
*  padded per RFC 8467 when the downstream client asked for it. Here "client" is
*  always that downstream device, never our own QUIC-client role (the outbound
*  side in doq_client.c).
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */

#include "FTL.h"
#include "log.h"
#include "server.h"
// dot_frame/dot_deframe (RFC 9250 reuses the DoT framing), DNS_MSG_MAX
#include "framing.h"
// edns_pad_response(), edns_has_padding_option(), edns_has_option()
#include "edns_pad.h"
// global config (webserver.tls.cert, dns.port)
#include "config/config.h"
// tls_apply_server_policy()
#include "webserver/x509.h"
// killed, thread_names
#include "signals.h"

#if defined(HAVE_TLS) && defined(HAVE_QUIC)

#include <openssl/quic.h>
#include <openssl/bio.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/stat.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <stdlib.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <sys/prctl.h>
#include <time.h>

// ALPN token for DNS-over-QUIC (RFC 9250 Sec. 4.1). QUIC mandates ALPN, so a
// client that does not offer it is rejected during the handshake.
#define DOQ_ALPN_STR "doq"

// Application error codes (RFC 9250 Sec. 4.3).
#define DOQ_NO_ERROR         0x0
#define DOQ_INTERNAL_ERROR   0x1
#define DOQ_PROTOCOL_ERROR   0x2
#define DOQ_EXCESSIVE_LOAD   0x4

// Cap concurrent QUIC connections so a flood cannot exhaust memory.
#define DOQ_MAX_CONNS 64
// Cap concurrent connections from a single source IP so one address cannot hold
// every connection slot (a host with several addresses still can).
#define DOQ_MAX_CONNS_PER_IP 16
// Cap in-flight queries across all connections. Each holds ~192 KiB of pooled
// I/O buffers plus one loopback socket to dnsmasq, so this - not the connection
// count - is what bounds the listener's footprint and its load on dnsmasq.
#define DOQ_MAX_STREAMS 32
// Most concurrent streams all connections from one source IP may hold
// together, so that one address cannot take every slot of DOQ_MAX_STREAMS, the
// way DoT leaves half of its connection slots to other clients. A stream beyond
// a cap is accepted once a slot frees; until then it waits in OpenSSL.
#define DOQ_MAX_STREAMS_PER_SOURCE (DOQ_MAX_STREAMS / 2)
// Most streams a client may have open on one connection that FTL has not taken
// yet: OpenSSL's fixed limit of 100 bidirectional streams, which grows by one
// for every stream FTL takes.
#define DOQ_PEER_MAX_STREAMS 100
// Most streams that may wait for a slot, from one source IP and across all
// connections; a stream beyond them is reset with DOQ_EXCESSIVE_LOAD. One
// address may have as many waiting as one connection can, so the per-address
// cap never resets a client that opens only bidirectional streams on a single
// connection, however large its burst (unidirectional ones count as well); it
// bounds clients that spread their streams over several connections. A
// waiting stream keeps the data the client sent on it in OpenSSL, 7 to 20 KB
// for a query, so these keep the waiting queries to a few MB. Streams that
// carry more are bounded only by OpenSSL's initial flow-control window of
// 768 KB per connection. As with the connection slots it takes four addresses
// to fill the waiting slots, so the queries of other clients still wait for a
// slot when two addresses hold all of those in flight.
#define DOQ_MAX_WAITING_PER_SOURCE DOQ_PEER_MAX_STREAMS
#define DOQ_MAX_WAITING (4 * DOQ_MAX_WAITING_PER_SOURCE)
// Wall-clock budgets for one query, swept on each poll wake-up: the first
// bounds the read phase and the second, armed once the query has been read,
// the resolve+write phase, so neither a slow-drip stream nor a hung resolve can
// pin a slot. A DoQ query arrives in one or two datagrams, so a stream that
// still has not delivered it after a few seconds is not going to.
#define DOQ_READ_TIMEOUT_S 3
#define DOQ_QUERY_TIMEOUT_S 10
// Absolute cap on a whole connection's lifetime, independent of activity. When
// it runs out the connection is closed with DOQ_NO_ERROR at its first quiet
// moment (see DOQ_QUIET_MS), so the client learns about it from the connection
// close rather than from a lost query. Together with the stream caps, the idle
// cap and DOQ_MAX_CONN_STREAMS this bounds a connection.
#define DOQ_CONN_MAX_LIFETIME_S 120
// Most streams a connection takes from its accept queue, answered or not,
// before it retires as at the end of its lifetime. OpenSSL keeps about 340
// bytes of every stream it handed out until the connection is freed, and each
// one taken lets the client open another, so this bounds that memory to about
// 340 KB per connection. A client asking more queries than this in less than
// DOQ_CONN_MAX_LIFETIME_S opens its next connection sooner.
#define DOQ_MAX_CONN_STREAMS 1000
// A connection past its stream budget or its lifetime is closed with
// DOQ_NO_ERROR at its first quiet moment: no query in flight or queued, and no
// stream taken for this long (ms). A burst its client sent before is answered
// in full, and a client asking less often learns about the close before its
// next query. A connection that is never quiet retires instead (see
// doq_reap()): once it took DOQ_PEER_MAX_STREAMS streams beyond its budget, as
// many as its client could open before learning about it, or
// DOQ_RETIRE_GRACE_S after its lifetime.
#define DOQ_QUIET_MS 200
#define DOQ_RETIRE_GRACE_S 10
// Idle cap: a connection without an in-flight query is closed after this long,
// so parked connections do not hold slots.
#define DOQ_CONN_IDLE_TIMEOUT_S 30
// Most a closing connection keeps its slot (ms). OpenSSL sends the
// CONNECTION_CLOSE once the answers already written are acknowledged, and
// reports the connection terminated after its closing period (three PTOs); a
// peer that stops acknowledging gets the close without that flush when this
// runs out.
#define DOQ_CLOSE_TIMEOUT_MS 1000
// Most connections refused by conn_new() that are kept until their handshake
// is complete, and how long one is kept for that (ms), see conn_refuse(). A
// refused connection is freed at most DOQ_CLOSE_TIMEOUT_MS after that, and a
// refusal beyond DOQ_MAX_REFUSED closes the connection at once.
#define DOQ_MAX_REFUSED 16
#define DOQ_REFUSE_TIMEOUT_MS 1000

// Per-stream buffers, same layout as the DoT listener: rbuf accumulates the
// length-prefixed client query, abuf holds the raw answer, wbuf holds the framed
// bytes being written (the attributed query upstream, then the answer
// downstream - the two never overlap in time).
#define RBUF_SZ (2 + DNS_MSG_MAX)
#define ABUF_SZ (DNS_MSG_MAX)
#define WBUF_SZ (2 + DNS_MSG_MAX)

// EDNS(0) TCP Keepalive (RFC 7828). RFC 9250 Sec. 5.5.2 forbids it on DoQ and
// Sec. 4.3.3 has the connection closed with DOQ_PROTOCOL_ERROR if one arrives.
#define EDNS_OPT_TCP_KEEPALIVE 11

// One QUIC listener: a bound UDP socket plus the OpenSSL listener SSL over it.
struct doq_listener {
	int fd;
	SSL *ssl;
};
static struct doq_listener g_listeners[2]; // IPv4 and IPv6
static int g_nlisten = 0;

// The server context, rebuilt when the certificate on disk changes. The loop is
// single-threaded, so swapping it needs no lock.
static SSL_CTX *g_ctx = NULL;
static time_t g_cert_mtime = 0;

// Stream state machine. The order is the lifecycle of one query.
enum doq_state {
	DQ_READ,       // read the length-prefixed query off the QUIC stream
	DQ_UP_UDP,     // wait for dnsmasq's answer over loopback UDP
	DQ_UP_CONNECT, // connect() to the loopback DNS listener (non-blocking)
	DQ_UP_WRITE,   // write the framed query to the loopback listener
	DQ_UP_READ,    // read the framed answer from the loopback listener
	DQ_WRITE       // write the framed answer back on the QUIC stream
};

struct doq_conn;

struct doq_stream {
	bool used;
	struct doq_conn *conn;
	SSL *ssl;                // OpenSSL QUIC child stream object
	uint64_t gen;            // tells successive streams in this slot apart
	enum doq_state st;
	int upfd;                // loopback resolve socket (-1 when none is open)
	bool up_pooled;          // upfd came from the shared pool (may be stale)
	bool up_retried;         // already re-connected once for this query
	short up_ev;             // POLLIN or POLLOUT while waiting on upfd
	int udpfd;               // loopback UDP socket awaiting an answer, else -1
	int64_t udp_resend;      // when the query is sent once more, 0 once it was
	uint8_t qid[2];          // the client's ID while the query carries a random one
	uint64_t deadline;       // monotonic ms deadline for this query phase
	bool client_padded;      // the query carried an EDNS Padding option

	uint8_t *rbuf; size_t have;           // client read accumulation
	uint8_t *abuf; size_t alen, agot;     // answer from dnsmasq
	uint8_t  lenbuf[2]; size_t up_lengot; // answer length prefix
	uint8_t *wbuf; size_t wlen, woff;     // framed bytes being written
};

struct doq_conn {
	bool used;
	SSL *ssl;                      // OpenSSL QUIC connection object
	int nstreams;                  // streams currently attached to this conn
	unsigned int ntaken;           // streams taken from the accept queue, see DOQ_MAX_CONN_STREAMS
	uint64_t last_take_ms;         // monotonic ms when it last took one, see DOQ_QUIET_MS
	size_t waiting;                // streams waiting for a slot, see conns_limit_waiting()
	bool retiring;                 // past its lifetime or stream budget, see doq_reap()
	bool retire_drain;             // retiring, takes the streams that queued meanwhile
	size_t retire_left;            // streams of those it has not taken yet
	size_t retire_queued;          // streams already queued when it retired
	time_t retire_by;              // takes none of them after this
	bool closing;                  // CONNECTION_CLOSE initiated, see doq_close_conn()
	uint64_t close_code;           // DoQ error code the connection is closed with
	uint64_t close_deadline;       // monotonic ms by which a closing conn is freed
	time_t hard_deadline;          // absolute cap on the connection's lifetime
	time_t idle_deadline;          // closed when it expires with no live stream
	char client[INET6_ADDRSTRLEN]; // downstream client IP (attribution + logging)
	char dest[INET6_ADDRSTRLEN];   // local IP the client reached us on (pi.hole answer)
};

static struct doq_conn g_conns[DOQ_MAX_CONNS];
static struct doq_stream g_streams[DOQ_MAX_STREAMS];
static int g_nconns = 0;
static int g_nstreams = 0;

// Human-readable text for the most recent OpenSSL error. The certificate reload
// path calls this from the DoQ thread while other threads use OpenSSL too, so it
// renders into thread-local storage rather than ERR_error_string()'s process-wide
// buffer. Reads the most recent entry, not the oldest still queued, and drains
// the queue afterwards so a later message cannot report a stale error.
static const char *ossl_err(void)
{
	static _Thread_local char buf[256];
	const unsigned long e = ERR_peek_last_error();
	if(e == 0)
		return "no error";
	ERR_error_string_n(e, buf, sizeof(buf));
	ERR_clear_error();
	return buf;
}

// Monotonic seconds for deadlines: immune to wall-clock steps (NTP/admin
// changes), which time() is not.
static time_t doq_now(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec;
}

// The same clock in milliseconds, for the short close bound.
static uint64_t doq_now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

// Abort one stream with a DoQ application error code (RFC 9250 Sec. 4.3).
static void doq_reset_stream(SSL *ssl, uint64_t code)
{
	SSL_STREAM_RESET_ARGS args = { .quic_error_code = code };
	SSL_stream_reset(ssl, &args, sizeof(args));
}

// Drive the shutdown of a connection with a close code, without blocking.
// Unless force is set, OpenSSL first waits for the stream data already written
// to be acknowledged and then sends the CONNECTION_CLOSE on its own; with force
// the close goes out right away, from within this call. Returns true once the
// connection has terminated (its closing period is over).
static bool doq_shutdown(SSL *ssl, uint64_t code, bool force)
{
	SSL_SHUTDOWN_EX_ARGS args;
	memset(&args, 0, sizeof(args));
	args.quic_error_code = code;
	const uint64_t flags = SSL_SHUTDOWN_FLAG_NO_BLOCK |
	                       (force ? SSL_SHUTDOWN_FLAG_NO_STREAM_FLUSH : 0);
	return SSL_shutdown_ex(ssl, flags, &args, sizeof(args)) == 1;
}

// Close a connection with a DoQ application error code (RFC 9250 Sec. 4.3).
// The connection keeps its slot until the close has been sent and the closing
// period is over, bounded by DOQ_CLOSE_TIMEOUT_MS (see doq_reap()), as freeing
// it earlier would discard the CONNECTION_CLOSE. The first close decides the
// code; a later one does not overwrite it.
static void doq_close_conn(struct doq_conn *c, uint64_t code)
{
	if(c->closing)
		return;
	c->closing = true;
	c->close_code = code;
	c->close_deadline = doq_now_ms() + DOQ_CLOSE_TIMEOUT_MS;
	doq_shutdown(c->ssl, code, false);
}

// ALPN selection: accept only "doq". QUIC mandates ALPN, so a client offering
// anything else is rejected outright rather than served over a guessed protocol.
static int alpn_select_doq(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                           const unsigned char *in, unsigned int inlen, void *arg)
{
	(void)ssl;
	(void)arg;
	const unsigned int want = (unsigned int)strlen(DOQ_ALPN_STR);
	for(unsigned int i = 0; i + 1 <= inlen; )
	{
		const unsigned int l = in[i];
		if(i + 1 + l > inlen)
			break;
		if(l == want && memcmp(&in[i + 1], DOQ_ALPN_STR, want) == 0)
		{
			*out = &in[i + 1];
			*outlen = (unsigned char)want;
			return SSL_TLSEXT_ERR_OK;
		}
		i += 1 + l;
	}
	return SSL_TLSEXT_ERR_ALERT_FATAL;
}

// Build the QUIC server context from the webserver's PEM (it holds both the
// certificate chain and the private key). Returns NULL on failure (logged).
static SSL_CTX *doq_build_ctx(const char *cert)
{
	SSL_CTX *ctx = SSL_CTX_new(OSSL_QUIC_server_method());
	if(ctx == NULL)
	{
		log_err("dotdoh: could not create DoQ SSL_CTX: %s", ossl_err());
		return NULL;
	}
	// Key exchange groups, shared with the other servers using this certificate
	if(!tls_apply_server_policy(ctx, true, "dotdoh: DoQ"))
		goto fail;
	if(SSL_CTX_use_certificate_chain_file(ctx, cert) != 1)
	{
		log_err("dotdoh: could not load DoQ certificate from %s: %s", cert, ossl_err());
		goto fail;
	}
	if(SSL_CTX_use_PrivateKey_file(ctx, cert, SSL_FILETYPE_PEM) != 1)
	{
		log_err("dotdoh: could not load DoQ private key from %s: %s", cert, ossl_err());
		goto fail;
	}
	if(SSL_CTX_check_private_key(ctx) != 1)
	{
		log_err("dotdoh: DoQ private key does not match the certificate in %s: %s",
		        cert, ossl_err());
		goto fail;
	}
	SSL_CTX_set_alpn_select_cb(ctx, alpn_select_doq, NULL);
	// No 0-RTT: early data is replayable, and a replayed DNS query would be
	// answered (and logged) again. This is the OpenSSL default; set it so the
	// intent is explicit and survives a default change.
	SSL_CTX_set_max_early_data(ctx, 0);
	return ctx;

fail:
	SSL_CTX_free(ctx);
	return NULL;
}

// Create a bound, non-blocking UDP socket for the given family, or -1. The v6
// socket is v6-only so v4 and v6 can share port 853 and v4 clients arrive as
// AF_INET rather than v4-mapped.
static int doq_bind_socket(int family)
{
	const int fd = socket(family, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if(fd < 0)
	{
		log_debug(DEBUG_TLS, "dotdoh: DoQ %s socket() failed: %s",
		          family == AF_INET ? "IPv4" : "IPv6", strerror(errno));
		return -1;
	}
	// No SO_REUSEADDR here: UDP has no TIME_WAIT to work around, and with the flag
	// a second daemon binds the same port successfully while the kernel delivers
	// the datagrams to only one of us. Without it the clash surfaces as EADDRINUSE.
	const int one = 1;
	if(family == AF_INET6)
		setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));

	struct sockaddr_storage ss;
	memset(&ss, 0, sizeof(ss));
	socklen_t slen;
	if(family == AF_INET)
	{
		struct sockaddr_in *sa = (struct sockaddr_in *)(void *)&ss;
		sa->sin_family = AF_INET;
		sa->sin_addr.s_addr = htonl(INADDR_ANY);
		sa->sin_port = htons(DOQ_PORT);
		slen = sizeof(*sa);
	}
	else
	{
		struct sockaddr_in6 *sa = (struct sockaddr_in6 *)(void *)&ss;
		sa->sin6_family = AF_INET6;
		sa->sin6_addr = in6addr_any;
		sa->sin6_port = htons(DOQ_PORT);
		slen = sizeof(*sa);
	}
	if(bind(fd, (struct sockaddr *)&ss, slen) != 0)
	{
		log_debug(DEBUG_TLS, "dotdoh: DoQ %s bind on UDP port %d failed: %s",
		          family == AF_INET ? "IPv4" : "IPv6", DOQ_PORT, strerror(errno));
		close(fd);
		return -1;
	}
	return fd;
}

// Format a QUIC peer address (IPv4 or IPv6) as text.
static bool doq_addr_ntop(const BIO_ADDR *ba, char *out, size_t outlen)
{
	unsigned char raw[sizeof(struct in6_addr)];
	size_t al = sizeof(raw);
	const int fam = BIO_ADDR_family(ba);
	if((fam != AF_INET && fam != AF_INET6) || BIO_ADDR_rawaddress(ba, raw, &al) != 1)
		return false;
	return inet_ntop(fam, raw, out, (socklen_t)outlen) != NULL;
}

// Drop datagrams from sources dns.listeningMode does not allow before OpenSSL
// sees them, so they cost neither a Retry nor a QUIC channel. The pending-conn
// callback cannot do this, it deadlocks on SSL_get_peer_addr() (OpenSSL 4.0.0).
static int doq_filter_recvmmsg(BIO *b, BIO_MSG *msg, size_t stride, size_t num_msg,
                               uint64_t flags, size_t *processed)
{
	BIO *next = BIO_next(b);
	size_t n = 0;
	*processed = 0;
	for(size_t reads = 0; reads < num_msg; reads++)
	{
		BIO_MSG *m = (BIO_MSG *)(void *)((unsigned char *)msg + n * stride);
		const size_t cap = m->data_len;
		size_t got = 0;
		// Running dry after the first datagram is not an error to report
		if(n > 0)
			ERR_set_mark();
		if(!BIO_recvmmsg(next, m, stride, 1, flags, &got) || got == 0)
		{
			if(n > 0)
				ERR_pop_to_mark();
			*processed = n;
			return n > 0;
		}
		if(n > 0)
			ERR_clear_last_mark();
		char client[INET6_ADDRSTRLEN] = "?";
		if(m->peer != NULL &&
		   (!doq_addr_ntop(m->peer, client, sizeof(client)) || !dotdoh_source_allowed(client)))
		{
			log_debug(DEBUG_TLS, "dotdoh: dropped DoQ datagram from non-local client %s", client);
			m->data_len = cap;
			continue;
		}
		n++;
	}
	*processed = n;
	// Everything read was dropped: tell OpenSSL to retry later, not that the socket failed
	if(n == 0)
		ERR_raise(ERR_LIB_BIO, BIO_R_NON_FATAL);
	return n > 0;
}

static int doq_filter_sendmmsg(BIO *b, BIO_MSG *msg, size_t stride, size_t num_msg,
                               uint64_t flags, size_t *processed)
{
	return BIO_sendmmsg(BIO_next(b), msg, stride, num_msg, flags, processed);
}

static long doq_filter_ctrl(BIO *b, int cmd, long num, void *parg)
{
	return BIO_ctrl(BIO_next(b), cmd, num, parg);
}

static int doq_filter_create(BIO *b)
{
	BIO_set_init(b, 1);
	return 1;
}

static BIO_METHOD *g_filter_meth = NULL;

static BIO *doq_new_filter(void)
{
	if(g_filter_meth == NULL)
	{
		g_filter_meth = BIO_meth_new(BIO_get_new_index() | BIO_TYPE_FILTER, "doq source filter");
		if(g_filter_meth == NULL ||
		   !BIO_meth_set_recvmmsg(g_filter_meth, doq_filter_recvmmsg) ||
		   !BIO_meth_set_sendmmsg(g_filter_meth, doq_filter_sendmmsg) ||
		   !BIO_meth_set_ctrl(g_filter_meth, doq_filter_ctrl) ||
		   !BIO_meth_set_create(g_filter_meth, doq_filter_create))
		{
			BIO_meth_free(g_filter_meth);
			g_filter_meth = NULL;
			return NULL;
		}
	}
	return BIO_new(g_filter_meth);
}

// Wrap a bound socket in an OpenSSL QUIC listener. Address validation (Retry) is
// on - SSL_LISTENER_FLAG_NO_VALIDATE is deliberately not passed - so an
// off-path spoofer cannot make us amplify traffic towards a forged source.
static SSL *doq_make_listener(int fd)
{
	SSL *l = SSL_new_listener(g_ctx, 0);
	if(l == NULL)
	{
		log_err("dotdoh: DoQ SSL_new_listener() failed: %s", ossl_err());
		return NULL;
	}
	BIO *dgram = BIO_new_dgram(fd, BIO_NOCLOSE);
	BIO *filter = doq_new_filter();
	if(dgram == NULL || filter == NULL)
	{
		log_err("dotdoh: DoQ listener BIO setup failed: %s", ossl_err());
		BIO_free(dgram);
		BIO_free(filter);
		SSL_free(l);
		return NULL;
	}
	BIO *bio = BIO_push(filter, dgram);
	SSL_set_bio(l, bio, bio); // the listener owns the BIOs, not the fd
	SSL_set_blocking_mode(l, 0);
	if(SSL_listen(l) <= 0)
	{
		log_err("dotdoh: DoQ SSL_listen() failed: %s", ossl_err());
		SSL_free(l);
		return NULL;
	}
	return l;
}

static void stream_free(struct doq_stream *s);
static void conn_free(struct doq_conn *c);
static void refused_free_all(void);

// Drop every listener (and its socket). Connections are torn down separately.
static void listeners_close(void)
{
	for(int i = 0; i < g_nlisten; i++)
	{
		if(g_listeners[i].ssl != NULL)
			SSL_free(g_listeners[i].ssl);
		if(g_listeners[i].fd >= 0)
		{
			dotdoh_fd_untrack(g_listeners[i].fd);
			close(g_listeners[i].fd);
		}
		g_listeners[i].ssl = NULL;
		g_listeners[i].fd = -1;
	}
	g_nlisten = 0;
}

// Bind IPv4 and IPv6 listeners. Returns the number that came up.
static int listeners_open(void)
{
	const int families[2] = { AF_INET, AF_INET6 };
	for(int i = 0; i < 2; i++)
	{
		const int fd = doq_bind_socket(families[i]);
		if(fd < 0)
			continue;
		SSL *l = doq_make_listener(fd);
		if(l == NULL)
		{
			close(fd);
			continue;
		}
		// A forked dnsmasq TCP worker must not keep the port bound
		dotdoh_fd_track(fd);
		g_listeners[g_nlisten].fd = fd;
		g_listeners[g_nlisten].ssl = l;
		g_nlisten++;
	}
	return g_nlisten;
}

// Rebuild the context and the listeners when the certificate file changes (the
// webserver renews the Pi-hole self-signed certificate before it expires). An
// OpenSSL listener binds the context it was created with, so the listeners - and
// with them the live connections - are recreated; clients reconnect. Renewal is
// a multi-day event, so this is rare.
static void doq_reload_cert_if_changed(void)
{
	char *cert = dotdoh_cert_path();
	if(cert == NULL)
		return;
	struct stat st;
	if(stat(cert, &st) != 0 || st.st_mtime == g_cert_mtime)
	{
		free(cert);
		return;
	}

	SSL_CTX *nctx = doq_build_ctx(cert);
	if(nctx == NULL)
	{
		free(cert);
		return; // keep serving the current context; retry on the next change
	}

	SSL_CTX *octx = g_ctx;
	g_ctx = nctx;
	g_cert_mtime = st.st_mtime;

	for(int i = 0; i < DOQ_MAX_STREAMS; i++)
		if(g_streams[i].used)
			stream_free(&g_streams[i]);
	for(int i = 0; i < DOQ_MAX_CONNS; i++)
		if(g_conns[i].used)
			conn_free(&g_conns[i]);
	refused_free_all();
	listeners_close();

	// The old context is released only after everything that referenced it is
	// gone (OpenSSL refcounts it, so this is belt and braces).
	if(octx != NULL)
		SSL_CTX_free(octx);

	if(listeners_open() == 0)
		log_err("dotdoh: DoQ could not rebind after a certificate change");
	else
		log_info("dotdoh: reloaded DoQ certificate from %s", cert);
	free(cert);
}

// Release a stream slot. The QUIC stream object is freed even when our FIN is
// still queued: OpenSSL keeps flushing concluded send data after the object
// goes away.
static void stream_free(struct doq_stream *s)
{
	if(!s->used)
		return;
	if(s->ssl != NULL)
		SSL_free(s->ssl);
	if(s->upfd >= 0)
		dotdoh_loopback_drop(s->upfd);
	// An answer may still arrive on it, so it is not reused
	if(s->udpfd >= 0)
		dotdoh_fd_close(s->udpfd);
	if(s->conn != NULL)
		s->conn->nstreams--;
	// Keep the pooled I/O buffers attached to the slot for the next stream (they
	// are freed once, at thread shutdown); reset only the bookkeeping.
	uint8_t *rbuf = s->rbuf, *abuf = s->abuf, *wbuf = s->wbuf;
	memset(s, 0, sizeof(*s));
	s->rbuf = rbuf; s->abuf = abuf; s->wbuf = wbuf;
	s->upfd = -1;
	s->udpfd = -1;
	g_nstreams--;
}

// Bumped for every stream taken. Stream IDs restart at 0 on each connection, so
// they cannot tell a reused slot from the stream it held before.
static uint64_t g_stream_gen = 0;

// Whether this connection may take another stream now (see
// DOQ_MAX_STREAMS_PER_SOURCE).
static bool conn_has_room(const struct doq_conn *c)
{
	if(g_nstreams >= DOQ_MAX_STREAMS)
		return false;
	int same_src = 0;
	for(int i = 0; i < DOQ_MAX_CONNS; i++)
		if(g_conns[i].used && strcmp(g_conns[i].client, c->client) == 0)
			same_src += g_conns[i].nstreams;
	return same_src < DOQ_MAX_STREAMS_PER_SOURCE;
}

// Take a stream slot for an accepted QUIC stream; the caller checked
// conn_has_room(). Returns NULL (having freed the stream object) when an
// allocation fails.
static struct doq_stream *stream_new(struct doq_conn *c, SSL *ssl)
{
	struct doq_stream *s = NULL;
	for(int i = 0; i < DOQ_MAX_STREAMS; i++)
		if(!g_streams[i].used) { s = &g_streams[i]; break; }
	if(s == NULL)
	{
		SSL_free(ssl);
		return NULL;
	}

	uint8_t *rbuf = s->rbuf, *abuf = s->abuf, *wbuf = s->wbuf;
	memset(s, 0, sizeof(*s));
	s->upfd = -1; // hold the "no loopback socket open" invariant from the start
	s->udpfd = -1;
	s->rbuf = rbuf != NULL ? rbuf : malloc(RBUF_SZ);
	s->abuf = abuf != NULL ? abuf : malloc(ABUF_SZ);
	s->wbuf = wbuf != NULL ? wbuf : malloc(WBUF_SZ);
	if(s->rbuf == NULL || s->abuf == NULL || s->wbuf == NULL)
	{
		// Leave any successfully-allocated buffers attached for a later retry;
		// they are released at thread shutdown.
		doq_reset_stream(ssl, DOQ_INTERNAL_ERROR);
		SSL_free(ssl);
		return NULL;
	}

	s->used = true;
	s->conn = c;
	s->ssl = ssl;
	s->gen = ++g_stream_gen;
	s->st = DQ_READ;
	s->deadline = doq_now_ms() + DOQ_READ_TIMEOUT_S * 1000u;
	c->nstreams++;
	g_nstreams++;
	return s;
}

// Release a connection slot together with every stream still attached to it.
static void conn_free(struct doq_conn *c)
{
	if(!c->used)
		return;
	for(int i = 0; i < DOQ_MAX_STREAMS; i++)
		if(g_streams[i].used && g_streams[i].conn == c)
			stream_free(&g_streams[i]);
	if(c->ssl != NULL)
	{
		// A connection freed before its close completed (on a timeout, a
		// certificate reload or thread exit) sends its CONNECTION_CLOSE now,
		// without the flush: SSL_free() would discard it otherwise. The code is
		// DOQ_NO_ERROR unless an earlier close chose another one.
		doq_shutdown(c->ssl, c->close_code, true);
		SSL_free(c->ssl);
	}
	memset(c, 0, sizeof(*c));
	g_nconns--;
}

// Format the QUIC peer address of a freshly accepted connection into out.
// Returns false when OpenSSL has no usable peer address, which fails the
// connection closed rather than attributing it to an unknown client.
static bool conn_peer_ip(SSL *ssl, char *out, size_t outlen)
{
	BIO_ADDR *ba = BIO_ADDR_new();
	if(ba == NULL)
		return false;
	const bool ok = SSL_get_peer_addr(ssl, ba) == 1 && doq_addr_ntop(ba, out, outlen);
	BIO_ADDR_free(ba);
	return ok;
}

// The local address this peer reached us on. OpenSSL's QUIC API exposes the peer
// address but no per-connection local address, and the listener is bound to the
// wildcard, so ask the kernel which source address it would use to reach that
// peer - the very address it would put on a reply datagram, and therefore the one
// a plain-DNS answer would be built from. Without it pi.hole/<hostname> would be
// answered from the loopback forward (127.0.0.1), which is useless to a LAN
// client. Leaves out[0] = '\0' when it cannot be determined, exactly like the DoT
// listener does when getsockname() fails.
static void conn_local_ip(const char *peer, char *out, size_t outlen)
{
	out[0] = '\0';
	struct sockaddr_storage ss;
	memset(&ss, 0, sizeof(ss));
	socklen_t slen;
	int family;
	if(inet_pton(AF_INET, peer, &((struct sockaddr_in *)(void *)&ss)->sin_addr) == 1)
	{
		struct sockaddr_in *sa = (struct sockaddr_in *)(void *)&ss;
		sa->sin_family = family = AF_INET;
		sa->sin_port = htons(DOQ_PORT);
		slen = sizeof(*sa);
	}
	else if(inet_pton(AF_INET6, peer, &((struct sockaddr_in6 *)(void *)&ss)->sin6_addr) == 1)
	{
		struct sockaddr_in6 *sa = (struct sockaddr_in6 *)(void *)&ss;
		sa->sin6_family = family = AF_INET6;
		sa->sin6_port = htons(DOQ_PORT);
		slen = sizeof(*sa);
	}
	else
		return;

	// connect() on a UDP socket only fixes the route, it sends nothing.
	const int fd = socket(family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if(fd < 0)
		return;
	struct sockaddr_storage local;
	socklen_t llen = sizeof(local);
	if(connect(fd, (struct sockaddr *)&ss, slen) == 0 &&
	   getsockname(fd, (struct sockaddr *)&local, &llen) == 0)
	{
		if(local.ss_family == AF_INET6)
		{
			struct sockaddr_in6 *sa = (struct sockaddr_in6 *)(void *)&local;
			if(!IN6_IS_ADDR_UNSPECIFIED(&sa->sin6_addr))
				inet_ntop(AF_INET6, &sa->sin6_addr, out, (socklen_t)outlen);
		}
		else if(local.ss_family == AF_INET)
		{
			struct sockaddr_in *sa = (struct sockaddr_in *)(void *)&local;
			// The unspecified address is FTL's internal-traffic marker, never a
			// reachable answer for pi.hole - convey nothing rather than 0.0.0.0.
			if(sa->sin_addr.s_addr != htonl(INADDR_ANY))
				inet_ntop(AF_INET, &sa->sin_addr, out, (socklen_t)outlen);
		}
	}
	close(fd);
}

// Connections refused by conn_new(), kept until their close has gone out.
struct doq_refused {
	SSL *ssl;
	uint64_t code;      // DoQ error code the connection is closed with
	bool closing;       // CONNECTION_CLOSE initiated
	uint64_t deadline;  // monotonic ms by which it is closed, or freed once closing
};
static struct doq_refused g_refused[DOQ_MAX_REFUSED];

// Advance a refused connection: close it once its handshake is complete, it
// ended or its time is up, and free it once the close is done.
static void refused_drive(struct doq_refused *r)
{
	const uint64_t now = doq_now_ms();
	if(!r->closing)
	{
		// 1 once the handshake is complete, 0 once the connection ended, and
		// below 0 while the handshake is still under way
		const int hs = SSL_do_handshake(r->ssl);
		ERR_clear_error();
		if(hs < 0 && now < r->deadline)
			return;
		doq_shutdown(r->ssl, r->code, true);
		r->closing = true;
		r->deadline = now + DOQ_CLOSE_TIMEOUT_MS;
		return;
	}
	if(doq_shutdown(r->ssl, r->code, true) || now >= r->deadline)
	{
		SSL_free(r->ssl);
		memset(r, 0, sizeof(*r));
	}
}

// Free every refused connection, sending its close now (certificate reload and
// thread exit).
static void refused_free_all(void)
{
	for(int i = 0; i < DOQ_MAX_REFUSED; i++)
		if(g_refused[i].ssl != NULL)
		{
			doq_shutdown(g_refused[i].ssl, g_refused[i].code, true);
			SSL_free(g_refused[i].ssl);
			memset(&g_refused[i], 0, sizeof(g_refused[i]));
		}
}

// Refuse an accepted connection. OpenSSL hands it out on the client's first
// validated Initial, after sending the server's first flight, so the client
// completes its handshake and believes the connection is up. It learns about
// the refusal only from a CONNECTION_CLOSE; SSL_free() alone would discard it
// and leave the client sending queries into a dead connection until its idle
// timeout. Until the handshake is complete OpenSSL can send the close only in
// an Initial packet, which a client that has sent its Handshake packet can no
// longer read (RFC 9001 Sec. 4.9.1), and freeing the connection drops its
// connection IDs, so the client's next Initial would make OpenSSL accept a
// second connection for it. The connection is therefore kept until its
// handshake is complete, at most DOQ_REFUSE_TIMEOUT_MS, and then closed with
// the DoQ code in a 1-RTT packet (see refused_drive()). When DOQ_MAX_REFUSED
// connections are kept already, it is closed at once.
static void conn_refuse(SSL *ssl, uint64_t code)
{
	SSL_set_blocking_mode(ssl, 0);
	for(int i = 0; i < DOQ_MAX_REFUSED; i++)
		if(g_refused[i].ssl == NULL)
		{
			g_refused[i].ssl = ssl;
			g_refused[i].code = code;
			g_refused[i].closing = false;
			g_refused[i].deadline = doq_now_ms() + DOQ_REFUSE_TIMEOUT_MS;
			refused_drive(&g_refused[i]);
			return;
		}
	// This close can be lost as described above. That only happens while
	// DOQ_MAX_REFUSED refused connections wait already, which a client
	// opening connections beyond the caps can bring about.
	log_debug(DEBUG_TLS, "dotdoh: %d refused DoQ connections kept already, closing one at once",
	          DOQ_MAX_REFUSED);
	doq_shutdown(ssl, code, true);
	SSL_free(ssl);
}

// Take a connection slot for an accepted QUIC connection. Returns NULL (having
// refused the connection) when a cap is hit or the peer is not allowed.
static struct doq_conn *conn_new(SSL *ssl)
{
	char client[INET6_ADDRSTRLEN];
	if(!conn_peer_ip(ssl, client, sizeof(client)))
	{
		log_debug(DEBUG_TLS, "dotdoh: DoQ connection without a usable peer address, dropping");
		conn_refuse(ssl, DOQ_INTERNAL_ERROR);
		return NULL;
	}

	// Apply dns.listeningMode: drop non-local clients unless LISTEN_ALL. The
	// listener's filter BIO already drops them; this is the backstop.
	if(!dotdoh_source_allowed(client))
	{
		log_debug(DEBUG_TLS, "dotdoh: refused DoQ connection from non-local client %s", client);
		conn_refuse(ssl, DOQ_INTERNAL_ERROR);
		return NULL;
	}
	if(g_nconns >= DOQ_MAX_CONNS)
	{
		log_debug(DEBUG_TLS, "dotdoh: DoQ connection limit (%d) reached, dropping %s",
		          DOQ_MAX_CONNS, client);
		conn_refuse(ssl, DOQ_EXCESSIVE_LOAD);
		return NULL;
	}
	int same_src = 0;
	for(int i = 0; i < DOQ_MAX_CONNS; i++)
		if(g_conns[i].used && strcmp(g_conns[i].client, client) == 0)
			same_src++;
	if(same_src >= DOQ_MAX_CONNS_PER_IP)
	{
		log_debug(DEBUG_TLS, "dotdoh: DoQ per-source limit (%d) reached for %s, dropping",
		          DOQ_MAX_CONNS_PER_IP, client);
		conn_refuse(ssl, DOQ_EXCESSIVE_LOAD);
		return NULL;
	}
	struct doq_conn *c = NULL;
	for(int i = 0; i < DOQ_MAX_CONNS; i++)
		if(!g_conns[i].used) { c = &g_conns[i]; break; }
	if(c == NULL)
	{
		conn_refuse(ssl, DOQ_EXCESSIVE_LOAD);
		return NULL;
	}

	memset(c, 0, sizeof(*c));
	c->used = true;
	c->ssl = ssl;
	c->hard_deadline = doq_now() + DOQ_CONN_MAX_LIFETIME_S;
	c->idle_deadline = doq_now() + DOQ_CONN_IDLE_TIMEOUT_S;
	snprintf(c->client, sizeof(c->client), "%s", client);
	conn_local_ip(client, c->dest, sizeof(c->dest));

	SSL_set_blocking_mode(ssl, 0);
	// We accept and drive streams by hand; do not auto-create a default stream.
	SSL_set_default_stream_mode(ssl, SSL_DEFAULT_STREAM_MODE_NONE);
	SSL_set_incoming_stream_policy(ssl, SSL_INCOMING_STREAM_POLICY_ACCEPT, 0);

	g_nconns++;
	return c;
}

// Open a non-blocking loopback socket to dnsmasq's own DNS listener and begin
// connecting. Returns 0 and sets s->upfd + the wait state, or -1 on failure.
//
// One socket per stream, not per connection as the DoT listener does: DoQ streams
// on one connection are concurrent, so a shared socket would serialize them
// behind each other. The concurrent-stream cap is what bounds how many of these
// exist at once.
static int stream_start_resolve(struct doq_stream *s)
{
	// Reuse a pooled loopback socket when one is available: dnsmasq forks a
	// child per TCP connection, so creating one per stream would fork per query.
	s->upfd = dotdoh_loopback_take();
	if(s->upfd >= 0)
	{
		s->up_pooled = true;
		s->st = DQ_UP_WRITE;
		s->up_ev = POLLOUT;
		return 0;
	}
	if(s->upfd == -2)
	{
		// At the concurrency limit; server.c has already logged the summary. Tell
		// the client why, as the stream-cap path does - a bare teardown reads as
		// DOQ_NO_ERROR and gives it no reason to back off.
		log_debug(DEBUG_TLS, "dotdoh: DoQ query from %s refused, concurrency limit reached",
		          s->conn->client);
		doq_reset_stream(s->ssl, DOQ_EXCESSIVE_LOAD);
		return -1;
	}
	s->up_pooled = false;
	s->upfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if(s->upfd < 0)
	{
		// take() reserved an in-flight slot even though the pool was empty; give
		// it back or the count never recovers.
		dotdoh_loopback_drop(-1);
		return -1;
	}
	// Tracked before connect(): dnsmasq may fork the worker before connect() returns
	dotdoh_fd_track(s->upfd);
	struct sockaddr_in sa;
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons(config.dns.port.v.u16);
	sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	const int r = connect(s->upfd, (struct sockaddr *)&sa, sizeof(sa));
	if(r == 0)
	{
		s->st = DQ_UP_WRITE; // connected immediately (loopback often is)
		s->up_ev = POLLOUT;
		return 0;
	}
	if(errno == EINPROGRESS)
	{
		s->st = DQ_UP_CONNECT;
		s->up_ev = POLLOUT;
		return 0;
	}
	return -1;
}

// Re-run the resolve on a fresh loopback socket after a pooled one turned out to
// be stale. The framed query is still in wbuf, so it is simply resent. Returns
// the drive contract: 1 keep driving, 0 yield, -1 give up.
static int stream_retry_upstream(struct doq_stream *s)
{
	dotdoh_loopback_drop(s->upfd);
	s->upfd = -1;
	s->up_pooled = false;
	s->up_retried = true;
	s->woff = 0;                       // resend the framed query from the start
	s->alen = 0; s->agot = 0; s->up_lengot = 0;
	if(stream_start_resolve(s) != 0)
		return -1;
	return s->st == DQ_UP_CONNECT ? 0 : 1;
}

// State-handler return contract (shared by the helpers below and drive_stream's
// switch): 1 = keep driving (state advanced, loop again), 0 = yield until the
// next poll, -1 = the stream is finished or broken and must be torn down.

// Hand the framed query in wbuf to dnsmasq over a loopback TCP connection
static int stream_resolve_tcp(struct doq_stream *s)
{
	if(stream_start_resolve(s) != 0)
		return -1;
	// A loopback connect usually completes immediately (DQ_UP_WRITE); if it is
	// still in flight, yield so the SO_ERROR check runs once it is connected.
	return s->st == DQ_UP_CONNECT ? 0 : 1;
}

// Send the query in wbuf to dnsmasq over loopback UDP and wait for its answer.
// False if that fails, the query then goes over TCP
static bool stream_start_udp(struct doq_stream *s)
{
	const int fd = dotdoh_udp_take();
	if(fd < 0)
		return false;
	if(!dotdoh_udp_send(fd, s->wbuf + 2, s->wlen - 2, s->qid))
	{
		dotdoh_fd_close(fd);
		return false;
	}
	s->udpfd = fd;
	s->udp_resend = dotdoh_msec() + LOOPBACK_UDP_RESEND_MS;
	s->st = DQ_UP_UDP;
	return true;
}

// DQ_READ: buffer and deframe the client query. On a complete query, attribute
// it to the real downstream client and kick off the loopback resolve.
static int drive_read(struct doq_stream *s)
{
	size_t off = 0;
	const ssize_t qlen = dot_deframe(s->rbuf, s->have, &off);
	if(qlen < 0)
		return -1; // protocol error (zero-length frame)
	if(qlen == 0)
	{
		if(s->have >= RBUF_SZ)
			return -1; // a frame larger than we will ever accept
		size_t nread = 0;
		const int r = SSL_read_ex(s->ssl, s->rbuf + s->have, RBUF_SZ - s->have, &nread);
		if(r == 1 && nread > 0)
		{
			s->have += nread;
			return 1; // try to deframe again
		}
		if(r == 1)
			return 0; // read nothing: wait for more datagrams rather than fail
		const int e = SSL_get_error(s->ssl, r);
		if(e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE)
			return 0; // more datagrams needed; the loop re-drives us
		return -1;    // FIN before a full query, a reset, or a hard error
	}

	// RFC 9250 Sec. 4.2.1: the Message ID MUST be 0, a non-zero one is a protocol
	// error (Sec. 4.3.3). A message too short to carry an ID is not DNS at all.
	if((size_t)qlen < DNS_HEADER_LEN || s->rbuf[off] != 0 || s->rbuf[off + 1] != 0)
	{
		log_debug(DEBUG_TLS, "dotdoh: DoQ query from %s was too short or had a non-zero "
		          "Message ID, closing the connection", s->conn->client);
		doq_close_conn(s->conn, DOQ_PROTOCOL_ERROR);
		return -1;
	}

	// RFC 9250 Sec. 4.3.3: edns-tcp-keepalive is a protocol error on DoQ.
	if(edns_has_option(s->rbuf + off, (size_t)qlen, EDNS_OPT_TCP_KEEPALIVE))
	{
		log_debug(DEBUG_TLS, "dotdoh: DoQ query from %s carried edns-tcp-keepalive, "
		          "closing the connection", s->conn->client);
		doq_close_conn(s->conn, DOQ_PROTOCOL_ERROR);
		return -1;
	}

	// A full query is buffered at rbuf[off .. off+qlen). Give it a fresh
	// deadline now that the read phase is over.
	s->deadline = doq_now_ms() + DOQ_QUERY_TIMEOUT_S * 1000u;

	// Remember whether it asked for padding (before we attribute it), then build
	// the client-attributed, framed query straight into wbuf, conveying the local
	// address the client reached us on (conn_local_ip) so pi.hole/<hostname> is
	// answered with that address rather than the loopback forward's.
	s->client_padded = edns_has_padding_option(s->rbuf + off, (size_t)qlen);
	const ssize_t flen = dotdoh_prepare_query(s->rbuf + off, (size_t)qlen,
	                                          s->conn->client,
	                                          s->conn->dest[0] != '\0' ? s->conn->dest : NULL,
	                                          s->wbuf, WBUF_SZ);
	if(flen == DOTDOH_MALFORMED)
	{
		// RFC 9250 Sec. 4.3.3: an unexpected message (QR set) is a protocol error
		log_debug(DEBUG_TLS, "dotdoh: DoQ query from %s is not a query, closing the connection",
		          s->conn->client);
		doq_close_conn(s->conn, DOQ_PROTOCOL_ERROR);
		return -1;
	}
	if(flen < 0)
	{
		// Not forwarded unattributed (see dotdoh_prepare_query()), so this is our
		// failure to serve it: say so, as a bare teardown reads as DOQ_NO_ERROR
		log_debug(DEBUG_TLS, "dotdoh: DoQ query from %s could not be attributed, "
		          "resetting the stream", s->conn->client);
		doq_reset_stream(s->ssl, DOQ_INTERNAL_ERROR);
		return -1;
	}
	s->wlen = (size_t)flen;
	s->woff = 0;

	// One query per stream (RFC 9250 Sec. 4.2). Bytes beyond that one message are
	// a protocol violation, so fail the stream instead of silently dropping them:
	// quietly ignoring them would let a non-conformant client smuggle a second
	// message past us.
	if(s->have > off + (size_t)qlen)
	{
		log_debug(DEBUG_TLS, "dotdoh: DoQ stream from %s carried %zu trailing bytes, "
		          "resetting it", s->conn->client, s->have - off - (size_t)qlen);
		doq_reset_stream(s->ssl, DOQ_PROTOCOL_ERROR);
		return -1;
	}
	s->have = 0;

	// dnsmasq ignores a longer query over UDP and TCP alike
	const size_t mlen = s->wlen - 2;
	if(mlen > FTL_dnsmasq_query_max())
	{
		doq_reset_stream(s->ssl, DOQ_INTERNAL_ERROR);
		return -1;
	}

	// Over UDP, dnsmasq answers from the cache of its main process and needs no
	// fork. A query longer than dnsmasq reads from a datagram goes over TCP
	if(mlen <= FTL_dnsmasq_udp_query_max() && stream_start_udp(s))
		return 0;
	return stream_resolve_tcp(s);
}

// DQ_UP_WRITE: write the framed, attributed query to the loopback upstream.
static int drive_up_write(struct doq_stream *s)
{
	while(s->woff < s->wlen)
	{
		const ssize_t w = write(s->upfd, s->wbuf + s->woff, s->wlen - s->woff);
		if(w > 0) { s->woff += (size_t)w; continue; }
		if(w < 0 && errno == EINTR) continue;
		if(w < 0 && errno == EAGAIN) { s->up_ev = POLLOUT; return 0; }
		// A pooled socket the peer closed between the checkout probe and this
		// write fails here; resend once on a fresh one, as the DoT path does.
		if(s->up_pooled && !s->up_retried)
			return stream_retry_upstream(s);
		return -1;
	}
	s->alen = 0; s->agot = 0; s->up_lengot = 0;
	s->st = DQ_UP_READ;
	s->up_ev = POLLIN;
	return 1;
}

// Pad the answer in abuf when the query asked for it and frame it for the write
// back to the client
static int stream_frame_answer(struct doq_stream *s)
{
	// RFC 7830 Sec. 4: a padded query MUST get a padded answer. We pad only then.
	if(s->client_padded)
		s->alen = edns_pad_response(s->abuf, s->alen, ABUF_SZ);

	const ssize_t flen = dot_frame(s->abuf, s->alen, s->wbuf, WBUF_SZ);
	if(flen < 0)
		return -1;
	s->wlen = (size_t)flen;
	s->woff = 0;
	s->st = DQ_WRITE;
	return 1;
}

// DQ_UP_READ: read the framed answer from the loopback upstream, optionally pad
// it (RFC 8467), and frame it for the write back to the client.
static int drive_up_read(struct doq_stream *s)
{
	while(s->up_lengot < 2)
	{
		const ssize_t r = read(s->upfd, s->lenbuf + s->up_lengot, 2 - s->up_lengot);
		if(r > 0) { s->up_lengot += (size_t)r; continue; }
		if(r < 0 && errno == EINTR) continue;
		if(r < 0 && errno == EAGAIN) { s->up_ev = POLLIN; return 0; }
		// A pooled socket dnsmasq closed after its own keep-alive limit fails
		// here before a single answer byte: reconnect once and resend.
		if(s->up_pooled && !s->up_retried && s->up_lengot == 0)
			return stream_retry_upstream(s);
		return -1; // closed early or error
	}
	if(s->alen == 0)
	{
		s->alen = ((size_t)s->lenbuf[0] << 8) | (size_t)s->lenbuf[1];
		if(s->alen == 0 || s->alen > ABUF_SZ)
			return -1;
	}
	while(s->agot < s->alen)
	{
		const ssize_t r = read(s->upfd, s->abuf + s->agot, s->alen - s->agot);
		if(r > 0) { s->agot += (size_t)r; continue; }
		if(r < 0 && errno == EINTR) continue;
		if(r < 0 && errno == EAGAIN) { s->up_ev = POLLIN; return 0; }
		return -1;
	}

	// Answer complete: hand the socket back so the next query reuses it rather
	// than forking another dnsmasq child.
	dotdoh_loopback_give(s->upfd);
	s->upfd = -1;
	s->up_pooled = false;
	s->up_ev = 0;

	return stream_frame_answer(s);
}

// DQ_UP_UDP: read dnsmasq's answer. A truncated answer, or a failed read, sends
// the query over TCP instead
static int drive_up_udp(struct doq_stream *s)
{
	const ssize_t r = dotdoh_udp_recv(s->udpfd, s->wbuf + 2, s->wlen - 2, s->qid,
	                                  s->abuf, ABUF_SZ);
	if(r == DOTDOH_UDP_PENDING)
		return 0;

	// The socket is free for the next query once an answer arrived
	if(r >= 0)
		dotdoh_udp_give(s->udpfd);
	else
		dotdoh_fd_close(s->udpfd);
	s->udpfd = -1;
	s->udp_resend = 0;
	if(r <= 0)
	{
		memcpy(s->wbuf + 2, s->qid, sizeof(s->qid));
		s->woff = 0;
		return stream_resolve_tcp(s);
	}

	s->alen = (size_t)r;
	return stream_frame_answer(s);
}

// DQ_WRITE: write the framed answer back on the QUIC stream and FIN it, which is
// how DoQ delimits a response (RFC 9250 Sec. 4.2).
static int drive_write(struct doq_stream *s)
{
	while(s->woff < s->wlen)
	{
		size_t written = 0;
		const int w = SSL_write_ex(s->ssl, s->wbuf + s->woff, s->wlen - s->woff, &written);
		if(w == 1 && written > 0) { s->woff += written; continue; }
		if(w == 1)
			return 0; // accepted nothing: yield rather than spin on it
		const int e = SSL_get_error(s->ssl, w);
		if(e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE)
			return 0; // flow-controlled; the loop re-drives us
		return -1;
	}
	// FIN the response. Either way the stream is done and gets reaped; OpenSSL
	// keeps flushing concluded send data after the stream object is freed.
	SSL_stream_conclude(s->ssl, 0);
	return -1; // finished: the caller reaps the slot
}

// Drive one stream as far as it can go without blocking. Returns 0 if it is
// still alive, or -1 if it finished or errored and must be torn down.
static int drive_stream(struct doq_stream *s)
{
	for(;;)
	{
		int r;
		switch(s->st)
		{
		case DQ_READ:
			r = drive_read(s);
			break;

		case DQ_UP_UDP:
			r = drive_up_udp(s);
			break;

		case DQ_UP_CONNECT:
		{
			int err = 0;
			socklen_t l = sizeof(err);
			if(getsockopt(s->upfd, SOL_SOCKET, SO_ERROR, &err, &l) != 0 || err != 0)
				return -1;
			s->st = DQ_UP_WRITE;
			r = 1;
			break;
		}

		case DQ_UP_WRITE:
			r = drive_up_write(s);
			break;

		case DQ_UP_READ:
			r = drive_up_read(s);
			break;

		case DQ_WRITE:
			r = drive_write(s);
			break;

		default:
			return -1;
		}
		if(r <= 0)
			return r;
	}
}

// Retire a connection, see doq_reap(). The streams that queued while it
// answers its last queries are taken only until the slowest of those could
// have ended, so a retiring connection is closed within twice that.
static void conn_retire(struct doq_conn *c)
{
	if(c->retiring)
		return;
	c->retiring = true;
	c->retire_by = doq_now() + DOQ_READ_TIMEOUT_S + DOQ_QUERY_TIMEOUT_S;
	// These arrived before the retirement, even when it happens in the same
	// accept pass that would count them as waiting
	c->retire_queued = SSL_get_accept_stream_queue_len(c->ssl);
}

// Take the oldest stream from the connection's accept queue, or NULL. Every
// stream taken counts against DOQ_MAX_CONN_STREAMS, and c->waiting,
// c->retire_left and c->retire_queued count streams at the head of the queue.
static SSL *conn_take_stream(struct doq_conn *c)
{
	SSL *st = SSL_accept_stream(c->ssl, SSL_ACCEPT_STREAM_NO_BLOCK);
	if(st == NULL)
		return NULL;
	if(c->waiting > 0)
		c->waiting--;
	if(c->retire_left > 0)
		c->retire_left--;
	if(c->retire_queued > 0)
		c->retire_queued--;
	c->last_take_ms = doq_now_ms();
	// Never quiet past its stream budget, see DOQ_QUIET_MS
	if(++c->ntaken >= DOQ_MAX_CONN_STREAMS + DOQ_PEER_MAX_STREAMS)
		conn_retire(c);
	return st;
}

// Accept every QUIC stream the client has opened on this connection. Only
// client-initiated bidirectional streams carry queries; a unidirectional stream
// is not part of DoQ, so it is reset rather than served. Streams beyond the
// stream caps stay queued in OpenSSL until a slot frees (see
// conns_limit_waiting()), and those a retiring or closing connection does not
// accept end with the connection.
static void conn_accept_streams(struct doq_conn *c)
{
	while(!c->closing && (!c->retiring || c->retire_left > 0) && conn_has_room(c))
	{
		SSL *st = conn_take_stream(c);
		if(st == NULL)
			break;
		if((SSL_get_stream_type(st) & SSL_STREAM_TYPE_WRITE) == 0)
		{
			// A receive-only (unidirectional) stream cannot carry a response.
			doq_reset_stream(st, DOQ_PROTOCOL_ERROR);
			SSL_free(st);
			continue;
		}
		struct doq_stream *s = stream_new(c, st); // frees st on failure
		if(s == NULL)
			continue;
		c->idle_deadline = doq_now() + DOQ_CONN_IDLE_TIMEOUT_S;
		if(drive_stream(s) < 0)
			stream_free(s);
	}
}

// Bound the streams left waiting for a slot by DOQ_MAX_WAITING_PER_SOURCE and
// DOQ_MAX_WAITING. Of the streams that arrived on a connection since the last
// pass, as many as fit stay waiting and the others are reset with
// DOQ_EXCESSIVE_LOAD. OpenSSL hands out only the head of the queue, so the
// streams reset are the connection's oldest waiting ones; the caps keep the
// number of waiting streams, not which ones wait. Connections are visited in
// the order of the accept pass.
//
// A reset returns a stream credit to the client, so it counts against
// DOQ_MAX_CONN_STREAMS, and a connection that would need more resets than that
// leaves is closed with DOQ_EXCESSIVE_LOAD instead. A retiring connection,
// which takes no streams any more, is closed with DOQ_NO_ERROR once its client
// queues more than the caps allow, so that the client opens a new connection;
// its queries in flight are lost with it. Without these closes the streams
// beyond the caps would keep their data in OpenSSL until the connection is
// gone.
static void conns_limit_waiting(const int first)
{
	size_t queued[DOQ_MAX_CONNS];
	size_t all = 0;
	for(int i = 0; i < DOQ_MAX_CONNS; i++)
	{
		struct doq_conn *c = &g_conns[i];
		queued[i] = c->used && !c->closing ? SSL_get_accept_stream_queue_len(c->ssl) : 0;
		if(c->waiting > queued[i])
			c->waiting = queued[i];
		if(c->retire_queued > queued[i])
			c->retire_queued = queued[i];
		all += c->waiting;
	}
	for(int k = 0; k < DOQ_MAX_CONNS; k++)
	{
		const int i = (first + k) % DOQ_MAX_CONNS;
		struct doq_conn *c = &g_conns[i];
		if(queued[i] == c->waiting)
			continue;
		size_t same_src = 0;
		for(int j = 0; j < DOQ_MAX_CONNS; j++)
			if(g_conns[j].used && strcmp(g_conns[j].client, c->client) == 0)
				same_src += g_conns[j].waiting;
		size_t room = all < DOQ_MAX_WAITING ? DOQ_MAX_WAITING - all : 0;
		const size_t src_room = same_src < DOQ_MAX_WAITING_PER_SOURCE ?
		                        DOQ_MAX_WAITING_PER_SOURCE - same_src : 0;
		if(src_room < room)
			room = src_room;
		// A retiring connection takes the streams waiting when its last
		// queries are done, once (see doq_reap()), including all that were
		// queued when it retired, within the caps above. Of those arriving
		// after the retirement, only as many may wait as its address has
		// slots; one more closes it below with DOQ_NO_ERROR and loses the
		// queries waiting and in flight on it.
		if(c->retiring)
		{
			const size_t limit = c->retire_queued + DOQ_MAX_STREAMS_PER_SOURCE;
			const size_t late = c->waiting < limit ? limit - c->waiting : 0;
			if(late < room)
				room = late;
		}
		const size_t arrived = queued[i] - c->waiting;
		const size_t excess = arrived > room ? arrived - room : 0;
		if(excess == 0)
		{
			c->waiting += arrived;
			all += arrived;
			continue;
		}
		if(c->retiring || c->ntaken + excess > DOQ_MAX_CONN_STREAMS)
		{
			log_debug(DEBUG_TLS, "dotdoh: DoQ streams waiting for a slot at the limit, closing a connection from %s",
			          c->client);
			all -= c->waiting;
			c->waiting = 0;
			doq_close_conn(c, c->retiring ? DOQ_NO_ERROR : DOQ_EXCESSIVE_LOAD);
			continue;
		}
		log_debug(DEBUG_TLS, "dotdoh: DoQ streams waiting for a slot at the limit, resetting %zu from %s",
		          excess, c->client);
		const size_t was = c->waiting;
		size_t reset = 0;
		while(reset < excess)
		{
			SSL *st = conn_take_stream(c);
			if(st == NULL)
				break;
			const bool bidi = (SSL_get_stream_type(st) & SSL_STREAM_TYPE_WRITE) != 0;
			doq_reset_stream(st, bidi ? DOQ_EXCESSIVE_LOAD : DOQ_PROTOCOL_ERROR);
			SSL_free(st);
			reset++;
		}
		c->waiting = queued[i] - reset;
		all += c->waiting - was;
	}
}

// Accept new streams on every connection. Each pass starts with the connection
// after the one the previous pass started with, so while all stream slots are
// taken a freed one does not always go to the same connection.
static void conns_accept_streams(void)
{
	static int first = 0;
	int started = -1;
	for(int k = 0; k < DOQ_MAX_CONNS; k++)
	{
		const int i = (first + k) % DOQ_MAX_CONNS;
		if(!g_conns[i].used)
			continue;
		if(started < 0)
			started = i;
		conn_accept_streams(&g_conns[i]);
	}
	conns_limit_waiting(first);
	if(started >= 0)
		first = (started + 1) % DOQ_MAX_CONNS;
}

// Accept every connection whose handshake completed on this listener.
static void listener_accept_all(SSL *listener)
{
	for(;;)
	{
		SSL *cs = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);
		if(cs == NULL)
			break;
		struct doq_conn *c = conn_new(cs); // refuses cs on failure
		if(c != NULL)
			conn_accept_streams(c);
	}
}

// Whether a connection is past its stream budget or its lifetime and to be
// closed at its first quiet moment, see DOQ_QUIET_MS.
static bool conn_due(const struct doq_conn *c)
{
	return c->ntaken >= DOQ_MAX_CONN_STREAMS || doq_now() >= c->hard_deadline;
}

// How long poll() may sleep before an OpenSSL QUIC timer needs service, capped
// so a stopping thread is noticed promptly and the deadline sweep still runs.
static int doq_event_timeout_ms(void)
{
	int best = 1000;
	struct timeval tv;
	int inf = 0;
	for(int i = 0; i < g_nlisten; i++)
		if(SSL_get_event_timeout(g_listeners[i].ssl, &tv, &inf) == 1 && !inf)
		{
			const long ms = tv.tv_sec * 1000 + tv.tv_usec / 1000;
			if(ms < best)
				best = ms < 0 ? 0 : (int)ms;
		}
	const uint64_t now = doq_now_ms();
	for(int i = 0; i < DOQ_MAX_CONNS; i++)
	{
		if(!g_conns[i].used)
			continue;
		if(SSL_get_event_timeout(g_conns[i].ssl, &tv, &inf) == 1 && !inf)
		{
			const long ms = tv.tv_sec * 1000 + tv.tv_usec / 1000;
			if(ms < best)
				best = ms < 0 ? 0 : (int)ms;
		}
		// Wake up for the close bound too
		if(g_conns[i].closing)
		{
			const uint64_t left = g_conns[i].close_deadline > now ?
			                      g_conns[i].close_deadline - now : 0;
			if(left < (uint64_t)best)
				best = (int)left;
		}
		// and for the quiet moment of a connection due to be closed
		else if(!g_conns[i].retiring && g_conns[i].nstreams == 0 &&
		        SSL_get_accept_stream_queue_len(g_conns[i].ssl) == 0 &&
		        conn_due(&g_conns[i]))
		{
			const uint64_t quiet = g_conns[i].last_take_ms + DOQ_QUIET_MS;
			const uint64_t left = quiet > now ? quiet - now : 0;
			if(left < (uint64_t)best)
				best = (int)left;
		}
	}
	// Wake up for the refused connections too
	for(int i = 0; i < DOQ_MAX_REFUSED; i++)
		if(g_refused[i].ssl != NULL)
		{
			if(SSL_get_event_timeout(g_refused[i].ssl, &tv, &inf) == 1 && !inf)
			{
				const long ms = tv.tv_sec * 1000 + tv.tv_usec / 1000;
				if(ms < best)
					best = ms < 0 ? 0 : (int)ms;
			}
			const uint64_t left = g_refused[i].deadline > now ?
			                      g_refused[i].deadline - now : 0;
			if(left < (uint64_t)best)
				best = (int)left;
		}
	// Wake up for the stream deadlines too
	for(int i = 0; i < DOQ_MAX_STREAMS; i++)
		if(g_streams[i].used)
		{
			const uint64_t left = g_streams[i].deadline > now ?
			                      g_streams[i].deadline - now : 0;
			if(left < (uint64_t)best)
				best = (int)left;
		}
	// A UDP handoff due to be sent once more
	const int64_t now_ms = dotdoh_msec();
	for(int i = 0; i < DOQ_MAX_STREAMS; i++)
	{
		const struct doq_stream *s = &g_streams[i];
		if(s->used && s->udpfd >= 0 && s->udp_resend > 0 && s->udp_resend - now_ms < best)
			best = s->udp_resend <= now_ms ? 0 : (int)(s->udp_resend - now_ms);
	}
	return best;
}

// Tear down connections that are closed by the peer, or over a deadline, and
// free closing ones once their close is complete.
static void doq_reap(void)
{
	const time_t now = doq_now();
	const uint64_t now_ms = doq_now_ms();

	// Streams first: a stream over its deadline is a stalled query, not
	// necessarily a bad connection, so only the stream goes.
	for(int i = 0; i < DOQ_MAX_STREAMS; i++)
	{
		struct doq_stream *s = &g_streams[i];
		if(!s->used)
			continue;
		if(now_ms >= s->deadline)
		{
			log_debug(DEBUG_TLS, "dotdoh: DoQ query from %s timed out", s->conn->client);
			doq_reset_stream(s->ssl, DOQ_INTERNAL_ERROR);
			stream_free(s);
		}
	}

	for(int i = 0; i < DOQ_MAX_CONNS; i++)
	{
		struct doq_conn *c = &g_conns[i];
		if(!c->used)
			continue;
		if(c->closing)
		{
			// Nothing more can be written once the shutdown has begun, so
			// queries still in flight on it cannot be answered.
			for(int k = 0; k < DOQ_MAX_STREAMS && c->nstreams > 0; k++)
				if(g_streams[k].used && g_streams[k].conn == c)
					stream_free(&g_streams[k]);
			if(doq_shutdown(c->ssl, c->close_code, false) || doq_now_ms() >= c->close_deadline)
				conn_free(c);
			continue;
		}
		SSL_CONN_CLOSE_INFO info;
		const bool closed = SSL_get_conn_close_info(c->ssl, &info, sizeof(info)) == 1;
		const bool empty = c->nstreams == 0 && SSL_get_accept_stream_queue_len(c->ssl) == 0;
		const bool idle = empty && now >= c->idle_deadline;
		const bool quiet = empty && !c->retiring && conn_due(c) &&
		                   now_ms >= c->last_take_ms + DOQ_QUIET_MS;
		// Never quiet past its lifetime, see DOQ_QUIET_MS
		if(now >= c->hard_deadline + DOQ_RETIRE_GRACE_S)
			conn_retire(c);
		if(c->retiring && now >= c->retire_by)
			c->retire_left = 0;
		if(closed)
			conn_free(c);
		else if(idle || quiet)
			doq_close_conn(c, DOQ_NO_ERROR);
		else if(c->retiring && c->nstreams == 0)
		{
			// The client went on sending queries while the last ones were
			// answered. Those already queued now are taken and answered as
			// well, once; streams that queue after them end with the close.
			const size_t queued = SSL_get_accept_stream_queue_len(c->ssl);
			if(!c->retire_drain && queued > 0 && now < c->retire_by)
			{
				c->retire_drain = true;
				c->retire_left = queued;
			}
			else if(c->retire_left == 0 || queued == 0)
				doq_close_conn(c, DOQ_NO_ERROR);
		}
	}
}

static bool doq_running = false;

bool __attribute__((pure)) dotdoh_doq_running(void)
{
	return doq_running;
}

void *dotdoh_doq_thread(void *val)
{
	(void)val;
	prctl(PR_SET_NAME, thread_names[DOTDOH_DOQ], 0, 0, 0);

	// The main thread handles termination signals; this loop only checks `killed`.
	sigset_t set;
	sigemptyset(&set);
	sigaddset(&set, SIGTERM);
	sigaddset(&set, SIGINT);
	sigaddset(&set, SIGHUP);
	pthread_sigmask(SIG_BLOCK, &set, NULL);

	for(int i = 0; i < DOQ_MAX_STREAMS; i++)
		g_streams[i].upfd = g_streams[i].udpfd = -1;

	// Wait for the webserver thread to write the TLS certificate before loading
	// it. On a fresh install it does not exist yet; retrying (instead of exiting)
	// avoids leaving DoQ down until the next restart. `killed` breaks us out.
	bool waited = false;
	for(;;)
	{
		char *cert = dotdoh_cert_path();
		if(cert != NULL && access(cert, R_OK) == 0)
		{
			g_ctx = doq_build_ctx(cert);
			if(g_ctx != NULL)
			{
				struct stat st;
				g_cert_mtime = stat(cert, &st) == 0 ? st.st_mtime : 0;
				free(cert);
				break;
			}
		}
		free(cert);
		if(killed)
			return NULL;
		if(!waited)
		{
			log_info("dotdoh: DoQ waiting for the webserver TLS certificate");
			waited = true;
		}
		wait_for_shutdown(1000);
		if(killed)
			return NULL;
	}

	if(listeners_open() == 0)
	{
		log_err("dotdoh: DoQ listener could not bind any socket on UDP port %d", DOQ_PORT);
		SSL_CTX_free(g_ctx);
		g_ctx = NULL;
		return NULL;
	}
	log_info("dotdoh: DoQ server listening on UDP port %d", DOQ_PORT);
	doq_running = true;

	time_t last_cert_check = doq_now();
	while(!killed)
	{
		// Pick up a renewed certificate (checked at a coarse interval; renewal is
		// on a multi-day timescale, so a minute of detection latency is fine).
		const time_t tnow = doq_now();
		if(tnow - last_cert_check >= 60)
		{
			last_cert_check = tnow;
			doq_reload_cert_if_changed();
		}
		if(g_nlisten == 0)
		{
			// A rebind after a certificate change failed: back off and retry,
			// rather than sitting idle until the certificate changes again.
			wait_for_shutdown(1000);
			if(killed)
				break;
			listeners_open();
			continue;
		}

		// Poll set: every listener socket plus the loopback socket of each stream
		// currently waiting on one.
		struct pollfd pfd[2 + DOQ_MAX_STREAMS + 1];
		struct doq_stream *pstream[2 + DOQ_MAX_STREAMS];
		uint64_t pgen[2 + DOQ_MAX_STREAMS];
		nfds_t n = 0;
		for(int i = 0; i < g_nlisten; i++)
		{
			pfd[n].fd = g_listeners[i].fd;
			pfd[n].events = POLLIN;
			if(SSL_net_write_desired(g_listeners[i].ssl))
				pfd[n].events |= POLLOUT;
			pfd[n].revents = 0;
			pstream[n] = NULL;
			pgen[n] = 0;
			n++;
		}
		// A connection may also need to write; its datagrams leave through a
		// listener socket, so arm POLLOUT on all of them.
		bool conn_wants_write = false;
		for(int i = 0; i < DOQ_MAX_CONNS && !conn_wants_write; i++)
			if(g_conns[i].used && SSL_net_write_desired(g_conns[i].ssl))
				conn_wants_write = true;
		for(int i = 0; i < DOQ_MAX_REFUSED && !conn_wants_write; i++)
			if(g_refused[i].ssl != NULL && SSL_net_write_desired(g_refused[i].ssl))
				conn_wants_write = true;
		if(conn_wants_write)
			for(nfds_t k = 0; k < n; k++)
				pfd[k].events |= POLLOUT;
		for(int i = 0; i < DOQ_MAX_STREAMS; i++)
		{
			struct doq_stream *s = &g_streams[i];
			if(!s->used)
				continue;
			if(s->udpfd >= 0)
			{
				pfd[n].fd = s->udpfd;
				pfd[n].events = POLLIN;
			}
			else if(s->upfd >= 0 && s->up_ev != 0)
			{
				pfd[n].fd = s->upfd;
				pfd[n].events = s->up_ev;
			}
			else
				continue;
			pfd[n].revents = 0;
			pstream[n] = s;
			pgen[n] = s->gen;
			n++;
		}

		// The final descriptor only wakes the poll, it has no connection.
		pfd[n] = (struct pollfd){ .fd = shutdown_event_fd, .events = POLLIN };
		const int pr = poll(pfd, n + 1, doq_event_timeout_ms());
		if(killed)
			break;
		if(pr < 0 && errno != EINTR)
		{
			const struct timespec backoff = { .tv_sec = 0, .tv_nsec = 100000000 };
			nanosleep(&backoff, NULL);
			continue;
		}

		// Let OpenSSL process incoming datagrams and fire its timers.
		for(int i = 0; i < g_nlisten; i++)
			SSL_handle_events(g_listeners[i].ssl);
		for(int i = 0; i < DOQ_MAX_CONNS; i++)
			if(g_conns[i].used)
				SSL_handle_events(g_conns[i].ssl);
		for(int i = 0; i < DOQ_MAX_REFUSED; i++)
			if(g_refused[i].ssl != NULL)
				refused_drive(&g_refused[i]);

		// New connections, then new streams on existing connections.
		for(int i = 0; i < g_nlisten; i++)
			listener_accept_all(g_listeners[i].ssl);
		conns_accept_streams();

		// Drive every live stream. QUIC readiness is not an fd condition, so the
		// stream states that read or write on the connection are simply retried
		// each wake-up; the loopback states only run when their fd is ready. The
		// accepts above may have freed a polled slot and handed it to a new stream,
		// whose fd these revents do not describe, so the generation must match.
		// Streams of a closing connection are left for doq_reap() to free: their
		// answers can no longer be written.
		for(nfds_t i = 0; i < n; i++)
			if(pstream[i] != NULL && pstream[i]->used && pstream[i]->gen == pgen[i] &&
			   !pstream[i]->conn->closing && pfd[i].revents != 0 &&
			   drive_stream(pstream[i]) < 0)
				stream_free(pstream[i]);
		for(int i = 0; i < DOQ_MAX_STREAMS; i++)
		{
			struct doq_stream *s = &g_streams[i];
			if(!s->used || s->upfd >= 0 || s->udpfd >= 0 || s->conn->closing)
				continue; // loopback states are driven by their fd above
			if(drive_stream(s) < 0)
				stream_free(s);
		}

		// Send a query dnsmasq has not answered in time once more. A failed
		// resend leaves the first copy to be answered
		const int64_t resend_ms = dotdoh_msec();
		for(int i = 0; i < DOQ_MAX_STREAMS; i++)
		{
			struct doq_stream *s = &g_streams[i];
			if(s->used && s->udpfd >= 0 && s->udp_resend > 0 && resend_ms >= s->udp_resend &&
			   !s->conn->closing)
			{
				dotdoh_udp_send(s->udpfd, s->wbuf + 2, s->wlen - 2, NULL);
				s->udp_resend = 0;
			}
		}

		doq_reap();
		// Send the resets and FINs queued above now: OpenSSL would otherwise
		// send them only on the next wake-up, which may be a second away
		// That tick also reads datagrams, so take the connections it completed
		for(int i = 0; i < g_nlisten; i++)
		{
			SSL_handle_events(g_listeners[i].ssl);
			listener_accept_all(g_listeners[i].ssl);
		}
		// Streams that waited for a slot freed above
		conns_accept_streams();
	}
	doq_running = false;

	for(int i = 0; i < DOQ_MAX_STREAMS; i++)
		if(g_streams[i].used)
			stream_free(&g_streams[i]);
	for(int i = 0; i < DOQ_MAX_CONNS; i++)
		if(g_conns[i].used)
			conn_free(&g_conns[i]);
	refused_free_all();
	dotdoh_udp_release();
	// Release the pooled per-stream buffers (kept attached across reuse). Only
	// slots that actually served a stream have them; guard against NULL as FTL's
	// free() wrapper warns on a NULL argument.
	for(int i = 0; i < DOQ_MAX_STREAMS; i++)
	{
		if(g_streams[i].rbuf != NULL) free(g_streams[i].rbuf);
		if(g_streams[i].abuf != NULL) free(g_streams[i].abuf);
		if(g_streams[i].wbuf != NULL) free(g_streams[i].wbuf);
		g_streams[i].rbuf = g_streams[i].abuf = g_streams[i].wbuf = NULL;
	}
	listeners_close();
	if(g_ctx != NULL)
	{
		SSL_CTX_free(g_ctx);
		g_ctx = NULL;
	}
	BIO_meth_free(g_filter_meth);
	g_filter_meth = NULL;
	return NULL;
}

#else // !HAVE_TLS || !HAVE_QUIC

// Without OpenSSL QUIC there is no DoQ listener. dns.doq still starts this
// thread, which returns immediately, so the setting is inert rather than fatal.
// The stub is a const-folding candidate, so silence the GCC-only
// -Wsuggest-attribute suggestion that -Werror would otherwise turn into a build
// failure on any OpenSSL older than 4.0.
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wsuggest-attribute=const"
#endif
bool dotdoh_doq_running(void)
{
	return false;
}

void *dotdoh_doq_thread(void *val)
{
	(void)val;
	return NULL;
}
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic pop
#endif

#endif // HAVE_TLS && HAVE_QUIC
