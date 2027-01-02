/* Pi-hole: A black hole for Internet advertisements
*  (c) 2026 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  In-process TLS front terminator (HTTP/1.1, HTTP/2, HTTP/3)
*
*  Bind the public TLS port, terminate TLS, and forward plain HTTP/1.1 to the
*  CivetWeb backend on the loopback interface. TLS is the only thing this layer
*  understands for HTTP/1.1; everything above it (HTTP framing, keep-alive,
*  routing, Lua, auth) stays in CivetWeb, which now speaks plain HTTP/1.1 on
*  loopback. On top of the same public port the terminator also gateways HTTP/2
*  (nghttp2, ALPN "h2", over TLS/TCP) and HTTP/3 (nghttp3 over OpenSSL QUIC,
*  ALPN "h3", over UDP), bridging both to the same HTTP/1.1 backend.
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */

#include "FTL.h"
#include "webserver/terminator.h"
// native DoH: dotdoh_server_resolve(), base64url_decode(), doh_answer_min_ttl(),
// dotdoh_source_allowed(), dotdoh_doh_enabled(), and DNS_MSG_MAX
#include "dotdoh/server.h"
#include "dotdoh/framing.h"
#include "dotdoh/edns_pad.h"
// log_err(), log_info(), log_warn()
#include "log.h"
// webserver_acl_allows()
#include "webserver/webserver.h"
// tls_apply_server_policy()
#include "webserver/x509.h"

// The terminator is entirely OpenSSL-based; without TLS it does not exist. Guard
// the whole body (like tls_client.c) so a no-TLS build still compiles. webserver.c
// guards every terminator_start()/stop() call with HAVE_TLS; only the token
// accessor (referenced unconditionally by the civetweb PROXY parser) needs a stub.
#ifdef HAVE_TLS

#include <openssl/ssl.h>
#include <openssl/err.h>

#ifdef HAVE_HTTP2
#include <nghttp2/nghttp2.h>
#endif

#ifdef HAVE_HTTP3
#include <openssl/quic.h>
#include <openssl/bio.h>
#include <openssl/opensslv.h>
#include <nghttp3/nghttp3.h>
#include <time.h>
// HTTP/3 forwards the real client IP via SSL_get_peer_addr(), a per-connection
// QUIC peer getter added in OpenSSL 4.0; refuse to build against older OpenSSL
// rather than attributing every request to the loopback terminator.
#if OPENSSL_VERSION_NUMBER < 0x40000000L
#error "HTTP/3 requires OpenSSL >= 4.0, which provides SSL_get_peer_addr() for QUIC (needed to forward the real client IP). Upgrade OpenSSL to 4.0 or later, or build without nghttp3 to disable HTTP/3."
#endif
#endif

#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <sys/prctl.h>
#include <sys/eventfd.h>
#include <pthread.h>
#include <poll.h>
#include <unistd.h>
#include <fcntl.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <errno.h>
#include <stdlib.h>
#include <stdatomic.h>

// Bidirectional relay buffer size (per direction, per iteration).
#define RELAY_BUF 16384u
// Socket send/receive timeout so a stuck peer cannot pin a handler thread.
#define IO_TIMEOUT_SEC 30
// Cap on concurrent handler threads so a connection flood on the public TLS port
// cannot exhaust the FTL process (threads, fds, memory). A browser needs only a
// handful thanks to keep-alive and h2/h3 multiplexing, so this is generous for the
// admin UI yet fatal to a flood; connections beyond it are dropped immediately.
#define TERMINATOR_MAX_HANDLERS 256
// Same cap for concurrent HTTP/3 connections. The QUIC gateway runs on one thread
// and holds per-connection OpenSSL/nghttp3 state (plus a backend fd per request
// stream), so an uncapped handshake flood would exhaust memory/fds; connections
// beyond this are closed once accepted, mirroring the TCP handler cap.
#define TERMINATOR_MAX_H3_CONNS 256
// Absolute wall-clock budget for the whole TLS handshake, independent of the
// per-recv SO_RCVTIMEO (which a byte-at-a-time peer resets on every recv).
#define HANDSHAKE_TIMEOUT_SEC 15

// Number of live handler threads, for the cap above.
static atomic_int active_handlers = 0;

// Per-source-IP connection cap, so one client cannot hold every handler/QUIC slot
// and lock out the DoH resolver and the admin UI (a global cap alone does not
// bound a single source). Mirrors DOT_MAX_CONNS_PER_IP in dot_server.c. Sized to
// a quarter of the global caps; a browser or DoH client stays well under it.
#define TERMINATOR_MAX_CONNS_PER_IP 64
// served: when a DoH3 worker last took one of the source's jobs, under h3_jobs_mtx
// streams: HTTP/2 requests forwarded to CivetWeb and not finished yet
struct ip_slot { uint8_t key[16]; unsigned count; unsigned jobs; uint64_t served; unsigned streams; };
// One slot per distinct source. Sized for the combined worst case of both
// subsystems (TCP handlers and HTTP/3 connections, each with its own global cap
// and both keyed into this one table), so a free slot always exists while either
// global cap still has headroom - even with every connection from a distinct IP.
static struct ip_slot ip_table[TERMINATOR_MAX_HANDLERS + TERMINATOR_MAX_H3_CONNS];
static pthread_mutex_t ip_table_mtx = PTHREAD_MUTEX_INITIALIZER;

// A 16-byte canonical key for a peer address (IPv4 stored v4-mapped), for the
// per-source counters. Ports are ignored - the cap is per host, not per socket.
static void ip_key(const struct sockaddr_storage *ss, uint8_t key[16])
{
	memset(key, 0, 16);
	if(ss->ss_family == AF_INET6)
		memcpy(key, &((const struct sockaddr_in6 *)ss)->sin6_addr, 16);
	else if(ss->ss_family == AF_INET)
	{
		key[10] = 0xff; key[11] = 0xff;
		memcpy(key + 12, &((const struct sockaddr_in *)ss)->sin_addr, 4);
	}
}

// Reserve a per-source slot; returns true (and increments) when the source is
// under TERMINATOR_MAX_CONNS_PER_IP, false when it is at the cap. The table is
// sized so a free slot is always available while a global cap has headroom, so a
// full table never spuriously rejects. Pair every true with one ip_release(key).
static bool ip_reserve(const uint8_t key[16])
{
	pthread_mutex_lock(&ip_table_mtx);
	struct ip_slot *slot = NULL, *freeslot = NULL;
	for(size_t i = 0; i < sizeof(ip_table) / sizeof(ip_table[0]); i++)
	{
		if(ip_table[i].count == 0)
		{ if(freeslot == NULL) freeslot = &ip_table[i]; }
		else if(memcmp(ip_table[i].key, key, 16) == 0)
		{ slot = &ip_table[i]; break; }
	}
	bool ok;
	if(slot != NULL)
		ok = slot->count < TERMINATOR_MAX_CONNS_PER_IP ? (slot->count++, true) : false;
	else if(freeslot != NULL)
	{ memcpy(freeslot->key, key, 16); freeslot->count = 1; freeslot->jobs = 0; freeslot->served = 0; freeslot->streams = 0; ok = true; }
	else
		ok = false;
	pthread_mutex_unlock(&ip_table_mtx);
	return ok;
}

static void ip_release(const uint8_t key[16])
{
	pthread_mutex_lock(&ip_table_mtx);
	for(size_t i = 0; i < sizeof(ip_table) / sizeof(ip_table[0]); i++)
		if(ip_table[i].count > 0 && memcmp(ip_table[i].key, key, 16) == 0)
		{ ip_table[i].count--; break; }
	pthread_mutex_unlock(&ip_table_mtx);
}

#ifdef HAVE_HTTP2
// Caps on forwarded HTTP/2 requests, as each one can hold up to 256 KiB of a
// response its client does not read. A single source gets a quarter of them
#define H2_MAX_STREAMS 512u
#define H2_MAX_STREAMS_PER_IP (H2_MAX_STREAMS / 4)
static unsigned h2_streams_n = 0; // under ip_table_mtx

// Count a forwarded request against its source (which holds an ip_table slot
// through its connection). Pair every true with one ip_stream_done(key)
static bool ip_stream_start(const uint8_t key[16])
{
	bool ok = false;
	pthread_mutex_lock(&ip_table_mtx);
	for(size_t i = 0; h2_streams_n < H2_MAX_STREAMS && i < sizeof(ip_table) / sizeof(ip_table[0]); i++)
		if(ip_table[i].count > 0 && memcmp(ip_table[i].key, key, 16) == 0)
		{
			if(ip_table[i].streams < H2_MAX_STREAMS_PER_IP)
			{
				ip_table[i].streams++;
				h2_streams_n++;
				ok = true;
			}
			break;
		}
	pthread_mutex_unlock(&ip_table_mtx);
	return ok;
}

static void ip_stream_done(const uint8_t key[16])
{
	pthread_mutex_lock(&ip_table_mtx);
	for(size_t i = 0; i < sizeof(ip_table) / sizeof(ip_table[0]); i++)
		if(ip_table[i].count > 0 && memcmp(ip_table[i].key, key, 16) == 0)
		{
			ip_table[i].streams--;
			h2_streams_n--;
			break;
		}
	pthread_mutex_unlock(&ip_table_mtx);
}
#endif

// A per-boot secret carried in a custom PROXY v2 TLV so the loopback CivetWeb
// backend can tell a genuine terminator->backend header apart from one forged by
// another local process (the loopback bind is the only other trust gate, and the
// backend port is locally reachable). PP2_TYPE_MIN_CUSTOM..MAX_CUSTOM is 0xE0-EF.
#define PP2_TYPE_FTL_TOKEN 0xE0u
#define PROXY_TOKEN_LEN 16u
// Largest PROXY v2 header we emit: 16 header + 36 IPv6 address block + 8 SSL TLV
// + (3 + PROXY_TOKEN_LEN) token TLV.
#define PROXY_V2_MAX (16u + 36u + 8u + 3u + PROXY_TOKEN_LEN)
static unsigned char g_proxy_token[PROXY_TOKEN_LEN];
static bool g_proxy_token_ready = false;
// FTL's secure RNG (getrandom with a /dev/urandom fallback); declared here to
// avoid pulling the whole config/password.h (and its config types) into this TU.
extern bool get_secure_randomness(uint8_t *buffer, const size_t length);

// Generate the per-boot backend-auth token once; idempotent. A restart (e.g.
// cert renewal) must not rewrite it while leftover detached handlers may still
// be reading it. Returns false only if the RNG fails.
static bool ensure_proxy_token(void)
{
	if(g_proxy_token_ready)
		return true;
	if(!get_secure_randomness(g_proxy_token, sizeof(g_proxy_token)))
		return false;
	g_proxy_token_ready = true;
	return true;
}

// Hex-encode the per-boot token into out (needs 2*PROXY_TOKEN_LEN+1 bytes),
// generating it if necessary. webserver.c passes this to the loopback backend
// as its "proxy_protocol_secret", the shared secret the backend uses to
// authenticate our PROXY headers. Returns false if out is too small or the RNG
// fails.
bool terminator_proxy_token_hex(char *out, size_t outsz)
{
	static const char hex[] = "0123456789abcdef";
	size_t i;
	if(outsz < 2 * PROXY_TOKEN_LEN + 1 || !ensure_proxy_token())
		return false;
	for(i = 0; i < PROXY_TOKEN_LEN; i++)
	{
		out[2 * i]     = hex[g_proxy_token[i] >> 4];
		out[2 * i + 1] = hex[g_proxy_token[i] & 0x0F];
	}
	out[2 * PROXY_TOKEN_LEN] = '\0';
	return true;
}

#ifndef HAVE_HTTP3
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wsuggest-attribute=const"
#endif
bool terminator_h3_running(void)
{
	return false;
}

bool terminator_h3_running_on_port(const in_port_t port)
{
	(void)port;
	return false;
}
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic pop
#endif
#endif

// Passed to each detached handler: the client fd plus our own reference to the
// SSL_CTX, taken while it is live, so terminator_stop() can free the context
// without racing a handler that has not yet reached SSL_new().
struct handler_arg { int client_fd; SSL_CTX *ctx; uint8_t ipkey[16]; };

// Monotonic milliseconds, for wall-clock deadlines.
static uint64_t mono_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

// Terminator state. There is a single terminator instance for the whole
// process, mirroring the single CivetWeb context in webserver.c.
static SSL_CTX *ssl_ctx = NULL;
static pthread_mutex_t ssl_ctx_mtx = PTHREAD_MUTEX_INITIALIZER;
static int listen_fds[TERMINATOR_MAX_LISTENERS];
static unsigned n_listen_fds = 0;
static int backend_port = 0;
static volatile bool running = false;
static pthread_t accept_tid;
static bool accept_tid_valid = false;

#ifdef HAVE_HTTP3
// HTTP/3 (QUIC) listener state, owned by the dedicated event-loop thread below
// (one UDP socket and OpenSSL QUIC listener per TLS port, all connections and
// streams).
static SSL_CTX *quic_ctx = NULL;
static int quic_fds[TERMINATOR_MAX_LISTENERS];
static unsigned n_quic_fds = 0;
static pthread_t quic_tid;
static bool quic_tid_valid = false;
static volatile bool quic_running = false;

#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wsuggest-attribute=pure"
#pragma GCC diagnostic ignored "-Wsuggest-attribute=const"
#endif
bool terminator_h3_running(void)
{
	return quic_running;
}
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic pop
#endif
// Where each QUIC socket is bound, so Alt-Svc on an h2 connection only names
// the HTTP/3 ports reachable on the address that connection arrived on.
static struct sockaddr_in6 quic_addrs[TERMINATOR_MAX_LISTENERS];
static bool quic_v6only[TERMINATOR_MAX_LISTENERS];
// The OpenSSL QUIC listener on each socket, created before the event loop
// starts and freed by it
static SSL *quic_listeners[TERMINATOR_MAX_LISTENERS];

bool terminator_h3_running_on_port(const in_port_t port)
{
	if(!quic_running)
		return false;
	for(unsigned i = 0; i < n_quic_fds; i++)
		if(ntohs(quic_addrs[i].sin6_port) == port)
			return true;
	return false;
}

// Current certificate material for QUIC. Only accessed on the QUIC event-loop
// thread, so handshakes and reloads never race.
static SSL_CTX *quic_cert_src = NULL;

// Certificate reload requested by terminator_reload_cert(). The event loop
// swaps quic_cert_src so only new connections use the new certificate while
// existing QUIC connections and listeners keep running.
static pthread_mutex_t quic_reload_mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t quic_reload_cv = PTHREAD_COND_INITIALIZER;
static SSL_CTX *quic_reload_new_ctx = NULL;
static volatile bool quic_reload_pending = false;
static bool quic_reload_done = false;
static bool quic_reload_ok = false;

#ifdef HAVE_HTTP2
// Build the Alt-Svc value for the TCP connection on fd: every HTTP/3 port whose
// QUIC socket covers the local address the connection arrived on, once each, in
// webserver.port order (RFC 7838 3: first is most preferred). "" if none.
static void quic_altsvc(int fd, char *out, size_t outsz)
{
	out[0] = '\0';
	struct sockaddr_storage ss;
	socklen_t len = sizeof(ss);
	if(getsockname(fd, (struct sockaddr *)&ss, &len) != 0)
		return;
	// quic_addrs holds IPv4 addresses v4-mapped, as ip_key() writes them
	struct in6_addr local;
	ip_key(&ss, local.s6_addr);
	const bool local_v4 = IN6_IS_ADDR_V4MAPPED(&local);
	static const uint8_t v4any[4] = { 0 };

	size_t used = 0;
	for(unsigned i = 0; i < n_quic_fds; i++)
	{
		// "::" covers everything unless IPv6-only, "0.0.0.0" every IPv4 address
		const struct in6_addr *a = &quic_addrs[i].sin6_addr;
		bool covers;
		if(IN6_IS_ADDR_UNSPECIFIED(a))
			covers = !quic_v6only[i] || !local_v4;
		else if(IN6_IS_ADDR_V4MAPPED(a) && memcmp(&a->s6_addr[12], v4any, 4) == 0)
			covers = local_v4;
		else
			covers = memcmp(a, &local, sizeof(*a)) == 0;
		if(!covers)
			continue;

		char val[32];
		const int vn = snprintf(val, sizeof(val), "h3=\":%u\"; ma=86400",
		                        (unsigned)ntohs(quic_addrs[i].sin6_port));
		if(vn <= 0 || strstr(out, val) != NULL)
			continue;
		if(used + (used > 0 ? 2 : 0) + (size_t)vn >= outsz)
			break;
		used += (size_t)snprintf(out + used, outsz - used, "%s%s", used > 0 ? ", " : "", val);
	}
}
#endif
#endif

// Log the pending OpenSSL error queue at error level, prefixed with context.
static void log_ssl_errors(const char *context)
{
	unsigned long e;
	while((e = ERR_get_error()) != 0)
	{
		char buf[256];
		ERR_error_string_n(e, buf, sizeof(buf));
		log_err("Terminator: %s: %s", context, buf);
	}
}

// ALPN selection: pick our most-preferred protocol the client offers ("h2" when
// HTTP/2 is compiled in, else "http/1.1"). Done by hand to avoid the confusing
// server/client argument order of SSL_select_next_proto().
static int alpn_select_cb(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                          const unsigned char *in, unsigned int inlen, void *arg)
{
	static const char *const prefs[] = {
#ifdef HAVE_HTTP2
		"h2",
#endif
		"http/1.1"
	};
	(void)ssl;
	(void)arg;
	for(size_t p = 0; p < sizeof(prefs) / sizeof(prefs[0]); p++)
	{
		const size_t plen = strlen(prefs[p]);
		// The client's ALPN list is a sequence of (1-byte length, bytes) entries
		for(unsigned int i = 0; i + 1 <= inlen; )
		{
			const unsigned int l = in[i];
			if(i + 1 + l > inlen)
				break;
			if(l == plen && memcmp(&in[i + 1], prefs[p], plen) == 0)
			{
				*out = &in[i + 1];
				*outlen = (unsigned char)l;
				return SSL_TLSEXT_ERR_OK;
			}
			i += 1 + l;
		}
	}
	// No overlap: decline ALPN, the client falls back to HTTP/1.1
	return SSL_TLSEXT_ERR_NOACK;
}

// Build the server-side SSL_CTX from the combined PEM (certificate + key).
static SSL_CTX *create_server_ctx(const char *cert_path)
{
	SSL_CTX *c = SSL_CTX_new(TLS_server_method());
	if(c == NULL)
	{
		log_ssl_errors("SSL_CTX_new() failed");
		return NULL;
	}
	if(!tls_apply_server_policy(c, false, "Terminator"))
	{
		SSL_CTX_free(c);
		return NULL;
	}
	// The PEM carries both the certificate (chain) and the private key.
	if(SSL_CTX_use_certificate_chain_file(c, cert_path) != 1 ||
	   SSL_CTX_use_PrivateKey_file(c, cert_path, SSL_FILETYPE_PEM) != 1 ||
	   SSL_CTX_check_private_key(c) != 1)
	{
		log_ssl_errors("loading TLS certificate/key failed");
		SSL_CTX_free(c);
		return NULL;
	}
	SSL_CTX_set_alpn_select_cb(c, alpn_select_cb, NULL);
	return c;
}

// Fill a dual-stack sockaddr_in6 for the given bind address and port. addr may be
// NULL or empty (bind all interfaces), an IPv6 literal, or an IPv4 literal (bound
// as a v4-mapped address on the IPv6 socket). Returns
// false on an unparsable address so the caller fails closed rather than silently
// widening the scope to all interfaces.
static bool fill_bind_addr(struct sockaddr_in6 *sa, const char *addr, int port)
{
	memset(sa, 0, sizeof(*sa));
	sa->sin6_family = AF_INET6;
	sa->sin6_port = htons((uint16_t)port);
	if(addr == NULL || addr[0] == '\0')
	{
		sa->sin6_addr = in6addr_any;
		return true;
	}
	if(inet_pton(AF_INET6, addr, &sa->sin6_addr) == 1)
		return true;
	struct in_addr v4;
	if(inet_pton(AF_INET, addr, &v4) == 1)
	{
		sa->sin6_addr.s6_addr[10] = 0xff; // ::ffff:a.b.c.d
		sa->sin6_addr.s6_addr[11] = 0xff;
		memcpy(&sa->sin6_addr.s6_addr[12], &v4, sizeof(v4));
		return true;
	}
	return false;
}

// EAGAIN and EWOULDBLOCK are the same value on Linux; test both only where they
// actually differ so -Wlogical-op stays quiet.
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
#define WOULDBLOCK(e) ((e) == EAGAIN || (e) == EWOULDBLOCK)
#else
#define WOULDBLOCK(e) ((e) == EAGAIN)
#endif

// Whether addr is an explicit IPv6 literal. Such an entry is bound IPv6-only, so
// "0.0.0.0:443" and "[::]:443" can coexist as the two halves of one port, while a
// "+port" entry (empty addr) is dual-stack and covers both. This matches the
// webserver.port semantics documented for CivetWeb, where "[::]:80" is IPv6 only.
static bool addr_is_v6_literal(const char *addr)
{
	struct in6_addr tmp;
	return addr != NULL && addr[0] != '\0' && inet_pton(AF_INET6, addr, &tmp) == 1;
}

// Put fd into non-blocking mode. Returns 0 or -1. Used by the TCP and QUIC
// listeners as well as the HTTP/2 and HTTP/3 gateways, so it lives outside their
// conditional blocks.
static int set_nonblocking(int fd)
{
	const int fl = fcntl(fd, F_GETFL, 0);
	if(fl < 0)
		return -1;
	return fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

// Create a socket of the given type and bind it to sa (from fill_bind_addr()).
// Returns the fd, or -1 with errno set.
static int bind_socket(const int type, const char *addr, const struct sockaddr_in6 *sa)
{
	// SOCK_CLOEXEC so the fd is not inherited across FTL's execvp() self-restart,
	// where it would keep the port busy and make the new process fail to re-bind.
	int fd = socket(AF_INET6, type | SOCK_CLOEXEC, 0);
	// A kernel without IPv6 (ipv6.disable=1) still serves all but IPv6 literals
	const bool v4 = fd < 0 && errno == EAFNOSUPPORT && !addr_is_v6_literal(addr);
	if(v4)
		fd = socket(AF_INET, type | SOCK_CLOEXEC, 0);
	if(fd < 0)
		return -1;

	const int on = 1;
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));

	int rc;
	if(v4)
	{
		struct sockaddr_in sa4 = { .sin_family = AF_INET, .sin_port = sa->sin6_port };
		memcpy(&sa4.sin_addr, sa->sin6_addr.s6_addr + 12, sizeof(sa4.sin_addr));
		rc = bind(fd, (const struct sockaddr *)&sa4, sizeof(sa4));
	}
	else
	{
		// A "+port" entry accepts both IPv4 (as v4-mapped) and IPv6 on this one
		// socket; an explicit IPv6 literal is bound IPv6-only.
		const int v6only = addr_is_v6_literal(addr) ? 1 : 0;
		setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
		rc = bind(fd, (const struct sockaddr *)sa, sizeof(*sa));
	}
	if(rc != 0)
	{
		const int err = errno;
		close(fd);
		errno = err;
		return -1;
	}
	return fd;
}

// Bind a TCP listener for the given address and port: dual-stack for a "+port"
// entry (empty addr), IPv6-only for an explicit IPv6 literal. Returns the fd or -1.
static int bind_listener(const char *addr, int port, bool optional)
{
	struct sockaddr_in6 sa;
	if(!fill_bind_addr(&sa, addr, port))
	{
		log_err("Terminator: invalid bind address '%s'", addr);
		return -1;
	}
	const int fd = bind_socket(SOCK_STREAM, addr, &sa);
	if(fd < 0)
	{
		if(optional)
			log_info("Terminator: optional TLS port %s#%d not available: %s",
			         (addr && addr[0]) ? addr : "*", port, strerror(errno));
		else
			log_err("Terminator: bind() to %s#%d failed: %s",
			        (addr && addr[0]) ? addr : "*", port, strerror(errno));
		return -1;
	}
	if(listen(fd, SOMAXCONN) != 0)
	{
		log_err("Terminator: listen() on port %d failed: %s", port, strerror(errno));
		close(fd);
		return -1;
	}
	// Non-blocking: the accept loop polls several listeners, so draining one must
	// never block the others. Accepted sockets do not inherit this.
	if(set_nonblocking(fd) != 0)
	{
		log_err("Terminator: set_nonblocking() on port %d failed: %s", port, strerror(errno));
		close(fd);
		return -1;
	}
	return fd;
}

// Connect a fresh plaintext TCP socket to the CivetWeb backend on loopback.
// Returns the fd or -1.
static int connect_backend(void)
{
	const int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if(fd < 0)
		return -1;

	const struct timeval tv = { .tv_sec = IO_TIMEOUT_SEC, .tv_usec = 0 };
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

	struct sockaddr_in sa;
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons((uint16_t)backend_port);
	sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if(connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0)
	{
		log_err("Terminator: connect to backend 127.0.0.1:%d failed: %s",
		        backend_port, strerror(errno));
		close(fd);
		return -1;
	}
	return fd;
}

// Write the full buffer to a plain fd (blocking socket). Returns 0 or -1.
static int write_all_fd(int fd, const char *buf, size_t len)
{
	while(len > 0)
	{
		const ssize_t n = write(fd, buf, len);
		if(n > 0)
		{
			buf += n;
			len -= (size_t)n;
		}
		else if(n < 0 && errno == EINTR)
			continue;
		else
			return -1;
	}
	return 0;
}

// Write the full buffer to the TLS connection. Returns 0 or -1. A blocking
// socket carries SO_SNDTIMEO, so each SSL_write() waits at most IO_TIMEOUT_SEC
// for the peer to accept data; a WANT_WRITE then means a full timeout elapsed with
// no progress. Bound the total no-progress time so a client that stops reading a
// large response cannot pin this handler thread (and its active_handlers slot)
// forever. Any forward progress resets the budget, so a slow-but-live reader is fine.
static int write_all_ssl(SSL *ssl, const char *buf, size_t len)
{
	uint64_t deadline = mono_ms() + (uint64_t)IO_TIMEOUT_SEC * 1000u;
	while(len > 0)
	{
		ERR_clear_error();
		const int n = SSL_write(ssl, buf, (int)len);
		if(n > 0)
		{
			buf += n;
			len -= (size_t)n;
			deadline = mono_ms() + (uint64_t)IO_TIMEOUT_SEC * 1000u;
		}
		else
		{
			const int err = SSL_get_error(ssl, n);
			if(err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE)
				return -1;
			const uint64_t now = mono_ms();
			if(now >= deadline)
				return -1;
			// relay() runs the socket non-blocking
			struct pollfd pfd = { .fd = SSL_get_fd(ssl),
			                      .events = (short)((err == SSL_ERROR_WANT_WRITE) ? POLLOUT : POLLIN),
			                      .revents = 0 };
			poll(&pfd, 1, (int)(deadline - now));
		}
	}
	return 0;
}

// Build a PROXY protocol v2 header (real client as source, local socket as
// destination) into hdr, which must hold at least PROXY_V2_MAX bytes. Returns 0 with the
// length in *out_len, or -1 for an unsupported family. CivetWeb parses it and
// attributes the request to the real client, not the loopback terminator, so
// client-IP logging and auth stay correct. Takes the addresses directly so
// callers without a client fd (the QUIC/HTTP3 gateway) can reuse it.
static int build_proxy_v2_sa(const struct sockaddr_storage *src,
                             const struct sockaddr_storage *dst,
                             unsigned char *hdr, size_t *out_len)
{
	static const unsigned char sig[12] =
		{ 0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A };
	memcpy(hdr, sig, sizeof(sig));
	hdr[12] = 0x21; // version 2, PROXY command
	memset(hdr + 16, 0, 36); // clear the address block (dst may be partial)
	size_t len = 0;

	if(src->ss_family == AF_INET)
	{
		const struct sockaddr_in *s = (const struct sockaddr_in *)src;
		const struct sockaddr_in *d = (const struct sockaddr_in *)dst;
		hdr[13] = 0x11; // TCP over IPv4
		hdr[14] = 0; hdr[15] = 12;
		memcpy(hdr + 16, &s->sin_addr, 4);
		if(dst->ss_family == AF_INET)
			memcpy(hdr + 20, &d->sin_addr, 4);
		memcpy(hdr + 24, &s->sin_port, 2);
		memcpy(hdr + 26, &d->sin_port, 2);
		len = 16 + 12;
	}
	else if(src->ss_family == AF_INET6)
	{
		const struct sockaddr_in6 *s = (const struct sockaddr_in6 *)src;
		const struct sockaddr_in6 *d = (const struct sockaddr_in6 *)dst;
		// The listener is dual-stack, so IPv4 clients arrive as v4-mapped IPv6;
		// emit them as IPv4 for a faithful, compact header.
		if(IN6_IS_ADDR_V4MAPPED(&s->sin6_addr))
		{
			hdr[13] = 0x11;
			hdr[14] = 0; hdr[15] = 12;
			memcpy(hdr + 16, s->sin6_addr.s6_addr + 12, 4);
			if(dst->ss_family == AF_INET6 && IN6_IS_ADDR_V4MAPPED(&d->sin6_addr))
				memcpy(hdr + 20, d->sin6_addr.s6_addr + 12, 4);
			memcpy(hdr + 24, &s->sin6_port, 2);
			memcpy(hdr + 26, &d->sin6_port, 2);
			len = 16 + 12;
		}
		else
		{
			hdr[13] = 0x21; // TCP over IPv6
			hdr[14] = 0; hdr[15] = 36;
			memcpy(hdr + 16, &s->sin6_addr, 16);
			if(dst->ss_family == AF_INET6)
				memcpy(hdr + 32, &d->sin6_addr, 16);
			memcpy(hdr + 48, &s->sin6_port, 2);
			memcpy(hdr + 50, &d->sin6_port, 2);
			len = 16 + 36;
		}
	}
	else
		return -1;

	// Announce that we terminated TLS via PP2_TYPE_SSL (0x20), value {client=
	// PP2_CLIENT_SSL (0x01), verify=0}. Without it the plaintext loopback hop
	// makes every request look like plain HTTP (no Secure cookie, wrong scheme).
	static const unsigned char ssl_tlv[8] =
		{ 0x20, 0x00, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00 };
	memcpy(hdr + len, ssl_tlv, sizeof(ssl_tlv));
	len += sizeof(ssl_tlv);

	// Authenticate this header to the backend with the per-boot token TLV, so a
	// PROXY header forged by another local process (which lacks the token) is
	// ignored rather than adopted as the client address / TLS status.
	hdr[len++] = PP2_TYPE_FTL_TOKEN;
	hdr[len++] = 0x00;
	hdr[len++] = (unsigned char)PROXY_TOKEN_LEN;
	memcpy(hdr + len, g_proxy_token, PROXY_TOKEN_LEN);
	len += PROXY_TOKEN_LEN;

	// Rewrite the v2 length field to cover the address block plus the TLVs.
	const size_t block = len - 16;
	hdr[14] = (unsigned char)(block >> 8);
	hdr[15] = (unsigned char)(block & 0xFF);

	*out_len = len;
	return 0;
}

// Same, but derive the source/destination addresses from a connected client
// socket via getpeername()/getsockname().
static int build_proxy_v2(int client_fd, unsigned char *hdr, size_t *out_len)
{
	struct sockaddr_storage src, dst;
	socklen_t sl = sizeof(src), dl = sizeof(dst);
	if(getpeername(client_fd, (struct sockaddr *)&src, &sl) != 0 ||
	   getsockname(client_fd, (struct sockaddr *)&dst, &dl) != 0)
		return -1;
	return build_proxy_v2_sa(&src, &dst, hdr, out_len);
}

// Announce the real client to the backend by writing a PROXY protocol v2 header
// once at the very start of the backend connection, before any request bytes.
// Returns 0 on success, -1 on error.
static int send_proxy_v2(int be_fd, int client_fd)
{
	unsigned char hdr[PROXY_V2_MAX]; // address block + SSL + token TLVs
	size_t len = 0;
	if(build_proxy_v2(client_fd, hdr, &len) != 0)
		return -1;
	return write_all_fd(be_fd, (const char *)hdr, len);
}

// Relay bytes both ways between the TLS'd client and the plaintext backend until
// either side closes. CivetWeb sees a normal HTTP/1.1 stream, so keep-alive,
// chunked bodies, ranges, etc. all work unchanged. It also owns the idle limits:
// it closes the backend socket when a request does not come in time. The client
// socket is non-blocking here, so a partial TLS record cannot keep SSL_read()
// from returning and that close from being noticed.
static void relay(SSL *ssl, int client_fd, int be_fd)
{
	const int fl = fcntl(client_fd, F_GETFL, 0);
	if(fl >= 0)
		fcntl(client_fd, F_SETFL, fl | O_NONBLOCK);
	char buf[RELAY_BUF];
	short want = POLLIN; // what SSL_read() waits for
	for(;;)
	{
		struct pollfd fds[2];
		fds[0].fd = client_fd;
		fds[0].events = want;
		fds[0].revents = 0;
		fds[1].fd = be_fd;
		fds[1].events = POLLIN;
		fds[1].revents = 0;

		// If OpenSSL has buffered, already-decrypted data, drain it without
		// waiting in poll() (the socket may not be readable in that case).
		if(poll(fds, 2, SSL_pending(ssl) > 0 ? 0 : -1) < 0)
		{
			if(errno == EINTR)
				continue;
			break;
		}

		// client -> backend
		if(SSL_pending(ssl) > 0 || (fds[0].revents & (want | POLLHUP | POLLERR)))
		{
			ERR_clear_error();
			const int n = SSL_read(ssl, buf, sizeof(buf));
			want = POLLIN;
			if(n > 0)
			{
				if(write_all_fd(be_fd, buf, (size_t)n) != 0)
					break;
			}
			else
			{
				const int err = SSL_get_error(ssl, n);
				if(err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE)
					break; // clean close or fatal error
				if(err == SSL_ERROR_WANT_WRITE)
					want = POLLOUT;
			}
		}

		// backend -> client
		if(fds[1].revents & (POLLIN | POLLHUP | POLLERR))
		{
			const ssize_t n = read(be_fd, buf, sizeof(buf));
			if(n > 0)
			{
				if(write_all_ssl(ssl, buf, (size_t)n) != 0)
					break;
			}
			else if(n == 0)
				break; // backend closed
			else if(errno != EINTR)
				break;
		}
	}
}

// Whether an h1/h2/h3 request target is the DoH endpoint (/dns-query, with or
// without a query string). DoH is served on this fixed path (webserver.c).
static bool path_is_doh(const char *path)
{
	return path != NULL && strncmp(path, "/dns-query", 10) == 0 &&
	       (path[10] == '\0' || path[10] == '?');
}

// Format a socket address as a numeric string, de-mapping a v4-mapped IPv6 to a
// plain dotted quad so the client/destination match what dnsmasq and the source
// filter expect (the dual-stack listener delivers IPv4 clients as ::ffff:a.b.c.d).
static void sockaddr_numeric(const struct sockaddr_storage *ss, char *out, size_t outlen)
{
	out[0] = '\0';
	if(ss->ss_family == AF_INET6)
	{
		const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)ss;
		// The unspecified address means "no usable address": a QUIC connection off
		// the wildcard-bound UDP socket reports :: as its local (destination)
		// address via getsockname. Leave out empty so the caller treats it as none.
		if(IN6_IS_ADDR_UNSPECIFIED(&s6->sin6_addr))
			return;
		if(IN6_IS_ADDR_V4MAPPED(&s6->sin6_addr))
		{
			if(memcmp(s6->sin6_addr.s6_addr + 12, "\0\0\0\0", 4) == 0)
				return;
			inet_ntop(AF_INET, s6->sin6_addr.s6_addr + 12, out, (socklen_t)outlen);
		}
		else
			inet_ntop(AF_INET6, &s6->sin6_addr, out, (socklen_t)outlen);
	}
	else if(ss->ss_family == AF_INET)
	{
		const struct sockaddr_in *s4 = (const struct sockaddr_in *)ss;
		if(s4->sin_addr.s_addr == htonl(INADDR_ANY))
			return;
		inet_ntop(AF_INET, &s4->sin_addr, out, (socklen_t)outlen);
	}
}

// Check the real client against webserver.acl before serving it. DoH follows
// dns.listeningMode instead: a client the ACL refuses is still let through
// when DoH would serve it, and every other request it sends gets a 403 from
// begin_request_handler(), which sees the client through the PROXY header
static bool client_acl_allows(const struct sockaddr_storage *peer, const char *proto)
{
	if(webserver_acl_allows(peer))
		return true;

	char client[INET6_ADDRSTRLEN] = "";
	sockaddr_numeric(peer, client, sizeof(client));
	if(client[0] != '\0' && dotdoh_doh_enabled() && dotdoh_source_allowed(client))
	{
		log_debug(DEBUG_WEBSERVER, "Terminator: %s client %s is refused by webserver.acl, admitted for DoH only",
		          proto, client);
		return true;
	}

	log_debug(DEBUG_WEBSERVER, "Terminator: %s client %s is not allowed to connect (webserver.acl)",
	          proto, client[0] != '\0' ? client : "(unknown)");
	return false;
}

static int hexnib(int c)
{
	if(c >= '0' && c <= '9') return c - '0';
	if(c >= 'a' && c <= 'f') return c - 'a' + 10;
	if(c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

// Copy the value of query-string parameter `name` into out (NUL-terminated),
// percent-decoding %XX escapes. Returns the value length, or -1 if absent or too
// long. base64url is URL-safe, so a conformant "dns" value needs no decoding, but
// we honor it for parity with the previous mg_get_var-based handler.
static int query_param(const char *qs, const char *name, char *out, size_t outlen)
{
	const size_t nlen = strlen(name);
	for(const char *p = qs; p != NULL && *p != '\0'; )
	{
		const char *amp = strchr(p, '&');
		const char *end = amp ? amp : p + strlen(p);
		if((size_t)(end - p) > nlen && strncmp(p, name, nlen) == 0 && p[nlen] == '=')
		{
			size_t o = 0;
			const char *c = p + nlen + 1;
			while(c < end)
			{
				int ch = (unsigned char)*c;
				int hi, lo;
				if(ch == '%' && c + 2 < end &&
				   (hi = hexnib((unsigned char)c[1])) >= 0 &&
				   (lo = hexnib((unsigned char)c[2])) >= 0)
				{
					ch = (hi << 4) | lo;
					c += 2;
				}
				if(o + 1 >= outlen)
					return -1;
				out[o++] = (char)ch;
				c++;
			}
			out[o] = '\0';
			return (int)o;
		}
		p = amp ? amp + 1 : NULL;
	}
	return -1;
}

// ---------------------------------------------------------------------------
// Native HTTP/1.1 DoH. The terminator has no HTTP/1.1 parser (it byte-pumps h1 to
// CivetWeb), so serving /dns-query natively over h1 needs a minimal request
// reader for the single DoH endpoint. Everything else on the connection is handed
// to CivetWeb via relay(), unchanged. Reads are blocking, bounded by SO_RCVTIMEO.
// ---------------------------------------------------------------------------

// Largest HTTP/1.1 request head (request line + headers) we parse for DoH.
#define H1_HEAD_MAX 8192

struct h1_req {
	char method[8];
	char path[2048];
	char ctype[64];
	unsigned ctype_count; // Content-Type field lines seen
	long content_length;  // -1 if absent
	bool conn_close;      // client asked to close (Connection: close or HTTP/1.0)
	bool has_te;          // Transfer-Encoding present (chunked framing, not Content-Length)
	bool expect_100;      // client sent Expect: 100-continue
};

// Whether the comma-separated field value v[0..vl) lists tok, ignoring case
static bool __attribute__((pure)) h1_has_token(const char *v, size_t vl, const char *tok)
{
	const size_t tl = strlen(tok);
	for(const char *end = v + vl; v < end; v++)
	{
		const char *comma = memchr(v, ',', (size_t)(end - v));
		const char *e = comma != NULL ? comma : end;
		while(v < e && (*v == ' ' || *v == '\t'))
			v++;
		const char *t = e;
		while(t > v && (t[-1] == ' ' || t[-1] == '\t'))
			t--;
		if((size_t)(t - v) == tl && strncasecmp(v, tok, tl) == 0)
			return true;
		v = e;
	}
	return false;
}

// Parse an HTTP/1.1 request head in buf[0..len) (must contain the trailing
// CRLFCRLF). Returns 0 on success, -1 on a malformed request line or
// Content-Length.
static int h1_parse_head(const char *buf, size_t len, struct h1_req *r)
{
	memset(r, 0, sizeof(*r));
	r->content_length = -1;

	const char *eol = memmem(buf, len, "\r\n", 2);
	if(eol == NULL)
		return -1;
	const char *sp1 = memchr(buf, ' ', (size_t)(eol - buf));
	if(sp1 == NULL || (size_t)(sp1 - buf) >= sizeof(r->method))
		return -1;
	memcpy(r->method, buf, (size_t)(sp1 - buf));
	const char *ps = sp1 + 1;
	const char *sp2 = memchr(ps, ' ', (size_t)(eol - ps));
	if(sp2 == NULL || (size_t)(sp2 - ps) >= sizeof(r->path))
		return -1;
	memcpy(r->path, ps, (size_t)(sp2 - ps));
	// HTTP/1.1 keeps the connection alive by default; HTTP/1.0 closes.
	if(memmem(sp2, (size_t)(eol - sp2), "HTTP/1.0", 8) != NULL)
		r->conn_close = true;

	for(const char *p = eol + 2; p < buf + len; )
	{
		const char *le = memmem(p, (size_t)(buf + len - p), "\r\n", 2);
		if(le == NULL || le == p)
			break; // empty line: end of headers
		const char *colon = memchr(p, ':', (size_t)(le - p));
		if(colon != NULL)
		{
			const size_t nl = (size_t)(colon - p);
			const char *v = colon + 1;
			while(v < le && (*v == ' ' || *v == '\t'))
				v++;
			size_t vl = (size_t)(le - v);
			while(vl > 0 && (v[vl - 1] == ' ' || v[vl - 1] == '\t'))
				vl--;
			if(nl == 14 && strncasecmp(p, "content-length", 14) == 0)
			{
				// Digits only and once, a body we cannot frame must not be read
				// as the next request (RFC 9112 Sec. 6.3)
				char tmp[24], *end = NULL;
				if(r->content_length >= 0 || vl == 0 || vl >= sizeof(tmp) ||
				   !isdigit((unsigned char)v[0]))
					return -1;
				memcpy(tmp, v, vl); tmp[vl] = '\0';
				errno = 0;
				r->content_length = strtol(tmp, &end, 10);
				if(errno != 0 || *end != '\0')
					return -1;
			}
			else if(nl == 12 && strncasecmp(p, "content-type", 12) == 0)
			{
				const size_t c = vl < sizeof(r->ctype) - 1 ? vl : sizeof(r->ctype) - 1;
				memcpy(r->ctype, v, c); r->ctype[c] = '\0';
				r->ctype_count++;
			}
			else if(nl == 10 && strncasecmp(p, "connection", 10) == 0 &&
			        h1_has_token(v, vl, "close"))
				r->conn_close = true;
			else if(nl == 17 && strncasecmp(p, "transfer-encoding", 17) == 0)
				r->has_te = true;
			else if(nl == 6 && strncasecmp(p, "expect", 6) == 0 &&
			        vl >= 12 && strncasecmp(v, "100-continue", 12) == 0)
				r->expect_100 = true;
		}
		p = le + 2;
	}
	return 0;
}

// Whether the request line in buf names the DoH endpoint, read without the
// field limits of h1_parse_head()
static bool h1_targets_doh(const char *buf, size_t len)
{
	const char *eol = memmem(buf, len, "\r\n", 2);
	const char *sp = eol != NULL ? memchr(buf, ' ', (size_t)(eol - buf)) : NULL;
	if(sp == NULL || eol - sp < 12)
		return false;
	return strncmp(sp + 1, "/dns-query", 10) == 0 &&
	       (sp[11] == '?' || sp[11] == ' ');
}

// Send a status-only HTTP/1.1 error and close the connection (DoH errors are
// terminal for the request; a client retries on a fresh connection).
static void h1_doh_error(SSL *ssl, const char *status_line, const char *extra)
{
	char resp[256];
	const int n = snprintf(resp, sizeof(resp),
	                       "HTTP/1.1 %s\r\nContent-Length: 0\r\nConnection: close\r\n%s\r\n",
	                       status_line, extra != NULL ? extra : "");
	if(n > 0 && (size_t)n < sizeof(resp))
		write_all_ssl(ssl, resp, (size_t)n);
}

// Status code and line for a doh_post_check() result
#if defined(HAVE_HTTP2) || defined(HAVE_HTTP3)
static const char *doh_status3(const int code)
{
	return code == 413 ? "413" : code == 415 ? "415" : "400";
}
#endif
static const char *doh_status_line(const int code)
{
	return code == 413 ? "413 Content Too Large" :
	       code == 415 ? "415 Unsupported Media Type" : "400 Bad Request";
}

// One non-blocking SSL_read bounded by an absolute deadline. A blocking read with
// SO_RCVTIMEO is not enough: a peer can reset that timeout on every byte by
// dribbling just inside it (SSL_read keeps returning progress), or stall forever
// mid-record (SSL_read never returns), pinning the handler thread. Polling against
// a fixed deadline the peer cannot push back bounds the total read time. The fd
// must be non-blocking. Returns bytes read (>0), or -1 on close/error/timeout.
static ssize_t h1_read(SSL *ssl, int fd, void *buf, size_t max, uint64_t deadline)
{
	for(;;)
	{
		const int n = SSL_read(ssl, buf, (int)max);
		if(n > 0)
			return n;
		const int e = SSL_get_error(ssl, n);
		if(e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE)
			return -1;
		const uint64_t now = mono_ms();
		if(now >= deadline)
			return -1;
		struct pollfd pfd = { .fd = fd,
		                      .events = (short)((e == SSL_ERROR_WANT_WRITE) ? POLLOUT : POLLIN),
		                      .revents = 0 };
		poll(&pfd, 1, (int)(deadline - now));
	}
}

// Serve HTTP/1.1: answer DoH (/dns-query) natively, hand everything else (and the
// rest of the connection once a non-DoH request appears) to CivetWeb via relay().
static void terminator_h1_serve(SSL *ssl, int client_fd)
{
	// Off the small handler-thread stack and out of static TLS, as on the h2 path
	static _Thread_local uint8_t *bufs = NULL;
	char buf[H1_HEAD_MAX + 512];
	size_t have = 0;

	for(;;) // one iteration per keep-alive request
	{
		// Read the request head in non-blocking mode against a fixed absolute
		// deadline (see h1_read): a slow-drip or partial-record client cannot pin
		// this thread by resetting SO_RCVTIMEO on every byte. A legitimate client
		// sends its (<= H1_HEAD_MAX) head well within the window; keep-alive re-arms
		// it per request. Blocking mode is restored before any response/relay write.
		const int fl = fcntl(client_fd, F_GETFL, 0);
		if(fl >= 0)
			fcntl(client_fd, F_SETFL, fl | O_NONBLOCK);
		const uint64_t deadline = mono_ms() + (uint64_t)IO_TIMEOUT_SEC * 1000u;
		char *eoh;
		bool overflow = false, readfail = false;
		while((eoh = memmem(buf, have, "\r\n\r\n", 4)) == NULL)
		{
			if(have >= H1_HEAD_MAX) { overflow = true; break; }
			const ssize_t n = h1_read(ssl, client_fd, buf + have, sizeof(buf) - have, deadline);
			if(n <= 0) { readfail = true; break; }
			have += (size_t)n;
		}
		if(fl >= 0)
			fcntl(client_fd, F_SETFL, fl); // restore blocking for the writes below
		if(readfail)
			return; // clean close, timeout, or error
		if(overflow)
		{
			// Oversized head: only the native DoH fast-path is bounded here. Hand
			// the whole connection to CivetWeb, which has a larger request-size cap
			// and emits a proper error, so a UI/API request with a large header
			// block is not silently dropped.
			const int be = connect_backend();
			if(be < 0) { h1_doh_error(ssl, "431 Request Header Fields Too Large", NULL); return; }
			if(send_proxy_v2(be, client_fd) != 0 || write_all_fd(be, buf, have) != 0)
			{ close(be); return; }
			relay(ssl, client_fd, be);
			close(be);
			return;
		}
		const size_t head_len = (size_t)(eoh - buf) + 4;

		// A head the DoH parser cannot hold (method of 8+ characters, target of
		// 2048+ bytes) is only an error for DoH; anything else goes to CivetWeb
		struct h1_req rq;
		const bool parsed = h1_parse_head(buf, head_len, &rq) == 0;
		if(!parsed && dotdoh_doh_enabled() && h1_targets_doh(buf, head_len))
		{ h1_doh_error(ssl, "400 Bad Request", NULL); return; }

		const bool is_post = strcmp(rq.method, "POST") == 0;
		const bool is_get  = strcmp(rq.method, "GET") == 0;

		// A DoH request with a method other than GET/POST gets a native 405 with
		// the mandatory Allow header (RFC 9110 15.5.6); relaying it to CivetWeb
		// (which no longer owns /dns-query) would answer 421 instead.
		if(dotdoh_doh_enabled() && path_is_doh(rq.path) && !is_get && !is_post)
		{ h1_doh_error(ssl, "405 Method Not Allowed", "Allow: GET, POST\r\n"); return; }

		// A chunked (Transfer-Encoding) DoH request is refused natively: we cannot
		// safely frame it by Content-Length (request smuggling, RFC 7230 3.3.3) and
		// our endpoint requires a Content-Length body per RFC 8484. Answer 400 here
		// rather than relaying to CivetWeb, which would return a misleading 421.
		if(dotdoh_doh_enabled() && path_is_doh(rq.path) && rq.has_te)
		{ h1_doh_error(ssl, "400 Bad Request", NULL); return; }

		// Only a bodyless DoH GET or a Content-Length DoH POST is served natively;
		// anything else (UI/API, a GET carrying a body) hands the whole connection
		// to CivetWeb from here on. A GET with a body is relayed rather than served
		// so its body is consumed by CivetWeb and cannot desync the next keep-alive
		// request.
		if(!parsed ||
		   !(dotdoh_doh_enabled() && path_is_doh(rq.path) && !rq.has_te &&
		     ((is_get && rq.content_length <= 0) || is_post)))
		{
			const int be = connect_backend();
			if(be < 0) { h1_doh_error(ssl, "502 Bad Gateway", NULL); return; }
			if(send_proxy_v2(be, client_fd) != 0 || write_all_fd(be, buf, have) != 0)
			{ close(be); return; }
			relay(ssl, client_fd, be);
			close(be);
			return;
		}

		uint8_t *query = dotdoh_thread_buf(&bufs, 2 * DNS_MSG_MAX);
		if(query == NULL)
		{ h1_doh_error(ssl, "500 Internal Server Error", NULL); return; }
		uint8_t *answer = query + DNS_MSG_MAX;
		size_t qlen = 0;
		size_t consumed = head_len;
		if(is_post)
		{
			// Without Content-Length or Transfer-Encoding the body is empty
			const int st = doh_post_check(rq.ctype_count > 0 ? rq.ctype : NULL,
			                              rq.ctype_count, rq.content_length);
			if(st != 0)
			{ h1_doh_error(ssl, doh_status_line(st), NULL); return; }
			const size_t blen = (size_t)rq.content_length;
			size_t in_buf = have - head_len;
			if(in_buf > blen)
				in_buf = blen;
			memcpy(query, buf + head_len, in_buf);
			// A client using Expect: 100-continue withholds the body until it sees
			// an interim 100; send it before blocking on the read (RFC 9110 10.1.1).
			if(rq.expect_100 && in_buf < blen &&
			   write_all_ssl(ssl, "HTTP/1.1 100 Continue\r\n\r\n", 25) != 0)
				return;
			// Read the (small) DoH body non-blocking against a fixed deadline, same
			// slow-drip guard as the head read; restore blocking for the response.
			const int bfl = fcntl(client_fd, F_GETFL, 0);
			if(bfl >= 0)
				fcntl(client_fd, F_SETFL, bfl | O_NONBLOCK);
			const uint64_t bdeadline = mono_ms() + (uint64_t)IO_TIMEOUT_SEC * 1000u;
			bool bodyfail = false;
			for(size_t got = in_buf; got < blen; )
			{
				const ssize_t n = h1_read(ssl, client_fd, query + got, blen - got, bdeadline);
				if(n <= 0) { bodyfail = true; break; }
				got += (size_t)n;
			}
			if(bfl >= 0)
				fcntl(client_fd, F_SETFL, bfl);
			if(bodyfail)
				return;
			qlen = blen;
			consumed = head_len + in_buf;
		}
		else // GET
		{
			char b64[DOH_GET_B64_MAX];
			const char *qs = strchr(rq.path, '?');
			const int vlen = qs != NULL ? query_param(qs + 1, "dns", b64, sizeof(b64)) : -1;
			if(vlen <= 0)
			{ h1_doh_error(ssl, "400 Bad Request", NULL); return; }
			const ssize_t dlen = base64url_decode(b64, (size_t)vlen, query, DNS_MSG_MAX);
			if(dlen <= 0)
			{ h1_doh_error(ssl, "400 Bad Request", NULL); return; }
			qlen = (size_t)dlen;
		}

		struct sockaddr_storage src, dst;
		socklen_t sl = sizeof(src), dl = sizeof(dst);
		char client[INET6_ADDRSTRLEN] = "", dest[INET6_ADDRSTRLEN] = "";
		if(getpeername(client_fd, (struct sockaddr *)&src, &sl) == 0)
			sockaddr_numeric(&src, client, sizeof(client));
		if(getsockname(client_fd, (struct sockaddr *)&dst, &dl) == 0)
			sockaddr_numeric(&dst, dest, sizeof(dest));
		if(!dotdoh_source_allowed(client))
		{ h1_doh_error(ssl, "403 Forbidden", NULL); return; }

		const ssize_t alen = dotdoh_server_resolve(client, dest[0] != '\0' ? dest : NULL,
		                                           query, qlen, answer, DNS_MSG_MAX);
		if(alen == DOTDOH_MALFORMED)
		{ h1_doh_error(ssl, "400 Bad Request", NULL); return; }
		if(alen <= 0)
		{ h1_doh_error(ssl, "500 Internal Server Error", NULL); return; }

		char rhead[256];
		const int hn = snprintf(rhead, sizeof(rhead),
			"HTTP/1.1 200 OK\r\n"
			"Content-Type: application/dns-message\r\n"
			"Content-Length: %zd\r\n"
			"Cache-Control: private, max-age=%u\r\n"
			"X-Content-Type-Options: nosniff\r\n"
			"Connection: %s\r\n\r\n",
			alen, (unsigned)doh_answer_min_ttl(answer, (size_t)alen),
			rq.conn_close ? "close" : "keep-alive");
		if(hn <= 0 || (size_t)hn >= sizeof(rhead) ||
		   write_all_ssl(ssl, rhead, (size_t)hn) != 0 ||
		   write_all_ssl(ssl, (const char *)answer, (size_t)alen) != 0)
			return;

		if(rq.conn_close)
			return;

		// Keep-alive: drop the consumed request, keep any pipelined tail.
		memmove(buf, buf + consumed, have - consumed);
		have -= consumed;
	}
}

#if defined(HAVE_HTTP2) || defined(HAVE_HTTP3)
// ---------------------------------------------------------------------------
// Helpers shared by the HTTP/2 and HTTP/3 gateways. Both bridge every request to
// a plain HTTP/1.1 request against the CivetWeb backend, so the non-blocking
// backend socket, growing byte buffer, and hop-by-hop header filter are common.
// ---------------------------------------------------------------------------

// Open a non-blocking plaintext TCP socket to the CivetWeb backend on loopback.
// Sets *connected to true if connect() completed immediately (common on
// loopback), false if still in progress (EINPROGRESS). Returns the fd or -1.
static int connect_backend_nb(bool *connected)
{
	const int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if(fd < 0)
		return -1;

	struct sockaddr_in sa;
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons((uint16_t)backend_port);
	sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

	const int r = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
	if(r == 0)
	{
		*connected = true;
		return fd;
	}
	if(errno == EINPROGRESS)
	{
		*connected = false;
		return fd;
	}
	close(fd);
	return -1;
}

// Append n bytes to a growing heap buffer. Returns 0 or -1.
static int buf_append(char **buf, size_t *len, size_t *cap, const char *data, size_t n)
{
	if(*len + n > *cap)
	{
		size_t newcap = (*cap == 0) ? 8192 : *cap;
		while(newcap < *len + n)
			newcap *= 2;
		char *nb = realloc(*buf, newcap);
		if(nb == NULL)
			return -1;
		*buf = nb;
		*cap = newcap;
	}
	memcpy(*buf + *len, data, n);
	*len += n;
	return 0;
}

// Hop-by-hop / pseudo-reconstructed headers that must not be forwarded between
// the upgraded protocol and the HTTP/1.1 backend, in either direction.
static bool hbh_skip_header(const char *name, size_t len)
{
	static const char *const skip[] = {
		"connection", "keep-alive", "proxy-connection", "transfer-encoding",
		"upgrade", "te", "host", "http2-settings",
		// "expect" (100-continue) is dropped: the gateway does not relay interim
		// 1xx responses, and h2/h3 clients send the body via flow control anyway.
		"expect"
	};
	for(size_t i = 0; i < sizeof(skip) / sizeof(skip[0]); i++)
		if(len == strlen(skip[i]) && strncasecmp(name, skip[i], len) == 0)
			return true;
	return false;
}

// Request body framing towards the HTTP/1.1 backend.
enum { REQ_NONE, REQ_RAW, REQ_CHUNKED };
// Response body framing from the HTTP/1.1 backend.
enum { BODY_NONE, BODY_LENGTH, BODY_CHUNKED, BODY_CLOSE };
// Incremental Transfer-Encoding: chunked decoder states.
enum { CH_SIZE, CH_EXT, CH_SIZE_LF, CH_DATA, CH_DATA_CR, CH_DATA_LF, CH_TRAILER, CH_DONE };

// Protocol-agnostic HTTP/1.1 backend-bridge state. Each streaming gateway embeds
// one per request stream and drives it through the be_* helpers: outbound
// request buffer, response-header accumulator, body de-framing state machine
// (Content-Length / chunked / close), and a decoded-body buffer.
struct be_bridge {
	// Request target and "name: value\r\n" lines, until the head is queued
	char *path;
	char *reqhdr;
	size_t reqhdr_len, reqhdr_cap;
	bool hdr_oversize;       // a header did not fit -> answer 431, do not forward

	// Outbound request buffer (PROXY header + HTTP/1.1 head + body), drained to
	// the backend from [req_out_off, req_out_len)
	char *req_out;
	size_t req_out_len, req_out_off, req_out_cap;
	int req_mode;
	bool req_started;

	// Response header accumulation and parse state
	char *resp_hdr;
	size_t resp_hdr_len, resp_hdr_cap;
	bool resp_headers_parsed;

	// Response body framing / decoder state
	int body_mode;
	size_t body_remaining;   // BODY_LENGTH: bytes still expected
	int chunk_state;
	size_t chunk_size;       // chunked: size being accumulated
	size_t chunk_remaining;  // chunked: bytes left in the current chunk
	size_t trailer_line_len; // chunked: length of the current trailer line

	// Decoded response body ready for the data provider, served from
	// [body_off, body_len)
	char *body_buf;
	size_t body_len, body_off, body_cap;
	bool resp_complete;      // full response body has been decoded
};

// Queue bytes to send to the backend, compacting already-sent data first so the
// buffer does not grow without bound. Returns 0 or -1.
static int be_req_push(struct be_bridge *b, const char *data, size_t n)
{
	if(b->req_out_off > 0)
	{
		memmove(b->req_out, b->req_out + b->req_out_off, b->req_out_len - b->req_out_off);
		b->req_out_len -= b->req_out_off;
		b->req_out_off = 0;
	}
	return buf_append(&b->req_out, &b->req_out_len, &b->req_out_cap, data, n);
}

// Queue decoded response body bytes for the data provider, compacting already-
// delivered data first. Returns 0 or -1.
static int be_body_push(struct be_bridge *b, const char *data, size_t n)
{
	if(b->body_off > 0)
	{
		memmove(b->body_buf, b->body_buf + b->body_off, b->body_len - b->body_off);
		b->body_len -= b->body_off;
		b->body_off = 0;
	}
	return buf_append(&b->body_buf, &b->body_len, &b->body_cap, data, n);
}

// Incrementally de-chunk a Transfer-Encoding: chunked response body, appending
// decoded bytes to the bridge body buffer. State persists across calls. Returns
// 0 or -1.
static int be_feed_chunked(struct be_bridge *b, const char *data, size_t n)
{
	size_t i = 0;
	while(i < n && b->chunk_state != CH_DONE)
	{
		const char c = data[i];
		switch(b->chunk_state)
		{
			case CH_SIZE:
				if(c >= '0' && c <= '9') { b->chunk_size = b->chunk_size * 16u + (size_t)(c - '0'); i++; }
				else if(c >= 'a' && c <= 'f') { b->chunk_size = b->chunk_size * 16u + (size_t)(c - 'a' + 10); i++; }
				else if(c >= 'A' && c <= 'F') { b->chunk_size = b->chunk_size * 16u + (size_t)(c - 'A' + 10); i++; }
				else if(c == ';') { b->chunk_state = CH_EXT; i++; }
				else if(c == '\r') { b->chunk_state = CH_SIZE_LF; i++; }
				else i++; // tolerate stray bytes
				break;
			case CH_EXT: // chunk extension: skip to end of line
				if(c == '\r') b->chunk_state = CH_SIZE_LF;
				i++;
				break;
			case CH_SIZE_LF:
				i++; // consume '\n'
				if(b->chunk_size == 0) { b->chunk_state = CH_TRAILER; b->trailer_line_len = 0; }
				else { b->chunk_remaining = b->chunk_size; b->chunk_state = CH_DATA; }
				break;
			case CH_DATA:
			{
				const size_t avail = n - i;
				const size_t take = (avail < b->chunk_remaining) ? avail : b->chunk_remaining;
				if(take > 0)
				{
					if(be_body_push(b, data + i, take) != 0)
						return -1;
					i += take;
					b->chunk_remaining -= take;
				}
				if(b->chunk_remaining == 0)
					b->chunk_state = CH_DATA_CR;
				break;
			}
			case CH_DATA_CR:
				if(c == '\r') b->chunk_state = CH_DATA_LF;
				i++;
				break;
			case CH_DATA_LF:
				if(c == '\n') { b->chunk_size = 0; b->chunk_state = CH_SIZE; }
				i++;
				break;
			case CH_TRAILER: // optional trailers terminated by a blank line
				if(c == '\n') { if(b->trailer_line_len == 0) b->chunk_state = CH_DONE; else b->trailer_line_len = 0; }
				else if(c != '\r') b->trailer_line_len++;
				i++;
				break;
		}
	}
	if(b->chunk_state == CH_DONE)
		b->resp_complete = true;
	return 0;
}

// Decode response body bytes according to the negotiated framing and append the
// result to the bridge body buffer. Returns 0 or -1.
static int be_feed_body(struct be_bridge *b, const char *data, size_t n)
{
	switch(b->body_mode)
	{
		case BODY_NONE:
			return 0;
		case BODY_LENGTH:
		{
			const size_t take = (n < b->body_remaining) ? n : b->body_remaining;
			if(take > 0 && be_body_push(b, data, take) != 0)
				return -1;
			b->body_remaining -= take;
			if(b->body_remaining == 0)
				b->resp_complete = true;
			return 0;
		}
		case BODY_CHUNKED:
			return be_feed_chunked(b, data, n);
		case BODY_CLOSE:
		default:
			if(n > 0 && be_body_push(b, data, n) != 0)
				return -1;
			return 0; // completion is signalled by the backend closing
	}
}

// True if the response body framing is known and has not reached its end, i.e.
// an early backend close or read error would truncate it. Close-delimited
// (BODY_CLOSE) and body-less (BODY_NONE) responses end legitimately on close.
static bool be_body_truncated(const struct be_bridge *b)
{
	if(b->body_mode == BODY_LENGTH)
		return b->body_remaining > 0;
	if(b->body_mode == BODY_CHUNKED)
		return b->chunk_state != CH_DONE;
	return false;
}

// Release the request head
static void be_free_head(struct be_bridge *b)
{
	if(b->path != NULL)
		free(b->path);
	if(b->reqhdr != NULL)
		free(b->reqhdr);
	b->reqhdr_len = b->reqhdr_cap = 0;
}

// Release the bridge's heap buffers. FTL's free() warns on NULL, so only free
// what was actually allocated (an unused stream leaves some fields NULL).
static void be_free(struct be_bridge *b)
{
	be_free_head(b);
	// Idempotent by construction: FTL's free() macro NULLs each pointer, and we
	// skip already-NULL ones, so calling this twice on the same bridge is safe
	// (the h3 reap path frees once in the nghttp3 stream_close callback and again
	// after nghttp3_conn_close_stream()), and control/QPACK streams that never
	// allocated a buffer do not trip FTLfree()'s NULL-pointer warning.
	if(b->req_out != NULL)
		free(b->req_out);
	if(b->resp_hdr != NULL)
		free(b->resp_hdr);
	if(b->body_buf != NULL)
		free(b->body_buf);
}

// Copy an h2/h3 request pseudo-header value into a fixed buffer. If it does not
// fit, set *oversize so the caller rejects the request with 414 instead of
// silently forwarding a truncated (i.e. different) request target to the backend.
static void copy_pseudo_header(char *dst, size_t cap, const char *v, size_t vlen, bool *oversize)
{
	if(vlen >= cap)
	{
		*oversize = true;
		return;
	}
	memcpy(dst, v, vlen);
	dst[vlen] = '\0';
}

// Largest request target plus header block forwarded: CivetWeb's max_request_size
// of 16 KiB less room for what be_push_request_head() adds
#define REQ_HEAD_EXTRA 512u
#define REQ_HEAD_MAX (16384u - REQ_HEAD_EXTRA)

// Like copy_pseudo_header(), for the request target
static void be_set_path(struct be_bridge *b, const char *v, size_t vlen, bool *oversize)
{
	if(b->path != NULL)
		free(b->path);
	b->path = vlen < REQ_HEAD_MAX ? malloc(vlen + 1) : NULL;
	if(b->path == NULL)
	{
		*oversize = true;
		return;
	}
	memcpy(b->path, v, vlen);
	b->path[vlen] = '\0';
}

// Add a header to the block forwarded to the backend. Returns false and sets
// hdr_oversize if it does not fit
static bool be_add_header(struct be_bridge *b, const char *n, size_t nlen, const char *v, size_t vlen)
{
	const size_t used = b->reqhdr_len + (b->path != NULL ? strlen(b->path) : 0);
	if(used + nlen + 2 + vlen + 2 > REQ_HEAD_MAX ||
	   buf_append(&b->reqhdr, &b->reqhdr_len, &b->reqhdr_cap, n, nlen) != 0 ||
	   buf_append(&b->reqhdr, &b->reqhdr_len, &b->reqhdr_cap, ": ", 2) != 0 ||
	   buf_append(&b->reqhdr, &b->reqhdr_len, &b->reqhdr_cap, v, vlen) != 0 ||
	   buf_append(&b->reqhdr, &b->reqhdr_len, &b->reqhdr_cap, "\r\n", 2) != 0)
	{
		b->hdr_oversize = true;
		return false;
	}
	return true;
}

// Append n bytes to out (capacity cap, length *len). Returns false if they do not fit.
static bool head_append(char *out, size_t cap, size_t *len, const char *data, size_t n)
{
	if(*len + n >= cap)
		return false;
	memcpy(out + *len, data, n);
	*len += n;
	return true;
}

// Format the plain HTTP/1.1 request head (request line + reconstructed headers)
// into out. Connection: close is added so responses are cleanly delimited.
// extra_headers, if non-NULL, is inserted verbatim (e.g. a framing header such
// as Transfer-Encoding). The cookie lines of reqhdr become a single line joined
// with "; ", as HTTP/1.1 allows only one (RFC 9113 8.2.3, RFC 9114 4.2.1).
// Returns the length, or -1 if the head does not fit.
static int be_format_request_head(char *out, size_t outcap,
                                         const char *method, const char *path,
                                         const char *authority, const char *reqhdr,
                                         size_t reqhdr_len, const char *extra_headers)
{
	const int n = snprintf(out, outcap, "%s %s HTTP/1.1\r\nHost: %s\r\n",
	                       method[0] ? method : "GET",
	                       path != NULL && path[0] ? path : "/",
	                       authority[0] ? authority : "pi.hole");
	if(n < 0 || (size_t)n >= outcap)
		return -1;
	size_t len = (size_t)n;

	// reqhdr holds "name: value\r\n" lines: copy all other lines on the first
	// pass, the non-empty cookie values on the second
	bool ok = true, cookie = false;
	for(int pass = 0; pass < 2 && ok; pass++)
	{
		for(const char *line = reqhdr, *end = reqhdr + reqhdr_len; line < end && ok; )
		{
			const char *eol = memchr(line, '\n', (size_t)(end - line));
			const char *next = eol != NULL ? eol + 1 : end;
			const size_t ll = (size_t)(next - line);
			const bool is_cookie = ll >= 10 && strncasecmp(line, "cookie: ", 8) == 0;
			if(pass == 0 && !is_cookie)
				ok = head_append(out, outcap, &len, line, ll);
			else if(pass == 1 && is_cookie && ll > 10)
			{
				ok = head_append(out, outcap, &len, cookie ? "; " : "cookie: ", cookie ? 2 : 8) &&
				     head_append(out, outcap, &len, line + 8, ll - 10);
				cookie = true;
			}
			line = next;
		}
	}
	if(!ok || (cookie && !head_append(out, outcap, &len, "\r\n", 2)))
		return -1;

	const int m = snprintf(out + len, outcap - len, "%sConnection: close\r\n\r\n",
	                       extra_headers ? extra_headers : "");
	if(m < 0 || (size_t)m >= outcap - len)
		return -1;
	return (int)(len + (size_t)m);
}

// Queue the request head for the backend and release its parts. Returns 0 or -1
static int be_push_request_head(struct be_bridge *b, const char *method, const char *authority)
{
	const size_t cap = b->reqhdr_len + (b->path != NULL ? strlen(b->path) : 0) + REQ_HEAD_EXTRA;
	char *head = malloc(cap);
	if(head == NULL)
		return -1;
	const int hl = be_format_request_head(head, cap, method, b->path, authority,
	                                      b->reqhdr, b->reqhdr_len,
	                                      b->req_mode == REQ_CHUNKED ?
	                                          "Transfer-Encoding: chunked\r\n" : "");
	const int rc = hl < 0 ? -1 : be_req_push(b, head, (size_t)hl);
	free(head);
	be_free_head(b);
	return rc;
}
#endif /* HAVE_HTTP2 || HAVE_HTTP3 */

#ifdef HAVE_HTTP2
// ---------------------------------------------------------------------------
// HTTP/2 gateway (ALPN "h2")
//
// Runs an nghttp2 server session on the TLS connection and bridges every request
// stream to a plain HTTP/1.1 request against the CivetWeb backend, translating
// the response back to HTTP/2. CivetWeb never sees HTTP/2.
//
// Streams and multiplexes: each request stream gets its own non-blocking backend
// connection, the request body is streamed to the backend as it arrives
// (respecting HTTP/2 flow control), and the HTTP/1.1 response is parsed
// incrementally and pulled into HTTP/2 DATA frames on demand via an nghttp2 data
// provider. A single poll() loop drives the client TLS socket and every backend
// socket, so streams progress concurrently and none blocks the session.
// ---------------------------------------------------------------------------

#define H2_MAX_HDRS 64u
// Response header block size cap before we give up parsing.
#define H2_RESP_HDR_MAX 65536u
// Per-stream decoded response body high-water mark: once this much undelivered
// body is buffered we stop reading the backend, applying backpressure toward the
// (slower) client.
#define H2_BODY_HIGH_WATER (256u * 1024u)
// Aggregate cap on decoded response body buffered across ALL streams of one
// connection. The per-stream high-water alone lets MAX_CONCURRENT_STREAMS x 256
// KiB accumulate in a single handler thread if a client stalls; this bounds the
// total so a slow/hostile multiplexed client cannot exhaust memory on a small
// device. Legit clients drain quickly and never reach it.
#define H2_CONN_BODY_CAP (4u * 1024u * 1024u)
// Soft cap on the outbound TLS buffer; we stop pulling more frames out of
// nghttp2 once this much is queued for SSL_write().
#define H2_WBUF_SOFT_CAP (512u * 1024u)
// Maximum PROXY protocol v2 header size (16 fixed + 36 for IPv6).
#define H2_PROXY_MAX PROXY_V2_MAX

struct h2_conn;

struct h2_stream {
	struct h2_stream *next;
	struct h2_conn *conn;
	int32_t stream_id;

	// Request pseudo-headers and the reconstructed HTTP/1.1 header block
	char method[16];
	char authority[256];
	bool content_length_seen;
	bool oversize;           // a pseudo-header did not fit -> answer 414, do not forward
	char ctype[64];          // request Content-Type (for the native DoH POST check)
	unsigned ctype_count;    // Content-Type field lines seen

	// Inbound DoH served natively in the terminator (no backend). The POST body /
	// GET dns= query accrues in be.req_out; the DNS answer is pushed to be.body_buf.
	bool is_doh;
	bool doh_padded;
	uint8_t doh_id[2];
	int64_t doh_resend, doh_deadline; // monotonic ms, resend cleared after one retry

	bool counted;            // holds an ip_stream_start() slot

	// Backend connection or a pending DoH loopback UDP query
	int be_fd;
	bool be_connecting;

	// Shared HTTP/1.1 backend-bridge state: request-out buffer, response-header
	// accumulator, body de-framing, and the decoded-body buffer.
	struct be_bridge be;

	// Client DATA bytes appended but not yet acknowledged to nghttp2's flow
	// control; credited once they have been flushed to the backend.
	size_t body_uncredited;

	// Response submission / data-provider state (nghttp2-specific)
	bool resp_headers_sent;
	bool resp_deferred;      // data provider is parked on NGHTTP2_ERR_DEFERRED
	bool error;              // gateway error: backend torn down, stream ending
};

struct h2_conn {
	SSL *ssl;
	int client_fd;
	const uint8_t *ipkey;      // the source in ip_table
	nghttp2_session *session;
	struct h2_stream *streams; // singly linked list of active streams

	// Outbound TLS buffer: serialized nghttp2 frames awaiting SSL_write(),
	// pending in [woff, wlen)
	char *wbuf;
	size_t wlen, woff, wcap;
	bool ssl_want_write;       // last SSL_write() returned WANT_WRITE

	// Reused poll() scratch buffers (pfds[0] is always the client fd)
	struct pollfd *pfds;
	struct h2_stream **pmap;
	size_t pcap;

#ifdef HAVE_HTTP3
	// Alt-Svc value for this connection, empty if no HTTP/3 port is reachable
	char altsvc[TERMINATOR_MAX_LISTENERS * sizeof("h3=\":65535\"; ma=86400, ")];
#endif
};

static void h2_stream_link(struct h2_conn *c, struct h2_stream *s)
{
	s->next = c->streams;
	c->streams = s;
}

static void h2_stream_unlink(struct h2_conn *c, struct h2_stream *s)
{
	struct h2_stream **pp = &c->streams;
	while(*pp != NULL)
	{
		if(*pp == s)
		{
			*pp = s->next;
			return;
		}
		pp = &(*pp)->next;
	}
}

// Total decoded response body buffered across all of a connection's streams.
static size_t __attribute__((pure)) h2_conn_buffered(const struct h2_conn *c)
{
	size_t total = 0;
	for(const struct h2_stream *s = c->streams; s != NULL; s = s->next)
		total += s->be.body_len - s->be.body_off;
	return total;
}

// An abandoned UDP socket can still receive a late answer. Never pool it.
static void h2_close_fd(struct h2_stream *s)
{
	if(s->be_fd < 0)
		return;
	if(s->is_doh)
		dotdoh_fd_close(s->be_fd);
	else
		close(s->be_fd);
	s->be_fd = -1;
}

static void h2_stream_free(struct h2_stream *s)
{
	if(s == NULL)
		return;
	h2_close_fd(s);
	if(s->counted)
		ip_stream_done(s->conn->ipkey);
	be_free(&s->be);
	free(s);
}

// Whether the connection waits for a backend to answer rather than for the client:
// everything sent so far is out and a stream has no response data it could send
static bool __attribute__((pure)) h2_backend_pending(const struct h2_conn *c)
{
	if(c->wlen != c->woff)
		return false;
	for(const struct h2_stream *s = c->streams; s != NULL; s = s->next)
		if(s->be_fd >= 0 && !s->is_doh && !s->be.resp_complete && s->be.body_len == s->be.body_off)
			return true;
	return false;
}

// Close the backend socket and return any request-body bytes that were charged
// against the flow-control window but never forwarded to the connection window.
// With manual window management nghttp2 does not reclaim these on stream close,
// so failing to do this would slowly shrink the shared connection window.
static void h2_be_close(struct h2_stream *s)
{
	h2_close_fd(s);
	s->be_connecting = false;
	if(s->body_uncredited > 0)
	{
		nghttp2_session_consume_connection(s->conn->session, s->body_uncredited);
		s->body_uncredited = 0;
	}
}

// Fail a stream at the gateway: tear down its backend socket and either submit a
// status-only response (if nothing has been sent yet) or reset the stream (if
// the response head is already on the wire).
static void h2_gateway_error(struct h2_stream *s, const char *status3)
{
	h2_be_close(s);
	s->error = true;
	s->be.resp_complete = true;
	if(s->resp_headers_sent)
	{
		nghttp2_submit_rst_stream(s->conn->session, NGHTTP2_FLAG_NONE,
		                          s->stream_id, NGHTTP2_INTERNAL_ERROR);
	}
	else
	{
		const nghttp2_nv nva[] = {
			{ (uint8_t *)":status", (uint8_t *)status3, 7, 3, NGHTTP2_NV_FLAG_NONE }
		};
		nghttp2_submit_response2(s->conn->session, s->stream_id, nva, 1, NULL);
		s->resp_headers_sent = true;
	}
}

// Once the request headers are complete, decide the request body framing, open
// the backend connection, and queue the PROXY header and HTTP/1.1 request head.
static void h2_start_backend(struct h2_stream *s, bool has_body)
{
	// A pseudo-header that did not fit its buffer would forward a truncated
	// request target; reject cleanly instead of serving the wrong resource.
	if(s->oversize)
	{
		h2_gateway_error(s, "414");
		return;
	}

	// Serve DoH natively when enabled: the terminator already knows the real client
	// and the address it connected to, so it resolves /dns-query in-process rather
	// than proxying to CivetWeb, and never opens a backend for this stream.
	if(dotdoh_doh_enabled() && path_is_doh(s->be.path))
	{
		s->is_doh = true;
		return; // Both GET and POST start resolving at END_STREAM
	}

	if(s->be.hdr_oversize)
	{
		h2_gateway_error(s, "431");
		return;
	}

	// The client may retry a refused stream at any time (RFC 9113 8.7)
	s->counted = ip_stream_start(s->conn->ipkey);
	if(!s->counted)
	{
		log_debug(DEBUG_WEBSERVER, "Terminator: too many open HTTP/2 requests, refusing one");
		s->error = true;
		nghttp2_submit_rst_stream(s->conn->session, NGHTTP2_FLAG_NONE,
		                          s->stream_id, NGHTTP2_REFUSED_STREAM);
		return;
	}

	if(!has_body)
		s->be.req_mode = REQ_NONE;
	else if(s->content_length_seen)
		s->be.req_mode = REQ_RAW;      // length known: forward the body verbatim
	else
		s->be.req_mode = REQ_CHUNKED;  // unknown length: chunk it to the backend

	bool connected = false;
	s->be_fd = connect_backend_nb(&connected);
	if(s->be_fd < 0)
	{
		h2_gateway_error(s, "502");
		return;
	}
	s->be_connecting = !connected;

	unsigned char ph[H2_PROXY_MAX];
	size_t phlen = 0;
	if(build_proxy_v2(s->conn->client_fd, ph, &phlen) != 0 ||
	   be_req_push(&s->be, (const char *)ph, phlen) != 0)
	{
		h2_gateway_error(s, "502");
		return;
	}

	if(be_push_request_head(&s->be, s->method, s->authority) != 0)
	{
		h2_gateway_error(s, "500");
		return;
	}
	s->be.req_started = true;
}

// nghttp2 data provider: hand decoded response body bytes to nghttp2 on demand.
// Returns NGHTTP2_ERR_DEFERRED when the backend has not produced more body yet;
// h2_be_readable() resumes the stream once it does.
static nghttp2_ssize h2_body_read(nghttp2_session *session, int32_t stream_id,
                                  uint8_t *buf, size_t length, uint32_t *data_flags,
                                  nghttp2_data_source *source, void *user_data)
{
	struct h2_stream *s = (struct h2_stream *)source->ptr;
	(void)session; (void)stream_id; (void)user_data;

	const size_t avail = s->be.body_len - s->be.body_off;
	if(avail == 0)
	{
		if(s->be.resp_complete)
		{
			*data_flags |= NGHTTP2_DATA_FLAG_EOF;
			return 0;
		}
		s->resp_deferred = true;
		return NGHTTP2_ERR_DEFERRED;
	}

	const size_t n = (avail < length) ? avail : length;
	memcpy(buf, s->be.body_buf + s->be.body_off, n);
	s->be.body_off += n;
	if(s->be.body_off == s->be.body_len)
		s->be.body_off = s->be.body_len = 0;
	if(s->be.resp_complete && s->be.body_len == 0)
		*data_flags |= NGHTTP2_DATA_FLAG_EOF;
	return (nghttp2_ssize)n;
}

static void h2_doh_reply(struct h2_stream *s, const uint8_t *answer, ssize_t alen);

// One scratch buffer per connection. Only the attributed query must outlive
// the callback, so each stream keeps that in its existing request buffer.
static uint8_t *h2_doh_buf(void)
{
	static _Thread_local uint8_t *bufs = NULL;
	return dotdoh_thread_buf(&bufs, 2 * DNS_MSG_MAX + 2);
}

static void h2_doh_serve(struct h2_stream *s)
{
	uint8_t *query = h2_doh_buf();
	if(query == NULL)
	{ h2_gateway_error(s, "500"); return; }
	size_t qlen = 0;

	if(strcmp(s->method, "POST") == 0)
	{
		const size_t blen = s->be.req_out_len - s->be.req_out_off;
		const int st = doh_post_check(s->ctype_count > 0 ? s->ctype : NULL,
		                              s->ctype_count, (long long)blen);
		if(st != 0)
		{ h2_gateway_error(s, doh_status3(st)); return; }
		memcpy(query, s->be.req_out + s->be.req_out_off, blen);
		qlen = blen;
	}
	else if(strcmp(s->method, "GET") == 0)
	{
		// RFC 8484: query base64url-encoded in the "dns" parameter.
		char b64[DOH_GET_B64_MAX];
		const char *qs = strchr(s->be.path, '?');
		const int vlen = qs != NULL ? query_param(qs + 1, "dns", b64, sizeof(b64)) : -1;
		if(vlen <= 0)
		{ h2_gateway_error(s, "400"); return; }
		const ssize_t dlen = base64url_decode(b64, (size_t)vlen, query, DNS_MSG_MAX);
		if(dlen <= 0)
		{ h2_gateway_error(s, "400"); return; }
		qlen = (size_t)dlen;
	}
	else
	{
		// 405 carries the mandatory Allow header (RFC 9110 15.5.6); the plain
		// gateway_error emits only :status, so submit the response directly.
		h2_be_close(s);
		s->error = true;
		s->be.resp_complete = true;
		if(s->resp_headers_sent)
			nghttp2_submit_rst_stream(s->conn->session, NGHTTP2_FLAG_NONE,
			                          s->stream_id, NGHTTP2_INTERNAL_ERROR);
		else
		{
			const nghttp2_nv nva[] = {
				{ (uint8_t *)":status", (uint8_t *)"405", 7, 3, NGHTTP2_NV_FLAG_NONE },
				{ (uint8_t *)"allow", (uint8_t *)"GET, POST", 5, 9, NGHTTP2_NV_FLAG_NONE }
			};
			nghttp2_submit_response2(s->conn->session, s->stream_id, nva, 2, NULL);
			s->resp_headers_sent = true;
		}
		return;
	}

	// Real client and the local address it connected to, both from the socket.
	struct sockaddr_storage src, dst;
	socklen_t sl = sizeof(src), dl = sizeof(dst);
	char client[INET6_ADDRSTRLEN] = "", dest[INET6_ADDRSTRLEN] = "";
	if(getpeername(s->conn->client_fd, (struct sockaddr *)&src, &sl) == 0)
		sockaddr_numeric(&src, client, sizeof(client));
	if(getsockname(s->conn->client_fd, (struct sockaddr *)&dst, &dl) == 0)
		sockaddr_numeric(&dst, dest, sizeof(dest));

	if(!dotdoh_source_allowed(client))
	{ h2_gateway_error(s, "403"); return; }

	// Send now and let the connection poll for this answer alongside all
	// other streams. A cache miss must not hold up an unrelated cache hit.
	uint8_t *framed = query + DNS_MSG_MAX;
	const ssize_t flen = dotdoh_prepare_query(query, qlen, client, dest[0] != '\0' ? dest : NULL,
	                                         framed, DNS_MSG_MAX + 2);
	if(flen < 0)
	{ h2_gateway_error(s, flen == DOTDOH_MALFORMED ? "400" : "500"); return; }

	if((size_t)flen - 2 > FTL_dnsmasq_query_max())
	{ h2_gateway_error(s, "500"); return; }
	if((size_t)flen - 2 <= FTL_dnsmasq_udp_query_max())
	{
		s->be.req_out_len = s->be.req_out_off = 0;
		if(be_req_push(&s->be, (const char *)framed, (size_t)flen) != 0)
		{ h2_gateway_error(s, "500"); return; }
		s->be_fd = dotdoh_udp_take();
		if(s->be_fd >= 0 && dotdoh_udp_send(s->be_fd, (uint8_t *)s->be.req_out + 2,
		                                    (size_t)flen - 2, s->doh_id))
		{
			s->doh_padded = edns_has_padding_option(query, qlen);
			const int64_t now = dotdoh_msec();
			s->doh_resend = now + LOOPBACK_UDP_RESEND_MS;
			s->doh_deadline = now + LOOPBACK_IO_TIMEOUT_S * 1000;
			return;
		}
		h2_close_fd(s);
	}

	// Oversized query or no UDP socket. Keep the existing blocking fallback.
	const ssize_t alen = dotdoh_server_resolve(client, dest[0] != '\0' ? dest : NULL,
	                                           query, qlen, framed, DNS_MSG_MAX);
	h2_doh_reply(s, framed, alen);
}

static void h2_doh_step(struct h2_stream *s, short events)
{
	uint8_t *framed = (uint8_t *)s->be.req_out;
	const size_t flen = s->be.req_out_len;
	uint8_t *answer = h2_doh_buf();
	if(answer == NULL)
	{ h2_gateway_error(s, "500"); return; }
	ssize_t alen = DOTDOH_UDP_PENDING;
	if(events)
		alen = dotdoh_udp_recv(s->be_fd, framed + 2, flen - 2, s->doh_id, answer, DNS_MSG_MAX);
	if(alen == DOTDOH_UDP_PENDING)
	{
		const int64_t now = dotdoh_msec();
		if(now >= s->doh_deadline)
		{ h2_gateway_error(s, "500"); return; }
		if(s->doh_resend && now >= s->doh_resend)
		{
			dotdoh_udp_send(s->be_fd, framed + 2, flen - 2, NULL);
			s->doh_resend = 0;
		}
		return;
	}

	if(alen >= 0)
	{
		dotdoh_udp_give(s->be_fd);
		s->be_fd = -1;
	}
	else
		h2_close_fd(s);

	// A truncated answer or a UDP read error needs the TCP handoff.
	if(alen <= 0)
	{
		alen = dotdoh_tcp_exchange(framed, flen, answer, DNS_MSG_MAX);
		if(alen < 2)
		{ h2_gateway_error(s, "500"); return; }
		memcpy(answer, s->doh_id, 2);
	}
	if(s->doh_padded)
		alen = (ssize_t)edns_pad_response(answer, (size_t)alen, DNS_MSG_MAX);
	h2_doh_reply(s, answer, alen);
}

static void h2_doh_reply(struct h2_stream *s, const uint8_t *answer, ssize_t alen)
{
	if(alen <= 0)
	{ h2_gateway_error(s, "500"); return; }

	if(be_body_push(&s->be, (const char *)answer, (size_t)alen) != 0)
	{ h2_gateway_error(s, "500"); return; }
	s->be.resp_complete = true;

	// Mark it cacheable to the answer's minimum TTL, private (Pi-hole answers are
	// per-client). Same headers the CivetWeb DoH handler sends.
	char clen[32], cc[48];
	snprintf(clen, sizeof(clen), "%zd", alen);
	snprintf(cc, sizeof(cc), "private, max-age=%u",
	         (unsigned)doh_answer_min_ttl(answer, (size_t)alen));
	const nghttp2_nv nva[] = {
		{ (uint8_t *)":status", (uint8_t *)"200", 7, 3, NGHTTP2_NV_FLAG_NONE },
		{ (uint8_t *)"content-type", (uint8_t *)"application/dns-message", 12, 23, NGHTTP2_NV_FLAG_NONE },
		{ (uint8_t *)"content-length", (uint8_t *)clen, 14, strlen(clen), NGHTTP2_NV_FLAG_NONE },
		{ (uint8_t *)"cache-control", (uint8_t *)cc, 13, strlen(cc), NGHTTP2_NV_FLAG_NONE },
		{ (uint8_t *)"x-content-type-options", (uint8_t *)"nosniff", 22, 7, NGHTTP2_NV_FLAG_NONE },
	};
	nghttp2_data_provider2 prd = { .source.ptr = s, .read_callback = h2_body_read };
	nghttp2_submit_response2(s->conn->session, s->stream_id, nva,
	                         sizeof(nva) / sizeof(nva[0]), alen ? &prd : NULL);
	s->resp_headers_sent = true;
}

// Lowercase the header name in place (HTTP/2 requires it) and append the
// name/value pair to the nghttp2 header list.
static void h2_add_nv(nghttp2_nv *nva, size_t *nvlen, char *name, char *value)
{
	for(char *c = name; *c != '\0'; c++)
		*c = (char)tolower((unsigned char)*c);
	nva[*nvlen].name = (uint8_t *)name; nva[*nvlen].namelen = strlen(name);
	nva[*nvlen].value = (uint8_t *)value; nva[*nvlen].valuelen = strlen(value);
	nva[*nvlen].flags = NGHTTP2_NV_FLAG_NONE;
	(*nvlen)++;
}

// Parse the HTTP/1.1 response header block hdr[0..hdrlen) (the bytes before the
// terminating CRLFCRLF), determine the body framing, and submit the HTTP/2
// response headers with a streaming data provider. nghttp2 copies the header
// list, so the in-place-parsed hdr buffer can be freed afterwards. Returns 0 or
// -1.
static int h2_parse_and_submit(struct h2_stream *s, char *hdr, size_t hdrlen)
{
	hdr[hdrlen] = '\0';

	char status3[4] = "502";
	const char *sp = strchr(hdr, ' ');
	if(sp != NULL && sp[1] && sp[2] && sp[3])
	{
		status3[0] = sp[1]; status3[1] = sp[2]; status3[2] = sp[3]; status3[3] = '\0';
	}

	nghttp2_nv nva[H2_MAX_HDRS];
	size_t nvlen = 0;
	nva[nvlen].name = (uint8_t *)":status"; nva[nvlen].namelen = 7;
	nva[nvlen].value = (uint8_t *)status3;  nva[nvlen].valuelen = 3;
	nva[nvlen].flags = NGHTTP2_NV_FLAG_NONE; nvlen++;

	bool chunked = false, have_clen = false;
	size_t clen = 0;
	char *clen_name = NULL, *clen_val = NULL; // Content-Length, forwarded after framing
	char *line = strstr(hdr, "\r\n"); // skip the status line
	if(line != NULL)
	{
		line += 2;
		while(*line != '\0' && nvlen < H2_MAX_HDRS)
		{
			char *eol = strstr(line, "\r\n");
			if(eol != NULL)
				*eol = '\0';
			char *colon = strchr(line, ':');
			if(colon != NULL)
			{
				*colon = '\0';
				char *val = colon + 1;
				while(*val == ' ') val++;
				const size_t nlen = strlen(line);
				if(nlen == 17 && strncasecmp(line, "transfer-encoding", 17) == 0)
				{
					if(strcasestr(val, "chunked") != NULL)
						chunked = true; // decoded here, not forwarded
				}
				else if(nlen == 14 && strncasecmp(line, "content-length", 14) == 0)
				{
					have_clen = true;
					clen = (size_t)strtoull(val, NULL, 10);
					// Defer forwarding until the body framing is known: a
					// de-chunked body makes the original length wrong.
					clen_name = line; clen_val = val;
				}
				else if(nlen > 0 && !hbh_skip_header(line, nlen))
				{
					h2_add_nv(nva, &nvlen, line, val);
				}
			}
			if(eol == NULL)
				break;
			line = eol + 2;
		}
	}

	// Determine the response body framing. HEAD requests and 1xx/204/304
	// responses carry no body regardless of any length header.
	bool no_body = false;
	if(strcasecmp(s->method, "HEAD") == 0)
		no_body = true;
	else if(status3[0] == '1' || strcmp(status3, "204") == 0 || strcmp(status3, "304") == 0)
		no_body = true;

	if(no_body)
		s->be.body_mode = BODY_NONE;
	else if(chunked)
	{
		s->be.body_mode = BODY_CHUNKED;
		s->be.chunk_state = CH_SIZE;
	}
	else if(have_clen)
	{
		s->be.body_mode = BODY_LENGTH;
		s->be.body_remaining = clen;
	}
	else
		s->be.body_mode = BODY_CLOSE; // length delimited by the backend closing

	// Forward Content-Length unless the terminator de-chunked the body, in which
	// case the original length no longer matches the DATA the client receives
	// (the HTTP/3 path drops it unconditionally for the same reason).
	if(!chunked && clen_name != NULL && nvlen < H2_MAX_HDRS)
		h2_add_nv(nva, &nvlen, clen_name, clen_val);

#ifdef HAVE_HTTP3
	// Advertise HTTP/3 so an h3-capable browser on this h2 connection upgrades to
	// it, but only while the QUIC listener is actually up. h2_add_nv() lowercases
	// the name in place, so both name and value must be writable; nghttp2 copies
	// the nv, so these stack buffers only need to outlive the submit call below.
	char altsvc_name[] = "alt-svc";
	char altsvc[sizeof(s->conn->altsvc)];
	if(quic_running && s->conn->altsvc[0] != '\0' && nvlen < H2_MAX_HDRS)
	{
		memcpy(altsvc, s->conn->altsvc, sizeof(altsvc));
		h2_add_nv(nva, &nvlen, altsvc_name, altsvc);
	}
#endif

	s->be.resp_headers_parsed = true;

	const bool empty = (s->be.body_mode == BODY_NONE) ||
	                   (s->be.body_mode == BODY_LENGTH && s->be.body_remaining == 0);
	nghttp2_data_provider2 prd;
	prd.source.ptr = s;
	prd.read_callback = h2_body_read;
	const int rv = nghttp2_submit_response2(s->conn->session, s->stream_id,
	                                        nva, nvlen, empty ? NULL : &prd);
	s->resp_headers_sent = true;
	if(empty)
		s->be.resp_complete = true;
	return (rv == 0) ? 0 : -1;
}

// Feed raw bytes read from the backend socket: accumulate and parse the response
// header block first, then decode the body incrementally. Returns 0 or -1.
static int h2_feed(struct h2_stream *s, const char *data, size_t n)
{
	if(s->be.resp_headers_parsed)
		return be_feed_body(&s->be, data, n);

	if(buf_append(&s->be.resp_hdr, &s->be.resp_hdr_len, &s->be.resp_hdr_cap, data, n) != 0)
		return -1;
	char *end = memmem(s->be.resp_hdr, s->be.resp_hdr_len, "\r\n\r\n", 4);
	if(end == NULL)
		return (s->be.resp_hdr_len > H2_RESP_HDR_MAX) ? -1 : 0; // need more headers

	const size_t hdrlen = (size_t)(end - s->be.resp_hdr);
	const size_t consumed = hdrlen + 4;
	if(h2_parse_and_submit(s, s->be.resp_hdr, hdrlen) != 0)
		return -1;
	// Any bytes past the header terminator are the start of the body. Copy them
	// out (be_body_push copies) before freeing the header buffer.
	const size_t leftover = s->be.resp_hdr_len - consumed;
	if(leftover > 0 && be_feed_body(&s->be, s->be.resp_hdr + consumed, leftover) != 0)
		return -1;
	free(s->be.resp_hdr);
	s->be.resp_hdr = NULL;
	s->be.resp_hdr_len = s->be.resp_hdr_cap = 0;
	return 0;
}

// Backend socket became writable: finish a pending non-blocking connect() and
// flush as much of the queued request as the socket accepts. Once the request
// buffer fully drains, credit the request body bytes back to nghttp2's flow
// control so the client may send more (backpressure follows the backend).
static void h2_be_writable(struct h2_stream *s)
{
	if(s->be_fd < 0)
		return;
	if(s->be_connecting)
	{
		int err = 0;
		socklen_t el = sizeof(err);
		if(getsockopt(s->be_fd, SOL_SOCKET, SO_ERROR, &err, &el) != 0 || err != 0)
		{
			h2_gateway_error(s, "502");
			return;
		}
		s->be_connecting = false;
	}
	while(s->be.req_out_off < s->be.req_out_len)
	{
		const ssize_t w = write(s->be_fd, s->be.req_out + s->be.req_out_off,
		                        s->be.req_out_len - s->be.req_out_off);
		if(w > 0)
			s->be.req_out_off += (size_t)w;
		else if(w < 0 && errno == EINTR)
			continue;
		else if(w < 0 && WOULDBLOCK(errno))
			break;
		else
		{
			h2_gateway_error(s, "502");
			return;
		}
	}
	if(s->be.req_out_off == s->be.req_out_len)
	{
		s->be.req_out_off = s->be.req_out_len = 0;
		if(s->body_uncredited > 0)
		{
			nghttp2_session_consume(s->conn->session, s->stream_id, s->body_uncredited);
			s->body_uncredited = 0;
		}
	}
}

// Backend socket became readable: pull response bytes, feed the parser/decoder,
// and resume the stream's data provider if it was parked. Stops early at the
// body high-water mark to apply backpressure toward the client.
static void h2_be_readable(struct h2_stream *s)
{
	if(s->be_fd < 0)
		return;
	// Body already buffered by the OTHER streams on this connection (fixed for the
	// duration of this call), so the per-connection cap can be enforced with a
	// single walk rather than one per read.
	const size_t conn_other = h2_conn_buffered(s->conn) - (s->be.body_len - s->be.body_off);
	char tmp[16384];
	for(;;)
	{
		const ssize_t r = read(s->be_fd, tmp, sizeof(tmp));
		if(r > 0)
		{
			if(h2_feed(s, tmp, (size_t)r) != 0)
			{
				h2_gateway_error(s, "502");
				return;
			}
			if(s->be.resp_complete)
				break;
			if((s->be.body_len - s->be.body_off) >= H2_BODY_HIGH_WATER)
				break; // per-stream backpressure: let the client drain first
			if(conn_other + (s->be.body_len - s->be.body_off) >= H2_CONN_BODY_CAP)
				break; // per-connection backpressure: aggregate body cap reached
			continue;
		}
		if(r == 0)
		{
			// Backend closed. Normal end for close-delimited bodies; for a
			// length/chunked body short of its end it is a truncation, signalled
			// to the client with RST_STREAM rather than a silently short body.
			if(!s->be.resp_headers_parsed || be_body_truncated(&s->be))
			{
				h2_gateway_error(s, "502");
				return;
			}
			s->be.resp_complete = true;
			h2_be_close(s);
			break;
		}
		if(errno == EINTR)
			continue;
		if(WOULDBLOCK(errno))
			break;
		// Fatal read error: never a legitimate end of a framed body.
		if(!s->be.resp_headers_parsed || be_body_truncated(&s->be))
		{
			h2_gateway_error(s, "502");
			return;
		}
		s->be.resp_complete = true;
		h2_be_close(s);
		break;
	}

	// The response is fully decoded; the backend socket is no longer needed.
	if(s->be.resp_complete && s->be_fd >= 0)
		h2_be_close(s);
	// Wake a parked data provider now that there is progress (more body or EOF).
	if(s->resp_deferred && ((s->be.body_len - s->be.body_off) > 0 || s->be.resp_complete))
	{
		s->resp_deferred = false;
		nghttp2_session_resume_data(s->conn->session, s->stream_id);
	}
}

static int h2_on_begin_headers(nghttp2_session *session, const nghttp2_frame *frame, void *user_data)
{
	struct h2_conn *conn = (struct h2_conn *)user_data;
	if(frame->hd.type != NGHTTP2_HEADERS || frame->headers.cat != NGHTTP2_HCAT_REQUEST)
		return 0;
	struct h2_stream *s = calloc(1, sizeof(*s));
	if(s == NULL)
		return NGHTTP2_ERR_CALLBACK_FAILURE;
	s->conn = conn;
	s->stream_id = frame->hd.stream_id;
	s->be_fd = -1;
	h2_stream_link(conn, s);
	nghttp2_session_set_stream_user_data(session, frame->hd.stream_id, s);
	return 0;
}

static int h2_on_header(nghttp2_session *session, const nghttp2_frame *frame,
                        const uint8_t *name, size_t namelen,
                        const uint8_t *value, size_t valuelen,
                        uint8_t flags, void *user_data)
{
	(void)flags; (void)user_data;
	struct h2_stream *s = nghttp2_session_get_stream_user_data(session, frame->hd.stream_id);
	if(s == NULL)
		return 0;
	const char *n = (const char *)name;
	const char *v = (const char *)value;

	if(namelen > 0 && n[0] == ':')
	{
		if(namelen == 7 && memcmp(n, ":method", 7) == 0)
			copy_pseudo_header(s->method, sizeof(s->method), v, valuelen, &s->oversize);
		else if(namelen == 5 && memcmp(n, ":path", 5) == 0)
			be_set_path(&s->be, v, valuelen, &s->oversize);
		else if(namelen == 10 && memcmp(n, ":authority", 10) == 0)
			copy_pseudo_header(s->authority, sizeof(s->authority), v, valuelen, &s->oversize);
		// :scheme is always https at the terminator and is not forwarded
		return 0;
	}

	if(hbh_skip_header(n, namelen))
		return 0;

	if(be_add_header(&s->be, n, namelen, v, valuelen) &&
	   namelen == 14 && strncasecmp(n, "content-length", 14) == 0)
		s->content_length_seen = true;
	// Capture Content-Type for the native DoH POST check (independent of whether
	// the header block above had room, since DoH does not forward it).
	if(namelen == 12 && strncasecmp(n, "content-type", 12) == 0)
	{
		const size_t cl = valuelen < sizeof(s->ctype) - 1 ? valuelen : sizeof(s->ctype) - 1;
		memcpy(s->ctype, v, cl);
		s->ctype[cl] = '\0';
		s->ctype_count++;
	}
	return 0;
}

static int h2_on_data_chunk(nghttp2_session *session, uint8_t flags, int32_t stream_id,
                            const uint8_t *data, size_t len, void *user_data)
{
	(void)flags; (void)user_data;
	struct h2_stream *s = nghttp2_session_get_stream_user_data(session, stream_id);
	if(s == NULL)
		return 0;
	// Native DoH: accumulate the POST body (bounded to a DNS message) for the
	// in-process resolve, and return the flow-control window ourselves since no
	// backend will credit it. The connection window is returned once the body is
	// complete, it bounds what the unfinished bodies of a connection can hold.
	if(s->is_doh)
	{
		if(!s->error && len > 0)
		{
			if(s->be.req_out_len - s->be.req_out_off + len > DNS_MSG_MAX)
				h2_gateway_error(s, "413");
			else if(be_req_push(&s->be, (const char *)data, len) != 0)
				return NGHTTP2_ERR_CALLBACK_FAILURE;
		}
		nghttp2_session_consume_stream(session, stream_id, len);
		if(s->error)
			nghttp2_session_consume_connection(session, len);
		else
			s->body_uncredited += len;
		return 0;
	}
	// If the backend is gone (error, or it already responded and we closed the
	// socket), discard the body but keep the flow-control window moving so the
	// client is not stalled.
	if(s->error || s->be_fd < 0)
	{
		nghttp2_session_consume(session, stream_id, len);
		return 0;
	}
	s->body_uncredited += len;
	if(s->be.req_mode == REQ_CHUNKED)
	{
		if(len > 0)
		{
			char hdr[32];
			const int hn = snprintf(hdr, sizeof(hdr), "%zx\r\n", len);
			if(hn < 0 || be_req_push(&s->be, hdr, (size_t)hn) != 0 ||
			   be_req_push(&s->be, (const char *)data, len) != 0 ||
			   be_req_push(&s->be, "\r\n", 2) != 0)
				return NGHTTP2_ERR_CALLBACK_FAILURE;
		}
	}
	else if(len > 0)
	{
		if(be_req_push(&s->be, (const char *)data, len) != 0)
			return NGHTTP2_ERR_CALLBACK_FAILURE;
	}
	return 0;
}

static int h2_on_frame_recv(nghttp2_session *session, const nghttp2_frame *frame, void *user_data)
{
	(void)user_data;
	// All request headers are in: open the backend and queue the request head.
	if(frame->hd.type == NGHTTP2_HEADERS && frame->headers.cat == NGHTTP2_HCAT_REQUEST)
	{
		struct h2_stream *s = nghttp2_session_get_stream_user_data(session, frame->hd.stream_id);
		if(s != NULL && !s->error)
			h2_start_backend(s, !(frame->hd.flags & NGHTTP2_FLAG_END_STREAM));
	}
	// End of the request body: finish a chunked request with the terminator.
	if((frame->hd.flags & NGHTTP2_FLAG_END_STREAM) &&
	   (frame->hd.type == NGHTTP2_HEADERS || frame->hd.type == NGHTTP2_DATA))
	{
		struct h2_stream *s = nghttp2_session_get_stream_user_data(session, frame->hd.stream_id);
		if(s != NULL && !s->error)
		{
			if(s->is_doh)
			{
				h2_be_close(s); // returns the connection window, there is no socket yet
				h2_doh_serve(s);
			}
			else if(s->be.req_mode == REQ_CHUNKED && s->be_fd >= 0)
				be_req_push(&s->be, "0\r\n\r\n", 5);
		}
	}
	return 0;
}

static int h2_on_stream_close(nghttp2_session *session, int32_t stream_id, uint32_t error_code, void *user_data)
{
	(void)error_code;
	struct h2_conn *conn = (struct h2_conn *)user_data;
	struct h2_stream *s = nghttp2_session_get_stream_user_data(session, stream_id);
	if(s != NULL)
	{
		// Return any request-body bytes still charged against the connection
		// window (e.g. a stream reset mid-body before the backend flushed): the
		// session is still alive here, and h2_stream_free() would not reclaim
		// them. h2_be_close() is a no-op if already reclaimed (body_uncredited
		// zeroed).
		h2_be_close(s);
		h2_stream_unlink(conn, s);
		h2_stream_free(s);
		nghttp2_session_set_stream_user_data(session, stream_id, NULL);
	}
	return 0;
}

// Pull serialized frames out of nghttp2 into the outbound TLS buffer, up to the
// soft cap. Returns 0 or -1. This may invoke the data provider and, on stream
// completion, on_stream_close (which frees stream state).
static int h2_pump_output(struct h2_conn *c)
{
	if(c->woff > 0)
	{
		memmove(c->wbuf, c->wbuf + c->woff, c->wlen - c->woff);
		c->wlen -= c->woff;
		c->woff = 0;
	}
	while((c->wlen - c->woff) < H2_WBUF_SOFT_CAP)
	{
		const uint8_t *data = NULL;
		const nghttp2_ssize len = nghttp2_session_mem_send2(c->session, &data);
		if(len < 0)
			return -1;
		if(len == 0)
			break;
		if(buf_append(&c->wbuf, &c->wlen, &c->wcap, (const char *)data, (size_t)len) != 0)
			return -1;
	}
	return 0;
}

// Flush the outbound TLS buffer to the client. On WANT_WRITE we stop and wait
// for the socket to become writable again (POLLOUT). Returns 0 or -1.
static int h2_drain_tls(struct h2_conn *c)
{
	c->ssl_want_write = false;
	while(c->woff < c->wlen)
	{
		const int n = SSL_write(c->ssl, c->wbuf + c->woff, (int)(c->wlen - c->woff));
		if(n > 0)
			c->woff += (size_t)n;
		else
		{
			const int err = SSL_get_error(c->ssl, n);
			if(err == SSL_ERROR_WANT_WRITE)
			{
				c->ssl_want_write = true;
				break;
			}
			if(err == SSL_ERROR_WANT_READ)
				break; // a read must happen before the write can proceed
			return -1;
		}
	}
	if(c->woff == c->wlen)
		c->woff = c->wlen = 0;
	return 0;
}

// Read all currently available TLS plaintext and hand it to nghttp2. Returns 0
// on success (including "nothing more to read right now"), -1 on a closed or
// broken connection. May free stream state via on_stream_close.
static int h2_read_tls(struct h2_conn *c)
{
	char buf[16384];
	for(;;)
	{
		const int n = SSL_read(c->ssl, buf, sizeof(buf));
		if(n > 0)
		{
			if(nghttp2_session_mem_recv2(c->session, (const uint8_t *)buf, (size_t)n) < 0)
				return -1;
			continue;
		}
		const int err = SSL_get_error(c->ssl, n);
		if(err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE)
			return 0;
		return -1; // clean shutdown or fatal error
	}
}

// Serve one HTTP/2 connection: a single poll() loop over the client TLS socket
// and every active backend socket, streaming requests to the backend and
// responses back to the client with per-stream concurrency. Uses the
// module-global backend_port.
static void terminator_h2_serve(SSL *ssl, int client_fd, const uint8_t ipkey[16])
{
	if(set_nonblocking(client_fd) != 0)
		return;
	// Allow partial writes and a moved buffer pointer, since the outbound TLS
	// buffer is compacted between SSL_write() retries.
	SSL_set_mode(ssl, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);

	nghttp2_session_callbacks *cbs = NULL;
	if(nghttp2_session_callbacks_new(&cbs) != 0)
		return;
	nghttp2_session_callbacks_set_on_begin_headers_callback(cbs, h2_on_begin_headers);
	nghttp2_session_callbacks_set_on_header_callback(cbs, h2_on_header);
	nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cbs, h2_on_data_chunk);
	nghttp2_session_callbacks_set_on_frame_recv_callback(cbs, h2_on_frame_recv);
	nghttp2_session_callbacks_set_on_stream_close_callback(cbs, h2_on_stream_close);

	struct h2_conn conn;
	memset(&conn, 0, sizeof(conn));
	conn.ssl = ssl;
	conn.client_fd = client_fd;
	conn.ipkey = ipkey;
#ifdef HAVE_HTTP3
	quic_altsvc(client_fd, conn.altsvc, sizeof(conn.altsvc));
#endif

	nghttp2_option *opt = NULL;
	if(nghttp2_option_new(&opt) != 0)
	{
		nghttp2_session_callbacks_del(cbs);
		return;
	}
	// Manage flow-control windows by hand so request-body backpressure follows
	// the backend's drain rate (see h2_be_writable()).
	nghttp2_option_set_no_auto_window_update(opt, 1);
	if(nghttp2_session_server_new2(&conn.session, cbs, &conn, opt) != 0)
	{
		nghttp2_option_del(opt);
		nghttp2_session_callbacks_del(cbs);
		return;
	}
	nghttp2_option_del(opt);
	nghttp2_session_callbacks_del(cbs);

	const nghttp2_settings_entry iv[1] = {
		{ NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, 100 }
	};
	nghttp2_submit_settings(conn.session, NGHTTP2_FLAG_NONE, iv, 1);
	// Room for a few of the largest DoH bodies, see h2_on_data_chunk()
	nghttp2_session_set_local_window_size(conn.session, NGHTTP2_FLAG_NONE, 0, 4 * DNS_MSG_MAX);

	for(;;)
	{
		if(h2_pump_output(&conn) != 0)
			break;
		if(h2_drain_tls(&conn) != 0)
			break;

		// The session is finished once nghttp2 wants neither read nor write, no
		// streams remain, and the outbound buffer is empty.
		if(!nghttp2_session_want_read(conn.session) &&
		   !nghttp2_session_want_write(conn.session) &&
		   conn.streams == NULL && conn.wlen == conn.woff)
			break;

		// Grow the poll scratch buffers to fit the client fd plus every backend.
		size_t need = 1;
		for(struct h2_stream *s = conn.streams; s != NULL; s = s->next)
			if(s->be_fd >= 0)
				need++;
		if(need > conn.pcap)
		{
			struct pollfd *np = realloc(conn.pfds, need * sizeof(*np));
			struct h2_stream **nm = realloc(conn.pmap, need * sizeof(*nm));
			if(np != NULL) conn.pfds = np;
			if(nm != NULL) conn.pmap = nm;
			if(np == NULL || nm == NULL)
				break;
			conn.pcap = need;
		}

		conn.pfds[0].fd = client_fd;
		conn.pfds[0].events = POLLIN;
		if(conn.wlen > conn.woff || conn.ssl_want_write)
			conn.pfds[0].events |= POLLOUT;
		conn.pfds[0].revents = 0;
		conn.pmap[0] = NULL;

		// Aggregate body buffered across the connection, for the per-connection cap.
		const size_t conn_buffered = h2_conn_buffered(&conn);
		int timeout = IO_TIMEOUT_SEC * 1000;
		nfds_t nfds = 1;
		for(struct h2_stream *s = conn.streams; s != NULL; s = s->next)
		{
			if(s->be_fd < 0)
				continue;
			short ev = 0;
			if(s->is_doh)
			{
				ev = POLLIN;
				const int64_t next = s->doh_resend ? s->doh_resend : s->doh_deadline;
				const int64_t left = next - dotdoh_msec();
				if(left < timeout)
					timeout = left > 0 ? (int)left : 0;
			}
			else if(s->be_connecting)
				ev |= POLLOUT; // wait for connect() to complete
			else
			{
				if(s->be.req_out_off < s->be.req_out_len)
					ev |= POLLOUT; // request bytes still to flush
				if(!s->be.resp_complete &&
				   (s->be.body_len - s->be.body_off) < H2_BODY_HIGH_WATER &&
				   conn_buffered < H2_CONN_BODY_CAP)
					ev |= POLLIN;  // room for more response body (per-stream + per-conn)
			}
			if(ev == 0)
				continue;
			conn.pfds[nfds].fd = s->be_fd;
			conn.pfds[nfds].events = ev;
			conn.pfds[nfds].revents = 0;
			conn.pmap[nfds] = s;
			nfds++;
		}

		// If nghttp2 still has data the H2_WBUF_SOFT_CAP throttle deferred and
		// the outbound TLS buffer is drained, poll with a zero timeout so the
		// next iteration pumps the next batch; otherwise a large response would
		// stall until the idle timeout and be truncated. When the buffer is not
		// drained the pollfds carry POLLOUT and we wait for the client.
		const bool more_to_pump = conn.wlen == conn.woff && !conn.ssl_want_write &&
		                          nghttp2_session_want_write(conn.session);
		const int pr = poll(conn.pfds, nfds, more_to_pump ? 0 : timeout);
		if(pr < 0)
		{
			if(errno == EINTR)
				continue;
			break;
		}
		if(pr == 0 && timeout == IO_TIMEOUT_SEC * 1000 && !more_to_pump &&
		   !h2_backend_pending(&conn))
			break; // idle timeout

		// Service backend fds first. These never free stream state, so the pmap
		// stays valid; the client read below may close and free streams.
		for(nfds_t i = 1; i < nfds; i++)
		{
			struct h2_stream *s = conn.pmap[i];
			if(s == NULL || s->be_fd < 0)
				continue;
			if(s->is_doh)
			{
				h2_doh_step(s, conn.pfds[i].revents);
				continue;
			}
			if(conn.pfds[i].revents & POLLOUT)
				h2_be_writable(s);
			if(conn.pfds[i].revents & (POLLIN | POLLHUP | POLLERR))
				h2_be_readable(s);
		}

		if(conn.pfds[0].revents & (POLLIN | POLLHUP | POLLERR))
		{
			if(h2_read_tls(&conn) != 0)
				break;
		}
	}

	// nghttp2_session_del() closes remaining streams via on_stream_close (which
	// frees them); drain defensively in case it does not, then free the buffers.
	nghttp2_session_del(conn.session);
	while(conn.streams != NULL)
	{
		struct h2_stream *s = conn.streams;
		conn.streams = s->next;
		h2_stream_free(s);
	}
	dotdoh_udp_release();
	// Not all of them exist when the client left before the first poll, and
	// FTL's free() warns on NULL
	if(conn.wbuf != NULL)
		free(conn.wbuf);
	if(conn.pfds != NULL)
		free(conn.pfds);
	if(conn.pmap != NULL)
		free(conn.pmap);
}
#endif /* HAVE_HTTP2 */

#ifdef HAVE_HTTP3
// ---------------------------------------------------------------------------
// HTTP/3 gateway (ALPN "h3") over OpenSSL 3.5 native QUIC.
//
// A single dedicated thread owns one UDP socket, one OpenSSL QUIC listener, and
// every QUIC connection and HTTP/3 stream on top of it. OpenSSL performs the
// QUIC transport (congestion control, loss recovery, per-stream flow control);
// nghttp3 performs the HTTP/3 layer (QPACK, framing) over the per-stream byte
// streams OpenSSL exposes as child SSL objects.
//
// Each request is bridged to a plain HTTP/1.1 request against the CivetWeb
// backend and translated back, exactly like the HTTP/2 gateway and reusing the
// same be_* helpers: a per-stream non-blocking backend connection, the request
// body streamed as it arrives, and the HTTP/1.1 response parsed incrementally
// and pulled into HTTP/3 DATA frames on demand via an nghttp3 data reader (defer
// with NGHTTP3_ERR_WOULDBLOCK, resume with nghttp3_conn_resume_stream). One
// poll() set covers the UDP socket plus every backend socket, so a slow backend
// never blocks QUIC processing for the other connections.
//
// Client-IP note: each backend request carries a PROXY v2 header with the real
// client address from SSL_get_peer_addr() (OpenSSL 4.0's QUIC peer getter),
// identical to the TCP and HTTP/2 paths.
// ---------------------------------------------------------------------------

#define H3_MAX_HDRS 64u
// Response header block size cap before we give up parsing.
#define H3_RESP_HDR_MAX 65536u
// Per-stream decoded response body high-water mark: once this much undelivered
// body is buffered we stop reading the backend, applying backpressure toward the
// (slower) client.
#define H3_BODY_HIGH_WATER (256u * 1024u)
// Per-connection aggregate response-body cap, mirroring H2_CONN_BODY_CAP: the
// per-stream high-water alone lets many concurrent streams each buffer up to the
// high-water, so bound the connection total too.
#define H3_CONN_BODY_CAP (4u * 1024u * 1024u)
// Outbound request buffer high-water mark: once this much request body is queued
// for a backend that has not drained it, we stop reading the client stream so
// QUIC flow control backpressures the client.
#define H3_REQ_HIGH_WATER (256u * 1024u)
// Maximum PROXY protocol v2 header size (16 fixed + 36 for IPv6).
#define H3_PROXY_MAX PROXY_V2_MAX
// Open requests per connection, the same limit HTTP/2 clients get. More wait in
// OpenSSL, which lets the client open one more for each one taken from it.
#define H3_MAX_STREAMS 100u
// Unidirectional streams taken from a client over the whole connection. It needs
// three, and may open some more of reserved types (RFC 9114 Sec. 6.2.3).
#define H3_MAX_UNI_STREAMS 100u
// Refused connections kept until their handshake is complete, and for how long.
#define H3_MAX_REFUSED 16
#define H3_REFUSE_TIMEOUT_MS 1000u

struct h3_conn;

struct h3_stream {
	struct h3_stream *next;
	struct h3_conn *conn;
	int64_t id;
	SSL *ssl;              // OpenSSL QUIC child stream object
	bool uni_local;        // control/QPACK stream we created (write-only)
	bool read_done;        // FIN (or reset) seen, no more reads

	// Request reconstruction (bidi request streams only)
	char method[16];
	char authority[256];
	bool oversize;           // a pseudo-header did not fit -> answer 414, do not forward
	bool content_length_seen;
	char ctype[64];          // request Content-Type (for the native DoH POST check)
	unsigned ctype_count;    // Content-Type field lines seen

	// Native DoH served in the terminator. The attributed query is kept framed in
	// be.req_out while it is in flight.
	bool is_doh;
	bool doh_padded;
	uint8_t doh_id[2];
	int64_t doh_resend, doh_deadline; // monotonic ms, resend cleared after one retry
	struct ip_slot *doh_slot; // the query counts against this source until answered
	bool resolving;          // a DoH resolve job is in flight for this stream
	struct h3_job *job;      // that job until it is drained or cancelled
	bool close_pending;      // nghttp3 closed the stream while resolving; free be after

	// Backend connection (non-blocking) or a pending DoH loopback UDP query
	int be_fd;
	bool be_connecting;
	bool be_started;         // backend opened and request head queued

	// Shared HTTP/1.1 backend-bridge state: request-out buffer, response-header
	// accumulator, body de-framing, and the decoded-body buffer.
	struct be_bridge be;

	// Response submission / data-reader state (nghttp3-specific)
	bool resp_headers_sent;
	bool resp_deferred;      // data reader parked on NGHTTP3_ERR_WOULDBLOCK
	bool error;              // gateway error: backend torn down, stream ending
	bool reset;              // QUIC RESET_STREAM sent, stop writing this stream
	bool send_concluded;     // response FIN queued (SSL_stream_conclude called)
	bool write_blocked;      // QUIC takes no more response data for now
};

struct h3_conn {
	struct h3_conn *next;
	SSL *ssl;              // OpenSSL QUIC connection object
	nghttp3_conn *h3;
	int h3_err;            // nghttp3 error that made the connection dead
	struct h3_stream *streams;
	uint64_t requests;     // request streams accepted so far
	uint64_t max_requests; // how many nghttp3 knows the client may open
	unsigned nrequests;    // open request streams, at most H3_MAX_STREAMS
	unsigned nuni;         // client's unidirectional streams, at most H3_MAX_UNI_STREAMS
	size_t waiting;        // streams left in OpenSSL's accept queue
	uint64_t last_request; // monotonic ms a request was last open
	uint64_t close_code;   // sent when the connection is freed
	bool dead;             // scheduled for teardown
	bool ready;            // control and QPACK streams are open
	// Real QUIC client (source) and local UDP (destination) addresses, captured
	// at accept time so each backend request can carry a PROXY v2 header.
	struct sockaddr_storage client_addr;
	struct sockaddr_storage server_addr;
	bool have_client_addr;
	char dest[INET6_ADDRSTRLEN]; // local address the client reaches, for pi.hole
	unsigned listener;     // index into quic_fds of the socket it arrived on
	uint8_t ipkey[16];     // per-source key held in ip_table while this conn lives
	bool ip_reserved;      // this conn holds an ip_table reservation to release
	uint64_t gen;          // stable id for off-loop DoH job lookup (survives reuse)
	unsigned inflight;     // in-flight DoH resolves; conn is not freed while > 0
};

// Off-loop DoH resolve, for a query or answer too long for the UDP handoff. The
// single QUIC event loop must never block on a resolve, so a small worker pool
// runs the blocking dotdoh_tcp_exchange() and hands the answer back
// via h3_wake_fd (an eventfd in the loop's poll set). A job carries only copied
// bytes and the (conn gen, stream id) of its target - a worker never touches an
// h3_conn/h3_stream, and the loop looks the target up by generation, so a client
// RESET or connection close during a resolve can never race the worker.
struct h3_job {
	struct h3_job *next;
	uint64_t conn_gen;
	int64_t  stream_id;
	uint8_t ipkey[16];              // source counted in ip_table while the job lives
	struct ip_slot *slot;           // its ip_table slot, held by the job's connection
	bool cancelled;                 // client gone, do not resolve; under h3_jobs_mtx
	uint8_t *answer; ssize_t alen;  // allocated by the worker at the answer's size
	bool padded;                    // the client asked for a padded answer
	uint8_t id[2];                  // the client's ID, put back into the answer
	size_t   flen;
	uint8_t  framed[];              // length-prefixed, attributed query
};
#define H3_DOH_WORKERS 4
// DoH queries in flight, over UDP or as a job. Beyond this, a request is answered
// 503, so neither the sockets nor the job queue grow without bound
#define H3_DOH_MAX_JOBS 256
// A single source gets a quarter of them, like TERMINATOR_MAX_CONNS_PER_IP
#define H3_DOH_MAX_JOBS_PER_IP (H3_DOH_MAX_JOBS / 4)

// Count a DoH resolve against its source (which holds an ip_table slot through
// its connection). Returns the slot, or NULL when the source is at
// H3_DOH_MAX_JOBS_PER_IP. Pair every slot returned with one ip_job_done(key)
static struct ip_slot *ip_job_start(const uint8_t key[16])
{
	struct ip_slot *slot = NULL;
	pthread_mutex_lock(&ip_table_mtx);
	for(size_t i = 0; i < sizeof(ip_table) / sizeof(ip_table[0]); i++)
		if(ip_table[i].count > 0 && memcmp(ip_table[i].key, key, 16) == 0)
		{
			if(ip_table[i].jobs < H3_DOH_MAX_JOBS_PER_IP)
			{
				ip_table[i].jobs++;
				slot = &ip_table[i];
			}
			break;
		}
	pthread_mutex_unlock(&ip_table_mtx);
	return slot;
}

static void ip_job_done(const uint8_t key[16])
{
	pthread_mutex_lock(&ip_table_mtx);
	for(size_t i = 0; i < sizeof(ip_table) / sizeof(ip_table[0]); i++)
		if(ip_table[i].count > 0 && memcmp(ip_table[i].key, key, 16) == 0)
		{
			if(ip_table[i].jobs > 0)
				ip_table[i].jobs--;
			break;
		}
	pthread_mutex_unlock(&ip_table_mtx);
}
static int h3_wake_fd = -1;
static uint64_t h3_gen_ctr = 0;                 // loop-thread only
static unsigned h3_jobs_n = 0;                  // loop-thread only
static pthread_t h3_workers[H3_DOH_WORKERS];
static unsigned h3_workers_n = 0;
static bool h3_workers_stop = false;
static pthread_mutex_t h3_jobs_mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  h3_jobs_cv  = PTHREAD_COND_INITIALIZER;
static struct h3_job *h3_jobs_pending;          // loop -> worker, oldest first
static struct h3_job *h3_jobs_pending_tail;
// The source each worker is resolving for (NULL when idle) and the count behind
// ip_slot.served, both guarded by h3_jobs_mtx
static struct ip_slot *h3_jobs_running[H3_DOH_WORKERS];
static uint64_t h3_jobs_served = 0;
static struct h3_job *h3_jobs_done;             // worker -> loop

// Monotonic timestamp in nanoseconds for nghttp3's rate limiter / bookkeeping.
static nghttp3_tstamp h3_now(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (nghttp3_tstamp)ts.tv_sec * 1000000000ull + (nghttp3_tstamp)ts.tv_nsec;
}

static struct h3_stream *__attribute__((pure)) h3_find_stream(struct h3_conn *c, int64_t id)
{
	for(struct h3_stream *s = c->streams; s != NULL; s = s->next)
		if(s->id == id)
			return s;
	return NULL;
}

static struct h3_stream *h3_stream_new(struct h3_conn *c, SSL *ssl, bool uni_local)
{
	struct h3_stream *s = calloc(1, sizeof(*s));
	if(s == NULL)
		return NULL;
	s->conn = c;
	s->ssl = ssl;
	s->uni_local = uni_local;
	s->be_fd = -1;
	s->id = (int64_t)SSL_get_stream_id(ssl);
	// Append, so requests are read and dispatched in the order they arrived
	struct h3_stream **pp = &c->streams;
	while(*pp != NULL)
		pp = &(*pp)->next;
	*pp = s;
	return s;
}

// The stream's DoH query is no longer in flight.
static void h3_doh_release(struct h3_stream *s)
{
	if(s->doh_slot == NULL)
		return;
	s->doh_slot = NULL;
	h3_jobs_n--;
	ip_job_done(s->conn->ipkey);
}

// Close the backend socket. QUIC flow control is handled by OpenSSL as we
// SSL_read the request stream, so there is no window credit to reclaim here.
// An abandoned UDP socket can still receive a late answer, so it is not pooled.
static void h3_be_close(struct h3_stream *s)
{
	if(s->be_fd >= 0)
	{
		if(s->is_doh)
			dotdoh_fd_close(s->be_fd);
		else
			close(s->be_fd);
		s->be_fd = -1;
	}
	s->be_connecting = false;
	h3_doh_release(s);
}

// Reset the QUIC stream (send RESET_STREAM) and tell nghttp3 to stop writing it.
// Used when a framed response body is truncated by an early backend close.
static void h3_reset_stream(struct h3_stream *s)
{
	if(s->reset)
		return;
	const SSL_STREAM_RESET_ARGS rargs = { NGHTTP3_H3_INTERNAL_ERROR };
	SSL_stream_reset(s->ssl, &rargs, sizeof(rargs));
	nghttp3_conn_shutdown_stream_write(s->conn->h3, s->id);
	s->reset = true;
	s->be.resp_complete = true;
}

// nghttp3 data reader: hand decoded response body bytes to nghttp3 on demand,
// zero-copy from the bridge body buffer. Returns NGHTTP3_ERR_WOULDBLOCK when the
// backend has no more body yet; h3_be_readable() resumes the stream once it
// does. The buffer stays stable while nghttp3 references it because the event
// loop reads more backend data (which may realloc it) only after nghttp3 has
// flushed everything so far (nghttp3_conn_is_stream_flushed).
static nghttp3_ssize h3_read_data(nghttp3_conn *h3, int64_t stream_id,
                                  nghttp3_vec *vec, size_t veccnt,
                                  uint32_t *pflags, void *conn_user_data,
                                  void *stream_user_data)
{
	(void)h3; (void)veccnt; (void)stream_user_data;
	struct h3_conn *c = (struct h3_conn *)conn_user_data;
	struct h3_stream *s = h3_find_stream(c, stream_id);
	if(s == NULL)
	{
		*pflags |= NGHTTP3_DATA_FLAG_EOF;
		return 0;
	}
	const size_t avail = s->be.body_len - s->be.body_off;
	if(avail == 0)
	{
		if(s->be.resp_complete)
		{
			*pflags |= NGHTTP3_DATA_FLAG_EOF;
			return 0;
		}
		s->resp_deferred = true;
		return NGHTTP3_ERR_WOULDBLOCK;
	}
	vec[0].base = (uint8_t *)s->be.body_buf + s->be.body_off;
	vec[0].len = avail;
	s->be.body_off += avail;
	if(s->be.resp_complete && s->be.body_off == s->be.body_len)
		*pflags |= NGHTTP3_DATA_FLAG_EOF;
	return 1;
}

// Submit a status-only HTTP/3 response (used for gateway errors and bodiless
// responses). The empty data reader signals EOF immediately.
static void h3_submit_status(struct h3_stream *s, const char *status3)
{
	nghttp3_nv nv = {
		(uint8_t *)":status", (uint8_t *)status3, 7, strlen(status3),
		NGHTTP3_NV_FLAG_NONE
	};
	const nghttp3_data_reader dr = { h3_read_data };
	s->be.resp_complete = true;
	s->be.body_len = s->be.body_off = 0;
	nghttp3_conn_submit_response(s->conn->h3, s->id, &nv, 1, &dr);
	s->resp_headers_sent = true;
}

// Fail a stream at the gateway: tear down its backend socket and either submit a
// status-only response (if nothing has been sent yet) or reset the QUIC stream
// (if the response head is already on the wire).
static void h3_gateway_error(struct h3_stream *s, const char *status3)
{
	h3_be_close(s);
	s->error = true;
	if(s->resp_headers_sent)
		h3_reset_stream(s);
	else
		h3_submit_status(s, status3);
}

// 405 for a DoH request with an unsupported method: like h3_gateway_error but
// carries the mandatory Allow header (RFC 9110 15.5.6).
static void h3_method_not_allowed(struct h3_stream *s)
{
	h3_be_close(s);
	s->error = true;
	if(s->resp_headers_sent)
	{ h3_reset_stream(s); return; }
	const nghttp3_nv nva[] = {
		{ (uint8_t *)":status", (uint8_t *)"405", 7, 3, NGHTTP3_NV_FLAG_NONE },
		{ (uint8_t *)"allow", (uint8_t *)"GET, POST", 5, 9, NGHTTP3_NV_FLAG_NONE },
	};
	const nghttp3_data_reader dr = { h3_read_data };
	s->be.resp_complete = true;
	s->be.body_len = s->be.body_off = 0;
	nghttp3_conn_submit_response(s->conn->h3, s->id, nva, 2, &dr);
	s->resp_headers_sent = true;
}

// Submit the synthesized DoH 200 with the answer as the response body (loop
// thread). The answer flows out through the same be.body_buf -> h3_read_data path
// a proxied response uses.
static void h3_doh_respond(struct h3_stream *s, const uint8_t *answer, ssize_t alen)
{
	if(be_body_push(&s->be, (const char *)answer, (size_t)alen) != 0)
	{ h3_gateway_error(s, "500"); return; }
	s->be.resp_complete = true;
	char clen[32], cc[48];
	snprintf(clen, sizeof(clen), "%zd", alen);
	snprintf(cc, sizeof(cc), "private, max-age=%u",
	         (unsigned)doh_answer_min_ttl(answer, (size_t)alen));
	const nghttp3_nv nva[] = {
		{ (uint8_t *)":status", (uint8_t *)"200", 7, 3, NGHTTP3_NV_FLAG_NONE },
		{ (uint8_t *)"content-type", (uint8_t *)"application/dns-message", 12, 23, NGHTTP3_NV_FLAG_NONE },
		{ (uint8_t *)"content-length", (uint8_t *)clen, 14, strlen(clen), NGHTTP3_NV_FLAG_NONE },
		{ (uint8_t *)"cache-control", (uint8_t *)cc, 13, strlen(cc), NGHTTP3_NV_FLAG_NONE },
		{ (uint8_t *)"x-content-type-options", (uint8_t *)"nosniff", 22, 7, NGHTTP3_NV_FLAG_NONE },
	};
	const nghttp3_data_reader dr = { h3_read_data };
	nghttp3_conn_submit_response(s->conn->h3, s->id, nva, sizeof(nva) / sizeof(nva[0]), &dr);
	s->resp_headers_sent = true;
}

// Hand the stream's framed query to a worker for the blocking TCP exchange. The
// job takes over the stream's place in the count of queries in flight.
static void h3_doh_queue(struct h3_stream *s)
{
	const size_t flen = s->be.req_out_len;
	struct h3_job *job = calloc(1, sizeof(*job) + flen);
	if(job == NULL)
	{ h3_gateway_error(s, "500"); return; }
	job->conn_gen = s->conn->gen;
	memcpy(job->ipkey, s->conn->ipkey, sizeof(job->ipkey));
	job->slot = s->doh_slot;
	s->doh_slot = NULL;
	job->stream_id = s->id;
	job->padded = s->doh_padded;
	memcpy(job->id, s->doh_id, sizeof(job->id));
	memcpy(job->framed, s->be.req_out, flen);
	job->flen = flen;

	s->resolving = true;
	s->job = job;
	s->conn->inflight++;
	pthread_mutex_lock(&h3_jobs_mtx);
	if(h3_jobs_pending_tail != NULL)
		h3_jobs_pending_tail->next = job;
	else
		h3_jobs_pending = job;
	h3_jobs_pending_tail = job;
	pthread_cond_signal(&h3_jobs_cv);
	pthread_mutex_unlock(&h3_jobs_mtx);
}

// One scratch buffer for the loop thread, a stream keeps its own query
static uint8_t *h3_doh_buf(void)
{
	static _Thread_local uint8_t *bufs = NULL;
	return dotdoh_thread_buf(&bufs, 2 * DNS_MSG_MAX + 2);
}

// Validate a native DoH request (loop thread), extract the query, and send it to
// dnsmasq over UDP. The loop polls for the answer, see h3_doh_step(). GET is
// dispatched at header time, POST once the body is complete. Errors answer
// synchronously.
static void h3_doh_dispatch(struct h3_stream *s)
{
	uint8_t *query = h3_doh_buf();
	if(query == NULL)
	{ h3_gateway_error(s, "500"); return; }
	size_t qlen = 0;

	if(strcmp(s->method, "POST") == 0)
	{
		const size_t blen = s->be.req_out_len - s->be.req_out_off;
		const int st = doh_post_check(s->ctype_count > 0 ? s->ctype : NULL,
		                              s->ctype_count, (long long)blen);
		if(st != 0)
		{ h3_gateway_error(s, doh_status3(st)); return; }
		memcpy(query, s->be.req_out + s->be.req_out_off, blen);
		qlen = blen;
	}
	else if(strcmp(s->method, "GET") == 0)
	{
		char b64[DOH_GET_B64_MAX];
		const char *qs = strchr(s->be.path, '?');
		const int vlen = qs != NULL ? query_param(qs + 1, "dns", b64, sizeof(b64)) : -1;
		if(vlen <= 0)
		{ h3_gateway_error(s, "400"); return; }
		const ssize_t dlen = base64url_decode(b64, (size_t)vlen, query, DNS_MSG_MAX);
		if(dlen <= 0)
		{ h3_gateway_error(s, "400"); return; }
		qlen = (size_t)dlen;
	}
	else
	{ h3_method_not_allowed(s); return; }

	char client[INET6_ADDRSTRLEN] = "";
	if(s->conn->have_client_addr)
		sockaddr_numeric(&s->conn->client_addr, client, sizeof(client));
	// Without a real client address we cannot attribute or authorize the query;
	// refuse rather than resolve it unattributed (or as loopback).
	if(client[0] == '\0' || !dotdoh_source_allowed(client))
	{ h3_gateway_error(s, "403"); return; }

	uint8_t *framed = query + DNS_MSG_MAX;
	const char *dest = s->conn->dest[0] != '\0' ? s->conn->dest : NULL;
	const ssize_t flen = dotdoh_prepare_query(query, qlen, client, dest, framed, DNS_MSG_MAX + 2);
	if(flen < 0)
	{ h3_gateway_error(s, flen == DOTDOH_MALFORMED ? "400" : "500"); return; }
	const size_t mlen = (size_t)flen - 2;
	if(mlen > FTL_dnsmasq_query_max())
	{ h3_gateway_error(s, "500"); return; }

	s->doh_slot = h3_jobs_n < H3_DOH_MAX_JOBS ? ip_job_start(s->conn->ipkey) : NULL;
	if(s->doh_slot == NULL)
	{ h3_gateway_error(s, "503"); return; }
	h3_jobs_n++;

	s->be.req_out_len = s->be.req_out_off = 0;
	if(be_req_push(&s->be, (const char *)framed, (size_t)flen) != 0)
	{ h3_gateway_error(s, "500"); return; }
	uint8_t *msg = (uint8_t *)s->be.req_out + 2;
	memcpy(s->doh_id, msg, sizeof(s->doh_id));
	s->doh_padded = edns_has_padding_option(query, qlen);

	// A cache miss must not hold up any other query, so only send it here
	if(mlen <= FTL_dnsmasq_udp_query_max() && (s->be_fd = dotdoh_udp_take()) >= 0)
	{
		if(dotdoh_udp_send(s->be_fd, msg, mlen, s->doh_id))
		{
			const int64_t now = dotdoh_msec();
			s->doh_resend = now + LOOPBACK_UDP_RESEND_MS;
			s->doh_deadline = now + LOOPBACK_IO_TIMEOUT_S * 1000;
			return;
		}
		dotdoh_fd_close(s->be_fd);
		s->be_fd = -1;
	}
	h3_doh_queue(s);
}

// Go on with a DoH query sent over UDP: take its answer if there are events, else
// send it once more or give up when it is time.
static void h3_doh_step(struct h3_stream *s, short events)
{
	// The client reset the stream or stopped reading it
	if(SSL_get_stream_write_state(s->ssl) != SSL_STREAM_STATE_OK)
	{
		h3_be_close(s);
		h3_reset_stream(s);
		return;
	}
	uint8_t *msg = (uint8_t *)s->be.req_out + 2;
	const size_t mlen = s->be.req_out_len - 2;
	uint8_t *answer = h3_doh_buf();
	if(answer == NULL)
	{ h3_gateway_error(s, "500"); return; }
	ssize_t alen = DOTDOH_UDP_PENDING;
	if(events)
		alen = dotdoh_udp_recv(s->be_fd, msg, mlen, s->doh_id, answer, DNS_MSG_MAX);
	if(alen == DOTDOH_UDP_PENDING)
	{
		const int64_t now = dotdoh_msec();
		if(now >= s->doh_deadline)
		{ h3_gateway_error(s, "500"); return; }
		if(s->doh_resend && now >= s->doh_resend)
		{
			dotdoh_udp_send(s->be_fd, msg, mlen, NULL);
			s->doh_resend = 0;
		}
		return;
	}

	if(alen >= 0)
		dotdoh_udp_give(s->be_fd);
	else
		dotdoh_fd_close(s->be_fd);
	s->be_fd = -1;

	// A truncated answer or a UDP read error needs the TCP handoff
	if(alen <= 0)
	{ h3_doh_queue(s); return; }

	h3_doh_release(s);
	if(s->doh_padded)
		alen = (ssize_t)edns_pad_response(answer, (size_t)alen, DNS_MSG_MAX);
	h3_doh_respond(s, answer, alen);
}

// Once the request headers are complete, decide the request body framing, open
// the non-blocking backend connection, and queue the PROXY header and HTTP/1.1
// request head. Mirrors h2_start_backend().
static void h3_start_backend(struct h3_stream *s, bool has_body)
{
	s->be_started = true;

	// A pseudo-header that did not fit its buffer would forward a truncated
	// request target; reject cleanly instead of serving the wrong resource.
	if(s->oversize)
	{
		h3_gateway_error(s, "414");
		return;
	}

	// Serve DoH natively; never open a backend.
	// Long messages need the wakeup fd and worker pool; if they failed to start,
	// answer 503 rather than proxying /dns-query to CivetWeb, which no longer owns
	// that path and would return a misleading 426.
	if(dotdoh_doh_enabled() && path_is_doh(s->be.path))
	{
		if(h3_wake_fd < 0 || h3_workers_n == 0)
		{ h3_gateway_error(s, "503"); return; }
		s->is_doh = true;
		if(!has_body)          // GET: request already complete
			h3_doh_dispatch(s);
		return;                // POST: body accrues in h3_cb_recv_data, dispatched at end_stream
	}

	if(s->be.hdr_oversize)
	{
		h3_gateway_error(s, "431");
		return;
	}

	if(!has_body)
		s->be.req_mode = REQ_NONE;
	else if(s->content_length_seen)
		s->be.req_mode = REQ_RAW;      // length known: forward the body verbatim
	else
		s->be.req_mode = REQ_CHUNKED;  // unknown length: chunk it to the backend

	bool connected = false;
	s->be_fd = connect_backend_nb(&connected);
	if(s->be_fd < 0)
	{
		h3_gateway_error(s, "502");
		return;
	}
	s->be_connecting = !connected;

	// Announce the real client to the backend (PROXY v2) using the address we
	// captured at accept time, mirroring the TCP and HTTP/2 paths.
	if(s->conn->have_client_addr)
	{
		unsigned char ph[H3_PROXY_MAX];
		size_t phlen = 0;
		if(build_proxy_v2_sa(&s->conn->client_addr, &s->conn->server_addr,
		                     ph, &phlen) != 0 ||
		   be_req_push(&s->be, (const char *)ph, phlen) != 0)
		{
			h3_gateway_error(s, "502");
			return;
		}
	}

	if(be_push_request_head(&s->be, s->method, s->authority) != 0)
	{
		h3_gateway_error(s, "500");
		return;
	}
	s->be.req_started = true;
}

// Parse the HTTP/1.1 response header block hdr[0..hdrlen) (the bytes before the
// terminating CRLFCRLF), determine the body framing, and submit the HTTP/3
// response headers with a streaming data reader. nghttp3 copies the header list,
// so the in-place-parsed hdr buffer can be freed afterwards. Returns 0 or -1.
static int h3_parse_and_submit(struct h3_stream *s, char *hdr, size_t hdrlen)
{
	hdr[hdrlen] = '\0';

	char status3[4] = "502";
	const char *sp = memchr(hdr, ' ', hdrlen);
	if(sp != NULL && sp[1] && sp[2] && sp[3])
	{
		status3[0] = sp[1]; status3[1] = sp[2]; status3[2] = sp[3]; status3[3] = '\0';
	}

	nghttp3_nv nva[H3_MAX_HDRS];
	size_t nvlen = 0;
	nva[nvlen].name = (uint8_t *)":status"; nva[nvlen].namelen = 7;
	nva[nvlen].value = (uint8_t *)status3;  nva[nvlen].valuelen = 3;
	nva[nvlen].flags = NGHTTP3_NV_FLAG_NONE; nvlen++;

	bool chunked = false, have_clen = false;
	size_t clen = 0;
	char *line = strstr(hdr, "\r\n"); // skip the status line
	if(line != NULL)
	{
		line += 2;
		while(*line != '\0' && nvlen < H3_MAX_HDRS)
		{
			char *eol = strstr(line, "\r\n");
			if(eol != NULL)
				*eol = '\0';
			char *colon = strchr(line, ':');
			if(colon != NULL)
			{
				*colon = '\0';
				char *val = colon + 1;
				while(*val == ' ') val++;
				const size_t nlen = strlen(line);
				if(nlen == 17 && strncasecmp(line, "transfer-encoding", 17) == 0)
				{
					if(strcasestr(val, "chunked") != NULL)
						chunked = true; // decoded here, not forwarded
				}
				else if(nlen == 14 && strncasecmp(line, "content-length", 14) == 0)
				{
					have_clen = true;
					clen = (size_t)strtoull(val, NULL, 10);
					// Content-Length is not forwarded: HTTP/3 frames the body by
					// stream FIN, and the terminator may de-chunk, changing the
					// length. nghttp3 rejects a content-length that does not match
					// what it observes, so leave it out.
				}
				else if(nlen > 0 && !hbh_skip_header(line, nlen))
				{
					// QPACK requires lowercase field names.
					for(char *ch = line; *ch != '\0'; ch++)
						*ch = (char)tolower((unsigned char)*ch);
					nva[nvlen].name = (uint8_t *)line; nva[nvlen].namelen = nlen;
					nva[nvlen].value = (uint8_t *)val; nva[nvlen].valuelen = strlen(val);
					nva[nvlen].flags = NGHTTP3_NV_FLAG_NONE; nvlen++;
				}
			}
			if(eol == NULL)
				break;
			line = eol + 2;
		}
	}

	// Determine the response body framing. HEAD requests and 1xx/204/304
	// responses carry no body regardless of any length header.
	bool no_body = false;
	if(strcasecmp(s->method, "HEAD") == 0)
		no_body = true;
	else if(status3[0] == '1' || strcmp(status3, "204") == 0 || strcmp(status3, "304") == 0)
		no_body = true;

	if(no_body)
		s->be.body_mode = BODY_NONE;
	else if(chunked)
	{
		s->be.body_mode = BODY_CHUNKED;
		s->be.chunk_state = CH_SIZE;
	}
	else if(have_clen)
	{
		s->be.body_mode = BODY_LENGTH;
		s->be.body_remaining = clen;
	}
	else
		s->be.body_mode = BODY_CLOSE; // length delimited by the backend closing

	s->be.resp_headers_parsed = true;

	const bool empty = (s->be.body_mode == BODY_NONE) ||
	                   (s->be.body_mode == BODY_LENGTH && s->be.body_remaining == 0);
	const nghttp3_data_reader dr = { h3_read_data };
	const int rv = nghttp3_conn_submit_response(s->conn->h3, s->id, nva, nvlen, &dr);
	s->resp_headers_sent = true;
	if(empty)
		s->be.resp_complete = true;
	return (rv == 0) ? 0 : -1;
}

// Feed raw bytes read from the backend socket: accumulate and parse the response
// header block first, then decode the body incrementally. Returns 0 or -1.
static int h3_feed(struct h3_stream *s, const char *data, size_t n)
{
	if(s->be.resp_headers_parsed)
		return be_feed_body(&s->be, data, n);

	if(buf_append(&s->be.resp_hdr, &s->be.resp_hdr_len, &s->be.resp_hdr_cap, data, n) != 0)
		return -1;
	char *end = memmem(s->be.resp_hdr, s->be.resp_hdr_len, "\r\n\r\n", 4);
	if(end == NULL)
		return (s->be.resp_hdr_len > H3_RESP_HDR_MAX) ? -1 : 0; // need more headers

	const size_t hdrlen = (size_t)(end - s->be.resp_hdr);
	const size_t consumed = hdrlen + 4;
	if(h3_parse_and_submit(s, s->be.resp_hdr, hdrlen) != 0)
		return -1;
	// Any bytes past the header terminator are the start of the body. Copy them
	// out (be_body_push copies) before freeing the header buffer.
	const size_t leftover = s->be.resp_hdr_len - consumed;
	if(leftover > 0 && be_feed_body(&s->be, s->be.resp_hdr + consumed, leftover) != 0)
		return -1;
	free(s->be.resp_hdr);
	s->be.resp_hdr = NULL;
	s->be.resp_hdr_len = s->be.resp_hdr_cap = 0;
	return 0;
}

// Backend socket became writable: finish a pending non-blocking connect() and
// flush as much of the queued request as the socket accepts.
static void h3_be_writable(struct h3_stream *s)
{
	if(s->be_fd < 0)
		return;
	if(s->be_connecting)
	{
		int err = 0;
		socklen_t el = sizeof(err);
		if(getsockopt(s->be_fd, SOL_SOCKET, SO_ERROR, &err, &el) != 0 || err != 0)
		{
			h3_gateway_error(s, "502");
			return;
		}
		s->be_connecting = false;
	}
	while(s->be.req_out_off < s->be.req_out_len)
	{
		const ssize_t w = write(s->be_fd, s->be.req_out + s->be.req_out_off,
		                        s->be.req_out_len - s->be.req_out_off);
		if(w > 0)
			s->be.req_out_off += (size_t)w;
		else if(w < 0 && errno == EINTR)
			continue;
		else if(w < 0 && WOULDBLOCK(errno))
			break;
		else
		{
			h3_gateway_error(s, "502");
			return;
		}
	}
	if(s->be.req_out_off == s->be.req_out_len)
		s->be.req_out_off = s->be.req_out_len = 0;
}

// Response bytes OpenSSL keeps for the stream as the client has not acknowledged
// them yet. It may keep megabytes of them.
static size_t h3_stream_unacked(const struct h3_stream *s)
{
	uint64_t used = 0;
	if(!s->resp_headers_sent || SSL_get_stream_write_buf_used(s->ssl, &used) != 1)
		return 0;
	return (size_t)used;
}

// Decoded response body of the stream the client does not have yet.
static size_t h3_stream_buffered(const struct h3_stream *s)
{
	return s->be.body_len - s->be.body_off + h3_stream_unacked(s);
}

// The same for all of a connection's streams.
static size_t h3_conn_buffered(const struct h3_conn *c)
{
	size_t total = 0;
	for(const struct h3_stream *s = c->streams; s != NULL; s = s->next)
		total += h3_stream_buffered(s);
	return total;
}

// Backend socket became readable: pull response bytes, feed the parser/decoder,
// and resume the stream's data reader if it was parked. Stops early at the body
// high-water mark to apply backpressure toward the client.
static void h3_be_readable(struct h3_stream *s)
{
	if(s->be_fd < 0)
		return;
	char tmp[16384];
	for(;;)
	{
		const ssize_t r = read(s->be_fd, tmp, sizeof(tmp));
		if(r > 0)
		{
			if(h3_feed(s, tmp, (size_t)r) != 0)
			{
				h3_gateway_error(s, "502");
				return;
			}
			if(s->be.resp_complete)
				break;
			if(h3_stream_buffered(s) >= H3_BODY_HIGH_WATER ||
			   h3_conn_buffered(s->conn) >= H3_CONN_BODY_CAP)
				break; // backpressure: let the client drain first
			continue;
		}
		if(r == 0)
		{
			// Backend closed. For close-delimited bodies this is the normal end;
			// for a length/chunked-framed body that has not reached its end it is
			// a truncation, which we signal to the client with RESET_STREAM rather
			// than delivering a silently short body as if complete.
			if(!s->be.resp_headers_parsed || be_body_truncated(&s->be))
			{
				h3_gateway_error(s, "502");
				return;
			}
			s->be.resp_complete = true;
			h3_be_close(s);
			break;
		}
		if(errno == EINTR)
			continue;
		if(WOULDBLOCK(errno))
			break;
		// Fatal read error: never a legitimate end of a framed body.
		if(!s->be.resp_headers_parsed || be_body_truncated(&s->be))
		{
			h3_gateway_error(s, "502");
			return;
		}
		s->be.resp_complete = true;
		h3_be_close(s);
		break;
	}

	// The response is fully decoded; the backend socket is no longer needed.
	if(s->be.resp_complete && s->be_fd >= 0)
		h3_be_close(s);
	// Wake a parked data reader now that there is progress (more body or EOF).
	if(s->resp_deferred && ((s->be.body_len - s->be.body_off) > 0 || s->be.resp_complete))
	{
		s->resp_deferred = false;
		nghttp3_conn_resume_stream(s->conn->h3, s->id);
	}
}

// --- nghttp3 server callbacks ---------------------------------------------

static int h3_cb_recv_header(nghttp3_conn *h3, int64_t stream_id, int32_t token,
                             nghttp3_rcbuf *name, nghttp3_rcbuf *value,
                             uint8_t flags, void *conn_user_data,
                             void *stream_user_data)
{
	(void)h3; (void)token; (void)flags; (void)stream_user_data;
	struct h3_conn *c = (struct h3_conn *)conn_user_data;
	struct h3_stream *s = h3_find_stream(c, stream_id);
	if(s == NULL)
		return 0;
	const nghttp3_vec nv = nghttp3_rcbuf_get_buf(name);
	const nghttp3_vec vv = nghttp3_rcbuf_get_buf(value);
	const char *n = (const char *)nv.base;
	const char *v = (const char *)vv.base;
	const size_t nl = nv.len, vl = vv.len;

	if(nl > 0 && n[0] == ':')
	{
		if(nl == 7 && memcmp(n, ":method", 7) == 0)
			copy_pseudo_header(s->method, sizeof(s->method), v, vl, &s->oversize);
		else if(nl == 5 && memcmp(n, ":path", 5) == 0)
			be_set_path(&s->be, v, vl, &s->oversize);
		else if(nl == 10 && memcmp(n, ":authority", 10) == 0)
			copy_pseudo_header(s->authority, sizeof(s->authority), v, vl, &s->oversize);
		// :scheme is always https at the terminator and is not forwarded
		return 0;
	}

	if(hbh_skip_header(n, nl))
		return 0;

	if(be_add_header(&s->be, n, nl, v, vl) &&
	   nl == 14 && strncasecmp(n, "content-length", 14) == 0)
		s->content_length_seen = true;
	// Capture Content-Type for the native DoH POST check (DoH does not forward it).
	if(nl == 12 && strncasecmp(n, "content-type", 12) == 0)
	{
		const size_t ctl = vl < sizeof(s->ctype) - 1 ? vl : sizeof(s->ctype) - 1;
		memcpy(s->ctype, v, ctl); s->ctype[ctl] = '\0';
		s->ctype_count++;
	}
	return 0;
}

// The HTTP field section has ended: all request headers are in, so open the
// backend and queue the request head. |fin| is nonzero if the request has no
// body (the stream ends with the header section).
static int h3_cb_end_headers(nghttp3_conn *h3, int64_t stream_id, int fin,
                             void *conn_user_data, void *stream_user_data)
{
	(void)h3; (void)stream_user_data;
	struct h3_conn *c = (struct h3_conn *)conn_user_data;
	struct h3_stream *s = h3_find_stream(c, stream_id);
	if(s != NULL && !s->uni_local && !s->be_started && !s->error)
		h3_start_backend(s, fin == 0);
	return 0;
}

static int h3_cb_recv_data(nghttp3_conn *h3, int64_t stream_id,
                           const uint8_t *data, size_t datalen,
                           void *conn_user_data, void *stream_user_data)
{
	(void)h3; (void)stream_user_data;
	struct h3_conn *c = (struct h3_conn *)conn_user_data;
	struct h3_stream *s = h3_find_stream(c, stream_id);
	if(s == NULL)
		return 0;
	// Native DoH: accumulate the POST body (bounded to a DNS message) for the
	// off-loaded resolve. OpenSSL manages QUIC flow control on SSL_read.
	if(s->is_doh)
	{
		if(!s->error && datalen > 0)
		{
			if(s->be.req_out_len - s->be.req_out_off + datalen > DNS_MSG_MAX)
				h3_gateway_error(s, "413");
			else if(be_req_push(&s->be, (const char *)data, datalen) != 0)
				return NGHTTP3_ERR_CALLBACK_FAILURE;
		}
		return 0;
	}
	// The backend is gone (gateway error) or never opened: discard the body.
	// OpenSSL manages QUIC flow control as we SSL_read the stream, so there is no
	// separate credit to return here.
	if(s->error || s->be_fd < 0)
		return 0;
	// Stream the request body to the backend, framing it as the negotiated mode.
	if(s->be.req_mode == REQ_CHUNKED)
	{
		if(datalen > 0)
		{
			char hdr[32];
			const int hn = snprintf(hdr, sizeof(hdr), "%zx\r\n", datalen);
			if(hn < 0 || be_req_push(&s->be, hdr, (size_t)hn) != 0 ||
			   be_req_push(&s->be, (const char *)data, datalen) != 0 ||
			   be_req_push(&s->be, "\r\n", 2) != 0)
				return NGHTTP3_ERR_CALLBACK_FAILURE;
		}
	}
	else if(datalen > 0)
	{
		if(be_req_push(&s->be, (const char *)data, datalen) != 0)
			return NGHTTP3_ERR_CALLBACK_FAILURE;
	}
	return 0;
}

static int h3_cb_end_stream(nghttp3_conn *h3, int64_t stream_id,
                            void *conn_user_data, void *stream_user_data)
{
	(void)h3; (void)stream_user_data;
	struct h3_conn *c = (struct h3_conn *)conn_user_data;
	struct h3_stream *s = h3_find_stream(c, stream_id);
	if(s == NULL)
		return 0;
	if(!s->error && s->is_doh)
	{
		if(!s->resp_headers_sent && !s->resolving && s->be_fd < 0)  // POST body complete
			h3_doh_dispatch(s);
	}
	// End of the request body: finish a chunked request with the terminator.
	else if(!s->error && s->be.req_mode == REQ_CHUNKED && s->be_fd >= 0)
		be_req_push(&s->be, "0\r\n\r\n", 5);
	return 0;
}

static int h3_cb_stream_close(nghttp3_conn *h3, int64_t stream_id,
                              uint64_t app_error_code, void *conn_user_data,
                              void *stream_user_data)
{
	(void)h3; (void)app_error_code; (void)stream_user_data;
	struct h3_conn *c = (struct h3_conn *)conn_user_data;
	struct h3_stream *s = h3_find_stream(c, stream_id);
	if(s != NULL)
	{
		// A DoH resolve is still in flight: defer freeing the bridge buffers (the
		// completion in h3_drain_resolved does it), or we would free body_buf out
		// from under the answer the worker is about to hand back.
		if(s->resolving)
		{
			s->close_pending = true;
			return 0;
		}
		// nghttp3 is done with the stream: release the HTTP buffers and the
		// backend socket. The node and its QUIC stream object are reclaimed by
		// h3_conn_reap_streams() once the send part is concluded/reset.
		h3_be_close(s);
		be_free(&s->be);
		s->be.req_out_len = s->be.req_out_off = s->be.req_out_cap = 0;
		s->be.resp_hdr_len = s->be.resp_hdr_cap = 0;
		s->be.body_len = s->be.body_off = s->be.body_cap = 0;
	}
	return 0;
}

// The client gave up on a request before it was complete. No response would ever
// end the stream, so end it here. One that is already under way still ends it
static void h3_request_aborted(struct h3_stream *s)
{
	if(SSL_get_stream_type(s->ssl) == SSL_STREAM_TYPE_BIDI &&
	   !s->resp_headers_sent && !s->resolving)
		h3_reset_stream(s);
}

// Read all currently available bytes from a stream and feed them to nghttp3.
// Returns 0 normally, an nghttp3 error if the connection must be torn down.
static int h3_stream_pump_read(struct h3_stream *s)
{
	uint8_t buf[16384];
	for(;;)
	{
		size_t nread = 0;
		const int r = SSL_read_ex(s->ssl, buf, sizeof(buf), &nread);
		if(r == 1 && nread > 0)
		{
			const nghttp3_ssize rc = nghttp3_conn_read_stream2(s->conn->h3, s->id, buf,
			                                                   nread, 0, h3_now());
			if(rc < 0)
				return (int)rc;
			continue;
		}
		const int err = SSL_get_error(s->ssl, r);
		if(err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE)
			return 0;
		if(err == SSL_ERROR_ZERO_RETURN)
		{
			// Clean end of the receiving side. Feed FIN to nghttp3 only for a
			// graceful finish.
			s->read_done = true;
			if(SSL_get_stream_read_state(s->ssl) != SSL_STREAM_STATE_FINISHED)
			{
				h3_request_aborted(s);
				return 0;
			}
			const nghttp3_ssize rc = nghttp3_conn_read_stream2(s->conn->h3, s->id, NULL,
			                                                   0, 1, h3_now());
			return rc < 0 ? (int)rc : 0;
		}
		// Reset or connection-level error: stop reading this stream.
		s->read_done = true;
		h3_request_aborted(s);
		return 0;
	}
}

// Drain nghttp3's pending stream writes to the QUIC streams. Returns 0 or an
// nghttp3 error.
static int h3_conn_pump_write(struct h3_conn *c)
{
	for(struct h3_stream *s = c->streams; s != NULL; s = s->next)
	{
		if(!s->write_blocked)
			continue;
		s->write_blocked = false;
		nghttp3_conn_unblock_stream(c->h3, s->id);
	}

	for(;;)
	{
		nghttp3_vec vec[16];
		int64_t sid = -1;
		int fin = 0;
		const nghttp3_ssize n = nghttp3_conn_writev_stream(c->h3, &sid, &fin,
		                                                   vec, 16);
		if(n < 0)
			return (int)n;
		if(n == 0 && sid == -1)
			break; // nothing more to write right now

		struct h3_stream *s = h3_find_stream(c, sid);
		if(s == NULL)
		{
			// Unknown stream: acknowledge zero progress and stop for now.
			nghttp3_conn_add_write_offset(c->h3, sid, 0);
			break;
		}

		size_t total = 0;
		bool blocked = false, stopped = false;
		for(nghttp3_ssize i = 0; i < n && !blocked && !stopped; i++)
		{
			size_t off = 0;
			while(off < vec[i].len)
			{
				size_t written = 0;
				ERR_clear_error();
				const int r = SSL_write_ex(s->ssl, vec[i].base + off,
				                           vec[i].len - off, &written);
				if(r == 1)
				{
					off += written;
					total += written;
				}
				else
				{
					// Send buffer full or handshake not finished: retry later.
					// Any other error is final, e.g., the client does not
					// want the rest
					const int err = SSL_get_error(s->ssl, r);
					blocked = err == SSL_ERROR_WANT_WRITE || err == SSL_ERROR_WANT_READ;
					stopped = !blocked;
					break;
				}
			}
		}

		if(stopped)
		{
			// The connection cannot go on without its control streams
			if(s->uni_local)
				return NGHTTP3_ERR_H3_CLOSED_CRITICAL_STREAM;
			h3_reset_stream(s);
			continue;
		}

		int rc = nghttp3_conn_add_write_offset(c->h3, sid, total);
		// OpenSSL owns retransmission once bytes are accepted, so nghttp3 may
		// release its copy immediately.
		if(rc == 0 && total > 0)
			rc = nghttp3_conn_add_ack_offset(c->h3, sid, total);
		if(rc != 0)
			return rc;

		if(fin && !blocked)
		{
			SSL_stream_conclude(s->ssl, 0); // send FIN once all data is flushed
			s->send_concluded = true;
		}
		// Go on with the other streams
		if(blocked)
		{
			nghttp3_conn_block_stream(c->h3, sid);
			s->write_blocked = true;
		}
	}
	return 0;
}

// Accept any newly arrived streams on a connection into the stream list, but no
// more requests than H3_MAX_STREAMS at a time.
static void h3_accept_streams(struct h3_conn *c)
{
	for(;;)
	{
		const uint64_t type = c->nrequests < H3_MAX_STREAMS ? 0 : SSL_ACCEPT_STREAM_UNI;
		SSL *st = SSL_accept_stream(c->ssl, SSL_ACCEPT_STREAM_NO_BLOCK | type);
		if(st == NULL)
			break;
		const bool bidi = SSL_get_stream_type(st) == SSL_STREAM_TYPE_BIDI;
		if(bidi)
			c->requests++;
		else if(c->nuni++ >= H3_MAX_UNI_STREAMS)
		{
			c->close_code = NGHTTP3_H3_EXCESSIVE_LOAD;
			c->dead = true;
		}
		if(c->dead || h3_stream_new(c, st, false) == NULL)
		{
			SSL_free(st);
			return;
		}
		if(bidi)
			c->nrequests++;
	}
	c->waiting = SSL_get_accept_stream_queue_len(c->ssl);

	// A PRIORITY_UPDATE may arrive before its request (RFC 9218, section 7.2),
	// nghttp3 accepts it only for streams the client is allowed to open. It does
	// not allow this number to decrease
	uint64_t avail = 0;
	if(SSL_get_quic_stream_bidi_remote_avail(c->ssl, &avail) == 1 &&
	   c->requests + c->waiting + avail > c->max_requests)
	{
		c->max_requests = c->requests + c->waiting + avail;
		nghttp3_conn_set_max_client_streams_bidi(c->h3, c->max_requests);
	}
}

static const nghttp3_callbacks h3_callbacks = {
	.stream_close = h3_cb_stream_close,
	.recv_data    = h3_cb_recv_data,
	.recv_header  = h3_cb_recv_header,
	.end_headers  = h3_cb_end_headers,
	.end_stream   = h3_cb_end_stream,
};

// Set up nghttp3 for a freshly accepted QUIC connection; h3_conn_open_streams()
// adds the control and QPACK streams. Returns the connection state or NULL on
// failure.
static struct h3_conn *h3_conn_new(SSL *cssl, unsigned listener)
{
	struct h3_conn *c = calloc(1, sizeof(*c));
	if(c == NULL)
		return NULL;
	c->ssl = cssl;
	c->listener = listener;
	c->gen = ++h3_gen_ctr; // loop thread only; stable id for off-loop job lookup
	c->close_code = NGHTTP3_H3_NO_ERROR;
	c->last_request = mono_ms();

	// Capture the real client address so each backend request can announce it
	// via PROXY v2, mirroring the TCP and HTTP/2 paths. OpenSSL hands us the
	// peer as a BIO_ADDR (network byte order for the raw port); convert it to a
	// sockaddr and remember the local UDP address as the PROXY destination.
	BIO_ADDR *ba = BIO_ADDR_new();
	if(ba != NULL && SSL_get_peer_addr(cssl, ba) == 1)
	{
		const int fam = BIO_ADDR_family(ba);
		if(fam == AF_INET)
		{
			struct sockaddr_in *sin = (struct sockaddr_in *)&c->client_addr;
			size_t al = sizeof(sin->sin_addr);
			sin->sin_family = AF_INET;
			if(BIO_ADDR_rawaddress(ba, &sin->sin_addr, &al) == 1)
			{
				sin->sin_port = BIO_ADDR_rawport(ba);
				c->have_client_addr = true;
			}
		}
		else if(fam == AF_INET6)
		{
			struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&c->client_addr;
			size_t al = sizeof(sin6->sin6_addr);
			sin6->sin6_family = AF_INET6;
			if(BIO_ADDR_rawaddress(ba, &sin6->sin6_addr, &al) == 1)
			{
				sin6->sin6_port = BIO_ADDR_rawport(ba);
				c->have_client_addr = true;
			}
		}
	}
	BIO_ADDR_free(ba);
	if(c->have_client_addr)
	{
		socklen_t dl = sizeof(c->server_addr);
		if(getsockname(quic_fds[listener], (struct sockaddr *)&c->server_addr, &dl) != 0)
			c->server_addr.ss_family = AF_UNSPEC;
		// A wildcard socket does not tell which address the client uses
		sockaddr_numeric(&c->server_addr, c->dest, sizeof(c->dest));
		if(c->dest[0] == '\0')
		{
			char client[INET6_ADDRSTRLEN];
			sockaddr_numeric(&c->client_addr, client, sizeof(client));
			dotdoh_local_ip(client, c->dest, sizeof(c->dest));
		}
	}

	SSL_set_blocking_mode(cssl, 0);
	// Inherited by the streams: reads and writes do not tick the QUIC engine,
	// only the SSL_handle_events() calls in quic_accept_loop() do
	SSL_set_event_handling_mode(cssl, SSL_VALUE_EVENT_HANDLING_MODE_EXPLICIT);
	// We accept and drive streams by hand; do not auto-create a default stream.
	SSL_set_default_stream_mode(cssl, SSL_DEFAULT_STREAM_MODE_NONE);
	SSL_set_incoming_stream_policy(cssl, SSL_INCOMING_STREAM_POLICY_ACCEPT, 0);

	nghttp3_settings settings;
	nghttp3_settings_default(&settings);
	if(nghttp3_conn_server_new(&c->h3, &h3_callbacks, &settings, NULL, c) != 0)
	{
		free(c);
		return NULL;
	}
	return c;
}

// Whether the client's transport parameters allow the control and QPACK streams
// (RFC 9114 Sec. 6.2 requires three): 1 if so, -1 if the handshake completed
// without them, 0 while they may still be missing. They come at the end of the
// ClientHello, while OpenSSL hands out the connection after its first packet.
static int h3_streams_allowed(SSL *ssl)
{
	uint64_t avail = 0;
	if(SSL_get_quic_stream_uni_local_avail(ssl, &avail) == 1 && avail >= 3)
		return 1;
	return SSL_is_init_finished(ssl) ? -1 : 0;
}

// Open and bind the control and QPACK streams. Returns 1 when done, 0 to retry
// later and -1 on failure.
static int h3_conn_open_streams(struct h3_conn *c)
{
	const int allowed = h3_streams_allowed(c->ssl);
	if(allowed <= 0)
		return allowed;

	SSL *ctrl = SSL_new_stream(c->ssl, SSL_STREAM_FLAG_UNI);
	SSL *qenc = SSL_new_stream(c->ssl, SSL_STREAM_FLAG_UNI);
	SSL *qdec = SSL_new_stream(c->ssl, SSL_STREAM_FLAG_UNI);
	struct h3_stream *sc = ctrl ? h3_stream_new(c, ctrl, true) : NULL;
	struct h3_stream *se = qenc ? h3_stream_new(c, qenc, true) : NULL;
	struct h3_stream *sd = qdec ? h3_stream_new(c, qdec, true) : NULL;
	if(sc == NULL || se == NULL || sd == NULL ||
	   nghttp3_conn_bind_control_stream(c->h3, sc->id) != 0 ||
	   nghttp3_conn_bind_qpack_streams(c->h3, se->id, sd->id) != 0)
	{
		// h3_conn_free() frees whatever streams were linked; free any that were
		// created but not yet linked to avoid leaking them.
		if(ctrl && sc == NULL) SSL_free(ctrl);
		if(qenc && se == NULL) SSL_free(qenc);
		if(qdec && sd == NULL) SSL_free(qdec);
		return -1;
	}
	c->ready = true;
	return 1;
}

// Send the client a CONNECTION_CLOSE right away. SSL_free() alone sends nothing,
// and the client would wait on the connection until its idle timeout.
static void h3_send_close(SSL *ssl, uint64_t code)
{
	const SSL_SHUTDOWN_EX_ARGS args = { .quic_error_code = code };
	SSL_shutdown_ex(ssl, SSL_SHUTDOWN_FLAG_RAPID | SSL_SHUTDOWN_FLAG_NO_BLOCK |
	                     SSL_SHUTDOWN_FLAG_NO_STREAM_FLUSH, &args, sizeof(args));
	SSL_handle_events(ssl);
	ERR_clear_error();
}

// Connections refused by the event loop, until their close has been sent.
struct h3_refused { SSL *ssl; uint64_t code; uint64_t deadline; };
static struct h3_refused h3_refused[H3_MAX_REFUSED]; // loop-thread only

// Refuse a connection with an application error code. The client can read that
// only once the handshake is complete, so the connection is kept until then.
static void h3_refuse(SSL *ssl, uint64_t code)
{
	SSL_set_blocking_mode(ssl, 0);
	for(unsigned i = 0; i < H3_MAX_REFUSED; i++)
		if(h3_refused[i].ssl == NULL)
		{
			h3_refused[i].ssl = ssl;
			h3_refused[i].code = code;
			h3_refused[i].deadline = mono_ms() + H3_REFUSE_TIMEOUT_MS;
			return;
		}
	h3_send_close(ssl, code);
	SSL_free(ssl);
}

// Close the refused connections that completed their handshake or did not do so in
// time, or all of them.
static void h3_close_refused(bool all)
{
	for(unsigned i = 0; i < H3_MAX_REFUSED; i++)
	{
		struct h3_refused *r = &h3_refused[i];
		if(r->ssl == NULL ||
		   (!all && !SSL_is_init_finished(r->ssl) && mono_ms() < r->deadline))
			continue;
		h3_send_close(r->ssl, r->code);
		SSL_free(r->ssl);
		r->ssl = NULL;
	}
}

static void h3_conn_free(struct h3_conn *c)
{
	if(c == NULL)
		return;
	if(c->ssl != NULL)
		h3_send_close(c->ssl, c->close_code);
	if(c->h3 != NULL)
		nghttp3_conn_del(c->h3);
	for(struct h3_stream *s = c->streams; s != NULL; )
	{
		struct h3_stream *nx = s->next;
		if(s->ssl != NULL)
			SSL_free(s->ssl);
		h3_be_close(s);
		be_free(&s->be);
		free(s);
		s = nx;
	}
	if(c->ip_reserved)
		ip_release(c->ipkey);
	if(c->ssl != NULL)
		SSL_free(c->ssl);
	free(c);
}

// A finished request stream may be reclaimed once its QUIC send part is
// concluded or reset. For a normal finish we also wait until the client has the
// whole response, so one it does not read counts against H3_MAX_STREAMS and keeps
// the connection from being idle, and for the receive part to end so we do not
// STOP_SENDING a request body still in flight; a reset stream is reaped
// regardless. Control/QPACK streams live for the whole connection.
static bool h3_stream_reapable(const struct h3_stream *s)
{
	if(s->uni_local)
		return false;
	// A DoH resolve is still in flight: keep the stream (and its conn, via
	// inflight) alive so the completion can find it by (gen, id).
	if(s->resolving)
		return false;
	// Decide from our own state, never SSL_get_stream_write_state(): once we
	// conclude the send part OpenSSL may release its send-stream, and querying the
	// write state then dereferences NULL. A reset stream is done and can go;
	// otherwise wait until we have queued the response FIN, the client has
	// acknowledged the response and the receive side has ended. Receive-only
	// remote streams (control/QPACK) never conclude a send, so are never reaped.
	if(s->reset)
		return true;
	return s->send_concluded && s->read_done && h3_stream_unacked(s) == 0;
}

// Reclaim completed request streams so per-connection memory and the event-loop
// scan do not grow with each request over a long-lived HTTP/3 connection (a
// browser multiplexing thousands of requests would otherwise leak a node each).
static void h3_conn_reap_streams(struct h3_conn *c)
{
	struct h3_stream **pp = &c->streams;
	while(*pp != NULL)
	{
		struct h3_stream *s = *pp;
		if(!h3_stream_reapable(s))
		{
			pp = &s->next;
			continue;
		}
		// Tell nghttp3 the stream is closed so it drops its per-stream state;
		// this also fires h3_cb_stream_close(), releasing the bridge buffers.
		nghttp3_conn_close_stream(c->h3, s->id, 0);
		*pp = s->next;
		h3_be_close(s);
		be_free(&s->be);
		if(s->ssl != NULL)
			SSL_free(s->ssl);
		free(s);
		c->nrequests--; // only request streams are reapable
	}
}

// Whether the event loop reads this stream: one of the client's that has not
// ended, unless its backend has a large unflushed request backlog (backpressure:
// QUIC flow control then throttles the client)
static bool __attribute__((pure)) h3_stream_wants_read(const struct h3_stream *s)
{
	if(s->uni_local || s->read_done)
		return false;
	return s->be_fd < 0 || (s->be.req_out_len - s->be.req_out_off) < H3_REQ_HIGH_WATER;
}

// Whether a stream has input the loop has not read: data, a FIN or a reset.
// Asks OpenSSL without ticking the engine.
static bool h3_stream_input_pending(SSL *ssl)
{
	static const struct timeval zero = { 0, 0 };
	SSL_POLL_ITEM item = { .desc = SSL_as_poll_descriptor(ssl),
	                       .events = SSL_POLL_EVENT_R | SSL_POLL_EVENT_ER };
	size_t ready = 0;
	return SSL_poll(&item, 1, sizeof(item), &zero, SSL_POLL_FLAG_NO_HANDLE_EVENTS, &ready) == 1 &&
	       ready > 0;
}

// Whether the last tick left input the loop has not handled yet: a connection or
// stream to accept, or input on a stream it reads. poll() must not sleep then.
static bool h3_input_pending(SSL *const *listeners, unsigned n, struct h3_conn *conns)
{
	for(unsigned i = 0; i < n; i++)
		if(SSL_get_accept_connection_queue_len(listeners[i]) > 0)
			return true;
	for(struct h3_conn *c = conns; c != NULL; c = c->next)
	{
		if(c->dead)
			continue;
		// Serviced only once h3_conn_open_streams() can settle it
		if(!c->ready)
		{
			if(h3_streams_allowed(c->ssl) != 0)
				return true;
			continue;
		}
		// Those left waiting are accepted once a request has ended
		const size_t queued = SSL_get_accept_stream_queue_len(c->ssl);
		if(queued > c->waiting || (queued > 0 && c->nrequests < H3_MAX_STREAMS))
			return true;
		for(struct h3_stream *s = c->streams; s != NULL; s = s->next)
			if(h3_stream_wants_read(s) && h3_stream_input_pending(s->ssl))
				return true;
	}
	return false;
}

// Compute how long poll() may sleep before an OpenSSL QUIC timer needs service,
// capped so a stopping terminator is noticed promptly.
static int h3_event_timeout_ms(SSL *const *listeners, unsigned n, struct h3_conn *conns)
{
	int best = 1000; // cap in milliseconds
	struct timeval tv;
	int is_infinite = 0;
	for(unsigned i = 0; i < n; i++)
	{
		if(SSL_get_event_timeout(listeners[i], &tv, &is_infinite) == 1 && !is_infinite)
		{
			int ms = (int)(tv.tv_sec * 1000 + tv.tv_usec / 1000);
			if(ms < best) best = ms;
		}
	}
	for(struct h3_conn *c = conns; c != NULL; c = c->next)
	{
		if(SSL_get_event_timeout(c->ssl, &tv, &is_infinite) == 1 && !is_infinite)
		{
			int ms = (int)(tv.tv_sec * 1000 + tv.tv_usec / 1000);
			if(ms < 0) ms = 0;
			if(ms < best) best = ms;
		}
	}
	return best;
}

// Unlink the oldest job of the source with the fewest jobs in progress and, of
// those, served least recently, so busy sources take turns. A cancelled job goes
// first as it costs nothing. Caller holds h3_jobs_mtx
static struct h3_job *h3_job_take(void)
{
	struct h3_job **best = NULL, *best_prev = NULL, *prev = NULL;
	unsigned best_busy = H3_DOH_WORKERS + 1;
	uint64_t best_served = 0;
	for(struct h3_job **pp = &h3_jobs_pending; *pp != NULL; prev = *pp, pp = &(*pp)->next)
	{
		const struct h3_job *j = *pp;
		if(j->cancelled)
		{
			best = pp;
			best_prev = prev;
			break;
		}
		unsigned busy = 0;
		for(unsigned i = 0; i < H3_DOH_WORKERS; i++)
			if(h3_jobs_running[i] == j->slot)
				busy++;
		if(busy < best_busy || (busy == best_busy && j->slot->served < best_served))
		{
			best = pp;
			best_prev = prev;
			best_busy = busy;
			best_served = j->slot->served;
		}
	}
	if(best == NULL)
		return NULL;
	struct h3_job *job = *best;
	*best = job->next;
	if(h3_jobs_pending_tail == job)
		h3_jobs_pending_tail = best_prev;
	job->next = NULL;
	if(!job->cancelled)
		job->slot->served = ++h3_jobs_served;
	return job;
}

// HTTP/3 event-loop thread: own the UDP socket, the QUIC listener, and every
// connection and stream. One poll() over the shared UDP socket drives OpenSSL's
// event handling; the rest is bookkeeping to bridge HTTP/3 to the backend.
// DoH resolve worker: block on the resolve off the event loop, then hand the
// answer back and wake the loop. Works only on the copied-in/out job bytes.
static void *h3_doh_worker(void *arg)
{
	const unsigned idx = (unsigned)(uintptr_t)arg;
	prctl(PR_SET_NAME, "terminator-doh", 0, 0, 0);
	uint8_t *answer = malloc(DNS_MSG_MAX);
	for(;;)
	{
		pthread_mutex_lock(&h3_jobs_mtx);
		while(h3_jobs_pending == NULL && !h3_workers_stop)
			pthread_cond_wait(&h3_jobs_cv, &h3_jobs_mtx);
		// Stopping drops the jobs still queued, terminator_quic_stop() frees them
		if(h3_workers_stop)
		{
			pthread_mutex_unlock(&h3_jobs_mtx);
			break;
		}
		struct h3_job *job = h3_job_take();
		const bool cancelled = job != NULL && job->cancelled;
		if(job != NULL && !cancelled)
			h3_jobs_running[idx] = job->slot;
		pthread_mutex_unlock(&h3_jobs_mtx);
		if(job == NULL)
			continue;

		job->alen = answer == NULL || cancelled ? -1 :
		            dotdoh_tcp_exchange(job->framed, job->flen, answer, DNS_MSG_MAX);
		if(job->alen >= 2)
		{
			memcpy(answer, job->id, sizeof(job->id));
			if(job->padded)
				job->alen = (ssize_t)edns_pad_response(answer, (size_t)job->alen, DNS_MSG_MAX);
		}
		else
			job->alen = -1;
		if(job->alen > 0 && (job->answer = malloc((size_t)job->alen)) != NULL)
			memcpy(job->answer, answer, (size_t)job->alen);
		else if(job->alen > 0)
			job->alen = -1;

		pthread_mutex_lock(&h3_jobs_mtx);
		h3_jobs_running[idx] = NULL;
		job->next = h3_jobs_done;
		h3_jobs_done = job;
		pthread_mutex_unlock(&h3_jobs_mtx);
		const uint64_t one = 1;
		if(write(h3_wake_fd, &one, sizeof(one)) != (ssize_t)sizeof(one))
			{ /* the loop also drains every iteration, so a lost wake only adds latency */ }
	}
	if(answer != NULL)
		free(answer);
	return NULL;
}

// Submit answers for completed DoH resolves (loop thread). Targets are looked up
// by (conn generation, stream id), never by raw pointer, and inflight/close_pending
// guards ensure the conn/stream still exist and want the answer.
static void h3_drain_resolved(struct h3_conn *conns)
{
	pthread_mutex_lock(&h3_jobs_mtx);
	struct h3_job *done = h3_jobs_done;
	h3_jobs_done = NULL;
	pthread_mutex_unlock(&h3_jobs_mtx);

	while(done != NULL)
	{
		struct h3_job *job = done;
		done = done->next;
		h3_jobs_n--;
		ip_job_done(job->ipkey);

		struct h3_conn *c = NULL;
		for(struct h3_conn *x = conns; x != NULL; x = x->next)
			if(x->gen == job->conn_gen) { c = x; break; }
		if(c != NULL)
		{
			if(c->inflight > 0)
				c->inflight--;
			struct h3_stream *s = h3_find_stream(c, job->stream_id);
			if(s != NULL)
			{
				s->resolving = false;
				s->job = NULL;
				if(s->close_pending || s->reset || s->error)
				{
					// Client bailed while resolving: run the deferred cleanup.
					h3_be_close(s);
					be_free(&s->be);
					s->be.req_out_len = s->be.req_out_off = s->be.req_out_cap = 0;
					s->be.resp_hdr_len = s->be.resp_hdr_cap = 0;
					s->be.body_len = s->be.body_off = s->be.body_cap = 0;
				}
				else if(job->cancelled)
					h3_reset_stream(s);
				else if(job->alen <= 0)
					h3_gateway_error(s, "500");
				else if(s->ssl != NULL && SSL_get_stream_write_state(s->ssl) != SSL_STREAM_STATE_OK)
					// The client RESET/STOP_SENDING this stream while the resolve was
					// in flight. Submitting a response we can no longer send would
					// never conclude and would leak the stream node for the whole
					// connection lifetime; reset it so it is reaped instead. (The
					// send side still exists here - we have not concluded it - so
					// querying the write state is safe.)
					h3_reset_stream(s);
				else
					h3_doh_respond(s, job->answer, job->alen);
			}
		}
		if(job->answer != NULL)
			free(job->answer);
		free(job);
	}
}

// Cancel the queued DoH resolves of a closing connection, or of the streams the
// client reset or stopped reading (loop thread). A resolve already started runs on
static void h3_cancel_abandoned(struct h3_conn *c, bool closing)
{
	for(struct h3_stream *s = c->streams; s != NULL; s = s->next)
	{
		if(s->job == NULL)
			continue;
		if(!closing && s->ssl != NULL && SSL_get_stream_write_state(s->ssl) == SSL_STREAM_STATE_OK)
			continue;
		pthread_mutex_lock(&h3_jobs_mtx);
		s->job->cancelled = true;
		pthread_mutex_unlock(&h3_jobs_mtx);
		s->job = NULL;
	}
}

// Create a non-blocking QUIC listener on the UDP socket fd. Returns false on
// failure, leaving in *out whatever needs SSL_free() (or NULL).
static bool quic_listen(int fd, SSL **out)
{
	SSL *listener = SSL_new_listener(quic_ctx, 0);
	*out = listener;
	if(listener == NULL)
	{
		log_ssl_errors("SSL_new_listener() failed");
		return false;
	}
	BIO *dbio = BIO_new_dgram(fd, BIO_NOCLOSE);
	if(dbio == NULL)
	{
		log_ssl_errors("BIO_new_dgram() failed");
		return false;
	}
	SSL_set_bio(listener, dbio, dbio); // listener takes ownership of dbio
	SSL_set_blocking_mode(listener, 0);
	if(SSL_listen(listener) <= 0)
	{
		log_ssl_errors("SSL_listen() failed");
		return false;
	}
	return true;
}

static void *quic_accept_loop(void *arg)
{
	(void)arg;
	prctl(PR_SET_NAME, "terminator-h3", 0, 0, 0);

	// One QUIC listener per UDP socket, all driven by this loop
	const unsigned nl = n_quic_fds;
	SSL **listeners = quic_listeners;

	// poll() scratch: indices [0, nl) are the UDP sockets, nl is the DoH wakeup
	// eventfd, the rest are the active per-stream backend sockets. pmap[i] maps
	// pfds[i] back to its stream.
	struct pollfd *pfds = NULL;
	struct h3_stream **pmap = NULL;
	size_t pcap = 0;

	struct h3_conn *conns = NULL;
	unsigned int h3_live = 0; // live connections on `conns`, capped below
	while(quic_running)
	{
		// Size the poll set: the UDP sockets, the DoH-resolve wakeup eventfd, plus
		// every active backend socket.
		size_t need = nl + 1;
		for(struct h3_conn *c = conns; c != NULL; c = c->next)
			for(struct h3_stream *s = c->streams; s != NULL; s = s->next)
				if(s->be_fd >= 0)
					need++;
		if(need > pcap)
		{
			struct pollfd *np = realloc(pfds, need * sizeof(*np));
			struct h3_stream **nm = realloc(pmap, need * sizeof(*nm));
			if(np != NULL) pfds = np;
			if(nm != NULL) pmap = nm;
			if(np != NULL && nm != NULL)
				pcap = need;
			// On a transient allocation failure keep the old capacity and poll
			// only what fits; the rest are serviced on a later iteration. Never
			// tear down live connections over a momentary memory spike.
		}
		if(pcap == 0 || pfds == NULL || pmap == NULL)
		{
			// Cannot poll the UDP socket yet (allocation failed at startup).
			const struct timespec ts = { 0, 20 * 1000 * 1000 };
			nanosleep(&ts, NULL);
			continue;
		}

		for(unsigned l = 0; l < nl; l++)
		{
			pfds[l].fd = quic_fds[l];
			pfds[l].events = POLLIN;
			pfds[l].revents = 0;
			pmap[l] = NULL;
			if(SSL_net_write_desired(listeners[l]))
				pfds[l].events |= POLLOUT;
		}
		for(struct h3_conn *c = conns; c != NULL; c = c->next)
			if(SSL_net_write_desired(c->ssl))
				pfds[c->listener].events |= POLLOUT;

		// The eventfd a DoH worker writes when a resolve completes
		pfds[nl].fd = h3_wake_fd;
		pfds[nl].events = POLLIN;
		pfds[nl].revents = 0;
		pmap[nl] = NULL;

		nfds_t nfds = nl + 1;
		int timeout = 1000; // until a DoH query is due, capped like h3_event_timeout_ms()
		for(struct h3_conn *c = conns; c != NULL; c = c->next)
		{
			const size_t buffered = h3_conn_buffered(c);
			for(struct h3_stream *s = c->streams; s != NULL; s = s->next)
			{
				if(s->be_fd < 0)
					continue;
				short ev = 0;
				if(s->is_doh)
				{
					ev = POLLIN;
					const int64_t left = (s->doh_resend ? s->doh_resend : s->doh_deadline) -
					                     dotdoh_msec();
					if(left < timeout)
						timeout = left > 0 ? (int)left : 0;
				}
				else if(s->be_connecting || s->be.req_out_off < s->be.req_out_len)
					ev |= POLLOUT; // finish connect() or flush request bytes
				// Read more response only when there is buffer room and nghttp3 has
				// flushed everything produced so far, so the decoded-body buffer is
				// not reallocated while nghttp3 still references it.
				if(!s->is_doh && !s->be.resp_complete && buffered < H3_CONN_BODY_CAP &&
				   h3_stream_buffered(s) < H3_BODY_HIGH_WATER &&
				   (!s->be.resp_headers_parsed ||
				    nghttp3_conn_is_stream_flushed(c->h3, s->id)))
					ev |= POLLIN;
				if(ev == 0)
					continue;
				if((size_t)nfds >= pcap)
					break; // no room this round (grow failed): serve next loop
				pfds[nfds].fd = s->be_fd;
				pfds[nfds].events = ev;
				pfds[nfds].revents = 0;
				pmap[nfds] = s;
				nfds++;
			}
			if((size_t)nfds >= pcap)
				break;
		}

		const int quic_ms = h3_input_pending(listeners, nl, conns) ? 0 :
		                    h3_event_timeout_ms(listeners, nl, conns);
		const int pr = poll(pfds, nfds, quic_ms < timeout ? quic_ms : timeout);
		if(pr < 0)
		{
			if(errno == EINTR)
				continue;
			break;
		}

		// Let OpenSSL process incoming datagrams and fire timers. Every connection
		// runs on the engine of the listener that accepted it, so one call per
		// listener services all of them.
		for(unsigned l = 0; l < nl; l++)
			SSL_handle_events(listeners[l]);

		// Accept new connections, draining each listener in turn.
		// SSL_accept_connection() ticks the engine when it finds none, so check
		// the queue first.
		for(unsigned l = 0; l < nl; )
		{
			SSL *cs = SSL_get_accept_connection_queue_len(listeners[l]) > 0 ?
			          SSL_accept_connection(listeners[l], SSL_ACCEPT_CONNECTION_NO_BLOCK) : NULL;
			if(cs == NULL)
			{
				l++;
				continue;
			}
			// Over the cap: reject the connection but keep draining the accept
			// queue so a flood cannot pile up inside OpenSSL either.
			if(h3_live >= TERMINATOR_MAX_H3_CONNS)
			{
				h3_refuse(cs, NGHTTP3_H3_EXCESSIVE_LOAD);
				continue;
			}
			struct h3_conn *c = h3_conn_new(cs, l);
			if(c == NULL)
			{
				SSL_free(cs);
				continue;
			}
			// Refuse clients webserver.acl does not allow. A peer whose address
			// could not be read is checked as an address no ACL entry matches,
			// so it is refused whenever an ACL is set
			const struct sockaddr_storage unknown = { 0 };
			if(c->have_client_addr ? !client_acl_allows(&c->client_addr, "QUIC") :
			                         !webserver_acl_allows(&unknown))
			{
				c->ssl = NULL;
				h3_conn_free(c);
				h3_refuse(cs, NGHTTP3_H3_REQUEST_REJECTED);
				continue;
			}
			// Per-source cap, shared with the TCP handlers via ip_table so one host
			// cannot hold every h1/h2/h3 slot. Released in h3_conn_free.
			ip_key(&c->client_addr, c->ipkey);
			if(!ip_reserve(c->ipkey))
			{
				log_debug(DEBUG_WEBSERVER, "Terminator: per-source h3 cap reached, dropping connection");
				c->ssl = NULL;
				h3_conn_free(c);
				h3_refuse(cs, NGHTTP3_H3_EXCESSIVE_LOAD);
				continue;
			}
			c->ip_reserved = true;
			c->next = conns;
			conns = c;
			h3_live++;
		}

		// Submit answers for DoH resolves completed off-loop. Drain the wakeup
		// eventfd (an EFD read returns and clears the accumulated count) and run
		// the drain every iteration so a coalesced/lost wake only adds latency.
		if(pfds[nl].revents & POLLIN)
		{ uint64_t v; if(read(h3_wake_fd, &v, sizeof(v)) != (ssize_t)sizeof(v)) { /* EAGAIN */ } }
		h3_drain_resolved(conns);

		// Apply a requested certificate reload on this thread, so the QUIC
		// context is only touched by the thread that drives it.
		if(quic_reload_pending)
		{
			SSL_CTX *new_ctx = NULL;
			pthread_mutex_lock(&quic_reload_mtx);
			if(quic_reload_pending)
			{
				new_ctx = quic_reload_new_ctx;
				X509 *cert = new_ctx != NULL ? SSL_CTX_get0_certificate(new_ctx) : NULL;
				EVP_PKEY *key = new_ctx != NULL ? SSL_CTX_get0_privatekey(new_ctx) : NULL;
				const bool ok = quic_ctx != NULL && cert != NULL && key != NULL;
				if(ok)
				{
					SSL_CTX *old = quic_cert_src;
					quic_cert_src = new_ctx;
					new_ctx = old; // free the previous source below
				}
				else
					log_ssl_errors("loading QUIC TLS certificate/key failed");
				quic_reload_ok = ok;
				quic_reload_done = true;
				quic_reload_pending = false;
				quic_reload_new_ctx = NULL;
				pthread_cond_signal(&quic_reload_cv);
			}
			pthread_mutex_unlock(&quic_reload_mtx);
			if(new_ctx != NULL)
				SSL_CTX_free(new_ctx);
		}

		// Service the backend sockets first. Streams are reaped only at the end of
		// the iteration (h3_conn_reap_streams), so the pmap stays valid here; this
		// may parse a response and submit it, or resume a parked data reader.
		for(nfds_t i = nl + 1; i < nfds; i++)
		{
			struct h3_stream *s = pmap[i];
			if(s == NULL || s->be_fd < 0)
				continue;
			if(s->is_doh)
			{
				h3_doh_step(s, pfds[i].revents);
				continue;
			}
			if(pfds[i].revents & POLLOUT)
				h3_be_writable(s);
			if(pfds[i].revents & (POLLIN | POLLHUP | POLLERR))
				h3_be_readable(s);
		}

		// Service each connection: accept new streams, pump client reads (which
		// open backends and stream request bodies), then flush HTTP/3 writes.
		for(struct h3_conn *c = conns; c != NULL; c = c->next)
		{
			if(c->dead)
				continue;
			if(!c->ready)
			{
				const int r = h3_conn_open_streams(c);
				if(r < 0)
					c->dead = true;
				if(r <= 0)
					continue;
			}
			h3_accept_streams(c);
			if(c->dead)
				continue;
			for(struct h3_stream *s = c->streams; s != NULL; s = s->next)
			{
				if(!h3_stream_wants_read(s))
					continue;
				c->h3_err = h3_stream_pump_read(s);
				if(c->h3_err != 0)
					break;
			}
			if(c->h3_err == 0)
				c->h3_err = h3_conn_pump_write(c);
			if(c->h3_err == 0)
			{
				h3_conn_reap_streams(c); // reclaim finished request streams
				// Close it when idle for as long as HTTP/1.1 and HTTP/2 connections
				if(c->nrequests > 0)
					c->last_request = mono_ms();
				else if(mono_ms() - c->last_request >= IO_TIMEOUT_SEC * 1000u)
					c->dead = true;
				continue;
			}
			// Tell the client now, a DoH job may keep the connection for a while
			c->dead = true;
			c->close_code = nghttp3_err_infer_quic_app_error_code(c->h3_err);
			h3_send_close(c->ssl, c->close_code);
		}

		// Send what the streams queued above
		for(unsigned l = 0; l < nl; l++)
			SSL_handle_events(listeners[l]);

		h3_close_refused(false);

		// Reap dead or closed connections.
		struct h3_conn **pp = &conns;
		while(*pp != NULL)
		{
			struct h3_conn *c = *pp;
			SSL_CONN_CLOSE_INFO info;
			const bool closed = SSL_get_conn_close_info(c->ssl, &info, sizeof(info)) == 1;
			if(c->inflight > 0)
				h3_cancel_abandoned(c, c->dead || closed);
			// Keep a connection with an in-flight DoH resolve until its worker's
			// answer has been drained, so its stable `gen` stays valid for lookup.
			if((c->dead || closed) && c->inflight == 0)
			{
				*pp = c->next;
				h3_conn_free(c);
				h3_live--;
			}
			else
				pp = &(*pp)->next;
		}
	}

	while(conns != NULL)
	{
		struct h3_conn *c = conns;
		conns = c->next;
		h3_conn_free(c);
	}
	h3_close_refused(true);
	dotdoh_udp_release();
	// Not allocated if FTL terminates before the first iteration
	if(pfds != NULL)
		free(pfds);
	if(pmap != NULL)
		free(pmap);
	for(unsigned l = 0; l < nl; l++)
	{
		SSL_free(listeners[l]);
		listeners[l] = NULL;
	}

	pthread_mutex_lock(&quic_reload_mtx);
	quic_running = false;
	if(quic_reload_pending)
	{
		if(quic_reload_new_ctx != NULL)
		{
			SSL_CTX_free(quic_reload_new_ctx);
			quic_reload_new_ctx = NULL;
		}
		quic_reload_ok = false;
		quic_reload_done = true;
		quic_reload_pending = false;
	}
	pthread_cond_broadcast(&quic_reload_cv);
	pthread_mutex_unlock(&quic_reload_mtx);
	return NULL;
}

// ALPN selection on the QUIC side: accept only "h3". QUIC mandates ALPN, so a
// client that does not offer "h3" is rejected outright.
static int alpn_select_h3_cb(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                             const unsigned char *in, unsigned int inlen, void *arg)
{
	(void)ssl;
	(void)arg;
	for(unsigned int i = 0; i + 1 <= inlen; )
	{
		const unsigned int l = in[i];
		if(i + 1 + l > inlen)
			break;
		if(l == 2 && memcmp(&in[i + 1], "h3", 2) == 0)
		{
			*out = &in[i + 1];
			*outlen = 2;
			return SSL_TLSEXT_ERR_OK;
		}
		i += 1 + l;
	}
	return SSL_TLSEXT_ERR_ALERT_FATAL;
}

// Serve the current certificate/key on new QUIC handshakes. Running on the
// QUIC event-loop thread lets reloads swap quic_cert_src without racing.
static int quic_cert_cb(SSL *ssl, void *arg)
{
	(void)arg;
	SSL_CTX *src = quic_cert_src;
	if(src == NULL)
		return 0;
	X509 *cert = SSL_CTX_get0_certificate(src);
	EVP_PKEY *key = SSL_CTX_get0_privatekey(src);
	STACK_OF(X509) *chain = NULL;
	(void)SSL_CTX_get0_chain_certs(src, &chain);
	if(cert == NULL || key == NULL)
		return 0;
	return SSL_use_cert_and_key(ssl, cert, key, chain, 1) == 1 ? 1 : 0;
}

// Build the QUIC server SSL_CTX (ALPN "h3" + cert callback). The certificate
// itself comes from quic_cert_src so it can be reloaded without replacing the
// listener context.
static SSL_CTX *create_quic_listener_ctx(void)
{
	SSL_CTX *c = SSL_CTX_new(OSSL_QUIC_server_method());
	if(c == NULL)
	{
		log_ssl_errors("QUIC SSL_CTX_new() failed");
		return NULL;
	}
	if(!tls_apply_server_policy(c, true, "Terminator (HTTP/3)"))
	{
		SSL_CTX_free(c);
		return NULL;
	}
	SSL_CTX_set_alpn_select_cb(c, alpn_select_h3_cb, NULL);
	SSL_CTX_set_cert_cb(c, quic_cert_cb, NULL);
	return c;
}

// Bind the UDP socket for the QUIC listener, scoped like bind_listener().
static int bind_udp(const char *addr, int port, bool optional)
{
	struct sockaddr_in6 sa;
	if(!fill_bind_addr(&sa, addr, port))
	{
		log_err("Terminator: invalid QUIC bind address '%s'", addr);
		return -1;
	}
	const int fd = bind_socket(SOCK_DGRAM, addr, &sa);
	if(fd < 0)
	{
		if(optional)
			log_info("Terminator: optional HTTP/3 port %s#%d not available: %s",
			         (addr && addr[0]) ? addr : "*", port, strerror(errno));
		else
			log_err("Terminator: QUIC bind() to %s#%d failed: %s",
			        (addr && addr[0]) ? addr : "*", port, strerror(errno));
		return -1;
	}
	if(set_nonblocking(fd) != 0)
	{
		log_err("Terminator: QUIC set_nonblocking() failed: %s", strerror(errno));
		close(fd);
		return -1;
	}
	return fd;
}

// Start the HTTP/3 listener alongside the TCP terminator. HTTP/3 is optional, so
// a failure here is logged and the terminator keeps serving HTTP/1.1 and HTTP/2.
// Takes ownership of ctx and cert_src on success; frees them on failure.
static void terminator_quic_start(const struct terminator_listener *listeners, unsigned n,
                                  SSL_CTX *ctx, SSL_CTX *cert_src)
{
	quic_ctx = ctx;
	quic_cert_src = cert_src;
	if(quic_ctx == NULL || quic_cert_src == NULL)
	{
		if(quic_ctx != NULL)
		{
			SSL_CTX_free(quic_ctx);
			quic_ctx = NULL;
		}
		if(quic_cert_src != NULL)
		{
			SSL_CTX_free(quic_cert_src);
			quic_cert_src = NULL;
		}
		return;
	}
	// Serve HTTP/3 on every TLS port the TCP listener came up on, never on one
	// whose TCP bind failed
	unsigned nq = 0;
	const char *names[TERMINATOR_MAX_LISTENERS] = { NULL };
	for(unsigned i = 0; i < n && nq < TERMINATOR_MAX_LISTENERS; i++)
	{
		if(!listeners[i].bound)
			continue;
		const int fd = bind_udp(listeners[i].addr, listeners[i].port, listeners[i].optional);
		if(fd < 0)
			continue; // bind_udp() already said why
		// A listener that cannot be set up leaves out only its own port
		if(!quic_listen(fd, &quic_listeners[nq]))
		{
			SSL_free(quic_listeners[nq]);
			quic_listeners[nq] = NULL;
			close(fd);
			continue;
		}
		names[nq] = listeners[i].addr;
		fill_bind_addr(&quic_addrs[nq], listeners[i].addr, listeners[i].port);
		quic_v6only[nq] = addr_is_v6_literal(listeners[i].addr);
		dotdoh_fd_track(fd);
		quic_fds[nq++] = fd;
	}
	if(nq == 0)
	{
		SSL_CTX_free(quic_ctx);
		quic_ctx = NULL;
		SSL_CTX_free(quic_cert_src);
		quic_cert_src = NULL;
		return;
	}
	n_quic_fds = nq;
	quic_running = true;

	// Off-load of long DoH messages: a wakeup eventfd plus a small worker pool,
	// both driven by the event loop below. If either fails to come up,
	// h3_start_backend answers /dns-query with 503.
	h3_workers_stop = false;
	h3_workers_n = 0;
	h3_wake_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	if(h3_wake_fd >= 0)
		for(unsigned i = 0; i < H3_DOH_WORKERS; i++)
			if(pthread_create(&h3_workers[h3_workers_n], NULL, h3_doh_worker,
			                  (void *)(uintptr_t)h3_workers_n) == 0)
				h3_workers_n++;

	if(pthread_create(&quic_tid, NULL, quic_accept_loop, NULL) != 0)
	{
		log_err("Terminator: failed to start HTTP/3 thread: %s", strerror(errno));
		quic_running = false;
		pthread_mutex_lock(&h3_jobs_mtx);
		h3_workers_stop = true;
		pthread_cond_broadcast(&h3_jobs_cv);
		pthread_mutex_unlock(&h3_jobs_mtx);
		for(unsigned i = 0; i < h3_workers_n; i++)
			pthread_join(h3_workers[i], NULL);
		h3_workers_n = 0;
		if(h3_wake_fd >= 0) { close(h3_wake_fd); h3_wake_fd = -1; }
		for(unsigned i = 0; i < n_quic_fds; i++)
		{
			SSL_free(quic_listeners[i]);
			quic_listeners[i] = NULL;
			dotdoh_fd_untrack(quic_fds[i]);
			close(quic_fds[i]);
		}
		n_quic_fds = 0;
		SSL_CTX_free(quic_ctx);
		quic_ctx = NULL;
		SSL_CTX_free(quic_cert_src);
		quic_cert_src = NULL;
		return;
	}
	quic_tid_valid = true;
	for(unsigned i = 0; i < n_quic_fds; i++)
		log_info("HTTP/3 (QUIC) listening on %s#%d",
		         (names[i] && names[i][0]) ? names[i] : "*", ntohs(quic_addrs[i].sin6_port));
}

static void terminator_quic_stop(void)
{
	if(quic_running)
	{
		// Stop the DoH workers first, so no resolve is in flight when the event
		// loop frees its connections and we free the job queues below. Set the
		// predicate under the mutex the workers hold across their wait, so a worker
		// between its predicate check and pthread_cond_wait cannot miss the wakeup.
		pthread_mutex_lock(&h3_jobs_mtx);
		h3_workers_stop = true;
		pthread_cond_broadcast(&h3_jobs_cv);
		pthread_mutex_unlock(&h3_jobs_mtx);
		for(unsigned i = 0; i < h3_workers_n; i++)
			pthread_join(h3_workers[i], NULL);
		h3_workers_n = 0;

		pthread_mutex_lock(&quic_reload_mtx);
		quic_running = false;
		pthread_cond_broadcast(&quic_reload_cv);
		pthread_mutex_unlock(&quic_reload_mtx);
		// Wake the event loop so it sees the flag before its poll() times out
		if(h3_wake_fd >= 0)
		{
			const uint64_t one = 1;
			if(write(h3_wake_fd, &one, sizeof(one)) != (ssize_t)sizeof(one))
				{ /* the loop still exits after its poll() timeout */ }
		}
		if(quic_tid_valid)
		{
			pthread_join(quic_tid, NULL);
			quic_tid_valid = false;
		}

		// Free any results the loop did not drain and any still-queued jobs.
		for(struct h3_job *j = h3_jobs_done; j != NULL; )
		{
			struct h3_job *n = j->next;
			ip_job_done(j->ipkey);
			if(j->answer != NULL)
				free(j->answer);
			free(j);
			j = n;
		}
		for(struct h3_job *j = h3_jobs_pending; j != NULL; )
		{ struct h3_job *n = j->next; ip_job_done(j->ipkey); free(j); j = n; }
		h3_jobs_done = h3_jobs_pending = h3_jobs_pending_tail = NULL;
		h3_jobs_n = 0;
		if(h3_wake_fd >= 0) { close(h3_wake_fd); h3_wake_fd = -1; }
	}
	for(unsigned i = 0; i < n_quic_fds; i++)
	{
		dotdoh_fd_untrack(quic_fds[i]);
		close(quic_fds[i]);
	}
	n_quic_fds = 0;
	if(quic_ctx != NULL)
	{
		SSL_CTX_free(quic_ctx);
		quic_ctx = NULL;
	}
	if(quic_cert_src != NULL)
	{
		SSL_CTX_free(quic_cert_src);
		quic_cert_src = NULL;
	}
}
#endif /* HAVE_HTTP3 */

// Drive SSL_accept to completion in non-blocking mode against an absolute
// deadline, so a slow-drip client cannot pin a handler thread indefinitely
// (SO_RCVTIMEO only bounds a single idle recv, which a dribbling peer resets on
// every byte). Restores the fd's blocking mode on return for the post-handshake
// relay/gateway code. Returns true iff the handshake completed in time.
static bool terminator_handshake(SSL *ssl, int fd)
{
	const int fl = fcntl(fd, F_GETFL, 0);
	if(fl >= 0)
		fcntl(fd, F_SETFL, fl | O_NONBLOCK);
	const uint64_t deadline = mono_ms() + (uint64_t)HANDSHAKE_TIMEOUT_SEC * 1000u;
	bool ok = false;
	for(;;)
	{
		const int r = SSL_accept(ssl);
		if(r == 1)
		{
			ok = true;
			break;
		}
		const int err = SSL_get_error(ssl, r);
		if(err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE)
			break; // hard error or a plain-HTTP probe on the TLS port
		const uint64_t now = mono_ms();
		if(now >= deadline)
			break;
		struct pollfd pfd = { .fd = fd,
		                      .events = (short)((err == SSL_ERROR_WANT_WRITE) ? POLLOUT : POLLIN),
		                      .revents = 0 };
		poll(&pfd, 1, (int)(deadline - now));
	}
	if(fl >= 0)
		fcntl(fd, F_SETFL, fl); // restore blocking for relay()/h2/h3
	return ok;
}

// How long a closing connection keeps discarding what the client still sends
#define LINGER_MS 1000

// Stop sending, then discard the client's remaining data for a moment before
// closing. Unread data at close() makes the kernel answer with a reset, which
// can destroy an error response the client has not read yet (e.g., a 413).
static void lingering_close(const int fd)
{
	shutdown(fd, SHUT_WR);
	const int fl = fcntl(fd, F_GETFL, 0);
	if(fl >= 0)
		fcntl(fd, F_SETFL, fl | O_NONBLOCK);
	const uint64_t deadline = mono_ms() + LINGER_MS;
	char sink[4096];
	for(;;)
	{
		const ssize_t n = read(fd, sink, sizeof(sink));
		if(n > 0)
			continue;
		if(n == 0 || (!WOULDBLOCK(errno) && errno != EINTR))
			break;
		const uint64_t now = mono_ms();
		if(now >= deadline)
			break;
		struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
		poll(&pfd, 1, (int)(deadline - now));
	}
	close(fd);
}

// Per-connection handler, run in a detached thread.
static void *handle_conn(void *arg)
{
	struct handler_arg *ha = arg;
	const int client_fd = ha->client_fd;
	SSL_CTX *const ctx = ha->ctx;
	uint8_t ipkey[16];
	memcpy(ipkey, ha->ipkey, 16);
	free(ha);

	const struct timeval tv = { .tv_sec = IO_TIMEOUT_SEC, .tv_usec = 0 };
	setsockopt(client_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	setsockopt(client_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
	// Disable Nagle: a native DoH response (and h2 frames) is written in a couple
	// of small segments and would otherwise stall ~40 ms on the client's delayed
	// ACK. The backend responses relayed to the client are equally latency-
	// sensitive, so this applies to the whole connection.
	const int one = 1;
	setsockopt(client_fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

	SSL *ssl = SSL_new(ctx);
	int be_fd = -1;
	if(ssl == NULL)
	{
		log_ssl_errors("SSL_new() failed");
		goto cleanup;
	}
	SSL_set_fd(ssl, client_fd);
	if(!terminator_handshake(ssl, client_fd))
	{
		// A failed/slow handshake (e.g. a plain-HTTP probe on the TLS port) is
		// not worth an error; keep it at debug level to avoid log flooding.
		log_debug(DEBUG_WEBSERVER, "Terminator: TLS handshake failed or timed out");
		goto cleanup;
	}

#ifdef HAVE_HTTP2
	// If the client negotiated HTTP/2 via ALPN, run the HTTP/2 gateway.
	{
		const unsigned char *alpn = NULL;
		unsigned int alpn_len = 0;
		SSL_get0_alpn_selected(ssl, &alpn, &alpn_len);
		if(alpn_len == 2 && memcmp(alpn, "h2", 2) == 0)
		{
			terminator_h2_serve(ssl, client_fd, ipkey);
			goto cleanup;
		}
	}
#endif

	// HTTP/1.1: serve DoH (/dns-query) natively and relay everything else to the
	// CivetWeb backend (the relay hands off inside terminator_h1_serve, prefixing
	// the PROXY header, so the web UI/API keep working unchanged).
	terminator_h1_serve(ssl, client_fd);

cleanup:
	if(ssl != NULL)
	{
		SSL_shutdown(ssl);
		SSL_free(ssl);
	}
	if(be_fd >= 0)
		close(be_fd);
	lingering_close(client_fd);
	SSL_CTX_free(ctx); // release our reference (keeps the ctx alive across stop)
	ip_release(ipkey);
	atomic_fetch_sub(&active_handlers, 1);
	return NULL;
}

// Accept up to ACCEPT_BUDGET connections pending on one ready listener, handing
// each to a detached handler. poll() is level-triggered, so a listener with a
// backlog left is serviced again on the next pass, after the others had their
// turn. Returns false if the listener is gone and we should stop.
#define ACCEPT_BUDGET 32
static bool accept_ready(int lfd, pthread_attr_t *attr)
{
	for(unsigned budget = ACCEPT_BUDGET; budget > 0; budget--)
	{
		struct sockaddr_storage peer;
		socklen_t plen = sizeof(peer);
		const int client_fd = accept4(lfd, (struct sockaddr *)&peer, &plen, SOCK_CLOEXEC);
		if(client_fd < 0)
		{
			if(errno == EINTR)
				continue;
			if(WOULDBLOCK(errno))
				return running; // backlog drained
			if(!running)
				return false; // listener shut down by terminator_stop()
			// Transient error (e.g. EMFILE). A failed accept() leaves the
			// connection queued, so poll() would report this listener ready
			// again immediately; back off instead of spinning on it.
			poll(NULL, 0, 100);
			return true;
		}

		// Refuse clients webserver.acl does not allow before any TLS work
		if(!client_acl_allows(&peer, "TCP"))
		{
			close(client_fd);
			continue;
		}

		// Cap concurrent handlers so a connection flood cannot exhaust the
		// process. fetch_add reserves a slot; drop the connection if over cap.
		if(atomic_fetch_add(&active_handlers, 1) >= TERMINATOR_MAX_HANDLERS)
		{
			atomic_fetch_sub(&active_handlers, 1);
			log_debug(DEBUG_WEBSERVER, "Terminator: handler cap reached, dropping connection");
			close(client_fd);
			continue;
		}

		// Also cap per source IP, so one host cannot hold every handler slot.
		uint8_t ipkey[16];
		ip_key(&peer, ipkey);
		if(!ip_reserve(ipkey))
		{
			atomic_fetch_sub(&active_handlers, 1);
			log_debug(DEBUG_WEBSERVER, "Terminator: per-source connection cap reached, dropping connection");
			close(client_fd);
			continue;
		}

		// Hand the detached handler its own SSL_CTX reference, taken now while
		// the context is live, so terminator_stop() and terminator_reload_cert()
		// can swap it without racing a handler that has not yet reached SSL_new().
		struct handler_arg *ha = malloc(sizeof(*ha));
		if(ha == NULL)
		{
			ip_release(ipkey);
			atomic_fetch_sub(&active_handlers, 1);
			close(client_fd);
			continue;
		}
		pthread_mutex_lock(&ssl_ctx_mtx);
		SSL_CTX *ctx = ssl_ctx;
		if(ctx != NULL)
			SSL_CTX_up_ref(ctx);
		pthread_mutex_unlock(&ssl_ctx_mtx);
		if(ctx == NULL)
		{
			ip_release(ipkey);
			atomic_fetch_sub(&active_handlers, 1);
			free(ha);
			close(client_fd);
			continue;
		}
		memcpy(ha->ipkey, ipkey, 16);
		ha->client_fd = client_fd;
		ha->ctx = ctx;

		pthread_t tid;
		if(pthread_create(&tid, attr, handle_conn, ha) != 0)
		{
			log_err("Terminator: pthread_create() failed: %s", strerror(errno));
			SSL_CTX_free(ha->ctx);
			ip_release(ha->ipkey);
			free(ha);
			atomic_fetch_sub(&active_handlers, 1);
			close(client_fd);
		}
	}
	return true;
}

// Accept loop thread: poll every public TLS listener and service whichever are
// ready, draining each in turn.
static void *accept_loop(void *arg)
{
	(void)arg;
	prctl(PR_SET_NAME, "terminator", 0, 0, 0);

	pthread_attr_t attr;
	pthread_attr_init(&attr);
	pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);

	while(running)
	{
		struct pollfd pfds[TERMINATOR_MAX_LISTENERS];
		for(unsigned i = 0; i < n_listen_fds; i++)
		{
			pfds[i].fd = listen_fds[i];
			pfds[i].events = POLLIN;
			pfds[i].revents = 0;
		}
		// Bounded wait so terminator_stop() is noticed even if no client connects.
		const int pr = poll(pfds, n_listen_fds, 100);
		if(pr <= 0)
		{
			if(pr < 0 && errno != EINTR)
				poll(NULL, 0, 100); // transient error, avoid a tight spin
			continue;
		}
		for(unsigned i = 0; i < n_listen_fds && running; i++)
			if(pfds[i].revents != 0 && !accept_ready(pfds[i].fd, &attr))
				break;
	}

	pthread_attr_destroy(&attr);
	return NULL;
}

bool terminator_start(struct terminator_listener *listeners, unsigned n_listeners,
                      int be_port, const char *cert_path)
{
	if(running)
	{
		log_warn("Terminator: already running");
		return false;
	}
	if(cert_path == NULL || listeners == NULL || n_listeners == 0 || be_port <= 0)
		return false;
	if(n_listeners > TERMINATOR_MAX_LISTENERS)
	{
		log_warn("Terminator: %u TLS ports configured, serving only the first %d",
		         n_listeners, TERMINATOR_MAX_LISTENERS);
		n_listeners = TERMINATOR_MAX_LISTENERS;
	}

	// Per-boot secret authenticating our PROXY headers to the loopback backend.
	// Usually already generated by webserver.c (it passes the hex form to the
	// backend as proxy_protocol_secret); ensure it here too. Fail closed if the
	// RNG fails: without it the backend would ignore every header.
	if(!ensure_proxy_token())
	{
		log_err("Terminator: could not obtain secure randomness, cannot start");
		return false;
	}

	ssl_ctx = create_server_ctx(cert_path);
	if(ssl_ctx == NULL)
		return false;

	// Bind every configured TLS port. A port that cannot be bound is reported and
	// skipped rather than taking the others down with it.
	n_listen_fds = 0;
	unsigned bound[TERMINATOR_MAX_LISTENERS];
	for(unsigned i = 0; i < n_listeners; i++)
	{
		listeners[i].bound = false;
		const int fd = bind_listener(listeners[i].addr, listeners[i].port, listeners[i].optional);
		if(fd < 0)
			continue; // bind_listener() already said why
		bound[n_listen_fds] = i;
		// A forked dnsmasq TCP worker must not keep the port bound (#3368)
		dotdoh_fd_track(fd);
		listen_fds[n_listen_fds++] = fd;
	}
	if(n_listen_fds == 0)
	{
		SSL_CTX_free(ssl_ctx);
		ssl_ctx = NULL;
		return false;
	}

	backend_port = be_port;
	running = true;
	if(pthread_create(&accept_tid, NULL, accept_loop, NULL) != 0)
	{
		log_err("Terminator: failed to start accept thread: %s", strerror(errno));
		running = false;
		for(unsigned i = 0; i < n_listen_fds; i++)
		{
			dotdoh_fd_untrack(listen_fds[i]);
			close(listen_fds[i]);
		}
		n_listen_fds = 0;
		SSL_CTX_free(ssl_ctx);
		ssl_ctx = NULL;
		return false;
	}
	accept_tid_valid = true;

	for(unsigned i = 0; i < n_listen_fds; i++)
	{
		struct terminator_listener *l = &listeners[bound[i]];
		l->bound = true;
		log_info("TLS terminator listening on %s#%d, forwarding to 127.0.0.1:%d",
		         (l->addr && l->addr[0]) ? l->addr : "*", l->port, be_port);
	}

#ifdef HAVE_HTTP3
	// Serve HTTP/3 over QUIC (UDP) on the same ports. Optional: on failure the
	// terminator keeps serving HTTP/1.1 and HTTP/2.
	SSL_CTX *qctx = create_quic_listener_ctx();
	if(qctx != NULL)
	{
		// Reuse the already-loaded certificate so the file is read only once
		// and both sides serve the same material.
		SSL_CTX_up_ref(ssl_ctx);
		terminator_quic_start(listeners, n_listeners, qctx, ssl_ctx);
	}
#endif
	return true;
}

bool terminator_is_running(void)
{
	return running;
}

// Reload the TLS certificate/key without closing listeners. Builds the new
// contexts first; on any load failure the old certificate keeps serving and the
// caller may retry when the file changes again.
bool terminator_reload_cert(const char *cert_path)
{
	if(cert_path == NULL)
		return false;
	if(!running)
		return true; // nothing loaded in memory; next start reads the file

	SSL_CTX *new_ctx = create_server_ctx(cert_path);
	if(new_ctx == NULL)
		return false;

#ifdef HAVE_HTTP3
	// Reuse the same validated certificate for QUIC so the file is read only
	// once and both sides serve identical material.
	const bool quic_active = quic_running && quic_ctx != NULL;
	if(quic_active)
		SSL_CTX_up_ref(new_ctx);
#endif

	// Swap the TCP context. In-flight handlers hold their own reference and
	// keep serving with the old context until they finish.
	pthread_mutex_lock(&ssl_ctx_mtx);
	SSL_CTX *old = ssl_ctx;
	ssl_ctx = new_ctx;
	pthread_mutex_unlock(&ssl_ctx_mtx);
	if(old != NULL)
		SSL_CTX_free(old);

#ifdef HAVE_HTTP3
	// Reload the QUIC certificate in place on the event-loop thread so listeners
	// and existing connections keep running; only new connections use the new
	// certificate.
	if(quic_active)
	{
		pthread_mutex_lock(&quic_reload_mtx);
		quic_reload_new_ctx = new_ctx;
		quic_reload_done = false;
		quic_reload_ok = false;
		quic_reload_pending = true;
		pthread_mutex_unlock(&quic_reload_mtx);

		// Wake the event loop so it applies the reload promptly.
		if(h3_wake_fd >= 0)
		{
			const uint64_t one = 1;
			if(write(h3_wake_fd, &one, sizeof(one)) != (ssize_t)sizeof(one))
			{ /* the loop also drains every iteration */ }
		}

		pthread_mutex_lock(&quic_reload_mtx);
		while(!quic_reload_done && quic_running)
			pthread_cond_wait(&quic_reload_cv, &quic_reload_mtx);
		const bool ok = quic_reload_done && quic_reload_ok;
		// If the loop never consumed the context (e.g. it exited), free it here.
		if(quic_reload_new_ctx != NULL)
		{
			SSL_CTX_free(quic_reload_new_ctx);
			quic_reload_new_ctx = NULL;
		}
		pthread_mutex_unlock(&quic_reload_mtx);
		if(!ok)
			return false;
	}
#endif

	return true;
}

void terminator_stop(void)
{
#ifdef HAVE_HTTP3
	terminator_quic_stop();
#endif

	if(!running && n_listen_fds == 0 && ssl_ctx == NULL)
		return;

	running = false;
	// The accept loop polls with a bounded timeout, so clearing `running` is
	// enough for it to exit; shutdown() only makes it prompt.
	for(unsigned i = 0; i < n_listen_fds; i++)
		shutdown(listen_fds[i], SHUT_RDWR);
	if(accept_tid_valid)
	{
		pthread_join(accept_tid, NULL);
		accept_tid_valid = false;
	}
	for(unsigned i = 0; i < n_listen_fds; i++)
	{
		dotdoh_fd_untrack(listen_fds[i]);
		close(listen_fds[i]);
	}
	n_listen_fds = 0;
	if(ssl_ctx != NULL)
	{
		// Drops our reference only. Each in-flight handler holds its own ref
		// (taken in accept_loop before SSL_new()), so the context stays valid
		// until the last handler exits - no use-after-free on SSL_new().
		SSL_CTX_free(ssl_ctx);
		ssl_ctx = NULL;
	}
	// Note: in-flight detached handler threads are not joined here; they finish
	// on their own when their connection closes or times out (IO_TIMEOUT_SEC),
	// then release their SSL_CTX reference.
}

#else // !HAVE_TLS

// No-TLS build: the terminator does not exist. webserver.c still links
// terminator_proxy_token_hex() (its call is guarded by terminator_port > 0,
// which stays 0 here), so provide a stub. terminator_start()/stop() are only
// ever called under HAVE_TLS, so they need no stubs.
bool terminator_proxy_token_hex(char *out, size_t outsz)
{
	// No terminator here, so there is no token: return an empty string. The
	// write also gives the stub a side effect, so it is not mistaken for a
	// candidate for __attribute__((const)) under -Wsuggest-attribute=const.
	if(outsz > 0)
		out[0] = '\0';
	return false;
}

#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wsuggest-attribute=const"
#endif
bool terminator_h3_running(void)
{
	return false;
}

bool terminator_h3_running_on_port(const in_port_t port)
{
	(void)port;
	return false;
}
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic pop
#endif

#endif // HAVE_TLS
