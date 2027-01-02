/* Pi-hole: A black hole for Internet advertisements
*  (c) 2026 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  Inbound DoT/DoH server
*
*  Public interface of the inbound encrypted-DNS server (serving downstream
*  clients). Throughout this module "client" always means the downstream device
*  that queries us - as in Pi-hole's client tables (clientsData/getClient) - never
*  our own TLS-client role (that is the outbound "upstream" side). DoH is served
*  natively by the front TLS terminator over HTTP/1.1, HTTP/2 and HTTP/3 (see
*  terminator.c). DoT has its own raw-TLS listener as it is not HTTP.
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */

#ifndef DOTDOH_SERVER_H
#define DOTDOH_SERVER_H

#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>

// Append the Pi-hole-private client option (the real downstream client IP) to
// the DNS query in buf[0..plen) with capacity cap, and return the new packet
// length (unchanged if client_ip is not a valid address or there is no room).
// Implemented in src/edns0.c (which has the dnsmasq wire helpers); declared here
// rather than in edns0.h so the dotdoh translation units can call it without
// pulling dnsmasq.h (and its wire types) into these TLS units.
size_t dotdoh_inject_client(unsigned char *buf, size_t plen, size_t cap,
                            const char *client_ip, const char *dest_ip);

// Assemble the loopback handoff for one decrypted query: copy query[0..qlen)
// into framed[2..], append the private client/dest attribution options, and
// write the 2-byte DoT length prefix into framed[0..1]. `framed` must hold at
// least 2 + DNS_MSG_MAX bytes. Returns the total framed length (2 + attributed
// query), DOTDOH_MALFORMED for a message that is not a query (shorter than a
// header, or QR set), or -1 when it cannot be attributed. The single place the
// DoT reactor and the DoH handler build the query they hand to dnsmasq.
#define DOTDOH_MALFORMED (-2)
ssize_t dotdoh_prepare_query(const uint8_t *query, size_t qlen,
                             const char *client, const char *dest,
                             uint8_t *framed, size_t framed_cap);

// Whether an inbound DoT/DoH connection from client_ip (a numeric IPv4/IPv6
// string) may be served under the current dns.listeningMode. Only LISTEN_ALL
// serves every origin; otherwise only loopback and local-subnet clients are
// served, so an on-by-default server is not an open resolver. Fails closed.
bool dotdoh_source_allowed(const char *client_ip);

// Private copy of webserver.tls.cert (or NULL if unset), to be freed by the
// caller. replace_config() frees the config strings under the SHM lock, so it
// is copied under the same lock.
char *dotdoh_cert_path(void) __attribute__((malloc));

// Whether the certificate file differs from the version last seen, which is
// updated. Each version is loaded once, and an unusable one is logged once.
struct stat;
bool dotdoh_cert_changed(const char *cert, struct stat *seen);

// Borrow a connected, non-blocking loopback socket to dnsmasq from the shared
// pool. Returns the socket, -1 when the pool is empty, or -2 when we already
// hold as many dnsmasq TCP children as we may - the caller then refuses the
// query rather than queueing it.
//
// -1 still reserves the slot, so a caller that goes on to open its own socket
// must release it like any other: with dotdoh_loopback_give() when the socket
// can be reused, dotdoh_loopback_drop() when it cannot, or drop(-1) if it never
// got one. Missing that leaks the slot for good.
//
// Reusing a socket lets one dnsmasq TCP child serve many client connections and
// streams instead of one each.
int dotdoh_loopback_take(void);
void dotdoh_loopback_give(int fd);

// Release a socket that must not be reused (a failed or half-written exchange),
// closing it and freeing the in-flight slot dotdoh_loopback_take() reserved.
void dotdoh_loopback_drop(int fd);

// Whether inbound DoH is enabled (config.dns.doh). Lets the h2/h3 terminator gate
// its native /dns-query handling without pulling in the config headers.
bool dotdoh_doh_enabled(void) __attribute__((pure));

// DoH wire helpers (implemented in server.c), shared with the
// terminator-native h2/h3 DoH path. base64url_decode decodes the GET "dns"
// parameter; doh_answer_min_ttl yields the Cache-Control max-age (RFC 8484).
ssize_t base64url_decode(const char *in, size_t inlen, uint8_t *out, size_t outcap);
uint32_t doh_answer_min_ttl(const uint8_t *msg, size_t len) __attribute__((pure));

// Upper bound on the base64url "dns" value of a DoH GET, for every front end
// (ample for a real query, which encodes to a few hundred bytes)
#define DOH_GET_B64_MAX 8192

// Check a DoH POST before its body is read, so every front end answers alike.
// ctype is the Content-Type value (NULL if absent) and ctype_count how often the
// field appeared, blen the announced body length or -1 if none. Returns 0 if the
// request is acceptable, else the HTTP status to answer with (400, 413 or 415).
int doh_post_check(const char *ctype, unsigned ctype_count, long long blen) __attribute__((pure));

// Resolve one decrypted DNS query (from client `client`) through dnsmasq over
// the loopback handoff, injecting the private client option so it is attributed
// to the real client. `dest` is the local address the client connected to (or
// NULL), conveyed so pi.hole/<hostname> answers use it instead of the loopback
// forward address. Returns the answer length in `answer` (capacity `answer_sz`),
// DOTDOH_MALFORMED for a message that is not a query, or -1. Shared by the DoH
// handler and the DoT listener.
ssize_t dotdoh_server_resolve(const char *client, const char *dest,
                              const uint8_t *query, size_t qlen,
                              uint8_t *answer, size_t answer_sz);

// The local address the client `peer` reaches us on, for a listener that cannot
// read it off a connected socket: the source address the kernel uses towards that
// peer. Leaves out empty when it cannot be determined
void dotdoh_local_ip(const char *peer, char *out, size_t outlen);

// Per-thread heap buffer of `size` bytes kept in the thread-local pointer
// *slot: allocated on first use, freed at thread exit. Large buffers stay out of
// static TLS, which glibc takes from every thread's stack. NULL when out of memory.
uint8_t *dotdoh_thread_buf(uint8_t **slot, size_t size);

// Longest query dnsmasq accepts over TCP, and over UDP (dnsmasq_interface.c)
size_t FTL_dnsmasq_query_max(void) __attribute__((pure));
size_t FTL_dnsmasq_udp_query_max(void) __attribute__((pure));

// Bound on a blocking loopback exchange, so a slow dnsmasq child cannot pin a
// webserver worker (and a concurrency slot) for its full 300 s lifetime.
// dnsmasq waits up to 10 s for one upstream exchange, allow a little more so
// its answer arrives before we give up. Failover to another server or DNSSEC
// validation over TCP can still take longer than this
#define LOOPBACK_IO_TIMEOUT_S 12

// Blocking TCP fallback for a framed, client-attributed DNS query.
ssize_t dotdoh_tcp_exchange(const uint8_t *framed, size_t flen, uint8_t *answer, size_t answer_sz);

// UDP handoff for DoT, DoQ, HTTP/2 and HTTP/3, answered from dnsmasq's main cache. A
// socket whose answer arrived goes back with dotdoh_udp_give(), any other one is
// closed with dotdoh_fd_close(), the idle ones with dotdoh_udp_release()
int dotdoh_udp_take(void);
void dotdoh_udp_give(int fd);
void dotdoh_udp_release(void);
// Send the message under a random ID, saving the client's in id, or send it once
// more (id NULL). On failure the client's ID is back in the message
bool dotdoh_udp_send(int fd, uint8_t *msg, size_t len, uint8_t id[2]);
// Read the answer to msg. Returns its length with the client's ID id put back, 0
// for a truncated answer, DOTDOH_UDP_PENDING while none has arrived, or -1
#define DOTDOH_UDP_PENDING (-2)
ssize_t dotdoh_udp_recv(int fd, const uint8_t *msg, size_t len, const uint8_t id[2],
                        uint8_t *answer, size_t answer_sz);
// When an unanswered UDP handoff is sent once more, which makes dnsmasq try all
// servers. Ahead of dnsmasq's fast retry (1 s by default) to the same server
#define LOOPBACK_UDP_RESEND_MS 900
// Monotonic milliseconds, for the resend timers
int64_t dotdoh_msec(void);

// Sockets FTL threads hold on dnsmasq TCP connections (the DoT/DoH loopback
// handoffs and the connections accepted by the encrypted-upstream proxy). A
// forked dnsmasq TCP worker inherits them and must close them, or it never
// sees EOF when FTL closes its end. Track a socket before connect() (or right
// after accept()) and close it with dotdoh_fd_close(), which shuts it down and
// untracks it.
void dotdoh_fd_track(int fd);
void dotdoh_fd_close(int fd);
// Stop tracking fd without closing it, for a socket its owner closes itself
// (e.g. listening sockets that CivetWeb closes in mg_stop())
void dotdoh_fd_untrack(int fd);
// Close every tracked socket except keep_fd; only called in a forked TCP worker
void dotdoh_fd_close_inherited(int keep_fd);

// Port the inbound DoT listener binds
#define DOT_PORT 853
// RFC 9250 Sec. 4.1.1: DoQ uses UDP port 853 by default - the same number DoT
// uses on TCP, which does not collide.
#define DOQ_PORT 853

// Log why binding the port failed (errno). A port in use is a warning naming
// the setting, anything else, e.g., no IPv6 on this host, is for debugging.
void dotdoh_log_bind_error(const char *proto, const char *key, int family, int port);

void dotdoh_dot_bind(void);
void dotdoh_doq_bind(void);

// FTL worker thread entry for the inbound DoT (DNS-over-TLS) listener on port
// 853. Runs only when dns.dot is enabled. Terminates TLS itself (DoT is not
// HTTP, so it needs its own raw-TLS listener) and resolves via
// dotdoh_server_resolve().
void *dotdoh_dot_thread(void *val);

// FTL worker thread entry for the inbound DoQ (DNS-over-QUIC, RFC 9250) listener
// on UDP port 853. Runs only when dns.doq is enabled. Terminates QUIC itself (DoQ
// is neither HTTP nor TCP) and drives the same loopback handoff to dnsmasq the DoT
// listener uses, one non-blocking state machine per in-flight query.
void *dotdoh_doq_thread(void *val);

// Whether the inbound DoT/DoQ listener is currently running and serving queries
bool dotdoh_dot_running(void);
bool dotdoh_doq_running(void);

#endif // DOTDOH_SERVER_H
