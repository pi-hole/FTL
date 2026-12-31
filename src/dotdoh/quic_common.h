/* Pi-hole: A black hole for Internet advertisements
*  (c) 2026 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  Shared outbound QUIC transport
*
*  Public interface of the QUIC primitives both encrypted-upstream QUIC clients
*  need: DoH3 (HTTP/3 on top) and DoQ (DNS directly on a stream). One client
*  SSL_CTX carries the trust store and the fail-closed verify for both; ALPN and
*  the verification name are bound per connection.
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */

#ifndef DOTDOH_QUIC_COMMON_H
#define DOTDOH_QUIC_COMMON_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

// Build / tear down the shared QUIC client context (trust store, ca_file NULL or
// empty = system bundle; fail-closed verify), mirroring tls_client_global_init().
// Idempotent; returns false in a build without OpenSSL QUIC. Call before any
// QUIC pool is created.
bool quic_client_global_init(const char *ca_file);
void quic_client_global_free(void);

#if defined(HAVE_TLS) && defined(HAVE_QUIC)

#include <sys/socket.h>
#include <openssl/ssl.h>

// struct upstream_uri, struct upstream_failures
#include "tls_client.h"

// The shared client context, or NULL before a successful global init.
SSL_CTX *quic_client_ctx(void) __attribute__((pure));

// Monotonic clock in milliseconds, for exchange deadlines.
uint64_t quic_now_ms(void);

// The address an upstream was reached at last and how long that handshake took.
// Zeroed memory is a valid initial state.
struct quic_peer {
	struct sockaddr_storage addr;
	socklen_t addrlen;
	uint64_t handshake_ms;
};

// Connect to the upstream and complete the handshake within the deadline, trying
// all of its addresses, starting with *peer, which is updated. Failures are
// logged through *failures. Returns the connection, to be closed with
// quic_close(), and its UDP socket in *out_fd, or NULL. Fail-closed: a bad chain
// or hostname never yields a connection.
SSL *quic_connect(const struct upstream_uri *u, const unsigned char *alpn, unsigned int alpn_len,
                  struct quic_peer *peer, struct upstream_failures *failures,
                  uint64_t deadline, int *out_fd);

// Close the connection at once, without waiting for the upstream, and free it.
// Without the stream flush OpenSSL sends the CONNECTION_CLOSE from within this
// call; with it, the close would wait until the upstream acknowledged our query,
// and freeing the connection would discard it. The application error code is 0
void quic_close(SSL *ssl);

// Wait for the QUIC socket to be ready or an OpenSSL timer to fire, bounded by
// the deadline - OpenSSL drives its own timers, so we wake to run loss recovery
// too.
void quic_wait(SSL *ssl, int fd, uint64_t deadline);

#endif // HAVE_TLS && HAVE_QUIC

#endif // DOTDOH_QUIC_COMMON_H
