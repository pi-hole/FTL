#!/usr/bin/env python3
# Pi-hole: A black hole for Internet advertisements
# (c) 2026 Pi-hole, LLC (https://pi-hole.net)
# Network-wide ad blocking via your own hardware.
#
# FTL Engine
# Encrypted-upstream DoT/DoH test shim
#
# A tiny, self-contained DoT + DoH server used only by the encrypted-upstream
# E2E tests. It terminates TLS with the repository test certificate (CN/SAN
# "pi.hole", signed by test/test_ca.crt) and forwards the decrypted DNS wire
# message to the local plaintext PowerDNS recursor, returning its answer. Using
# a shim keeps the recursor config untouched and also covers DoH, which the CI
# recursor is not built with.
#
# This file is copyright under the latest version of the EUPL.
# Please see LICENSE file for your rights under this license.
#
#   DoT   : TLS   on 127.0.0.1:8853 (2-byte length-prefixed DNS)
#   DoH   : HTTPS on 127.0.0.1:8443 (HTTP/2 via ALPN "h2", else HTTP/1.1)
#   DoH1  : HTTPS on 127.0.0.1:8445 (HTTP/1.1 only - ALPN offers "http/1.1")
#   DoH3  : QUIC  on 127.0.0.1:8444 (HTTP/3, only if aioquic is installed)
#   DoQ   : QUIC  on 127.0.0.1:8854 (RFC 9250, only if aioquic is installed)
#   backend: 127.0.0.1:5555 (pdns_recursor, UDP)

import os
import signal
import socket
import ssl
import struct
import sys
import threading
import time

BACKEND = ("127.0.0.1", 5555)
CERT = os.environ.get("SHIM_CERT", "test/test.pem")
DOT_ADDR = ("127.0.0.1", 8853)
DOH_ADDR = ("127.0.0.1", 8443)     # HTTP/2-capable DoH (auto-negotiates via ALPN)
DOH_H1_ADDR = ("127.0.0.1", 8445)  # HTTP/1.1-only DoH (exercises the h1 fallback)
DOH3_ADDR = ("127.0.0.1", 8444)    # HTTP/3 (QUIC) DoH, optional (needs aioquic)
DOQ_ADDR = ("127.0.0.1", 8854)     # DNS-over-QUIC (RFC 9250), optional (needs aioquic)
# When set, append the on-the-wire length of every decrypted query here so the
# padding E2E test can confirm FTL padded it. FTL pads encrypted queries to a
# 128-octet boundary (RFC 8467), so a padded query arrives as a multiple of 128.
PAD_LOG = os.environ.get("SHIM_PAD_LOG", "")
_pad_lock = threading.Lock()
# Touched once the (optional) HTTP/3 listener is actually bound and accepting, so
# the bats suite can skip the DoH3 test cleanly when aioquic is not installed.
H3_READY = os.environ.get("SHIM_H3_READY", "/tmp/dotdoh_h3_ready")
# Same for the (optional) DoQ listener.
DOQ_READY = os.environ.get("SHIM_DOQ_READY", "/tmp/dotdoh_doq_ready")
# Optional per-response delay (ms): each backend resolution sleeps this long
# before replying, so a concurrency test can overlap in-flight exchanges.
try:
    DELAY_S = float(os.environ.get("SHIM_DELAY_MS", "0")) / 1000.0
except ValueError:
    DELAY_S = 0.0


def note_query(transport, query):
    if not PAD_LOG:
        return
    with _pad_lock:
        with open(PAD_LOG, "a") as fh:
            fh.write("%s %d\n" % (transport, len(query)))


def note_msgid(transport, query):
    # Record the DNS Message ID a query arrived with. RFC 9250 Sec. 4.2.1 requires
    # it to be 0 on DoQ, so the suite can assert FTL zeroed it on the wire.
    if not PAD_LOG or len(query) < 2:
        return
    with _pad_lock:
        with open(PAD_LOG, "a") as fh:
            fh.write("%s-msgid %d\n" % (transport, (query[0] << 8) | query[1]))


def note_fin(transport, with_data):
    # Record whether the FIN came in the same STREAM frame as the end of the query
    # or in an empty one of its own, which some servers never answer
    if not PAD_LOG:
        return
    with _pad_lock:
        with open(PAD_LOG, "a") as fh:
            fh.write("%s-fin %s\n" % (transport, "with-query" if with_data else "separate"))


def note_proto(transport, proto):
    # Record the wire protocol a request arrived on (e.g. "HTTP/1.1") so the test
    # suite can assert the DoH transport. Written with a distinct "<t>-proto"
    # label so it never collides with the "<t> <len>" padding records above.
    if not PAD_LOG:
        return
    with _pad_lock:
        with open(PAD_LOG, "a") as fh:
            fh.write("%s-proto %s\n" % (transport, proto))


def note_conn(transport):
    # One "<t>-conn" line per connection, so the suite can tell reuse from reconnects
    if not PAD_LOG:
        return
    with _pad_lock:
        with open(PAD_LOG, "a") as fh:
            fh.write("%s-conn\n" % transport)


def qname(wire):
    """Return the first label of the question name, lowercased."""
    if len(wire) < 13 or wire[12] == 0 or 13 + wire[12] > len(wire):
        return ""
    return wire[13:13 + wire[12]].decode("ascii", "replace").lower()


def resolve(wire):
    """Forward a DNS wire message to the plaintext backend and return the reply."""
    if DELAY_S > 0:
        time.sleep(DELAY_S)
    # Names starting with "slow-" are answered late, so queries sent in
    # parallel overlap and each needs a connection of its own
    if qname(wire).startswith("slow-"):
        time.sleep(0.3)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(5)
    try:
        s.sendto(wire, BACKEND)
        data, _ = s.recvfrom(65535)
        # Names starting with "padded-" get an answer padded to 468 bytes (RFC
        # 8467) in an OPT record of its own
        if qname(wire).startswith("padded-"):
            end = data.index(b"\x00", 12) + 5
            data = data[:4] + struct.pack("!HHHH", 1, 0, 0, 1) + data[12:end]
            pad = 468 - len(data) - 15
            data += struct.pack("!BHHIHHH", 0, 41, 1232, 0, pad + 4, 12, pad) + bytes(pad)
        return data
    finally:
        s.close()


def tls_context(alpn=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT)
    if alpn:
        ctx.set_alpn_protocols(alpn)
    return ctx


def recvall(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


# Make the two pool-close queries occupy separate connections before
# either is answered. Both sockets then close while idle in FTL's pool.
close_pair = threading.Barrier(2, timeout=5)


def dot_handle(ctx, raw):
    try:
        conn = ctx.wrap_socket(raw, server_side=True)
    except Exception:
        raw.close()
        return
    try:
        while True:
            hdr = recvall(conn, 2)
            if not hdr:
                break
            (qlen,) = struct.unpack("!H", hdr)
            query = recvall(conn, qlen)
            if query is None:
                break
            note_query("dot", query)
            close = query[12:].lower().startswith(b"\x0apool-close\x03ftl\x00")
            if close:
                close_pair.wait()
            answer = resolve(query)
            conn.sendall(struct.pack("!H", len(answer)) + answer)
            if close:
                return
    except Exception:
        pass
    finally:
        try:
            conn.close()
        except Exception:
            pass


def doh_handle(ctx, raw):
    """Terminate TLS for a DoH connection and dispatch on the negotiated ALPN.

    If the client selected "h2" we serve the exchange over a minimal HTTP/2
    session; otherwise we fall back to the HTTP/1.1 framing. FTL's DoH client
    offers "h2,http/1.1", so an h2-capable context here upgrades it to HTTP/2,
    while the http/1.1-only context keeps exercising the fallback path.
    """
    try:
        conn = ctx.wrap_socket(raw, server_side=True)
    except Exception:
        raw.close()
        return
    try:
        if conn.selected_alpn_protocol() == "h2":
            doh_http2(conn)
        else:
            doh_http1(conn)
    finally:
        try:
            conn.close()
        except Exception:
            pass


def doh_http1(conn):
    # Persistent HTTP/1.1 keep-alive, like a real DoH resolver: serve request
    # after request on the same connection so FTL's connection pool reuses it.
    # An idle timeout eventually closes it, matching a real server.
    conn.settimeout(30)
    buf = b""
    try:
        while True:
            # Read up to the end of the request headers, keeping any bytes that
            # belong to the following pipelined request in buf.
            while b"\r\n\r\n" not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buf += chunk
                if len(buf) > 65536:
                    return
            head, _, rest = buf.partition(b"\r\n\r\n")

            # Record the request-line HTTP version (FTL's HTTP/1.1 DoH client
            # sends "HTTP/1.1") so the suite can assert the DoH transport.
            try:
                req_line = head.split(b"\r\n", 1)[0].decode("latin-1")
                note_proto("doh", req_line.rsplit(" ", 1)[-1])
            except Exception:
                pass

            # Require a valid, positive Content-Length and read exactly that many
            # body bytes. A malformed request fails closed instead of resolving.
            content_len = None
            for line in head.split(b"\r\n")[1:]:
                if line.lower().startswith(b"content-length:"):
                    try:
                        content_len = int(line.split(b":", 1)[1].strip())
                    except ValueError:
                        return
            if content_len is None or content_len <= 0:
                return
            body = rest
            while len(body) < content_len:
                chunk = conn.recv(content_len - len(body))
                if not chunk:
                    return  # connection closed before the full body arrived
                body += chunk
            buf = body[content_len:]  # leftover -> start of the next request
            body = body[:content_len]

            note_query("doh", body)
            answer = resolve(body)
            resp = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: application/dns-message\r\n"
                b"Content-Length: " + str(len(answer)).encode() + b"\r\n"
                b"Connection: keep-alive\r\n\r\n" + answer
            )
            conn.sendall(resp)
    except Exception:
        pass


# --- Minimal HTTP/2 server -------------------------------------------------
#
# Just enough of RFC 9113 to serve the DoH exchange to FTL's nghttp2 client with
# no third-party dependency. We never decode the request HPACK header block (we
# only need the DATA payload) and hand-encode the response headers, which avoids
# any HPACK dynamic-table state.

H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
# Frame types
H2_DATA, H2_HEADERS, H2_RST_STREAM = 0x0, 0x1, 0x3
H2_SETTINGS, H2_PING, H2_GOAWAY, H2_CONTINUATION = 0x4, 0x6, 0x7, 0x9
# Frame flags
H2_END_STREAM, H2_END_HEADERS, H2_PADDED, H2_ACK = 0x1, 0x4, 0x8, 0x1


def h2_encode_int(value, prefix_bits, first_byte):
    """HPACK integer with the high (8 - prefix_bits) bits taken from first_byte."""
    max_prefix = (1 << prefix_bits) - 1
    if value < max_prefix:
        return bytes([first_byte | value])
    out = bytearray([first_byte | max_prefix])
    value -= max_prefix
    while value >= 0x80:
        out.append((value & 0x7f) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def h2_encode_str(s):
    b = s.encode("latin-1")
    return h2_encode_int(len(b), 7, 0x00) + b  # H=0 (no Huffman)


def h2_literal_header(name, value):
    # Literal header field without indexing, new name (first byte 0x00).
    return b"\x00" + h2_encode_str(name) + h2_encode_str(value)


def h2_frame(ftype, flags, stream_id, payload=b""):
    return (struct.pack("!I", len(payload))[1:] +
            bytes([ftype, flags]) +
            struct.pack("!I", stream_id & 0x7fffffff) +
            payload)


def h2_respond(conn, stream_id, body):
    note_query("doh", body)
    answer = resolve(body)
    headers = (b"\x88" +  # indexed :status 200 (static table index 8)
               h2_literal_header("content-type", "application/dns-message") +
               h2_literal_header("content-length", str(len(answer))))
    conn.sendall(h2_frame(H2_HEADERS, H2_END_HEADERS, stream_id, headers))
    conn.sendall(h2_frame(H2_DATA, H2_END_STREAM, stream_id, answer))


def doh_http2(conn):
    conn.settimeout(30)
    pre = recvall(conn, len(H2_PREFACE))
    if pre != H2_PREFACE:
        return
    # Server connection preface: an (empty) SETTINGS frame must come first.
    conn.sendall(h2_frame(H2_SETTINGS, 0x0, 0))
    proto_recorded = False
    bodies = {}  # stream_id -> bytearray (accumulated request body)
    try:
        while True:
            hdr = recvall(conn, 9)
            if not hdr:
                return
            length = (hdr[0] << 16) | (hdr[1] << 8) | hdr[2]
            ftype, flags = hdr[3], hdr[4]
            stream_id = struct.unpack("!I", hdr[5:9])[0] & 0x7fffffff
            payload = recvall(conn, length) if length else b""
            if length and payload is None:
                return

            if ftype == H2_SETTINGS:
                if not (flags & H2_ACK):
                    conn.sendall(h2_frame(H2_SETTINGS, H2_ACK, 0))
            elif ftype == H2_PING:
                if not (flags & H2_ACK):
                    conn.sendall(h2_frame(H2_PING, H2_ACK, 0, payload))
            elif ftype == H2_GOAWAY:
                return
            elif ftype == H2_RST_STREAM:
                bodies.pop(stream_id, None)
            elif ftype == H2_HEADERS:
                if not proto_recorded:
                    note_proto("doh", "HTTP/2")
                    proto_recorded = True
                bodies.setdefault(stream_id, bytearray())
                # We do not decode the header block; if it spans CONTINUATION
                # frames, drain them until END_HEADERS so the framing stays in
                # sync (their payloads are irrelevant to us).
                if not (flags & H2_END_HEADERS):
                    while True:
                        chdr = recvall(conn, 9)
                        if not chdr:
                            return
                        clen = (chdr[0] << 16) | (chdr[1] << 8) | chdr[2]
                        ctype, cflags = chdr[3], chdr[4]
                        if clen and recvall(conn, clen) is None:
                            return
                        if ctype == H2_CONTINUATION and (cflags & H2_END_HEADERS):
                            break
                if flags & H2_END_STREAM:  # request with no body (unusual for DoH)
                    h2_respond(conn, stream_id, bytes(bodies.pop(stream_id, b"")))
            elif ftype == H2_DATA:
                data = payload
                if flags & H2_PADDED and data:
                    pad_len = data[0]
                    data = data[1:len(data) - pad_len] if pad_len <= len(data) - 1 else data[1:]
                bodies.setdefault(stream_id, bytearray()).extend(data)
                if flags & H2_END_STREAM:
                    h2_respond(conn, stream_id, bytes(bodies.pop(stream_id, b"")))
            # WINDOW_UPDATE / PRIORITY / unknown frames are ignored: our response
            # is small enough that no flow-control bookkeeping is needed.
    except Exception:
        pass


# --- Optional HTTP/3 (QUIC) server via aioquic -----------------------------

try:
    import asyncio
    from aioquic.asyncio import serve as quic_serve
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.h3.connection import H3Connection
    from aioquic.h3.events import DataReceived, HeadersReceived
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.events import ConnectionTerminated, ProtocolNegotiated, StreamDataReceived
    HAVE_AIOQUIC = True
    AIOQUIC_IMPORT_ERROR = None
except Exception as exc:
    HAVE_AIOQUIC = False
    # Keep the reason so the disabled message can tell "aioquic not installed"
    # apart from "installed but a submodule/API import failed".
    AIOQUIC_IMPORT_ERROR = repr(exc)


# The DoH3 listener's event loop and server, for h3_forget(), and the reset
# tokens of the connections it forgot with SIGUSR2
H3_STATE = {"resets": {}}


def h3_forget(signum, frame):
    """SIGUSR1: make the DoH3 listener forget its connections, SIGUSR2: and
    answer their packets with a Stateless Reset."""
    if "loop" in H3_STATE:
        H3_STATE["loop"].call_soon_threadsafe(H3_STATE["forget"],
                                              signum == signal.SIGUSR2)


def start_h3_listener():
    """Bring up the HTTP/3 DoH listener if aioquic is available.

    Returns True once bound (and touches H3_READY), or False if aioquic is not
    installed - in which case the DoH3 E2E test skips cleanly.
    """
    if not HAVE_AIOQUIC:
        return False

    def forget(reset):
        # Drop every connection silently, as a restarted server would: nothing
        # more is sent on them and their packets are ignored from now on. With
        # reset, they are answered as by a server that kept its reset key
        server = H3_STATE["server"]
        for proto in set(server._protocols.values()):
            proto.transmit = lambda: None
            if proto._timer is not None:
                proto._timer.cancel()
                proto._timer = None
            if reset:
                for cid in proto._quic._host_cids:
                    H3_STATE["resets"][cid.cid] = cid.stateless_reset_token
        server._protocols.clear()

    H3_STATE["forget"] = forget

    class DoH3Protocol(QuicConnectionProtocol):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._http = None
            self._bodies = {}
            note_conn("doh3")

        def quic_event_received(self, event):
            if isinstance(event, ProtocolNegotiated):
                self._http = H3Connection(self._quic)
            if self._http is None:
                return
            for h3_event in self._http.handle_event(event):
                if isinstance(h3_event, HeadersReceived):
                    self._bodies.setdefault(h3_event.stream_id, bytearray())
                    note_proto("doh3", "HTTP/3")
                    if h3_event.stream_ended:
                        self._reply(h3_event.stream_id)
                elif isinstance(h3_event, DataReceived):
                    self._bodies.setdefault(h3_event.stream_id, bytearray()).extend(h3_event.data)
                    if h3_event.stream_ended:
                        self._reply(h3_event.stream_id)

        def _reply(self, stream_id):
            body = bytes(self._bodies.pop(stream_id, b""))
            note_query("doh3", body)
            if qname(body).startswith("h3err-"):
                self._http.send_headers(stream_id, [(b":status", b"500")], end_stream=True)
                self.transmit()
                return
            answer = resolve(body)
            self._http.send_headers(stream_id, [
                (b":status", b"200"),
                (b"content-type", b"application/dns-message"),
            ])
            self._http.send_data(stream_id, answer, end_stream=True)
            self.transmit()

    async def _serve():
        # A short idle timeout, so the suite can watch idle connections expire
        config = QuicConfiguration(is_client=False, alpn_protocols=["h3"],
                                   idle_timeout=10.0)
        config.load_cert_chain(CERT, CERT)
        server = await quic_serve(DOH3_ADDR[0], DOH3_ADDR[1],
                                  configuration=config,
                                  create_protocol=DoH3Protocol)
        H3_STATE["server"] = server
        receive = server.datagram_received
        cid_len = config.connection_id_length

        def datagram_received(data, addr):
            token = None
            if len(data) > 1 + cid_len and not data[0] & 0x80:
                token = H3_STATE["resets"].get(data[1:1 + cid_len])
            if token is None:
                receive(data, addr)
                return
            # Stateless Reset (RFC 9000 10.3): a short header, unpredictable
            # bits and the token, shorter than the packet it answers
            size = max(21, min(len(data) - 1, 43))
            server._transport.sendto(bytes([0x40 | (os.urandom(1)[0] & 0x3f)]) +
                                     os.urandom(size - 17) + token, addr)

        server.datagram_received = datagram_received

    def _run():
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            loop.run_until_complete(_serve())
        except Exception as exc:
            print("dotdoh_shim: HTTP/3 listener failed to start (%s)" % exc,
                  file=sys.stderr)
            return
        H3_STATE["loop"] = loop
        try:
            with open(H3_READY, "w") as fh:
                fh.write("1\n")
        except Exception:
            pass
        loop.run_forever()

    threading.Thread(target=_run, daemon=True).start()
    return True


def start_doq_listener():
    """Bring up the DoQ (RFC 9250) listener if aioquic is available.

    DoQ is raw DNS on a QUIC stream: a 2-byte length prefix and the message, one
    query per client-initiated bidirectional stream, each side FINishing its side
    when done. Returns True once bound (and touches DOQ_READY), else False.
    """
    if not HAVE_AIOQUIC:
        return False

    class DoQProtocol(QuicConnectionProtocol):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._bufs = {}
            # Acknowledge 20 ms after receipt (aioquic waits 1 ms), still below
            # the advertised max_ack_delay of 25 ms. The answer then leaves
            # before the ACK of the query, so a client that closes only once
            # its query is acknowledged and frees the connection right after
            # loses its close every time, not just when the backend is slow
            self._quic._ack_delay = 0.02

        def quic_event_received(self, event):
            if isinstance(event, ConnectionTerminated):
                self._note_end(event)
                return
            if not isinstance(event, StreamDataReceived):
                return
            # Unidirectional client streams (id & 0x2) carry no DoQ query.
            if event.stream_id & 0x2:
                return
            buf = self._bufs.setdefault(event.stream_id, bytearray())
            buf.extend(event.data)
            # RFC 9250 Sec. 4.2: the client signals the end of its query with a
            # STREAM FIN, and only then may the server answer. Waiting for it here
            # is deliberate - it makes FTL's FIN load-bearing, so a client that
            # forgets to conclude its send side times out instead of passing.
            if not event.end_stream:
                return
            note_fin("doq", bool(event.data))
            self._bufs.pop(event.stream_id, None)
            if len(buf) < 2:
                return
            qlen = (buf[0] << 8) | buf[1]
            if len(buf) < 2 + qlen:
                return
            self._reply(event.stream_id, bytes(buf[2:2 + qlen]))

        def _note_end(self, event):
            # Record how each connection ended: "doq-end 0" for a close with
            # DOQ_NO_ERROR, "doq-end 1 Idle timeout" for one nobody closed
            if not PAD_LOG:
                return
            reason = " " + event.reason_phrase if event.reason_phrase else ""
            with _pad_lock:
                with open(PAD_LOG, "a") as fh:
                    fh.write("doq-end %d%s\n" % (event.error_code, reason))

        def _reply(self, stream_id, query):
            note_proto("doq", "DoQ")
            note_query("doq", query)
            note_msgid("doq", query)
            # The backend echoes the (zeroed) Message ID, which is exactly what
            # RFC 9250 wants on the wire - and what FTL has to map back.
            answer = resolve(query)
            self._quic.send_stream_data(
                stream_id, struct.pack("!H", len(answer)) + answer, end_stream=True)
            self.transmit()

    async def _serve():
        config = QuicConfiguration(is_client=False, alpn_protocols=["doq"])
        config.load_cert_chain(CERT, CERT)
        await quic_serve(DOQ_ADDR[0], DOQ_ADDR[1],
                         configuration=config, create_protocol=DoQProtocol)

    def _run():
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            loop.run_until_complete(_serve())
        except Exception as exc:
            print("dotdoh_shim: DoQ listener failed to start (%s)" % exc,
                  file=sys.stderr)
            return
        try:
            with open(DOQ_READY, "w") as fh:
                fh.write("1\n")
        except Exception:
            pass
        loop.run_forever()

    threading.Thread(target=_run, daemon=True).start()
    return True


def make_listener(addr):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(addr)
    srv.listen(16)
    return srv


def accept_loop(srv, ctx, handler):
    while True:
        raw, _ = srv.accept()
        threading.Thread(target=handler, args=(ctx, raw), daemon=True).start()


if __name__ == "__main__":
    # A stale readiness marker from an earlier run must not fool the suite into
    # thinking HTTP/3 is up; drop it and only re-create it once we actually bind.
    for marker in (H3_READY, DOQ_READY):
        try:
            os.unlink(marker)
        except OSError:
            pass

    dot_ctx = tls_context()                          # DoT: no ALPN
    doh_ctx = tls_context(["h2", "http/1.1"])        # DoH: prefer HTTP/2
    doh_h1_ctx = tls_context(["http/1.1"])           # DoH: HTTP/1.1 only

    # Bind the TCP listeners up front so a port clash (e.g. a stale shim from an
    # interrupted run) makes us exit immediately instead of lingering half-alive.
    try:
        dot_srv = make_listener(DOT_ADDR)
        doh_srv = make_listener(DOH_ADDR)
        doh_h1_srv = make_listener(DOH_H1_ADDR)
    except OSError as exc:
        print("dotdoh_shim: could not bind (%s); is another shim running?" % exc,
              file=sys.stderr)
        sys.exit(1)

    signal.signal(signal.SIGUSR1, h3_forget)
    signal.signal(signal.SIGUSR2, h3_forget)

    # HTTP/3 needs aioquic. dotdoh.bats requires DoH3, so surface the exact
    # reason (import error) rather than a bare "not available".
    if not start_h3_listener():
        print("dotdoh_shim: HTTP/3 (DoH3) listener disabled, aioquic import failed: %s"
              % AIOQUIC_IMPORT_ERROR, file=sys.stderr)

    # DoQ needs aioquic too; same reporting so a skip is explainable.
    if not start_doq_listener():
        print("dotdoh_shim: DoQ listener disabled, aioquic import failed: %s"
              % AIOQUIC_IMPORT_ERROR, file=sys.stderr)

    threading.Thread(target=accept_loop, args=(dot_srv, dot_ctx, dot_handle), daemon=True).start()
    threading.Thread(target=accept_loop, args=(doh_srv, doh_ctx, doh_handle), daemon=True).start()
    threading.Thread(target=accept_loop, args=(doh_h1_srv, doh_h1_ctx, doh_handle), daemon=True).start()
    while True:
        time.sleep(3600)
