#!/usr/bin/env python3
# Pi-hole: A black hole for Internet advertisements
# (c) 2026 Pi-hole, LLC (https://pi-hole.net)
# Network-wide ad blocking via your own hardware.
#
# FTL Engine
# Inbound-DoT/DoH end-to-end test client
#
# A tiny, dependency-free client for the inbound (server-side) DoT/DoH E2E tests
# in test/dotdoh_server.bats. It builds a DNS query, optionally sends it to FTL's
# own DoT listener over TLS, and validates the answer. DoH is exercised with curl
# in the bats file (a real-world client); this helper provides the DoT client
# curl cannot, plus the query/answer (de)serialisation both paths share.
#
# Subcommands:
#   emit  <domain> <outfile>                      write the raw DNS query wire
#   check <infile> <expected-ip>                  validate a DNS answer file
#   dot   <host> <port> <domain> <src> <ca> <ip>  full DoT exchange + validate
#   emitqr <domain> <outfile>                     like emit, but with QR set
#   dotqr <host> <port> <domain> <src> <ca>       DoT query with QR set, print
#                                                 the RCODE of the reply
#   slowdns <port> <ms> <ready> <secs> [<log>]    plain UDP/TCP server on loopback
#                                                 answering any A query after <ms>,
#                                                 for <secs>; creates <ready> once
#                                                 bound, logs each name to <log>
#   doh2order <host> <port> <src> <ca> <ip>       check two concurrent DoH streams
#   doh3fair <host> <port> <suffix> <sources> <count> <domain>
#                                                 <count> DoH3 POSTs for names under
#                                                 <suffix> from each of <sources>
#                                                 clients 127.0.0.2..., then time
#                                                 one for <domain> from the next
#   doh3nodata <host> <port> <domain>             DoH3 AAAA query answered NODATA
#   doh3abandon <host> <port> <suffix> <count> <close|reset> <domain>
#                                                 <count> DoH3 POSTs from 127.0.0.2,
#                                                 then close the connection or
#                                                 cancel each request, and print the
#                                                 status of one for <domain>
#   doh3limit <host> <port>                       keep 100 requests open and send
#                                                 more on one HTTP/3 connection
#   h3unread <host> <port>                        send 300 requests on one HTTP/3
#                                                 connection without accepting the
#                                                 responses, print how many of
#                                                 them FTL allows
#   h3refused <host> <port> <src> <count>         open <count> HTTP/3 connections and
#                                                 one more, print how these end
#   h3closed <host> <port> <ready> <secs>         open an HTTP/3 connection, create
#                                                 <ready>, print how FTL closes it
#   doh3cancel <host> <port> <download|upload>    cancel requests, then print the
#                                                 status of one more on the same
#                                                 HTTP/3 connection
#   tcpkeep <host> <port> <count> <suffix>        <count> plain TCP queries, one
#                                                 at a time, keeping each open
#   tcpcross <ip#port> <ip#port> <count> <domain> <count> idle answered TCP
#                                                 connections to the first, then
#                                                 time one query on the second
#                                                 and count the idle ones closed
#   emitpad <domain> <size> <outfile>             like emit, padded to <size> bytes
#                                                 with an EDNS padding option
#   slowserver <port> <ms> <ready> <secs>         plain UDP server on loopback that
#                                                 answers A queries after <ms>, for
#                                                 <secs>; creates <ready> once bound
#                                                 and leaves the first copy of each
#                                                 drop-* name unanswered
#   h1doh <host> <port> <how>                     DoH GET over HTTP/1.1 with an odd
#                                                 Content-Length or Connection, print
#                                                 the responses
#   h1drip <host> <port> <secs>                   stall mid TLS record after a
#                                                 request, print when FTL closes
#
# The whole 127.0.0.0/8 is loopback on Linux, so binding <src> (e.g. 127.0.0.2)
# as the source address while connecting to 127.0.0.1 lets the test assert that
# FTL attributes the query to the real downstream client, not to loopback.
#
# This file is copyright under the latest version of the EUPL.
# Please see LICENSE file for your rights under this license.

import base64
import select
import socket
import ssl
import struct
import sys
import time


def build_query(qname, qtype=1):
    """Build a minimal DNS query (qtype/IN, RD=1) for qname (default A)."""
    header = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    body = b""
    for label in qname.split("."):
        body += bytes([len(label)]) + label.encode()
    body += b"\x00" + struct.pack("!HH", qtype, 1)  # QTYPE, QCLASS=IN
    return header + body


def build_padded_query(qname, size):
    """build_query() plus an OPT record whose padding option (RFC 7830) brings
    the message to exactly size bytes."""
    q = bytearray(build_query(qname))
    pad = size - len(q) - 11 - 4
    if pad < 0:
        sys.exit("size %d is too small" % size)
    q[10:12] = struct.pack("!H", 1)  # ARCOUNT
    q += b"\x00" + struct.pack("!HHIH", 41, 1232, 0, 4 + pad)
    q += struct.pack("!HH", 12, pad) + bytes(pad)
    return bytes(q)


def slow_server(port, delay_ms, readyfile, secs):
    """Answer A queries on 127.0.0.1:port with 192.168.1.1 after delay_ms until
    secs pass. readyfile is created once the socket is bound."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", port))
    open(readyfile, "w").close()
    end = time.monotonic() + secs
    dropped = set()
    while time.monotonic() < end:
        s.settimeout(max(end - time.monotonic(), 0.01))
        try:
            query, peer = s.recvfrom(65535)
        except socket.timeout:
            break
        if len(query) < 12:
            continue
        i = 12
        while i < len(query) and query[i] != 0:
            i += 1 + query[i]
        qend = i + 5
        # A lost query: only a repeat of a drop-* name is answered
        name = bytes(query[12:i]).lower()
        if name[1:6] == b"drop-" and name not in dropped:
            dropped.add(name)
            continue
        time.sleep(delay_ms / 1000.0)
        reply = bytearray(query[:qend])
        reply[2] |= 0x80
        reply[3] = 0x80  # RA, NOERROR
        reply[6:12] = struct.pack("!HHH", 1, 0, 0)
        reply += struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4) + socket.inet_aton("192.168.1.1")
        s.sendto(bytes(reply), peer)
    s.close()


def tcp_keep(host, port, count, suffix):
    """Send count queries for distinct names under suffix over plain TCP, one
    connection each and one at a time, keeping every connection open until the
    end. Each needs its own upstream exchange, so FTL forks a TCP child for each
    that holds its own connection to the upstream. Returns the rcodes."""
    socks = []
    rcodes = []
    try:
        for i in range(count):
            s = socket.create_connection((host, port), timeout=15)
            socks.append(s)
            rcodes.append(tcp_ask(s, "tk%d.%s" % (i, suffix)))
    finally:
        for s in socks:
            s.close()
    return rcodes


def tcp_ask(sock, qname):
    """One length-prefixed query on sock. Returns the rcode, or -1 on EOF or
    timeout without an answer."""
    q = build_query(qname)
    sock.sendall(struct.pack("!H", len(q)) + q)
    try:
        n = struct.unpack("!H", recvall(sock, 2))[0]
        return recvall(sock, n)[3] & 0x0F
    except (OSError, struct.error, TypeError, IndexError):
        return -1


def tcp_cross(hold, wait, count, qname):
    """Open count TCP connections to hold, get one answer on each and leave them
    idle, then time one query on a fresh connection to wait. Returns the rcode,
    the seconds it took and how many idle connections FTL closed by 0.5 s later."""
    def addr(t):
        h, p = t.rsplit("#", 1)
        return (h, int(p))
    socks = []
    try:
        for _ in range(count):
            s = socket.create_connection(addr(hold), timeout=15)
            socks.append(s)
            tcp_ask(s, qname)
        time.sleep(0.3)
        t0 = time.monotonic()
        s = socket.create_connection(addr(wait), timeout=15)
        socks.append(s)
        rcode = tcp_ask(s, qname)
        secs = time.monotonic() - t0
        time.sleep(0.5)
        idle = socks[:count]
        closed = sum(1 for c in select.select(idle, [], [], 0)[0] if c.recv(1) == b"")
        return rcode, secs, closed
    finally:
        for s in socks:
            s.close()


def build_forged_query(qname, fake_client_ip):
    """Build a DNS query for qname carrying a FORGED Pi-hole-private client option
    (EDNS code 65432): [family=4][fake IPv4][16-byte bogus HMAC]. FTL trusts this
    option only when its per-run HMAC verifies, so a forged one must be rejected -
    the query attributed to the real packet source, never to fake_client_ip."""
    # ARCOUNT=1 for the trailing OPT pseudo-record.
    header = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 1)
    body = b""
    for label in qname.split("."):
        body += bytes([len(label)]) + label.encode()
    body += b"\x00" + struct.pack("!HH", 1, 1)  # QTYPE=A, QCLASS=IN
    # Payload family(1)+IPv4(4)+bogus MAC(16) = 21 bytes, the exact length FTL's
    # parser accepts for an IPv4 option, so the forgery reaches the HMAC compare.
    payload = b"\x04" + socket.inet_aton(fake_client_ip) + (b"\xaa" * 16)
    option = struct.pack("!HH", 65432, len(payload)) + payload  # code, length, data
    # OPT RR: root name, TYPE=41, CLASS=UDP-size, TTL=0 (EDNS0, DO=0), RDLEN, RDATA.
    opt = b"\x00" + struct.pack("!HHIH", 41, 4096, 0, len(option)) + option
    return header + body + opt


def dns_udp(host, port, packet, source):
    """Send a raw DNS packet over UDP from source; return the reply, or None."""
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    s = socket.socket(family, socket.SOCK_DGRAM)
    s.settimeout(5)
    try:
        if source:
            s.bind((source, 0))
        s.sendto(packet, (host, port))
        try:
            data, _ = s.recvfrom(4096)
            return data
        except OSError:
            return None
    finally:
        s.close()


def check_id(answer, qid):
    """Fail unless answer carries the query's message ID."""
    (aid,) = struct.unpack("!H", answer[:2])
    if aid != qid:
        sys.exit("message ID 0x%04x, expected 0x%04x" % (aid, qid))


def check_count(answer, count, qid):
    """Fail unless answer is complete (not truncated), positive and holds count
    records."""
    if len(answer) < 12:
        sys.exit("answer too short (%d bytes)" % len(answer))
    check_id(answer, qid)
    flags, _, ancount = struct.unpack("!HHH", answer[2:8])
    if flags & 0x0200:
        sys.exit("answer is truncated (TC set)")
    if flags & 0x000F:
        sys.exit("non-zero RCODE %d" % (flags & 0x000F))
    if ancount != count:
        sys.exit("%d answer records, expected %d" % (ancount, count))


def validate(answer, expected_ip, qid=0x1234):
    """Fail (raise SystemExit) unless answer is a positive reply for expected_ip."""
    if len(answer) < 12:
        sys.exit("answer too short (%d bytes)" % len(answer))
    check_id(answer, qid)
    flags, _, ancount = struct.unpack("!HHH", answer[2:8])
    if not (flags & 0x8000):
        sys.exit("QR bit not set (not a response)")
    rcode = flags & 0x000F
    if rcode != 0:
        sys.exit("non-zero RCODE %d" % rcode)
    if ancount < 1:
        sys.exit("no answer records")
    if socket.inet_aton(expected_ip) not in answer:
        sys.exit("expected A record %s not found in answer" % expected_ip)


def validate_nodata(answer):
    """Fail unless answer is NODATA (positive response, NOERROR, no answers)."""
    if len(answer) < 12:
        sys.exit("answer too short (%d bytes)" % len(answer))
    flags, _, ancount = struct.unpack("!HHH", answer[2:8])
    if not (flags & 0x8000):
        sys.exit("QR bit not set (not a response)")
    rcode = flags & 0x000F
    if rcode != 0:
        sys.exit("non-zero RCODE %d" % rcode)
    if ancount != 0:
        sys.exit("expected NODATA but got %d answer record(s)" % ancount)


def recvall(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


def _dot_ctx(cafile):
    """TLS context for the DoT client. The repo's shared test CA (test_ca.crt)
    omits the keyUsage extension, which OpenSSL >= 4.0 rejects during verification.
    This client tests DNS-over-TLS resolution, not the test PKI - the DoH curl
    cases cover cert trust against the same CA - so it does not verify the chain."""
    ctx = ssl.create_default_context(cafile=cafile)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def dot_exchange(host, port, qname, source, cafile, qtype=1, query=None):
    """Send qname (or the raw query) over DoT (TLS + 2-byte length prefix) and
    return the answer."""
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    ctx = _dot_ctx(cafile)
    raw = socket.socket(family, socket.SOCK_STREAM)
    raw.settimeout(10)
    if source:
        raw.bind((source, 0))
    raw.connect((host, port))
    # The certificate is issued for "pi.hole"; validate against that name even
    # though we dial the loopback IP.
    conn = ctx.wrap_socket(raw, server_hostname="pi.hole")
    try:
        if query is None:
            query = build_query(qname, qtype)
        conn.sendall(struct.pack("!H", len(query)) + query)
        hdr = recvall(conn, 2)
        if hdr is None:
            sys.exit("DoT: no length prefix in reply")
        (alen,) = struct.unpack("!H", hdr)
        answer = recvall(conn, alen)
        if answer is None:
            sys.exit("DoT: truncated answer")
        return answer
    finally:
        conn.close()


def dot_exchange_multi(host, port, qname, source, cafile, count):
    """Send `count` queries over ONE DoT connection (keep-alive, RFC 7858 Sec.
    3.4 - how real DoT clients reuse a connection) and return the answers."""
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    ctx = _dot_ctx(cafile)
    raw = socket.socket(family, socket.SOCK_STREAM)
    raw.settimeout(10)
    if source:
        raw.bind((source, 0))
    raw.connect((host, port))
    conn = ctx.wrap_socket(raw, server_hostname="pi.hole")
    answers = []
    try:
        query = build_query(qname)
        for _ in range(count):
            conn.sendall(struct.pack("!H", len(query)) + query)
            hdr = recvall(conn, 2)
            if hdr is None:
                break
            (alen,) = struct.unpack("!H", hdr)
            answer = recvall(conn, alen)
            if answer is None:
                break
            answers.append(answer)
    finally:
        conn.close()
    return answers


def dot_pipeline(host, port, source, cafile, names):
    """Send one query per name at once over one DoT connection and return the
    RCODEs of the answers in order until the server closes it."""
    raw = socket.create_connection((host, port), timeout=15, source_address=(source, 0))
    rcodes = []
    with _dot_ctx(cafile).wrap_socket(raw, server_hostname="pi.hole") as conn:
        queries = [build_query(name) for name in names]
        conn.sendall(b"".join(struct.pack("!H", len(q)) + q for q in queries))
        while len(rcodes) < len(names):
            hdr = recvall(conn, 2)
            answer = recvall(conn, struct.unpack("!H", hdr)[0]) if hdr else None
            if answer is None:
                break
            rcodes.append(answer[3] & 0x0f)
    return rcodes


def dot_garbage(host, port, source, cafile):
    """Send a length-prefixed non-DNS payload over DoT; the server must not crash
    (it should drop/close). Read whatever (if anything) comes back and ignore it."""
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    ctx = _dot_ctx(cafile)
    raw = socket.socket(family, socket.SOCK_STREAM)
    raw.settimeout(10)
    if source:
        raw.bind((source, 0))
    raw.connect((host, port))
    conn = ctx.wrap_socket(raw, server_hostname="pi.hole")
    try:
        payload = b"\xde\xad\xbe\xef" * 4  # 16 bytes, not a valid DNS message
        conn.sendall(struct.pack("!H", len(payload)) + payload)
        try:
            conn.recv(4096)
        except OSError:
            pass
    finally:
        conn.close()


def dot_peercert(host, port, source, expected_pem):
    """Connect over DoT and assert the server presents exactly the expected leaf
    certificate. The shared test CA omits keyUsage (OpenSSL >= 4.0 rejects full-chain
    verification), so rather than validating the chain we compare the DER the server
    sent against the known server certificate - which still proves the DoT listener
    serves the right cert, not a wrong or self-signed one."""
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    ctx = _dot_ctx(None)
    raw = socket.socket(family, socket.SOCK_STREAM)
    raw.settimeout(10)
    if source:
        raw.bind((source, 0))
    raw.connect((host, port))
    conn = ctx.wrap_socket(raw, server_hostname="pi.hole")
    try:
        presented = conn.getpeercert(binary_form=True)
    finally:
        conn.close()
    if not presented:
        sys.exit("DoT: server presented no certificate")
    with open(expected_pem) as f:
        want = ssl.PEM_cert_to_DER_cert(f.read())
    if presented != want:
        sys.exit("DoT: presented certificate does not match %s" % expected_pem)


def doh2_order(host, port, source, cafile, expected_ip):
    """The first lookup loses a packet. The second must finish before its retry."""
    import dotdoh_shim as h2

    def request(sid, name):
        query = struct.pack("!H", sid) + build_query(name)[2:]
        headers = [(":method", "POST"), (":scheme", "https"), (":authority", "pi.hole"),
                   (":path", "/dns-query"), ("content-type", "application/dns-message"),
                   ("content-length", str(len(query)))]
        block = b"".join(h2.h2_literal_header(k, v) for k, v in headers)
        return (h2.h2_frame(h2.H2_HEADERS, h2.H2_END_HEADERS, sid, block) +
                h2.h2_frame(h2.H2_DATA, h2.H2_END_STREAM, sid, query))

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cafile)
    ctx.set_alpn_protocols(["h2"])
    raw = socket.create_connection((host, port), timeout=5, source_address=(source, 0))
    with ctx.wrap_socket(raw, server_hostname="pi.hole") as conn:
        if conn.selected_alpn_protocol() != "h2":
            sys.exit("HTTP/2 not negotiated")
        conn.sendall(h2.H2_PREFACE + h2.h2_frame(h2.H2_SETTINGS, 0, 0) +
                     request(1, "drop-h2.slow.ftl") + request(3, "fast-h2.slow.ftl"))
        answers = {1: bytearray(), 3: bytearray()}
        order = []
        while answers:
            hdr = recvall(conn, 9)
            size = int.from_bytes(hdr[:3], "big")
            typ, flags, sid = struct.unpack("!BBI", hdr[3:])
            data = recvall(conn, size)
            if typ == h2.H2_SETTINGS and not flags & h2.H2_ACK:
                conn.sendall(h2.h2_frame(h2.H2_SETTINGS, h2.H2_ACK, 0))
            if typ == h2.H2_DATA:
                answers[sid].extend(data)
            if typ in (h2.H2_HEADERS, h2.H2_DATA) and flags & h2.H2_END_STREAM:
                validate(answers.pop(sid), expected_ip, sid)
                order.append(sid)
        print(*order)


def doh3(host, port, qname, expected_ip, announced=0, qtype=1):
    """POST a DNS query over DoH/HTTP/3 (RFC 9114 + RFC 8484) using aioquic and
    validate the answer. curl in CI is built without HTTP/3, so we drive an aioquic
    client against FTL's QUIC terminator directly. Exits with a SKIP marker when
    aioquic is not installed so the bats test can skip cleanly. With announced,
    send that many queries over one connection, each after a PRIORITY_UPDATE for
    its stream (RFC 9218, section 7.2). An expected_ip of None expects NODATA."""
    try:
        import asyncio
        import ssl as _ssl
        from aioquic.asyncio import connect
        from aioquic.asyncio.protocol import QuicConnectionProtocol
        from aioquic.buffer import encode_uint_var
        from aioquic.h3.connection import H3Connection, encode_frame
        from aioquic.h3.events import DataReceived, HeadersReceived
        from aioquic.quic.configuration import QuicConfiguration
    except Exception as exc:
        sys.exit("SKIP: aioquic unavailable (%s)" % (exc,))

    query = build_query(qname, qtype)

    class H3Client(QuicConnectionProtocol):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.http = None
            self.status = None
            self.body = bytearray()
            self.done = asyncio.Event()

        def quic_event_received(self, event):
            if self.http is None:
                return
            for e in self.http.handle_event(event):
                if isinstance(e, HeadersReceived):
                    for hk, hv in e.headers:
                        if hk == b":status":
                            self.status = hv.decode()
                elif isinstance(e, DataReceived):
                    self.body.extend(e.data)
                if getattr(e, "stream_ended", False):
                    self.done.set()

    async def run():
        cfg = QuicConfiguration(is_client=True, alpn_protocols=["h3"])
        # The shared test cert chains to a keyUsage-less CA (OpenSSL >= 4.0 rejects
        # it); this test exercises h3 transport, not the PKI, so skip verification.
        cfg.verify_mode = _ssl.CERT_NONE
        cfg.server_name = "pi.hole"
        async with connect(host, port, configuration=cfg,
                           create_protocol=H3Client) as client:
            await client.wait_connected()
            client.http = H3Connection(client._quic)
            for _ in range(max(1, announced)):
                client.status, client.body = None, bytearray()
                client.done.clear()
                sid = client._quic.get_next_available_stream_id()
                if announced:
                    client._quic.send_stream_data(
                        client.http._local_control_stream_id,
                        encode_frame(0xF0700, encode_uint_var(sid) + b"u=1"))
                    client.transmit()
                client.http.send_headers(sid, [
                    (b":method", b"POST"),
                    (b":scheme", b"https"),
                    (b":authority", b"pi.hole"),
                    (b":path", b"/dns-query"),
                    (b"content-type", b"application/dns-message"),
                    (b"content-length", str(len(query)).encode()),
                ], end_stream=False)
                client.http.send_data(sid, query, end_stream=True)
                client.transmit()
                await asyncio.wait_for(client.done.wait(), timeout=15)
                if client.status != "200":
                    break
            return client.status, bytes(client.body)

    status, answer = asyncio.run(run())
    if status != "200":
        sys.exit("DoH3: HTTP status %s" % (status,))
    if expected_ip is None:
        validate_nodata(answer)
    else:
        validate(answer, expected_ip)


def private_options(query, qend):
    """The Pi-hole-private EDNS options of a query as code:payload-hex, where
    qend is the end of its question and the OPT record is the only one after it."""
    opts = []
    i = qend + 1
    if len(query) < i + 10 or struct.unpack("!H", query[i:i + 2])[0] != 41:
        return opts
    rdlen = struct.unpack("!H", query[i + 8:i + 10])[0]
    k, end = i + 10, min(i + 10 + rdlen, len(query))
    while k + 4 <= end:
        code, ln = struct.unpack("!HH", query[k:k + 4])
        if code in (65431, 65432):
            opts.append("%d:%s" % (code, query[k + 4:k + 4 + ln].hex()))
        k += 4 + ln
    return opts


def slow_dns(port, delay_ms, readyfile, secs, logfile=None, optfile=None):
    """Answer every query on 127.0.0.1:port, UDP and TCP, with 192.168.1.1
    after delay_ms, until secs pass. readyfile is created once both sockets are
    bound, which waits for an earlier server on the port to go away. optfile
    gets each name with the private EDNS options its query carried."""
    import threading

    lock = threading.Lock()

    def answer(query):
        labels, end = [], 12
        while end < len(query) and query[end] != 0:
            labels.append(query[end + 1:end + 1 + query[end]].decode(errors="replace"))
            end += 1 + query[end]
        if logfile is not None:
            with lock, open(logfile, "a") as f:
                f.write(".".join(labels) + "\n")
        if optfile is not None:
            with lock, open(optfile, "a") as f:
                f.write(" ".join([".".join(labels)] + private_options(query, end + 5)) + "\n")
        time.sleep(delay_ms / 1000.0)
        end += 5
        reply = query[:2] + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0) + query[12:end]
        return reply + struct.pack("!HHHIH", 0xc00c, 1, 1, 0, 4) + socket.inet_aton("192.168.1.1")

    def udp_reply(sock, query, addr):
        sock.sendto(answer(query), addr)

    def tcp_serve(conn):
        with conn:
            while True:
                hdr = conn.recv(2, socket.MSG_WAITALL)
                if len(hdr) < 2:
                    return
                query = conn.recv(struct.unpack("!H", hdr)[0], socket.MSG_WAITALL)
                reply = answer(query)
                conn.sendall(struct.pack("!H", len(reply)) + reply)

    def tcp_accept(srv):
        while True:
            conn, _ = srv.accept()
            threading.Thread(target=tcp_serve, args=(conn,), daemon=True).start()

    deadline = time.monotonic() + secs

    def bind(s):
        while True:
            try:
                s.bind(("127.0.0.1", port))
                return
            except OSError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.1)

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    bind(srv)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    bind(sock)
    srv.listen(64)
    threading.Thread(target=tcp_accept, args=(srv,), daemon=True).start()
    open(readyfile, "w").close()

    while time.monotonic() < deadline:
        sock.settimeout(max(deadline - time.monotonic(), 0.01))
        try:
            query, addr = sock.recvfrom(4096)
        except socket.timeout:
            break
        if len(query) > 12:
            threading.Thread(target=udp_reply, args=(sock, query, addr), daemon=True).start()


def doh3_client(host, port):
    """Return an async factory that opens an aioquic HTTP/3 connection from a
    given source address, able to POST DoH queries and wait for each."""
    import asyncio
    import ssl as _ssl
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.h3.connection import H3Connection
    from aioquic.h3.events import DataReceived, HeadersReceived
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.connection import QuicConnection
    from aioquic.quic.events import ConnectionTerminated

    class H3Client(QuicConnectionProtocol):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.http = None
            self.status = {}
            self.done = {}
            self.closed = None

        def quic_event_received(self, event):
            if isinstance(event, ConnectionTerminated):
                self.closed = event.error_code
            if self.http is None:
                return
            for e in self.http.handle_event(event):
                if isinstance(e, HeadersReceived):
                    for hk, hv in e.headers:
                        if hk == b":status":
                            self.status[e.stream_id] = hv.decode()
                if isinstance(e, (HeadersReceived, DataReceived)) and e.stream_ended:
                    self.done.setdefault(e.stream_id, asyncio.Event()).set()

        def request(self, method, path, length=None):
            sid = self._quic.get_next_available_stream_id()
            self.done.setdefault(sid, asyncio.Event())
            headers = [
                (b":method", method),
                (b":scheme", b"https"),
                (b":authority", b"pi.hole"),
                (b":path", path),
            ]
            if length is not None:
                headers.append((b"content-length", str(length).encode()))
            self.http.send_headers(sid, headers, end_stream=length is None)
            self.transmit()
            return sid

        def post(self, qname):
            query = build_query(qname)
            sid = self._quic.get_next_available_stream_id()
            self.done.setdefault(sid, asyncio.Event())
            self.http.send_headers(sid, [
                (b":method", b"POST"),
                (b":scheme", b"https"),
                (b":authority", b"pi.hole"),
                (b":path", b"/dns-query"),
                (b"content-type", b"application/dns-message"),
                (b"content-length", str(len(query)).encode()),
            ], end_stream=False)
            self.http.send_data(sid, query, end_stream=True)
            self.transmit()
            return sid

        async def wait(self, sid):
            await asyncio.wait_for(self.done[sid].wait(), timeout=60)
            return self.status.get(sid)

        def cancel(self, sid):
            # RFC 9114 Sec. 4.1.1: reset the request and abort reading the response
            self._quic.reset_stream(sid, 0x10c)
            self._quic.stop_stream(sid, 0x10c)
            self.transmit()

    async def open_client(source, max_data=None):
        cfg = QuicConfiguration(is_client=True, alpn_protocols=["h3"])
        cfg.verify_mode = _ssl.CERT_NONE
        if max_data is not None:
            cfg.max_data = max_data
        cfg.server_name = "pi.hole"
        loop = asyncio.get_running_loop()
        _, client = await loop.create_datagram_endpoint(
            lambda: H3Client(QuicConnection(configuration=cfg)), local_addr=(source, 0))
        client.connect((host, port))
        await client.wait_connected()
        client.http = H3Connection(client._quic)
        return client

    return open_client


def doh3_fair(host, port, suffix, sources, count, domain):
    """Send count DoH3 POSTs for distinct names under suffix from each of sources
    clients (127.0.0.2 onwards, one connection each), then one for domain from
    the next address. Returns that client's status and latency, and how many of
    the other requests were answered 200."""
    import asyncio

    open_client = doh3_client(host, port)

    async def run():
        stamp = int(time.time())
        busy = [await open_client("127.0.0.%d" % (2 + i)) for i in range(sources)]
        sids = [[c.post("s%d-%d-%d.%s" % (i, j, stamp, suffix)) for j in range(count)]
                for i, c in enumerate(busy)]
        await asyncio.sleep(0.5)
        b = await open_client("127.0.0.%d" % (2 + sources))
        start = time.monotonic()
        status = await b.wait(b.post(domain))
        elapsed = time.monotonic() - start
        answered = 0
        for c, cs in zip(busy, sids):
            for sid in cs:
                if await c.wait(sid) == "200":
                    answered += 1
            c.close()
        b.close()
        return status, elapsed, answered

    return asyncio.run(run())


def doh3_abandon(host, port, suffix, count, how, domain):
    """Send count DoH3 POSTs for distinct names under suffix from 127.0.0.2 and,
    half a second later, close the connection or cancel every request. Returns
    the status of one more for domain from the same address, sent on the same
    connection when cancelling."""
    import asyncio

    open_client = doh3_client(host, port)

    async def run():
        stamp = int(time.time())
        a = await open_client("127.0.0.2")
        sids = [a.post("s%d-%d.%s" % (i, stamp, suffix)) for i in range(count)]
        await asyncio.sleep(0.5)
        if how == "close":
            a.close()
            await asyncio.sleep(0.5)
            a = await open_client("127.0.0.2")
        else:
            for sid in sids:
                a.cancel(sid)
            await asyncio.sleep(0.5)
        status = await a.wait(a.post(domain))
        a.close()
        return status

    return asyncio.run(run())


def doh3_limit(host, port):
    """Keep 100 requests open on one HTTP/3 connection by sending only their first
    byte and send 20 more. Then cancel the first ones. Returns how many of the
    others were answered before and after that."""
    import asyncio

    open_client = doh3_client(host, port)

    async def run():
        a = await open_client("127.0.0.2")
        held = []
        for _ in range(100):
            held.append(a._quic.get_next_available_stream_id())
            a._quic.send_stream_data(held[-1], b"\x01")
        a.transmit()
        await asyncio.sleep(0.5)
        more = [a.request(b"GET", b"/api/info/login") for _ in range(20)]
        await asyncio.sleep(1)
        before = sum(1 for sid in more if a.status.get(sid) == "200")
        for sid in held:
            a.cancel(sid)
        after = 0
        for sid in more:
            if await a.wait(sid) == "200":
                after += 1
        a.close()
        return before, after

    return asyncio.run(run())


def h3_unread(host, port):
    """Send 300 requests on one HTTP/3 connection that accepts 10000 bytes of all
    responses together and never grants more. Returns how many requests FTL has
    allowed the client to open."""
    import asyncio

    open_client = doh3_client(host, port)

    async def run():
        a = await open_client("127.0.0.2", 10000)
        # Keep aioquic from extending the limit
        a._quic._write_connection_limits = lambda *args, **kwargs: None
        for _ in range(300):
            a.request(b"GET", b"/api/docs/pi-hole.js")
        for _ in range(100):
            if a._quic._remote_max_streams_bidi >= 200:
                break
            await asyncio.sleep(0.1)
        await asyncio.sleep(1)
        n = a._quic._remote_max_streams_bidi
        a.close()
        return n

    return asyncio.run(run())


def h3_refused(host, port, source, count):
    """Open count HTTP/3 connections from source and one more. Returns how many
    of the first ones stay open and the code the last one is closed with."""
    import asyncio

    open_client = doh3_client(host, port)

    async def run():
        kept = [await open_client(source) for _ in range(count)]
        last = await open_client(source)
        for _ in range(50):
            if last.closed is not None:
                break
            await asyncio.sleep(0.1)
        n = sum(1 for c in kept if c.closed is None)
        for c in kept + [last]:
            c.close()
        return n, last.closed

    return asyncio.run(run())


def h3_closed(host, port, readyfile, secs):
    """Open an HTTP/3 connection, send a request, create readyfile and return the
    code the connection is closed with within secs."""
    import asyncio

    open_client = doh3_client(host, port)

    async def run():
        a = await open_client("127.0.0.2")
        await a.wait(a.request(b"GET", b"/api/info/login"))
        open(readyfile, "w").close()
        end = time.monotonic() + secs
        while a.closed is None and time.monotonic() < end:
            await asyncio.sleep(0.1)
        code = a.closed
        a.close()
        return code

    return asyncio.run(run())


def doh3_cancel(host, port, how):
    """Give up on requests over one HTTP/3 connection: stop a large download
    or reset 60 uploads before their body. Returns the status of a request sent
    afterwards on the same connection."""
    import asyncio

    open_client = doh3_client(host, port)

    async def run():
        a = await open_client("127.0.0.2")
        if how == "download":
            sid = a.request(b"GET", b"/api/docs/external/rapidoc-min.js")
            while sid not in a.status:
                await asyncio.sleep(0.001)
            a.cancel(sid)
        else:
            sids = [a.request(b"POST", b"/api/auth", 500) for _ in range(60)]
            await asyncio.sleep(0.5)
            for sid in sids:
                a.cancel(sid)
        await asyncio.sleep(0.5)
        sid = a.request(b"GET", b"/api/info/login")
        await asyncio.wait_for(a.done[sid].wait(), timeout=5)
        a.close()
        return a.status.get(sid)

    return asyncio.run(run())


# --- DoQ (DNS-over-QUIC, RFC 9250) client -----------------------------------
#
# aioquic's asyncio connect() always binds the wildcard address, but the inbound
# tests must query FTL from a specific loopback source to prove client
# attribution. So we drive aioquic's sans-IO QuicConnection over a socket we own
# and pump datagrams ourselves - which also gives us the exact stream control DoQ
# needs (one query per bidirectional stream, FIN in both directions).


def _doq_import():
    try:
        from aioquic.quic.configuration import QuicConfiguration
        from aioquic.quic.connection import QuicConnection
        from aioquic.quic import events as quic_events
        return QuicConfiguration, QuicConnection, quic_events
    except Exception as exc:
        sys.exit("SKIP: aioquic unavailable (%s)" % (exc,))


def doq_exchange(host, port, queries, source=None, alpn="doq", server_name="pi.hole",
                 timeout=20.0, outcome=None):
    """Send each wire message in `queries` on its own QUIC stream and return the
    list of answers, in the order the queries were submitted. With `outcome`, a
    stream reset or connection close is recorded there instead of failing."""
    import select
    import time

    QuicConfiguration, QuicConnection, quic_events = _doq_import()

    cfg = QuicConfiguration(is_client=True, alpn_protocols=[alpn])
    # The shared test cert chains to a keyUsage-less CA (OpenSSL >= 4.0 rejects
    # it); these tests exercise the DoQ transport, not the PKI, so skip
    # verification here - test.crt itself is asserted by the DoT cert test.
    cfg.verify_mode = ssl.CERT_NONE
    cfg.server_name = server_name

    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.setblocking(False)
    if source:
        sock.bind((source, 0))
    addr = (host, port)

    conn = QuicConnection(configuration=cfg)
    now = time.monotonic
    conn.connect(addr, now=now())

    pending = list(queries)
    streams = []          # submitted stream ids, in order
    bufs = {}             # stream id -> accumulated bytes
    answers = {}          # stream id -> answer
    resets = {}           # stream id -> application error code
    handshaked = False
    deadline = now() + timeout
    terminated = None

    def flush():
        for data, dest in conn.datagrams_to_send(now=now()):
            sock.sendto(data, dest)

    try:
        flush()
        while now() < deadline and len(answers) + len(resets) < len(queries):
            timer = conn.get_timer()
            wait = min(deadline, timer) - now() if timer is not None else deadline - now()
            r, _, _ = select.select([sock], [], [], max(0.0, min(wait, 1.0)))
            if r:
                while True:
                    try:
                        data, src = sock.recvfrom(65536)
                    except BlockingIOError:
                        break
                    conn.receive_datagram(data, src, now=now())
            timer = conn.get_timer()
            if timer is not None and now() >= timer:
                conn.handle_timer(now=now())

            while True:
                event = conn.next_event()
                if event is None:
                    break
                if isinstance(event, quic_events.HandshakeCompleted):
                    handshaked = True
                elif isinstance(event, quic_events.ConnectionTerminated):
                    terminated = event
                    deadline = 0.0
                    break
                elif isinstance(event, quic_events.StreamReset):
                    resets[event.stream_id] = event.error_code
                elif isinstance(event, quic_events.StreamDataReceived):
                    buf = bufs.setdefault(event.stream_id, bytearray())
                    buf.extend(event.data)
                    if len(buf) >= 2:
                        alen = (buf[0] << 8) | buf[1]
                        if len(buf) >= 2 + alen and event.stream_id not in answers:
                            answers[event.stream_id] = bytes(buf[2:2 + alen])

            if handshaked and pending:
                for query in pending:
                    sid = conn.get_next_available_stream_id()
                    streams.append(sid)
                    conn.send_stream_data(
                        sid, struct.pack("!H", len(query)) + query, end_stream=True)
                pending = []
            flush()

        conn.close()
        flush()
    finally:
        sock.close()

    if outcome is not None:
        outcome["resets"] = list(resets.values())
        outcome["closed"] = terminated.error_code if terminated is not None else None
        return [answers[sid] for sid in streams if sid in answers]
    if terminated is not None and len(answers) < len(queries):
        sys.exit("DoQ: connection terminated (%s: %s)"
                 % (terminated.error_code, terminated.reason_phrase))
    if len(answers) < len(queries):
        sys.exit("DoQ: timed out with %d/%d answers" % (len(answers), len(queries)))
    return [answers[sid] for sid in streams]


def doq_handshake_rejected(host, port, alpn, source=None, timeout=10.0):
    """Fail unless a QUIC handshake offering `alpn` is refused by the server."""
    try:
        doq_exchange(host, port, [build_query("a.ftl")], source=source, alpn=alpn,
                     timeout=timeout)
    except SystemExit as exc:
        msg = str(exc.code) if exc.code is not None else ""
        if msg.startswith("SKIP:"):
            raise
        return  # terminated or timed out: the server refused it, as required
    sys.exit("DoQ: handshake with ALPN %r was accepted, expected refusal" % alpn)


class DoqConn:
    """One DoQ client connection pumped by hand, for the tests that need exact
    control over when each stream is opened, or several connections at once."""

    def __init__(self, host, port, source=None):
        QuicConfiguration, QuicConnection, self.events = _doq_import()
        cfg = QuicConfiguration(is_client=True, alpn_protocols=["doq"])
        cfg.verify_mode = ssl.CERT_NONE
        cfg.server_name = "pi.hole"
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self.sock = socket.socket(family, socket.SOCK_DGRAM)
        self.sock.setblocking(False)
        if source:
            self.sock.bind((source, 0))
        self.conn = QuicConnection(configuration=cfg)
        self.conn.connect((host, port), now=time.monotonic())
        self.handshaked = False
        self.closed = None  # error code of the connection close, once it ended
        self.closed_at = None
        self.bufs = {}
        self.answers = {}   # stream id -> answer
        self.resets = {}    # stream id -> application error code
        self.flush()

    def flush(self):
        for data, dest in self.conn.datagrams_to_send(now=time.monotonic()):
            try:
                self.sock.sendto(data, dest)
            except OSError:
                pass

    def pump(self, wait=0.01):
        if select.select([self.sock], [], [], wait)[0]:
            while True:
                try:
                    data, src = self.sock.recvfrom(65536)
                except BlockingIOError:
                    break
                self.conn.receive_datagram(data, src, now=time.monotonic())
        timer = self.conn.get_timer()
        if timer is not None and time.monotonic() >= timer:
            self.conn.handle_timer(now=time.monotonic())
        while True:
            event = self.conn.next_event()
            if event is None:
                break
            if isinstance(event, self.events.HandshakeCompleted):
                self.handshaked = True
            elif isinstance(event, self.events.ConnectionTerminated):
                self.closed = event.error_code
                self.closed_at = time.monotonic()
            elif isinstance(event, self.events.StreamReset):
                self.resets[event.stream_id] = event.error_code
            elif isinstance(event, self.events.StreamDataReceived):
                buf = self.bufs.setdefault(event.stream_id, bytearray())
                buf.extend(event.data)
                alen = (buf[0] << 8) | buf[1] if len(buf) >= 2 else -1
                if 0 <= alen <= len(buf) - 2:
                    self.answers.setdefault(event.stream_id, bytes(buf[2:2 + alen]))
        self.flush()

    def ignore(self, min_len, timeout):
        """Drop whatever arrives, as if it was lost on the way, until a datagram
        of at least min_len bytes was dropped or timeout passed. Returns how
        many such datagrams were dropped (0 or 1)."""
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if select.select([self.sock], [], [], end - time.monotonic())[0]:
                try:
                    data, _ = self.sock.recvfrom(65536)
                except BlockingIOError:
                    continue
                if len(data) >= min_len:
                    return 1
        return 0

    def wait(self, cond, timeout):
        """Pump until cond() holds, the connection ended or timeout passed."""
        end = time.monotonic() + timeout
        while not cond() and self.closed is None and time.monotonic() < end:
            self.pump()
        return cond()

    def send(self, data, fin=True):
        sid = self.conn.get_next_available_stream_id()
        self.conn.send_stream_data(sid, data, end_stream=fin)
        self.flush()
        return sid

    def done(self, sid):
        return sid in self.answers or sid in self.resets

    def close(self):
        try:
            self.conn.close()
            self.flush()
        finally:
            self.sock.close()


def doq_connect(host, port, source=None):
    c = DoqConn(host, port, source)
    if not c.wait(lambda: c.handshaked, 10):
        sys.exit("DoQ: no handshake")
    return c


def doq_refused(host, port, sources, count, last):
    """Open count connections from each address in sources, then one more from
    last, and keep all of them pumped until 3 s after the last one's handshake.
    Returns how many of the first ones are still open then, and the close code
    the last one ended with (None if it did not end)."""
    kept, c = [], None
    try:
        for source in sources:
            for _ in range(count):
                kept.append(doq_connect(host, port, source))
        c = DoqConn(host, port, last)
        end = time.monotonic() + 10
        while not c.handshaked and c.closed is None and time.monotonic() < end:
            for k in kept + [c]:
                k.pump(0.002)
        end = time.monotonic() + 3
        while time.monotonic() < end:
            for k in kept + [c]:
                k.pump(0.002)
        return sum(1 for k in kept if k.closed is None), c.closed
    finally:
        for k in kept + ([c] if c is not None else []):
            k.close()


def doq_busy_error(host, port, qname, source, count):
    """Ask count queries one after the other on one connection, then one more
    whose answer is lost on the way and so not acknowledged, and then one with a
    non-zero Message ID. Returns the close code the connection ended with (None
    if it did not end within 3 s). Fails if no answer was lost, as the close
    then does not have to wait for one."""
    c = doq_connect(host, port, source)
    query = b"\x00\x00" + build_query(qname)[2:]
    try:
        for _ in range(count):
            sid = c.send(struct.pack("!H", len(query)) + query)
            c.wait(lambda: c.done(sid), 10)
        c.send(struct.pack("!H", len(query)) + query)
        # The answer repeats the query and adds QUIC overhead (header, frame,
        # 16-byte AEAD tag), so a datagram this large is more than an ACK
        if c.ignore(2 + len(query) + 32, 5) == 0:
            sys.exit("DoQ: no answer arrived to be lost")
        c.send(struct.pack("!H", len(query)) + b"\x12\x34" + query[2:])
        c.wait(lambda: False, 3)
        return c.closed
    finally:
        c.close()


def doq_pipeline(host, port, qname, source, expected_ip, count, window):
    """Ask count queries on one connection, at most window of them in flight.
    Returns how many were answered, how many were reset and the close code the
    connection ended with (None if it did not end within 1 s of the last
    answer or reset; a close of the server arrives well within that)."""
    c = doq_connect(host, port, source)
    query = b"\x00\x00" + build_query(qname)[2:]
    framed = struct.pack("!H", len(query)) + query
    sent, inflight = 0, []
    last = time.monotonic()
    try:
        while c.closed is None and (sent < count or inflight) and time.monotonic() - last < 3:
            while sent < count and len(inflight) < window:
                inflight.append(c.send(framed))
                sent += 1
            c.pump()
            for sid in [s for s in inflight if c.done(s)]:
                inflight.remove(sid)
                last = time.monotonic()
        c.wait(lambda: False, 1 - (time.monotonic() - last))
        for answer in c.answers.values():
            validate(answer, expected_ip, qid=0)
        closed = c.closed if c.closed is not None and c.closed_at - last <= 1 else None
        return len(c.answers), len(c.resets), closed
    finally:
        c.close()


def doq_hold(host, port, qname, source, expected_ip, holder):
    """From holder, open 16 streams on each of two connections and send only one
    byte on each, as a client holding stream slots would. Then ask one query
    from source. Returns whether it was answered within 3 s, and the reset codes
    of the held streams reset in the first wave: from the first reset, within 8 s
    of opening them, until 1 s later. The streams FTL accepted in one go share a
    read deadline, the ones it accepts after that are reset seconds later."""
    held = []
    try:
        for _ in range(2):
            held.append(doq_connect(host, port, holder))
            for _ in range(16):
                held[-1].send(b"\x00", fin=False)
        start = time.monotonic()
        while time.monotonic() - start < 0.5:
            for c in held:
                c.pump(0.01)
        v = doq_connect(host, port, source)
        try:
            query = b"\x00\x00" + build_query(qname)[2:]
            sid = v.send(struct.pack("!H", len(query)) + query)
            answered = v.wait(lambda: sid in v.answers, 3)
            if answered:
                validate(v.answers[sid], expected_ip, qid=0)
        finally:
            v.close()
        while time.monotonic() - start < 8 and not any(c.resets for c in held):
            for c in held:
                c.pump(0.01)
        settle = time.monotonic() + 1
        while time.monotonic() < settle:
            for c in held:
                c.pump(0.01)
        return answered, [code for c in held for code in c.resets.values()]
    finally:
        for c in held:
            c.close()


def doq_pump_all(conns, secs):
    """Pump every connection in conns for secs seconds."""
    end = time.monotonic() + secs
    while time.monotonic() < end:
        for c in conns:
            c.pump(0.002)


def doq_waiting(host, port, qname, source, expected_ip, count):
    """Open 16 streams that send only one byte on one connection from source,
    holding all of its stream slots, then ask count queries, half of them on
    that connection and half on a second one from source. All of them have to
    wait for a slot. Returns how many of the queries were answered within 8 s,
    and the reset codes of those reset within 1 s of sending them, long before
    the held streams reach their read deadline."""
    conns = [doq_connect(host, port, source), doq_connect(host, port, source)]
    query = b"\x00\x00" + build_query(qname)[2:]
    framed = struct.pack("!H", len(query)) + query
    try:
        for _ in range(16):
            conns[0].send(b"\x00", fin=False)
        doq_pump_all(conns, 0.3)
        sids = [(conns[0], conns[0].send(framed)) for _ in range(count // 2)]
        doq_pump_all(conns, 0.3)
        sids += [(conns[1], conns[1].send(framed)) for _ in range(count - count // 2)]
        doq_pump_all(conns, 1)
        early = [c.resets[s] for c, s in sids if s in c.resets]
        end = time.monotonic() + 8
        while time.monotonic() < end and not all(c.done(s) for c, s in sids):
            for c in conns:
                c.pump(0.002)
        for c, s in sids:
            if s in c.answers:
                validate(c.answers[s], expected_ip, qid=0)
        return sum(1 for c, s in sids if s in c.answers), early
    finally:
        for c in conns:
            c.close()


def doq_waiting_all(host, port, qname, holders, waiters, count):
    """From each address in holders, open 16 streams that send only one byte,
    which together take every stream slot of the listener. Then ask count
    queries from each address in waiters, one address after the other, all of
    which have to wait for a slot. Returns how many queries of each waiter were
    reset within 0.3 s of sending them, long before the held streams reach
    their read deadline."""
    held = [doq_connect(host, port, h) for h in holders]
    waiting = [doq_connect(host, port, w) for w in waiters]
    query = b"\x00\x00" + build_query(qname)[2:]
    framed = struct.pack("!H", len(query)) + query
    every = held + waiting
    try:
        for c in held:
            for _ in range(16):
                c.send(b"\x00", fin=False)
        doq_pump_all(every, 0.3)
        early = []
        for c in waiting:
            sids = [c.send(framed) for _ in range(count)]
            doq_pump_all(every, 0.3)
            early.append(sum(1 for s in sids if s in c.resets))
        return early
    finally:
        for c in every:
            c.close()


def doq_ask_many(c, framed, count):
    """Ask count queries on connection c, at most 8 at a time."""
    sent, inflight = 0, []
    end = time.monotonic() + 60
    while (sent < count or inflight) and c.closed is None and time.monotonic() < end:
        while sent < count and len(inflight) < 8:
            inflight.append(c.send(framed))
            sent += 1
        c.pump()
        inflight = [s for s in inflight if not c.done(s)]


def doq_drain(host, port, qname, source, expected_ip, budget):
    """On one connection, ask budget - 16 queries, at most 8 at a time, then
    open 15 streams that send only one byte and ask one more query, which
    makes budget streams taken. Then ask 8 more queries, which have to wait
    while the 15 streams hold their slots until their read deadline. Returns
    whether the query that made budget was answered, how many of the 8 were
    answered within 1 s of sending them and how many before the connection
    ended (within 10 s), and the close code it ended with."""
    c = doq_connect(host, port, source)
    query = b"\x00\x00" + build_query(qname)[2:]
    framed = struct.pack("!H", len(query)) + query
    try:
        doq_ask_many(c, framed, budget - 16)
        for _ in range(15):
            c.send(b"\x00", fin=False)
        last = c.send(framed)
        c.wait(lambda: c.done(last), 1)
        c.wait(lambda: False, 0.3)
        sids = [c.send(framed) for _ in range(8)]
        c.wait(lambda: False, 1)
        early = sum(1 for s in sids if s in c.answers)
        c.wait(lambda: False, 10)
        for s in sids:
            if s in c.answers:
                validate(c.answers[s], expected_ip, qid=0)
        return last in c.answers, early, sum(1 for s in sids if s in c.answers), c.closed
    finally:
        c.close()


def doq_budget_burst(host, port, qname, source, expected_ip, first, count):
    """On one connection, ask first queries, at most 8 at a time, and then
    count more at once. Returns how many of those count were answered and how
    many reset, waiting until all of them are done, the connection ended or
    20 s passed."""
    c = doq_connect(host, port, source)
    query = b"\x00\x00" + build_query(qname)[2:]
    framed = struct.pack("!H", len(query)) + query
    try:
        doq_ask_many(c, framed, first)
        sids = [c.send(framed) for _ in range(count)]
        c.wait(lambda: all(c.done(s) for s in sids), 20)
        for s in sids:
            if s in c.answers:
                validate(c.answers[s], expected_ip, qid=0)
        return sum(1 for s in sids if s in c.answers), sum(1 for s in sids if s in c.resets)
    finally:
        c.close()


def doq_retire_queued(host, port, qname, source, expected_ip, budget, count):
    """On one connection, ask budget - 16 queries, at most 8 at a time, and
    open 15 streams that send only one byte, which hold all but one stream slot
    of source until their read deadline. Then ask count queries in a single
    datagram: the first one makes budget streams taken, and the others have to
    wait. Returns how many of the count were answered and the close code the
    connection ended with, within 10 s."""
    c = doq_connect(host, port, source)
    query = b"\x00\x00" + build_query(qname)[2:]
    framed = struct.pack("!H", len(query)) + query
    try:
        doq_ask_many(c, framed, budget - 16)
        for _ in range(15):
            c.send(b"\x00", fin=False)
        c.wait(lambda: False, 0.3)
        sids = []
        for _ in range(count):
            sid = c.conn.get_next_available_stream_id()
            c.conn.send_stream_data(sid, framed, end_stream=True)
            sids.append(sid)
        c.flush()
        c.wait(lambda: False, 10)
        for s in sids:
            if s in c.answers:
                validate(c.answers[s], expected_ip, qid=0)
        return sum(1 for s in sids if s in c.answers), c.closed
    finally:
        c.close()


def doq_retire_flood(host, port, qname, source, budget, count):
    """On one connection, ask budget - 16 queries, at most 8 at a time, then
    open 16 streams that send only one byte, which makes budget streams taken
    and holds every stream slot of source until the read deadline. Then ask
    count more queries at once. Returns the close code the connection ended
    with within 1.5 s of sending them, long before the held streams reach their
    read deadline (None if it did not end by then)."""
    c = doq_connect(host, port, source)
    query = b"\x00\x00" + build_query(qname)[2:]
    framed = struct.pack("!H", len(query)) + query
    try:
        doq_ask_many(c, framed, budget - 16)
        for _ in range(16):
            c.send(b"\x00", fin=False)
        c.wait(lambda: False, 0.3)
        for _ in range(count):
            c.send(framed)
        c.wait(lambda: False, 1.5)
        return c.closed
    finally:
        c.close()


def doq_cycle(host, port, source):
    """Open 100 streams that send only one byte on one connection from source.
    Then keep 100 such streams open on a second connection from source,
    opening a new one for every one reset, for at most 10 s. Returns the close
    code the second connection ended with (None if it did not end) and how
    many of its streams were reset before that."""
    hold = doq_connect(host, port, source)
    c = doq_connect(host, port, source)
    opened = 0
    try:
        for _ in range(100):
            hold.send(b"\x00", fin=False)
        doq_pump_all([hold, c], 0.3)
        end = time.monotonic() + 10
        while c.closed is None and time.monotonic() < end:
            while opened - len(c.resets) < 100:
                c.conn.send_stream_data(c.conn.get_next_available_stream_id(), b"\x00",
                                        end_stream=False)
                opened += 1
            c.flush()
            c.pump(0.001)
            hold.pump(0)
        return c.closed, len(c.resets)
    finally:
        hold.close()
        c.close()


def doh_proxy(host, port, qname, client_ip, source, method="POST", pad=0, drip=0.0, ssl=True,
              qtype=1):
    """Plaintext DoH request as a reverse proxy at address source sends it: a
    PROXY v2 header announcing client_ip, over TLS unless ssl is False. POST
    carries the query as body, any other method as the GET "dns" parameter.
    Returns (HTTP status, lowercased response headers, body)."""
    query = build_query(qname, qtype)
    if method == "POST":
        req = (b"POST /dns-query HTTP/1.1\r\nHost: pi.hole\r\n"
               b"Content-Type: application/dns-message\r\n"
               b"Content-Length: " + str(len(query)).encode() + b"\r\n"
               b"Connection: close\r\n\r\n" + query)
    else:
        dns = base64.urlsafe_b64encode(query).rstrip(b"=")
        req = (method.encode() + b" /dns-query?dns=" + dns + b" HTTP/1.1\r\n"
               b"Host: pi.hole\r\nConnection: close\r\n\r\n")
    return proxy_request(host, port, client_ip, source, req, pad, drip, ssl)


def proxy_request(host, port, client_ip, source, req, pad=0, drip=0.0, ssl=True):
    """Send req from address source behind a PROXY v2 header announcing
    client_ip (IPv4 or IPv6), over TLS unless ssl is False. Returns (HTTP
    status, lowercased response headers, body). pad adds another TLV of that
    many bytes, drip sends the header after its fixed 16 bytes one byte per
    drip seconds. A connection closed without an answer reports status "none"."""
    if ":" in client_ip:
        # TCP over IPv6, an IPv4 destination as ::ffff:a.b.c.d
        dest = host if ":" in host else "::ffff:" + host
        family = 0x21
        addrs = (socket.inet_pton(socket.AF_INET6, client_ip) + socket.inet_pton(socket.AF_INET6, dest) +
                 struct.pack("!HH", 40000, port))
    else:
        family = 0x11
        addrs = socket.inet_aton(client_ip) + socket.inet_aton(host) + struct.pack("!HH", 40000, port)
    # PP2_TYPE_SSL (client=SSL or plain, verify=0)
    tlvs = bytes([0x20, 0x00, 0x05, 0x01 if ssl else 0x00, 0, 0, 0, 0])
    if pad:
        tlvs += bytes([0xE1]) + struct.pack("!H", pad) + bytes(pad)
    body = addrs + tlvs
    hdr = b"\r\n\r\n\x00\r\nQUIT\n" + bytes([0x21, family]) + struct.pack("!H", len(body)) + body
    resp = b""
    with socket.create_connection((host, port), timeout=5, source_address=(source, 0)) as s:
        try:
            if drip:
                s.sendall(hdr[:16])
                for i in range(16, len(hdr)):
                    s.sendall(hdr[i:i + 1])
                    time.sleep(drip)
                s.sendall(req)
            else:
                s.sendall(hdr + req)
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                resp += chunk
        except OSError:
            pass
    if not resp:
        return "none", {}, b""
    head, _, payload = resp.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status = lines[0].split(" ", 2)[1]
    headers = {}
    for line in lines[1:]:
        name, _, value = line.partition(":")
        headers[name.strip().lower()] = value.strip()
    return status, headers, payload


def _h1_ctx():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(["http/1.1"])
    return ctx


def h1_doh(host, port, how):
    """Send a DoH GET over HTTP/1.1 with the Content-Length or Connection field
    how names. The first three carry a second DoH GET as their body. Returns the
    status and Connection header of each response until FTL closes the
    connection or 3 s pass."""
    dns = base64.urlsafe_b64encode(build_query("a.ftl")).rstrip(b"=")
    get = b"GET /dns-query?dns=" + dns + b" HTTP/1.1\r\nHost: pi.hole\r\n"
    tail = get + b"Connection: close\r\n\r\n"
    n = str(len(tail)).encode()
    fields = {
        "padded": b"Content-Length: " + n.rjust(24, b"0") + b"\r\n",
        "twice": b"Content-Length: " + n + b"\r\nContent-Length: 0\r\n",
        "negative": b"Content-Length: -" + n + b"\r\n",
        "ows": b"Content-Length: 0 \t\r\nConnection: close\r\n",
        "close": b"Connection: keep-alive, close\r\n",
    }
    req = get + fields[how] + b"\r\n"
    if how in ("padded", "twice", "negative"):
        req += tail
    data = b""
    with socket.create_connection((host, port), timeout=1) as raw:
        with _h1_ctx().wrap_socket(raw, server_hostname="pi.hole") as conn:
            conn.sendall(req)
            end = time.monotonic() + 3
            while time.monotonic() < end:
                try:
                    chunk = conn.recv(65536)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if not chunk:
                    break
                data += chunk
    out = []
    while b"\r\n\r\n" in data:
        head, _, data = data.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        headers = {}
        for line in lines[1:]:
            name, _, value = line.partition(":")
            headers[name.strip().lower()] = value.strip()
        data = data[int(headers.get("content-length", "0")):]
        out.append("%s %s" % (lines[0].split(" ", 2)[1], headers.get("connection", "-")))
    return out


def h1_drip(host, port, secs):
    """Send a request over HTTP/1.1 and read its response, then start a TLS
    record and send one byte of it per second. Returns after how many seconds
    FTL closed the connection, or None if it did not within secs."""
    with socket.create_connection((host, port), timeout=5) as raw:
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        tls = _h1_ctx().wrap_bio(incoming, outgoing, server_hostname="pi.hole")

        def pump(op):
            while True:
                try:
                    return op()
                except ssl.SSLWantReadError:
                    raw.sendall(outgoing.read())
                    chunk = raw.recv(65536)
                    if not chunk:
                        raise ConnectionError("closed before the response")
                    incoming.write(chunk)
        pump(tls.do_handshake)
        tls.write(b"GET /api/info/login HTTP/1.1\r\nHost: pi.hole\r\n\r\n")
        raw.sendall(outgoing.read())
        resp = b""
        while b"\r\n\r\n" not in resp:
            resp += pump(lambda: tls.read(65536))
        # Header of a 1000 byte application data record
        raw.sendall(b"\x17\x03\x03\x03\xe8")
        raw.settimeout(1)
        start = time.monotonic()
        while time.monotonic() - start < secs:
            try:
                raw.sendall(b"\x00")
                if not raw.recv(65536):
                    return time.monotonic() - start
            except socket.timeout:
                pass
            except OSError:
                return time.monotonic() - start
    return None


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: dotdoh_query.py <emit|emitpad|emitqr|emiturl|slowserver|check|tcpkeep|tcpcross|dot|dotqr|dotmulti|dotgarbage|"
                 "forge|dotcert|doh2order|doh3|doq|doqnodata|doqmulti|doqgarbage|doqerror|doqalpn|"
                 "dohproxy|dohproxyget|dohproxyplain|dohproxypad|dohproxydrip|dohproxyerror|dohproxymethod|proxyget> ...")
    cmd = sys.argv[1]

    if cmd == "emit":
        _, _, domain, outfile = sys.argv[:4]
        qtype = int(sys.argv[4]) if len(sys.argv) > 4 else 1
        with open(outfile, "wb") as f:
            f.write(build_query(domain, qtype))
    elif cmd == "emitpad":
        _, _, domain, size, outfile = sys.argv[:5]
        with open(outfile, "wb") as f:
            f.write(build_padded_query(domain, int(size)))
    elif cmd == "slowserver":
        _, _, port, delay_ms, readyfile, secs = sys.argv[:6]
        slow_server(int(port), int(delay_ms), readyfile, float(secs))
    elif cmd == "emitqr":
        # A message with the QR (response) bit set, which is not a query.
        _, _, domain, outfile = sys.argv[:4]
        q = bytearray(build_query(domain))
        q[2] |= 0x80
        with open(outfile, "wb") as f:
            f.write(bytes(q))
    elif cmd == "tcpkeep":
        _, _, host, port, count, suffix = sys.argv[:6]
        rcodes = tcp_keep(host, int(port), int(count), suffix)
        # NOERROR or NXDOMAIN came from the upstream, anything else did not
        ok = sum(1 for r in rcodes if r in (0, 3))
        print("%d/%d answered %s" % (ok, len(rcodes), rcodes))
    elif cmd == "tcpcross":
        _, _, hold, wait, count, domain = sys.argv[:7]
        rcode, secs, closed = tcp_cross(hold, wait, int(count), domain)
        print("waiter rcode %d after %.2f s, %d idle closed" % (rcode, secs, closed))
    elif cmd == "emiturl":
        # Unpadded base64url of the query, for a DoH GET ?dns= parameter.
        _, _, domain = sys.argv[:3]
        sys.stdout.write(base64.urlsafe_b64encode(build_query(domain)).rstrip(b"=").decode())
    elif cmd == "check":
        _, _, infile, expected_ip = sys.argv[:4]
        with open(infile, "rb") as f:
            validate(f.read(), expected_ip)
        print("OK")
    elif cmd == "checkcount":
        # A complete (not truncated) positive answer with this many records
        _, _, infile, count = sys.argv[:4]
        with open(infile, "rb") as f:
            answer = f.read()
        check_count(answer, int(count), 0x1234)
        print("OK")
    elif cmd == "dotcount":
        _, _, host, port, domain, source, cafile, qtype, count = sys.argv[:9]
        answer = dot_exchange(host, int(port), domain, source, cafile, qtype=int(qtype))
        check_count(answer, int(count), 0x1234)
        print("OK")
    elif cmd == "doqcount":
        _, _, host, port, domain, source, qtype, count = sys.argv[:8]
        query = build_query(domain, int(qtype))
        query = b"\x00\x00" + query[2:]
        answers = doq_exchange(host, int(port), [query], source=source)
        check_count(answers[0], int(count), 0)
        print("OK")
    elif cmd == "dot":
        _, _, host, port, domain, source, cafile, expected_ip = sys.argv[:8]
        answer = dot_exchange(host, int(port), domain, source, cafile)
        validate(answer, expected_ip)
        print("OK")
    elif cmd == "dotqr":
        _, _, host, port, domain, source, cafile = sys.argv[:7]
        q = bytearray(build_query(domain))
        q[2] |= 0x80
        answer = dot_exchange(host, int(port), domain, source, cafile, query=bytes(q))
        print("RCODE=%d" % (answer[3] & 0x0F))
    elif cmd == "dotnodata":
        _, _, host, port, domain, source, cafile = sys.argv[:7]
        answer = dot_exchange(host, int(port), domain, source, cafile, qtype=28)
        validate_nodata(answer)
        print("OK")
    elif cmd == "dotmulti":
        _, _, host, port, domain, source, cafile, expected_ip, count = sys.argv[:9]
        answers = dot_exchange_multi(host, int(port), domain, source, cafile, int(count))
        if len(answers) != int(count):
            sys.exit("DoT keep-alive: got %d/%s answers" % (len(answers), count))
        for a in answers:
            validate(a, expected_ip)
        print("OK")
    elif cmd == "dotpipeline":
        # <host> <port> <source> <cafile> <name>...
        print(*dot_pipeline(sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5], sys.argv[6:]))
    elif cmd == "dotgarbage":
        _, _, host, port, source, cafile = sys.argv[:6]
        dot_garbage(host, int(port), source, cafile)
        print("OK")
    elif cmd == "forge":
        _, _, host, port, domain, source, fake_ip = sys.argv[:7]
        dns_udp(host, int(port), build_forged_query(domain, fake_ip), source)
        print("OK")
    elif cmd == "dotcert":
        _, _, host, port, source, expected_pem = sys.argv[:6]
        dot_peercert(host, int(port), source, expected_pem)
        print("OK")
    elif cmd in ("dohproxy", "dohproxyget", "dohproxyplain"):
        # dohproxyget also prints the Cache-Control header of the answer,
        # dohproxyplain announces a client that did not use TLS
        _, _, host, port, domain, client_ip, source, expected_ip = sys.argv[:8]
        method = "GET" if cmd == "dohproxyget" else "POST"
        status, headers, answer = doh_proxy(host, int(port), domain, client_ip, source, method,
                                            ssl=cmd != "dohproxyplain")
        if status != "200":
            print("HTTP %s" % status)
            return
        validate(answer, expected_ip)
        print("OK")
        if cmd == "dohproxyget":
            print("cache-control: %s" % headers.get("cache-control", ""))
    elif cmd == "dohproxynodata":
        _, _, host, port, domain, client_ip, source = sys.argv[:8]
        status, _, answer = doh_proxy(host, int(port), domain, client_ip, source, qtype=28)
        if status != "200":
            print("HTTP %s" % status)
            return
        validate_nodata(answer)
        print("OK")
    elif cmd in ("dohproxypad", "dohproxydrip"):
        # dohproxy with another TLV of <arg> bytes, or with the header after its
        # fixed part dripped one byte per <arg> seconds
        _, _, host, port, domain, client_ip, source, expected_ip, arg = sys.argv[:10]
        if cmd == "dohproxypad":
            status, _, answer = doh_proxy(host, int(port), domain, client_ip, source, pad=int(arg))
        else:
            status, _, answer = doh_proxy(host, int(port), domain, client_ip, source, drip=float(arg))
        if status != "200":
            print("HTTP %s" % status)
            return
        validate(answer, expected_ip)
        print("OK")
    elif cmd == "proxyget":
        # Status of a GET of any path behind the PROXY v2 header
        _, _, host, port, path, client_ip, source = sys.argv[:8]
        req = ("GET %s HTTP/1.1\r\nHost: pi.hole\r\nConnection: close\r\n\r\n" % path).encode()
        status, _, _ = proxy_request(host, int(port), client_ip, source, req)
        print("HTTP %s" % status)
    elif cmd == "h1doh":
        _, _, host, port, how = sys.argv[:5]
        print(", ".join(h1_doh(host, int(port), how)))
    elif cmd == "h1drip":
        _, _, host, port, secs = sys.argv[:5]
        elapsed = h1_drip(host, int(port), float(secs))
        print("open after %s s" % secs if elapsed is None else "closed after %d s" % elapsed)
    elif cmd == "dohproxyerror":
        # Status, Content-Type and first body line of a refused request
        _, _, host, port, domain, client_ip, source = sys.argv[:8]
        status, headers, body = doh_proxy(host, int(port), domain, client_ip, source)
        print("HTTP %s type=%s body=%s" % (status, headers.get("content-type", ""),
                                          body.decode("latin-1").split("\n")[0]))
    elif cmd == "dohproxymethod":
        # Status, Allow header and body length of a request with any method
        _, _, host, port, method, domain, client_ip, source = sys.argv[:9]
        status, headers, body = doh_proxy(host, int(port), domain, client_ip, source, method)
        print("HTTP %s allow=%s body=%d" % (status, headers.get("allow", ""), len(body)))
    elif cmd == "doh2order":
        _, _, host, port, source, cafile, ip = sys.argv
        doh2_order(host, int(port), source, cafile, ip)
    elif cmd == "doh3":
        _, _, host, port, domain, expected_ip = sys.argv[:6]
        doh3(host, int(port), domain, expected_ip, int(sys.argv[6]) if len(sys.argv) > 6 else 0)
        print("OK")
    elif cmd == "doh3nodata":
        _, _, host, port, domain = sys.argv[:5]
        doh3(host, int(port), domain, None, qtype=28)
        print("OK")
    elif cmd == "slowdns":
        _, _, port, delay_ms, readyfile, secs = sys.argv[:6]
        logfile = sys.argv[6] if len(sys.argv) > 6 and sys.argv[6] != "-" else None
        optfile = sys.argv[7] if len(sys.argv) > 7 else None
        slow_dns(int(port), int(delay_ms), readyfile, float(secs), logfile, optfile)
    elif cmd == "doh3fair":
        _, _, host, port, suffix, sources, count, domain = sys.argv[:8]
        status, elapsed, answered = doh3_fair(host, int(port), suffix, int(sources),
                                              int(count), domain)
        print("last client %s after %.2f s, the others %d/%d answered"
              % (status, elapsed, answered, int(sources) * int(count)))
    elif cmd == "doh3abandon":
        _, _, host, port, suffix, count, how, domain = sys.argv[:8]
        print(doh3_abandon(host, int(port), suffix, int(count), how, domain))
    elif cmd == "doh3limit":
        _, _, host, port = sys.argv[:4]
        print("answered %d before and %d after" % doh3_limit(host, int(port)))
    elif cmd == "h3unread":
        _, _, host, port = sys.argv[:4]
        print("%d allowed" % h3_unread(host, int(port)))
    elif cmd == "h3refused":
        _, _, host, port, source, count = sys.argv[:6]
        print("kept %d open, closed %s" % h3_refused(host, int(port), source, int(count)))
    elif cmd == "h3closed":
        _, _, host, port, readyfile, secs = sys.argv[:6]
        print("closed %s" % h3_closed(host, int(port), readyfile, float(secs)))
    elif cmd == "doh3cancel":
        _, _, host, port, how = sys.argv[:5]
        print(doh3_cancel(host, int(port), how))
    elif cmd == "doq":
        # RFC 9250 Sec. 4.2.1: a DoQ query carries Message ID 0.
        _, _, host, port, domain, source, expected_ip = sys.argv[:7]
        query = build_query(domain)
        query = b"\x00\x00" + query[2:]
        answers = doq_exchange(host, int(port), [query], source=source)
        validate(answers[0], expected_ip, qid=0)
        print("OK")
    elif cmd == "doqnodata":
        # Cross-family pi.hole over DoQ: with the connected-address hint conveyed,
        # the family the client did not connect over is answered NODATA. Without
        # the hint the answer falls back to the loopback handoff's interface and
        # leaks ::1 (or 127.0.0.1), so this is what proves the hint arrives.
        _, _, host, port, domain, source = sys.argv[:6]
        query = b"\x00\x00" + build_query(domain, qtype=28)[2:]
        answers = doq_exchange(host, int(port), [query], source=source)
        validate_nodata(answers[0])
        print("OK")
    elif cmd == "doqmulti":
        # Several queries multiplexed on one QUIC connection, each on its own
        # bidirectional stream - the DoQ equivalent of DoT keep-alive.
        _, _, host, port, domain, source, expected_ip, count = sys.argv[:8]
        query = b"\x00\x00" + build_query(domain)[2:]
        answers = doq_exchange(host, int(port), [query] * int(count), source=source)
        if len(answers) != int(count):
            sys.exit("DoQ: got %d/%s answers" % (len(answers), count))
        for a in answers:
            validate(a, expected_ip, qid=0)
        print("OK")
    elif cmd == "doqgarbage":
        # A framed but non-DNS message must not wedge the listener.
        _, _, host, port, source = sys.argv[:5]
        try:
            doq_exchange(host, int(port), [b"\xde\xad\xbe\xef" * 4], source=source,
                         timeout=8.0)
        except SystemExit as exc:
            msg = str(exc.code) if exc.code is not None else ""
            if msg.startswith("SKIP:"):
                raise
            # No answer (or a reset stream) is a perfectly good outcome here; the
            # follow-up query in the bats test proves the listener still serves.
        print("OK")
    elif cmd == "doqerror":
        # RFC 9250 Sec. 4.3: a query the server cannot serve gets a stream reset
        # or connection close with a DoQ error code, never a bare teardown
        _, _, host, port, kind, source, expected = sys.argv[:7]
        query = b"\x00\x00" + build_query("a.ftl")[2:]
        if kind == "msgid":
            query = b"\x12\x34" + query[2:]   # Sec. 4.2.1: the ID MUST be 0
        elif kind == "short":
            query = query[:4]                  # shorter than a DNS header
        elif kind == "qr":
            query = query[:2] + bytes([query[2] | 0x80]) + query[3:]   # not a query
        elif kind == "unattributable":
            # An OPT RR that is not the last record cannot carry the client option
            query = query[:10] + struct.pack("!H", 2) + query[12:]
            query += b"\x00" + struct.pack("!HHIH", 41, 4096, 0, 0)
            query += b"\x00" + struct.pack("!HHIH", 1, 1, 0, 4) + bytes([1, 2, 3, 4])
        else:
            sys.exit("unknown kind: %s" % kind)
        outcome = {}
        doq_exchange(host, int(port), [query], source=source, timeout=8.0, outcome=outcome)
        got = ("reset:%d" % outcome["resets"][0]) if outcome["resets"] else \
              ("close:%d" % outcome["closed"]) if outcome["closed"] is not None else "none"
        if got != expected:
            sys.exit("DoQ: got %s, expected %s" % (got, expected))
        print("OK")
    elif cmd == "doqalpn":
        # QUIC mandates ALPN and RFC 9250 Sec. 4.1 defines exactly one token for
        # DoQ, so a client offering something else must be refused.
        _, _, host, port, alpn, source = sys.argv[:6]
        doq_handshake_rejected(host, int(port), alpn, source=source)
        print("OK")
    elif cmd == "doqrefused":
        # A connection beyond the connection caps learns that it was refused.
        # <sources> is a comma-separated list, [last] defaults to its first one
        _, _, host, port, sources, count = sys.argv[:6]
        sources = sources.split(",")
        last = sys.argv[6] if len(sys.argv) > 6 else sources[0]
        kept, closed = doq_refused(host, int(port), sources, int(count), last)
        print("kept %d open, closed %s" % (kept, closed))
    elif cmd == "doqbusyerror":
        # A protocol error on a connection with an answer not acknowledged yet
        # must still reach the client as a connection close with that code
        _, _, host, port, domain, source, count = sys.argv[:7]
        print("closed %s" % doq_busy_error(host, int(port), domain, source, int(count)))
    elif cmd == "doqpipeline":
        # <count> queries on one connection, at most <window> of them in flight
        _, _, host, port, domain, source, expected_ip, count, window = sys.argv[:9]
        answered, reset, closed = doq_pipeline(host, int(port), domain, source, expected_ip,
                                               int(count), int(window))
        print("answered %d reset %d closed %s" % (answered, reset, closed))
    elif cmd == "doqhold":
        # One client holding many streams must leave slots for another, and
        # streams that never deliver their query must not hold one for long
        _, _, host, port, domain, source, expected_ip, holder = sys.argv[:8]
        answered, codes = doq_hold(host, int(port), domain, source, expected_ip, holder)
        print("other client answered %s, %d held streams reset with codes %s"
              % (answered, len(codes), sorted(set(codes))))
    elif cmd == "doqwaiting":
        # Queries beyond the stream slots of a client wait for one, but only
        # as many as may wait for a slot; the others are reset right away
        _, _, host, port, domain, source, expected_ip, count = sys.argv[:8]
        answered, early = doq_waiting(host, int(port), domain, source, expected_ip, int(count))
        print("answered %d, %d reset at once with codes %s"
              % (answered, len(early), sorted(set(early))))
    elif cmd == "doqwaitingall":
        # Only as many queries may wait for a slot across all addresses as
        # the listener allows; the others are reset right away
        _, _, host, port, domain, holders, waiters, count = sys.argv[:8]
        early = doq_waiting_all(host, int(port), domain, holders.split(","),
                                waiters.split(","), int(count))
        print("reset at once per address %s" % early)
    elif cmd == "doqdrain":
        # A connection that reaches its stream budget answers the queries that
        # queued while its last ones were in flight before it closes
        _, _, host, port, domain, source, expected_ip, budget = sys.argv[:8]
        last, early, before, closed = doq_drain(host, int(port), domain, source,
                                                expected_ip, int(budget))
        print("last answered %s, 8 queued: %d answered at once, %d before the close, closed %s"
              % (last, early, before, closed))
    elif cmd == "doqbudgetburst":
        # A burst across the stream budget of a connection is answered in full
        _, _, host, port, domain, source, expected_ip, first, count = sys.argv[:9]
        answered, reset = doq_budget_burst(host, int(port), domain, source, expected_ip,
                                           int(first), int(count))
        print("answered %d of %s, reset %d" % (answered, count, reset))
    elif cmd == "doqretirequeued":
        # Streams queued when a connection retires are answered before it closes
        _, _, host, port, domain, source, expected_ip, budget, count = sys.argv[:9]
        answered, closed = doq_retire_queued(host, int(port), domain, source, expected_ip,
                                             int(budget), int(count))
        print("answered %d of %s, closed %s" % (answered, count, closed))
    elif cmd == "doqretireflood":
        # A retiring connection is closed once more queries queue on it than
        # its last round can take
        _, _, host, port, domain, source, budget, count = sys.argv[:8]
        print("closed %s" % doq_retire_flood(host, int(port), domain, source,
                                             int(budget), int(count)))
    elif cmd == "doqcycle":
        # A client that opens a new stream for every one reset gets a bounded
        # number of resets before the connection is closed
        _, _, host, port, source = sys.argv[:5]
        closed, reset = doq_cycle(host, int(port), source)
        print("closed %s after %d resets" % (closed, reset))
    else:
        sys.exit("unknown subcommand: %s" % cmd)


if __name__ == "__main__":
    main()
