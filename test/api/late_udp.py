"""A slower parallel UDP reply can update statistics only."""
import errno
import json
import os
import socket
import sqlite3
import struct
import tempfile
import time
import urllib.request
from contextlib import contextmanager

import dns_findings


def attempts():
    with urllib.request.urlopen("http://127.0.0.1/api/stats/dns", timeout=5) as reply:
        return {r["port"]: r for r in json.load(reply)["attempts"]["servers"]}


def answer(sock, query, dest, address):
    question = query[12:query.index(0, 12) + 5]
    record = struct.pack("!HHHIH4B", 0xc00c, 1, 1, 60, 4, 192, 0, 2, address)
    sock.sendto(query[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + question + record, dest)


@contextmanager
def upstream_pair():
    # A port assigned to UDP can still be in use by TCP after the API tests.
    for _ in range(16):
        with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
            tcp.bind(("127.0.0.1", 0))
            try:
                udp.bind(tcp.getsockname())
            except OSError as error:
                if error.errno != errno.EADDRINUSE:
                    raise
                continue
            udp.settimeout(3)
            yield udp, tcp
            return
    raise RuntimeError("No matching UDP and TCP fixture port available")


with tempfile.TemporaryDirectory() as tmp, socket.socket(type=socket.SOCK_DGRAM) as client, \
        upstream_pair() as (fast, tcp), socket.socket(type=socket.SOCK_DGRAM) as slow:
    for s in (slow, client):
        s.bind(("127.0.0.1", 0))
        s.settimeout(3)
    ports = [s.getsockname()[1] for s in (fast, slow)]
    dns_findings.DB = tmp + "/late.db"
    os.environ.update(FTLCONF_dns_upstreams=";".join(f"127.0.0.1#{port}" for port in ports),
                      FTLCONF_misc_dnsmasq_lines="all-servers", FTLCONF_dns_dnssec="false",
                      FTLCONF_misc_etc_dnsmasq_d="false", FTLCONF_database_insightsHistory="true")
    with dns_findings.serve():
        for i in range(3):
            query = struct.pack("!6H", i, 256, 1, 0, 0, 0) + b"\x05late" + bytes([65 + i]) + b"\x07example\0\0\1\0\1"
            if i == 0:
                first = query
            client.sendto(query, ("127.0.0.1", 53))
            good, peer = fast.recvfrom(4096)
            other, dest = slow.recvfrom(4096)
            answer(fast, good, peer, 1)
            assert client.recv(4096).endswith(socket.inet_aton("192.0.2.1"))
            # The client already has its answer. Check one valid late reply,
            # one wrong question with the same ID, and one silent server.
            if i == 0:
                time.sleep(.13)
                answer(slow, other, dest, 2)
            elif i == 1:
                answer(slow, other[:13] + b"z" + other[14:], dest, 2)
        time.sleep(1.1)
        # A late address must never reach the client or replace the cached answer.
        client.sendto(b"\x12\x34" + first[2:], ("127.0.0.1", 53))
        cached = client.recv(4096)
        assert cached[:2] == b"\x12\x34" and cached.endswith(socket.inet_aton("192.0.2.1"))
        rows = attempts()
        winner, loser = (rows[p] for p in ports)
        assert winner["selected"] == 3 and winner["compared"] == winner["earlier"] == 1, rows
        assert loser["replies"] == 1 and loser["selected"] == loser["failed"] == 0, rows
        assert loser["pending"] == 2, rows
    with sqlite3.connect(dns_findings.DB) as db:
        assert db.execute("SELECT result, selected, rcode FROM upstream_attempts WHERE port=? "
                          "ORDER BY sent_us", (ports[1],)).fetchall() == [
            ("reply", 0, 0), ("unobserved", 0, None), ("unobserved", 0, None)]

    # Truncation starts a DNSSEC TCP worker. Keep that worker waiting and
    # verify it cannot hold the observation socket past its deadline.
    os.environ["FTLCONF_dns_dnssec"] = "true"
    with dns_findings.serve():
        tcp.listen()
        tcp.settimeout(4)
        client.sendto(first, ("127.0.0.1", 53))
        good, peer = fast.recvfrom(4096)
        other, dest = slow.recvfrom(4096)
        question = good[12:good.index(0, 12) + 5]
        fast.sendto(good[:2] + struct.pack("!5H", 0x8380, 1, 0, 0, 0) + question, peer)
        with tcp.accept()[0] as stream, socket.socket(type=socket.SOCK_DGRAM) as probe:
            stream.settimeout(4)
            size = int.from_bytes(stream.recv(2, socket.MSG_WAITALL), "big")
            request = stream.recv(size, socket.MSG_WAITALL)
            time.sleep(1.2)
            probe.bind(dest)
            # Finish the TCP exchange before shutting the test resolver down.
            failure = request[:2] + struct.pack("!5H", 0x8182, 1, 0, 0, 0) + question
            stream.sendall(len(failure).to_bytes(2, "big") + failure)
            assert client.recv(4096)[3] & 15 == 2

    # The recursor and authoritative fixture both return NOERROR for
    # a.bogus. Neither answer validates against the test trust anchor.
    os.environ.update(FTLCONF_misc_etc_dnsmasq_d="true",
                      FTLCONF_dns_upstreams="127.0.0.1#5555;127.0.0.1#5554")
    with dns_findings.serve():
        query = struct.pack("!6H", 7, 256, 1, 0, 0, 0) + b"\x01a\x05bogus\0\0\1\0\1"
        client.sendto(query, ("127.0.0.1", 53))
        assert client.recv(4096)[3] & 15 == 2
        for _ in range(50):
            rows = attempts()
            if all(rows.get(p, {}).get("replies") for p in (5554, 5555)):
                break
            time.sleep(.02)
        assert all(rows[p]["replies"] for p in (5554, 5555)), rows
        assert sum(r["selected"] for r in rows.values()) == 1, rows
        assert not any(r["compared"] or r["different"] for r in rows.values()), rows
