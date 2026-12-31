"""
Pi-hole FTL per-client blocking decisions after group or list changes.

These tests send DNS queries and change the domain lists through the API, so
the file is named ``test_m_*`` to run *after* ``test_api.py``, which asserts
exact counts on the seed data. Every list change is undone at the end.

The test gravity database assigns MAC aa:bb:cc:dd:ee:ff to group 4, which
holds no lists, while the default group 0 denies regex[0-9].ftl. Blocked
answers are compared against gravity.ftl's, as earlier tests change the
blocking mode.

Usage:
    pytest test/api/test_m_client_policy.py -v
"""

import select
import socket
import struct
import subprocess
import time
from urllib.parse import quote

import pytest

FTL_URL = "http://127.0.0.1"
MAC_GROUP4 = "+ednsopt=65001:aabbccddeeff"


def _dig(name, source=None, *opts):
    """First line of a short dig answer from the given source address."""
    cmd = ["dig", "+short", "+time=2", "+tries=1", "@127.0.0.1", name]
    if source:
        cmd += ["-b", source]
    cmd += list(opts)
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=10).stdout
    return out.splitlines()[0] if out else ""


def _blocked():
    """The answer a blocked A query gets in the current blocking mode"""
    answer = _dig("gravity.ftl")
    assert answer not in ("", "192.168.1.2"), answer
    return answer


def _tcp_query(sock, name):
    """Send an A query over an open TCP connection, return the first address."""
    msg = struct.pack(">HHHHHH", 0x4242, 0x0100, 1, 0, 0, 0)
    msg += b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
    msg += b"\0" + struct.pack(">HH", 1, 1)
    sock.sendall(struct.pack(">H", len(msg)) + msg)
    length = struct.unpack(">H", sock.recv(2))[0]
    reply = b""
    while len(reply) < length:
        reply += sock.recv(length - len(reply))
    if struct.unpack(">H", reply[6:8])[0] == 0:
        return ""
    return ".".join(str(b) for b in reply[-4:])


def _info_domains(api_session):
    r = api_session.get(f"{FTL_URL}/api/info/ftl", timeout=5)
    assert r.status_code == 200, r.text
    return r.json()["ftl"]["database"]["domains"]


def _wait_for(api_session, kind, enabled):
    """Wait until the reload shows the given number of enabled exact entries.

    /api/info/ftl reads these counters under the lock the whole reload holds,
    so seeing the new value means the reload has finished.
    """
    for _ in range(100):
        if _info_domains(api_session)[kind]["enabled"] == enabled:
            return
        time.sleep(0.1)
    raise AssertionError(f"lists not reloaded: {_info_domains(api_session)}")


def _put_allow(api_session, entry, enabled):
    url = f"{FTL_URL}/api/domains/allow/exact/{quote(entry['domain'], safe='')}"
    r = api_session.put(url, json={"comment": entry["comment"],
                                   "groups": entry["groups"],
                                   "enabled": enabled}, timeout=10)
    assert r.status_code == 200, f"PUT failed: {r.status_code} {r.text}"


class TestEDNSPerQuery:

    def test_edns_not_applied_to_next_query(self):
        """A pi.hole TXT query leaves its EDNS data unread, the next client's
        query without EDNS must not pick up its MAC and with it group 4"""
        blocked = _blocked()
        # Let FTL resolve the new client's name first, its PTR query would
        # otherwise clear the EDNS data before the query below
        assert _dig("a.ftl", "127.0.0.11") == "192.168.1.1"
        time.sleep(1)
        _dig("pi.hole", "127.0.0.1", "TXT", MAC_GROUP4)
        assert _dig("regex5.ftl", "127.0.0.11", "+noedns") == blocked


class TestClientGroupChange:

    def test_cached_decision_follows_new_groups(self):
        """A domain blocked for the default group is re-checked once the
        client's MAC moves it into group 4"""
        assert _dig("regex5.ftl", "127.0.0.7") == _blocked()
        assert _dig("regex5.ftl", "127.0.0.7", MAC_GROUP4) == "192.168.2.3"

    def test_known_mac_beats_network_table(self):
        """The network table still maps 127.0.0.9 to aa:bb:cc:dd:ee:ff, the
        MAC the query carries has no client entry (default group)"""
        sql = "INSERT INTO network_addresses (network_id, ip) VALUES (0, '127.0.0.9');"
        subprocess.run(["./pihole-FTL", "sqlite3", "/etc/pihole/pihole-FTL.db", sql],
                       check=True, capture_output=True, timeout=10)
        assert _dig("regex5.ftl", "127.0.0.9", "+ednsopt=65001:020000000099") == _blocked()


class TestUpstreamBlocked:

    def test_forwarded_again_counts_once(self, api_session):
        """A domain known as blocked upstream is counted as blocked once per
        query, also if it has to be forwarded again. Queries with the CD bit
        are not answered from the cache"""
        for _ in range(3):
            assert _dig("umbrella-cd.ftl", "127.0.0.12", "+cd") == "146.112.61.104"
        r = api_session.get(f"{FTL_URL}/api/queries?domain=umbrella-cd.ftl", timeout=5)
        assert r.status_code == 200, r.text
        assert [q["status"] for q in r.json()["queries"]] == ["EXTERNAL_BLOCKED_IP"] * 3
        r = api_session.get(f"{FTL_URL}/api/stats/top_domains?blocked=true&count=1000", timeout=5)
        assert r.status_code == 200, r.text
        assert [d["count"] for d in r.json()["domains"] if d["domain"] == "umbrella-cd.ftl"] == [3]


class TestEmptyExactAllowlist:
    """Both checks need an exact allowlist without enabled entries"""

    def test_groups_and_workers_follow_changes(self, api_session):
        r = api_session.get(f"{FTL_URL}/api/domains/allow/exact", timeout=5)
        assert r.status_code == 200, r.text
        entries = [d for d in r.json()["domains"] if d["enabled"]]
        allowed = next(d for d in entries if d["domain"] == "allowed.ftl")
        before = _info_domains(api_session)["allowed"]["enabled"]
        denied = _info_domains(api_session)["denied"]["enabled"]
        deny_url = f"{FTL_URL}/api/domains/deny/exact/regex2.ftl"
        worker = None
        try:
            for entry in entries:
                _put_allow(api_session, entry, False)
            r = api_session.put(deny_url, json={"comment": "group 4 only",
                                                "groups": [4],
                                                "enabled": True}, timeout=10)
            assert r.status_code in (200, 201), r.text
            _wait_for(api_session, "allowed", before - len(entries))
            _wait_for(api_session, "denied", denied + 1)

            # regex2.ftl is allowed by a regex of the default group and
            # exactly denied for group 4, the client's group once its MAC
            # is known
            assert _dig("a.ftl", "127.0.0.8") == "192.168.1.1"
            assert _dig("regex2.ftl", "127.0.0.8", MAC_GROUP4) == _blocked()

            # A TCP worker forked now sees the empty exact allowlist.
            # allowed.ftl is in gravity and becomes exactly allowed again
            worker = socket.create_connection(("127.0.0.1", 53), timeout=5)
            assert _tcp_query(worker, "a.ftl") == "192.168.1.1"
            _put_allow(api_session, allowed, True)
            _wait_for(api_session, "allowed", before - len(entries) + 1)
            assert _tcp_query(worker, "allowed.ftl") == "192.168.1.4"
            assert _dig("allowed.ftl") == "192.168.1.4"
        finally:
            if worker is not None:
                worker.close()
            api_session.delete(deny_url, timeout=10)
            for entry in entries:
                _put_allow(api_session, entry, True)
            _wait_for(api_session, "allowed", before)
            _wait_for(api_session, "denied", denied)


@pytest.mark.parametrize("first_status", ["EXTERNAL_BLOCKED_NULL", "REGEX_CNAME"])
def test_reply_across_reload(api_session, first_status):
    """A late upstream answer must not restore a verdict after a reload."""
    cname = first_status == "REGEX_CNAME"
    name = "alias.delayed.ftl" if cname else "reload.delayed.ftl"
    url = f"{FTL_URL}/api/domains/deny/exact/{name}"
    before = _info_domains(api_session)["denied"]["enabled"]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        upstream.bind(("127.0.0.1", 5559))
        upstream.settimeout(5)
        client.settimeout(5)
        # Request this synthetic upstream answer with checking disabled.
        # The single-label CNAME target has no DNSSEC chain in the fixture.
        msg = struct.pack(">HHHHHH", 0x4242, 0x0110, 1, 0, 0, 0)
        msg += b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
        msg += b"\0" + struct.pack(">HH", 1, 1)
        client.sendto(msg, ("127.0.0.1", 53))
        request, peer = upstream.recvfrom(4096)
        try:
            r = api_session.put(url, json={"groups": [0], "enabled": True}, timeout=5)
            assert r.status_code in (200, 201), r.text
            _wait_for(api_session, "denied", before + 1)

            # The first reply belongs in the query log. Its blocking
            # decision must not replace the new deny in the DNS cache.
            reply = request[:2] + struct.pack(">HHHHH", 0x8180, 1, 2 if cname else 1, 0, 0)
            reply += request[12:len(msg)]
            if cname:
                # The fixture blocks this target only for A queries.
                target = b"\x07regex-a\0"
                reply += b"\xc0\x0c" + struct.pack(">HHIH", 5, 1, 60, len(target)) + target
                reply += target + struct.pack(">HHIHI", 1, 1, 60, 4, 0xc0000207)
            else:
                reply += b"\xc0\x0c" + struct.pack(">HHIHI", 1, 1, 60, 4, 0)
            upstream.sendto(reply, peer)
            assert client.recv(4096)[:2] == msg[:2]
            _dig(name)
            r = api_session.get(f"{FTL_URL}/api/queries?domain={name}", timeout=5)
            assert r.status_code == 200, r.text
            statuses = [q["status"] for q in r.json()["queries"]]
            assert statuses == ["DENYLIST", first_status]
        finally:
            api_session.delete(url, timeout=5)
            _wait_for(api_session, "denied", before)


def test_duplicate_across_reload(api_session):
    """A client's retry after a reload keeps the custom reply of the CNAME."""
    question = b"\x05retry\x07delayed\x03ftl\0" + struct.pack(">HH", 1, 1)
    # Denied with a reply of 1.2.3.4 by a regex of the fixture
    target = b"\x0dregex-REPLYv4\0"
    answers = b"\xc0\x0c" + struct.pack(">HHIH", 5, 1, 60, len(target)) + target
    answers += target + struct.pack(">HHIHI", 1, 1, 60, 4, 0xc0000207)
    url = f"{FTL_URL}/api/domains/deny/exact/reload.ftl"
    before = _info_domains(api_session)["denied"]["enabled"]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        upstream.bind(("127.0.0.1", 5559))
        upstream.settimeout(5)
        client.settimeout(5)

        def ask(qid):
            client.sendto(struct.pack(">HHHHHH", qid, 0x0110, 1, 0, 0, 0) + question,
                          ("127.0.0.1", 53))

        def answer():
            request, peer = upstream.recvfrom(4096)
            upstream.sendto(request[:2] + struct.pack(">HHHHH", 0x8180, 1, 2, 0, 0) +
                            question + answers, peer)

        ask(1)
        select.select([upstream], [], [], 5)
        try:
            r = api_session.put(url, json={"groups": [0], "enabled": True}, timeout=5)
            assert r.status_code in (200, 201), r.text
            _wait_for(api_session, "denied", before + 1)
            ask(2)
            time.sleep(0.2)
            answer()
            assert {client.recv(4096)[:2] for _ in range(2)} == {b"\0\x01", b"\0\x02"}

            # Only asks upstream if the retry's verdict is not in the cache
            ask(3)
            if upstream in select.select([upstream, client], [], [], 5)[0]:
                answer()
            reply = client.recv(4096)
            assert reply[:2] == b"\0\x03"
            assert b"\x01\x02\x03\x04" in reply
        finally:
            api_session.delete(url, timeout=5)
            _wait_for(api_session, "denied", before)


def test_allowed_duplicate_across_reload(api_session):
    """A retry after allowing the domain does not keep the old CNAME block."""
    question = b"\x07allowed\x07delayed\x03ftl\0" + struct.pack(">HH", 1, 1)
    # The fixture blocks this target only for A queries
    target = b"\x07regex-a\0"
    answers = b"\xc0\x0c" + struct.pack(">HHIH", 5, 1, 60, len(target)) + target
    answers += target + struct.pack(">HHIHI", 1, 1, 60, 4, 0xc0000207)
    url = f"{FTL_URL}/api/domains/allow/exact/allowed.delayed.ftl"
    before = _info_domains(api_session)["allowed"]["enabled"]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        upstream.bind(("127.0.0.1", 5559))
        upstream.settimeout(5)
        client.settimeout(5)

        def ask(qid):
            client.sendto(struct.pack(">HHHHHH", qid, 0x0110, 1, 0, 0, 0) + question,
                          ("127.0.0.1", 53))

        def answer():
            request, peer = upstream.recvfrom(4096)
            upstream.sendto(request[:2] + struct.pack(">HHHHH", 0x8180, 1, 2, 0, 0) +
                            question + answers, peer)

        ask(1)
        select.select([upstream], [], [], 5)
        try:
            r = api_session.put(url, json={"groups": [0], "enabled": True}, timeout=5)
            assert r.status_code in (200, 201), r.text
            _wait_for(api_session, "allowed", before + 1)
            ask(2)
            time.sleep(0.2)
            answer()
            assert {client.recv(4096)[:2] for _ in range(2)} == {b"\0\x01", b"\0\x02"}

            # The domain is allowed now, so the CNAME target must not block it
            ask(3)
            if upstream in select.select([upstream, client], [], [], 5)[0]:
                answer()
            reply = client.recv(4096)
            assert reply[:2] == b"\0\x03"
            assert b"\xc0\x00\x02\x07" in reply
        finally:
            api_session.delete(url, timeout=5)
            _wait_for(api_session, "allowed", before)


def test_blocking_override_in_existing_tcp_worker(api_session):
    """An already forked worker sees a pause, its replacement and expiry."""
    url = f"{FTL_URL}/api/dns/blocking"
    blocked = _blocked()
    target = {"client": "127.0.0.2"}
    with socket.create_connection(("127.0.0.1", 53), timeout=5,
                                  source_address=(target["client"], 0)) as worker:
        assert _tcp_query(worker, "gravity.ftl") == blocked
        try:
            for delay in (60, 1.5):
                r = api_session.post(url, json={**target, "blocking": False,
                                                "timer": delay}, timeout=5)
                assert r.status_code == 200, r.text
                data = r.json()
                assert data["blocking"] == "enabled" and data["timer"] is None
                assert len(data["overrides"]) == 1
                rule = data["overrides"][0]
                assert rule["client"] == target["client"] and not rule["blocking"]
                assert 0 < rule["timer"] <= delay
                assert _tcp_query(worker, "gravity.ftl") == "192.168.1.2"

            # Keep the same worker and let the timer thread expire the rule.
            time.sleep(2)
            assert _tcp_query(worker, "gravity.ftl") == blocked
        finally:
            api_session.post(url, json={**target, "blocking": None}, timeout=5)


def test_cname_override_on_combined_queries(api_session):
    """The first UDP client's exemption must not decide both replies."""
    url = f"{FTL_URL}/api/dns/blocking"
    paused, normal = "127.0.0.1", "127.0.0.2"
    blocked = _blocked()
    try:
        r = api_session.post(url, json={"client": paused, "blocking": False, "timer": 60}, timeout=5)
        assert r.status_code == 200, r.text
        for first, second in [(paused, normal), (normal, paused)]:
            name = f"first-{first[-1]}.slow-cname.ftl"
            cmd = ["dig", "+short", "+tries=1", "+time=3", "@127.0.0.1", name, "-b"]
            with subprocess.Popen(cmd + [first], stdout=subprocess.PIPE, text=True) as proc:
                time.sleep(0.05)
                answers = {second: _dig(name, second)}
                answers[first] = proc.communicate(timeout=5)[0].splitlines()[0]
            assert answers[paused] == "gravity.ftl."
            assert answers[normal] == blocked
    finally:
        api_session.post(url, json={"client": paused, "blocking": None}, timeout=5)


def test_domain_allowance(api_session):
    """Only the given name and its chain are allowed, and only for one client."""
    url = f"{FTL_URL}/api/dns/blocking"
    ip, other, alias = "127.0.0.1", "127.0.0.2", "cname-1.ftl"
    blocked = _blocked()
    assert _dig(alias, ip) == _dig(alias, other) == blocked

    def change(client, domain, timer=None):
        body = {"client": client, "domain": domain, "blocking": None}
        if timer is not None:
            body.update(blocking=False, timer=timer)
        r = api_session.post(url, json=body, timeout=5)
        assert r.status_code == 200, r.text
        return r.json()

    try:
        # An allowed domain wins over an enable for the whole client, which
        # stays when the allowance is canceled
        api_session.post(url, json={"client": ip, "blocking": True, "timer": 60}, timeout=5).raise_for_status()
        state = change(ip, "CNAME-1.FTL.", 60)
        assert state["blocking"] == "enabled" and state["timer"] is None
        allowed = state["allowances"][0]
        assert allowed["client"] == ip and allowed["domain"] == alias and 0 < allowed["timer"] <= 60
        assert _dig(alias, ip) == "gravity.ftl."
        assert _dig(alias, other) == _dig("gravity.ftl", ip) == blocked
        assert len(change(other, alias, 60)["allowances"]) == 2
        assert len(change(ip, alias)["allowances"]) == 1
        assert _dig(alias, ip) == blocked
        assert _dig(alias, other) == "gravity.ftl."
        state = change(other, alias)
        assert state["allowances"] == [] and state["overrides"][0]["client"] == ip
        assert _dig(alias, other) == blocked

        # An already forked worker sees the allowance, its replacement and expiry
        with socket.create_connection(("127.0.0.1", 53), timeout=5) as worker:
            assert _tcp_query(worker, "gravity.ftl") == blocked
            change(ip, "gravity.ftl", 60)
            assert len(change(ip, "gravity.ftl", 1.5)["allowances"]) == 1
            assert _tcp_query(worker, "gravity.ftl") == "192.168.1.2"
            assert _dig("gravity.ftl", other) == blocked
            time.sleep(2)
            assert _tcp_query(worker, "gravity.ftl") == blocked
    finally:
        for client, domain in [(ip, alias), (other, alias), (ip, "gravity.ftl")]:
            change(client, domain)
        api_session.post(url, json={"client": ip, "blocking": None}, timeout=5)


def test_invalid_domain_allowance(api_session):
    """A rejected allowance must not pause anything else instead."""
    url = f"{FTL_URL}/api/dns/blocking"
    request = {"client": "127.0.0.1", "domain": "gravity.ftl", "blocking": False, "timer": 30}
    for fields in [{"domain": ""}, {"domain": None}, {"domain": 3}, {"domain": "."}, {"domain": "x" * 256},
                   {"timer": 0}, {"timer": None}, {"blocking": True}, {"group": "Default"},
                   {"blocking": None}]:
        assert api_session.post(url, json={**request, **fields}, timeout=5).status_code == 400, fields
    for fields in [{"client": "127.0.0.0/8"}, {"client": "0.0.0.0"}, {"client": "192.0.2.77"},
                   {"domain": "unknown-allowance.invalid"}, {"domain": "*.ftl"}, {"domain": "hidden"}]:
        assert api_session.post(url, json={**request, **fields}, timeout=5).status_code == 404, fields
    del request["client"]
    assert api_session.post(url, json=request, timeout=5).status_code == 400
    state = api_session.get(url, timeout=5).json()
    assert state["blocking"] == "enabled" and state["timer"] is None
    assert state["allowances"] == state["overrides"] == []
