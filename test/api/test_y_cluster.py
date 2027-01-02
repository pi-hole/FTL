"""
Pi-hole FTL cluster API integration tests.

A cluster needs several Pi-holes, but the part worth guarding does not: a peer
authenticates with a signature rather than a session, and a single node can be
asked to accept or refuse one. These tests speak the peer protocol to a live
FTL and check what it does with a good signature, a bad one, a replayed one and
one that arrives too late - and what comes back in the answer.

Switching clustering on restarts FTL, which ends every session and resets what
the counters in test_api.py expect. This file therefore gets an instance of its
own, `test/run.sh cluster`, and the full run leaves it out.

Usage:
    test/run.sh cluster
"""

import base64
import hashlib
import hmac
import http.server
import io
import ipaddress
import json
import os
import re
import secrets
import signal
import socket
import sqlite3
import ssl
import subprocess
import threading
import time
import zipfile

import pytest
import requests
import urllib3

# The certificate is FTL's own, and what is being checked here is the body
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

FTL_URL = "http://127.0.0.1"

# Credentials only ever cross an encrypted connection, so the test that checks
# they do not come back has to ask over one - over http the answer withholds
# them whatever the code does, and the test would pass without meaning anything
FTL_URL_TLS = "https://127.0.0.1"

SECRET_FILE = "/etc/pihole/cluster_secret"
FTL_LOG = "/var/log/pihole/FTL.log"
TLS_PEM = "/etc/pihole/test.pem"

# Mirrors src/cluster/auth.{c,h}. Kept here rather than derived, so that a
# change to the wire format has to be made twice on purpose
SIG_VERSION = "FTLCLUSTER1"
REQUEST_KEY = "FTL cluster request v1"
RESPONSE_KEY = "FTL cluster response v1"
ANY_NODE = "*"
SIG_WINDOW = 30

HDR_FROM = "X-FTL-Cluster"
HDR_TO = "X-FTL-Cluster-To"
HDR_SEQ = "X-FTL-Cluster-Seq"
HDR_SIG = "X-FTL-Cluster-Sig"

# Any well-formed identity that is not this node's
OTHER_NODE = "aaaaaaaaaaaaaaaa"

# The identity of the stand-in peer below. Below any identity FTL mints, so
# this node is the one that hands over a starting point both of them hold
FAKE_NODE = "0000000000000001"

# What the rest of the suite logs in with, and what this file sets while it runs
PASSWORD = "ABC"


def _answering(session):
    try:
        return session.get(f"{FTL_URL}/api/auth", timeout=2).status_code in (200, 401)
    except requests.RequestException:
        return False


def _wait_for_ftl(session, timeout=90):
    """Waits for the API to answer."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if _answering(session):
            return True
        time.sleep(1)
    return False


def _starts():
    """How often FTL has started so far. Taken before a restart is asked for."""
    with open(FTL_LOG, "rb") as handle:
        return handle.read().count(b"########## FTL started")


def _wait_for_restart(session, starts, timeout=90):
    """Waits for a restart to have happened, which is not the same as waiting
    for an answer.

    `FLAG_RESTART_FTL` sends the signal only after the response has been
    written, so the first 200 may come from the process that is about to die,
    and the cluster secret and this node's identity are then read too early.
    The gap between the two is too short to be seen from outside, so the log
    says when the new one is there."""
    deadline = time.time() + timeout
    while _starts() <= starts:
        if time.time() >= deadline:
            return False
        time.sleep(0.2)

    return _wait_for_ftl(session, timeout)


def _relogin(session, password=None):
    """Takes a fresh session. Anything that touches a credential carries
    FLAG_INVALIDATE_SESSIONS, and this session is shared with every other test
    in the run - leaving it dead would fail all of them, somewhere else."""
    r = session.post(f"{FTL_URL}/api/auth",
                     json={"password": PASSWORD if password is None else password}, timeout=10)
    valid = r.json().get("session", {})
    sid = valid.get("sid")
    if sid:
        session.headers["X-FTL-SID"] = sid
    else:
        session.headers.pop("X-FTL-SID", None)

    # A node with no password answers valid with no SID, which is a working
    # session rather than a failure
    return bool(sid) or valid.get("valid") is True


def _j(response):
    try:
        return response.json()
    except ValueError:
        pytest.fail(f"Not JSON: {response.text[:200]}")


def _sign(secret, method, uri, sender, recipient, seq, body):
    key = hmac.new(secret.encode(), REQUEST_KEY.encode(), hashlib.sha256).digest()
    bodyhash = hashlib.sha256(body.encode()).hexdigest()
    canonical = "\n".join([SIG_VERSION, method, uri, sender, recipient, str(seq), bodyhash])
    return hmac.new(key, canonical.encode(), hashlib.sha256).hexdigest()


def _headers(secret, method, uri, recipient, seq=None, body="", sender=OTHER_NODE):
    seq = int(time.time() * 1e6) if seq is None else seq
    return {
        HDR_FROM: sender,
        HDR_TO: recipient,
        HDR_SEQ: str(seq),
        HDR_SIG: _sign(secret, method, uri, sender, recipient, seq, body),
    }


def _read_secret():
    try:
        with open(SECRET_FILE, encoding="utf-8") as handle:
            return handle.read().strip()
    except OSError:
        return None


def _leases_hash(data):
    """The fingerprint of a lease file, as in cluster_leases_hash_bytes()."""
    if data is None:
        return ""
    value = 0xcbf29ce484222325
    for byte in data:
        value = ((value ^ byte) * 0x100000001B3) % 2**64
    return f"{value:016x}"


class _FakePeer(http.server.BaseHTTPRequestHandler):
    """A second member that never configured anything, so the node under test
    hands it its configuration - the one path that builds the cluster document
    without a connection behind it."""

    pushes = []
    node_id = ""
    node_url = ""
    # The item stamps it publishes, and whether its fingerprint moves with
    # every poll - which has the node compare what it holds against it again
    items = {}
    credentials = ""
    accepts_credentials = False
    hash_moves = False
    polls = 0
    url = ""
    down = False
    # The token of its running FTL, which a stopping notice names
    run = "1" * 32
    election = {}
    vip_held = False
    # An HTTP status to refuse every poll with, and how far its clock is off
    refuse = 0
    bad_gateway_once = False
    clock_offset = 0
    # The lease file it serves DHCP with, None while it does not
    leases = None
    # Its blocking overrides and when they changed, and the notices it got
    blocking = {"changed": 0, "overrides": []}
    blocking_notices = 0

    def log_message(self, *args):
        pass

    def date_time_string(self, timestamp=None):
        # The Date header, which tells a wrong clock apart from a wrong secret
        return super().date_time_string(time.time() + _FakePeer.clock_offset)

    def _answer(self, document):
        secret = _read_secret()
        seq = self.headers.get(HDR_SEQ, "")
        if not secret or not seq:
            self.send_response(500)
            self.end_headers()
            return
        body = document if isinstance(document, bytes) else json.dumps(document).encode()
        key = hmac.new(secret.encode(), RESPONSE_KEY.encode(), hashlib.sha256).digest()
        canonical = "\n".join([SIG_VERSION + "-R", FAKE_NODE, seq,
                               hashlib.sha256(body).hexdigest()])
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header(HDR_SIG, hmac.new(key, canonical.encode(), hashlib.sha256).hexdigest())
        self.send_header("X-FTL-Cluster-By", FAKE_NODE)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if _FakePeer.down:
            # No answer at all, as from a node that is not there
            self.close_connection = True
            return
        if _FakePeer.bad_gateway_once and self.path.startswith("/api/cluster/status"):
            _FakePeer.bad_gateway_once = False
            self.send_error(502)
            return
        if _FakePeer.refuse:
            # FTL's own error document, as from a Pi-hole without clustering
            body = b'{"error":{"key":"not_found","message":"Not found","hint":null}}' \
                if _FakePeer.refuse == 404 else b""
            self.send_response(_FakePeer.refuse)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/api/cluster/leases" and _FakePeer.leases is not None:
            self._answer(_FakePeer.leases)
            return
        if self.path == "/api/cluster/blocking":
            self._answer(_FakePeer.blocking)
            return
        if not self.path.startswith("/api/cluster/status"):
            self.send_response(404)
            self.end_headers()
            return
        if "blocking=true" in self.path:
            _FakePeer.blocking_notices += 1
        sender = self.headers.get(HDR_FROM, "")
        _FakePeer.polls += 1
        confhash = f"{_FakePeer.polls:016x}" if _FakePeer.hash_moves else "0000000000000000"
        self._answer({"cluster": {
            "enabled": True,
            "node": {
                "name": "fake", "id": FAKE_NODE, "run": _FakePeer.run,
                "time": time.time(), "interval": 10,
                "resolving": True, "vip_capable": False,
                "election": _FakePeer.election,
                "dhcp": {"active": _FakePeer.leases is not None, "failover": False,
                         "capable": False, "configured": False,
                         "leases": _leases_hash(_FakePeer.leases)},
                "vip": {"address": "", "held": _FakePeer.vip_held},
                "sync": {
                    "config": {"changed": 0, "hash": confhash,
                               "credentials": _FakePeer.credentials,
                               "accepts_credentials": _FakePeer.accepts_credentials,
                               "wants_credentials": False,
                               "pinned": "", "pinned_credentials": "",
                               "items": _FakePeer.items},
                    "gravity": {"changed": 0, "hash": "", "owed": False},
                    "blocking": {"changed": _FakePeer.blocking["changed"]},
                },
            },
            "peers": [{"id": sender, "url": _FakePeer.node_url, "reachable": True,
                       "last_seen": time.time()}],
        }})

    def do_PATCH(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode()
        _FakePeer.pushes.append((self.path, body))
        self._answer({"config": {}})


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _patch(api_session, body, expect_restart=False):
    """One configuration change, and a check that it happened.

    Nothing here is allowed to fail quietly: a fixture that swallows a refused
    PATCH leaves the tests skipping over a node that was never set up, and
    reports it as a pass."""
    starts = _starts()
    try:
        r = api_session.patch(f"{FTL_URL}/api/config", json={"config": body}, timeout=25)
        status = r.status_code
    except requests.RequestException:
        # A setting that restarts FTL can take the answer with it
        status = None

    if expect_restart:
        assert _wait_for_restart(api_session, starts), "FTL did not come back"
    assert status in (None, 200), f"PATCH {body} answered {status}"


def _push(config, changed):
    """The body a peer hands this node: items, and when each was changed."""
    return json.dumps({"config": config, "changed": changed})


def _signed_patch(addressed, body, sender=OTHER_NODE):
    uri = "/api/config"
    headers = _headers(addressed["secret"], "PATCH", uri, addressed["id"], body=body,
                       sender=sender)
    headers["Content-Type"] = "application/json"
    return requests.patch(f"{FTL_URL}{uri}", headers=headers, data=body, timeout=20)


def _signed_poll(addressed, sender=OTHER_NODE):
    uri = "/api/cluster/status"
    headers = _headers(addressed["secret"], "GET", uri, addressed["id"], sender=sender)
    return requests.get(f"{FTL_URL}{uri}", headers=headers, timeout=10)


def _large_push():
    """dns.hosts larger than any other request may be, dated before what this
    node holds so taking it changes nothing."""
    hosts = [f"10.{1 + i // 65025}.{(i // 255) % 255}.{1 + i % 255} host-{i}.example.lan"
             for i in range(3000)]
    body = _push({"dns": {"hosts": hosts}}, {"dns.hosts": 0.5})
    assert len(body) > 64 * 1024
    return body


def _disk(cluster):
    """misc.check.disk, once this node holds a version of it. Before the first
    round dated it, any push is newer than what is here."""
    deadline = time.time() + 60
    while time.time() < deadline:
        status = _j(cluster["session"].get(f"{FTL_URL}/api/cluster/status", timeout=10))
        items = status["cluster"]["node"]["sync"]["config"].get("items", {})
        if items.get("misc.check.disk", 0) >= 1:
            break
        time.sleep(1)
    else:
        pytest.fail("this node never dated misc.check.disk")

    return _disk_value(cluster["session"])


def _disk_value(session):
    r = session.get(f"{FTL_URL}/api/config/misc/check/disk", timeout=10)
    return _j(r)["config"]["misc"]["check"]["disk"]


@pytest.fixture(scope="module")
def cluster(api_session):
    """Switches clustering on, sets a password, and puts both back afterwards.

    The password is not incidental. With `webserver.api.pwhash` empty,
    `check_client_auth()` answers every request with `API_AUTH_EMPTYPASS` and
    serves it - so a request carrying a wrong, tampered or replayed signature
    comes back 200, and every refusal below would be asserting nothing. FTL's
    own suite runs password-less at this point, which is the state this file has
    to create for itself, exactly as `test_s_auth_stress.py` does.

    Each change is its own request, and each answer is checked. Not because one
    document could not carry both - it can - but so that a step that is refused
    says which one it was. An earlier version put them together and swallowed
    the answer, and a node that was never set up then produced twelve skipped
    tests and a green file.
    """
    # A node with no password answers /api/auth as a valid session
    no_password = _j(api_session.get(f"{FTL_URL}/api/auth", timeout=10))
    no_password = no_password.get("session", {}).get("valid") is True

    if no_password:
        _patch(api_session, {"webserver": {"api": {"password": PASSWORD}}})
        assert _relogin(api_session), "could not log in with the password just set"

    before = _j(api_session.get(f"{FTL_URL}/api/config/cluster", timeout=10))
    before = before.get("config", {}).get("cluster", {})
    was_enabled = before.get("enabled", False)
    was_members = before.get("members", [])
    was_credentials = before.get("sync", {}).get("credentials", True)

    fake = None
    if not was_enabled:
        # A second member that answers like a node with no configuration, so
        # this node pushes its own to it
        self_url = FTL_URL.replace("http://", "https://")
        _FakePeer.pushes = []
        _FakePeer.node_url = self_url
        fake = http.server.ThreadingHTTPServer(("127.0.0.1", _free_port()), _FakePeer)
        threading.Thread(target=fake.serve_forever, daemon=True).start()
        _FakePeer.url = f"http://127.0.0.1:{fake.server_address[1]}"

        # A member list as well as the switch: a node with nobody to talk to
        # does not start the cluster thread at all, and so never mints the
        # identity these tests address it by. The stand-in peer speaks http,
        # which credentials never cross
        _patch(api_session, {"cluster": {
            "enabled": True,
            "members": [self_url, _FakePeer.url],
            "sync": {"credentials": False},
        }}, expect_restart=True)
        assert _relogin(api_session), "could not log in after the restart"

    # The secret is written and the identity minted by the cluster thread, not
    # by the request that switched clustering on, so both appear a moment after
    # the daemon is answering again. Reading them straight away finds neither,
    # and every test that needs one would skip while the file reported green
    node_id = ""
    deadline = time.time() + 60
    while time.time() < deadline:
        status = _j(api_session.get(f"{FTL_URL}/api/cluster/status", timeout=10))
        node_id = status.get("cluster", {}).get("node", {}).get("id", "") or ""
        if node_id:
            break
        time.sleep(2)

    assert node_id, ("this node has no cluster identity, so the cluster thread never started - "
                     "the signature tests would all skip and this file would report green")

    # What a peer must never be handed back. Read rather than planted as a
    # canary: the real hash is a better thing to look for than an invented one
    pwhash = _j(api_session.get(f"{FTL_URL}/api/config/webserver/api/pwhash", timeout=10))
    pwhash = pwhash.get("config", {}).get("webserver", {}).get("api", {}).get("pwhash", "")

    # Not read leniently. A node with an identity has a running cluster thread,
    # and that thread writes the secret before it mints one - so an absent file
    # here is something wrong, not something to step around
    secret = None
    try:
        with open(SECRET_FILE, encoding="utf-8") as handle:
            secret = handle.read().strip()
    except PermissionError:
        # ...except for the one case that is somebody else's business: a run
        # that is not the user FTL writes as can check everything here but the
        # signatures
        pass
    except FileNotFoundError:
        raise AssertionError(
            f"{SECRET_FILE} is missing although this node has an identity ({node_id})"
        ) from None

    assert secret is None or secret, f"{SECRET_FILE} is empty"

    yield {"secret": secret, "id": node_id, "pwhash": pwhash, "fake": fake, "session": api_session}

    # Put back what was found, member list included - emptying it would be this
    # file deciding the configuration of a node it was only visiting
    if not was_enabled:
        _patch(api_session, {"cluster": {"enabled": False, "members": was_members,
                                         "sync": {"credentials": was_credentials}}},
               expect_restart=True)
        _relogin(api_session)
        emptied = [body for _, body in _FakePeer.pushes
                   if json.loads(body)["config"].get("cluster", {}).get("members") == []]
        fake.shutdown()
        fake.server_close()
        assert not emptied, "a node leaving handed its empty member list to the others"

    if no_password:
        _patch(api_session, {"webserver": {"api": {"password": ""}}})
        _relogin(api_session, "")


@pytest.fixture()
def signed(cluster):
    """As above, but skips outright when nothing can be signed."""
    if not cluster["secret"]:
        pytest.skip(f"Cannot read {SECRET_FILE}")
    return cluster


@pytest.fixture()
def addressed(signed):
    """For the requests that have to name this node rather than any node."""
    if not signed["id"]:
        pytest.skip("This node has no cluster identity yet")
    return signed


# ---------------------------------------------------------------------------
# The status document
# ---------------------------------------------------------------------------

class TestClusterJoin:
    """Before any test switches clustering on: a node in a cluster refuses to
    join another one before it looks at the pin."""

    def test_join_without_a_pin_is_refused_before_connecting(self, api_session):
        """Without a pin or cluster.tls.ca nothing checks the other node's
        certificate, so the password must not be sent at all."""
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(0.5)
        try:
            port = listener.getsockname()[1]
            r = api_session.post(f"{FTL_URL_TLS}/api/cluster/join",
                                 json={"url": f"https://127.0.0.1:{port}", "password": "x"},
                                 timeout=30, verify=False)
            assert r.status_code == 400, r.text[:300]
            assert "pin" in _j(r)["error"]["hint"], r.text[:300]
            with pytest.raises(socket.timeout):
                listener.accept()
        finally:
            listener.close()

    def test_join_with_a_wrong_pin_names_the_fingerprint(self, api_session):
        """A fingerprint that does not match is most likely mistyped, so the
        hint says that rather than what TLS calls it."""
        # A stand-in with the test certificate: only the handshake happens
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(TLS_PEM)
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(30)

        def handshake():
            try:
                conn, _ = listener.accept()
                with context.wrap_socket(conn, server_side=True):
                    pass
            except OSError:
                pass

        thread = threading.Thread(target=handshake, daemon=True)
        thread.start()
        try:
            port = listener.getsockname()[1]
            r = api_session.post(f"{FTL_URL_TLS}/api/cluster/join",
                                 json={"url": f"https://127.0.0.1:{port}", "password": "x",
                                       "pin": "A" * 43 + "="},
                                 timeout=30, verify=False)
            assert r.status_code == 400, r.text[:300]
            assert _j(r)["error"]["hint"] == "The fingerprint does not match that Pi-hole", \
                r.text[:300]
        finally:
            listener.close()
            thread.join(5)


class TestClusterStatus:

    def test_status_is_well_formed(self, api_session):
        """Answered on a node that is in no cluster, and answered fully."""
        data = _j(api_session.get(f"{FTL_URL}/api/cluster/status", timeout=10))
        assert "cluster" in data, json.dumps(data)[:300]
        cluster = data["cluster"]
        for key in ("enabled", "node", "peers"):
            assert key in cluster, f"{key} missing: {json.dumps(cluster)[:300]}"
        assert isinstance(cluster["peers"], list)

    def test_node_reports_what_it_pins(self, cluster, api_session):
        """An item pinned through the environment can never be synchronized, so
        every node says which of its items are - the page has no other way to
        explain a difference that never closes."""
        data = _j(api_session.get(f"{FTL_URL}/api/cluster/status", timeout=10))
        conf = data["cluster"]["node"]["sync"]["config"]
        assert "pinned" in conf
        assert isinstance(conf["pinned"], str)
        assert isinstance(conf["refused"], str)
        assert "wants_credentials" in conf
        assert "accepts_credentials" in conf

    def test_cluster_priority(self, signed, api_session):
        """A preference is local. The policy switches travel to other members."""
        if signed["fake"] is None:
            pytest.skip("requires a stand-in peer")
        settings = _j(api_session.get(f"{FTL_URL}/api/config/cluster", timeout=10))["config"]["cluster"]
        keys = ("priority", "preempt", "loadAware", "avoidGravity", "interval")
        original = {key: settings[key] for key in keys}
        assert original["priority"] == 100
        assert not any(original[k] for k in keys[1:4])
        try:
            _FakePeer.election = {"priority": 50, "load_aware": True, "preempt": True,
                                  "avoid_gravity": True, "gravity": True}
            _patch(api_session, {"cluster": {"priority": 120, "preempt": True,
                                             "loadAware": True, "avoidGravity": True, "interval": 1}})
            deadline = time.time() + 40
            while time.time() < deadline:
                status = _j(api_session.get(f"{FTL_URL}/api/cluster/status", timeout=10))["cluster"]
                local = status["node"].get("election", {})
                remote = next((p.get("election", {}) for p in status["peers"]
                               if p["url"] == _FakePeer.url), {})
                if local.get("priority") == 120 and remote.get("priority") == 50:
                    break
                time.sleep(1)
            else:
                pytest.fail("new election settings never reached cluster status")
            assert local["preempt"] and local["load_aware"] and local["avoid_gravity"]
            assert local["dns_ms"] is not None
            assert local["load_per_cpu"] is not None
            assert remote["gravity"] and remote["effective_priority"] == 0
            assert status["leader"] == status["node"]["name"]
            assert all(key in status["node"]["sync"]["config"].get("items", {})
                       for key in ("cluster.preempt", "cluster.loadAware", "cluster.avoidGravity"))
            assert "cluster.priority" not in status["node"]["sync"]["config"].get("items", {})
        finally:
            _FakePeer.election = {}
            _patch(api_session, {"cluster": original})

    def test_node_reports_conflicts(self, cluster, api_session):
        """Two DHCP servers or two holders of the virtual IP are shown on the
        page of the node that sees them. This node serves neither."""
        data = _j(api_session.get(f"{FTL_URL}/api/cluster/status", timeout=10))
        node = data["cluster"]["node"]
        assert node["dhcp"]["conflict"] is False, json.dumps(node["dhcp"])
        assert node["vip"]["conflict"] is False, json.dumps(node["vip"])

    def test_lists_say_whether_a_rebuild_is_owed(self, cluster, api_session):
        """The list fingerprint names the tables on disk, which after a pull are
        the peer's - so it cannot say whether this node has built anything from
        them. This flag can."""
        data = _j(api_session.get(f"{FTL_URL}/api/cluster/status", timeout=10))
        gravity = data["cluster"]["node"]["sync"]["gravity"]
        assert "owed" in gravity
        assert isinstance(gravity["owed"], bool)


# ---------------------------------------------------------------------------
# What a signature does and does not open
# ---------------------------------------------------------------------------

class TestClusterSignature:

    def test_valid_signature_is_accepted_without_a_session(self, signed):
        """This is the whole authentication story between nodes: no session, no
        cookie, nothing on the wire that can be replayed elsewhere."""
        uri = "/api/cluster/status"
        r = requests.get(f"{FTL_URL}{uri}",
                         headers=_headers(signed["secret"], "GET", uri, ANY_NODE),
                         timeout=10)
        assert r.status_code == 200, r.text[:200]

    def test_wrong_secret_is_refused(self, signed):
        uri = "/api/cluster/status"
        r = requests.get(f"{FTL_URL}{uri}",
                         headers=_headers("not-the-secret-at-all", "GET", uri, ANY_NODE),
                         timeout=10)
        assert r.status_code == 401, r.text[:200]

    def test_tampered_signature_is_refused(self, signed):
        uri = "/api/cluster/status"
        headers = _headers(signed["secret"], "GET", uri, ANY_NODE)
        # One hex digit, which is the whole point of a MAC
        headers[HDR_SIG] = ("0" if headers[HDR_SIG][0] != "0" else "1") + headers[HDR_SIG][1:]
        r = requests.get(f"{FTL_URL}{uri}", headers=headers, timeout=10)
        assert r.status_code == 401, r.text[:200]

    def test_signature_of_another_uri_is_refused(self, signed):
        """The URI is signed, so a signature taken for one endpoint does not
        open another."""
        headers = _headers(signed["secret"], "GET", "/api/cluster/lists", ANY_NODE)
        r = requests.get(f"{FTL_URL}/api/cluster/status", headers=headers, timeout=10)
        assert r.status_code == 401, r.text[:200]

    def test_replay_is_refused(self, signed):
        """A signed request is valid once. Replaying the identical bytes is the
        cheapest attack there is against a scheme like this."""
        uri = "/api/cluster/status"
        headers = _headers(signed["secret"], "GET", uri, ANY_NODE)
        first = requests.get(f"{FTL_URL}{uri}", headers=headers, timeout=10)
        assert first.status_code == 200, first.text[:200]
        second = requests.get(f"{FTL_URL}{uri}", headers=headers, timeout=10)
        assert second.status_code == 401, second.text[:200]

    def test_replay_is_refused_while_the_sender_is_quiet(self, signed):
        """A sender whose clock runs ahead signs a sequence that stays inside
        the window for longer than the window. Its last request stays spent for
        all of that time, also when nothing newer follows - which is what a node
        that just went down looks like."""
        uri = "/api/cluster/status"
        seq = int((time.time() + SIG_WINDOW - 5) * 1e6)
        headers = _headers(signed["secret"], "GET", uri, ANY_NODE, seq=seq,
                           sender=secrets.token_hex(8))
        first = requests.get(f"{FTL_URL}{uri}", headers=headers, timeout=10)
        assert first.status_code == 200, first.text[:200]
        time.sleep(SIG_WINDOW + 2)
        second = requests.get(f"{FTL_URL}{uri}", headers=headers, timeout=10)
        assert second.status_code == 401, second.text[:200]

    @pytest.mark.parametrize("offset", [-(SIG_WINDOW + 60), SIG_WINDOW + 60])
    def test_outside_the_window_is_refused(self, signed, offset):
        """Signed correctly, but too old or too far ahead to be current."""
        uri = "/api/cluster/status"
        seq = int((time.time() + offset) * 1e6)
        r = requests.get(f"{FTL_URL}{uri}",
                         headers=_headers(signed["secret"], "GET", uri, ANY_NODE, seq=seq),
                         timeout=10)
        assert r.status_code == 401, r.text[:200]

    def test_addressed_to_another_node_is_refused_for_writes(self, addressed):
        """A GET may be addressed to anybody - reading a status document
        somewhere else gains nothing. Anything that writes may not."""
        uri = "/api/config"
        body = json.dumps({"config": {}})
        headers = _headers(addressed["secret"], "PATCH", uri, OTHER_NODE, body=body)
        headers["Content-Type"] = "application/json"
        r = requests.patch(f"{FTL_URL}{uri}", headers=headers, data=body, timeout=10)
        assert r.status_code == 401, r.text[:200]

    def test_sent_under_our_own_identity_is_refused(self, addressed):
        """Taking a configuration from ourselves over the network is not a thing
        that should ever happen, and it is how an answer of ours handed back
        would look."""
        uri = "/api/config"
        body = json.dumps({"config": {}})
        headers = _headers(addressed["secret"], "PATCH", uri, addressed["id"],
                           body=body, sender=addressed["id"])
        headers["Content-Type"] = "application/json"
        r = requests.patch(f"{FTL_URL}{uri}", headers=headers, data=body, timeout=10)
        assert r.status_code == 401, r.text[:200]


# ---------------------------------------------------------------------------
# What a peer is allowed to read
# ---------------------------------------------------------------------------

class TestClusterCredentials:

    def test_patch_answer_carries_no_credentials(self, addressed):
        """A peer that pushes a configuration is answered, and the answer used
        to carry this node's password hash and its unmasked second-factor
        secret - which a stolen cluster secret is explicitly not meant to
        reach.

        Asked over TLS and on both answers a push can get. Over `http` the
        answer withholds credentials whatever the code does, and the two answers
        are built by different lines - a version of this test that got either
        wrong passed against the bug it was written for."""
        pwhash = addressed["pwhash"]
        assert pwhash, "no password is set, so there is no credential to look for"

        disk = _disk(addressed)
        for changed, what in ((0.5, "a push that was turned away"),
                              (time.time(), "a push that was taken")):
            body = _push({"misc": {"check": {"disk": disk}}}, {"misc.check.disk": changed})
            uri = "/api/config"
            headers = _headers(addressed["secret"], "PATCH", uri, addressed["id"], body=body)
            headers["Content-Type"] = "application/json"
            # Not skipped when TLS is missing. This is the one test in the file
            # whose worth was measured by reverting the fix and watching it
            # fail, and a silent skip is how it would stop meaning anything
            try:
                answer = requests.patch(f"{FTL_URL_TLS}{uri}", headers=headers, data=body,
                                        timeout=20, verify=False)
            except requests.RequestException as err:
                raise AssertionError(
                    f"cannot reach {FTL_URL_TLS} - credentials only travel over TLS, so "
                    f"without it this test cannot check anything: {err}"
                ) from None
            assert answer.status_code == 200, answer.text[:200]
            assert pwhash not in answer.text, f"the password hash came back in {what}"
            assert "totp_secret" not in answer.text, f"the second factor came back in {what}"
            assert "app_pwhash" not in answer.text, f"the application passwords came back in {what}"


class TestClusterPushAnswer:

    @pytest.mark.parametrize("older", [True, False])
    def test_answer_says_whether_the_push_was_taken(self, addressed, older):
        """A push older than what this node holds is kept out, and the sender
        has to learn that rather than believe it caught this node up. The newer
        one carries the value this node already has, so taking it changes
        nothing but the version."""
        disk = _disk(addressed)
        body = _push({"misc": {"check": {"disk": disk + 1 if older else disk}}},
                     {"misc.check.disk": 0.5 if older else time.time()})
        r = _signed_patch(addressed, body)
        assert r.status_code == 200, r.text[:200]
        assert _j(r).get("taken") is (not older), r.text[:200]
        assert _disk(addressed) == disk

    def test_each_item_is_judged_by_its_own_stamp(self, addressed):
        """Two nodes that were apart can each hold the newest version of a
        different item. A push carrying both is taken for the item it holds
        the newer version of and refused for the other, rather than taken or
        refused as a whole."""
        disk = _disk(addressed)
        load = _j(addressed["session"].get(f"{FTL_URL}/api/config/misc/check/load", timeout=10))
        load = load["config"]["misc"]["check"]["load"]
        body = _push({"misc": {"check": {"disk": disk + 1, "load": not load}}},
                     {"misc.check.disk": 0.5, "misc.check.load": time.time()})
        r = _signed_patch(addressed, body)
        assert r.status_code == 200, r.text[:200]
        assert _j(r).get("taken") is True, r.text[:200]
        after = _j(addressed["session"].get(f"{FTL_URL}/api/config/misc/check", timeout=10))
        assert after["config"]["misc"]["check"]["disk"] == disk, "an older item was taken"
        assert after["config"]["misc"]["check"]["load"] is (not load), "a newer item was refused"

        # ...and the node says which item it kept, and why
        status = _j(addressed["session"].get(f"{FTL_URL}/api/cluster/status", timeout=10))
        refused = status["cluster"]["node"]["sync"]["config"]["refused"]
        assert "misc.check.disk (not newer" in refused, refused
        assert "misc.check.load" not in refused, refused

        # Put back, again as the newer version
        r = _signed_patch(addressed, _push({"misc": {"check": {"load": load}}},
                                           {"misc.check.load": time.time()}))
        assert r.status_code == 200, r.text[:200]

    def test_push_larger_than_any_other_request_is_read(self, addressed):
        """A push carries whole items, and dns.hosts on its own outgrows what
        any other request may send. Dated before what this node holds, so it is
        read, judged and kept out without changing anything."""
        _disk(addressed)
        body = _large_push()
        # A peer polls a node before it pushes to it
        assert _signed_poll(addressed).status_code == 200
        r = _signed_patch(addressed, body)
        assert r.status_code == 200, r.text[:200]
        assert _j(r).get("taken") is False, r.text[:200]
        # ...and answered with that alone, however large the document is
        assert "config" not in _j(r), r.text[:200]

    def test_push_not_written_is_not_taken(self, addressed):
        """A push this node cannot write to pihole.toml would be gone at its
        next restart, so it is answered as a failure the sender tries again -
        not as taken. The temporary file the configuration is written through
        is made unusable for the one write."""
        if os.geteuid() != 0:
            pytest.skip("making pihole.toml unwritable needs root")
        disk = _disk(addressed)
        tmp = "/etc/pihole/pihole.toml.tmp"
        if os.path.lexists(tmp):
            os.remove(tmp)
        os.symlink("/nonexistent", tmp)
        try:
            r = _signed_patch(addressed, _push({"misc": {"check": {"disk": disk + 1}}},
                                               {"misc.check.disk": time.time()}))
        finally:
            os.remove(tmp)
        assert r.status_code == 500, r.text[:200]
        assert "taken" not in r.text, r.text[:200]

        # The value went live all the same. Put back as the newer version
        r = _signed_patch(addressed, _push({"misc": {"check": {"disk": disk}}},
                                           {"misc.check.disk": time.time()}))
        assert r.status_code == 200, r.text[:200]
        assert _j(r).get("taken") is True, r.text[:200]
        assert _disk(addressed) == disk
    def test_large_push_needs_a_sender_that_signed_before(self, addressed):
        """The signature covers the body, so it can only be checked once the
        body has been read. The larger buffer is kept for a sender that has
        already signed a request here, so headers anybody can make up do not
        get a megabyte read on their behalf."""
        _disk(addressed)
        body = _large_push()
        sender = secrets.token_hex(8)
        r = _signed_patch(addressed, body, sender=sender)
        assert r.status_code == 401, r.text[:200]

        assert _signed_poll(addressed, sender=sender).status_code == 200
        r = _signed_patch(addressed, body, sender=sender)
        assert r.status_code == 200, r.text[:200]
        assert _j(r).get("taken") is False, r.text[:200]

    def test_local_items_carry_no_stamp(self, addressed):
        """An item that never leaves a node is never dated: a change to it is
        not a newer version of anything the cluster holds."""
        data = _j(addressed["session"].get(f"{FTL_URL}/api/cluster/status", timeout=10))
        items = data["cluster"]["node"]["sync"]["config"]["items"]
        assert items, "this node dates none of its items"
        for key in ("dns.port", "webserver.port", "cluster.name", "debug.api", "dhcp.active"):
            assert key not in items, f"{key} carries a cluster stamp"

    def test_a_default_is_no_starting_point(self, addressed):
        """A node offers what it holds as the starting point only for settings
        somebody changed. An item that starts to travel with an upgrade is
        undated everywhere, and a default offered as one would replace a real
        value settled by identity, e.g., an empty dhcp.hosts on a standby
        wiping the static leases of the node serving DHCP. Blocking is the
        exception: the nodes start with it enabled."""
        data = _j(addressed["session"].get(f"{FTL_URL}/api/cluster/status", timeout=10))
        items = data["cluster"]["node"]["sync"]["config"]["items"]
        baseline = [key for key, stamp in items.items() if 0.0 < stamp <= 1.0]
        assert baseline, "this node offered no starting point at all"

        detailed = _j(addressed["session"].get(f"{FTL_URL}/api/config?detailed=true", timeout=10))
        for key in baseline:
            leaf = detailed["config"]
            for part in key.split("."):
                leaf = leaf[part]
            if key == "dns.blocking.active":
                assert leaf["value"], "disabled blocking is offered as a starting point"
                continue
            assert leaf["modified"], f"{key} is offered as a starting point at its default"
        assert "dns.blocking.active" in baseline


# ---------------------------------------------------------------------------
# Handing a cluster over
# ---------------------------------------------------------------------------

class TestClusterEnrolment:

    def test_enroll_refuses_an_unencrypted_connection(self, api_session):
        """The secret and the password both cross this connection. A signature
        would keep them from being changed, not from being read."""
        r = api_session.post(f"{FTL_URL}/api/cluster/enroll",
                             json={"port": 443}, timeout=10)
        assert r.status_code == 403, r.text[:200]

    def test_enroll_refuses_a_peer(self, addressed):
        """A cluster identity may read what the cluster publishes. The secret is
        what made it a peer in the first place."""
        uri = "/api/cluster/enroll"
        body = json.dumps({"port": 443})
        headers = _headers(addressed["secret"], "POST", uri, addressed["id"], body=body)
        headers["Content-Type"] = "application/json"
        r = requests.post(f"{FTL_URL}{uri}", headers=headers, data=body, timeout=10)
        assert r.status_code in (401, 403), r.text[:200]

    def test_leave_refuses_a_peer(self, addressed):
        """Leaving is an administrator's decision, not a peer's."""
        uri = "/api/cluster/leave"
        body = ""
        headers = _headers(addressed["secret"], "POST", uri, addressed["id"], body=body)
        r = requests.post(f"{FTL_URL}{uri}", headers=headers, timeout=10)
        assert r.status_code in (401, 403), r.text[:200]


# ---------------------------------------------------------------------------
# Teleporter archives
# ---------------------------------------------------------------------------

class TestClusterTeleporter:

    def test_archive_does_not_dissolve_the_cluster(self, cluster, api_session):
        """An archive made before the cluster restores everything but the
        cluster settings, which would reach all the other nodes."""
        url = f"{FTL_URL}/api/config/cluster"
        before = _j(api_session.get(url, timeout=10))["config"]["cluster"]
        with open("/etc/pihole/pihole.toml", encoding="utf-8") as handle:
            head, table, tail = handle.read().partition("\n[cluster]\n")
        assert table, "no [cluster] in pihole.toml"
        tail, enabled = re.subn(r"(?m)^(\s*enabled = )true", r"\1false", tail, count=1)
        tail, members = re.subn(r"(?m)^(\s*members = )\[[^\]]*\]", r"\1[]", tail, count=1)
        assert enabled == 1 and members == 1, "cluster settings not found"
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as archive:
            archive.writestr("etc/pihole/pihole.toml", head + table + tail)

        starts = _starts()
        r = api_session.post(f"{FTL_URL}/api/teleporter", timeout=30,
                             files={"file": ("t.zip", buf.getvalue(), "application/zip")})
        assert r.status_code == 200, r.text[:200]
        assert _wait_for_restart(api_session, starts), "FTL did not come back"
        assert _relogin(api_session), "could not log in after the import"
        assert _j(api_session.get(url, timeout=10))["config"]["cluster"] == before

    def test_empty_member_list_is_not_taken(self, addressed, api_session):
        url = f"{FTL_URL}/api/config/cluster/members"
        before = _j(api_session.get(url, timeout=10))["config"]
        _signed_patch(addressed, _push({"cluster": {"members": []}},
                                       {"cluster.members": time.time()}))
        assert _j(api_session.get(url, timeout=10))["config"] == before

    def test_cli_import_leaves_the_lists_alone(self, cluster, api_session, tmp_path):
        """The running FTL would take them for a foreign database and replace
        them by the lists of its peers."""
        r = api_session.get(f"{FTL_URL}/api/teleporter", timeout=30)
        assert r.status_code == 200, r.text[:200]
        path = tmp_path / "lists.zip"
        with zipfile.ZipFile(io.BytesIO(r.content)) as full, zipfile.ZipFile(path, "w") as archive:
            archive.writestr("etc/pihole/gravity.db", full.read("etc/pihole/gravity.db"))
        done = subprocess.run(["./pihole-FTL", "--teleporter", str(path)],
                              capture_output=True, text=True, timeout=60)
        assert done.returncode == 0, done.stdout
        assert "Imported" not in done.stdout, done.stdout
        assert "This node is part of a cluster" in done.stdout, done.stdout


# ---------------------------------------------------------------------------
# Handing the configuration to a peer
# ---------------------------------------------------------------------------

class TestClusterPush:

    def test_node_pushes_to_a_peer_and_survives(self, signed, api_session):
        """The document a node hands to its peers is built by the cluster
        thread, with no connection behind it. A peer that holds no
        configuration is caught up within a round or two."""
        if signed["fake"] is None:
            pytest.skip("clustering was already on, so there is no stand-in peer")

        deadline = time.time() + 60
        while time.time() < deadline and not _FakePeer.pushes:
            time.sleep(1)

        assert _FakePeer.pushes, "the node never handed its configuration to the peer"
        assert _answering(api_session), "the node stopped answering after the push"

        path, body = _FakePeer.pushes[0]
        document = json.loads(body)
        assert "config" in document, body[:200]
        # Every item goes with the time it was changed at
        assert document.get("changed"), body[:200]
        assert all(stamp > 0.0 for stamp in document["changed"].values()), body[:200]
        # Credentials only travel to https:// members
        assert signed["pwhash"] not in body

    def test_push_retries_when_peer_credential_state_changes(self, signed, api_session):
        """A peer whose config fingerprint stays apart latches further pushes
        until something moves. Turning credential acceptance on or changing the
        peer's credential hash must clear that latch even when the config hash
        stays unchanged."""
        if signed["fake"] is None:
            pytest.skip("clustering was already on, so there is no stand-in peer")

        deadline = time.time() + 60
        while time.time() < deadline and not _FakePeer.pushes:
            time.sleep(1)
        assert _FakePeer.pushes, "the node never handed its configuration to the peer"

        # Wait for quiet polls and confirm the push latch stays silent.
        polls = _FakePeer.polls
        quiet = len(_FakePeer.pushes)
        deadline = time.time() + 30
        while time.time() < deadline and _FakePeer.polls < polls + 2:
            time.sleep(1)
        assert _FakePeer.polls >= polls + 2, "the node stopped polling the stand-in"
        assert len(_FakePeer.pushes) == quiet, "the push latch did not hold across quiet polls"

        try:
            before = len(_FakePeer.pushes)
            _FakePeer.accepts_credentials = True
            deadline = time.time() + 35
            while time.time() < deadline and len(_FakePeer.pushes) == before:
                time.sleep(1)
            assert len(_FakePeer.pushes) > before, \
                "turning on peer credential acceptance did not clear the push latch"

            # Wait for the latch to re-arm and stay quiet before testing a credential hash change.
            polls = _FakePeer.polls
            quiet = len(_FakePeer.pushes)
            deadline = time.time() + 30
            while time.time() < deadline and _FakePeer.polls < polls + 2:
                time.sleep(1)
            assert _FakePeer.polls >= polls + 2, "the node stopped polling the stand-in"
            assert len(_FakePeer.pushes) == quiet, "the push latch did not re-arm after the retry"

            before = len(_FakePeer.pushes)
            _FakePeer.credentials = "1111111111111111"
            deadline = time.time() + 35
            while time.time() < deadline and len(_FakePeer.pushes) == before:
                time.sleep(1)
            assert len(_FakePeer.pushes) > before, \
                "changing the peer credential hash did not clear the push latch"
        finally:
            _FakePeer.accepts_credentials = False
            _FakePeer.credentials = ""

    def test_starting_points_are_handed_over_once(self, signed, api_session):
        """Two nodes holding the same starting point of an item settle it by
        identity: the higher one hands its value over, and the peer holds it at
        the same stamp afterwards. Handing it over again at every catch-up
        rewrote the peer's state for nothing, so it is sent once per value.

        The stand-in publishes this node's stamps and a fingerprint that moves
        with every poll, so this node keeps comparing and finds nothing to send."""
        if signed["fake"] is None:
            pytest.skip("clustering was already on, so there is no stand-in peer")
        assert signed["id"] > FAKE_NODE, "this node does not rank above the stand-in"

        # Handed over once already, as in the test above
        deadline = time.time() + 60
        while time.time() < deadline and not _FakePeer.pushes:
            time.sleep(1)
        assert _FakePeer.pushes, "the node never handed its configuration to the peer"

        status = _j(api_session.get(f"{FTL_URL}/api/cluster/status", timeout=10))
        items = status["cluster"]["node"]["sync"]["config"]["items"]
        baseline = {key for key, stamp in items.items() if stamp <= 1.0}
        if not baseline:
            pytest.skip("this node holds no starting point")

        _FakePeer.items = dict(items)
        _FakePeer.hash_moves = True
        start = len(_FakePeer.pushes)
        try:
            # Two rounds at the default interval, each seeing another fingerprint
            polls = _FakePeer.polls
            deadline = time.time() + 45
            while time.time() < deadline and _FakePeer.polls < polls + 3:
                time.sleep(1)
            assert _FakePeer.polls >= polls + 3, "the node stopped polling the stand-in"
            sent = [set(json.loads(body).get("changed", {})) & baseline
                    for _, body in _FakePeer.pushes[start:]]
        finally:
            _FakePeer.items = {}
            _FakePeer.hash_moves = False

        assert not any(sent), f"starting points handed over again: {sorted(set().union(*sent))[:10]}"

    def test_static_leases_travel(self, signed, api_session):
        """Static leases belong to the clients rather than to the node, and the
        node taking DHCP over needs them. dhcp.hosts goes to the peers like any
        other synchronized setting, while the rest of dhcp.* stays local."""
        if signed["fake"] is None:
            pytest.skip("clustering was already on, so there is no stand-in peer")

        lease = "00:11:22:33:44:55,192.168.0.123,laptop"
        start = len(_FakePeer.pushes)
        # Without the restart a static lease asks for: DHCP is off here, so it
        # changes nothing dnsmasq does, and the next tests need this node up
        r = api_session.patch(f"{FTL_URL}/api/config?restart=false",
                              json={"config": {"dhcp": {"hosts": [lease]}}}, timeout=25)
        assert r.status_code == 200, r.text[:200]
        try:
            document = None
            deadline = time.time() + 45
            while time.time() < deadline and document is None:
                for _, body in _FakePeer.pushes[start:]:
                    if "dhcp.hosts" in json.loads(body).get("changed", {}):
                        document = json.loads(body)
                time.sleep(1)
            assert document is not None, "dhcp.hosts never reached the peer"
            assert document["config"]["dhcp"]["hosts"] == [lease], json.dumps(document)[:300]
            assert "dhcp.active" not in document["changed"], json.dumps(document)[:300]
        finally:
            r = api_session.patch(f"{FTL_URL}/api/config?restart=false",
                                  json={"config": {"dhcp": {"hosts": []}}}, timeout=25)
            assert r.status_code == 200, r.text[:200]


LEASES_FILE = "/etc/pihole/dhcp.leases"

TOML_FILE = "/etc/pihole/pihole.toml"
PID_FILE = "/run/pihole-FTL.pid"
# Where test/run.sh puts the binary it starts
FTL_BINARY = "/home/pihole/pihole-FTL"

# dhcp.active as pihole.toml has it, which is not what a node holding DHCP back
# runs with and so not what the API says
DHCP_ACTIVE = re.compile(r"(^\[dhcp\].*?^[ \t]*active[ \t]*=[ \t]*)(true|false)", re.M | re.S)


def _saved_dhcp_active():
    with open(TOML_FILE, encoding="utf-8") as handle:
        return DHCP_ACTIVE.search(handle.read()).group(2)


def _cold_start(session, edit):
    """Stops FTL, changes pihole.toml and starts it again, as a reboot would."""
    with open(PID_FILE, encoding="utf-8") as handle:
        os.kill(int(handle.read().strip()), signal.SIGTERM)
    deadline = time.time() + 60
    while subprocess.run(["pidof", "-s", "pihole-FTL"], capture_output=True,
                         check=False).returncode == 0:
        assert time.time() < deadline, "FTL did not stop"
        time.sleep(0.5)

    with open(TOML_FILE, encoding="utf-8") as handle:
        toml = handle.read()
    with open(TOML_FILE, "w", encoding="utf-8") as handle:
        handle.write(edit(toml))

    starts = _starts()
    subprocess.run(["su", "pihole", "-s", "/bin/sh", "-c", FTL_BINARY],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
    assert _wait_for_restart(session, starts), "FTL did not come back"
    assert _relogin(session), "could not log in after the restart"


def _cold_start_with_dhcp(session, value):
    """A restart FTL does by itself does not hold DHCP back."""
    _cold_start(session, lambda toml: DHCP_ACTIVE.sub(lambda m: m.group(1) + value, toml, count=1))


def _lease(address, name):
    mac = f"00:11:22:33:44:{int(address.rsplit('.', 1)[1]):02x}"
    return f"{int(time.time()) + 3600} {mac} {address} {name} *\n".encode()


def _wait_for_answer(read, expected, timeout=60):
    answer = None
    deadline = time.time() + timeout
    while time.time() < deadline:
        answer = read()
        if answer == expected:
            return
        time.sleep(1)
    pytest.fail(f"got {answer!r}, not {expected!r}")


class TestClusterLeases:

    @pytest.fixture(scope="class")
    def standby(self, cluster, api_session):
        """This node on standby for the stand-in peer, which serves DHCP."""
        if cluster["fake"] is None:
            pytest.skip("clustering was already on, so there is no stand-in peer")

        _FakePeer.leases = b""
        try:
            _patch(api_session, {"cluster": {"dhcp": {"failover": True}}}, expect_restart=True)
            assert _relogin(api_session), "could not log in after the restart"
            yield
        finally:
            _patch(api_session, {"cluster": {"dhcp": {"failover": False}}}, expect_restart=True)
            _FakePeer.leases = None
            assert _relogin(api_session), "could not log in after the restart"

    def test_standby_answers_lease_names(self, standby):
        """Every node is advertised as a DNS server, so one that does not serve
        DHCP answers the names of the clients as well - until the serving node
        released the lease."""
        def dig(*args):
            r = subprocess.run(["dig", "+short", "+time=2", "+tries=1", "@127.0.0.1", *args],
                               capture_output=True, text=True, check=False)
            return r.stdout.strip()

        _FakePeer.leases = _lease("192.168.0.124", "lease-laptop")
        _wait_for_answer(lambda: dig("lease-laptop"), "192.168.0.124")
        assert dig("-x", "192.168.0.124").startswith("lease-laptop.")

        _FakePeer.leases = b""
        _wait_for_answer(lambda: dig("lease-laptop"), "")

    def test_release_missed_during_a_restart(self, standby, api_session):
        """A lease the serving node released while this one was away must not
        stay in the copy a takeover starts from."""
        def leases():
            with open(LEASES_FILE, "rb") as handle:
                return handle.read()

        released = _lease("192.168.0.125", "lease-phone")
        kept = _lease("192.168.0.126", "lease-tablet")
        _FakePeer.leases = released + kept
        _wait_for_answer(leases, released + kept)

        _FakePeer.down = True
        try:
            _FakePeer.leases = kept
            starts = _starts()
            r = api_session.post(f"{FTL_URL}/api/action/restartdns", timeout=25)
            assert r.status_code == 200, r.text[:200]
            assert _wait_for_restart(api_session, starts), "FTL did not come back"
            assert _relogin(api_session), "could not log in after the restart"
        finally:
            _FakePeer.down = False
        _wait_for_answer(leases, kept)

    def test_held_back_dhcp_is_written_down(self, standby, api_session):
        """A node that served DHCP before it stopped and finds another serving
        must not keep dhcp.active in pihole.toml: leaving the cluster or
        switching clustering off would start a second DHCP server."""
        if os.geteuid() != 0 or not os.path.exists(FTL_BINARY):
            pytest.skip("needs to stop and start the FTL of test/run.sh")

        assert _saved_dhcp_active() == "false"
        _cold_start_with_dhcp(api_session, "true")
        try:
            _wait_for_answer(_saved_dhcp_active, "false")
        finally:
            # Left set, the next restart without the cluster would serve DHCP
            if _saved_dhcp_active() != "false":
                _cold_start_with_dhcp(api_session, "false")

    def test_config_change_keeps_dhcp_held_back(self, standby, api_session):
        """Another setting saved while DHCP waits for the cluster, or a save
        that failed, must not write the waiting state to pihole.toml."""
        if os.geteuid() != 0 or not os.path.exists(FTL_BINARY):
            pytest.skip("needs to stop and start the FTL of test/run.sh")

        def running():
            r = api_session.get(f"{FTL_URL}/api/config/dhcp/active", timeout=10)
            return _j(r)["config"]["dhcp"]["active"]

        url = f"{FTL_URL}/api/config/misc/delay_startup"
        delay = _j(api_session.get(url, timeout=10))["config"]["misc"]["delay_startup"]
        blocked = TOML_FILE + ".tmp"
        _FakePeer.down = True
        try:
            _cold_start_with_dhcp(api_session, "true")
            assert running() is False

            os.mkdir(blocked)
            try:
                r = api_session.patch(f"{FTL_URL}/api/config", timeout=25,
                                      json={"config": {"dhcp": {"active": False}}})
                assert r.status_code == 500, r.text[:200]
            finally:
                os.rmdir(blocked)

            _patch(api_session, {"misc": {"delay_startup": delay + 1}})
            assert running() is False
            assert _saved_dhcp_active() == "true"
        finally:
            _FakePeer.down = False
            _wait_for_answer(_saved_dhcp_active, "false")
            _patch(api_session, {"misc": {"delay_startup": delay}})


# ---------------------------------------------------------------------------
# The lists
# ---------------------------------------------------------------------------

GRAVITY_DB = "/etc/pihole/gravity.db"


def _swap_gravity():
    """What gravity.sh does at the end of every run: the lists copied into a new
    file, which takes the place of the old one. The old one is kept beside it,
    as gravity.sh does, and FTL reads that as the file being renamed."""
    st = os.stat(GRAVITY_DB)
    new = GRAVITY_DB + ".swap"
    src = sqlite3.connect(f"file:{GRAVITY_DB}?mode=ro", uri=True)
    dst = sqlite3.connect(new)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()
    os.chown(new, st.st_uid, st.st_gid)
    os.chmod(new, st.st_mode & 0o777)
    os.rename(GRAVITY_DB, "/etc/pihole/gravity_old.db")
    os.rename(new, GRAVITY_DB)


PIHOLE_SCRIPT = "/usr/local/bin/pihole"


@pytest.fixture()
def failing_gravity(cluster, api_session):
    """A `pihole -g` that fails. A restart retries the rebuild at once, and it
    works again by then."""
    if os.geteuid() != 0 or os.path.exists(PIHOLE_SCRIPT):
        pytest.skip("needs to provide the pihole script")

    def script(code):
        with open(PIHOLE_SCRIPT, "w", encoding="utf-8") as handle:
            handle.write(f"#!/bin/sh\nexit {code}\n")
        os.chmod(PIHOLE_SCRIPT, 0o755)

    script(1)
    try:
        yield
    finally:
        script(0)
        starts = _starts()
        r = api_session.post(f"{FTL_URL}/api/action/restartdns", timeout=25)
        assert r.status_code == 200, r.text[:200]
        assert _wait_for_restart(api_session, starts), "FTL did not come back"
        assert _relogin(api_session), "could not log in after the restart"
        _wait_for_answer(lambda: _gravity_state(api_session)["owed"], False)
        os.remove(PIHOLE_SCRIPT)


def _saved_lists():
    """The list versions in cluster.state as {"gravity": hash, "pending": hash}."""
    with open("/etc/pihole/cluster.state", encoding="utf-8") as handle:
        return {line.split()[0]: line.split()[-1] for line in handle
                if line.startswith(("gravity ", "pending "))}


def _gravity_state(session):
    status = _j(session.get(f"{FTL_URL}/api/cluster/status", timeout=10))
    return status["cluster"]["node"]["sync"]["gravity"]


class TestClusterLists:

    def test_list_edit_survives_a_swapped_database(self, cluster, api_session):
        """A list edit made through the API is dated as an edit made here, also
        when a gravity run swaps gravity.db before the next round looks: the
        tables in the new file are the ones the edit left. Only tables nothing
        explains count as a database restored or copied in, which the cluster's
        lists replace."""
        if os.geteuid() != 0:
            pytest.skip("swapping gravity.db needs root")

        before = _gravity_state(api_session)
        domain = "swapped.cluster.example"
        r = api_session.post(f"{FTL_URL}/api/domains/deny/exact",
                             json={"domain": domain}, timeout=10)
        assert r.status_code == 201, r.text[:200]
        written = time.time()
        try:
            _swap_gravity()

            # Judged by the next round
            deadline = time.time() + 40
            after = before
            while time.time() < deadline and after["hash"] == before["hash"]:
                time.sleep(1)
                after = _gravity_state(api_session)
            assert after["hash"] != before["hash"], "no round recorded the edit"
            assert after["changed"] >= written - 5, \
                f"the edit was not dated as one made here: {json.dumps(after)}"
        finally:
            r = api_session.delete(f"{FTL_URL}/api/domains/deny/exact/{domain}", timeout=10)
            assert r.status_code == 204, r.text[:200]

    def test_owed_rebuild_follows_a_second_edit(self, failing_gravity, api_session):
        """While a rebuild fails, the lists it is owed for are the ones on disk.
        Compared against older ones, newer lists of a peer would look like they
        arrive over an edit made here and be turned away."""
        address = "https://owed.cluster.example/list.txt"
        domain = "owed.cluster.example"
        r = api_session.post(f"{FTL_URL}/api/lists?type=block", json={"address": address},
                             timeout=10)
        assert r.status_code == 201, r.text[:200]
        try:
            _wait_for_answer(lambda: _gravity_state(api_session)["owed"], True)
            _wait_for_answer(lambda: len(_saved_lists()), 2)
            first = _saved_lists()["gravity"]

            r = api_session.post(f"{FTL_URL}/api/domains/deny/exact", json={"domain": domain},
                                 timeout=10)
            assert r.status_code == 201, r.text[:200]
            _wait_for_answer(lambda: _saved_lists()["gravity"] != first, True)
            _wait_for_answer(lambda: _saved_lists()["pending"] == _saved_lists()["gravity"], True,
                             timeout=20)
        finally:
            api_session.delete(f"{FTL_URL}/api/domains/deny/exact/{domain}", timeout=10)
            api_session.delete(f"{FTL_URL}/api/lists/{address.replace('/', '%2F')}?type=block",
                               timeout=10)


# ---------------------------------------------------------------------------
# The virtual IP address
# ---------------------------------------------------------------------------

def _own_subnets():
    """This machine's addresses that belong to a subnet, read from `ip`."""
    try:
        out = subprocess.run(["ip", "-j", "addr"], capture_output=True, text=True,
                             timeout=5, check=True).stdout
        links = json.loads(out)
    except (OSError, ValueError, subprocess.SubprocessError):
        return []
    found = []
    for link in links:
        for addr in link.get("addr_info", []):
            full = 32 if addr.get("family") == "inet" else 128
            if addr.get("scope") == "global" and addr.get("prefixlen", full) < full:
                found.append(ipaddress.ip_interface(f"{addr['local']}/{addr['prefixlen']}"))
    return found


def _own_subnet_addresses():
    return [str(iface.ip) for iface in _own_subnets()]


class TestClusterVip:

    @pytest.mark.parametrize("address", [
        "0.0.0.0", "127.0.0.1", "224.0.0.1", "255.255.255.255", "169.254.1.1",
        "::", "::1", "ff02::1", "fe80::1", "::ffff:192.168.0.1",
    ])
    def test_address_that_cannot_be_shared_is_refused(self, api_session, address):
        """Every DHCP client is handed this address, and the elected node adds it
        to its interface, so it has to be a unicast address of the network."""
        r = api_session.patch(f"{FTL_URL}/api/config",
                              json={"config": {"cluster": {"vip": {"address": address}}}},
                              timeout=10)
        assert r.status_code == 400, r.text[:200]

    def test_own_address_is_refused(self, api_session):
        """A node's own address would be taken away from it by whichever
        node is elected to hold the virtual one."""
        own = _own_subnet_addresses()
        if not own:
            pytest.skip("this machine has no address on a subnet")
        r = api_session.patch(f"{FTL_URL}/api/config",
                              json={"config": {"cluster": {"vip": {"address": own[0]}}}},
                              timeout=10)
        assert r.status_code == 400, r.text[:200]

    def test_network_and_broadcast_address_are_refused(self, api_session):
        """Neither is a host on this node's subnet, and every host there
        answers the broadcast address."""
        nets = [iface.network for iface in _own_subnets()
                if iface.network.num_addresses >= 4]
        if not nets:
            pytest.skip("this machine has no address on a subnet")
        reserved = [nets[0].network_address]
        if nets[0].version == 4:
            reserved.append(nets[0].broadcast_address)
        for address in reserved:
            r = api_session.patch(f"{FTL_URL}/api/config",
                                  json={"config": {"cluster": {"vip": {"address": str(address)}}}},
                                  timeout=10)
            assert r.status_code == 400, f"{address}: {r.text[:200]}"

    def test_address_of_a_member_set_along_is_refused(self, api_session):
        """The address is checked against the member list of the same request,
        as the next start would reset it."""
        r = api_session.patch(f"{FTL_URL}/api/config", timeout=10, json={"config": {"cluster": {
            "members": ["http://192.0.2.10", "http://192.0.2.11"],
            "vip": {"address": "192.0.2.11"},
        }}})
        assert r.status_code == 400, r.text[:200]
        assert "address of a cluster member" in r.text, r.text[:200]


# ---------------------------------------------------------------------------
# Who proves a member alive
# ---------------------------------------------------------------------------

def _poll(secret, sender, query=""):
    uri = "/api/cluster/status" + query
    r = requests.get(f"{FTL_URL}{uri}", headers=_headers(secret, "GET", uri, ANY_NODE, sender=sender),
                     timeout=10)
    assert r.status_code == 200, r.text[:200]
    return _j(r)["cluster"]


class TestClusterPollIdentity:

    def test_vip_release_prompts_two_polls(self, signed):
        """A planned handover can confirm the vacancy without waiting two intervals."""
        if signed["fake"] is None:
            pytest.skip("requires a stand-in peer")
        secret = signed["secret"]
        try:
            _FakePeer.vip_held = True
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                status = _poll(secret, OTHER_NODE)
                if any(p["url"] == _FakePeer.url and p["vip"]["held"] for p in status["peers"]):
                    break
                time.sleep(0.25)
            else:
                pytest.fail("the peer never reported holding the VIP")
            _FakePeer.vip_held = False
            before = _FakePeer.polls
            _poll(secret, FAKE_NODE, "?vip_released=true")
            deadline = time.monotonic() + status["node"]["interval"] / 2
            while time.monotonic() < deadline and _FakePeer.polls < before + 2:
                time.sleep(0.1)
            assert _FakePeer.polls >= before + 2

            # Also once this node no longer counts it as the holder, as for a
            # member that has left the cluster
            deadline = time.monotonic() + 30
            while any(p["vip"]["held"] for p in _poll(secret, OTHER_NODE)["peers"]):
                assert time.monotonic() < deadline, "the peer still holds the VIP"
                time.sleep(0.25)
            before = _FakePeer.polls
            _poll(secret, FAKE_NODE, "?vip_released=true")
            deadline = time.monotonic() + status["node"]["interval"] / 2
            while time.monotonic() < deadline and _FakePeer.polls < before + 2:
                time.sleep(0.1)
            assert _FakePeer.polls >= before + 2
        finally:
            _FakePeer.vip_held = False

    def test_only_the_member_proves_itself_alive(self, signed):
        """In a pair, the other member counts against this node while it polls
        this node and cannot be polled. Anybody else holding the secret - a
        removed node, a monitoring script - says nothing about that member."""
        if signed["fake"] is None:
            pytest.skip("clustering was already on, so there is no stand-in peer")

        secret = signed["secret"]
        _FakePeer.down = True
        try:
            status = _poll(secret, OTHER_NODE)
            interval = status["node"]["interval"]
            deadline = time.time() + 3 * interval + 10
            while time.time() < deadline:
                fake = [p for p in status["peers"] if p["url"] == _FakePeer.url]
                if fake and not fake[0]["reachable"]:
                    break
                time.sleep(1)
                status = _poll(secret, OTHER_NODE)
            else:
                pytest.fail("this node never noticed the stand-in peer was gone")

            # Polled by a sender that is no member, over more than two rounds
            until = time.time() + 2.5 * interval
            while time.time() < until:
                status = _poll(secret, OTHER_NODE, "?dhcp=false&vip=false")
                assert status["node"]["quorum"] is True, "a poll by a non-member counted for the member"
                time.sleep(2)

            # ...and by the member itself
            deadline = time.time() + 3 * interval
            while time.time() < deadline:
                status = _poll(secret, FAKE_NODE, "?dhcp=false&vip=false")
                if status["node"]["quorum"] is False:
                    break
                time.sleep(2)
            else:
                pytest.fail("the member polling this node did not count")
        finally:
            _FakePeer.down = False


class TestClusterStopping:

    @pytest.mark.parametrize("bad_gateway", [False, True])
    def test_a_stopping_member_is_gone_until_it_runs_again(self, signed, bad_gateway):
        """A member on its way down says so, and is gone at once rather than
        after missed polls - also while its web server still answers under the
        run that said it. It counts again when it answers under a new run, and
        the notice does not prove it alive the way a poll does."""
        if signed["fake"] is None:
            pytest.skip("clustering was already on, so there is no stand-in peer")

        secret = signed["secret"]

        def stand_in():
            status = _poll(secret, OTHER_NODE)
            return status, next(p for p in status["peers"] if p["url"] == _FakePeer.url)

        status, entry = stand_in()
        interval = status["node"]["interval"]
        deadline = time.time() + 3 * interval + 10
        while not entry["reachable"] and time.time() < deadline:
            time.sleep(1)
            status, entry = stand_in()
        assert entry["reachable"], "the stand-in peer is not reachable to begin with"

        old_run = _FakePeer.run
        new_run = "2" * 32 if old_run != "2" * 32 else "3" * 32
        _FakePeer.bad_gateway_once = bad_gateway
        try:
            _poll(secret, FAKE_NODE, f"?stopping={old_run}")
            # The notice asks for a round straight away, not at the next one
            deadline = time.time() + interval / 2
            while time.time() < deadline:
                status, entry = stand_in()
                if not entry["reachable"]:
                    break
                time.sleep(0.5)
            assert not entry["reachable"], "the stopping member still counts"
            assert entry["error"] == "stopping", entry["error"]

            _FakePeer.run = new_run
            deadline = time.time() + 3 * interval + 10
            while time.time() < deadline:
                status, entry = stand_in()
                if entry["reachable"]:
                    break
                time.sleep(1)
            assert entry["reachable"], "the member never counted again under a new run"
        finally:
            # A new run either way, so a failure here leaves nothing stopped
            _FakePeer.bad_gateway_once = False
            _FakePeer.run = new_run

    def test_a_stopping_member_no_longer_proves_itself_alive(self, signed):
        """In a pair, the other member counts against this node while it polls
        this node and cannot be polled. One that said it is stopping does not:
        its last poll is from before, and holding this node back on it is the
        wait the notice is there to save."""
        if signed["fake"] is None:
            pytest.skip("clustering was already on, so there is no stand-in peer")

        secret = signed["secret"]
        _FakePeer.down = True
        try:
            status = _poll(secret, OTHER_NODE)
            interval = status["node"]["interval"]
            deadline = time.time() + 3 * interval + 10
            while time.time() < deadline:
                status = _poll(secret, FAKE_NODE, "?dhcp=false&vip=false")
                if status["node"]["quorum"] is False:
                    break
                time.sleep(2)
            else:
                pytest.fail("the member polling this node did not count")

            _poll(secret, FAKE_NODE, f"?stopping={_FakePeer.run}")
            deadline = time.time() + interval / 2
            while time.time() < deadline:
                status = _poll(secret, OTHER_NODE)
                if status["node"]["quorum"] is True:
                    break
                time.sleep(0.5)
            assert status["node"]["quorum"] is True, "a stopping member still counted as polling"
        finally:
            _FakePeer.down = False
            _FakePeer.run = "4" * 32


class TestClusterPeerErrors:

    @pytest.mark.parametrize("code, offset, error", [
        (404, 0, "Too old for clustering"),
        (401, 0, "Not accepted - clustering is off there, or it is in another cluster"),
        (401, 3600, "Not accepted - the clocks differ too much"),
        (502, 0, "Unexpected answer"),
    ])
    def test_a_refusing_member_says_why(self, signed, code, offset, error):
        """The reason the web interface shows for a member that answers but
        refuses, in words rather than codes and figures."""
        if signed["fake"] is None:
            pytest.skip("clustering was already on, so there is no stand-in peer")

        secret = signed["secret"]

        def stand_in():
            status = _poll(secret, OTHER_NODE)
            return status, next(p for p in status["peers"] if p["url"] == _FakePeer.url)

        status, entry = stand_in()
        interval = status["node"]["interval"]
        _FakePeer.refuse = code
        _FakePeer.clock_offset = offset
        try:
            deadline = time.time() + 3 * interval + 10
            while entry["error"] != error and time.time() < deadline:
                time.sleep(1)
                status, entry = stand_in()
            assert entry["error"] == error, entry["error"]
        finally:
            _FakePeer.refuse = 0
            _FakePeer.clock_offset = 0
            # Back in the cluster for whatever comes next
            deadline = time.time() + 3 * interval + 10
            while not entry["reachable"] and time.time() < deadline:
                time.sleep(1)
                status, entry = stand_in()

# ---------------------------------------------------------------------------
# A two-factor code used on a peer
# ---------------------------------------------------------------------------

TOTP_SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"


def _totp_code(step):
    key = base64.b32decode(TOTP_SECRET)
    digest = hmac.new(key, step.to_bytes(8, "big"), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    return (int.from_bytes(digest[offset:offset + 4], "big") & 0x7FFFFFFF) % 1_000_000


def _totp_login(step):
    return requests.post(f"{FTL_URL}/api/auth",
                         json={"password": PASSWORD, "totp": _totp_code(step)}, timeout=10)


class TestClusterTotp:

    def test_code_used_on_a_peer_is_refused_here(self, addressed, api_session):
        """A peer that accepts a two-factor code tells this node right away, so
        the code is refused here before this node would poll that peer. Only
        where the second-factor secret travels, which needs every member to be
        an https:// one."""
        if addressed["fake"] is None:
            pytest.skip("clustering was already on, so the member list is not this file's")

        members = _j(api_session.get(f"{FTL_URL}/api/config/cluster/members", timeout=10))
        members = members["config"]["cluster"]["members"]
        encrypted = [m for m in members if m.startswith("https://")]
        encrypted.append(f"https://127.0.0.1:{_free_port()}")
        _patch(api_session, {"cluster": {"members": encrypted, "sync": {"credentials": True}}},
               expect_restart=True)
        assert _relogin(api_session), "could not log in after the restart"

        sid = None
        try:
            r = api_session.patch(f"{FTL_URL}/api/config",
                                  json={"config": {"webserver": {"api": {"totp_secret": TOTP_SECRET}}}},
                                  timeout=20)
            assert r.status_code == 200, r.text[:200]

            # A step far ahead was never accepted anywhere and is ignored, or
            # the login with the next step below would be refused as well
            step = int(time.time() // 30)
            for told in (step + 1000, step):
                uri = f"/api/cluster/status?totp={told}"
                r = requests.get(f"{FTL_URL}{uri}",
                                 headers=_headers(addressed["secret"], "GET", uri, addressed["id"]),
                                 timeout=10)
                assert r.status_code == 200, r.text[:200]

            r = _totp_login(step)
            if r.status_code == 200:
                sid = r.json()["session"]["sid"]
            assert r.status_code == 401, "a code the peer used was accepted here"
            assert _j(r)["error"]["message"] == "Reused 2FA token", r.text[:200]

            # One 2FA attempt per second. The next step is still unused
            time.sleep(1.1)
            r = _totp_login(step + 1)
            assert r.status_code == 200, r.text[:200]
            sid = r.json()["session"]["sid"]
        finally:
            # A session to clear the secret with, whatever went wrong above
            for later in (1, 2):
                if sid:
                    break
                time.sleep(1.1)
                r = _totp_login(int(time.time() // 30) + later)
                sid = r.json().get("session", {}).get("sid") if r.status_code == 200 else None
            if sid:
                api_session.headers["X-FTL-SID"] = sid
                api_session.patch(f"{FTL_URL}/api/config",
                                  json={"config": {"webserver": {"api": {"totp_secret": ""}}}},
                                  timeout=20)
                assert _relogin(api_session), "could not log in after clearing the 2FA secret"
            _patch(api_session, {"cluster": {"members": members, "sync": {"credentials": False}}},
                   expect_restart=True)
            assert _relogin(api_session), "could not log in after the restart"


# ---------------------------------------------------------------------------
# Pausing blocking on all members
# ---------------------------------------------------------------------------

def _override(scope, target="", domain="", blocking=False, timer=300):
    return {"scope": scope, "target": target, "domain": domain, "blocking": blocking,
            "timer": timer}


def _dig(domain, client):
    """The answer a client gets. Its address is sent along, as the clients on
    this machine are all loopback ones."""
    return subprocess.run(["dig", "+short", "+tries=1", "+time=5", f"+subnet={client}/32",
                           "@127.0.0.1", domain, "A"],
                          capture_output=True, text=True, timeout=20, check=True).stdout.strip()


class TestClusterBlocking:

    @pytest.fixture()
    def peer(self, addressed, api_session):
        if addressed["fake"] is None:
            pytest.skip("requires a stand-in peer")
        # The notices below are only acted on once this node knows the peer
        deadline = time.time() + 60
        while not any(p["url"] == _FakePeer.url and p["reachable"]
                      for p in _poll(addressed["secret"], OTHER_NODE)["peers"]):
            assert time.time() < deadline, "the peer is not reachable"
            time.sleep(0.5)
        yield lambda *overrides: self._hand_over(addressed, api_session, overrides)
        _FakePeer.blocking = {"changed": 0, "overrides": []}
        api_session.post(f"{FTL_URL}/api/dns/blocking", json={"blocking": True}, timeout=10)

    @staticmethod
    def _shared(session):
        return _j(session.get(f"{FTL_URL}/api/cluster/blocking", timeout=10))

    @staticmethod
    def _status(session):
        return _j(session.get(f"{FTL_URL}/api/dns/blocking", timeout=10))

    @staticmethod
    def _set(session, **body):
        r = session.post(f"{FTL_URL}/api/dns/blocking", json=body, timeout=10)
        assert r.status_code == 200, r.text[:200]
        return _j(r)

    def _hand_over(self, addressed, session, overrides):
        """The peer changes its list and says so, and this node takes it."""
        changed = round(max(time.time(), self._shared(session)["changed"]) + 0.002, 3)
        _FakePeer.blocking = {"changed": changed, "overrides": list(overrides)}
        # Long before this node would poll the peer anyway
        deadline = time.time() + 5
        _poll(addressed["secret"], FAKE_NODE, "?dhcp=false&vip=false&blocking=true")
        while self._shared(session)["changed"] < changed:
            assert time.time() < deadline, "the list of the peer was not taken"
            time.sleep(0.05)
        return self._status(session)

    def test_global_timer_is_taken_and_ended(self, peer):
        status = peer(_override("global", timer=300))
        assert status["blocking"] == "disabled"
        assert 290 < status["timer"] <= 300
        status = peer()
        assert status["blocking"] == "enabled" and status["timer"] is None

    def test_unknown_client_and_domain_apply_from_the_first_query(self, peer):
        """The peer has seen them, this node has not. The first query is the one
        somebody makes right after allowing the domain."""
        assert _dig("gravity.ftl", "198.51.100.9") == "0.0.0.0"
        status = peer(_override("address", "198.51.100.7"),
                      _override("address", "198.51.100.8", "gravity-aaaa.ftl"))
        assert [o["client"] for o in status["overrides"]] == ["198.51.100.7"]
        assert [(a["client"], a["domain"]) for a in status["allowances"]] == \
            [("198.51.100.8", "gravity-aaaa.ftl")]

        assert _dig("gravity.ftl", "198.51.100.7") != "0.0.0.0"
        assert _dig("gravity-aaaa.ftl", "198.51.100.8") != "0.0.0.0"
        assert _dig("gravity.ftl", "198.51.100.8") == "0.0.0.0"
        assert _dig("gravity-aaaa.ftl", "198.51.100.9") == "0.0.0.0"

        peer()
        assert _dig("gravity.ftl", "198.51.100.7") == "0.0.0.0"
        assert _dig("gravity-aaaa.ftl", "198.51.100.8") == "0.0.0.0"

    def test_waiting_override_can_be_changed_here(self, peer, api_session):
        peer(_override("address", "2001:db8::7"), _override("group", "Not here yet"),
             _override("address", "198.51.100.17", "never-seen.ftl"))
        status = self._set(api_session, client="2001:DB8:0::7", blocking=True, timer=60)
        changed = [o for o in status["overrides"] if o.get("client") == "2001:db8::7"]
        assert len(changed) == 1 and changed[0]["blocking"] and changed[0]["timer"] <= 60
        self._set(api_session, client="2001:db8::7", blocking=None)
        self._set(api_session, group="Not here yet", blocking=None)
        status = self._set(api_session, client="198.51.100.17", domain="Never-Seen.ftl",
                           blocking=None)
        assert status["overrides"] == [] and status["allowances"] == []
        assert self._shared(api_session)["overrides"] == []

    def test_loopback_clients_stay_on_their_machine(self, peer, api_session):
        """127.0.0.1 is another machine on each member."""
        assert _dig("denied.ftl", "198.51.100.9") == "0.0.0.0"
        before = self._shared(api_session)["changed"]
        self._set(api_session, client="127.0.0.1", blocking=False, timer=300)
        assert self._shared(api_session)["changed"] == before
        assert self._shared(api_session)["overrides"] == []

        # Not replaced by the list of a peer, and none of its own is taken
        status = peer(_override("client", "127.0.0.2"), _override("address", "127.0.0.9"),
                      _override("address", "::1"), _override("client", "127.0.0.0/8"),
                      _override("group", "Second test group"))
        assert [o.get("client", o.get("group")) for o in status["overrides"]] == \
            ["127.0.0.1", "Second test group"]
        status = self._set(api_session, client="127.0.0.1", blocking=None)
        assert [o.get("group") for o in status["overrides"]] == ["Second test group"]

    def test_invalid_entries_are_ignored(self, peer, api_session):
        status = peer({"scope": "global"}, _override("nonsense", "x"), _override("global", timer=0),
                      _override("group", "Default", domain="denied.ftl"),
                      _override("address", "198.51.100.7", "a" * 300), "text",
                      _override("group", "Third test group"))
        assert status["blocking"] == "enabled"
        assert [o["group"] for o in status["overrides"]] == ["Third test group"]
        assert status["allowances"] == []

        # Neither is an older list taken, nor one from the future
        for changed in (1, time.time() + 3600):
            _FakePeer.blocking = {"changed": changed, "overrides": []}
            _poll(_read_secret(), FAKE_NODE, "?dhcp=false&vip=false&blocking=true")
            time.sleep(1)
            assert len(self._status(api_session)["overrides"]) == 1

    def test_change_after_a_peer_with_a_clock_ahead(self, peer, api_session):
        """A change made here replaces the list it was made on, also when that
        one is dated a moment from now."""
        ahead = round(time.time() + 1.5, 3)
        _FakePeer.blocking = {"changed": ahead, "overrides": [_override("global")]}
        _poll(_read_secret(), FAKE_NODE, "?dhcp=false&vip=false&blocking=true")
        deadline = time.time() + 5
        while self._shared(api_session)["changed"] != ahead:
            assert time.time() < deadline, "the list of the peer was not taken"
            time.sleep(0.05)
        self._set(api_session, blocking=None)
        assert self._shared(api_session)["changed"] >= ahead + 0.0009
        assert self._status(api_session)["blocking"] == "enabled"

    def test_change_made_here_is_announced(self, peer, api_session):
        peer()
        for body in ({"blocking": False, "timer": 300},
                     {"group": "Default", "blocking": True},
                     {"blocking": None}):
            notices = _FakePeer.blocking_notices
            self._set(api_session, **body)
            deadline = time.time() + 5
            while _FakePeer.blocking_notices == notices:
                assert time.time() < deadline, f"the peer was not told about {body}"
                time.sleep(0.05)
        shared = self._shared(api_session)["overrides"]
        assert shared == [_override("group", "Default", blocking=True, timer=0)]
        self._set(api_session, group="Default", blocking=None)

    def test_status_changed_back_and_forth_reaches_a_returning_peer(self, peer, addressed,
                                                                    api_session):
        """The peer misses the same change twice, and holds the same as before
        each time. Having been sent it once is no reason to skip it."""
        def reachable(expected):
            deadline = time.time() + 60
            while any(p["reachable"] for p in _poll(addressed["secret"], OTHER_NODE)["peers"]
                      if p["url"] == _FakePeer.url) != expected:
                assert time.time() < deadline, f"the peer did not become reachable: {expected}"
                time.sleep(0.2)

        def handed(pushes, value):
            deadline = time.time() + 30
            while not any(json.loads(body)["config"].get("dns", {}).get("blocking", {})
                          .get("active") is value for _, body in _FakePeer.pushes[pushes:]):
                assert time.time() < deadline, f"the peer was not handed {value}"
                time.sleep(0.1)

        try:
            for _ in range(2):
                _FakePeer.down = True
                reachable(False)
                pushes = len(_FakePeer.pushes)
                self._set(api_session, blocking=False)
                _FakePeer.down = False
                handed(pushes, False)
                pushes = len(_FakePeer.pushes)
                self._set(api_session, blocking=True)
                handed(pushes, True)
        finally:
            _FakePeer.down = False

    def test_disabled_blocking_is_no_starting_point(self, peer, api_session):
        """A node that has blocking disabled from before the cluster must not
        disable it on the others. Nobody asked for that."""
        def edit(toml):
            with open("/etc/pihole/cluster.state", encoding="utf-8") as handle:
                state = handle.readlines()
            with open("/etc/pihole/cluster.state", "w", encoding="utf-8") as handle:
                handle.writelines(line for line in state if "dns.blocking.active" not in line)
            toml, count = re.subn(r"(\[dns\.blocking\].*?\n    active = )true", r"\1false", toml,
                                  count=1, flags=re.DOTALL)
            assert count == 1, "blocking was not enabled"
            return toml

        _cold_start(api_session, edit)
        assert self._status(api_session)["blocking"] == "disabled"
        polls = _FakePeer.polls
        deadline = time.time() + 60
        while _FakePeer.polls < polls + 2:
            assert time.time() < deadline, "the peer is no longer polled"
            time.sleep(0.5)
        status = _j(api_session.get(f"{FTL_URL}/api/cluster/status", timeout=10))
        assert "dns.blocking.active" not in status["cluster"]["node"]["sync"]["config"]["items"]

    def test_permanent_status_is_a_shared_setting(self, peer, addressed, api_session):
        before = time.time()
        pushes = len(_FakePeer.pushes)
        self._set(api_session, blocking=False)
        items = _poll(addressed["secret"], OTHER_NODE)["node"]["sync"]["config"]["items"]
        assert items.get("dns.blocking.active", 0) >= before - 1
        deadline = time.time() + 10
        while not any("dns.blocking.active" in json.loads(body)["changed"]
                      for _, body in _FakePeer.pushes[pushes:]):
            assert time.time() < deadline, "the peer was not handed the status"
            time.sleep(0.1)


# ---------------------------------------------------------------------------
# Starting from a backup, and leaving
# ---------------------------------------------------------------------------

class TestClusterBackup:

    def test_values_of_a_backup_are_not_dated_as_a_change(self, cluster, api_session):
        """A node that cannot parse pihole.toml starts from the last backup. The
        older values in there must not outrank what the cluster holds."""
        if os.geteuid() != 0 or not os.path.exists(FTL_BINARY):
            pytest.skip("needs to stop and start the FTL of test/run.sh")

        def stamp():
            status = _j(api_session.get(f"{FTL_URL}/api/cluster/status", timeout=10))
            items = status["cluster"]["node"]["sync"]["config"]["items"]
            return items.get("misc.check.disk", 0)

        disk = _disk(cluster)
        _patch(api_session, {"misc": {"check": {"disk": disk + 1}}})
        try:
            assert stamp() > 1
            _cold_start(api_session, lambda toml: toml + "\n[broken\n")
            assert _disk_value(api_session) == disk, "FTL did not start from the backup"
            assert stamp() <= 1
        finally:
            _patch(api_session, {"misc": {"check": {"disk": disk}}})


# Last, as the node is in no cluster while it runs
class TestClusterLeave:

    def test_leaving_node_restarts_before_the_others(self, cluster, api_session):
        """The members restart one after another from ten seconds on, for the
        shorter member list. The node that left has to be back by then."""
        if cluster["fake"] is None:
            pytest.skip("clustering was already on, so there is no stand-in peer")

        members = _j(api_session.get(f"{FTL_URL}/api/config/cluster/members", timeout=10))
        members = members["config"]["cluster"]["members"]
        starts = _starts()
        r = api_session.post(f"{FTL_URL}/api/cluster/leave", timeout=10)
        assert r.status_code == 200, r.text[:200]
        try:
            assert _wait_for_restart(api_session, starts), "FTL did not come back"
            with open(FTL_LOG, encoding="utf-8", errors="replace") as handle:
                log = handle.read()

            def logged(text):
                line = log[:log.rindex(text)].rsplit("\n", 1)[-1]
                return time.mktime(time.strptime(line[:19], "%Y-%m-%d %H:%M:%S"))

            waited = logged("Restarting FTL: cluster: left the cluster") - \
                logged("INFO: cluster: left the cluster")
            assert waited < 10, f"restarted {waited} s after leaving"
        finally:
            assert _relogin(api_session), "could not log in after the restart"
            _patch(api_session, {"cluster": {"enabled": True, "members": members}},
                   expect_restart=True)
            assert _relogin(api_session), "could not log in after the restart"
