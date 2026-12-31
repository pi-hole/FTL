
"""
Pi-hole FTL API integration tests -- authentication workflow.

These tests are ORDER-DEPENDENT: the application password must be created
and set before the regular password tests can run. Method names are
numbered (test_01_ ... test_10_) to guarantee deterministic ordering
inside the single class.

The password is removed at the end (test_10_) so there is no net state
change after the test suite completes.

Usage:
    pytest test/api/test_z_auth.py -v
"""

import base64
import os
import stat
import subprocess
import time
from urllib.parse import quote

import pytest
import requests

FTL_URL = "http://127.0.0.1"


def _https_get_status(path, fields):
    """GET path from the TLS terminator over HTTP/2 with curl, which sends every
    -H line as its own field; returns "<http_version> <status>"."""
    cmd = ["curl", "-s", "--http2", "-o", "/dev/null", "-w", "%{http_version} %{http_code}",
           "--cacert", "/etc/pihole/test.crt", "--resolve", "pi.hole:443:127.0.0.1"]
    for name, value in fields:
        cmd += ["-H", f"{name}: {value}"]
    return subprocess.run(cmd + [f"https://pi.hole{path}"],
                          capture_output=True, text=True, timeout=10).stdout


def _h3_get_status(path, fields):
    """GET path from the TLS terminator over HTTP/3 with aioquic (curl in CI has
    no HTTP/3), every entry of fields as its own field; returns the status."""
    import asyncio
    import ssl
    from aioquic.asyncio import connect
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.h3.connection import H3Connection
    from aioquic.h3.events import HeadersReceived
    from aioquic.quic.configuration import QuicConfiguration

    class H3Client(QuicConnectionProtocol):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.http = H3Connection(self._quic)
            self.status = None
            self.done = asyncio.Event()

        def quic_event_received(self, event):
            for e in self.http.handle_event(event):
                if isinstance(e, HeadersReceived):
                    self.status = dict(e.headers).get(b":status", b"").decode()
                if getattr(e, "stream_ended", False):
                    self.done.set()

    async def run():
        cfg = QuicConfiguration(is_client=True, alpn_protocols=["h3"])
        cfg.verify_mode = ssl.CERT_NONE
        cfg.server_name = "pi.hole"
        async with connect("127.0.0.1", 443, configuration=cfg,
                           create_protocol=H3Client) as client:
            sid = client._quic.get_next_available_stream_id()
            headers = [(b":method", b"GET"), (b":scheme", b"https"),
                       (b":authority", b"pi.hole"), (b":path", path.encode())]
            headers += [(name.encode(), value.encode()) for name, value in fields]
            client.http.send_headers(sid, headers, end_stream=True)
            client.transmit()
            await asyncio.wait_for(client.done.wait(), timeout=10)
            return client.status

    return asyncio.run(run())


def _login_cookie_fields():
    """Log in and return the session ID plus the header fields of a browser
    that holds another cookie for the host and sends the sid cookie second,
    with another header between the two cookie fields."""
    r = requests.post(f"{FTL_URL}/api/auth", json={"password": "ABC"}, timeout=5)
    assert r.status_code == 200
    session = r.json()["session"]
    return session["sid"], [("cookie", "other=1"),
                            ("x-csrf-token", session["csrf"]),
                            ("cookie", f"sid={session['sid']}")]


class TestAuthWorkflow:
    """Order-dependent authentication tests.

    01: no password set => session valid without login
    02-04: application password creation and usage
    04b: CLI password file validation
    05: setting a regular password via API
    06: incorrect password is rejected
    07: correct password is accepted
    07a: app and CLI sessions cannot create a Prometheus token
    07d/07e: a sid cookie in the second cookie field works over HTTP/2 and HTTP/3
    07f: an app session cannot read the secrets
    07g: correct app-password logins do not use up the rate limit
    07h: wrong passwords one after the other still hit the rate limit
    07i: app and CLI sessions cannot list or delete sessions
    07k: no log shows a SID or CSRF token
    08: rate limiting is enforced after many wrong attempts
    09: removing the password via API
    10: no password set => session valid again
    """

    # ---- shared state across ordered tests ----
    _app_password = None
    _app_pwhash = None

    # -- 01: no password set => session valid without login --

    def test_01_no_password_means_session_valid(self):
        """API authorization (without password): No login required."""
        r = requests.get(f"{FTL_URL}/api/auth", timeout=5)
        assert r.status_code == 200
        data = r.json()
        session = data["session"]
        assert session["valid"] is True
        assert session["totp"] is False
        assert session["sid"] is None
        assert session["validity"] == -1
        assert session["message"] == "no password set"

    # -- 02: create application password --

    def test_02_create_app_password(self):
        """Create application password and extract password + hash."""
        r = requests.get(f"{FTL_URL}/api/auth/app", timeout=5)
        assert r.status_code == 200
        data = r.json()

        assert "app" in data
        assert "password" in data["app"]
        assert "hash" in data["app"]

        TestAuthWorkflow._app_password = data["app"]["password"]
        TestAuthWorkflow._app_pwhash = data["app"]["hash"]

        assert len(TestAuthWorkflow._app_password) > 0
        assert len(TestAuthWorkflow._app_pwhash) > 0

    # -- 03: set application password hash via API --

    def test_03_set_app_password_hash(self):
        """Set app password hash via PATCH /api/config."""
        assert TestAuthWorkflow._app_pwhash is not None, \
            "test_02 must run first to generate the hash"

        pwhash = TestAuthWorkflow._app_pwhash
        r = requests.patch(
            f"{FTL_URL}/api/config/webserver/api/app_pwhash",
            json={"config": {"webserver": {"api": {"app_pwhash": pwhash}}}},
            timeout=20,
        )
        assert r.status_code == 200
        data = r.json()
        assert data["config"]["webserver"]["api"]["app_pwhash"] == pwhash

    # -- 04: login with application password succeeds --

    def test_04_login_with_app_password(self):
        """Login using the application password is successful."""
        assert TestAuthWorkflow._app_password is not None, \
            "test_02 must run first to generate the password"

        r = requests.post(
            f"{FTL_URL}/api/auth",
            json={"password": TestAuthWorkflow._app_password},
            timeout=10,
        )
        assert r.status_code == 200
        data = r.json()
        assert data["session"]["valid"] is True

    # -- 04b: CLI password file is correct --

    def test_04b_cli_password_file(self):
        """CLI password file (/etc/pihole/cli_pw) is well-formed."""
        cli_pw_path = "/etc/pihole/cli_pw"

        assert os.path.isfile(cli_pw_path), f"{cli_pw_path} does not exist"

        with open(cli_pw_path, "rb") as f:
            raw = f.read()

        assert len(raw) > 0, "cli_pw file is empty"

        content = raw.decode("utf-8")
        lines = content.splitlines()

        assert len(lines) == 1, f"Expected 1 line, got {len(lines)}"

        try:
            base64.b64decode(lines[0], validate=True)
        except Exception as exc:
            pytest.fail(f"cli_pw content is not valid base64: {exc}")

        mode = stat.S_IMODE(os.stat(cli_pw_path).st_mode)
        assert mode == 0o640, f"Expected permissions 0640, got {oct(mode)}"

    # -- 05: set a regular password --

    def test_05_set_password(self):
        """API authorization: Setting password via API (password: ABC).

        Password hashing (BALLOON-SHA256) is synchronous — the API only
        responds after the hash is computed, sessions are invalidated,
        and the config is written to disk.
        """
        r = requests.patch(
            f"{FTL_URL}/api/config/webserver/api/password",
            json={"config": {"webserver": {"api": {"password": "ABC"}}}},
            timeout=20,
        )
        assert r.status_code == 200
        data = r.json()
        assert data["config"]["webserver"]["api"]["password"] == "********"

    # -- 06: incorrect password is rejected --

    def test_06_incorrect_password_rejected(self):
        """API authorization (with password): Incorrect password is rejected."""
        r = requests.post(
            f"{FTL_URL}/api/auth",
            json={"password": "XXX"},
            timeout=5,
        )
        assert r.status_code == 401
        data = r.json()
        session = data["session"]
        assert session["valid"] is False
        assert session["totp"] is False
        assert session["sid"] is None
        assert session["validity"] == -1
        assert session["message"] == "password incorrect"

    # -- 07: correct password is accepted --

    def test_07_correct_password_accepted(self):
        """API authorization (with password): Correct password is accepted."""
        r = requests.post(
            f"{FTL_URL}/api/auth",
            json={"password": "ABC"},
            timeout=5,
        )
        assert r.status_code == 200
        data = r.json()
        session = data["session"]
        assert session["valid"] is True
        assert session["totp"] is False
        assert session["validity"] == 300
        assert session["message"] == "password correct"
        assert isinstance(session["sid"], str) and len(session["sid"]) > 0
        assert isinstance(session["csrf"], str) and len(session["csrf"]) > 0

    # -- 07a: app and CLI sessions cannot create a Prometheus token --

    def test_07a_prometheus_token_needs_config_rights(self):
        """POST /api/auth/prometheus is refused like a config change."""
        passwords = {
            "app": TestAuthWorkflow._app_password,
            "cli": open("/etc/pihole/cli_pw", encoding="utf-8").read().strip(),
        }
        for kind, password in passwords.items():
            # Start in a second the logins before have not used, see 07f
            time.sleep(1.1)
            r = requests.post(f"{FTL_URL}/api/auth",
                              json={"password": password}, timeout=10)
            assert r.status_code == 200, f"{kind} login failed: {r.text}"
            headers = {"X-FTL-SID": r.json()["session"]["sid"]}
            try:
                r = requests.post(f"{FTL_URL}/api/auth/prometheus",
                                  headers=headers, timeout=10)
                assert r.status_code == 403, \
                    f"{kind} session got {r.status_code}: {r.text}"
            finally:
                requests.delete(f"{FTL_URL}/api/auth", headers=headers, timeout=5)
        time.sleep(1.1)

    # -- 07b: explicit logout deletes session --

    def test_07b_explicit_logout(self):
        """DELETE /api/auth invalidates the current session (returns 204)."""
        # Login to get a valid session
        r = requests.post(
            f"{FTL_URL}/api/auth",
            json={"password": "ABC"},
            timeout=5,
        )
        assert r.status_code == 200
        sid = r.json()["session"]["sid"]
        assert sid is not None

        # Logout via DELETE
        r = requests.delete(
            f"{FTL_URL}/api/auth",
            headers={"X-FTL-SID": sid},
            timeout=5,
        )
        assert r.status_code == 204, \
            f"Expected 204, got {r.status_code} {r.text}"

        # Verify session is no longer valid
        r = requests.get(
            f"{FTL_URL}/api/auth",
            headers={"X-FTL-SID": sid},
            timeout=5,
        )
        assert r.status_code == 401, \
            f"Expected 401 after logout, got {r.status_code}"

    # -- 07c: delete session by ID --

    def test_07c_delete_session_by_id(self):
        """DELETE /api/auth/session/{id} removes a specific session."""
        # Login to get a session
        r = requests.post(
            f"{FTL_URL}/api/auth",
            json={"password": "ABC"},
            timeout=5,
        )
        assert r.status_code == 200
        sid = r.json()["session"]["sid"]

        # List sessions to find the ID
        r = requests.get(
            f"{FTL_URL}/api/auth/sessions",
            headers={"X-FTL-SID": sid},
            timeout=5,
        )
        assert r.status_code == 200
        sessions = r.json()["sessions"]
        # Find our current session
        current = next(
            (s for s in sessions if s.get("current_session")), None)
        assert current is not None, \
            f"No current session found in {sessions}"
        session_id = current["id"]

        # Delete by ID
        r = requests.delete(
            f"{FTL_URL}/api/auth/session/{session_id}",
            headers={"X-FTL-SID": sid},
            timeout=5,
        )
        assert r.status_code == 204, \
            f"Expected 204, got {r.status_code} {r.text}"

    # -- 07d/07e: sid in the second of two cookie fields over HTTP/2 and HTTP/3 --

    def test_07d_split_cookie_fields_http2(self):
        """The TLS terminator joins HTTP/2 cookie fields into one Cookie header."""
        sid, fields = _login_cookie_fields()
        try:
            assert _https_get_status("/api/auth", fields) == "2 200"
        finally:
            requests.delete(f"{FTL_URL}/api/auth", headers={"X-FTL-SID": sid}, timeout=5)

    def test_07e_split_cookie_fields_http3(self):
        """The TLS terminator joins HTTP/3 cookie fields into one Cookie header."""
        pytest.importorskip("aioquic")
        sid, fields = _login_cookie_fields()
        try:
            assert _h3_get_status("/api/auth", fields) == "200"
        finally:
            requests.delete(f"{FTL_URL}/api/auth", headers={"X-FTL-SID": sid}, timeout=5)

    # -- 07f: an app session without app_sudo cannot read the secrets --

    def test_07f_app_session_cannot_read_secrets(self):
        """An app session without app_sudo cannot export the config or read the password hashes."""
        r = requests.post(
            f"{FTL_URL}/api/auth",
            json={"password": TestAuthWorkflow._app_password},
            timeout=10,
        )
        assert r.status_code == 200
        sid = r.json()["session"]["sid"]
        assert isinstance(sid, str) and len(sid) > 0
        headers = {"X-FTL-SID": sid}
        try:
            r = requests.get(f"{FTL_URL}/api/teleporter", headers=headers, timeout=20)
            assert r.status_code == 403
            assert r.json()["error"]["key"] == "forbidden"

            r = requests.get(f"{FTL_URL}/api/config/webserver/api", headers=headers, timeout=10)
            assert r.status_code == 200
            api = r.json()["config"]["webserver"]["api"]
            assert api["pwhash"] == "********"
            assert api["app_pwhash"] == "********"
        finally:
            requests.delete(f"{FTL_URL}/api/auth", headers=headers, timeout=5)

    # -- 07j: the password hashes stay out of the log --

    def test_07j_password_hashes_not_logged(self):
        """Neither FTL.log nor /api/logs/ftl contain the stored hashes or their salts.

        test_05 set the password, and an app-password login checks it against
        both hashes. The test configuration enables debug.api and
        debug.config, the lines around the hidden values must still be there.
        """
        marker = "-> Algorithm: 'BALLOON-SHA256'"
        sids = []
        try:
            r = requests.post(f"{FTL_URL}/api/auth", json={"password": "ABC"}, timeout=10)
            assert r.status_code == 200
            sids.append(r.json()["session"]["sid"])
            admin = {"X-FTL-SID": sids[-1]}

            r = requests.get(f"{FTL_URL}/api/config/debug", headers=admin, timeout=10)
            assert r.status_code == 200
            debug = r.json()["config"]["debug"]
            assert debug["api"] is True and debug["config"] is True

            r = requests.get(f"{FTL_URL}/api/config/webserver/api", headers=admin, timeout=10)
            assert r.status_code == 200
            api = r.json()["config"]["webserver"]["api"]
            secrets = []
            for phc in (api["pwhash"], api["app_pwhash"]):
                # $BALLOON-SHA256$v=1$s=1024,t=32$<salt>$<hash>
                fields = phc.split("$")
                assert len(fields) == 6 and fields[1] == "BALLOON-SHA256", phc
                secrets += [phc, fields[4], fields[5]]

            # The API returns the last 512 messages, try again should other
            # threads have pushed the login's lines out already
            for _ in range(3):
                r = requests.post(f"{FTL_URL}/api/auth",
                                  json={"password": TestAuthWorkflow._app_password}, timeout=10)
                assert r.status_code == 200
                sids.append(r.json()["session"]["sid"])
                r = requests.get(f"{FTL_URL}/api/logs/ftl",
                                 headers={"X-FTL-SID": sids[-1]}, timeout=10)
                assert r.status_code == 200
                messages = [entry["message"] for entry in r.json()["log"]]
                if any(marker in m for m in messages):
                    break
            assert any(marker in m for m in messages)
            assert [m for m in messages if any(s in m for s in secrets)] == []

            markers = 0
            set_lines = 0
            with open("/var/log/pihole/FTL.log", "r", errors="replace") as f:
                for line in f:
                    markers += marker in line
                    set_lines += "Set webserver.api.pwhash to" in line
                    assert not any(s in line for s in secrets), line
            assert markers > 0 and set_lines > 0
        finally:
            for sid in sids:
                requests.delete(f"{FTL_URL}/api/auth", headers={"X-FTL-SID": sid}, timeout=5)

    # -- 07g: correct app-password logins do not use up the rate limit --

    def test_07g_app_password_logins_in_a_row(self):
        """Correct app-password logins hand their attempt back like correct passwords do.

        Each one is checked against the main hash first, and that check
        counts the attempt. The logins start right after a second begins, so
        as many of them as possible fall into it, more than the three
        attempts the limit allows on most machines.
        """
        time.sleep(1.02 - time.time() % 1)
        statuses = []
        sids = []
        for _ in range(5):
            r = requests.post(
                f"{FTL_URL}/api/auth",
                json={"password": TestAuthWorkflow._app_password},
                timeout=10,
            )
            statuses.append(r.status_code)
            if r.status_code == 200:
                sids.append(r.json()["session"]["sid"])
        for sid in sids:
            requests.delete(f"{FTL_URL}/api/auth", headers={"X-FTL-SID": sid}, timeout=5)
        assert statuses == [200, 200, 200, 200, 200]

    # -- 07h: wrong passwords one after the other still hit the rate limit --

    def test_07h_wrong_passwords_in_a_row_are_limited(self):
        """With an app password set, wrong passwords sent one at a time still reach the limit.

        The app password is checked without counting the attempt again, and
        that check must not reset the counter either. Machines too slow to
        fit more than the three allowed attempts into one second cannot
        show it, the test is skipped there.
        """
        time.sleep(1.02 - time.time() % 1)
        seconds = []
        statuses = []
        for _ in range(12):
            start = time.time()
            r = requests.post(f"{FTL_URL}/api/auth", json={"password": "wrong-07h"}, timeout=10)
            end = time.time()
            if int(end) == int(start):
                seconds.append(int(start))
            statuses.append(r.status_code)
            # A slow machine cannot show it, no need to try all twelve there
            if r.status_code == 429 or end - start > 0.25:
                break
        time.sleep(1.1)
        if 429 not in statuses and max(seconds.count(x) for x in set(seconds) or [0]) <= 4:
            pytest.skip("fewer than five attempts fit into one second here")
        assert 429 in statuses, f"no 429 among {statuses}"

    # -- 07i: limited sessions cannot list or end other sessions --

    def test_07i_limited_sessions_cannot_manage_sessions(self):
        """App sessions without app_sudo and CLI sessions can neither list nor delete sessions."""
        with open("/etc/pihole/cli_pw", encoding="utf-8") as f:
            cli_password = f.read().strip()
        sids = {}
        try:
            for name, password in (("admin", "ABC"),
                                   ("app", TestAuthWorkflow._app_password),
                                   ("cli", cli_password)):
                r = requests.post(f"{FTL_URL}/api/auth", json={"password": password}, timeout=10)
                assert r.status_code == 200, f"{name}: {r.status_code} {r.text}"
                sids[name] = r.json()["session"]["sid"]
            admin = {"X-FTL-SID": sids["admin"]}

            r = requests.get(f"{FTL_URL}/api/auth/sessions", headers=admin, timeout=5)
            assert r.status_code == 200
            admin_id = next(s["id"] for s in r.json()["sessions"] if s["current_session"])

            for name in ("app", "cli"):
                headers = {"X-FTL-SID": sids[name]}
                r = requests.get(f"{FTL_URL}/api/auth/sessions", headers=headers, timeout=5)
                assert r.status_code == 403, f"{name}: {r.status_code} {r.text}"
                assert r.json()["error"]["key"] == "forbidden"
                r = requests.delete(f"{FTL_URL}/api/auth/session/{admin_id}", headers=headers, timeout=5)
                assert r.status_code == 403, f"{name}: {r.status_code} {r.text}"
                assert r.json()["error"]["key"] == "forbidden"

            r = requests.get(f"{FTL_URL}/api/auth", headers=admin, timeout=5)
            assert r.status_code == 200
            assert r.json()["session"]["valid"] is True
        finally:
            for sid in sids.values():
                requests.delete(f"{FTL_URL}/api/auth", headers={"X-FTL-SID": sid}, timeout=5)

    # -- 07k: session IDs and CSRF tokens stay out of the logs --

    def test_07k_logs_without_session_ids(self):
        """With debug.api, neither the log files nor what an app session reads from /api/logs show a SID or CSRF token."""
        logs = {"ftl": "/var/log/pihole/FTL.log", "webserver": "/var/log/pihole/webserver.log"}
        sessions = {}
        try:
            for name, password in (("admin", "ABC"), ("app", TestAuthWorkflow._app_password)):
                r = requests.post(f"{FTL_URL}/api/auth", json={"password": password}, timeout=10)
                assert r.status_code == 200, f"{name}: {r.status_code} {r.text}"
                sessions[name] = r.json()["session"]
            sid = sessions["admin"]["sid"]
            csrf = sessions["admin"]["csrf"]
            masked = "*" * len(sid)

            # Make sure debug.api is enabled so the expected log lines are emitted
            r = requests.patch(
                f"{FTL_URL}/api/config",
                json={"config": {"debug": {"api": True}}},
                headers={"X-FTL-SID": sid},
                timeout=10,
            )
            assert r.status_code == 200
            offsets = {name: os.path.getsize(path) for name, path in logs.items()}

            # SID in a header, in a cookie with a matching and a wrong CSRF
            # token, and in the query string (sent unencoded)
            r = requests.get(f"{FTL_URL}/api/stats/summary", headers={"X-FTL-SID": sid}, timeout=5)
            assert r.status_code == 200
            cookie = {"Cookie": f"sid={sid}"}
            r = requests.get(f"{FTL_URL}/api/stats/summary", headers={**cookie, "X-CSRF-TOKEN": csrf}, timeout=5)
            assert r.status_code == 200
            r = requests.get(f"{FTL_URL}/api/stats/summary", headers={**cookie, "X-CSRF-TOKEN": "x" * len(csrf)}, timeout=5)
            assert r.status_code == 401
            r = requests.get(f"{FTL_URL}/api/stats/summary?sid={sid}", timeout=5)
            assert r.status_code == 200
            r = requests.get(f"{FTL_URL}/api/lists?type=neither&sid={sid}", timeout=5)
            assert r.status_code == 400
            hint = r.json()["error"]["hint"]
            r = requests.get(f"{FTL_URL}/admin/index.lp?sid={sid}", allow_redirects=False, timeout=5)
            assert r.status_code == 301

            # The access log line is written after the reply went out
            expected = {
                "ftl": ["Read sid from header", "Read sid from cookie", "Read sid from URI",
                        "API Authentication: FAIL (CSRF token mismatch)",
                        f"GET /api/stats/summary ? sid={masked} ",
                        "Redirecting /admin/index.lp ==301==> /admin/index"],
                "webserver": [f"GET /api/stats/summary?sid={masked} HTTP/1.1"],
            }
            text = {}
            for _ in range(50):
                for name, path in logs.items():
                    with open(path, encoding="utf-8", errors="replace") as f:
                        f.seek(offsets[name])
                        text[name] = f.read()
                if all(line in text[name] for name, lines in expected.items() for line in lines):
                    break
                time.sleep(0.1)

            # What an app session without app_sudo reads, its own request
            # logs a "Read sid from header" line
            app = {"X-FTL-SID": sessions["app"]["sid"]}
            for name in logs:
                r = requests.get(f"{FTL_URL}/api/logs/{name}", headers=app, timeout=10)
                assert r.status_code == 200
                text[f"api/logs/{name}"] = "\n".join(entry["message"] for entry in r.json()["log"])

            secrets = {"admin SID": sid, "admin CSRF token": csrf, "app SID": sessions["app"]["sid"]}
            for source, content in text.items():
                for what, value in secrets.items():
                    for form in (value, quote(value, safe="")):
                        assert form not in content, f"{what} found in {source}"

            combined = text["ftl"] + "\n" + text["webserver"]
            for name, lines in expected.items():
                for line in lines:
                    assert line in combined, f"\"{line}\" not found in FTL/webserver logs"
            assert "Read sid from header" in text.get("api/logs/ftl", "") + "\n" + text.get("api/logs/webserver", "")
            assert hint == f"type=neither&sid={masked}"
        finally:
            if "admin" in sessions:
                try:
                    requests.patch(
                        f"{FTL_URL}/api/config",
                        json={"config": {"debug": {"api": False}}},
                        headers={"X-FTL-SID": sessions["admin"]["sid"]},
                        timeout=10,
                    )
                except Exception:
                    pass
            for session in sessions.values():
                try:
                    requests.delete(f"{FTL_URL}/api/auth", headers={"X-FTL-SID": session["sid"]}, timeout=5)
                except Exception:
                    pass

    # -- 07l: app passwords only for sessions that may change the settings --

    def test_07l_app_session_cannot_create_app_password(self):
        """An app session without app_sudo gets 403 from /api/auth/app, an admin session does not."""
        sids = {}
        try:
            for name, password in (("admin", "ABC"), ("app", TestAuthWorkflow._app_password)):
                r = requests.post(f"{FTL_URL}/api/auth", json={"password": password}, timeout=10)
                assert r.status_code == 200, f"{name}: {r.status_code} {r.text}"
                sids[name] = r.json()["session"]["sid"]

            r = requests.get(f"{FTL_URL}/api/auth/app", headers={"X-FTL-SID": sids["app"]}, timeout=10)
            assert r.status_code == 403, f"{r.status_code} {r.text}"
            assert r.json()["error"]["key"] == "forbidden"

            time.sleep(1.1)
            r = requests.get(f"{FTL_URL}/api/auth/app", headers={"X-FTL-SID": sids["admin"]}, timeout=10)
            assert r.status_code == 200, f"{r.status_code} {r.text}"
        finally:
            for sid in sids.values():
                requests.delete(f"{FTL_URL}/api/auth", headers={"X-FTL-SID": sid}, timeout=5)

    # -- 07m: app password requests count against the rate limit --

    def test_07m_app_password_requests_are_limited(self):
        """Each request runs two expensive hashes, so they share the limit of
        login attempts per second. Machines too slow to fit more than the
        three allowed requests into one second cannot show it, the test is
        skipped there.
        """
        r = requests.post(f"{FTL_URL}/api/auth", json={"password": "ABC"}, timeout=10)
        assert r.status_code == 200, f"{r.status_code} {r.text}"
        headers = {"X-FTL-SID": r.json()["session"]["sid"]}
        try:
            time.sleep(1.1)
            time.sleep(1.02 - time.time() % 1)
            seconds = []
            statuses = []
            for _ in range(8):
                start = time.time()
                r = requests.get(f"{FTL_URL}/api/auth/app", headers=headers, timeout=10)
                end = time.time()
                if int(end) == int(start):
                    seconds.append(int(start))
                statuses.append(r.status_code)
                if r.status_code == 429:
                    assert r.json()["error"]["key"] == "rate_limiting"
                    break
            time.sleep(1.1)
            if 429 not in statuses and max(seconds.count(x) for x in set(seconds) or [0]) <= 3:
                pytest.skip("fewer than four requests fit into one second here")
            assert 429 in statuses, f"no 429 among {statuses}"
        finally:
            requests.delete(f"{FTL_URL}/api/auth", headers=headers, timeout=5)

    # -- 08: rate limiting enforced --

    def test_08_rate_limiting_enforced(self):
        """Sending wrong passwords faster than the limit triggers HTTP 429.

        FTL permits MAX_PASSWORD_ATTEMPTS_PER_SECOND attempts per wall-clock
        second, so the attempts have to arrive together to reach the limit.
        They are sent in parallel rather than one after another: each attempt
        costs one deliberately expensive hash, and sequentially a slow or busy
        machine fits fewer than the limit into any one second, so the counter
        resets before it is ever reached. FTL counts an attempt before it
        hashes it, so a burst trips the limiter whatever a hash costs.
        """
        import concurrent.futures
        import random
        import string
        import time

        # The limit is 3/s, so a burst of 8 exceeds it even when the burst
        # straddles a second boundary and the attempts are split over two
        burst = 8

        # The limiter answers with a plain 429, it does not drop the
        # connection, so a transport failure is a failure and must not be
        # allowed to stand in for a rate-limit response
        def attempt(_):
            pw = "".join(random.choices(string.printable, k=random.randint(1, 64)))
            try:
                r = requests.post(
                    f"{FTL_URL}/api/auth",
                    json={"password": pw},
                    timeout=10,
                )
            except requests.RequestException as e:
                return ("error", repr(e))
            return (r.status_code, r)

        errors = []
        for _ in range(5):
            with concurrent.futures.ThreadPoolExecutor(max_workers=burst) as pool:
                results = list(pool.map(attempt, range(burst)))

            errors += [r for code, r in results if code == "error"]
            limited = [r for code, r in results if code == 429]
            if limited:
                # The reply names the reason, so a 429 from somewhere else
                # cannot satisfy this
                assert limited[0].json()["error"]["key"] == "rate_limiting", limited[0].text
                # Wait for FTL to leave the rate-limited state so the
                # following tests can log in again
                time.sleep(2)
                return

        pytest.fail(
            f"No 429 from {5 * burst} parallel attempts"
            + (f"; {len(errors)} transport failures: {errors[:3]}" if errors else "")
        )

    # -- 09: remove the password --

    def test_09_remove_password(self):
        """Remove the password so FTL returns to unauthenticated state.

        We first need to log in to get a valid session, then use that
        session to remove the password.
        """
        # Login first
        r = requests.post(
            f"{FTL_URL}/api/auth",
            json={"password": "ABC"},
            timeout=10,
        )
        assert r.status_code == 200
        sid = r.json()["session"]["sid"]

        # Remove password using the session
        r = requests.patch(
            f"{FTL_URL}/api/config/webserver/api/password",
            json={"config": {"webserver": {"api": {"password": ""}}}},
            headers={"X-FTL-SID": sid},
            timeout=20,
        )
        assert r.status_code == 200

        # Also clear the app password hash
        r = requests.patch(
            f"{FTL_URL}/api/config/webserver/api/app_pwhash",
            json={"config": {"webserver": {"api": {"app_pwhash": ""}}}},
            timeout=20,
        )
        assert r.status_code == 200

    # -- 10: no password set again --

    def test_10_no_password_after_removal(self):
        """After password removal, session is valid without login."""
        r = requests.get(f"{FTL_URL}/api/auth", timeout=5)
        assert r.status_code == 200
        data = r.json()
        session = data["session"]
        assert session["valid"] is True
        assert session["message"] == "no password set"
