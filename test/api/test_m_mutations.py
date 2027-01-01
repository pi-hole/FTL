"""
Pi-hole FTL API mutation tests -- PUT (create) and DELETE operations.

These tests verify that creating and deleting items via the API works
correctly.  Every test is self-contained: it creates a temporary item,
verifies it exists, deletes it, asserts 204, and verifies it is gone.

The file is named ``test_m_*`` so it runs alphabetically *after*
``test_api.py`` (which asserts exact counts on the seed data) but
*before* ``test_openapi.py`` and ``test_z_auth.py``.

Usage:
    pytest test/api/test_m_mutations.py -v
"""

import json
import socket
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote

import pytest
import requests

FTL_URL = "http://127.0.0.1"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _j(response):
    """Return parsed JSON, stripping the volatile ``took`` field."""
    data = response.json()
    data.pop("took", None)
    return data


# ===========================================================================
# Concurrent config mutations
# ===========================================================================

class TestConcurrentConfigMutations:
    """Regression test for the lost-delete race (pi-hole/FTL#3015).

    Config changes are a read-copy-modify-install sequence.  Without a lock
    spanning the whole sequence, two API workers can each copy the config,
    change their own copy and install it - whoever installs last silently
    drops the other's change, so an entry deleted with a 204 reappears.

    ``webserver.api.excludeDomains`` is used instead of ``dns.hosts`` because
    it is empty in the test config and needs neither a dnsmasq test, a
    ``custom.list`` rewrite nor a restart, which keeps the test out of the
    other write counters ``test/test_final.bats`` asserts on.
    """

    # 2 * WORKERS * ROUNDS pihole.toml writes -- keep the count in
    # test/test_final.bats ("Expected number of config file rotations") in sync
    WORKERS = 4
    ROUNDS = 6
    BASE = f"{FTL_URL}/api/config/webserver/api/excludeDomains"

    @staticmethod
    def _entries(session):
        r = session.get(TestConcurrentConfigMutations.BASE, timeout=10)
        assert r.status_code == 200, f"GET failed: {r.status_code} {r.text}"
        return _j(r)["config"]["webserver"]["api"]["excludeDomains"]

    @classmethod
    def _worker(cls, headers, idx):
        """PUT and DELETE this worker's own entries, one at a time."""
        problems = []
        session = requests.Session()
        session.headers.update(headers)
        for i in range(cls.ROUNDS):
            item = quote(f"pytest-3015-{idx}-{i}.test", safe="")
            url = f"{cls.BASE}/{item}"
            try:
                r = session.put(url, timeout=20)
                if r.status_code != 201:
                    problems.append(f"PUT {item}: {r.status_code} {r.text}")
                    continue
                r = session.delete(url, timeout=20)
                if r.status_code != 204:
                    problems.append(f"DELETE {item}: {r.status_code} {r.text}")
            except requests.RequestException as err:
                # FTL died or dropped the connection mid-request
                problems.append(f"{item}: {err}")
                break
        session.close()
        return problems

    def test_parallel_put_delete_leaves_no_entry_behind(self, api_session):
        before = self._entries(api_session)
        headers = dict(api_session.headers)

        with ThreadPoolExecutor(max_workers=self.WORKERS) as pool:
            results = pool.map(lambda i: self._worker(headers, i),
                               range(self.WORKERS))
            problems = [p for result in results for p in result]

        assert not problems, "Requests failed:\n" + "\n".join(problems[:10])

        after = self._entries(api_session)
        resurrected = sorted(set(after) - set(before))
        assert not resurrected, \
            f"Entries returned after their DELETE was acked: {resurrected}"
        assert sorted(after) == sorted(before), \
            f"Config changed: {sorted(before)} -> {sorted(after)}"

    def test_cli_change_survives_the_next_request(self, api_session):
        """An API change takes in what the CLI just wrote to pihole.toml."""
        config = f"{FTL_URL}/api/config"
        days = api_session.get(f"{config}/database/maxDBdays", timeout=10).json()["config"]["database"]["maxDBdays"]
        before = self._entries(api_session)
        subprocess.run(["./pihole-FTL", "--config", "database.maxDBdays", str(days + 1)],
                       check=True, capture_output=True, timeout=30)
        try:
            r = api_session.put(f"{self.BASE}/pytest-cli.test", timeout=20)
            assert r.status_code == 201, r.text
            assert "pytest-cli.test" in self._entries(api_session)
            r = api_session.get(f"{config}/database/maxDBdays", timeout=10)
            assert r.json()["config"]["database"]["maxDBdays"] == days + 1
        finally:
            r = api_session.patch(config, timeout=20, json={"config": {
                "database": {"maxDBdays": days}, "webserver": {"api": {"excludeDomains": before}}}})
            assert r.status_code == 200, r.text


# ---------------------------------------------------------------------------
# DELETE groups
# ---------------------------------------------------------------------------

class TestDeleteGroups:

    def test_delete_group_returns_204(self, api_session):
        name = "_pytest_del_group"
        url = f"{FTL_URL}/api/groups/{name}"

        # Create
        r = api_session.put(url, json={"comment": "pytest temp"}, timeout=10)
        assert r.status_code in (200, 201), f"PUT failed: {r.status_code} {r.text}"

        # Verify exists
        r = api_session.get(url, timeout=5)
        assert r.status_code == 200
        groups = _j(r)["groups"]
        assert any(g["name"] == name for g in groups), \
            f"Group {name} not found after PUT"

        # Delete
        r = api_session.delete(url, timeout=10)
        assert r.status_code == 204, \
            f"Expected 204, got {r.status_code} {r.text}"
        assert r.content == b"", "Expected empty body on 204"

        # Verify gone
        r = api_session.get(url, timeout=5)
        assert r.status_code == 404 or _j(r).get("groups", []) == []

    def test_delete_nonexistent_group_returns_404(self, api_session):
        r = api_session.delete(
            f"{FTL_URL}/api/groups/_pytest_no_such_group", timeout=5)
        assert r.status_code == 404, \
            f"Expected 404, got {r.status_code} {r.text}"


# ---------------------------------------------------------------------------
# DELETE domains
# ---------------------------------------------------------------------------

class TestDeleteDomains:

    def test_delete_domain_returns_204(self, api_session):
        domain = "_pytest-del.example.com"
        url = f"{FTL_URL}/api/domains/allow/exact/{domain}"

        # Create
        r = api_session.put(url,
                            json={"comment": "pytest temp", "groups": [0],
                                  "enabled": True},
                            timeout=10)
        assert r.status_code in (200, 201), f"PUT failed: {r.status_code} {r.text}"

        # Verify exists
        r = api_session.get(url, timeout=5)
        assert r.status_code == 200
        domains = _j(r)["domains"]
        assert any(d["domain"] == domain for d in domains), \
            f"Domain {domain} not found after PUT"

        # Delete
        r = api_session.delete(url, timeout=10)
        assert r.status_code == 204, \
            f"Expected 204, got {r.status_code} {r.text}"
        assert r.content == b""

        # Verify gone
        r = api_session.get(url, timeout=5)
        assert r.status_code == 404 or _j(r).get("domains", []) == []

    def test_delete_nonexistent_domain_returns_404(self, api_session):
        r = api_session.delete(
            f"{FTL_URL}/api/domains/allow/exact/_pytest-nosuch.invalid",
            timeout=5)
        assert r.status_code == 404, \
            f"Expected 404, got {r.status_code} {r.text}"


# ---------------------------------------------------------------------------
# DELETE clients
# ---------------------------------------------------------------------------

class TestDeleteClients:

    def test_delete_client_returns_204(self, api_session):
        client = "192.168.255.250"
        url = f"{FTL_URL}/api/clients/{client}"

        # Create
        r = api_session.put(url,
                            json={"comment": "pytest temp", "groups": [0]},
                            timeout=10)
        assert r.status_code in (200, 201), f"PUT failed: {r.status_code} {r.text}"

        # Verify exists
        r = api_session.get(url, timeout=5)
        assert r.status_code == 200
        clients = _j(r)["clients"]
        assert any(c["client"] == client for c in clients), \
            f"Client {client} not found after PUT"

        # Delete
        r = api_session.delete(url, timeout=10)
        assert r.status_code == 204, \
            f"Expected 204, got {r.status_code} {r.text}"
        assert r.content == b""

        # Verify gone
        r = api_session.get(url, timeout=5)
        assert r.status_code == 404 or _j(r).get("clients", []) == []

    def test_delete_nonexistent_client_returns_404(self, api_session):
        r = api_session.delete(
            f"{FTL_URL}/api/clients/192.168.255.251", timeout=5)
        assert r.status_code == 404, \
            f"Expected 404, got {r.status_code} {r.text}"


# ---------------------------------------------------------------------------
# DELETE lists
# ---------------------------------------------------------------------------

def _gravity_sql(sql):
    """Run sql on gravity.db and return its output."""
    import subprocess
    return subprocess.run(["./pihole-FTL", "sqlite3", "/etc/pihole/gravity.db",
                           ".timeout 5000", sql],
                          capture_output=True, text=True, timeout=10).stdout.strip()


def _wait_for_lists(api_session, lists):
    """Wait until a reload has counted the given number of enabled lists.

    The reload holds the lock /api/info/ftl reads under, so it is done with
    gravity.db once the new count shows up.
    """
    for _ in range(100):
        r = api_session.get(f"{FTL_URL}/api/info/ftl", timeout=5)
        assert r.status_code == 200, r.text
        if r.json()["ftl"]["database"]["lists"] == lists:
            return
        time.sleep(0.1)
    raise AssertionError(f"lists not reloaded, expected {lists}: {r.text}")


class TestDeleteLists:

    def test_delete_list_returns_204(self, api_session):
        address = "https://pytest-temp.example.com/block.txt"
        encoded = quote(address, safe="")
        url = f"{FTL_URL}/api/lists/{encoded}"

        # Create
        r = api_session.put(f"{url}?type=block",
                            json={"comment": "pytest temp", "groups": [0],
                                  "enabled": True},
                            timeout=10)
        assert r.status_code in (200, 201), f"PUT failed: {r.status_code} {r.text}"

        # Verify exists
        r = api_session.get(f"{url}?type=block", timeout=5)
        assert r.status_code == 200
        lists = _j(r)["lists"]
        assert any(lst["address"] == address for lst in lists), \
            f"List {address} not found after PUT"

        # Delete
        r = api_session.delete(f"{url}?type=block", timeout=10)
        assert r.status_code == 204, \
            f"Expected 204, got {r.status_code} {r.text}"
        assert r.content == b""

        # Verify gone
        r = api_session.get(f"{url}?type=block", timeout=5)
        assert r.status_code == 404 or _j(r).get("lists", []) == []

    def test_delete_list_leaves_its_domains_to_the_next_gravity_run(self, api_session):
        # The domains of a deleted list stay in gravity and antigravity, but
        # the views stop exposing them at once
        address = "https://pytest-orphans.example.com/list.txt"
        url = f"{FTL_URL}/api/lists/{quote(address, safe='')}"
        # FTL reloads without a busy timeout after each list change, so
        # gravity.db is only written directly once that reload is done
        lists = int(_gravity_sql("SELECT count(*) FROM adlist WHERE enabled != 0;"))
        _wait_for_lists(api_session, lists)
        created = []
        try:
            for kind in ("block", "allow"):
                r = api_session.put(f"{url}?type={kind}",
                                    json={"comment": "pytest orphans", "groups": [0],
                                          "enabled": True},
                                    timeout=10)
                assert r.status_code in (200, 201), \
                    f"PUT {kind} failed: {r.status_code} {r.text}"
                created.append(kind)
                _wait_for_lists(api_session, lists + len(created))

            counts = ("SELECT (SELECT count(*) FROM gravity WHERE domain = 'orphan-block.example')"
                      " || ' ' || (SELECT count(*) FROM vw_gravity WHERE domain = 'orphan-block.example')"
                      " || ' ' || (SELECT count(*) FROM antigravity WHERE domain = 'orphan-allow.example')"
                      " || ' ' || (SELECT count(*) FROM vw_antigravity WHERE domain = 'orphan-allow.example');")
            _gravity_sql("INSERT INTO gravity (domain, adlist_id) SELECT 'orphan-block.example', id"
                         f" FROM adlist WHERE address = '{address}' AND type = 0;"
                         "INSERT INTO antigravity (domain, adlist_id) SELECT 'orphan-allow.example', id"
                         f" FROM adlist WHERE address = '{address}' AND type = 1;")
            assert _gravity_sql(counts) == "1 1 1 1"

            for kind in ("block", "allow"):
                r = api_session.delete(f"{url}?type={kind}", timeout=10)
                assert r.status_code == 204, \
                    f"DELETE {kind}: expected 204, got {r.status_code} {r.text}"
                created.remove(kind)
            assert _gravity_sql(counts) == "1 0 1 0"
        finally:
            for kind in created:
                api_session.delete(f"{url}?type={kind}", timeout=10)
            _wait_for_lists(api_session, lists)
            _gravity_sql("DELETE FROM gravity WHERE domain = 'orphan-block.example';"
                         "DELETE FROM antigravity WHERE domain = 'orphan-allow.example';")

    def test_delete_nonexistent_list_returns_404(self, api_session):
        encoded = quote("https://no-such.invalid/block.txt", safe="")
        r = api_session.delete(
            f"{FTL_URL}/api/lists/{encoded}?type=block", timeout=5)
        assert r.status_code == 404, \
            f"Expected 404, got {r.status_code} {r.text}"


# ---------------------------------------------------------------------------
# DELETE config array items
# ---------------------------------------------------------------------------

class TestDeleteConfigArrayItem:

    def test_delete_config_item_returns_204(self, api_session):
        value = quote("192.168.255.99 pytest-temp-host", safe="")
        base = f"{FTL_URL}/api/config/dns/hosts"
        url = f"{base}/{value}"

        # Add item to array
        r = api_session.put(f"{url}?restart=false", timeout=10)
        assert r.status_code in (200, 201, 204), \
            f"PUT failed: {r.status_code} {r.text}"

        # Delete item from array
        r = api_session.delete(f"{url}?restart=false", timeout=10)
        assert r.status_code == 204, \
            f"Expected 204, got {r.status_code} {r.text}"
        assert r.content == b""

    def test_value_with_many_slashes_is_kept_whole(self, api_session):
        """The value is everything after the item, a trailing slash included.

        A DELETE that finds nothing tries again without a trailing slash, as
        the URI may simply end in one.
        """
        value = "pytest/a/b/c/d/e/f/"
        base = f"{FTL_URL}/api/config/webserver/api/excludeDomains"
        url = f"{base}/{value}"

        r = api_session.put(f"{url}?restart=false", timeout=10)
        assert r.status_code in (200, 201, 204), \
            f"PUT failed: {r.status_code} {r.text}"

        try:
            r = api_session.get(base, timeout=5)
            assert r.status_code == 200, \
                f"Expected 200, got {r.status_code} {r.text}"
            stored = _j(r)["config"]["webserver"]["api"]["excludeDomains"]
            assert value in stored, f"{value} not in {stored}"
        finally:
            r = api_session.delete(f"{url}/?restart=false", timeout=10)
            assert r.status_code == 204, \
                f"Expected 204, got {r.status_code} {r.text}"

    def test_delete_nonexistent_config_item_returns_404(self, api_session):
        value = quote("192.168.255.99 no_such_host", safe="")
        r = api_session.delete(
            f"{FTL_URL}/api/config/dns/hosts/{value}?restart=false",
            timeout=5)
        assert r.status_code == 404, \
            f"Expected 404, got {r.status_code} {r.text}"


# ---------------------------------------------------------------------------
# PATCH config strings that need escaping in pihole.toml
# ---------------------------------------------------------------------------

class TestConfigStringEscaping:

    def test_del_character_is_escaped_in_pihole_toml(self, api_session):
        """A DEL (0x7F) in a string is written as \\u007F, never raw.

        TOML forbids a raw DEL in strings, so a raw one makes pihole.toml
        and every backup rotated from it unparsable for FTL itself.
        """
        value = "pytest\x7fdel"
        url = f"{FTL_URL}/api/config/webserver/api/excludeDomains?restart=false"

        def _patch(domains):
            payload = {"config": {"webserver": {"api": {"excludeDomains": domains}}}}
            r = api_session.patch(url, json=payload, timeout=10)
            assert r.status_code == 200, \
                f"PATCH failed: {r.status_code} {r.text}"
            return _j(r)["config"]["webserver"]["api"]["excludeDomains"]

        try:
            stored = _patch([value])
            assert stored == [value], f"{value!r} not stored: {stored}"
            with open("/etc/pihole/pihole.toml", "rb") as f:
                toml_bytes = f.read()
            assert b"\x7f" not in toml_bytes, "raw DEL byte written to pihole.toml"
            assert b'"pytest\\u007Fdel"' in toml_bytes, \
                "escaped DEL not found in pihole.toml"
        finally:
            _patch([])


# ---------------------------------------------------------------------------
# DELETE network devices (404 only -- deleting real devices would break
# other tests)
# ---------------------------------------------------------------------------

class TestFilterRegexValidation:

    @pytest.mark.parametrize("key", ["excludeDomains", "excludeClients"])
    @pytest.mark.parametrize("regex,reason", [
        ("(a|a)*\\1", "back-references are not supported"),
        ("ads{~1}", "approximate matching is not supported"),
        ("ads{1,2#1}", "approximate matching is not supported"),
        ("(?#[)a{~1}", "approximate matching is not supported"),
        ("(?#[)(a|a)*\\1", "back-references are not supported"),
        ("\\Q[\\Ea{~1}", "approximate matching is not supported"),
        ("\\Q[\\E(a|a)*\\1", "back-references are not supported"),
        ("[[:alpha:][]a{~1}]", "approximate matching is not supported"),
    ])
    def test_unsupported_filter_regex_is_rejected(self, api_session, key, regex, reason):
        """Filters are matched under the SHM lock, a pattern that can make the
        matcher work exponentially long is refused when it is set."""
        payload = {"config": {"webserver": {"api": {key: [regex]}}}}
        r = api_session.patch(f"{FTL_URL}/api/config?restart=false", json=payload, timeout=10)
        assert r.status_code == 400, f"{regex!r}: {r.status_code} {r.text}"
        assert reason in r.text, r.text


class TestDeleteNetworkDevice:

    def test_delete_nonexistent_device_returns_404(self, api_session):
        r = api_session.delete(
            f"{FTL_URL}/api/network/devices/99999", timeout=5)
        assert r.status_code == 404, \
            f"Expected 404, got {r.status_code} {r.text}"


# ---------------------------------------------------------------------------
# DELETE info messages (404 only -- cannot easily create a message to delete)
# ---------------------------------------------------------------------------

class TestDeleteInfoMessage:

    def test_delete_nonexistent_message_returns_404(self, api_session):
        r = api_session.delete(
            f"{FTL_URL}/api/info/messages/99999", timeout=5)
        assert r.status_code == 404, \
            f"Expected 404, got {r.status_code} {r.text}"


# ===========================================================================
# PUT (create/replace) tests
# ===========================================================================


# ---------------------------------------------------------------------------
# PUT groups
# ---------------------------------------------------------------------------

class TestPutGroups:

    def test_put_creates_group(self, api_session):
        """PUT /api/groups/{name} creates a new group and returns it."""
        name = "_pytest_put_group"
        url = f"{FTL_URL}/api/groups/{name}"

        r = api_session.put(url,
                            json={"comment": "pytest created", "enabled": True},
                            timeout=10)
        assert r.status_code in (200, 201), f"PUT failed: {r.status_code} {r.text}"
        data = _j(r)
        groups = data["groups"]
        assert len(groups) == 1
        assert groups[0]["name"] == name
        assert groups[0]["comment"] == "pytest created"
        assert groups[0]["enabled"] is True

        # Clean up
        r = api_session.delete(url, timeout=10)
        assert r.status_code == 204

    def test_put_replaces_group(self, api_session):
        """PUT to an existing group replaces its attributes."""
        name = "_pytest_replace_group"
        url = f"{FTL_URL}/api/groups/{name}"

        # Create
        r = api_session.put(url,
                            json={"comment": "original", "enabled": True},
                            timeout=10)
        assert r.status_code in (200, 201)

        # Replace
        r = api_session.put(url,
                            json={"comment": "replaced", "enabled": False},
                            timeout=10)
        assert r.status_code == 200
        groups = _j(r)["groups"]
        assert groups[0]["comment"] == "replaced"
        assert groups[0]["enabled"] is False

        # Clean up
        api_session.delete(url, timeout=10)

    def test_put_renames_group(self, api_session):
        """PUT with a different name renames the group and replies with it."""
        old_name = "_pytest_rename_old"
        new_name = "_pytest_rename_new"

        # Create
        r = api_session.put(f"{FTL_URL}/api/groups/{old_name}",
                            json={"comment": "before"}, timeout=10)
        assert r.status_code in (200, 201)

        # Rename
        r = api_session.put(f"{FTL_URL}/api/groups/{old_name}",
                            json={"name": new_name, "comment": "after"},
                            timeout=10)
        assert r.status_code == 200, f"PUT failed: {r.status_code} {r.text}"
        assert r.headers.get("Location") == f"/api/groups/{new_name}"
        groups = _j(r)["groups"]
        assert len(groups) == 1
        assert groups[0]["name"] == new_name
        assert groups[0]["comment"] == "after"

        # The old name is gone, the new one is there
        r = api_session.get(f"{FTL_URL}/api/groups/{old_name}", timeout=5)
        assert r.status_code == 404 or _j(r).get("groups", []) == []
        r = api_session.get(f"{FTL_URL}/api/groups/{new_name}", timeout=5)
        assert r.status_code == 200
        assert _j(r)["groups"][0]["name"] == new_name

        # Clean up
        r = api_session.delete(f"{FTL_URL}/api/groups/{new_name}", timeout=10)
        assert r.status_code == 204

    def test_put_creates_group_with_own_name(self, api_session):
        """PUT with name equal to the URI creates the group like a nameless PUT."""
        name = "_pytest_put_named_group"
        url = f"{FTL_URL}/api/groups/{name}"

        r = api_session.put(url, json={"name": name, "comment": "named"},
                            timeout=10)
        assert r.status_code == 200, f"PUT failed: {r.status_code} {r.text}"
        groups = _j(r)["groups"]
        assert len(groups) == 1
        assert groups[0]["name"] == name
        assert groups[0]["comment"] == "named"

        # Clean up
        r = api_session.delete(url, timeout=10)
        assert r.status_code == 204

    def test_put_rename_nonexistent_group_fails(self, api_session):
        """Renaming a group that does not exist is an error, not a no-op."""
        old_name = "_pytest_rename_nosuch"
        new_name = "_pytest_rename_nosuch_new"

        r = api_session.put(f"{FTL_URL}/api/groups/{old_name}",
                            json={"name": new_name, "comment": "x"},
                            timeout=10)
        assert r.status_code == 400, \
            f"Expected 400, got {r.status_code} {r.text}"
        assert r.json()["error"]["key"] == "database_error"

        # Nothing was created under either name
        for name in (old_name, new_name):
            r = api_session.get(f"{FTL_URL}/api/groups/{name}", timeout=5)
            assert r.status_code == 404 or _j(r).get("groups", []) == [], \
                f"Group {name} exists after failed rename"


# ---------------------------------------------------------------------------
# PUT domains
# ---------------------------------------------------------------------------

class TestPutDomains:

    def test_put_creates_domain(self, api_session):
        domain = "_pytest-put.example.com"
        url = f"{FTL_URL}/api/domains/deny/exact/{domain}"

        r = api_session.put(url,
                            json={"comment": "pytest created", "groups": [0],
                                  "enabled": True},
                            timeout=10)
        assert r.status_code in (200, 201), f"PUT failed: {r.status_code} {r.text}"
        data = _j(r)
        domains = data["domains"]
        assert len(domains) == 1
        assert domains[0]["domain"] == domain
        assert domains[0]["type"] == "deny"
        assert domains[0]["kind"] == "exact"
        assert domains[0]["comment"] == "pytest created"

        # Clean up
        r = api_session.delete(url, timeout=10)
        assert r.status_code == 204

    def test_put_replaces_domain(self, api_session):
        domain = "_pytest-replace.example.com"
        url = f"{FTL_URL}/api/domains/allow/exact/{domain}"

        r = api_session.put(url,
                            json={"comment": "original", "groups": [0],
                                  "enabled": True},
                            timeout=10)
        assert r.status_code in (200, 201)

        r = api_session.put(url,
                            json={"comment": "replaced", "groups": [0],
                                  "enabled": False},
                            timeout=10)
        assert r.status_code == 200
        domains = _j(r)["domains"]
        assert domains[0]["comment"] == "replaced"
        assert domains[0]["enabled"] is False

        # Clean up
        api_session.delete(url, timeout=10)

    def test_put_moves_domain(self, api_session):
        """PUT with the body naming the row's current list moves it."""
        domain = "_pytest-move.example.com"
        src = f"{FTL_URL}/api/domains/deny/exact/{domain}"
        dst = f"{FTL_URL}/api/domains/allow/exact/{domain}"

        r = api_session.put(src, json={"comment": "moved", "groups": [0]},
                            timeout=10)
        assert r.status_code in (200, 201)
        src_id = _j(r)["domains"][0]["id"]

        r = api_session.put(dst, json={"type": "deny", "kind": "exact",
                                       "comment": "moved", "groups": [0]},
                            timeout=10)
        assert r.status_code == 200, f"PUT failed: {r.status_code} {r.text}"
        domains = _j(r)["domains"]
        assert len(domains) == 1
        assert domains[0]["type"] == "allow"
        assert domains[0]["id"] == src_id

        r = api_session.get(f"{FTL_URL}/api/domains", timeout=5)
        rows = [d for d in _j(r)["domains"] if d["domain"] == domain]
        assert [(d["type"], d["kind"]) for d in rows] == [("allow", "exact")]

        # Clean up
        r = api_session.delete(dst, timeout=10)
        assert r.status_code == 204

    @pytest.mark.parametrize("name,stored", [
        ("MiXeD.pytest-move.example", "mixed.pytest-move.example"),
        ("Bücher.pytest-move.example", "xn--bcher-kva.pytest-move.example"),
    ])
    def test_put_changes_domain_kind(self, api_session, name, stored):
        """Exact and regex keys keep their own spellings when moving a row."""
        base = f"{FTL_URL}/api/domains"
        exact, regex = f"{base}/deny/exact", f"{base}/allow/regex"
        key = {"item": name}
        # Queries never contain the Unicode spelling
        pattern = name if name.isascii() else stored
        try:
            r = api_session.put(exact, params=key, json={"groups": []}, timeout=10)
            assert r.status_code == 200
            original = _j(r)["domains"][0]
            for src, dst, kind, list_type, expected in (
                (exact, regex, "exact", "deny", pattern),
                (regex, exact, "regex", "allow", stored),
            ):
                r = api_session.put(dst, params=key, json={"kind": kind, "type": list_type}, timeout=10)
                assert r.status_code == 200
                row = _j(r)["domains"][0]
                assert row["domain"] == expected
                assert row["id"] == original["id"]
                assert row["date_added"] == original["date_added"]
                assert row["groups"] == []
                assert _j(api_session.get(src, params=key, timeout=5))["domains"] == []
                key = {"item": expected}
        finally:
            for endpoint in (exact, regex):
                api_session.delete(endpoint, params=key, timeout=10)

    def test_put_domain_with_absent_source_uses_uri_type(self, api_session):
        """A body type/kind without a matching row does not divert the insert."""
        domain = "_pytest-nosrc.example.com"
        url = f"{FTL_URL}/api/domains/allow/exact/{domain}"

        r = api_session.put(url, json={"type": "deny", "kind": "exact",
                                       "comment": "nosrc", "groups": [0]},
                            timeout=10)
        assert r.status_code == 200, f"PUT failed: {r.status_code} {r.text}"
        domains = _j(r)["domains"]
        assert len(domains) == 1
        assert domains[0]["type"] == "allow"
        assert domains[0]["kind"] == "exact"

        r = api_session.get(f"{FTL_URL}/api/domains", timeout=5)
        rows = [d for d in _j(r)["domains"] if d["domain"] == domain]
        assert [(d["type"], d["kind"]) for d in rows] == [("allow", "exact")]

        # Clean up
        r = api_session.delete(url, timeout=10)
        assert r.status_code == 204

    def test_exact_domain_original_spelling(self, api_session):
        """Read and delete exact names with the same spelling used on creation."""
        base = f"{FTL_URL}/api/domains"
        route = f"{base}/deny/exact"
        names = [("Bücher.pytest-key.example", "xn--bcher-kva.pytest-key.example"),
                 ("MiXeD.pytest-key.example", "mixed.pytest-key.example")]
        try:
            for original, stored in names:
                r = api_session.put(route, params={"item": original},
                                    json={"groups": [0]}, timeout=10)
                assert r.status_code == 200 and _j(r)["domains"][0]["domain"] == stored
                r = api_session.get(route, params={"item": original}, timeout=5)
                assert [row["domain"] for row in _j(r)["domains"]] == [stored]
            r = api_session.post(f"{base}:batchDelete",
                                 json=[{"item": original, "type": "deny", "kind": "exact"}
                                       for original, _ in names], timeout=10)
            assert r.status_code == 204
            for _, stored in names:
                r = api_session.get(f"{route}/{stored}", timeout=5)
                assert _j(r)["domains"] == []
        finally:
            for _, stored in names:
                api_session.delete(f"{route}/{stored}", timeout=10)

    def test_exact_domain_foreign_spelling(self, api_session):
        """Rows another tool wrote in their own spelling stay reachable, their twin untouched."""
        base = f"{FTL_URL}/api/domains"
        route = f"{base}/deny/exact"
        names = ["LeGaCy.pytest-key.example", "-Ü-.pytest-key.example"]
        try:
            for name in names:
                _gravity_sql(f"INSERT INTO domainlist (type, domain) VALUES (1, '{name}')")
            r = api_session.put(f"{route}/legacy.pytest-key.example", json={}, timeout=10)
            assert r.status_code == 200
            for name in names:
                r = api_session.get(route, params={"item": name}, timeout=5)
                assert name in [row["domain"] for row in _j(r)["domains"]]
                r = api_session.post(f"{base}:batchDelete",
                                     json=[{"item": name, "type": "deny", "kind": "exact"}], timeout=10)
                assert r.status_code == 204
            r = api_session.get(route, params={"item": names[0]}, timeout=5)
            assert [row["domain"] for row in _j(r)["domains"]] == ["legacy.pytest-key.example"]
        finally:
            for name in names * 2:
                api_session.delete(route, params={"item": name}, timeout=10)

    @pytest.mark.parametrize("name", ["(x)y.example", "a b.example"])
    def test_rejected_domain_is_named(self, api_session, name):
        """The error for an invalid domain names it."""
        r = api_session.put(f"{FTL_URL}/api/domains/deny/exact", params={"item": name}, json={}, timeout=10)
        assert r.status_code == 400
        assert _j(r)["error"]["hint"] == name

    def test_trailing_dot_is_removed(self, api_session):
        """Queries are matched without the dot of the DNS root"""
        url = f"{FTL_URL}/api/domains/deny/exact"
        r = api_session.post(url, json={"domain": "_pytest-dot.example.com."}, timeout=10)
        assert r.status_code == 201, r.text
        assert [d["domain"] for d in r.json()["domains"]] == ["_pytest-dot.example.com"]
        r = api_session.delete(f"{url}/_pytest-dot.example.com", timeout=10)
        assert r.status_code == 204, r.text

        r = api_session.post(url, json={"domain": "_pytest-dot.example.com.."}, timeout=10)
        assert r.status_code == 400, r.text

    def test_put_punycode_domain(self, api_session):
        """Punycode domains with IDNA2008-disallowed chars must be accepted.

        Regression test for https://github.com/pi-hole/FTL/issues/2837
        xn--4ca0bs45142c.com encodes äöü😀.com — the emoji makes libidn2 reject
        it under IDNA2008 even though the ASCII punycode form is a perfectly
        valid DNS name.
        """
        domain = "xn--4ca0bs45142c.com"
        url = f"{FTL_URL}/api/domains/deny/exact/{domain}"

        r = api_session.put(url,
                            json={"comment": "pytest punycode", "groups": [0],
                                  "enabled": True},
                            timeout=10)
        assert r.status_code in (200, 201), \
            f"PUT punycode domain failed: {r.status_code} {r.text}"
        data = _j(r)
        domains = data["domains"]
        assert len(domains) == 1
        assert domains[0]["domain"] == domain
        assert domains[0]["type"] == "deny"
        assert domains[0]["kind"] == "exact"

        # Clean up
        r = api_session.delete(url, timeout=10)
        assert r.status_code == 204


# ---------------------------------------------------------------------------
# PUT clients
# ---------------------------------------------------------------------------

class TestPutClients:

    def test_put_creates_client(self, api_session):
        client = "192.168.255.240"
        url = f"{FTL_URL}/api/clients/{client}"

        r = api_session.put(url,
                            json={"comment": "pytest created", "groups": [0]},
                            timeout=10)
        assert r.status_code in (200, 201), f"PUT failed: {r.status_code} {r.text}"
        data = _j(r)
        clients = data["clients"]
        assert len(clients) == 1
        assert clients[0]["client"] == client
        assert clients[0]["comment"] == "pytest created"

        # Clean up
        r = api_session.delete(url, timeout=10)
        assert r.status_code == 204

    def test_put_replaces_client(self, api_session):
        client = "192.168.255.241"
        url = f"{FTL_URL}/api/clients/{client}"

        r = api_session.put(url,
                            json={"comment": "original", "groups": [0]},
                            timeout=10)
        assert r.status_code in (200, 201)

        r = api_session.put(url,
                            json={"comment": "replaced", "groups": [0]},
                            timeout=10)
        assert r.status_code == 200
        clients = _j(r)["clients"]
        assert clients[0]["comment"] == "replaced"

        # Clean up
        api_session.delete(url, timeout=10)


# ---------------------------------------------------------------------------
# PUT lists
# ---------------------------------------------------------------------------

class TestPutLists:

    def test_location_identifies_one_list_type(self, api_session):
        """One address can identify an allowlist and a blocklist at once."""
        address = "https://pytest-location.example.com/ads?one=1&two=2"
        url = f"{FTL_URL}/api/lists"
        item = quote(address, safe="")
        locations = {}
        try:
            block = api_session.post(f"{url}?type=block", json={"address": address}, timeout=10)
            assert block.status_code == 201, block.text
            locations["block"] = block.headers["Location"]
            allow = api_session.put(f"{url}?item={item}&type=allow", json={"groups": [0]}, timeout=10)
            assert allow.status_code == 200, allow.text
            locations["allow"] = allow.headers["Location"]
            for kind, location in locations.items():
                r = api_session.get(FTL_URL + location, timeout=5)
                assert r.status_code == 200, r.text
                assert [(row["address"], row["type"]) for row in _j(r)["lists"]] == [(address, kind)]
            for location in locations.values():
                r = api_session.delete(FTL_URL + location, timeout=10)
                assert r.status_code == 204, r.text
        finally:
            for kind in ("allow", "block"):
                api_session.delete(f"{url}?item={item}&type={kind}", timeout=10)

    def test_put_creates_list(self, api_session):
        address = "https://pytest-put.example.com/block.txt"
        encoded = quote(address, safe="")
        url = f"{FTL_URL}/api/lists/{encoded}"

        r = api_session.put(f"{url}?type=block",
                            json={"comment": "pytest created", "groups": [0],
                                  "enabled": True},
                            timeout=10)
        assert r.status_code in (200, 201), f"PUT failed: {r.status_code} {r.text}"
        data = _j(r)
        lists = data["lists"]
        assert len(lists) == 1
        assert lists[0]["address"] == address
        assert lists[0]["type"] == "block"
        assert lists[0]["comment"] == "pytest created"

        # Clean up
        r = api_session.delete(f"{url}?type=block", timeout=10)
        assert r.status_code == 204

    def test_put_replaces_list(self, api_session):
        address = "https://pytest-replace.example.com/allow.txt"
        encoded = quote(address, safe="")
        url = f"{FTL_URL}/api/lists/{encoded}"

        r = api_session.put(f"{url}?type=allow",
                            json={"comment": "original", "groups": [0],
                                  "enabled": True},
                            timeout=10)
        assert r.status_code in (200, 201)

        r = api_session.put(f"{url}?type=allow",
                            json={"comment": "replaced", "groups": [0],
                                  "enabled": False},
                            timeout=10)
        assert r.status_code == 200
        lists = _j(r)["lists"]
        assert lists[0]["comment"] == "replaced"
        assert lists[0]["enabled"] is False

        # Clean up
        api_session.delete(f"{url}?type=allow", timeout=10)


class TestGroupLocation:
    """Location names a group by ?item= unless it is a plain path segment."""

    @staticmethod
    def _delete(api_session, name):
        r = api_session.delete(f"{FTL_URL}/api/groups?item={quote(name, safe='')}",
                               timeout=10)
        assert r.status_code == 204, f"DELETE failed: {r.status_code} {r.text}"

    @pytest.mark.parametrize("name,location", [
        (".", "/api/groups?item=."),
        ("..", "/api/groups?item=.."),
        ("a b", "/api/groups?item=a%20b"),
        ("_pytest_loc_plain", "/api/groups/_pytest_loc_plain"),
    ])
    def test_post_location(self, api_session, name, location):
        r = api_session.post(f"{FTL_URL}/api/groups",
                             json={"name": name, "comment": "pytest location"},
                             timeout=10)
        assert r.status_code == 201, f"POST failed: {r.status_code} {r.text}"
        assert r.headers.get("Location") == location
        assert [g["name"] for g in _j(r)["groups"]] == [name]
        self._delete(api_session, name)

    @pytest.mark.parametrize("old,via_query,new,location", [
        ("..", True, "renamed one", "/api/groups?item=renamed%20one"),
        ("_pytest_loc_src", True, ".", "/api/groups?item=."),
        ("_pytest_loc_src", False, ".", "/api/groups?item=."),
        ("_pytest_loc_src", False, "a b", "/api/groups?item=a%20b"),
        ("_pytest_loc_src", False, "_pytest_loc_dst", "/api/groups/_pytest_loc_dst"),
    ])
    def test_rename_location(self, api_session, old, via_query, new, location):
        r = api_session.post(f"{FTL_URL}/api/groups",
                             json={"name": old, "comment": "pytest location"},
                             timeout=10)
        assert r.status_code == 201, f"POST failed: {r.status_code} {r.text}"

        if via_query:
            url = f"{FTL_URL}/api/groups?item={quote(old, safe='')}"
        else:
            url = f"{FTL_URL}/api/groups/{quote(old, safe='')}"
        r = api_session.put(url,
                            json={"name": new, "comment": "pytest renamed"},
                            timeout=10)
        assert r.status_code == 200, f"PUT failed: {r.status_code} {r.text}"
        assert r.headers.get("Location") == location
        assert [g["name"] for g in _j(r)["groups"]] == [new]
        self._delete(api_session, new)


# ===========================================================================
# Error-case tests
# ===========================================================================


class TestDeleteErrors:

    @pytest.mark.parametrize("path", [
        "/api/groups",
        "/api/groups?item=",
        "/api/clients",
        "/api/domains/allow/exact",
        "/api/domains/deny/regex?item=",
        "/api/lists?type=block",
        "/api/lists?type=block&item=",
    ])
    def test_delete_without_item_returns_400(self, api_session, path):
        """DELETE names its item in the path or in ?item=, like PUT."""
        r = api_session.delete(f"{FTL_URL}{path}", timeout=5)
        assert r.status_code == 400, \
            f"Expected 400, got {r.status_code} {r.text}"
        assert _j(r)["error"]["key"] == "uri_error"


class TestPutErrors:

    def test_put_group_without_body_returns_400(self, api_session):
        """PUT with no JSON body should return 400."""
        r = api_session.put(
            f"{FTL_URL}/api/groups/_pytest_err_nobody",
            data=b"", timeout=5)
        assert r.status_code == 400, \
            f"Expected 400, got {r.status_code} {r.text}"

    def test_put_domain_invalid_type_returns_400(self, api_session):
        """PUT domain with invalid type/kind in path should return 400."""
        r = api_session.put(
            f"{FTL_URL}/api/domains/invalid/invalid/_pytest-err.example.com",
            json={"comment": "err"},
            timeout=5)
        assert r.status_code == 400, \
            f"Expected 400, got {r.status_code} {r.text}"

    def test_put_and_delete_group_via_item_query(self, api_session):
        """A name browsers strip from the path is carried by ?item=."""
        name = "."
        url = f"{FTL_URL}/api/groups?item={quote(name)}"

        r = api_session.put(url,
                            json={"comment": "pytest dot", "enabled": True},
                            timeout=10)
        assert r.status_code in (200, 201), f"PUT failed: {r.status_code} {r.text}"
        groups = _j(r)["groups"]
        assert len(groups) == 1
        assert groups[0]["name"] == name
        # A path form "/api/groups/." would resolve to "/api/groups/"
        assert r.headers.get("Location") == "/api/groups?item=."

        # GET narrows the collection to the item, too
        r = api_session.get(url, timeout=10)
        assert r.status_code == 200, f"GET failed: {r.status_code} {r.text}"
        assert [g["name"] for g in _j(r)["groups"]] == [name]

        # Clean up
        r = api_session.delete(url, timeout=10)
        assert r.status_code == 204

    def test_put_group_with_agreeing_item_query(self, api_session):
        """The path and ?item= may both be given if they are identical."""
        name = "_pytest_agree_group"
        url = f"{FTL_URL}/api/groups/{name}?item={name}"

        r = api_session.put(url,
                            json={"comment": "pytest agree", "enabled": True},
                            timeout=10)
        assert r.status_code in (200, 201), f"PUT failed: {r.status_code} {r.text}"
        assert _j(r)["groups"][0]["name"] == name
        assert r.headers.get("Location") == f"/api/groups/{name}"

        # Clean up
        r = api_session.delete(f"{FTL_URL}/api/groups/{name}", timeout=10)
        assert r.status_code == 204

    def test_put_group_with_conflicting_item_query_returns_400(self, api_session):
        """A path item disagreeing with ?item= is rejected, not resolved."""
        r = api_session.put(
            f"{FTL_URL}/api/groups/_pytest_path_group?item=_pytest_query_group",
            json={"comment": "err"},
            timeout=5)
        assert r.status_code == 400, \
            f"Expected 400, got {r.status_code} {r.text}"

    def test_put_and_delete_group_with_percent_in_name(self, api_session):
        """A '%' survives: path and ?item= are both decoded exactly once."""
        name = "_pytest_%41_group"
        url = f"{FTL_URL}/api/groups/{quote(name)}?item={quote(name)}"

        r = api_session.put(url,
                            json={"comment": "pytest percent", "enabled": True},
                            timeout=10)
        assert r.status_code in (200, 201), f"PUT failed: {r.status_code} {r.text}"
        assert _j(r)["groups"][0]["name"] == name
        assert r.headers.get("Location") == "/api/groups?item=_pytest_%2541_group"

        # Clean up
        r = api_session.delete(url, timeout=10)
        assert r.status_code == 204

    def test_put_and_delete_group_with_space_via_item_query(self, api_session):
        """A space in ?item= is part of the value, not a decoding error."""
        name = "_pytest space group"
        url = f"{FTL_URL}/api/groups?item={quote(name)}"

        r = api_session.put(url,
                            json={"comment": "pytest space", "enabled": True},
                            timeout=10)
        assert r.status_code in (200, 201), f"PUT failed: {r.status_code} {r.text}"
        assert _j(r)["groups"][0]["name"] == name
        assert r.headers.get("Location") == "/api/groups?item=_pytest%20space%20group"

        # Clean up
        r = api_session.delete(url, timeout=10)
        assert r.status_code == 204


# ===========================================================================
# Batch delete tests
# ===========================================================================


class TestBatchDeleteGroups:

    def test_batch_delete_groups(self, api_session):
        names = ["_pytest_batch_g1", "_pytest_batch_g2"]
        for name in names:
            r = api_session.put(f"{FTL_URL}/api/groups/{name}",
                                json={"comment": "batch test"}, timeout=10)
            assert r.status_code in (200, 201), f"PUT {name} failed: {r.status_code}"

        r = api_session.post(
            f"{FTL_URL}/api/groups:batchDelete",
            json=[{"item": n} for n in names],
            timeout=10)
        assert r.status_code == 204, \
            f"Expected 204, got {r.status_code} {r.text}"

        for name in names:
            r = api_session.get(f"{FTL_URL}/api/groups/{name}", timeout=5)
            assert r.status_code == 404 or _j(r).get("groups", []) == [], \
                f"Group {name} still exists after batch delete"


class TestBatchDeleteDomains:

    def test_batch_delete_domains(self, api_session):
        items = [
            {"domain": "_pytest-batch1.example.com", "type": "allow", "kind": "exact"},
            {"domain": "_pytest-batch2.example.com", "type": "deny", "kind": "exact"},
        ]
        for it in items:
            r = api_session.put(
                f"{FTL_URL}/api/domains/{it['type']}/{it['kind']}/{it['domain']}",
                json={"comment": "batch test", "groups": [0], "enabled": True},
                timeout=10)
            assert r.status_code in (200, 201), \
                f"PUT {it['domain']} failed: {r.status_code}"

        r = api_session.post(
            f"{FTL_URL}/api/domains:batchDelete",
            json=[{"item": it["domain"], "type": it["type"], "kind": it["kind"]}
                  for it in items],
            timeout=10)
        assert r.status_code == 204, \
            f"Expected 204, got {r.status_code} {r.text}"

        for it in items:
            r = api_session.get(
                f"{FTL_URL}/api/domains/{it['type']}/{it['kind']}/{it['domain']}",
                timeout=5)
            assert r.status_code == 404 or _j(r).get("domains", []) == [], \
                f"Domain {it['domain']} still exists after batch delete"


class TestBatchDeleteClients:

    def test_batch_delete_clients(self, api_session):
        clients = ["192.168.255.230", "192.168.255.231"]
        for c in clients:
            r = api_session.put(f"{FTL_URL}/api/clients/{c}",
                                json={"comment": "batch test", "groups": [0]},
                                timeout=10)
            assert r.status_code in (200, 201), f"PUT {c} failed: {r.status_code}"

        r = api_session.post(
            f"{FTL_URL}/api/clients:batchDelete",
            json=[{"item": c} for c in clients],
            timeout=10)
        assert r.status_code == 204, \
            f"Expected 204, got {r.status_code} {r.text}"

        for c in clients:
            r = api_session.get(f"{FTL_URL}/api/clients/{c}", timeout=5)
            assert r.status_code == 404 or _j(r).get("clients", []) == [], \
                f"Client {c} still exists after batch delete"


class TestBatchDeleteLists:

    def test_batch_delete_lists(self, api_session):
        items = [
            {"address": "https://pytest-batch1.example.com/list.txt", "type": "block"},
            {"address": "https://pytest-batch2.example.com/list.txt", "type": "block"},
        ]
        for it in items:
            encoded = quote(it["address"], safe="")
            r = api_session.put(
                f"{FTL_URL}/api/lists/{encoded}?type={it['type']}",
                json={"comment": "batch test", "groups": [0], "enabled": True},
                timeout=10)
            assert r.status_code in (200, 201), \
                f"PUT {it['address']} failed: {r.status_code}"

        r = api_session.post(
            f"{FTL_URL}/api/lists:batchDelete",
            json=[{"item": it["address"], "type": it["type"]} for it in items],
            timeout=10)
        assert r.status_code == 204, \
            f"Expected 204, got {r.status_code} {r.text}"

        for it in items:
            encoded = quote(it["address"], safe="")
            r = api_session.get(
                f"{FTL_URL}/api/lists/{encoded}?type={it['type']}", timeout=5)
            assert r.status_code == 404 or _j(r).get("lists", []) == [], \
                f"List {it['address']} still exists after batch delete"


# ===========================================================================
# DNS blocking toggle
# ===========================================================================


class TestDNSBlockingToggle:

    def test_disable_and_reenable_blocking(self, api_session):
        """POST /api/dns/blocking toggles blocking on and off."""
        # Disable
        r = api_session.post(f"{FTL_URL}/api/dns/blocking",
                             json={"blocking": False}, timeout=10)
        assert r.status_code == 200, f"Disable failed: {r.status_code} {r.text}"
        data = _j(r)
        assert data["blocking"] == "disabled"

        # Verify via GET
        data = _j(api_session.get(f"{FTL_URL}/api/dns/blocking", timeout=5))
        assert data["blocking"] == "disabled"

        # Re-enable
        r = api_session.post(f"{FTL_URL}/api/dns/blocking",
                             json={"blocking": True}, timeout=10)
        assert r.status_code == 200, f"Enable failed: {r.status_code} {r.text}"
        data = _j(r)
        assert data["blocking"] == "enabled"

        # Verify via GET
        data = _j(api_session.get(f"{FTL_URL}/api/dns/blocking", timeout=5))
        assert data["blocking"] == "enabled"

    def test_open_tcp_connection_follows_blocking_status(self, api_session):
        """A TCP connection opened during a pause of blocking does not outlast it."""
        url = f"{FTL_URL}/api/dns/blocking"

        def a_record(conn, name):
            labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
            query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + labels + b"\x00\x00\x01\x00\x01"
            conn.sendall(len(query).to_bytes(2, "big") + query)
            size = int.from_bytes(conn.recv(2, socket.MSG_WAITALL), "big")
            reply = conn.recv(size, socket.MSG_WAITALL)
            # The one answer record ends with its address
            assert reply[6:8] == b"\x00\x01", reply
            return socket.inet_ntoa(reply[-4:])

        # The temporary status writes no pihole.toml
        r = api_session.post(url, json={"blocking": False, "timer": 300}, timeout=10)
        assert r.status_code == 200, r.text
        try:
            with socket.create_connection((FTL_URL.split("//")[1], 53), timeout=20) as conn:
                upstream = a_record(conn, "gravity.ftl")
                # No list was consulted
                query = api_session.get(f"{FTL_URL}/api/queries?domain=gravity.ftl&length=1",
                                        timeout=10).json()["queries"][0]
                assert query["list_id"] is None
                r = api_session.post(url, json={"blocking": True}, timeout=10)
                assert _j(r)["blocking"] == "enabled"
                blocked = a_record(conn, "gravity.ftl")
                assert blocked != upstream
        finally:
            api_session.post(url, json={"blocking": True}, timeout=10)

        # The connection left no verdict of the pause behind
        r = subprocess.run(["dig", "+short", "gravity.ftl", "@127.0.0.1"],
                           capture_output=True, text=True, timeout=30)
        assert r.stdout.strip() == blocked

    def test_timer_expiry_while_polling(self, api_session):
        """A blocking timer expiring while the status is polled does not hang FTL."""
        headers = dict(api_session.headers)
        stop = threading.Event()
        errors = []

        def poll():
            while not stop.is_set():
                try:
                    requests.get(f"{FTL_URL}/api/dns/blocking", headers=headers, timeout=5)
                except requests.RequestException as e:
                    errors.append(e)
                    return

        r = api_session.post(f"{FTL_URL}/api/dns/blocking",
                             json={"blocking": False, "timer": 1}, timeout=10)
        assert r.status_code == 200, f"Disable failed: {r.status_code} {r.text}"
        pollers = [threading.Thread(target=poll) for _ in range(8)]
        for t in pollers:
            t.start()
        time.sleep(3)
        stop.set()
        for t in pollers:
            t.join(timeout=10)

        assert not errors, f"Polling the blocking status failed: {errors[0]}"
        data = _j(api_session.get(f"{FTL_URL}/api/dns/blocking", timeout=5))
        assert data["blocking"] == "enabled"
        assert data["timer"] is None

    @pytest.mark.parametrize("request_line", [
        "GET /api/dns/blocking",
        "DELETE /api/groups/no_such_group",
    ])
    def test_slow_reader_does_not_stop_dns(self, api_session, request_line):
        """A client that does not read its replies does not hold up DNS."""
        host = FTL_URL.split("//")[1]
        sid = api_session.headers.get("X-FTL-SID", "")
        request = (f"{request_line} HTTP/1.1\r\nHost: {host}\r\n"
                   f"X-FTL-SID: {sid}\r\n\r\n").encode()
        # pi.hole A
        query = (b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
                 b"\x02pi\x04hole\x00\x00\x01\x00\x01")
        with socket.socket() as slow, \
             socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as dns:
            slow.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2048)
            slow.settimeout(2)
            slow.connect((host, 80))
            # Pipeline requests until the replies fill all buffers
            with pytest.raises(socket.timeout):
                while True:
                    slow.sendall(request * 100)
            dns.settimeout(5)
            dns.sendto(query, (host, 53))
            assert dns.recv(4096)[:2] == b"\x12\x34"


# ===========================================================================
# Config PATCH round-trip
# ===========================================================================


class TestConfigPatchRoundTrip:

    def test_patch_bool_config_round_trip(self, api_session):
        """PATCH a boolean config value, verify, then restore.

        A special domain is switched, which has to reach a client that asked
        for it before.
        """
        url = f"{FTL_URL}/api/config/dns/specialDomains/mozillaCanary"

        def wait_for_special(expected):
            deadline = time.monotonic() + 20
            while True:
                subprocess.run(["dig", "use-application-dns.net", "@127.0.0.1"],
                               capture_output=True, timeout=30)
                query = api_session.get(f"{FTL_URL}/api/queries?domain=use-application-dns.net&length=1",
                                        timeout=10).json()["queries"][0]
                if (query["status"] == "SPECIAL_DOMAIN") == expected:
                    return
                assert time.monotonic() < deadline, query
                time.sleep(0.5)

        def patch(value):
            r = api_session.patch(url,
                                  json={"config": {"dns": {"specialDomains": {"mozillaCanary": value}}}},
                                  timeout=20)
            assert r.status_code == 200, f"PATCH failed: {r.status_code} {r.text}"
            assert _j(r)["config"]["dns"]["specialDomains"]["mozillaCanary"] == value

        # Read original
        original = _j(api_session.get(url, timeout=5))
        assert original["config"]["dns"]["specialDomains"]["mozillaCanary"] is True
        wait_for_special(True)

        # Change to opposite
        patch(False)
        try:
            # Verify via GET
            data = _j(api_session.get(url, timeout=5))
            assert data["config"]["dns"]["specialDomains"]["mozillaCanary"] is False
            wait_for_special(False)
        finally:
            # Restore
            patch(True)
        wait_for_special(True)

    def test_config_etag_scope(self, api_session):
        """Conditional edits are limited to the exact view that was read."""
        url = f"{FTL_URL}/api/config/dns/blockTTL"
        tagged = api_session.get(url, timeout=5)
        tag = tagged.headers["ETag"]
        assert tag.startswith('"') and tag.endswith('"')
        assert api_session.get(url, timeout=5).headers["ETag"] == tag

        payload = {"config": {"dns": {"blockTTL": 5}}}
        for target, match in [(url, '"other"'), (url, tag[:-2] + '"'), (url + "?detailed=true", tag),
                              (f"{FTL_URL}/api/config", tag)]:
            r = api_session.patch(target, headers={"If-Match": match}, json=payload, timeout=5)
            assert r.status_code == 412

        # Proxies that compress the answer change the tag on the way
        current = {"config": {"dns": {"blockTTL": tagged.json()["config"]["dns"]["blockTTL"]}}}
        for match in ["W/" + tag, tag[:-1] + '-gzip"', '"other", ' + tag, "*"]:
            r = api_session.patch(url, headers={"If-Match": match}, json=current, timeout=5)
            assert r.status_code == 200, match

        payload["config"]["dns"]["upstreams"] = []
        r = api_session.patch(url, headers={"If-Match": tag}, json=payload, timeout=5)
        assert r.status_code == 400

    def test_patch_integer_config_round_trip(self, api_session):
        """The second writer cannot undo the first writer's change using a stale tag."""
        url = f"{FTL_URL}/api/config/dns/blockTTL"
        original = api_session.get(url, timeout=5)
        tag = original.headers["ETag"]
        orig_val = original.json()["config"]["dns"]["blockTTL"]

        new_val = orig_val + 10
        r = api_session.patch(url, headers={"If-Match": tag},
                              json={"config": {"dns": {"blockTTL": new_val}}},
                              timeout=20)
        assert r.status_code == 200, f"PATCH failed: {r.status_code} {r.text}"
        assert _j(r)["config"]["dns"]["blockTTL"] == new_val
        assert r.headers["ETag"] != tag

        restore = {"config": {"dns": {"blockTTL": orig_val}}}
        stale = api_session.patch(url, headers={"If-Match": tag}, json=restore, timeout=5)
        assert stale.status_code == 412
        assert stale.json()["error"]["key"] == "precondition_failed"
        assert api_session.get(url, timeout=5).json()["config"]["dns"]["blockTTL"] == new_val

        # A client that omits If-Match can still save unconditionally.
        r = api_session.patch(url, json=restore, timeout=20)
        assert r.status_code == 200
        assert _j(r)["config"]["dns"]["blockTTL"] == orig_val
        assert r.headers["ETag"] == tag

    def test_padd_ignores_disabled_reverse_servers(self, api_session):
        """A disabled dns.revServers entry is no conditional forwarding."""
        url = f"{FTL_URL}/api/config"
        before = _j(api_session.get(f"{url}/dns/revServers", timeout=5))["config"]["dns"]["revServers"]
        rule = "false,192.168.0.0/24,192.168.0.1,lan"
        try:
            r = api_session.patch(f"{url}?restart=false", timeout=20,
                                  json={"config": {"dns": {"revServers": [rule]}}})
            assert r.status_code == 200, f"PATCH failed: {r.status_code} {r.text}"
            padd = _j(api_session.get(f"{FTL_URL}/api/padd", timeout=5))
            assert padd["config"]["dns_revServer_active"] is False
        finally:
            r = api_session.patch(f"{url}?restart=false", timeout=20,
                                  json={"config": {"dns": {"revServers": before}}})
        assert r.status_code == 200


# ---------------------------------------------------------------------------
# POST several domains in one request
# ---------------------------------------------------------------------------

class TestBatchAddDomains:

    def test_last_duplicate_is_not_the_created_domain(self, api_session):
        url = f"{FTL_URL}/api/domains/deny/exact"
        new = "_pytest-batch-new.example.com"
        existing = "_pytest-batch-existing.example.com"
        try:
            r = api_session.put(f"{url}/{existing}", json={"groups": [0]}, timeout=10)
            assert r.status_code == 200, r.text
            r = api_session.post(url, json={"domain": [new, existing]}, timeout=10)
            assert r.status_code == 201, r.text
            assert _j(r)["processed"]["errors"][0]["item"] == existing
            assert _j(r)["domains"][0]["domain"] == new
            assert r.headers["Location"] == f"/api/domains/deny/exact/{new}"
        finally:
            for domain in (new, existing):
                api_session.delete(f"{url}/{domain}", timeout=10)

    def test_lost_transaction_stores_nothing(self, api_session):
        """No item is stored once SQLite has rolled the transaction back."""
        url = f"{FTL_URL}/api/domains/deny/exact"
        sync = f"{FTL_URL}/api/lists?item=pytest-rollback&type=block"
        lists = int(_gravity_sql("SELECT count(*) FROM adlist WHERE enabled != 0;"))
        domains = [f"{i}.pytest-rollback.example.com" for i in ("first", "fail", "last")]
        try:
            # The trigger is only created once FTL is done reloading
            r = api_session.put(sync, json={"groups": [0]}, timeout=10)
            assert r.status_code == 200, r.text
            _wait_for_lists(api_session, lists + 1)
            _gravity_sql("CREATE TRIGGER pytest_rollback BEFORE INSERT ON domainlist"
                         f" WHEN NEW.domain = '{domains[1]}'"
                         " BEGIN SELECT RAISE(ROLLBACK, 'pytest'); END;")
            r = api_session.post(url, json={"domain": domains}, timeout=10)
            assert r.status_code == 500, r.text
            assert _j(r)["error"]["hint"] == "pytest"
            assert _gravity_sql("SELECT count(*) FROM domainlist"
                                " WHERE domain LIKE '%.pytest-rollback.example.com';") == "0"
        finally:
            _gravity_sql("DROP TRIGGER IF EXISTS pytest_rollback;")
            for domain in domains:
                api_session.delete(f"{url}/{domain}", timeout=10)
            api_session.delete(sync, timeout=10)
            _wait_for_lists(api_session, lists)

    def test_post_multiple_domains(self, api_session):
        """All items of a batch add land in one transaction and all survive."""
        domains = [f"_pytest-batch-{i}.example.com" for i in range(5)]
        url = f"{FTL_URL}/api/domains/deny/exact"

        r = api_session.post(url,
                             json={"domain": domains, "comment": "pytest batch",
                                   "groups": [0], "enabled": True},
                             timeout=20)
        assert r.status_code in (200, 201), f"POST failed: {r.status_code} {r.text}"

        # Every item is reported as a success, none as an error
        processed = _j(r)["processed"]
        assert processed["errors"] == [], f"Unexpected errors: {processed['errors']}"
        assert sorted(s["item"] for s in processed["success"]) == sorted(domains)

        # And every one of them is actually readable back
        present = {d["domain"] for d in _j(api_session.get(url, timeout=5))["domains"]}
        for domain in domains:
            assert domain in present, f"{domain} missing after batch POST"

        # Clean up so the seed counts other tests assert stay intact
        for domain in domains:
            r = api_session.delete(f"{url}/{domain}", timeout=10)
            assert r.status_code == 204, \
                f"Cleanup of {domain} failed: {r.status_code} {r.text}"


# ---------------------------------------------------------------------------
# Group assignments that cannot be applied
# ---------------------------------------------------------------------------

class TestGroupAssignmentErrors:

    URL = f"{FTL_URL}/api/domains/deny/exact"

    def _get(self, api_session, domain):
        r = api_session.get(f"{self.URL}/{domain}", timeout=5)
        if r.status_code == 404:
            return None
        domains = _j(r).get("domains", [])
        return domains[0] if domains else None

    def test_post_with_unknown_group_leaves_nothing(self, api_session):
        """An item whose group links fail is not added at all."""
        domain = "_pytest-badgroup-post.example.com"
        r = api_session.post(self.URL,
                             json={"domain": domain, "groups": [0, 99999]},
                             timeout=10)
        assert r.status_code == 400, \
            f"Expected 400, got {r.status_code} {r.text}"
        assert self._get(api_session, domain) is None, \
            f"{domain} was stored by a failed POST"

    def test_put_with_unknown_group_keeps_row(self, api_session):
        """A failed PUT leaves the row and its group links as they were."""
        domain = "_pytest-badgroup-put.example.com"
        url = f"{self.URL}/{domain}"
        r = api_session.put(url, json={"comment": "orig", "groups": [0]},
                            timeout=10)
        assert r.status_code in (200, 201), f"PUT failed: {r.status_code} {r.text}"

        r = api_session.put(url, json={"comment": "changed", "groups": [0, 99999]},
                            timeout=10)
        assert r.status_code == 400, \
            f"Expected 400, got {r.status_code} {r.text}"
        row = self._get(api_session, domain)
        assert row is not None
        assert row["comment"] == "orig"
        assert row["groups"] == [0]

        r = api_session.delete(url, timeout=10)
        assert r.status_code == 204

    @pytest.mark.parametrize("groups", [None, ["0"], 0, {"id": 0}, [-1], [-0.5],
                                        [0.5], [1.8], [2147483648]])
    def test_groups_must_be_array_of_ids(self, api_session, groups):
        """Anything but an array of group IDs is rejected before writing."""
        domain = "_pytest-badgroup-type.example.com"
        url = f"{self.URL}/{domain}"
        r = api_session.put(url, json={"groups": [0]}, timeout=10)
        assert r.status_code in (200, 201), f"PUT failed: {r.status_code} {r.text}"

        r = api_session.put(url, json={"groups": groups}, timeout=10)
        assert r.status_code == 400, \
            f"Expected 400, got {r.status_code} {r.text}"
        assert r.json()["error"]["key"] == "bad_request"
        row = self._get(api_session, domain)
        assert row is not None
        assert row["groups"] == [0]

        r = api_session.delete(url, timeout=10)
        assert r.status_code == 204


# ---------------------------------------------------------------------------
# Group names are echoed in the Location header
# ---------------------------------------------------------------------------

class TestGroupRenameNewlines:

    def test_rename_with_newline_returns_400(self, api_session):
        name = "_pytest_rename_crlf"
        url = f"{FTL_URL}/api/groups/{name}"
        r = api_session.put(url, json={"comment": "x"}, timeout=10)
        assert r.status_code in (200, 201), f"PUT failed: {r.status_code} {r.text}"

        r = api_session.put(url,
                            json={"name": "x\r\nX-Injected: 1", "comment": "x"},
                            timeout=10)
        assert r.status_code == 400, \
            f"Expected 400, got {r.status_code} {r.text}"
        assert "X-Injected" not in r.headers

        # The group keeps its name
        r = api_session.get(url, timeout=5)
        assert r.status_code == 200
        assert _j(r)["groups"][0]["name"] == name

        r = api_session.delete(url, timeout=10)
        assert r.status_code == 204


# ---------------------------------------------------------------------------
# Regression: a failing regex array element must not crash the worker
# (GHSA-mqr7-j2p5-5495)
# ---------------------------------------------------------------------------

class TestRegexArrayValidation:
    """A rejected regex array returns a clean 400 and leaves FTL running.

    A single failing element used to re-free a `regexData` reused across the
    array, dropping the connection instead of answering. Each body below has a
    valid first element and a second that fails in a ";"-extension path, the
    two vectors from the report.
    """

    # Each body has a valid first element and a second that fails in a
    # ";"-extension path. The failing element used to run cleanup over a
    # `regexData` the first element had already populated: a double free of
    # the compiled regex, or a free of a dangling string. Both reach it: an
    # unknown option, and an unknown querytype after a querytype was set.
    BAD_BODIES = [
        {"domain": ["abc", "def;bogus"]},
        {"domain": ["ghi;querytype=A", "jkl;querytype=BOGUS"]},
    ]

    @pytest.mark.parametrize("body", BAD_BODIES,
                             ids=["invalid-option", "unknown-querytype"])
    def test_invalid_regex_array_returns_400(self, api_session, body):
        r = api_session.post(f"{FTL_URL}/api/domains/deny/regex",
                             json=body, timeout=5)
        assert r.status_code == 400, \
            f"Expected 400, got {r.status_code} {r.text}"

        # The worker must still be there to answer the next request; before the
        # fix the double free took it, and the resolver, down
        r = api_session.get(f"{FTL_URL}/api/domains/deny/regex", timeout=5)
        assert r.status_code == 200, \
            f"FTL did not answer after a rejected regex array: {r.status_code}"


# ---------------------------------------------------------------------------
# Regexes TRE would need too much memory for are refused before compiling
# ---------------------------------------------------------------------------

class TestRegexTooComplex:
    """Repetitions expanding too much are answered with a 400 in time."""

    PATTERNS = ["(((){255}){255}){255}", "(x?{127}){127}",
                "x?{5}{5}{5}{5}{5}{5}{5}{5}"]
    HINT = "Repetitions expand too much"

    @pytest.mark.parametrize("pattern", PATTERNS)
    def test_domain_regex_returns_400(self, api_session, pattern):
        r = api_session.post(f"{FTL_URL}/api/domains/deny/regex",
                             json={"domain": pattern}, timeout=5)
        assert r.status_code == 400, f"Expected 400, got {r.status_code} {r.text}"
        error = _j(r)["error"]
        assert error["key"] == "regex_error"
        assert error["hint"] == self.HINT

        r = api_session.get(f"{FTL_URL}/api/domains/deny/regex", timeout=5)
        assert r.status_code == 200, f"FTL did not answer: {r.status_code}"

    @pytest.mark.parametrize("pattern", PATTERNS)
    def test_filter_regex_returns_400(self, api_session, pattern):
        base = f"{FTL_URL}/api/config/webserver/api/excludeDomains"
        before = _j(api_session.get(base, timeout=5))["config"]["webserver"]["api"]["excludeDomains"]

        r = api_session.put(f"{base}/{quote(pattern, safe='')}?restart=false", timeout=5)
        assert r.status_code == 400, f"Expected 400, got {r.status_code} {r.text}"
        assert self.HINT in (_j(r)["error"].get("hint") or "")

        after = _j(api_session.get(base, timeout=5))["config"]["webserver"]["api"]["excludeDomains"]
        assert after == before


# ---------------------------------------------------------------------------
# Config array size limit (tomlc17 ARRAY_MAX)
# ---------------------------------------------------------------------------

class TestConfigArrayLimit:
    """Oversized CONF_JSON_STRING_ARRAY values must be rejected before they are
    written to pihole.toml, because tomlc17 refuses to read arrays larger than
    its ARRAY_MAX back."""

    # Keep elements tiny and the JSON compact so the body stays under the 64 kB
    # API payload limit and the request actually reaches the config handler.
    OVERSIZED = [""] * ((1 << 14) + 1)

    def test_patch_rejects_oversized_array(self, api_session):
        url = f"{FTL_URL}/api/config/webserver/api/excludeDomains?restart=false"
        before = _j(api_session.get(url, timeout=5))["config"]["webserver"]["api"]["excludeDomains"]

        body = json.dumps({"config": {"webserver": {"api": {"excludeDomains": self.OVERSIZED}}}},
                          separators=(',', ':'))
        r = api_session.patch(url, data=body,
                              headers={"Content-Type": "application/json"},
                              timeout=20)
        assert r.status_code == 400, f"Expected 400, got {r.status_code} {r.text}"
        hint = _j(r)["error"].get("hint") or ""
        assert "array too large" in hint, f"Unexpected hint: {hint}"

        after = _j(api_session.get(url, timeout=5))["config"]["webserver"]["api"]["excludeDomains"]
        assert after == before

    def test_put_rejects_oversized_array(self, api_session):
        url = f"{FTL_URL}/api/config/webserver/api/excludeDomains?restart=false"
        before = _j(api_session.get(url, timeout=5))["config"]["webserver"]["api"]["excludeDomains"]

        # Fill the array to exactly the limit via PATCH (accepted) so the
        # subsequent PUT exercises the size guard in the PUT handler.
        at_limit = [""] * (1 << 14)
        body = json.dumps({"config": {"webserver": {"api": {"excludeDomains": at_limit}}}},
                          separators=(',', ':'))
        r = api_session.patch(url, data=body,
                              headers={"Content-Type": "application/json"},
                              timeout=20)
        assert r.status_code == 200, f"Setup PATCH failed: {r.status_code} {r.text}"

        try:
            # Adding one more item via PUT must be rejected
            r = api_session.put(
                f"{FTL_URL}/api/config/webserver/api/excludeDomains/x?restart=false",
                timeout=20)
            assert r.status_code == 400, f"Expected 400, got {r.status_code} {r.text}"
            hint = _j(r)["error"].get("hint") or ""
            assert "array too large" in hint, f"Unexpected hint: {hint}"

            after = _j(api_session.get(url, timeout=5))["config"]["webserver"]["api"]["excludeDomains"]
            assert len(after) == (1 << 14)
        finally:
            restore = json.dumps({"config": {"webserver": {"api": {"excludeDomains": before}}}},
                                 separators=(',', ':'))
            r = api_session.patch(url, data=restore,
                                  headers={"Content-Type": "application/json"},
                                  timeout=20)
            assert r.status_code == 200, f"Restore failed: {r.status_code} {r.text}"
