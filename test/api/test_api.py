"""
Pi-hole FTL API integration tests — stats, lists, search, history,
config validation (API-side), HTTP errors, and Lua server pages.

These tests replace the equivalent curl-based BATS tests with native
Python assertions against a live FTL instance.

Usage:
    pytest test/api/test_api.py -v
"""

import itertools
import json
import os
import re
import subprocess
import time
from urllib.parse import quote

import pytest

FTL_URL = "http://127.0.0.1"


# ---------------------------------------------------------------------------
# Expected query counters
# ---------------------------------------------------------------------------
# These counters must stay hermetic: every query the bats suite fires is served
# by the local PowerDNS instance, including a locally-signed root zone (see
# test/pdns/setup.sh and recursor.conf).  DNSSEC validation therefore never
# recurses to the public ICANN root, whose DNSKEY set drifts with key-signing-key
# rollovers - that used to change the number of root DNSKEY lookups and made the
# DNSSEC-dependent counters below flaky.  If you add or remove queries in
# test_suite.bats, update these.

TOTAL       = 157
FORWARDED   = 46
DNSKEY      = 5
TOP_DOMAIN  = "_dns.resolver.arpa"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _j(response, dump=None):
    """Return parsed JSON, stripping the volatile ``took`` field.

    If *dump* is given, write the full response to
    ``/tmp/ftl_test_<dump>.json`` (best-effort, ignored on failure)
    so the expected values can be inspected after a test run.
    """
    data = response.json()
    data.pop("took", None)
    if dump:
        try:
            with open(f"/tmp/ftl_test_{dump}.json", "w") as f:
                json.dump(data, f, indent=2)
        except OSError:
            pass
    return data


def _sort(column, direction):
    """Query string part sorting /api/queries by a column, as DataTables does"""
    return (f"&order%5B0%5D%5Bcolumn%5D=0&order%5B0%5D%5Bdir%5D={direction}"
            f"&columns%5B0%5D%5Bdata%5D={column}")


def set_config(api_session, dotted_key, value):
    """Set a FTL config item via the API.

    Builds the nested JSON payload from a dotted key, e.g.
    ``set_config(s, "webserver.serve_all", True)`` sends
    ``PATCH /api/config/webserver/serve_all``
    with ``{"config": {"webserver": {"serve_all": true}}}``.
    """
    parts = dotted_key.split(".")
    api_path = f"{FTL_URL}/api/config/" + "/".join(parts)

    payload = value
    for part in reversed(parts):
        payload = {part: payload}
    payload = {"config": payload}

    r = api_session.patch(api_path, json=payload, timeout=20)
    assert r.status_code == 200, \
        f"Failed to set {dotted_key}: {r.status_code} {r.text}"
    return r


# ---------------------------------------------------------------------------
# HTTP error responses
# ---------------------------------------------------------------------------

class TestHTTPErrors:

    def test_api_404_returns_json(self, api_session):
        """HTTP server responds with JSON error 404 to unknown API path."""
        data = _j(api_session.get(f"{FTL_URL}/api/undefined", timeout=5))
        assert data["error"] == {
            "key": "not_found",
            "message": "Not found",
            "hint": "/api/undefined",
        }, json.dumps(data, indent=2)

    def test_non_admin_path_returns_404(self, api_session):
        """HTTP server responds with 404 to path outside /admin."""
        r = api_session.head(f"{FTL_URL}/undefined", timeout=5)
        assert r.status_code == 404

    @pytest.mark.parametrize("body", [
        "[" * 1000 + "]" * 1000,
        '{"a":' * 1000 + "0" + "}" * 1000,
    ], ids=["arrays", "objects"])
    def test_deeply_nested_body_is_rejected(self, api_session, body):
        """Bodies are parsed before authentication, as deep as cJSON's nesting
        limit, on the webserver thread's stack."""
        r = api_session.post(f"{FTL_URL}/api/auth", data=body, timeout=10)
        assert r.status_code == 400
        r = api_session.get(f"{FTL_URL}/api/info/login", timeout=5)
        assert r.status_code == 200


# ---------------------------------------------------------------------------
# CORS headers for cross-origin web apps
# ---------------------------------------------------------------------------

class TestCORS:
    """Cross-origin requests must work for all methods.

    Browsers send a preflight OPTIONS request before "non-simple" cross-origin
    requests (DELETE, PUT, PATCH, JSON POST) and only send the real request if
    the preflight is answered with the matching Access-Control-Allow-* headers.
    The actual response must carry Access-Control-Allow-Origin as well.
    Regression test for https://github.com/pi-hole/FTL/issues/2261.
    """

    ORIGIN = "http://example.com"

    def test_preflight_returns_cors_headers(self, api_session):
        """OPTIONS preflight advertises the allowed origin and methods.

        A valid cross-origin preflight (carrying both Origin and
        Access-Control-Request-Method) is answered by civetweb's built-in CORS
        handler with a 200 response and the matching Access-Control-Allow-*
        headers, before the request reaches FTL's own OPTIONS branch.
        """
        r = api_session.options(
            f"{FTL_URL}/api/auth",
            headers={
                "Origin": self.ORIGIN,
                "Access-Control-Request-Method": "DELETE",
            },
            timeout=5,
        )
        assert r.status_code == 200
        assert "Access-Control-Allow-Origin" in r.headers
        assert "DELETE" in r.headers.get("Access-Control-Allow-Methods", "")

    def test_preflight_without_origin_omits_cors_headers(self, api_session):
        """A bare OPTIONS request (no Origin) is not a CORS preflight.

        Like civetweb's send_cors_header(), we only emit Access-Control-Allow-*
        when the request carries an Origin header, otherwise we answer with a
        plain 204 and just the RFC 7231 Allow header.
        """
        r = api_session.options(f"{FTL_URL}/api/auth", timeout=5)
        assert r.status_code == 204
        assert "Allow" in r.headers
        assert "Access-Control-Allow-Origin" not in r.headers

    def test_error_response_carries_cors_header(self, api_session):
        """Non-200 responses include Access-Control-Allow-Origin too.

        DELETE endpoints answer with 204 No Content, which - like this 404 - is
        sent via the same code path.
        """
        r = api_session.get(
            f"{FTL_URL}/api/undefined",
            headers={"Origin": self.ORIGIN},
            timeout=5,
        )
        assert r.status_code == 404
        assert "Access-Control-Allow-Origin" in r.headers


# ---------------------------------------------------------------------------
# Config validation via API (type-based)
# ---------------------------------------------------------------------------

class TestConfigValidationAPIType:

    def test_CNAMEdeepInspect_rejects_float(self, api_session):
        data = _j(api_session.patch(f"{FTL_URL}/api/config",
                                    json={"config": {"dns": {"CNAMEdeepInspect": 15.5}}}, timeout=20))
        assert data["error"] == {
            "key": "bad_request",
            "message": "Config item is invalid",
            "hint": "dns.CNAMEdeepInspect: not of type bool",
        }, json.dumps(data, indent=2)

    def test_piholePTR_rejects_invalid_option(self, api_session):
        data = _j(api_session.patch(f"{FTL_URL}/api/config",
                                    json={"config": {"dns": {"piholePTR": "something_else"}}}, timeout=20))
        assert data["error"] == {
            "key": "bad_request",
            "message": "Config item is invalid",
            "hint": "dns.piholePTR: invalid option",
        }, json.dumps(data, indent=2)


# ---------------------------------------------------------------------------
# Config validation via API (validator-based)
# ---------------------------------------------------------------------------

class TestConfigValidationAPIValidator:

    def test_files_pcap_rejects_invalid_path(self, api_session):
        data = _j(api_session.patch(f"{FTL_URL}/api/config",
                                    json={"config": {"files": {"pcap": "\u0001gh4b"}}}, timeout=20))
        assert data["error"] == {
            "key": "bad_request",
            "message": "Config item validation failed",
            "hint": "files.pcap: not a valid file path (invalid character 0x01 at position 0)",
        }, json.dumps(data, indent=2)

    def test_cnameRecords_rejects_too_few_elements(self, api_session):
        data = _j(api_session.patch(f"{FTL_URL}/api/config",
                                    json={"config": {"dns": {"cnameRecords": ["a"]}}}, timeout=20))
        assert data["error"] == {
            "key": "bad_request",
            "message": "Config item validation failed",
            "hint": "dns.cnameRecords[0]: not a valid CNAME definition (too few elements)",
        }, json.dumps(data, indent=2)

    def test_cnameRecords_rejects_empty_string_position(self, api_session):
        data = _j(api_session.patch(f"{FTL_URL}/api/config",
                                    json={"config": {"dns": {"cnameRecords": ["a,b,c", "a,b,c,,c"]}}}, timeout=20))
        assert data["error"] == {
            "key": "bad_request",
            "message": "Config item validation failed",
            "hint": "dns.cnameRecords[1]: contains an empty string at position 3",
        }, json.dumps(data, indent=2)

    def test_cnameRecords_rejects_non_string_element(self, api_session):
        data = _j(api_session.patch(f"{FTL_URL}/api/config",
                                    json={"config": {"dns": {"cnameRecords": ["a,b,c", "a,b,c", 5]}}}, timeout=20))
        assert data["error"] == {
            "key": "bad_request",
            "message": "Config item is invalid",
            "hint": "dns.cnameRecords: array has invalid elements",
        }, json.dumps(data, indent=2)


# ---------------------------------------------------------------------------
# Envvar-protected config: cannot change via API
# ---------------------------------------------------------------------------

class TestEnvvarProtectedConfig:

    def test_api_rejects_envvar_override(self, api_session):
        """API cannot change misc.nice when set via FTLCONF_misc_nice."""
        data = _j(api_session.patch(f"{FTL_URL}/api/config/misc/nice",
                                    json={"config": {"misc": {"nice": -12}}}, timeout=20))
        assert data["error"] == {
            "key": "bad_request",
            "message": "Config items set via environment variables cannot be changed via the API",
            "hint": "misc.nice",
        }, json.dumps(data, indent=2)


class TestConfigFlags:

    def test_write_only_flag(self, api_session):
        """Write-only items are marked as such in the detailed config."""
        data = _j(api_session.get(f"{FTL_URL}/api/config/webserver/api?detailed=true", timeout=20))
        api = data["config"]["webserver"]["api"]
        assert api["password"]["flags"]["write_only"] is True
        assert api["totp_secret"]["flags"]["write_only"] is True
        assert api["max_sessions"]["flags"]["write_only"] is False

    def test_config_dns_servers(self, api_session):
        """Level3 and Comodo have no public IPv6 resolvers to suggest"""
        servers = _j(api_session.get(f"{FTL_URL}/api/config?detailed=true", timeout=20))["dns_servers"]
        assert {s["name"] for s in servers if not s["v6"]} == {"Level3", "Comodo"}


# ---------------------------------------------------------------------------
# Domain search
# ---------------------------------------------------------------------------

class TestDomainSearch:

    def test_nonexistent_domain(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/search/non.existent", timeout=5))
        search = data["search"]
        assert search["domains"] == []
        assert search["gravity"] == []
        assert search["results"] == {
            "domains": {"exact": 0, "regex": 0},
            "gravity": {"allow": 0, "block": 0},
            "total": 0,
        }, json.dumps(data, indent=2)
        assert search["parameters"] == {
            "N": 20,
            "partial": False,
            "domain": "non.existent",
            "debug": False,
        }, json.dumps(data, indent=2)

    def test_antigravity_domain(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/search/antigravity.ftl", timeout=5))
        search = data["search"]
        assert search["results"] == {
            "domains": {"exact": 0, "regex": 0},
            "gravity": {"allow": 2, "block": 1},
            "total": 3,
        }, json.dumps(data, indent=2)
        assert search["domains"] == []

        gravity = search["gravity"]
        assert len(gravity) == 3, json.dumps(gravity, indent=2)

        # Block list match
        g0 = gravity[0]
        assert g0["domain"] == "antigravity.ftl"
        assert g0["type"] == "block"
        assert g0["address"] == "https://pi-hole.net/block.txt"
        assert g0["comment"] == "Fake block-list"
        assert g0["enabled"] is True
        assert g0["id"] == 1
        assert g0["number"] == 2000
        assert g0["invalid_domains"] == 2
        assert g0["groups"] == [0, 2]

        # Allow list match (exact domain)
        g1 = gravity[1]
        assert g1["domain"] == "antigravity.ftl"
        assert g1["type"] == "allow"
        assert g1["address"] == "https://pi-hole.net/allow.txt"
        assert g1["comment"] == "Fake allow-list"
        assert g1["id"] == 2
        assert g1["groups"] == [0]

        # Allow list match (ABP-style antigravity entry)
        g2 = gravity[2]
        assert g2["domain"] == "@@||antigravity.ftl^"
        assert g2["type"] == "allow"
        assert g2["id"] == 2

    def test_punycode_normalization(self, api_session):
        """Internationalized domain names should be normalized to punycode."""
        data = _j(api_session.get(f"{FTL_URL}/api/search/\u00e4BC.com",
                                  params={"debug": "true"}, timeout=5))
        assert data["search"]["debug"]["punycode"] == "xn--bc-uia.com", \
            json.dumps(data, indent=2)
        assert data["search"]["results"]["total"] == 0

    def test_punycode_domain_accepted(self, api_session):
        """Punycode domains (e.g. emoji IDNs) must not be rejected by the API.

        Regression test for https://github.com/pi-hole/FTL/issues/2837
        libidn2 rejects punycode for characters not in IDNA2008 (e.g. emoji),
        but the ASCII punycode form is a perfectly valid DNS name.
        xn--4ca0bs45142c.com is the punycode encoding of äöü😀.com.
        """
        data = _j(api_session.get(f"{FTL_URL}/api/search/xn--4ca0bs45142c.com",
                                  params={"debug": "true"}, timeout=5))
        assert data["search"]["debug"]["punycode"] == "xn--4ca0bs45142c.com", \
            json.dumps(data, indent=2)
        # The domain does not exist in gravity, so total should be 0
        assert data["search"]["results"]["total"] == 0

    def test_partial_matching(self, api_session):
        """Partial matching returns substring hits in gravity."""
        data = _j(api_session.get(f"{FTL_URL}/api/search/gravity",
                                  params={"partial": "true"}, timeout=5))
        search = data["search"]
        assert search["parameters"]["partial"] is True
        assert search["results"]["total"] > 0, \
            f"Expected partial matches for 'gravity':\n{json.dumps(data, indent=2)}"

    @pytest.mark.parametrize("limit", [0, 1])
    def test_partial_matching_limit(self, api_session, limit):
        """The per-type limit trims the rows but preserves all match counts."""
        url = f"{FTL_URL}/api/search/gravity"
        full = _j(api_session.get(url, params={"partial": "true"}, timeout=5))["search"]
        data = _j(api_session.get(url, params={"partial": "true", "N": limit}, timeout=5))["search"]
        assert data["results"] == full["results"]
        for kind in ("block", "allow"):
            rows = [g for g in full["gravity"] if g["type"] == kind]
            assert len(rows) > limit
            assert [g for g in data["gravity"] if g["type"] == kind] == rows[:limit]

    def test_partial_matching_abp_subdomain(self, api_session):
        """Partial matching must resolve ABP-style entries like exact matching.

        The gravity table stores "||special.gravity.ftl^", which a plain
        substring search for a subdomain of it cannot find.
        """
        data = _j(api_session.get(f"{FTL_URL}/api/search/sub.special.gravity.ftl",
                                  params={"partial": "true"}, timeout=5))
        search = data["search"]
        assert search["results"]["gravity"] == {"allow": 0, "block": 1}, \
            json.dumps(data, indent=2)
        assert [g["domain"] for g in search["gravity"]] == ["||special.gravity.ftl^"], \
            json.dumps(data, indent=2)

    def test_partial_matching_abp_antigravity_subdomain(self, api_session):
        """ABP-style antigravity entries are found for subdomains, too."""
        data = _j(api_session.get(f"{FTL_URL}/api/search/sub.antigravity.ftl",
                                  params={"partial": "true"}, timeout=5))
        search = data["search"]
        assert [g["domain"] for g in search["gravity"]] == ["@@||antigravity.ftl^"], \
            json.dumps(data, indent=2)

    def test_partial_matching_abp_leading_dot(self, api_session):
        """A leading dot is stripped from the ABP patterns, so the pattern
        built from the full term is no substring hit and must be looked up."""
        data = _j(api_session.get(f"{FTL_URL}/api/search/.special.gravity.ftl",
                                  params={"partial": "true"}, timeout=5))
        search = data["search"]
        assert [g["domain"] for g in search["gravity"]] == ["||special.gravity.ftl^"], \
            json.dumps(data, indent=2)
        data = _j(api_session.get(f"{FTL_URL}/api/search/.antigravity.ftl",
                                  params={"partial": "true"}, timeout=5))
        search = data["search"]
        assert [g["domain"] for g in search["gravity"]] == ["@@||antigravity.ftl^"], \
            json.dumps(data, indent=2)

    @pytest.mark.parametrize("term, found", [("gravity_ftl", True), (r"gravity\_ftl", False),
                                             ("vity%ftl", True), (r"vity\%ftl", False)])
    def test_partial_matching_wildcards(self, api_session, term, found):
        """`_` and `%` are wildcards in a partial search unless they are escaped."""
        data = _j(api_session.get(f"{FTL_URL}/api/search/{quote(term, safe='')}",
                                  params={"partial": "true"}, timeout=5))
        domains = [g["domain"] for g in data["search"]["gravity"]]
        assert ("gravity.ftl" in domains) == found, json.dumps(data, indent=2)

    def test_partial_matching_regex_no_duplicates(self, api_session):
        """One enabled filter can match the search as text and as a regex."""
        for limit in (0, 20):
            result = api_session.get(f"{FTL_URL}/api/search/regex2",
                                     params={"partial": "true", "N": limit}, timeout=5)
            search = _j(result)["search"]
            assert search["results"]["domains"]["regex"] == 1
            hits = [d for d in search["domains"] if d["domain"] == "regex2"]
            assert len(hits) == int(limit != 0)

    def test_partial_matching_abp_no_duplicates(self, api_session):
        """The substring hit and the generated ABP pattern must not both count."""
        data = _j(api_session.get(f"{FTL_URL}/api/search/special.gravity.ftl",
                                  params={"partial": "true"}, timeout=5))
        search = data["search"]
        assert [g["domain"] for g in search["gravity"]] == ["||special.gravity.ftl^"], \
            json.dumps(data, indent=2)


# ---------------------------------------------------------------------------
# History
# ---------------------------------------------------------------------------

class TestHistory:

    def test_history_returns_24h(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/history", timeout=5))
        assert len(data["history"]) == 145, \
            f"Expected 145 history entries (24h in 10-min slots), got {len(data['history'])}"
        # Verify each slot has the expected structure
        slot = data["history"][0]
        for key in ("timestamp", "total", "cached", "blocked", "forwarded"):
            assert key in slot, f"Missing key '{key}' in history slot: {slot}"

    def test_history_clients_returns_24h(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/history/clients", timeout=5))
        assert len(data["history"]) == 145, \
            f"Expected 145 history entries, got {len(data['history'])}"
        assert "clients" in data, f"Missing 'clients' key:\n{json.dumps(data, indent=2)}"


# ---------------------------------------------------------------------------
# Lists
# ---------------------------------------------------------------------------

class TestLists:

    def test_block_lists_only(self, api_session):
        lists = _j(api_session.get(f"{FTL_URL}/api/lists?type=block", timeout=5))["lists"]
        assert len(lists) == 1, f"Expected 1 block list:\n{json.dumps(lists, indent=2)}"
        bl = lists[0]
        assert bl["type"] == "block"
        assert bl["address"] == "https://pi-hole.net/block.txt"
        assert bl["comment"] == "Fake block-list"
        assert bl["enabled"] is True
        assert bl["id"] == 1
        assert bl["number"] == 2000
        assert bl["invalid_domains"] == 2
        assert bl["abp_entries"] == 0
        assert bl["status"] == 1
        assert bl["groups"] == [0, 2]

    def test_allow_lists_only(self, api_session):
        lists = _j(api_session.get(f"{FTL_URL}/api/lists?type=allow", timeout=5))["lists"]
        assert len(lists) == 1, f"Expected 1 allow list:\n{json.dumps(lists, indent=2)}"
        al = lists[0]
        assert al["type"] == "allow"
        assert al["address"] == "https://pi-hole.net/allow.txt"
        assert al["comment"] == "Fake allow-list"
        assert al["enabled"] is True
        assert al["id"] == 2
        assert al["number"] == 2000
        assert al["invalid_domains"] == 2
        assert al["abp_entries"] == 0
        assert al["status"] == 1
        assert al["groups"] == [0]

    def test_all_lists_includes_both_types(self, api_session):
        lists = _j(api_session.get(f"{FTL_URL}/api/lists", timeout=5))["lists"]
        assert len(lists) == 2, f"Expected 2 lists:\n{json.dumps(lists, indent=2)}"
        types = {lst["type"] for lst in lists}
        assert types == {"block", "allow"}


# ---------------------------------------------------------------------------
# Queries
# ---------------------------------------------------------------------------

class TestQueries:

    def test_no_unknown_reply(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/queries?reply=UNKNOWN", timeout=5))
        assert data["queries"] == []
        assert data["recordsFiltered"] == 0, json.dumps(data, indent=2)

    def test_no_unknown_status(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/queries?status=UNKNOWN", timeout=5))
        assert data["queries"] == []
        assert data["recordsFiltered"] == 0, json.dumps(data, indent=2)

    @pytest.mark.parametrize("disk", ("false", "true"))
    @pytest.mark.parametrize("param, value", (("from", "2026-01-01"), ("until", "12:45"), ("from", "")))
    def test_bad_timestamp(self, api_session, param, value, disk):
        response = api_session.get(f"{FTL_URL}/api/queries", params={param: value, "disk": disk}, timeout=5)
        assert response.status_code == 400, response.text
        assert _j(response)["error"]["key"] == "bad_request"

    @pytest.mark.parametrize("disk", ("false", "true"))
    @pytest.mark.parametrize("param, limit", (
        ("domain", 511), ("client_ip", 511), ("client_name", 511),
        ("upstream", 511), ("type", 31), ("status", 31), ("reply", 31),
        ("dnssec", 31), ("columns[3][search][value]", 509),
        ("columns[4][search][value]", 509)))
    def test_filter_too_long(self, api_session, param, limit, disk):
        """A filter value longer than its limit is answered with 400 naming
        the parameter and the limit, one at the limit is not"""
        url = f"{FTL_URL}/api/queries"
        r = api_session.get(url, params={param: "a" * (limit + 1), "disk": disk}, timeout=5)
        assert r.status_code == 400, r.text
        assert _j(r)["error"] == {
            "key": "bad_request",
            "message": "Requested filter is too long",
            "hint": f"{param}: at most {limit} bytes",
        }, r.text
        r = api_session.get(url, params={param: "a" * limit, "disk": disk}, timeout=5)
        assert "too long" not in r.text, r.text


# ---------------------------------------------------------------------------
# Lua server pages
# ---------------------------------------------------------------------------

class TestLuaServerPages:

    def test_lua_page_outside_admin_not_served_by_default(self, api_session):
        """Lua server page outside /admin is not served when serve_all is off."""
        set_config(api_session, "webserver.serve_all", False)
        r = api_session.head(f"{FTL_URL}/broken_lua", timeout=5)
        assert r.status_code == 404

    def test_root_not_served_by_default(self, api_session):
        """/ under a Host other than webserver.domain follows serve_all too."""
        set_config(api_session, "webserver.serve_all", False)
        r = api_session.get(f"{FTL_URL}/", allow_redirects=False, timeout=5)
        assert r.status_code == 404
        r = api_session.get(f"{FTL_URL}/", headers={"Host": "pi.hole"},
                            allow_redirects=False, timeout=5)
        assert r.status_code == 308
        assert r.headers["Location"].endswith("/admin/")

    def test_lua_page_generates_proper_backtrace(self, api_session):
        """Lua server page generates proper backtrace on error."""
        set_config(api_session, "webserver.serve_all", True)
        r = api_session.get(f"{FTL_URL}/broken_lua", timeout=5)
        lines = r.text.splitlines()
        assert lines[0] == "Hello, world 1!", f"Unexpected response:\n{r.text}"
        assert lines[1] == "Hello, world 2!"
        assert 'Cannot include [/var/www/html/does_not_exist.lp]: not found' in lines[2]
        assert lines[3] == "stack traceback:"

    def test_lua_page_outside_webhome_served_without_login(self, api_session):
        """After serve_all is enabled, Lua pages are served without login."""
        r = api_session.get(f"{FTL_URL}/broken_lua", timeout=5)
        lines = r.text.splitlines()
        assert lines[0] == "Hello, world 1!", f"Unexpected response:\n{r.text}"

    def test_lp_redirect_stays_on_host(self):
        """The .lp redirect never points to another host (serve_all is on)."""
        # Relies on webserver.serve_all being on, set by the backtrace test above
        for path in ("//evil.example/x.lp", "/%5Cevil.example/x.lp"):
            raw = _raw_http(f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                            "Connection: close\r\n\r\n".encode())
            head = raw.split(b"\r\n\r\n", 1)[0].decode("latin-1")
            location = [line.split(":", 1)[1].strip()
                        for line in head.split("\r\n")[1:]
                        if line.lower().startswith("location:")]
            assert location, f"No redirect for {path}:\n{head}"
            assert not location[0].startswith(("//", "/\\")), location[0]

    def test_head_sends_headers_only(self):
        """HEAD gets the status and headers of GET but no body, both from a
        Lua page and from the built-in error page."""
        # Relies on webserver.serve_all being on, set by the backtrace test above
        for path in ("/broken_lua", "/does_not_exist.html"):
            resp = {}
            for method in ("HEAD", "GET"):
                raw = _raw_http(f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                                "Connection: close\r\n\r\n".encode())
                head, sep, body = raw.partition(b"\r\n\r\n")
                assert sep, f"Incomplete response to {method} {path}:\n{raw!r}"
                lines = [line for line in head.split(b"\r\n")
                         if not line.lower().startswith(b"date:")]
                resp[method] = (lines, body)
            assert resp["HEAD"][0] == resp["GET"][0], path
            assert resp["HEAD"][1] == b"", f"HEAD {path} sent a body:\n{resp['HEAD'][1]!r}"
            assert resp["GET"][1], f"GET {path} sent no body"


# ---------------------------------------------------------------------------
# URI control-character / CRLF injection rejection
# ---------------------------------------------------------------------------


def _raw_http(request_bytes, host="127.0.0.1", port=80, timeout=5):
    """Send a raw HTTP request over a socket and return the raw response bytes.

    Used to smuggle bytes (e.g. a percent-encoded CR/LF in the path) that the
    requests library would normalise away before they reach FTL.
    """
    import socket
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.sendall(request_bytes)
        chunks = []
        try:
            while True:
                buf = sock.recv(4096)
                if not buf:
                    break
                chunks.append(buf)
        except socket.timeout:
            pass
    return b"".join(chunks)


class TestURIControlCharRejection:
    """An encoded CR/LF in the request path must never be reflected into a
    response header (HTTP response splitting / header injection).

    CivetWeb URL-decodes the path in place, so %0d%0a arrives as a literal
    CR/LF; the .lp redirect handler would otherwise copy it into the Location
    header verbatim.  FTL rejects any request whose decoded URI contains
    control characters with 400, before authentication and before any handler
    runs (see begin_request_handler in src/webserver/webserver.c).
    """

    def test_crlf_in_lp_path_is_rejected(self, api_session):
        req = (
            b"GET /admin/a%0d%0aSet-Cookie:%20injected=1.lp HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Connection: close\r\n"
            b"\r\n"
        )
        resp = _raw_http(req)
        status_line = resp.split(b"\r\n", 1)[0]
        assert b" 400 " in status_line, f"Expected 400, got: {status_line!r}"
        # The smuggled header must not have been split out of the path into the
        # response headers.
        headers = resp.split(b"\r\n\r\n", 1)[0].lower()
        assert b"set-cookie: injected" not in headers, \
            f"CRLF was reflected into response headers:\n{resp!r}"

    def test_bare_control_char_in_uri_is_rejected(self, api_session):
        req = (
            b"GET /admin/%01%02.lp HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Connection: close\r\n"
            b"\r\n"
        )
        resp = _raw_http(req)
        status_line = resp.split(b"\r\n", 1)[0]
        assert b" 400 " in status_line, f"Expected 400, got: {status_line!r}"

    def test_clean_lp_path_is_not_rejected(self, api_session):
        # A control-character-free .lp request must still be handled (the guard
        # must not over-block legitimate traffic).
        req = (
            b"GET /admin/index.lp HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Connection: close\r\n"
            b"\r\n"
        )
        resp = _raw_http(req)
        status_line = resp.split(b"\r\n", 1)[0]
        assert b" 400 " not in status_line, \
            f"Legitimate .lp request was rejected: {status_line!r}"


class TestRequestParsing:
    """Malformed requests get exactly one clean response."""

    def test_status_line_does_not_echo_request(self):
        """The status line carries HTTP/1.0 or HTTP/1.1, never bytes taken
        from a malformed request line."""
        for request_line, status in ((b"GET /admin/ ", b"400"),
                                     (b"GET /admin/ HTTP/9.9x", b"505")):
            raw = _raw_http(request_line + b"\r\nHost: 127.0.0.1\r\n"
                            b"X-Probe: echoed\r\n\r\n")
            head = raw.split(b"\r\n\r\n", 1)[0]
            assert head.startswith(b"HTTP/1.0 " + status + b" "), \
                f"Unexpected response to {request_line!r}:\n{raw!r}"
            assert b"X-Probe" not in head, raw

    def test_huge_content_length_is_answered_once(self):
        """A keep-alive request with a Content-Length close to INT64_MAX gets
        one response, its header is not parsed a second time."""
        # Only static files keep the connection open, CI does not install the
        # dashboard
        pages = "/var/www/html/admin"
        created = not os.path.isdir(pages)
        os.makedirs(pages, exist_ok=True)
        path = os.path.join(pages, "keepalive.txt")
        with open(path, "w") as f:
            f.write("static\n")
        try:
            raw = _raw_http(b"GET /admin/keepalive.txt HTTP/1.1\r\n"
                            b"Host: 127.0.0.1\r\n"
                            b"Content-Length: 9223372036854775800\r\n\r\n")
        finally:
            os.remove(path)
            if created:
                os.rmdir(pages)
        statuses = re.findall(rb"^HTTP/1\.[01] \d{3}", raw, re.MULTILINE)
        assert statuses == [b"HTTP/1.1 200"], raw


# ---------------------------------------------------------------------------
# DNS blocking status
# ---------------------------------------------------------------------------

class TestDNSBlocking:

    def test_blocking_enabled(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/dns/blocking", timeout=5))
        assert data["blocking"] == "enabled"
        assert data["timer"] is None


# ---------------------------------------------------------------------------
# Domains
# ---------------------------------------------------------------------------

class TestDomains:

    def test_allow_exact(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/domains/allow/exact", timeout=5))
        domains = data["domains"]
        names = [d["domain"] for d in domains]
        assert "allowed.ftl" in names, json.dumps(domains, indent=2)
        assert "regex1.ftl" in names
        assert "mask.icloud.com" in names
        for d in domains:
            assert d["type"] == "allow"
            assert d["kind"] == "exact"

    def test_allow_regex(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/domains/allow/regex", timeout=5))
        domains = data["domains"]
        assert len(domains) == 2, json.dumps(domains, indent=2)
        assert domains[0] == {
            "domain": "regex2", "unicode": "regex2",
            "type": "allow", "kind": "regex", "comment": "",
            "groups": [0], "enabled": True,
            "id": 3, "date_added": 1559928803, "date_modified": 1559928803,
        }
        assert domains[1]["domain"] == "^gravity-allowed"
        assert domains[1]["id"] == 4

    def test_deny_exact(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/domains/deny/exact", timeout=5))
        domains = data["domains"]
        names = [d["domain"] for d in domains]
        assert "denied.ftl" in names, json.dumps(domains, indent=2)
        assert "blacklisted-group-disabled.com" in names
        for d in domains:
            assert d["type"] == "deny"
            assert d["kind"] == "exact"

    def test_deny_regex(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/domains/deny/regex", timeout=5))
        domains = data["domains"]
        assert len(domains) == 11, \
            f"Expected 11 deny regex, got {len(domains)}:\n{json.dumps(domains, indent=2)}"
        assert domains[0]["domain"] == "regex[0-9].ftl"
        assert domains[0]["id"] == 6
        assert domains[0]["groups"] == [0, 2]
        for d in domains:
            assert d["type"] == "deny"
            assert d["kind"] == "regex"

    def test_all_domains(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/domains", timeout=5))
        domains = data["domains"]
        types = {d["type"] for d in domains}
        kinds = {d["kind"] for d in domains}
        assert types == {"allow", "deny"}
        assert kinds == {"exact", "regex"}

    def test_single_domain_lookup(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/domains/deny/exact/denied.ftl", timeout=5))
        domains = data["domains"]
        assert len(domains) == 1, json.dumps(domains, indent=2)
        assert domains[0]["domain"] == "denied.ftl"
        assert domains[0]["comment"] == "Migrated from /etc/pihole/blacklist.txt"


# ---------------------------------------------------------------------------
# Groups
# ---------------------------------------------------------------------------

class TestGroups:

    def test_all_groups(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/groups", timeout=5))
        groups = data["groups"]
        assert len(groups) == 6, json.dumps(groups, indent=2)
        names = {g["name"] for g in groups}
        assert "Default" in names
        assert "Test group" in names
        assert "Second test group" in names

        default = next(g for g in groups if g["name"] == "Default")
        assert default["id"] == 0
        assert default["enabled"] is True
        assert default["comment"] == "The default group"

        disabled = next(g for g in groups if g["name"] == "Test group")
        assert disabled["id"] == 1
        assert disabled["enabled"] is False

    def test_single_group_lookup(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/groups/Default", timeout=5))
        groups = data["groups"]
        assert len(groups) == 1, json.dumps(groups, indent=2)
        assert groups[0]["name"] == "Default"
        assert groups[0]["id"] == 0


# ---------------------------------------------------------------------------
# Stats summary
# ---------------------------------------------------------------------------

class TestStatsSummary:

    def test_summary_structure(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/stats/summary", timeout=5), dump="stats_summary")
        q = data["queries"]
        assert q["total"] == TOTAL, json.dumps(data, indent=2)
        assert sum(q["status"].values()) == q["total"]
        assert sum(q["replies"].values()) == q["total"]
        assert q["blocked"] == 55
        assert q["forwarded"] == FORWARDED
        assert q["cached"] == 56
        assert q["unique_domains"] == 79
        assert q["status"]["UNKNOWN"] == 0
        assert q["status"]["GRAVITY"] == 7
        assert q["status"]["FORWARDED"] == FORWARDED
        assert q["status"]["CACHE"] == 56
        assert q["status"]["REGEX"] == 21
        assert q["status"]["DENYLIST"] == 5
        assert q["status"]["SPECIAL_DOMAIN"] == 5
        assert q["types"]["A"] == 79
        assert q["types"]["AAAA"] == 21

        assert data["clients"]["active"] == 11
        assert data["clients"]["total"] == 12
        assert data["gravity"]["domains_being_blocked"] == 8


# ---------------------------------------------------------------------------
# Stats: top domains
# ---------------------------------------------------------------------------

class TestStatsTopDomains:

    def test_top_domains_sorted_descending(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/stats/top_domains", timeout=5), dump="top_domains")
        domains = data["domains"]
        assert len(domains) > 0
        counts = [d["count"] for d in domains]
        assert counts == sorted(counts, reverse=True), \
            f"Not sorted descending: {counts}"
        assert data["total_queries"] == TOTAL
        assert data["blocked_queries"] == 55

    def test_top_domains_blocked(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/stats/top_domains?blocked=true", timeout=5))
        domains = data["domains"]
        names = [d["domain"] for d in domains]
        assert "gravity.ftl" in names, json.dumps(domains, indent=2)
        counts = [d["count"] for d in domains]
        assert counts == sorted(counts, reverse=True)

    def test_top_domains_permitted_excludes_gravity(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/stats/top_domains?blocked=false", timeout=5))
        names = [d["domain"] for d in data["domains"]]
        assert "gravity.ftl" not in names, \
            f"gravity.ftl should not be in permitted domains:\n{json.dumps(data, indent=2)}"

    def test_top_domains_small_count_is_true_prefix(self, api_session):
        # Regression for #2946: the bounded top-K heap selection must return
        # the real top-K for small counts and must not drop legitimate
        # domains. A small count reduces the heap capacity to count*4, so any
        # entry that wrongly occupies a slot would evict a genuine domain and
        # shorten the result below the requested count.
        full = _j(api_session.get(f"{FTL_URL}/api/stats/top_domains?count=100", timeout=5),
                  dump="top_domains_full")["domains"]
        full_counts = [d["count"] for d in full]
        assert len(full) > 4, \
            f"test data must expose more than 4 domains to exercise heap eviction, got {len(full)}"
        for n in (1, 2, 3, 4):
            data = _j(api_session.get(f"{FTL_URL}/api/stats/top_domains?count={n}", timeout=5))
            counts = [d["count"] for d in data["domains"]]
            assert len(counts) == min(n, len(full)), \
                f"count={n} returned {len(counts)} domains, expected {min(n, len(full))}"
            assert counts == sorted(counts, reverse=True), \
                f"count={n} not sorted descending: {counts}"
            assert counts == full_counts[:n], \
                f"count={n} is not the top-{n} prefix: {counts} vs {full_counts[:n]}"

    def test_top_domains_exclude_filter_does_not_shorten(self, api_session):
        # Regression for #2946: excludeDomains must be applied before the
        # bounded top-K heap selection, not only at output. Excluded (usually
        # high-count) domains that reach the heap occupy slots and evict
        # genuine domains, so the result ends up shorter than requested. At
        # count=1 the heap capacity is 4, so excluding the four top domains
        # would empty a broken (output-only) filter's result entirely.
        full = _j(api_session.get(f"{FTL_URL}/api/stats/top_domains?count=100", timeout=5),
                  dump="top_domains_exclude_full")["domains"]
        names = [d["domain"] for d in full]
        full_counts = [d["count"] for d in full]
        assert len(names) > 5, \
            f"test data must expose more than 5 domains to exercise the filter, got {len(names)}"

        excluded = names[:4]
        try:
            set_config(api_session, "webserver.api.excludeDomains",
                       [f"^{re.escape(n)}$" for n in excluded])
            data = _j(api_session.get(f"{FTL_URL}/api/stats/top_domains?count=1", timeout=5))
            result = data["domains"]
            assert len(result) == 1, \
                f"excluding the top domains must not empty the result: {result}"
            assert result[0]["domain"] not in excluded, \
                f"an excluded domain leaked into the result: {result}"
            assert result[0]["count"] == full_counts[4], \
                f"expected the first non-excluded count {full_counts[4]}, got {result}"
        finally:
            set_config(api_session, "webserver.api.excludeDomains", [])


# ---------------------------------------------------------------------------
# Stats: top clients
# ---------------------------------------------------------------------------

class TestStatsTopClients:

    def test_top_clients_sorted_descending(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/stats/top_clients", timeout=5), dump="top_clients")
        clients = data["clients"]
        assert len(clients) > 0
        assert clients[0]["ip"] == "127.0.0.1"
        counts = [c["count"] for c in clients]
        assert counts == sorted(counts, reverse=True), \
            f"Not sorted descending: {counts}"
        assert data["total_queries"] == TOTAL

    def test_top_clients_exclude_filter(self, api_session):
        """Clients are excluded by IP address and by name, in the top list and
        in the query log suggestions"""
        url = f"{FTL_URL}/api/stats/top_clients?count="
        unfiltered = _j(api_session.get(f"{url}100", timeout=5))
        full = unfiltered["clients"]
        by_ip = next(c for c in full if not c["name"])
        by_name = next(c for c in full if c["name"])
        expected = [c for c in full
                    if c["ip"] != by_ip["ip"] and c["name"] != by_name["name"]]
        assert expected, f"no client left to show: {full}"

        conf = f"{FTL_URL}/api/config/webserver/api/excludeClients"
        before = _j(api_session.get(conf, timeout=5))["config"]["webserver"]["api"]["excludeClients"]
        try:
            set_config(api_session, "webserver.api.excludeClients",
                       [f"^{re.escape(by_ip['ip'])}$", f"^{re.escape(by_name['name'])}$"])
            data = _j(api_session.get(f"{url}100", timeout=5))
            # Equal counts have no defined order
            assert sorted(c["ip"] for c in data["clients"]) == sorted(c["ip"] for c in expected)
            assert [c["count"] for c in data["clients"]] == [c["count"] for c in expected]
            assert data["total_queries"] == unfiltered["total_queries"]

            data = _j(api_session.get(f"{url}1", timeout=5))
            assert [c["count"] for c in data["clients"]] == [expected[0]["count"]]

            sugg = _j(api_session.get(f"{FTL_URL}/api/queries/suggestions", timeout=5))["suggestions"]
            assert by_ip["ip"] not in sugg["client_ip"]
            assert by_name["ip"] not in sugg["client_ip"]
            assert by_name["name"] not in sugg["client_name"]
        finally:
            set_config(api_session, "webserver.api.excludeClients", before)


# ---------------------------------------------------------------------------
# Stats: upstreams
# ---------------------------------------------------------------------------

class TestStatsUpstreams:

    def test_dns_findings(self, api_session):
        url = f"{FTL_URL}/api/stats/dns/"
        end = int(time.time()) - 1
        bounds = {"from": end - 1800, "until": end}
        report = _j(api_session.get(url + "findings", params={**bounds, "compare": "true"}, timeout=5))
        assert not report["limited"] and not report["hidden"]
        for current, period in ((report, bounds), (report["previous"], {"from": end - 3600, "until": end - 1800})):
            impact = _j(api_session.get(url + "impact", params=period, timeout=5))
            for field in ("from", "until", "count", "slow", "failed", "cached", "optimized", "pending", "p95"):
                assert current[field] == impact[field]
        details = report["findings"]
        assert len(details["timeline"]) <= 12
        assert len(details["recurring"]) <= 3
        assert all(g["count"] >= len(g["examples"]) for g in details["groups"])
        empty = _j(api_session.get(url + "findings?domain=absent.invalid", timeout=5))
        assert not empty["records"] and not empty["findings"]["groups"]
        assert "previous" not in empty and "comparison" not in empty
        waits = _j(api_session.get(url + "waiting?domain=absent.invalid", timeout=5))
        assert not waits["count"] and not waits["findings"]["waiting"]
        for outcome in ("reply=NXDOMAIN", "reply=SERVFAIL", "reply=REFUSED", "dnssec=BOGUS"):
            query = f"findings?{outcome}&upstream=192.0.2.1%2353"
            filtered = _j(api_session.get(url + query + "&compare=false", timeout=5))
            assert "visible" in filtered["findings"] and "previous" not in filtered
            assert api_session.get(url + query + "&compare=true", timeout=5).status_code == 400
        for path in ("findings?compare=2", "findings?from=1&until=50000&compare=true",
                     "findings?reply=REFUSED&dnssec=BOGUS", "findings?reply=NOERROR",
                     "findings?upstream=127.0.0.1", "findings?dnssec=SECURE", "waiting?domain=*",
                     "waiting?client_ip=not-an-ip"):
            assert api_session.get(url + path, timeout=5).status_code == 400, path

    def test_dns_impact(self, api_session):
        url = f"{FTL_URL}/api/stats/dns/impact"
        end = int(time.time()) - 1
        data = _j(api_session.get(url, params={"until": end}, timeout=5))
        assert (data["from"], data["until"]) == (end - 3600, end)
        assert _j(api_session.get(url, timeout=5))["from"] >= end - 3600
        bounds = {"from": end - 3600, "until": end}
        rows = _j(api_session.get(f"{FTL_URL}/api/queries",
                  params={**bounds, "length": 1000}, timeout=5))["queries"]
        assert data["records"] == len(rows) > 0
        eligible = [q for q in rows if q["type"] in ("A", "AAAA", "HTTPS")
                    and q["status"] in ("FORWARDED", "CACHE", "CACHE_STALE")
                    and q["client"]["ip"] not in ("::", "::1", "0.0.0.0")
                    and not q["client"]["ip"].startswith("127.")]
        measured = [q for q in eligible if q["reply"]["time"] > 0
                    and q["reply"]["type"] not in ("UNKNOWN", "NONE")]
        times = sorted(q["reply"]["time"] for q in measured)
        assert data["count"] == len(times)
        assert data["slow"] == sum(t > .1 for t in times)
        assert data["cached"] == sum(q["status"] != "FORWARDED" for q in measured)
        assert data["optimized"] == sum(q["status"] == "CACHE_STALE" for q in measured)
        assert data["failed"] == sum(q["dnssec"] == "BOGUS" or q["reply"]["type"]
                                     in ("REFUSED", "SERVFAIL") for q in eligible)
        assert data["pending"] == sum(q["reply"]["type"] in ("UNKNOWN", "NONE") for q in eligible)
        if times:
            assert data["p95"] == pytest.approx(times[-1 - len(times) // 20] * 1000)
        else:
            assert data["p95"] is None
        assert "validation" not in data
        evidence = _j(api_session.get(url, params={**bounds, "validation": "true"}, timeout=5))
        assert evidence["records"] == data["records"]
        v = evidence["validation"]
        assert not v["related"]
        assert all("client" not in b for b in v["blocked"])
        local = {"GRAVITY", "GRAVITY_CNAME", "REGEX", "REGEX_CNAME", "DENYLIST", "DENYLIST_CNAME"}
        assert sum(b["count"] for b in v["blocked"]) == sum(
            q["status"] in local and q["type"] in ("DS", "DNSKEY") and q["client"]["ip"] != "::"
            for q in rows)
        for code in ("SERVFAIL", "REFUSED", "NXDOMAIN"):
            assert v[code.lower()] == sum(q["reply"]["type"] == code for q in rows)
        checks = [q for q in rows if q["type"] in ("DS", "DNSKEY") and q["client"]["ip"] == "::"]
        assert sum(r["ds"] + r["dnskey"] for r in v["sources"]) == len(checks)
        assert v["names"] == len({q["domain"] for q in checks if q["dnssec"] == "BOGUS"})
        assert "clients" not in data
        grouped = _j(api_session.get(url, params={**bounds, "clients": "true"}, timeout=5))
        for key in ("count", "cached", "slow", "pending", "failed", "blocked"):
            assert sum(c[key] for c in grouped["clients"]) == data[key]
        for field, cached in [("cached_p95", True), ("forwarded_p95", False)]:
            subset = sorted(q["reply"]["time"] for q in measured
                            if (q["status"] != "FORWARDED") == cached)
            if subset:
                assert data[field] == pytest.approx(subset[-1 - len(subset) // 20] * 1000)
            else:
                assert data[field] is None
        client, domain = rows[0]["client"]["ip"], rows[0]["domain"]
        filtered = _j(api_session.get(url, params={**bounds, "client_ip": client,
                      "domain": domain}, timeout=5))
        assert filtered["records"] == sum(q["client"]["ip"] == client
                                          and q["domain"] == domain for q in rows)
        scoped = _j(api_session.get(url, params={**bounds, "domain": domain, "client_ip": client,
                    "validation": "true"}, timeout=5))
        assert scoped["records"] == filtered["records"]
        assert scoped["validation"]["related"]
        for invalid in [{"domain": "*"}, {"domain": "x"*254}, {"client_ip": "not-an-address"},
                        {"clients": "maybe"}, {"validation": "maybe"}]:
            assert api_session.get(url, params=invalid, timeout=5).status_code == 400
        for start in [end, end + 1, end - 86401, "1.5", "bad"]:
            assert api_session.get(url, params={"from": start, "until": end},
                                   timeout=5).status_code == 400

    def test_dns_connectivity(self, api_session):
        url = f"{FTL_URL}/api/stats/dns"
        data = _j(api_session.get(url, timeout=5))
        assert all({"name", "running", "wifi"} <= link.keys() for link in data["links"])
        assert all(u["upstream_servfail"] <= u["bogus"] for u in data["upstreams"])
        for u in data["upstreams"]:
            assert 0 <= u["paired"] <= u["replies"]
            assert 0 <= u["first_ms"] <= u["result_ms"] <= u["total_ms"]
            assert 0 <= u["secure_fallbacks"] <= u["replies"]
        assert all(u["abandoned"] + u["bogus"] <= u["replies"] for u in data["upstreams"])
        for pool in data["encryption"]:
            events = pool["failure_seconds"]
            assert len(events) <= 32
            assert sum(e["setup"] for e in events) <= pool["setup_failed"]
            assert sum(e["exchanges"] for e in events) <= pool["failed"]
        assert api_session.get(url + "/impact?incidents=x", timeout=5).status_code == 400
        sample = _j(api_session.get(url + "/impact?incidents=true&domain=absent.invalid",
                                    timeout=5))
        assert sample["incidents"] == []
        assert "clients" not in sample

    def test_dns_statistics(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/stats/dns", timeout=5))
        assert data["uptime"] > 0
        attempts = data["attempts"]
        assert attempts["capacity"] > 0 and attempts["dropped"] >= 0
        assert sum(r["sent"] for r in attempts["servers"]) <= attempts["capacity"]
        for r in attempts["servers"]:
            assert r["sent"] == r["replies"] + r["pending"] + r["unobserved"] + r["failed"]
            assert r["earlier"] <= r["compared"] <= r["selected"] <= r["replies"]
            assert r["timeouts"] <= r["failed"]
            assert r["max_ms"] <= r["total_ms"]
        assert 0 <= data["recent"]["optimized"] <= data["recent"]["cached"]
        assert data["recent"]["forwarded"] > 0
        history = data["insights"]
        assert history["configured"] is True
        assert history["enabled"] and not history["partial"]
        assert 0 < history["hours"] <= 24
        assert history["upstreams"]
        for row in history["upstreams"]:
            assert sum(h["replies"] for h in row["history"]) == row["replies"] == sum(row["latency"])
            assert sum(row["ttl"]) <= row["replies"]
            assert row["refresh_changed"] <= row["refresh_compared"] <= row["refresh_replies"]
            assert all(0 <= data["now"] - h["timestamp"] <= 86400 for h in row["history"])
        # The live counters may have seen negative replies only since the last restart
        assert sum(sum(row["ttl"]) for row in history["upstreams"]) > 0
        for pool in history["encryption"]:
            assert pool["queries_reused"] <= pool["queries_total"]
            assert pool["timeouts"] <= pool["failed"]
        assert data["resolver"]["optimizer"] == 3600
        assert data["resolver"]["cache_size"] > 0
        assert data["upstreams"]
        for row in data["upstreams"]:
            assert len(row["latency"]) == len(data["latency_limits"]) + 1
            assert len(row["ttl"]) == len(data["ttl_limits"]) + 1
            assert sum(row["latency"]) == row["replies"]
            assert sum(row["ttl"]) <= row["replies"]
            outcomes = ("positive", "zero", "expired", "nxdomain", "errors", "bogus")
            assert sum(row["refresh_" + k] for k in outcomes) <= row["refresh_replies"] <= row["replies"]
            assert row["refresh_changed"] <= row["refresh_compared"] <= row["refresh_replies"]
            assert row["refresh_short"] <= row["refresh_positive"]
            assert row["refresh_slow"] <= row["slow"]
            assert row["refresh_ms"] <= row["total_ms"]
            assert row["slow"] == sum(row["latency"][data["latency_limits"].index(100) + 1:])
            assert sum(h["replies"] for h in row["history"]) == row["replies"]
            assert 0 <= row["last_success"] <= row["last_at"] <= data["now"]
        assert any(row["last_at"] % 1 for row in data["upstreams"])

    def test_upstreams(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/stats/upstreams", timeout=5), dump="upstreams")
        upstreams = data["upstreams"]
        assert len(upstreams) == 4, json.dumps(upstreams, indent=2)
        assert data["total_queries"] == TOTAL
        assert data["forwarded_queries"] == FORWARDED

        blocklist = next(u for u in upstreams if u["ip"] == "blocklist")
        assert blocklist["count"] == 55
        assert blocklist["port"] == -1

        cache = next(u for u in upstreams if u["ip"] == "cache")
        assert cache["count"] == 56
        assert cache["port"] == -1


# ---------------------------------------------------------------------------
# Stats: query types
# ---------------------------------------------------------------------------

class TestStatsQueryTypes:

    def test_query_types(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/stats/query_types", timeout=5), dump="query_types")
        assert data["types"] == {
            "A": 79, "AAAA": 21, "ANY": 3, "SRV": 1, "SOA": 0,
            "PTR": 8, "TXT": 12, "NAPTR": 1, "MX": 1, "DS": 7,
            "RRSIG": 0, "DNSKEY": DNSKEY, "NS": 0, "SVCB": 13, "HTTPS": 3,
            "OTHER": 1,
        }, json.dumps(data, indent=2)


# ---------------------------------------------------------------------------
# Stats: recent blocked
# ---------------------------------------------------------------------------

class TestStatsRecentBlocked:

    def test_recent_blocked(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/stats/recent_blocked", timeout=5))
        assert "foo.resolver.arpa" in data["blocked"], json.dumps(data, indent=2)

    @pytest.mark.parametrize("path, key", [("top_domains", "domains"), ("top_clients", "clients"),
                                           ("recent_blocked", "blocked")])
    def test_zero_count(self, api_session, path, key):
        """`count=0` returns no entries."""
        data = _j(api_session.get(f"{FTL_URL}/api/stats/{path}?count=0", timeout=5))
        assert data[key] == [], json.dumps(data, indent=2)

    def test_suggestions_count(self, api_session):
        """Clients without a name do not take the place of a named one."""
        url = f"{FTL_URL}/api/queries/suggestions"
        data = _j(api_session.get(f"{url}?count=0", timeout=5))["suggestions"]
        assert data["domain"] == data["client_ip"] == data["client_name"] == []
        clients = _j(api_session.get(f"{FTL_URL}/api/stats/top_clients?count=100", timeout=5))["clients"]
        names = {c["name"] for c in clients if c["name"]}
        data = _j(api_session.get(f"{url}?count=1", timeout=5))["suggestions"]
        assert len(data["client_ip"]) == 1
        assert len(data["client_name"]) == min(1, len(names))


# ---------------------------------------------------------------------------
# Stats: database endpoints (require from/until parameters)
# ---------------------------------------------------------------------------

class TestStatsDatabase:

    def test_database_endpoints_require_time_range(self, api_session):
        """Database stats endpoints return 400 without from/until."""
        for endpoint in ("query_types", "summary", "top_clients",
                         "top_domains", "upstreams"):
            data = _j(api_session.get(
                f"{FTL_URL}/api/stats/database/{endpoint}", timeout=5))
            assert data["error"]["key"] == "bad_request", \
                f"/api/stats/database/{endpoint}: {json.dumps(data, indent=2)}"
            assert "from" in data["error"]["message"]
            assert "until" in data["error"]["message"]

    @pytest.mark.parametrize("endpoint", (
        "history/database", "history/database/clients", "stats/database/query_types",
        "stats/database/summary", "stats/database/top_clients",
        "stats/database/top_domains", "stats/database/upstreams"))
    @pytest.mark.parametrize("since, until, status", (
        ("0", "9999999999", 200), ("0.5", "9999999999.5", 200),
        ("2026-01-01", "2026-12-31", 400), ("0", "", 400)))
    def test_database_range_values(self, api_session, endpoint, since, until, status):
        """Any decimal timestamp is a bound, zero included, a date is not"""
        r = api_session.get(f"{FTL_URL}/api/{endpoint}",
                            params={"from": since, "until": until}, timeout=5)
        assert r.status_code == status, r.text

    def test_database_summary_with_range(self, api_session):
        data = _j(api_session.get(
            f"{FTL_URL}/api/stats/database/summary?from=1&until=9999999999",
            timeout=5))
        for key in ("sum_queries", "sum_blocked", "percent_blocked",
                     "total_clients"):
            assert key in data, f"Missing key '{key}' in database summary"

    def test_database_top_domains_with_range(self, api_session):
        data, summary = self._with_summary(api_session, "top_domains")
        assert "domains" in data
        assert isinstance(data["domains"], list)
        assert data["total_queries"] == summary["sum_queries"]
        assert data["blocked_queries"] == summary["sum_blocked"]

    def test_database_top_clients_with_range(self, api_session):
        data, summary = self._with_summary(api_session, "top_clients")
        assert "clients" in data
        assert isinstance(data["clients"], list)
        assert data["total_queries"] == summary["sum_queries"]
        assert data["blocked_queries"] == summary["sum_blocked"]

    def test_database_upstreams_with_range(self, api_session):
        data, summary = self._with_summary(api_session, "upstreams")
        assert "upstreams" in data
        assert isinstance(data["upstreams"], list)
        # Same status sets as the in-memory endpoint: every stored query is
        # counted once at most, blocked ones under "blocklist"
        assert data["total_queries"] == summary["sum_queries"]
        pseudo = {u["ip"]: u for u in data["upstreams"] if u["port"] == -1}
        assert set(pseudo) == {"cache", "blocklist"}, json.dumps(data, indent=2)
        assert pseudo["blocklist"]["count"] == summary["sum_blocked"]
        real = [u for u in data["upstreams"] if u["port"] != -1]
        assert sum(u["count"] for u in real) == data["forwarded_queries"]
        assert sum(u["count"] for u in data["upstreams"]) <= data["total_queries"]
        for u in real:
            assert not u["ip"].isdigit(), json.dumps(u, indent=2)

    @staticmethod
    def _with_summary(api_session, endpoint, *reads):
        # FTL stores queries in the background, so retry until the summary is
        # the same before and after the request and the extra reads
        def get(name):
            return _j(api_session.get(
                f"{FTL_URL}/api/stats/database/{name}?from=1&until=9999999999",
                timeout=5))
        for _ in range(5):
            before = get("summary")
            data = get(endpoint)
            results = [read() for read in reads]
            summary = get("summary")
            if before == summary:
                return (data, summary, *results)
            time.sleep(1)
        pytest.fail(f"Database kept changing while reading {endpoint}")

    @staticmethod
    def _stored_non_queries():
        # A non-query (a DNS opcode other than QUERY, like the zone updates of
        # test_suite.bats) is stored with type 0, which has no query type
        import sqlite3
        db = sqlite3.connect("file:/etc/pihole/pihole-FTL.db?mode=ro", uri=True)
        try:
            return db.execute("SELECT COUNT(*) FROM query_storage "
                              "WHERE type = 0").fetchone()[0]
        finally:
            db.close()

    def test_database_query_types_with_range(self, api_session):
        data, summary, non_queries = self._with_summary(
            api_session, "query_types", self._stored_non_queries)
        assert "types" in data
        assert isinstance(data["types"], dict)
        # Every stored query has exactly one type, OTHER included. The
        # summary also counts the non-queries
        assert set(data["types"]) == {
            "A", "AAAA", "ANY", "SRV", "SOA", "PTR", "TXT", "NAPTR", "MX",
            "DS", "RRSIG", "DNSKEY", "NS", "SVCB", "HTTPS", "OTHER"}
        assert sum(data["types"].values()) == \
            summary["sum_queries"] - non_queries, json.dumps(data, indent=2)


# ---------------------------------------------------------------------------
# DHCP leases
# ---------------------------------------------------------------------------

class TestDHCPLeases:

    def test_no_leases(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/dhcp/leases", timeout=5))
        assert data["leases"] == []


# ---------------------------------------------------------------------------
# Endpoints listing
# ---------------------------------------------------------------------------

class TestEndpoints:

    def test_endpoints_has_all_methods(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/endpoints", timeout=5))
        eps = data["endpoints"]
        for method in ("get", "post", "put", "patch", "delete"):
            assert method in eps, f"Missing method '{method}':\n{json.dumps(eps.keys(), indent=2)}"
        # GET should have the most endpoints
        assert len(eps["get"]) > 20


# ---------------------------------------------------------------------------
# Wrong method on an existing endpoint
# ---------------------------------------------------------------------------

class TestMethodNotAllowed:

    @staticmethod
    def _allow(response):
        return sorted(m.strip() for m in response.headers["Allow"].split(","))

    def test_wrong_method_returns_405_with_allow(self, api_session):
        """DELETE on a GET-only endpoint is a 405 naming the methods that work."""
        r = api_session.delete(f"{FTL_URL}/api/stats/summary", timeout=5)
        assert r.status_code == 405, \
            f"Expected 405, got {r.status_code} {r.text}"

        assert r.headers.get("Allow") is not None, \
            f"No Allow header, got {dict(r.headers)}"
        assert self._allow(r) == ["GET", "OPTIONS"]

        assert _j(r)["error"]["key"] == "method_not_allowed"

    def test_allow_lists_every_accepted_method(self, api_session):
        """An endpoint reached by several methods names all of them."""
        r = api_session.patch(f"{FTL_URL}/api/dns/blocking", json={}, timeout=5)
        assert r.status_code == 405, \
            f"Expected 405, got {r.status_code} {r.text}"
        assert self._allow(r) == ["GET", "OPTIONS", "POST"]

    def test_allow_names_the_methods_of_every_row_of_the_uri(self, api_session):
        """Rows sharing a URI are not told apart, Allow is the union of them.

        The table describes the documented shapes of a URI, the handlers
        accept more than that, e.g., PATCH /api/config/<element>.
        """
        union = ["DELETE", "GET", "OPTIONS", "POST", "PUT"]
        for uri in ("/api/domains", "/api/domains/deny/exact"):
            r = api_session.patch(f"{FTL_URL}{uri}", json={}, timeout=5)
            assert r.status_code == 405, \
                f"Expected 405, got {r.status_code} {r.text}"
            assert self._allow(r) == union, f"{uri}: {self._allow(r)}"

    def test_trailing_slash_does_not_change_the_answer(self, api_session):
        """/api/domains/deny/ is the same resource as /api/domains/deny."""
        plain = api_session.patch(f"{FTL_URL}/api/domains/deny", json={}, timeout=5)
        slash = api_session.patch(f"{FTL_URL}/api/domains/deny/", json={}, timeout=5)
        assert plain.status_code == 405, \
            f"Expected 405, got {plain.status_code} {plain.text}"
        assert slash.status_code == 405, \
            f"Expected 405, got {slash.status_code} {slash.text}"
        assert self._allow(slash) == self._allow(plain), \
            f"{self._allow(slash)} != {self._allow(plain)}"

    def test_uri_with_slashes_in_its_last_part(self, api_session):
        """A config element, a list address and the docs carry further slashes."""
        r = api_session.post(f"{FTL_URL}/api/config/dns/cache/size", json={}, timeout=5)
        assert r.status_code == 405, \
            f"Expected 405, got {r.status_code} {r.text}"
        assert self._allow(r) == ["DELETE", "GET", "OPTIONS", "PATCH", "PUT"]

        address = quote("https://pytest.example.com/list.txt", safe="")
        r = api_session.options(f"{FTL_URL}/api/lists/{address}", timeout=5)
        assert r.status_code == 204, \
            f"Expected 204, got {r.status_code} {r.text}"
        assert self._allow(r) == ["DELETE", "GET", "OPTIONS", "POST", "PUT"]

        r = api_session.post(f"{FTL_URL}/api/docs/index.html", json={}, timeout=5)
        assert r.status_code == 405, \
            f"Expected 405, got {r.status_code} {r.text}"
        assert self._allow(r) == ["GET", "OPTIONS"]

    def test_handler_asking_for_404_still_gets_one(self, api_session):
        """api_docs() returns 0 for a file it does not have, which is a 404.

        It must not be mistaken for "no method matched" and answered 405 with
        an Allow header naming the very method that was used.
        """
        r = api_session.get(f"{FTL_URL}/api/docs/_pytest_no_such_file.html",
                            timeout=5)
        assert r.status_code == 404, \
            f"Expected 404, got {r.status_code} {r.text}"

    def test_unknown_uri_is_still_404(self, api_session):
        """A URI that does not exist keeps its 404, no Allow header."""
        r = api_session.delete(f"{FTL_URL}/api/_pytest_no_such_endpoint", timeout=5)
        assert r.status_code == 404, \
            f"Expected 404, got {r.status_code} {r.text}"
        assert "Allow" not in r.headers


# ---------------------------------------------------------------------------
# Embedded API documentation
# ---------------------------------------------------------------------------

class TestDocs:

    def test_files_referenced_by_index_are_served(self, api_session):
        """Every file index.html loads is embedded, scripts as JavaScript.

        Browsers refuse to run a module script served with any other type.
        """
        r = api_session.get(f"{FTL_URL}/api/docs/", timeout=5)
        assert r.status_code == 200, \
            f"Expected 200, got {r.status_code} {r.text}"
        # RapiDoc is an ES module, a classic script fails on its export
        assert '<script type="module" src="external/rapidoc-min.js">' in r.text, \
            f"Unexpected index.html:\n{r.text}"
        refs = re.findall(r'(?:src|href|spec-url)\s*=\s*"([^"]+)"', r.text)
        assert "specs/main.yaml" in refs, f"Unexpected index.html:\n{r.text}"
        for ref in refs:
            f = api_session.get(f"{FTL_URL}/api/docs/{ref}", timeout=5)
            assert f.status_code == 200, \
                f"{ref}: expected 200, got {f.status_code}"
            if ref.endswith(".js"):
                mime = f.headers["Content-Type"].split(";")[0].strip()
                assert mime in ("application/javascript", "text/javascript"), \
                    f"{ref}: unexpected Content-Type {f.headers['Content-Type']}"


# ---------------------------------------------------------------------------
# Info endpoints
# ---------------------------------------------------------------------------

class TestInfo:

    def test_info_ftl(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/info/ftl", timeout=5), dump="info_ftl")
        ftl = data["ftl"]
        db = ftl["database"]
        assert db["gravity"] == 8, json.dumps(db, indent=2)
        assert db["groups"] == 5
        assert db["lists"] == 2
        assert db["clients"] == 5
        assert db["domains"]["allowed"] == {"total": 3, "enabled": 3}
        assert db["domains"]["denied"] == {"total": 2, "enabled": 2}
        assert db["regex"]["allowed"] == {"total": 2, "enabled": 2}
        assert db["regex"]["denied"] == {"total": 11, "enabled": 11}
        assert ftl["privacy_level"] == 0
        assert ftl["clients"]["total"] == 12
        assert ftl["clients"]["active"] == 11

    def test_info_login(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/info/login", timeout=5))
        assert data["dns"] is True
        assert data["https_port"] == 443

    def test_info_version(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/info/version", timeout=5))
        v = data["version"]
        assert "ftl" in v
        assert "local" in v["ftl"]
        assert v["ftl"]["local"]["version"].startswith("v")
        assert "hash" in v["ftl"]["local"]

    def test_info_version_unknown(self, api_session):
        """What the update check could not find out is null, not a version"""
        with open("/etc/pihole/versions", "r+") as f:
            original = f.read()
            try:
                f.seek(0)
                f.truncate()
                f.write(re.sub(r"(?m)^(GITHUB_.*|CORE_HASH)=.*$", r"\1=null", original))
                f.flush()
                v = _j(api_session.get(f"{FTL_URL}/api/info/version", timeout=5))["version"]
            finally:
                f.seek(0)
                f.truncate()
                f.write(original)
        for component in ("core", "web", "ftl"):
            assert v[component]["remote"] == {"version": None, "hash": None}
        assert v["core"]["local"]["hash"] is None
        assert v["web"]["local"]["hash"] == "f69f7e88"

    def test_info_messages(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/info/messages", timeout=5))
        assert "messages" in data
        assert isinstance(data["messages"], list)

    def test_info_messages_count(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/info/messages/count", timeout=5))
        assert "count" in data
        assert isinstance(data["count"], int)

    def test_info_client(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/info/client", timeout=5))
        assert data["remote_addr"] == "127.0.0.1"
        assert data["http_version"] == "1.1"
        assert data["method"] == "GET"

    def test_info_database(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/info/database", timeout=5))
        assert data["type"] == "Regular file"
        assert data["mode"] == "rw-r-----"
        assert data["owner"]["user"]["name"] == "pihole"
        assert data["owner"]["group"]["name"] == "pihole"
        assert data["queries"] > 0
        assert data["sqlite_version"].startswith("3.")

    def test_info_system(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/info/system", timeout=5))
        s = data["system"]
        assert "uptime" in s
        assert s["memory"]["ram"]["total"] > 0
        # All CPUs present, not only those in FTL's affinity mask
        with open("/sys/devices/system/cpu/present") as f:
            ranges = [r.split("-") for r in f.read().strip().split(",")]
        assert s["cpu"]["nprocs"] == sum(int(r[-1]) - int(r[0]) + 1 for r in ranges)
        assert "ftl" in s
        assert "%mem" in s["ftl"]
        assert "%cpu" in s["ftl"]


# ---------------------------------------------------------------------------
# Auth (read-only)
# ---------------------------------------------------------------------------

class TestAuthReadOnly:

    def test_totp_suggestion(self, api_session):
        """GET /api/auth/totp returns TOTP credential suggestions."""
        data = _j(api_session.get(f"{FTL_URL}/api/auth/totp", timeout=5))
        totp = data["totp"]
        assert isinstance(totp["secret"], str)
        assert len(totp["secret"]) > 0
        assert totp["digits"] == 6
        assert totp["period"] == 30
        assert "algorithm" in totp
        assert isinstance(totp["codes"], list)


# ---------------------------------------------------------------------------
# Network
# ---------------------------------------------------------------------------

class TestNetwork:

    def test_network_devices(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/network/devices", timeout=5))
        devices = data["devices"]
        hwaddrs = [d["hwaddr"] for d in devices]
        assert "aa:bb:cc:dd:ee:ff" in hwaddrs, json.dumps(hwaddrs, indent=2)
        ips = [ip["ip"] for d in devices for ip in d["ips"]]
        assert "127.0.0.1" in ips, json.dumps(devices, indent=2)

    def test_network_interfaces(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/network/interfaces", timeout=5))
        ifaces = data["interfaces"]
        names = [i["name"] for i in ifaces]
        assert "lo" in names, json.dumps(names, indent=2)


# ---------------------------------------------------------------------------
# Logs
# ---------------------------------------------------------------------------

class TestLogs:

    def test_dnsmasq_log(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/logs/dnsmasq", timeout=5))
        assert len(data["log"]) > 0
        entry = data["log"][0]
        assert "timestamp" in entry
        assert "message" in entry

    def test_ftl_log(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/logs/ftl", timeout=5))
        assert len(data["log"]) > 0
        entry = data["log"][0]
        assert "timestamp" in entry
        assert "message" in entry
        assert "prio" in entry

    def test_webserver_log(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/logs/webserver", timeout=5))
        assert len(data["log"]) > 0

    def test_dnsmasq_log_wraps(self, api_session):
        """Once the log has wrapped, it returns its last 512 messages in order
        and nextID picks up exactly where an earlier reply ended."""
        import socket
        import struct

        # dnsmasq logs pi.hole queries but FTL does not count them, so they
        # fill the log without changing what other tests expect
        query = struct.pack('!HHHHHH', 0x4242, 0x0100, 1, 0, 0, 0) + \
            b'\x02pi\x04hole\x00' + struct.pack('!HH', 1, 1)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(2.0)
        try:
            for _ in range(600):
                sock.sendto(query, ('127.0.0.1', 53))
                sock.recvfrom(512)
        finally:
            sock.close()

        url = f"{FTL_URL}/api/logs/dnsmasq"
        data = _j(api_session.get(url, timeout=5))
        log, next_id = data["log"], data["nextID"]
        assert len(log) == 512, len(log)
        stamps = [entry["timestamp"] for entry in log]
        assert stamps == sorted(stamps)

        # Lines logged in between can only add to the end of these replies
        tail = _j(api_session.get(f"{url}?nextID={next_id - 10}", timeout=5))["log"]
        assert tail[:10] == log[-10:], json.dumps(tail[:10], indent=2)
        oldest = _j(api_session.get(f"{url}?nextID=0", timeout=5))["log"]
        assert len(oldest) == 512, len(oldest)
        # An ID from before an internal restart
        ahead = _j(api_session.get(f"{url}?nextID={next_id + 10000}", timeout=5))["log"]
        assert len(ahead) == 512, len(ahead)
        newer = _j(api_session.get(f"{url}?nextID={next_id}", timeout=5))["log"]
        assert all(entry["timestamp"] >= stamps[-1] for entry in newer)


# ---------------------------------------------------------------------------
# PADD
# ---------------------------------------------------------------------------

class TestPADD:

    def test_padd(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/padd", timeout=5), dump="padd")
        assert data["blocking"] == "enabled"
        assert data["gravity_size"] == 8
        assert data["active_clients"] == 11
        assert data["top_domain"] == TOP_DOMAIN
        assert data["top_blocked"] == "denied.ftl"
        assert data["top_client"] == "127.0.0.1"
        q = data["queries"]
        assert q["total"] == TOTAL, json.dumps(data, indent=2)
        assert q["blocked"] == 55
        cache = data["cache"]
        assert cache["size"] == 10000


# ---------------------------------------------------------------------------
# Clients
# ---------------------------------------------------------------------------

class TestClients:

    def test_all_clients(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/clients", timeout=5))
        clients = data["clients"]
        assert len(clients) == 5, \
            f"Expected 5 clients:\n{json.dumps(clients, indent=2)}"
        names = [c["client"] for c in clients]
        assert "127.0.0.1" in names
        assert "127.0.0.2" in names
        assert "aa:bb:cc:dd:ee:ff" in names
        assert ":enp0s123" in names

    def test_single_client_lookup(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/clients/127.0.0.1", timeout=5))
        clients = data["clients"]
        assert len(clients) == 1, json.dumps(clients, indent=2)
        c = clients[0]
        assert c["client"] == "127.0.0.1"
        assert c["groups"] == [0]

    def test_client_suggestions(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/clients/_suggestions", timeout=5))
        assert "clients" in data
        assert isinstance(data["clients"], list)


# ---------------------------------------------------------------------------
# Config (GET)
# ---------------------------------------------------------------------------

class TestConfigGet:

    def test_full_config(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/config", timeout=5))
        config = data["config"]
        assert "dns" in config
        assert "webserver" in config
        assert "misc" in config
        assert "debug" in config
        assert "database" in config
        assert config["dns"]["CNAMEdeepInspect"] is True
        assert config["dns"]["EDNS0ECS"] is True

    def test_config_element(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/config/dns/upstreams", timeout=5))
        config = data["config"]
        upstreams = config["dns"]["upstreams"]
        assert isinstance(upstreams, list)
        assert len(upstreams) > 0


# ---------------------------------------------------------------------------
# Network (additional)
# ---------------------------------------------------------------------------

class TestNetworkAdditional:

    def test_network_gateway(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/network/gateway", timeout=5))
        assert "gateway" in data
        assert isinstance(data["gateway"], list)

    def test_default_gateway_of_main_table(self):
        """A VPN's default route in a table of its own comes first in the
        kernel's list, but only counts if the main table has none"""
        r = subprocess.run(["unshare", "-Urn", "sh", "-ec", """
            for dev in eth9 wg9; do ip link add $dev type dummy; ip link set $dev up; done
            ip route add default dev wg9 table 52
            ip route add default dev eth9
            echo ready
            ./pihole-FTL --default-gateway
            ip route del default dev eth9
            ./pihole-FTL --default-gateway"""], capture_output=True, text=True, timeout=30)
        if "ready" not in r.stdout:
            pytest.skip("no permission to create a network namespace")
        assert r.stdout.split() == ["ready", "eth9", "wg9"], r.stderr

    def test_network_routes(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/network/routes", timeout=5))
        assert "routes" in data
        assert isinstance(data["routes"], list)


# ---------------------------------------------------------------------------
# Info (additional)
# ---------------------------------------------------------------------------

class TestInfoAdditional:

    def test_info_host(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/info/host", timeout=5))
        host = data["host"]
        uname = host["uname"]
        assert "sysname" in uname
        assert "nodename" in uname
        assert "release" in uname
        assert "machine" in uname

    def test_info_sensors(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/info/sensors", timeout=5))
        sensors = data["sensors"]
        assert "list" in sensors
        assert isinstance(sensors["list"], list)
        assert "unit" in sensors
        # PADD gets the same CPU sensor without the list
        padd = _j(api_session.get(f"{FTL_URL}/api/padd", timeout=5))["sensors"]
        assert "list" not in padd
        assert (padd["cpu_temp"] is None) == (sensors["cpu_temp"] is None)

    def test_info_metrics(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/info/metrics", timeout=5))
        m = data["metrics"]
        dns = m["dns"]
        assert dns["cache"]["size"] > 0
        assert "replies" in dns
        assert dns["replies"]["sum"] > 0
        assert "dhcp" in m


# ---------------------------------------------------------------------------
# Queries (additional)
# ---------------------------------------------------------------------------

class TestQueriesAdditional:

    def test_queries_default(self, api_session):
        """Default query (no filters) returns up to 100 results."""
        data = _j(api_session.get(f"{FTL_URL}/api/queries", timeout=5))
        assert "queries" in data
        queries = data["queries"]
        assert isinstance(queries, list)
        assert len(queries) > 0
        assert data["recordsTotal"] == TOTAL
        # Check structure of a query entry
        q = queries[0]
        assert "id" in q
        assert "time" in q
        assert "type" in q
        assert "domain" in q
        assert "status" in q
        assert "client" in q
        assert "ip" in q["client"]
        assert "reply" in q
        assert "type" in q["reply"]

    def test_queries_with_length(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/queries?length=5", timeout=5))
        assert len(data["queries"]) == 5

    def test_queries_length_is_capped(self, api_session):
        """Regression: an unbounded 'length' must not build the whole history.

        /api/queries caps the number of rows materialized at
        API_QUERIES_MAX_ROWS (10000) regardless of the requested length,
        including the documented length<=0 ("all") case. The fixed test
        database holds far fewer rows than the cap, so this exercises the
        clamp's contract - a huge or negative length is accepted, saturated,
        and never rejected or overflowed - rather than the 10000-row boundary
        itself.
        """
        CAP = 10000
        # A huge length must be accepted (not rejected) and stay bounded
        huge = _j(api_session.get(f"{FTL_URL}/api/queries?length=999999999", timeout=10))
        assert len(huge["queries"]) <= CAP
        # length=-1 is the documented "all"; it must still return everything
        all_rows = _j(api_session.get(f"{FTL_URL}/api/queries?length=-1", timeout=10))
        assert len(all_rows["queries"]) <= CAP
        # An oversized length saturates to the same bounded result as "all" ...
        assert len(huge["queries"]) == len(all_rows["queries"])
        # ... which, below the cap, is the full unfiltered history
        assert len(all_rows["queries"]) == all_rows["recordsTotal"]

    def test_queries_filter_by_type(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/queries?type=AAAA", timeout=5))
        for q in data["queries"]:
            assert q["type"] == "AAAA", \
                f"Expected type AAAA, got {q['type']}"

    def test_queries_filter_by_status(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/queries?status=GRAVITY", timeout=5))
        assert data["recordsFiltered"] > 0
        for q in data["queries"]:
            assert q["status"] == "GRAVITY"

    @pytest.mark.parametrize("domain", ("gravity.ftl", "GrAvItY.FtL.", "GRAVITY.FTL"))
    def test_queries_filter_by_domain(self, api_session, domain):
        data = _j(api_session.get(f"{FTL_URL}/api/queries", params={"domain": domain}, timeout=5))
        assert data["recordsFiltered"] > 0
        for q in data["queries"]:
            assert q["domain"] == "gravity.ftl"

    def test_queries_filter_by_client_ip(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/queries?client_ip=127.0.0.1", timeout=5))
        assert data["recordsFiltered"] > 0
        for q in data["queries"]:
            assert q["client"]["ip"] == "127.0.0.1"

    def test_queries_filter_by_upstream_blocklist(self, api_session):
        """upstream=blocklist is a pseudo-upstream that matches all blocked queries."""
        data = _j(api_session.get(f"{FTL_URL}/api/queries?upstream=blocklist", timeout=5))
        assert data["recordsFiltered"] > 0
        blocked_statuses = {"GRAVITY", "REGEX", "DENYLIST", "SPECIAL_DOMAIN",
                            "GRAVITY_CNAME", "REGEX_CNAME", "DENYLIST_CNAME",
                            "EXTERNAL_BLOCKED_IP", "EXTERNAL_BLOCKED_NULL",
                            "EXTERNAL_BLOCKED_NXRA", "EXTERNAL_BLOCKED_EDE15",
                            "DBBUSY"}
        for q in data["queries"]:
            assert q["status"] in blocked_statuses, \
                f"Expected blocked status, got {q['status']}"

    def test_queries_filter_by_upstream_address(self, api_session):
        """Filtering by an actual upstream address."""
        data = _j(api_session.get(
            f"{FTL_URL}/api/queries?upstream=127.0.0.1%235555", timeout=5))
        assert data["recordsFiltered"] > 0
        for q in data["queries"]:
            assert q["upstream"] == "127.0.0.1#5555"

    def test_queries_cursor_pagination(self, api_session):
        """Cursor + start offset returns non-overlapping pages."""
        page1 = _j(api_session.get(f"{FTL_URL}/api/queries?length=5", timeout=5))
        assert len(page1["queries"]) == 5
        cursor = page1["cursor"]
        assert isinstance(cursor, int)

        # Page 2: same cursor, offset by start=5
        page2 = _j(api_session.get(
            f"{FTL_URL}/api/queries?length=5&cursor={cursor}&start=5", timeout=5))
        assert len(page2["queries"]) == 5

        ids1 = {q["id"] for q in page1["queries"]}
        ids2 = {q["id"] for q in page2["queries"]}
        assert ids1.isdisjoint(ids2), \
            f"Pages overlap: {ids1 & ids2}"

    def test_queries_suggestions(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/queries/suggestions", timeout=5))
        s = data["suggestions"]
        assert "domain" in s
        assert "client_ip" in s
        assert "type" in s
        assert "status" in s
        assert "reply" in s
        assert isinstance(s["domain"], list)
        assert len(s["domain"]) > 0
        assert "127.0.0.1" in s["client_ip"]
        assert "A" in s["type"]
        assert "AAAA" in s["type"]


@pytest.fixture(scope="class")
def no_excluded_clients(api_session):
    """The test config excludes a client, which makes every query log request
    count its matches. Without it, a sorted request without a filter takes
    the number of queries from shared memory"""
    url = f"{FTL_URL}/api/config/webserver/api/excludeClients"
    excluded = _j(api_session.get(url, timeout=5))["config"]["webserver"]["api"]["excludeClients"]
    set_config(api_session, "webserver.api.excludeClients", [])
    yield
    set_config(api_session, "webserver.api.excludeClients", excluded)


@pytest.mark.usefixtures("no_excluded_clients")
class TestQueriesSorted:

    @pytest.mark.parametrize("filters", ["", "&client_ip=127.0.0.1"])
    @pytest.mark.parametrize("column", ["status", "type", "reply"])
    def test_queries_sorted_pages(self, api_session, column, filters):
        """Sorted by a column with many equal keys, equal keys come in ID order
        in the direction of the sort, and pages hold every query once. A page
        in the back half of the result is read from the other end if it ends
        more than 10000 rows in, as one of 10000 rows does from any start but 0"""
        key = (lambda q: q["reply"]["type"]) if column == "reply" else (lambda q: q[column])
        order = {}
        for direction in ("asc", "desc"):
            sort = _sort(column, direction) + filters
            whole = _j(api_session.get(f"{FTL_URL}/api/queries?length=10000{sort}", timeout=5))
            rows, total = whole["queries"], whole["recordsTotal"]
            ids, n = [q["id"] for q in rows], len(rows)
            assert whole["recordsFiltered"] == n
            assert n < total if filters else n == total
            # Equal keys are next to each other, in ID order in the direction
            # of the sort
            runs = [(k, [q["id"] for q in g]) for k, g in itertools.groupby(rows, key)]
            assert len({k for k, _ in runs}) == len(runs) < n
            for _, run in runs:
                assert run == sorted(run, reverse=direction == "desc")

            # Pages of 7 rows from the front, and the rest from a few starts
            # in one page of 10000 rows, which is read from the other end
            url = f"{FTL_URL}/api/queries?cursor={whole['cursor']}{sort}"
            pages = [_j(api_session.get(f"{url}&start={start}&length=7", timeout=5))
                     for start in range(0, n + 7, 7)]
            assert [q["id"] for p in pages for q in p["queries"]] == ids
            for start in (1, 7, n // 2, n - 1, n):
                pages.append(_j(api_session.get(f"{url}&start={start}&length=10000", timeout=5)))
                assert [q["id"] for q in pages[-1]["queries"]] == ids[start:], start
            if filters:
                assert {p["recordsFiltered"] for p in pages} == {n}
            order[direction] = ids
        # The order is total, one direction is the other one backwards
        assert order["asc"] == order["desc"][::-1]

    def test_queries_count_up_to_cursor(self, api_session):
        """Without a filter, recordsFiltered ends at the cursor as well"""
        whole = _j(api_session.get(f"{FTL_URL}/api/queries?length=11", timeout=5))
        for sort in ("", _sort("time", "asc"), _sort("domain", "asc")):
            page = _j(api_session.get(f"{FTL_URL}/api/queries?length=1{sort}"
                                      f"&cursor={whole['queries'][10]['id']}", timeout=5))
            assert page["recordsFiltered"] == whole["recordsFiltered"] - 10
            assert page["recordsTotal"] >= whole["recordsTotal"]

    def test_queries_time_range(self, api_session):
        """from is inclusive and until exclusive. Sorted by time, equal times
        come in ID order in the direction of the sort"""
        # Times as printed. With 15 digits a time can be a ULP off the stored
        # one, so the range starts and ends at times printed with more
        r = api_session.get(f"{FTL_URL}/api/queries?length=10000", timeout=5)
        whole = r.json(parse_float=str)
        times = sorted({q["time"] for q in whole["queries"] if len(q["time"]) > 16}, key=float)
        begin, end = times[len(times) // 3], times[2 * len(times) // 3]
        inside = [q for q in whole["queries"] if float(begin) <= float(q["time"]) < float(end)]
        by_time = [q["id"] for q in sorted(inside, key=lambda q: (float(q["time"]), q["id"]))]
        url = (f"{FTL_URL}/api/queries?length=10000&cursor={whole['cursor']}"
               f"&from={begin}&until={end}")
        for sort, ids in (("", [q["id"] for q in inside]), (_sort("time", "asc"), by_time),
                          (_sort("time", "desc"), by_time[::-1])):
            data = _j(api_session.get(url + sort, timeout=5))
            assert [q["id"] for q in data["queries"]] == ids, sort
            assert data["recordsFiltered"] == len(ids) > 0

    def test_queries_on_disk_filtered_pages(self, api_session):
        """Filtered and sorted pages of the on-disk query log hold the rows
        SQLite selects for them, and recordsFiltered counts all matches. The
        thirty queries are two days old, so only the database has them"""
        def sql(statement):
            return subprocess.run(["./pihole-FTL", "sqlite3", "/etc/pihole/pihole-FTL.db",
                                   ".timeout 5000", statement],
                                  capture_output=True, text=True, timeout=30, check=True).stdout

        domains = ",".join(f"('p{n}.paging.ftl')" for n in range(10))
        sql("INSERT OR IGNORE INTO client_by_id (ip) VALUES ('127.0.0.99');"
            f"INSERT OR IGNORE INTO domain_by_id (domain) VALUES {domains};"
            "INSERT INTO query_storage (timestamp, type, status, domain, client) "
            "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < 29) "
            "SELECT CAST(strftime('%s', 'now') AS INTEGER) - 172800 + i, 1 + i % 2, 2, "
            "(SELECT id FROM domain_by_id WHERE domain = 'p' || (i % 10) || '.paging.ftl'), "
            "(SELECT id FROM client_by_id WHERE ip = '127.0.0.99' AND name IS NULL) FROM n;")
        try:
            rows = ("FROM query_storage q JOIN domain_by_id d ON q.domain = d.id "
                    "WHERE d.domain GLOB 'p*.paging.ftl'")
            url = f"{FTL_URL}/api/queries?disk=true&domain=*.paging.ftl&client_ip=127.0.0.99"

            # Newest first, the default order
            ids = [int(i) for i in sql(f"SELECT q.id {rows} ORDER BY q.id DESC;").split()]
            assert len(ids) == 30
            for start in (0, 7, 28):
                page = _j(api_session.get(f"{url}&start={start}&length=7", timeout=5))
                assert [q["id"] for q in page["queries"]] == ids[start:start + 7], start
                assert page["recordsFiltered"] == 30

            # Every row has the same status, so the ID breaks ties in both
            # directions. Follow the actual cursor returned for this disk log.
            for direction, expected in (("asc", ids[::-1]), ("desc", ids)):
                ordered = url + _sort("status", direction)
                first = _j(api_session.get(f"{ordered}&length=7", timeout=5))
                assert first["cursor"] >= max(ids)
                assert first["recordsTotal"] >= first["recordsFiltered"] == 30
                rest = _j(api_session.get(
                    f"{ordered}&cursor={first['cursor']}&start=7&length=23", timeout=5))
                assert [q["id"] for q in first["queries"] + rest["queries"]] == expected

            # Without a filter, the count ends at the cursor as well
            disk = f"{FTL_URL}/api/queries?disk=true&length=1"
            newest = _j(api_session.get(disk, timeout=5))
            page = _j(api_session.get(f"{disk}&cursor={ids[10]}", timeout=5))
            assert page["recordsFiltered"] == newest["recordsFiltered"] - 10

            # Another filter narrows the rows and the count
            aaaa = [int(i) for i in sql(f"SELECT q.id {rows} AND q.type = 2 ORDER BY q.id DESC;").split()]
            page = _j(api_session.get(f"{url}&type=AAAA&start=5&length=5", timeout=5))
            assert [q["id"] for q in page["queries"]] == aaaa[5:10]
            assert page["recordsFiltered"] == len(aaaa) == 15

            # Sorted by a column with equal keys, the pages add up to all rows
            # once each, in the order of a single request
            sort = _sort("domain", "asc")
            whole = _j(api_session.get(f"{url}{sort}&length=30", timeout=5))
            pages = [q["id"] for start in range(0, 30, 7)
                     for q in _j(api_session.get(f"{url}{sort}&start={start}&length=7", timeout=5))["queries"]]
            assert pages == [q["id"] for q in whole["queries"]]
            assert sorted(pages) == sorted(ids)
            assert [q["domain"] for q in whole["queries"]] == sorted(f"p{n}.paging.ftl" for n in range(10) for _ in range(3))

            # Last 7 Days sends no "until", so a query stored with a time
            # in the future counts as well
            since = int(time.time()) - 7 * 86400
            sql(f"UPDATE query_storage SET timestamp = {since + 8 * 86400} WHERE id = {ids[0]};")
            count = ("SELECT COUNT(*) FROM query_storage q JOIN domain_by_id d ON q.domain = d.id "
                     f"JOIN client_by_id c ON q.client = c.id WHERE q.timestamp >= {since};")
            # FTL may store new queries in between
            before = int(sql(count))
            page = _j(api_session.get(f"{FTL_URL}/api/queries?disk=true&from={since}"
                                      f"&length=1{_sort('time', 'desc')}", timeout=5))
            assert 30 <= before <= page["recordsFiltered"] <= int(sql(count))
            assert [q["id"] for q in page["queries"]] == [ids[0]]
        finally:
            sql("DELETE FROM query_storage WHERE domain IN "
                "(SELECT id FROM domain_by_id WHERE domain GLOB 'p*.paging.ftl');"
                "DELETE FROM domain_by_id WHERE domain GLOB 'p*.paging.ftl';"
                "DELETE FROM client_by_id WHERE ip = '127.0.0.99';")


# ---------------------------------------------------------------------------
# History (additional -- database endpoints)
# ---------------------------------------------------------------------------

class TestHistoryDatabase:

    def test_history_database_requires_params(self, api_session):
        """Database history endpoints return 400 without from/until."""
        data = _j(api_session.get(f"{FTL_URL}/api/history/database", timeout=5))
        assert data["error"]["key"] == "bad_request"

    def test_history_database_with_range(self, api_session):
        data = _j(api_session.get(
            f"{FTL_URL}/api/history/database?from=0&until=9999999999", timeout=5))
        assert "history" in data
        assert isinstance(data["history"], list)

    def test_history_database_clients_requires_params(self, api_session):
        data = _j(api_session.get(f"{FTL_URL}/api/history/database/clients", timeout=5))
        assert data["error"]["key"] == "bad_request"

    def test_history_database_clients_with_range(self, api_session):
        data = _j(api_session.get(
            f"{FTL_URL}/api/history/database/clients?from=1&until=9999999999", timeout=5))
        assert "history" in data
        assert "clients" in data
        clients = data["clients"]
        # history[].data and clients share their keys, and the per-slot
        # counts of a client add up to its total
        totals = {}
        for slot in data["history"]:
            for client, count in slot["data"].items():
                assert client in clients, json.dumps(data, indent=2)
                totals[client] = totals.get(client, 0) + count
        for client, item in clients.items():
            assert "name" in item and "total" in item, json.dumps(item, indent=2)
            assert totals.get(client, 0) == item["total"], \
                json.dumps(data, indent=2)


# ---------------------------------------------------------------------------
# NTP server (protocol-level, not HTTP)
# ---------------------------------------------------------------------------

class TestNTP:

    def test_ntp_server_responds(self, api_session):
        """FTL's built-in NTP server returns a valid NTPv4 response."""
        import socket
        import struct

        # NTP v3 client request
        request = b'\x1b' + 47 * b'\0'
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(2.0)
        try:
            sock.sendto(request, ('127.0.0.1', 123))
            data, _ = sock.recvfrom(1024)
        finally:
            sock.close()

        assert len(data) == 48, f"Expected 48-byte NTP packet, got {len(data)}"

        # LI/VN/Mode byte: mode should be 4 (server)
        mode = data[0] & 0x7
        version = (data[0] >> 3) & 0x7
        assert mode == 4, f"Expected NTP mode 4 (server), got {mode}"
        assert version == 4, f"Expected NTPv4, got v{version}"

        # Transmit timestamp (bytes 40-47): seconds since 1900-01-01
        # should be close to current time (within 2 seconds)
        import time
        ntp_epoch_offset = 2208988800  # seconds between 1900 and 1970
        tx_seconds = struct.unpack('!I', data[40:44])[0]
        now_ntp = int(time.time()) + ntp_epoch_offset
        drift = abs(tx_seconds - now_ntp)
        assert drift <= 2, \
            f"NTP transmit timestamp off by {drift}s (expected ≤2s)"

    def test_ntp_server_stratum(self, api_session):
        """The NTP server never answers with stratum 0, also when FTL's own
        NTP client is not running (no CAP_SYS_TIME in the test environment).
        It either reports itself synchronized with a valid stratum and a
        reference timestamp, or unsynchronized (LI = 3, stratum 16)."""
        import socket
        import struct

        request = b'\x23' + 47 * b'\0'
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(2.0)
        try:
            sock.sendto(request, ('127.0.0.1', 123))
            data, _ = sock.recvfrom(1024)
        finally:
            sock.close()

        assert len(data) == 48, f"Expected 48-byte NTP packet, got {len(data)}"
        leap = data[0] >> 6
        stratum = data[1]
        ref = struct.unpack('!Q', data[16:24])[0]
        if leap == 3:
            assert stratum == 16, f"Unsynchronized reply with stratum {stratum}"
        else:
            assert 1 <= stratum <= 15, f"Synchronized reply with stratum {stratum}"
            assert ref != 0, "Synchronized reply with zero reference timestamp"
