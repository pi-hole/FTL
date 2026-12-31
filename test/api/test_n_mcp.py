"""MCP transport and tools against the running FTL test instance.

Run after test_m_metrics.py. Re-enabling blocking reloads dnsmasq, clearing
the cache whose growth that test measures against the last cached snapshot.
"""

import base64
import hashlib
import json
from pathlib import Path
import socket
import time

import pytest
import requests

BASE = "http://127.0.0.1"
MCP = BASE + "/api/mcp"
PASSWORD = "mcp-fixture"
TOKEN = BASE + "/api/auth/mcp"
LEGACY = "2025-11-25"
JUNE = "2025-06-18"
DEFAULTS = {"blocking": False, "management": False,
            "config": False, "maintenance": False}
VERSION = "2026-07-28"
META = {"io.modelcontextprotocol/protocolVersion": VERSION}


def configure(headers, **settings):
    r = requests.patch(BASE + "/api/config", headers=headers, timeout=10,
                       json={"config": {"webserver": {"api": settings}}})
    assert r.status_code == 200


@pytest.fixture(scope="module")
def app():
    return requests.get(BASE + "/api/auth/app", timeout=10).json()["app"]


@pytest.fixture(scope="module")
def admin(app):
    assert requests.post(MCP, json={}, timeout=5).status_code == 404
    assert requests.post(TOKEN, timeout=5).status_code == 403
    configure({}, password=PASSWORD, app_pwhash=app["hash"])
    login = requests.post(BASE + "/api/auth", json={"password": PASSWORD}, timeout=10)
    headers = {"X-FTL-SID": login.json()["session"]["sid"]}
    try:
        yield headers
    finally:
        configure(headers, password="", app_pwhash="", mcp=DEFAULTS, allow_destructive=True)


def provision(admin):
    r = requests.post(TOKEN, headers=admin, timeout=10)
    assert r.status_code == 200
    token = r.json()["token"]
    assert len(base64.b64decode(token, validate=True)) == 32
    return {"Authorization": "Bearer " + token, "MCP-Protocol-Version": LEGACY}


@pytest.fixture(scope="module")
def auth(admin):
    headers = provision(admin)
    try:
        yield headers
    finally:
        assert requests.delete(TOKEN, headers=admin, timeout=10).status_code == 200
        assert requests.post(MCP, headers=headers, json={}, timeout=5).status_code == 404


def rpc(headers, method, params=None, status=200):
    msg = {"jsonrpc": "2.0", "id": "request-1", "method": method}
    if params is not None:
        msg["params"] = params
    r = requests.post(MCP, headers=headers, json=msg, timeout=10)
    # This suite issues many tool calls in a burst. Retry only an explicit
    # throttle response, which FTL sends before dispatch.
    if r.status_code == 429 and status == 200:
        assert r.headers["Retry-After"] == "1"
        time.sleep(1)
        r = requests.post(MCP, headers=headers, json=msg, timeout=10)
    assert r.status_code == status, r.text
    data = r.json()
    assert data["id"] == msg["id"] and data["jsonrpc"] == "2.0"
    assert "took" not in data
    return data


def call(headers, name, **args):
    return rpc(headers, "tools/call", {"name": name, "arguments": args})


def value(response):
    result = response["result"]
    assert not result["isError"], result
    assert result["content"][0]["type"] == "text"
    return json.loads(result["content"][0]["text"])


def catalog(headers):
    return {t["name"]: t for t in rpc(headers, "tools/list")["result"]["tools"]}


def test_disabled_options():
    # HTTP clients normally discard any extra response after the first one.
    with socket.create_connection(("127.0.0.1", 80), timeout=5) as conn:
        conn.sendall(b"OPTIONS /api/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        with conn.makefile("rb") as stream:
            reply = stream.read()
    assert reply.startswith(b"HTTP/1.1 404")
    assert reply.count(b"HTTP/1.1 ") == 1


def test_token_lifecycle(auth, admin, app):
    assert requests.post(TOKEN, headers=admin, timeout=5).status_code == 409
    token = auth["Authorization"].split()[1]
    digest = hashlib.sha256(token.encode()).hexdigest()
    config = Path("/etc/pihole/pihole.toml").read_text()
    assert digest in config and token not in config
    r = requests.get(BASE + "/api/config/webserver/api/mcp", headers=admin, timeout=5)
    assert r.json()["config"]["webserver"]["api"]["mcp"] == {**DEFAULTS, "tokenHash": "********"}
    assert digest not in r.text and token not in r.text
    login = requests.post(BASE + "/api/auth", json={"password": app["password"]}, timeout=10)
    headers = {"X-FTL-SID": login.json()["session"]["sid"]}
    try:
        assert requests.delete(TOKEN, headers=headers, timeout=5).status_code == 403
        assert requests.post(TOKEN, headers=headers, timeout=5).status_code == 403
    finally:
        requests.delete(BASE + "/api/auth", headers=headers, timeout=5)
    assert requests.delete(TOKEN, headers=admin, timeout=5).status_code == 200
    assert requests.post(MCP, headers=auth, json={}, timeout=5).status_code == 404
    fresh = provision(admin)
    assert requests.post(MCP, headers=auth, json={}, timeout=5).status_code == 401
    auth.update(fresh)
    assert token not in Path("/var/log/pihole/FTL.log").read_text(errors="replace")


def test_isolated_credentials(auth, admin):
    def sessions():
        r = requests.get(BASE + "/api/auth/sessions", headers=admin, timeout=5)
        return {s["id"] for s in r.json()["sessions"]}

    before = sessions()
    assert requests.post(MCP, json={}, headers=admin, timeout=5).status_code == 401
    sid = admin["X-FTL-SID"]
    assert requests.post(MCP, json={}, cookies={"sid": sid}, timeout=5).status_code == 401
    assert requests.post(MCP, json={}, headers={"Authorization": "Bearer " + sid}, timeout=5).status_code == 401
    assert requests.post(BASE + "/api/dns/blocking", json={"blocking": False},
                         headers=auth, timeout=5).status_code == 401
    assert requests.get(BASE + "/api/config", headers=auth, timeout=5).status_code == 401
    assert value(call(auth, "blocking"))["blocking"] == "enabled"
    assert sessions() == before


def test_transport(auth):
    assert requests.post(MCP, json={}, timeout=5).status_code == 401
    assert requests.get(MCP, headers=auth, timeout=5).status_code == 405
    assert requests.post(MCP, headers=auth, data="{}", timeout=5).status_code == 415
    assert requests.post(MCP, headers={**auth, "Origin": "https://example.org"},
                         json={}, timeout=5).status_code == 403
    init = {"Authorization": auth["Authorization"]}
    for version in (LEGACY, JUNE):
        assert rpc(init, "initialize", {"protocolVersion": version})["result"]["protocolVersion"] == version
        headers = {**init, "MCP-Protocol-Version": version}
        assert value(call(headers, "blocking"))["blocking"] == "enabled"
    # Anything else is offered the latest version with a handshake
    for version in ("2025-03-26", VERSION):
        assert rpc(init, "initialize", {"protocolVersion": version})["result"]["protocolVersion"] == LEGACY
    old = rpc({**init, "MCP-Protocol-Version": "2025-03-26"}, "ping", status=400)["error"]
    assert old["code"] == -32022 and old["data"] == {
        "requested": "2025-03-26", "supported": [VERSION, LEGACY, JUNE]}
    assert all(v in old["message"] for v in (VERSION, LEGACY, JUNE))
    assert rpc(init, "ping", status=400)["error"]["code"] == -32020
    r = requests.post(MCP, headers=auth, timeout=5,
                      json={"jsonrpc": "2.0", "method": "notifications/initialized"})
    assert r.status_code == 202 and not r.content
    assert rpc(auth, "missing")["error"]["code"] == -32601
    for payload in ("{", "{}{}", "[]"):
        r = requests.post(MCP, data=payload, timeout=5,
                          headers={**auth, "Content-Type": "application/json"})
        assert r.status_code == 400
        assert r.json()["error"]["code"] in (-32700, -32600)


def test_modern_protocol(auth):
    headers = {**auth, "MCP-Protocol-Version": VERSION, "Mcp-Method": "server/discover"}
    discovery = rpc(headers, "server/discover", {"_meta": META})["result"]
    assert discovery["supportedVersions"] == [VERSION, LEGACY, JUNE]
    assert discovery["resultType"] == "complete"
    listed = rpc({**headers, "Mcp-Method": "tools/list"}, "tools/list", {"_meta": META})["result"]
    for result in (discovery, listed):
        assert result["cacheScope"] == "private" and result["ttlMs"] == 0
    assert rpc(headers, "tools/list", {"_meta": META}, 400)["error"]["code"] == -32020
    params = {"_meta": META, "name": "blocking"}
    headers["Mcp-Method"] = "tools/call"
    assert rpc(headers, "tools/call", params, 400)["error"]["code"] == -32020
    headers["Mcp-Name"] = "blocking"
    assert value(rpc(headers, "tools/call", params))["blocking"] == "enabled"
    headers["Mcp-Name"] = "=?base64?YmxvY2tpbmc=?="
    assert value(rpc(headers, "tools/call", params))["blocking"] == "enabled"
    headers["Mcp-Name"] = "=?base64?!!?="
    assert rpc(headers, "tools/call", params, 400)["error"]["code"] == -32020
    headers["MCP-Protocol-Version"] = "unknown"
    assert rpc(headers, "tools/call", params, 400)["error"]["code"] == -32022


def test_catalog(auth, admin):
    tools = rpc(auth, "tools/list")["result"]["tools"]
    names = {t["name"] for t in tools}
    assert len(names) == len(tools) == 35 and "get_config" in names
    assert {"queries", "summary", "blocking", "search", "lists"} <= names
    now = int(time.time())
    for tool in tools:
        assert tool["annotations"]["readOnlyHint"]
        schema = tool["inputSchema"]
        assert not schema["additionalProperties"]
        args = {"from": now - 3600, "until": now, "domain": "gravity.ftl"}
        result = value(call(auth, tool["name"], **{k: args[k] for k in schema["required"]}))
        if tool["name"] == "lists":
            assert result["lists"]
            assert all("address" in row and "comment" in row for row in result["lists"])
        if tool["name"] == "search":
            assert result["search"]["gravity"]
            assert all("address" in row for row in result["search"]["gravity"])

    direct = requests.get(BASE + "/api/dns/blocking", headers=admin, timeout=5).json()
    direct.pop("took")
    assert value(call(auth, "blocking")) == direct
    assert len(value(call(auth, "queries", length=1))["queries"]) <= 1
    history = value(call(auth, "client_history", N=1))["history"]
    assert history and all(set(slot["data"]) == {"others"} for slot in history)


@pytest.mark.parametrize("name,args", [
    ("pause_blocking", {"timer": 5}), ("enable_blocking", {}), ("set_blocking", {"blocking": False}),
    ("config", {}), ("auth", {}), ("search", {}), ("summary", {"path": "/api/auth"}),
    ("top_clients", {"count": 101}), ("recent_blocked", {"count": 1.5}),
    ("queries", {"disk": "true"}), ("queries", {"length": 0}),
    ("queries", {"domain": "x" * 254}), ("database_summary", {"from": 2, "until": 1}),
])
def test_invalid_calls(auth, name, args):
    assert call(auth, name, **args)["error"]["code"] == -32602


def test_errors_and_pages(auth):
    error = call(auth, "set_blocking", blocking=True)["error"]
    assert "webserver.api.mcp.blocking" in error["message"]
    for args, field in [({"max_items": 1}, "max_items"), ({"offset": -1}, "offset"), ({"limit": 101}, "limit")]:
        assert field in call(auth, "lists", **args)["error"]["message"]
    assert "domain" in call(auth, "search")["error"]["message"]
    for name, key in (("lists", "address"), ("domains", "domain"), ("groups", "name"), ("clients", "client")):
        first = value(call(auth, name, limit=1, offset=0))
        assert first["next_offset"] == 1 and len(first[name]) == 1
        second = value(call(auth, name, limit=1, offset=first["next_offset"]))
        assert first[name][0]["id"] != second[name][0]["id"]
        target = first[name][0][key]
        filtered = value(call(auth, name, filter=target.upper()))
        assert target in {x[key] for x in filtered[name]}
        assert value(call(auth, name, offset=99999)) == {name: [], "next_offset": None}


def test_blocking(auth, admin):
    configure(admin, mcp={"blocking": True})
    tools = catalog(auth)
    assert {name for name, tool in tools.items() if not tool["annotations"]["readOnlyHint"]} == {
        "pause_blocking", "enable_blocking", "set_blocking"}
    for args in ({}, {"timer": 0}, {"timer": 301}, {"timer": True}, {"timer": 60, "blocking": False}):
        assert call(auth, "pause_blocking", **args)["error"]["code"] == -32602
    msg = {"jsonrpc": "2.0", "method": "tools/call",
           "params": {"name": "pause_blocking", "arguments": {"timer": 60}}}
    assert requests.post(MCP, json=msg, headers=auth, timeout=5).status_code == 202
    ambiguous = '{"jsonrpc":"2.0","id":1,"method":"ping","method":"tools/call"}'
    assert requests.post(MCP, data=ambiguous, timeout=5,
                         headers={**auth, "Content-Type": "application/json"}).status_code == 400
    assert value(call(auth, "blocking"))["blocking"] == "enabled"
    try:
        paused = value(call(auth, "pause_blocking", timer=60))
        assert paused["blocking"] == "disabled" and 0 < paused["timer"] <= 60
    finally:
        assert value(call(auth, "enable_blocking"))["blocking"] == "enabled"

    # An override is reported, but the tools only switch blocking for everyone
    url, rule = BASE + "/api/dns/blocking", {"client": "127.0.0.2", "blocking": False}
    requests.post(url, json=rule, headers=admin, timeout=5).raise_for_status()
    try:
        status = value(call(auth, "enable_blocking"))
        assert status["blocking"] == "enabled" and status["overrides"][0]["client"] == "127.0.0.2"
        assert call(auth, "set_blocking", **rule)["error"]["code"] == -32602
    finally:
        requests.post(url, json={**rule, "blocking": None}, headers=admin, timeout=5).raise_for_status()

    for args in ({}, {"blocking": 0}, {"blocking": False, "timer": 0}):
        assert call(auth, "set_blocking", **args)["error"]["code"] == -32602
    try:
        assert value(call(auth, "set_blocking", blocking=False, timer=600))["timer"] > 300
        disabled = value(call(auth, "set_blocking", blocking=False))
        assert disabled == {"overrides": [], "allowances": [], "blocking": "disabled", "timer": None}
        enabled = value(call(auth, "set_blocking", blocking=True, timer=60))
        assert enabled["blocking"] == "enabled" and enabled["timer"] > 0
    finally:
        assert value(call(auth, "set_blocking", blocking=True))["timer"] is None


def test_management(auth, admin):
    configure(admin, mcp={"blocking": False, "management": True})
    assert {"pause_blocking", "enable_blocking", "set_blocking"}.isdisjoint(catalog(auth))
    assert call(auth, "pause_blocking", timer=60)["error"]["code"] == -32602
    assert call(auth, "enable_blocking")["error"]["code"] == -32602
    assert call(auth, "set_blocking", blocking=False)["error"]["code"] == -32602
    assert call(auth, "delete_domain", item="x", type="deny", kind="other")["error"]["code"] == -32602
    assert call(auth, "put_client", item="192.0.2.191", groups=[-1])["error"]["code"] == -32602
    assert call(auth, "put_list", item="file:///tmp/list", type="block", enabled=True)["error"]["code"] == -32602
    assert "update_gravity" not in catalog(auth)

    # '&' and '+' in the identifier must survive query encoding. Check the
    # actual REST state as well as the MCP result and leave no test rows.
    for target, key, visible, fields in [
        ("group", {"item": "MCP + & group"}, "name", {"enabled": True}),
        ("client", {"item": "192.0.2.191"}, "client", {"groups": [0]}),
        ("domain", {"item": "mcp-fixture.example", "type": "deny", "kind": "exact"},
         "domain", {"groups": [0], "enabled": True}),
        ("domain", {"item": "^mcp[0-9]+[.]example$", "type": "allow", "kind": "regex"},
         "domain", {"enabled": True}),
        ("list", {"item": "https://example.org/npm/list@latest/mcp?x=1&y=2", "type": "block"},
         "address", {"enabled": True, "groups": [0]}),
    ]:
        path = target + "s"
        try:
            result = value(call(auth, "put_" + target, **key, **fields, comment="private note"))
            assert result[path][0]["comment"] == "private note"
            assert key["item"] in {r[visible] for r in value(call(auth, path, filter="PRIVATE NOTE"))[path]}
            if target == "list":
                assert result[path][0]["address"] == key["item"]
            if "enabled" in fields:
                fields["enabled"] = False
            value(call(auth, "put_" + target, **key, **fields))
            rows = requests.get(BASE + "/api/" + path, headers=admin, timeout=5).json()[path]
            row = next(r for r in rows if r[visible] == key["item"])
            assert row["comment"] == "private note"
            changed = value(call(auth, "put_" + target, **key, **fields, comment="replacement"))
            assert changed[path][0]["comment"] == "replacement"
            cleared = value(call(auth, "put_" + target, **key, **fields, comment=""))
            assert not cleared[path][0]["comment"]
            for field, expected in fields.items():
                assert row[field] == expected
        finally:
            assert value(call(auth, "delete_" + target, **key))["status"] == "deleted"
        assert call(auth, "delete_" + target, **key)["result"]["isError"]

    for domain in ("Upper.Example", "BÜCHER.Example"):
        key = {"item": domain, "type": "deny", "kind": "exact"}
        value(call(auth, "put_domain", **key, enabled=True))
        try:
            rows = value(call(auth, "domains", filter=domain))["domains"]
            assert domain.lower() in {row["unicode"] for row in rows}
            if not domain.isascii():
                assert value(call(auth, "domains", filter="büch"))["domains"] == rows
                assert value(call(auth, "domains", filter="xn--bcher-kva"))["domains"] == rows
        finally:
            assert value(call(auth, "delete_domain", **key))["status"] == "deleted"
        assert not value(call(auth, "domains", filter=domain))["domains"]

    # Credentials in a subscription URL stay out of the results, '@' in the path does not
    key = {"item": "https://user:secret@example.org/mcp-credentials@list", "type": "block"}
    try:
        added = value(call(auth, "put_list", **key, enabled=True))["lists"]
        listed = value(call(auth, "lists", filter="mcp-credentials"))["lists"]
        for rows in (added, listed):
            assert [r["address"] for r in rows] == ["https://example.org/mcp-credentials@list"]
        assert not value(call(auth, "lists", filter="user:secret"))["lists"]
        assert value(call(auth, "lists", filter="https://example.org/mcp"))["lists"]
    finally:
        assert value(call(auth, "delete_list", **key))["status"] == "deleted"


def test_configuration(auth, admin):
    configure(admin, mcp={"management": False, "config": True})
    assert "delete_client" not in catalog(auth)
    current = value(call(auth, "get_config"))["config"]
    schema = catalog(auth)["set_config"]["inputSchema"]["properties"]["settings"]
    assert current.keys() == schema["properties"].keys()
    assert all(k.startswith(("dns.", "dhcp.", "resolver.")) for k in current)
    for forbidden in ("webserver.api.mcp.management", "webserver.api.mcp.tokenHash", "webserver.api.password",
                      "dns.blocking.active", "misc.dnsmasq_lines", "webserver"):
        assert forbidden not in current
        changes = {"dns.blockTTL": 123, forbidden: True}
        assert call(auth, "set_config", settings=changes)["error"]["code"] == -32602
    assert value(call(auth, "get_config"))["config"] == current
    assert call(auth, "set_config", settings={"dns.upstreams": [1]})["error"]["code"] == -32602
    assert call(auth, "set_config", settings={"dns.dnssec": "yes"})["result"]["isError"]

    # Prevent creation of the temporary TOML file, even when running as root.
    toml = Path("/etc/pihole/pihole.toml")
    before = toml.read_bytes()
    tmp = toml.with_suffix(".toml.tmp")
    tmp.mkdir()
    try:
        changes = {"dns.upstreams": ["127.0.0.1#5544"]}
        failure = call(auth, "set_config", settings=changes)["result"]
        assert failure["isError"] and "write_error" in failure["content"][0]["text"]
        array = BASE + "/api/config/webserver/api/excludeDomains"
        assert requests.put(array + "/mcp-save.example", headers=admin, timeout=5).status_code == 500
        assert "mcp-save.example" not in requests.get(array, headers=admin, timeout=5).text
        assert requests.delete(TOKEN, headers=admin, timeout=5).status_code == 500
        assert value(call(auth, "get_config"))["config"] == current
        assert toml.read_bytes() == before
        assert "127.0.0.1#5544" not in Path("/etc/pihole/dnsmasq.conf").read_text()
    finally:
        tmp.rmdir()

    # Exercise arrays without restarting the shared test instance.
    updates = {k: current[k] for k in ("dns.upstreams", "dns.hosts", "dns.cache.size", "dhcp.hosts")}
    updates["dns.blockTTL"] = current["dns.blockTTL"] + 1
    try:
        assert value(call(auth, "set_config", settings=updates)) == {"status": "success"}
        assert value(call(auth, "get_config"))["config"]["dns.blockTTL"] == updates["dns.blockTTL"]
    finally:
        value(call(auth, "set_config", settings={"dns.blockTTL": current["dns.blockTTL"]}))


def test_maintenance(auth, admin):
    configure(admin, mcp={"config": False, "maintenance": True}, allow_destructive=False)
    assert "get_config" in catalog(auth) and "set_config" not in catalog(auth)
    assert "update_gravity" in catalog(auth)
    destructive = {"restart_dns", "flush_logs", "flush_network", "delete_lease", "delete_device"}
    assert destructive.isdisjoint(catalog(auth))
    for name in destructive:
        assert call(auth, name)["error"]["code"] == -32602
    configure(admin, allow_destructive=True)
    assert destructive <= catalog(auth).keys()
    assert call(auth, "delete_device", device_id=0)["error"]["code"] == -32602
    assert call(auth, "delete_lease", ip="bad")["result"]["isError"]

    # FTL invokes the same fixed command as /action/gravity. Stub it only
    # in the test image, never run an installed copy or return its output.
    script = Path("/usr/local/bin/pihole")
    if script.exists():
        pytest.skip("Pi-hole CLI already installed")
    with script.open("x") as f:
        f.write('#!/bin/sh\necho "private subscription"\n[ "$1" = "-g" ]\n')
    try:
        script.chmod(0o755)
        assert value(call(auth, "update_gravity")) == {"status": "success"}
        script.write_text('#!/bin/sh\necho "private subscription" >&2\nexit 3\n')
        failure = call(auth, "update_gravity")["result"]
        assert failure["isError"] and "private subscription" not in str(failure)
    finally:
        script.unlink()


def test_throttle(auth):
    msg = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "blocking"}}
    for _ in range(250):
        r = requests.post(MCP, json=msg, headers=auth, timeout=5)
        if r.status_code == 429:
            assert r.headers["Retry-After"] == "1"
            assert "Too many" in r.json()["error"]["message"]
            return
        assert r.status_code == 200
    pytest.fail("No MCP rate limiting")


def test_password_change_revokes_token(auth, admin):
    digest = hashlib.sha256(auth["Authorization"].split()[1].encode()).hexdigest()
    assert digest in Path("/etc/pihole/pihole.toml").read_text()
    configure(admin, password=PASSWORD + "-changed")
    login = requests.post(BASE + "/api/auth", json={"password": PASSWORD + "-changed"}, timeout=10)
    admin["X-FTL-SID"] = login.json()["session"]["sid"]
    assert requests.post(MCP, headers=auth, json={}, timeout=5).status_code == 404
    assert digest not in Path("/etc/pihole/pihole.toml").read_text()

    # Clearing the hash itself revokes a token as well
    auth.update(provision(admin))
    digest = hashlib.sha256(auth["Authorization"].split()[1].encode()).hexdigest()
    assert digest in Path("/etc/pihole/pihole.toml").read_text()
    configure(admin, pwhash="")
    assert requests.post(MCP, headers=auth, json={}, timeout=5).status_code == 404
    assert digest not in Path("/etc/pihole/pihole.toml").read_text()
    configure({}, password=PASSWORD)
    login = requests.post(BASE + "/api/auth", json={"password": PASSWORD}, timeout=10)
    admin["X-FTL-SID"] = login.json()["session"]["sid"]
