"""Exercise the DNS findings API in the isolated final BATS suite."""
import json
import os
import sqlite3
import subprocess
import time
import urllib.error
import urllib.request
from contextlib import contextmanager

DB = "/etc/pihole/findings.db"
OFFICE = "true,192.168.1.0/24,192.168.1.1,office.test"


def api(path):
    with urllib.request.urlopen("http://127.0.0.1/api/stats/dns/" + path, timeout=15) as result:
        return json.load(result)


@contextmanager
def serve(privacy=0, routes=OFFICE):
    env = dict(os.environ, FTLCONF_files_database=DB, FTLCONF_database_DBimport="true",
               FTLCONF_dns_revServers=routes,
               FTLCONF_webserver_api_excludeDomains="^removed[.]invalid$",
               FTLCONF_webserver_api_excludeClients="^192[.]0[.]2[.]99$",
               FTLCONF_misc_privacylevel=str(privacy))
    with subprocess.Popen(["/home/pihole/pihole-FTL", "no-daemon"], env=env,
                          stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT) as proc:
        try:
            for _ in range(300):
                if proc.poll() is not None:
                    raise RuntimeError("FTL stopped before importing the test log")
                try:
                    api("impact")
                    break
                except urllib.error.URLError:
                    time.sleep(.1)
            else:
                raise RuntimeError("Query Log import did not finish")
            yield
        finally:
            proc.terminate()
            proc.wait(timeout=30)


def seed(now):
    rows = []

    def add(t, name, reply=4, status=2, client="192.0.2.4", kind=1, server="192.168.1.1#53",
            duration=.01, dnssec=2):
        rows.append((now+t, kind, status, name, client, server, reply, duration, dnssec))

    add(-1210, "earlier.example")
    add(-601, "prior.example")
    add(-600, "first.example")
    for i in range(7):
        base = f"www{i}.example"
        t = -560 + i * 4
        add(t, base + ".office.test", 2)
        add(t+.1, base + ".office.test", 2, status=14, server=None)
        add(t+(.5 if i % 2 else -.5), base, kind=2, status=3, server=None)
        add(-510+i*15, "printer", 2)
        add(-510+i*15+.5, "printer", 2, kind=2)
        add(-510+i*15, "router", 2)
        add(-500+i*2, "poll.example")
    add(-400, "router.office.test")
    add(-390, "other.example.office.test", 2)
    add(-390, "other.example", client="192.0.2.5")
    add(-385, "late.example.office.test", 2)
    add(-383, "late.example")
    add(-380, "short.office.test", 2)
    add(-380, "short")
    for i in range(3):
        for gap in (0, 1, 3):
            add(-375+i*5+gap, f"fast{i}.example")
        add(-350+i, "signed.example", 7, dnssec=3)
        add(-350+i+.1, "signed.example", 7, kind=10, client="::", dnssec=3)
        add(-340+i, "slow.test", duration=1.5)
    add(-345, "signed.example", kind=2)
    add(-344, "signed.example", client="192.0.2.5")
    add(-330, "signed.example")
    add(-329, "overlap.test", 7, duration=.2)
    add(-328, "overlap.test", 7, duration=.2)
    add(-327, "overlap.test", kind=2)
    add(-326, "overlap.test", client="192.0.2.5")
    add(-325, "unrelated.test")
    add(-330, "slow.test")
    add(-320, "missing.example", 2)
    add(-319, "printer.home", 2, server="1.1.1.1#53")
    add(-318, "box.local", 2)
    add(-317, "5.2.0.192.in-addr.arpa", 2, kind=6)
    add(-316, "removed.invalid", 2)
    add(-315, "private.invalid", 2, client="192.0.2.99")
    add(-314, "blocked.invalid", 2, status=1)
    add(-313, "redacted.example", 8, server="https://dns.test@192.0.2.1/private?token#443")
    for i in range(1600):
        add(-310+i*.1, "busy.example", 2, client="192.0.2.7")
    for i in range(8):
        add(-7, f"wait{i}.example", 0, duration=0)
    add(-7, "retry.example", 0, duration=0, dnssec=5)
    add(-80, "printer", 2, client="192.0.2.5")
    add(-82, "printer", 7)
    add(-90, "tail.office.test", 7, dnssec=3, server="100.100.100.100#53")
    add(-91, "tail.office.test", 7, kind=10, client="::", dnssec=3)
    add(-92, "srv.office.test", 7, dnssec=3)
    add(-93, "_443._tcp.failed.test", 7, kind=4)
    for i in range(3):
        t = -120 + 5*i
        add(t, "udp.test", 12, duration=0, dnssec=5)
        add(t+.1, "udp.test")
        add(t, "unanswered.test", 12, duration=0)
        add(t, "ds.test", 2, kind=10)
        add(t, "key.test", 2, kind=12)
        add(t, "_443._tcp.test", 2, kind=4)
        add(t, "_ldap._tcp.test", 2, kind=4)
        add(t, "4.2.0.192.in-addr.arpa", 2, kind=6)
        add(t, "child.parent.test", 7, dnssec=3)
        add(t+.2, "parent.test", 7, kind=12, client="::", dnssec=3)
    add(-85, "rejected.test", 12, dnssec=3)
    add(-84, "abandoned.test", 12, dnssec=4)
    add(-8, "none.example", 12, duration=0)
    add(-8, "txt.example", 0, kind=7, duration=0)
    add(-31, "old.example", 0, duration=0)
    add(0, "end.example")
    with sqlite3.connect(DB) as db:
        db.executemany("INSERT INTO query_storage(timestamp,type,status,domain,client,forward,"
                       "reply_type,reply_time,dnssec) VALUES (?,?,?,?,?,?,?,?,?)", sorted(rows))


def check(now):
    bounds = f"from={now-600}&until={now}"
    scope = "findings?" + bounds
    data = api(scope + "&compare=true")
    report = data["findings"]
    assert not data["limited"]
    assert not any(s in json.dumps(data) for s in ("removed.invalid", "private.invalid", "/private", "token#"))
    for query, result in [(bounds, data), (f"from={now-1200}&until={now-600}", data["previous"])]:
        reference = api("impact?" + query)
        for key in ("records", "count", "failed", "slow", "cached", "optimized", "pending", "p95"):
            assert result[key] == reference[key], (key, result[key], reference[key])
    assert data["previous"]["records"] == 1
    assert "comparison" in data and data["comparison"]["volume_ratio"] == data["count"]
    overlap = api(scope + "&domain=overlap.test")["findings"]
    assert "recovery" not in overlap["recurring"][0]
    assert len(overlap["timeline"]) == 1
    assert [overlap["timeline"][0][k] for k in ("count", "slow", "failed")] == [2, 2, 2]
    groups = {g["kind"]: g for g in report["groups"]}
    assert groups["search_suffix"]["count"] == 14, groups
    assert groups["conditional_missing"]["count"] == 3
    assert groups["internal_dnssec"]["count"] == 7 and groups["dnssec"]["count"] == 8
    assert groups["nxdomain"]["count"] == 1601
    assert all(groups[k]["count"] == 1 for k in ("local_external", "multicast", "conditional_servfail"))
    assert all(len(g["examples"]) <= 3 for g in groups.values())
    assert [(m["first"]["domain"], m["attempts"], m["interval"]) for m in report["misses"]] == [
        ("printer", 7, 15)]
    assert report["repeats"] == [{"ip": "192.0.2.4", "count": 6, "names": 3}]
    detail = api(scope + "&domain=www0.example.office.test&client_ip=192.0.2.4")
    assert detail["records"] == 2
    assert detail["findings"]["groups"][0]["kind"] == "search_suffix"
    assert detail["findings"]["groups"][0]["examples"][0]["base"] == "www0.example"
    assert all(q["client"]["ip"] == "192.0.2.4" for q in detail["findings"]["nearby"])
    assert api(scope + "&domain=end.example")["records"] == 0
    assert api(scope + "&domain=first.example")["records"] == 1
    groups = api(scope + "&domain=signed.example")["validation"]["parents"]
    assert groups == [{"domain": "signed.example", "upstream": "192.168.1.1#53",
                       "checks": 3, "lookups": 3}], groups
    signed = api(scope + "&domain=signed.example")["findings"]["recurring"][0]
    assert signed["related"]["matches"] == 3 and signed["related"]["nearby"] == 3
    assert signed["recovery"]["time"] == now - 330
    corr = api(scope + "&reply=NXDOMAIN&client_ip=192.0.2.7")
    assert corr["records"] == corr["findings"]["hits"] == 1600
    assert corr["findings"]["majority"] == "busy.example"
    assert api(scope + "&dnssec=BOGUS")["findings"]["overlap"] == 15
    assert api("waiting?domain=retry.example")["count"] == 0
    waits = api("waiting?client_ip=192.0.2.4")
    assert waits["count"] == 8 and len(waits["findings"]["waiting"]) == 5, waits
    assert api("waiting?domain=none.example")["count"] == 0
    assert api("waiting?domain=wait0.example")["count"] == 1


def review_cases(now):
    scope = f"findings?from={now-600}&until={now}"

    def report(name, client="192.0.2.4"):
        return api(scope + "&domain=" + name + "&client_ip=" + client)

    # Count the successful TCP answer once. Keep genuine missing replies.
    udp = report("udp.test")
    assert (udp["records"], udp["count"], udp["pending"]) == (6, 3, 0)
    assert not udp["findings"]["timeline"] and not udp["findings"]["patterns"]
    for domain, reason in (("rejected.test", "dnssec"), ("abandoned.test", "validation_abandoned")):
        terminal = report(domain)
        assert terminal["pending"] == 0 and terminal["failed"] == 1
        assert terminal["findings"]["groups"][0]["kind"] == reason
        bucket = terminal["findings"]["timeline"][0]
        assert bucket["missing"] == 0 and bucket["failed"] == 1
    unanswered = report("unanswered.test")
    assert unanswered["pending"] == 3 and unanswered["findings"]["recurring"][0]["kind"] == "missing"

    for name in ("ds.test", "key.test", "_443._tcp.test", "_ldap._tcp.test", "4.2.0.192.in-addr.arpa"):
        data = report(name)
        assert data["validation"]["nxdomain"] == 3, name
        assert not any(data["findings"][k] for k in ("groups", "recurring", "timeline")), name
    assert report("_443._tcp.failed.test")["findings"]["groups"][0]["kind"] == "resolver_error"

    # A parent key lookup is context, never a fourth client failure.
    child = report("child.parent.test")
    assert child["records"] == child["failed"] == child["findings"]["forwarded"] == 3
    related = child["findings"]["recurring"][0]["related"]
    assert related["matches"] == related["nearby"] == 3 and related["keys"][0]["domain"] == "parent.test"
    assert not child["validation"]["parents"]
    assert child["validation"]["sources"][0]["dnskey_failed"] == 3
    assert report("srv.office.test")["findings"]["groups"][0]["kind"] == "conditional_servfail"
    assert report("tail.office.test")["findings"]["groups"][0]["kind"] == "dnssec"
    assert report("tail.office.test", "::")["findings"]["groups"][0]["kind"] == "internal_dnssec"
    # Other spellings of the same name and address select the same queries
    spelled = report("Tail.Office.TEST", "0:0:0:0:0:0:0:0")
    assert spelled["records"] == report("tail.office.test", "::")["records"] > 0
    assert spelled["findings"]["groups"][0]["kind"] == "internal_dnssec"

    # Deduplicate the repeated address misses only for this client.
    printer = report("printer")["findings"]
    assert printer["misses"][0]["count"] == 14
    assert [(g["kind"], g["count"]) for g in printer["groups"]] == [("short_name", 1)]
    other = report("printer", "192.0.2.5")["findings"]["groups"][0]
    assert other["count"] == 1 and other["examples"][0]["zone"] == "office.test"


def many_routes(now):
    scope = f"findings?from={now-300}&until={now}"
    tail = api(scope + "&domain=tail.office.test&client_ip=192.0.2.4")
    assert not tail["limited"]
    group = tail["findings"]["groups"][0]
    assert group["kind"] == "conditional_servfail" and group["examples"][0]["target"] == "100.100.100.100"
    printer = api(scope + "&domain=printer&client_ip=192.0.2.5")
    assert "zone" not in printer["findings"]["groups"][0]["examples"][0]


if __name__ == "__main__":
    with serve():
        pass
    end = int(time.time())
    seed(end)
    with serve():
        check(end)
        review_cases(end)
    rules = [OFFICE] + [f"true,192.168.{i}.0/24,192.168.{i}.1,zone{i}.test" for i in range(2, 66)]
    rules.append("true,100.64.0.0/10,100.100.100.100,office.test")
    with serve(routes=";".join(rules)):
        many_routes(end)
    with serve(1):
        for path in ("findings", "findings?reply=NXDOMAIN", "waiting"):
            result = api(path)
            assert result["hidden"] and result["partial"] and not result["findings"], (path, result["hidden"], result["partial"], list(result["findings"]))
