"""
Pi-hole FTL query log in memory while queries arrive.

The test sends DNS queries, so the file is named ``test_m_*`` to run *after*
``test_api.py``, which asserts exact counts on the seed data.

Usage:
    pytest test/api/test_m_query_log.py -v
"""

import subprocess
import time

import pytest

FTL_URL = "http://127.0.0.1"
# Blocked by the test gravity database: FTL answers them itself, no upstream
# or DNSSEC query follows them
NAMES = ("first.special.gravity.ftl", "second.special.gravity.ftl")


def _ids(data):
    return [q["id"] for q in data["queries"]]


def _dig(name, source, timeout=2):
    return subprocess.Popen(["dig", "+short", f"+time={timeout}", "+tries=1", "-b", source,
                             "@127.0.0.1", name], stdout=subprocess.PIPE, text=True)


def _get(session, path):
    r = session.get(f"{FTL_URL}/api/{path}", timeout=10)
    assert r.status_code == 200, r.text
    return r.json()


def _sql(sql):
    subprocess.run(["./pihole-FTL", "sqlite3", "/etc/pihole/pihole-FTL.db", ".timeout 5000", sql],
                   check=True, timeout=30)


class TestQueriesArriving:

    def test_cursor_with_queries_arriving(self, api_session):
        """Page 2 with the cursor of page 1 shows none of the queries made in
        between and keeps the cursor. A request without a cursor shows them
        first as soon as FTL has answered them, with the newest as cursor"""
        page1 = api_session.get(f"{FTL_URL}/api/queries?length=5", timeout=5).json()
        cursor = page1["cursor"]
        for name in NAMES:
            subprocess.run(["dig", "+short", "+time=2", "+tries=1", "@127.0.0.1", name],
                           capture_output=True, timeout=10, check=True)
        url = f"{FTL_URL}/api/queries?cursor={cursor}"
        page2 = api_session.get(f"{url}&start=5&length=5", timeout=5).json()
        both = api_session.get(f"{url}&length=10", timeout=5).json()
        assert page2["cursor"] == both["cursor"] == cursor
        assert _ids(page1) + _ids(page2) == _ids(both)
        assert page2["recordsFiltered"] == both["recordsFiltered"] == page1["recordsFiltered"]

        latest = api_session.get(f"{FTL_URL}/api/queries", timeout=5).json()
        new = [q for q in latest["queries"] if q["id"] > cursor]
        assert [q["domain"] for q in new if q["domain"] in NAMES] == list(NAMES[::-1]), new
        assert latest["cursor"] == latest["queries"][0]["id"] == cursor + len(new)
        assert latest["recordsTotal"] == page1["recordsTotal"] + len(new)

        # The new queries are not on disk yet, their IDs are valid cursors
        # there all the same. An ID that was never assigned is not
        url = f"{FTL_URL}/api/queries?disk=true&length=5"
        disk = api_session.get(f"{url}&cursor={latest['cursor']}", timeout=5)
        assert disk.status_code == 200, disk.text
        assert disk.json()["cursor"] == latest["cursor"]
        assert api_session.get(f"{url}&cursor={latest['cursor'] + 1000}", timeout=5).status_code == 400


@pytest.fixture
def slow_upstream():
    """Start test/slow_upstream.py, which answers delayed.ftl"""
    running = []

    def start(*args):
        process = subprocess.Popen(["python3", "test/slow_upstream.py", "5559", *args],
                                   stdout=subprocess.PIPE, text=True)
        running.append(process)
        assert process.stdout.readline() == "ready\n"

    yield start
    for process in running:
        process.kill()
        process.wait()


class TestRetriedQueries:

    @staticmethod
    def _statuses(session, name):
        queries = _get(session, f"queries?domain={name}")["queries"]
        return {q["client"]["ip"]: q["status"] for q in queries}

    def test_retry_by_second_client(self, api_session, slow_upstream):
        """The query that is retried for a second client is RETRIED, the one of
        that client is FORWARDED. Both count as forwarded in the graph"""
        def beyond_graph():
            summary = _get(api_session, "stats/summary")["queries"]["forwarded"]
            return summary - sum(slot["forwarded"] for slot in _get(api_session, "history")["history"])

        before = beyond_graph()
        # Longer than the 5 s after which FTL closes an idle API connection, a
        # request sent at that moment gets no reply
        slow_upstream("7")
        first = _dig("retried.delayed.ftl", "127.0.0.2", 15)
        time.sleep(3)
        second = _dig("retried.delayed.ftl", "127.0.0.3", 15)
        assert first.communicate()[0] == second.communicate()[0] == "192.168.7.1\n"
        assert self._statuses(api_session, "retried.delayed.ftl") == {
            "127.0.0.2": "RETRIED", "127.0.0.3": "FORWARDED"}
        assert beyond_graph() == before

    def test_stale_reply_is_not_retried(self, api_session, slow_upstream):
        """A client answered from stale cache does not wait for the refresh"""
        slow_upstream("0", "1", "once")
        for source in ("127.0.0.2", "127.0.0.3", "127.0.0.4"):
            assert _dig("outage.delayed.ftl", source).communicate()[0] == "192.168.7.1\n"
            time.sleep(3)
        assert self._statuses(api_session, "outage.delayed.ftl") == {
            "127.0.0.2": "FORWARDED", "127.0.0.3": "CACHE_STALE", "127.0.0.4": "CACHE_STALE"}


class TestFilters:

    def test_wildcard_matches_underscore_literally(self, api_session):
        for name in ("under_score.pi.hole", "underxscore.pi.hole"):
            _dig(name, "127.0.0.2").communicate()
        for path in ("queries?domain=under_sc*", "queries?domain=under*re.pi.hole"):
            found = {q["domain"] for q in _get(api_session, path)["queries"]}
            assert found == {"under_score.pi.hole"} | ({"underxscore.pi.hole"} if "_" not in path else set())

    def test_alias_client(self, api_session):
        """An alias-client selects the queries of its members (127.0.0.6 in the
        test database) and is not an active client of its own"""
        _dig(NAMES[0], "127.0.0.6").communicate()
        clients = _get(api_session, "stats/top_clients?count=1000")["clients"]
        count = next(c["count"] for c in clients if c["ip"] == "aliasclient-0")
        data = _get(api_session, "queries?client_ip=aliasclient-0")
        assert data["recordsFiltered"] == count > 0
        assert {q["client"]["ip"] for q in data["queries"]} == {"127.0.0.6"}
        assert _get(api_session, "queries?client_ip=aliasclient-1")["recordsFiltered"] == 0
        disk, member = (_get(api_session, f"queries?disk=true&client_ip={ip}")["recordsFiltered"]
                        for ip in ("aliasclient-0", "127.0.0.6"))
        assert disk == member
        active = _get(api_session, "stats/summary")["clients"]["active"]
        assert active == _get(api_session, "info/ftl")["ftl"]["clients"]["active"]


class TestLongTermClients:

    def test_names_of_one_address(self, api_session):
        """An address with several names is one client, and queries with an
        unknown status are part of the totals. The rows are older than all
        others and have negative IDs, which no other query uses"""
        _sql("INSERT INTO client_by_id (ip, name) VALUES ('192.0.2.77', ''), ('192.0.2.77', 'host.lan'), ('192.0.2.78', '');"
             "INSERT OR IGNORE INTO domain_by_id (domain) VALUES ('long-term-names.ftl');"
             "INSERT INTO query_storage (id, timestamp, type, status, domain, client)"
             " SELECT -ROW_NUMBER() OVER (), 1500, 1, n.value, d.id, c.id"
             " FROM client_by_id c, domain_by_id d, json_each('[0,2,3]') n"
             " WHERE c.ip IN ('192.0.2.77', '192.0.2.78') AND d.domain = 'long-term-names.ftl';")
        try:
            window = "from=1000&until=2000"
            assert _get(api_session, f"stats/database/top_clients?{window}")["clients"] == [
                {"ip": "192.0.2.77", "name": "host.lan", "count": 6},
                {"ip": "192.0.2.78", "name": "", "count": 3}]
            summary = _get(api_session, f"stats/database/summary?{window}")
            assert (summary["total_clients"], summary["sum_queries"]) == (2, 9)
            assert _get(api_session, f"history/database?{window}")["history"] == [
                {"timestamp": 1200, "total": 9, "cached": 3, "blocked": 0, "forwarded": 3}]
        finally:
            _sql("DELETE FROM query_storage WHERE id < 0;"
                 "DELETE FROM client_by_id WHERE ip IN ('192.0.2.77', '192.0.2.78');"
                 "DELETE FROM domain_by_id WHERE domain = 'long-term-names.ftl';")
