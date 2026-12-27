#!/usr/bin/env bats
# Final log validation and FTL termination tests.
# This file runs AFTER both test_suite.bats and the pytest API tests
# to catch any unexpected log messages produced during the entire run.

# Load BATS libraries for enhanced testing capabilities
bats_load_library 'bats-support'
bats_load_library 'bats-assert'
load 'bats_helper.bash'

@test "No WARNING messages in FTL.log (besides known warnings)" {
  run bash -c 'grep "WARNING:" /var/log/pihole/FTL.log | grep -v -E "CAP_NET_ADMIN|CAP_NET_RAW|CAP_SYS_NICE|CAP_IPC_LOCK|CAP_CHOWN|CAP_NET_BIND_SERVICE|CAP_SYS_TIME|FTLCONF_|(negative DS reply without NS record received for ([a-z0-9-]+\.)*(ftl|icloud\.com|apple-dns\.net|in-addr\.arpa|ip6\.arpa),)|(nameserver 127.0.0.1 refused to do a recursive query)|API: Config item is invalid|API: Config item validation failed|API: Not found|API: Config items set via environment variables|API: Rate-limiting login attempts|API: You need to specify both|API: No request body data|API: Invalid request|API: Rate-limiting 2FA token requests|2FA code has already been used|API: Reused 2FA token|Invalid 2FA code from|API: Too many invalid 2FA tokens|(Teleporter import skipped )|(No web server ports configured!)|(format_dnsmasq_warn_message\(\): Buffer too small to hold plain message)"'
  refute_output
}

@test "No ERROR messages in FTL.log (besides known/intended errors)" {
  run bash -c 'grep "ERROR: " /var/log/pihole/FTL.log | grep -v -E "(index\.html)|(Failed to create shared memory object)|(FTLCONF_debug_api is not a boolean)|(FTLCONF_files_pcap)|(Failed to set|adjust time during NTP sync: Insufficient permissions)|(nlrequest error)|(Failed to read ARP cache)|(Teleporter: dns\.(hostRecord|cnameRecords|hosts|revServers)(\[|:))|(Invalid value: dns\.hosts\[1\]: invalid hostname)|(----> dns\.hosts\[1\] has been removed)|(Invalid value: webserver\.api\.excludeDomains\[1\]: not a valid regex)|(----> webserver\.api\.excludeDomains\[1\] has been removed)|(Start of webserver failed! Web interface will not be available!)|(Webserver option [0-9]+/[0-9]+: )|(Error:  \(error code 0\.0\))|(Hint: Check the webserver log at )"'
  refute_output
  # restart.bats starts the web server once while its only port is taken
  run bash -c 'grep -c "ERROR: Start of webserver failed" /var/log/pihole/FTL.log'
  assert_output "1"
}

@test "No CRIT messages in FTL.log (besides error due to starting FTL more than once)" {
  run bash -c 'grep "CRIT:" /var/log/pihole/FTL.log | grep -v "CRIT: pihole-FTL is already running"'
  refute_output
}

@test "No \"DB not available\" messages in FTL.log" {
  run bash -c 'grep -c "database not available" /var/log/pihole/FTL.log'
  assert_line --index 0 "0"
}

@test "Expected number of config file rotations" {
  # BATS:   1x pihole.toml write (dns.reply.host API PATCH)
  # BATS:   2x pihole.toml writes (webserver.interface.boxed PATCH + restore around a TCP worker fork)
  # BATS:   2x pihole.toml writes (CLI password set/remove processes)
  # BATS:   1x pihole.toml write (invalid dns.hosts entry removed on reload)
  # BATS:   4x pihole.toml writes (CLI password vs. API PATCH race, three rounds + restore)
  # pytest: 3x pihole.toml writes (password, app_pwhash, serve_all via API)
  # pytest: 2x pihole.toml writes (dns/hosts config array PUT + DELETE)
  # pytest: 2x pihole.toml writes (excludeDomains config array PUT + DELETE)
  # pytest: 2x pihole.toml writes (excludeDomains DEL character PATCH + restore)
  # pytest: 2x pihole.toml writes (dns/blocking disable + enable)
  # pytest: 4x pihole.toml writes (config PATCH round-trips: bool + int, change + restore each)
  # pytest: 2x pihole.toml writes (auth stress test password set + remove)
  # pytest: 2x pihole.toml writes (TOTP stress test secret set + remove)
  # pytest: 2x pihole.toml writes (auth security test password set + remove)
  # pytest: 2x pihole.toml writes (auth security test TOTP secret set + remove)
  # pytest: 2x pihole.toml writes (TOTP lockout test secret set + remove)
  # pytest: 5x pihole.toml writes (password changed during login: hash set, three rounds, restore)
  # pytest: 4x pihole.toml writes (Teleporter import of another password and app password, restore each)
  # pytest: 4x pihole.toml writes (v5 Teleporter import of another password: migration, restart, hash upgrade on login, restore)
  # pytest: 2x pihole.toml writes (top_domains exclude filter set + reset)
  # pytest: 3x pihole.toml writes (v5 Teleporter import migration, restart + ZIP restore)
  # pytest: 4x pihole.toml writes (v5 setupVars.conf import twice, migration + restart each)
  # pytest: 6x pihole.toml writes (v5 Teleporter import: migration, restart and restoring the config, twice)
  # restart.bats: 6x pihole.toml writes (blocking disabled permanently + enabled again, three times)
  # restart.bats: 2x pihole.toml writes (webserver.tls.cert set + restore around a certificate renewal, skipped on riscv64)
  run bash -c 'grep -c "INFO: Config file written to /etc/pihole/pihole.toml" /var/log/pihole/FTL.log'
  printf "pihole.toml write count: %s\n" "${lines[0]}"
  # On RISCV64, pytest is skipped (too slow), so only BATS writes occur
  if [[ "${CI_ARCH}" == "linux/riscv64" ]]; then
      assert_line --index 0 "14"
  else
    [[ ${lines[0]} == "71" ]]
  fi
  # CLI password set/remove trigger inotify reload but result in
  # "pihole.toml unchanged" as the in-memory config already matches
  run bash -c 'grep -c "pihole.toml unchanged" /var/log/pihole/FTL.log'
  printf "pihole.toml unchanged count: %s\n" "${lines[0]}"
  [[ ${lines[0]} -ge 2 ]]
  assert_success
  # pytest adds one: the ZIP restore drops the reverse server of the v5
  # setupVars.conf import again
  run bash -c 'grep -c "DEBUG_CONFIG: Config file written to /etc/pihole/dnsmasq.conf" /var/log/pihole/FTL.log'
  printf "dnsmasq.conf write count: %s\n" "${lines[0]}"
  if [[ "${CI_ARCH}" == "linux/riscv64" ]]; then
    assert_line --index 0 "1"
  else
    assert_line --index 0 "2"
  fi
  run bash -c 'grep -c "DEBUG_CONFIG: HOSTS file written to /etc/pihole/hosts/custom.list" /var/log/pihole/FTL.log'
  printf "custom.list write count: %s\n" "${lines[0]}"
  # On RISCV64, pytest is skipped, so only BATS writes occur (9x)
  # Otherwise, pytest dns/hosts config array PUT + DELETE add 2 more, and
  # the config restore after the first v5 Teleporter import clears dns.hosts (12x)
  if [[ "${CI_ARCH}" == "linux/riscv64" ]]; then
    assert_line --index 0 "9"
  else
    assert_line --index 0 "12"
  fi
}

@test "Blocking enabled through the config drops the verdicts recorded while it was off" {
  # PATCH /api/config and pihole.toml (written with --config here) change the
  # blocking status without /api/dns/blocking. Runs after the config file
  # rotations are counted, each change writes pihole.toml
  blocked="$(dig +short +tries=1 +time=2 gravity.ftl @127.0.0.1)"
  dig +short +tries=1 +time=2 -b 127.0.0.35 a.ftl @127.0.0.1 > /dev/null
  results=""
  for via in api cli; do
    for state in false true; do
      logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
      if [[ "${via}" == "api" ]]; then
        curl -s -X PATCH -d "{\"config\":{\"dns\":{\"blocking\":{\"active\":${state}}}}}" 127.0.0.1/api/config > /dev/null
      else
        ./pihole-FTL --config dns.blocking.active "${state}" > /dev/null
      fi
      # Enabling reloads the lists and resets the verdicts, disabling only logs
      [[ "${state}" == "true" ]] && expect="deny regex for" || expect="Blocking status is disabled"
      run bash -c "./pihole-FTL wait-for '${expect}' /var/log/pihole/FTL.log 10 ${logsize_before}"
      results="${results} ${via}-${state}:${status}:$(dig +short +tries=1 +time=2 -b 127.0.0.35 denied.ftl @127.0.0.1)"
    done
  done
  printf "blocked: %s, results:%s\n" "${blocked}" "${results}"
  [[ -n "${blocked}" && "${blocked}" != "192.168.1.3" ]]
  [[ "${results}" == " api-false:0:192.168.1.3 api-true:0:${blocked} cli-false:0:192.168.1.3 cli-true:0:${blocked}" ]]
}

@test "Query with ID 0 has been saved to the database" {
  # FTL exports queries from in-memory DB to disk after a configurable
  # delay (default 30s). Poll up to 60s for the export to complete.
  for i in $(seq 1 30); do
    run bash -c './pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db "SELECT COUNT(*) FROM queries WHERE id=0;"'
    if [[ ${lines[0]} == "1" ]]; then
      break
    fi
    sleep 2
  done
  assert_line --index 0 "1"
}

@test "Reimporting more alias-clients than the clients array holds" {
  # 600 new alias-clients are added under one lock, more than one allocation
  # step of the clients array on any architecture. Runs late as they change
  # the client counts
  run ./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db ".timeout 5000" "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x<600) INSERT INTO aliasclient (id, name) SELECT x, 'alias-' || x FROM c;"
  assert_success

  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  kill -SIGRTMIN+3 "$(cat /run/pihole-FTL.pid)"
  run bash -c "./pihole-FTL wait-for 'Imported 601 alias-clients' /var/log/pihole/FTL.log 10 $logsize_before"
  assert_success

  run bash -c "tail -c +$((logsize_before + 1)) /var/log/pihole/FTL.log | grep -c 'Trying to access client ID'"
  assert_line --index 0 "0"
  run bash -c 'kill -0 "$(cat /run/pihole-FTL.pid)"'
  assert_success
}

@test "A client's first group lookup leaves the DNS cache alone, a group change resets it" {
  # Without regex filters, a new client's groups are looked up on its first
  # query rather than when the client is created. The regex entries are
  # disabled for this test and enabled again before the checks below
  ids="$(./pihole-FTL sqlite3 /etc/pihole/gravity.db "SELECT group_concat(id) FROM domainlist WHERE type IN (2,3) AND enabled = 1;")"
  [[ -n "${ids}" ]]
  ./pihole-FTL sqlite3 /etc/pihole/gravity.db ".timeout 5000" "UPDATE domainlist SET enabled = 0 WHERE id IN (${ids});"
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  kill -SIGRTMIN "$(cat /run/pihole-FTL.pid)"
  run bash -c "./pihole-FTL wait-for 'Compiled 0 allow and 0 deny regex' /var/log/pihole/FTL.log 60 ${logsize_before}"
  assert_success

  blocked="$(dig +short +tries=1 +time=2 gravity.ftl @127.0.0.1)"
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  first="$(dig +short +tries=1 +time=2 -b 127.0.0.31 denied.ftl @127.0.0.1)"
  # The MAC puts the client into group 4, which holds no lists
  second="$(dig +short +tries=1 +time=2 -b 127.0.0.31 +ednsopt=65001:aabbccddeeff denied.ftl @127.0.0.1)"
  resets="$(tail -c +$((logsize_before + 1)) /var/log/pihole/FTL.log | grep -c 'Resetting per-client DNS cache for client ID' || true)"

  ./pihole-FTL sqlite3 /etc/pihole/gravity.db ".timeout 5000" "UPDATE domainlist SET enabled = 1 WHERE id IN (${ids});"
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  kill -SIGRTMIN "$(cat /run/pihole-FTL.pid)"
  run bash -c "./pihole-FTL wait-for 'deny regex for' /var/log/pihole/FTL.log 60 ${logsize_before}"
  assert_success

  printf "blocked: %s, first: %s, second: %s, resets: %s\n" "${blocked}" "${first}" "${second}" "${resets}"
  [[ -n "${blocked}" && "${blocked}" != "192.168.1.3" ]]
  [[ "${first}" == "${blocked}" ]]
  [[ "${second}" == "192.168.1.3" ]]
  [[ "${resets}" == "1" ]]
}

@test "A query to be dropped gets no reply over TCP either" {
  ./pihole-FTL sqlite3 /etc/pihole/gravity.db ".timeout 5000" "INSERT INTO domainlist (type, domain, enabled) VALUES (3, '^drop\.ftl\$;reply=NONE', 1);"
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  kill -SIGRTMIN "$(cat /run/pihole-FTL.pid)"
  run bash -c "./pihole-FTL wait-for 'deny regex for' /var/log/pihole/FTL.log 60 ${logsize_before}"
  assert_success

  udp="$(dig +tries=1 +time=2 drop.ftl @127.0.0.1 2>&1 || true)"
  tcp="$(dig +tcp +tries=1 +time=2 drop.ftl @127.0.0.1 2>&1 || true)"

  ./pihole-FTL sqlite3 /etc/pihole/gravity.db ".timeout 5000" "DELETE FROM domainlist WHERE domain = '^drop\.ftl\$;reply=NONE';"
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  kill -SIGRTMIN "$(cat /run/pihole-FTL.pid)"
  run bash -c "./pihole-FTL wait-for 'deny regex for' /var/log/pihole/FTL.log 60 ${logsize_before}"
  assert_success

  printf "UDP:\n%s\nTCP:\n%s\n" "${udp}" "${tcp}"
  [[ "${udp}" != *"status:"* ]]
  [[ "${tcp}" != *"status:"* ]]
}

@test "A blocked answer copied to a duplicate query counts as blocked for both" {
  before="$(grep -c ^ /var/log/pihole/FTL.log)"
  # Two identical queries without EDNS(0) from one client, sent at once. The
  # recursor holds the answer back (test/pdns/luadns.lua), so dnsmasq attaches
  # the second query to the first, and the answer is too large for either of
  # them, so both get a truncated reply through FTL_multiple_replies()
  run python3 -c '
import socket, struct
question = b"\x0cslow-blocked\x03ftl\x00" + struct.pack(">HH", 1, 1)
socks = []
for qid in (1, 2):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.52", 0))
    s.settimeout(10)
    s.sendto(struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + question, ("127.0.0.1", 53))
    socks.append(s)
for s in socks:
    print("truncated" if s.recv(4096)[2] & 0x02 else "full")'
  assert_line --index 0 "truncated"
  assert_line --index 1 "truncated"

  log="$(sed -n "${before},\$p" /var/log/pihole/FTL.log)"
  [[ "${log}" == *"DEBUG_QUERIES: **** sending reply "* ]]
  # The original and the duplicate are both blocked by the upstream's answer
  run bash -c "curl -s '127.0.0.1/api/stats/top_clients?blocked=true&count=1000' | jq '.clients[] | select(.ip == \"127.0.0.52\") | .count'"
  assert_output "2"
}

@test "A blocked answer that fits is copied to a duplicate query, too" {
  # As above, but with EDNS(0), so the answer fits and both get it in full
  run python3 -c '
import socket, struct
question = b"\x03dup\x0cslow-blocked\x03ftl\x00" + struct.pack(">HH", 1, 1)
opt = b"\x00" + struct.pack(">HHIH", 41, 1232, 0, 0)
socks = []
for qid in (1, 2):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.53", 0))
    s.settimeout(10)
    s.sendto(struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 1) + question + opt, ("127.0.0.1", 53))
    socks.append(s)
for s in socks:
    print("truncated" if s.recv(4096)[2] & 0x02 else "full")'
  assert_line --index 0 "full"
  assert_line --index 1 "full"

  # The duplicate is not left in progress but counts as blocked, too
  run bash -c "curl -s '127.0.0.1/api/stats/top_clients?blocked=true&count=1000' | jq '.clients[] | select(.ip == \"127.0.0.53\") | .count'"
  assert_output "2"
}

@test "Flushing the logs keeps older history and the overTime window" {
  # Runs after the ID 0 check above as the flush deletes the last 24 hours.
  now=$(date +%s)
  run bash -c "./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db \".timeout 5000\" \"INSERT INTO query_storage (id,timestamp,type,status,domain,client) VALUES (-10,$((now-5*86400)),1,2,0,0),(-11,$((now-3600)),1,2,0,0);\""
  assert_success
  run bash -c 'curl -s -X POST 127.0.0.1/api/action/flush/logs | jq -r .status'
  assert_line --index 0 "success"
  run bash -c './pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db ".timeout 5000" "SELECT group_concat(id) FROM query_storage WHERE id < 0;"'
  assert_line --index 0 "-10"
  # The overTime window still ends now and covers the past 24 hours
  run bash -c "curl -s 127.0.0.1/api/history | jq '.history[0].timestamp < $((now-23*3600)) and .history[-1].timestamp < $((now+2*3600))'"
  assert_line --index 0 "true"
  # Leave no negative ID behind, the ids of the restart with database.DBimport
  # disabled below would otherwise continue from it
  run bash -c './pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db ".timeout 5000" "DELETE FROM query_storage WHERE id < 0;"'
  assert_success
}

@test "A regex reply with a CNAME is NOERROR and its records are consistent" {
  # The question is 225 bytes in wire format and the target 251, so the
  # CNAME still fits into the 512 bytes of a client without EDNS, the A not
  l63="$(head -c 63 /dev/zero | tr '\0' a)"
  long="cname-trunc.${l63}.${l63}.${l63}.$(head -c 15 /dev/zero | tr '\0' d).ftl"
  target="${l63}.${l63}.${l63}.$(head -c 53 /dev/zero | tr '\0' w).ftl"
  ./pihole-FTL sqlite3 /etc/pihole/gravity.db ".timeout 5000" "INSERT INTO domainlist (type, domain, enabled) VALUES (3, '^cname-reply\.ftl\$;reply=CNAME,a.ftl', 1), (3, '^cname-ip\.ftl\$;reply=1.2.3.4;reply=CNAME,cname-target.ftl', 1), (3, '^cname-trunc\.;reply=1.2.3.4;reply=CNAME,${target}', 1);"
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  kill -SIGRTMIN "$(cat /run/pihole-FTL.pid)"
  run bash -c "./pihole-FTL wait-for 'deny regex for' /var/log/pihole/FTL.log 60 ${logsize_before}"
  assert_success

  reply="$(dig A cname-reply.ftl @127.0.0.1 2>&1)"
  ip="$(dig A cname-ip.ftl +noall +answer @127.0.0.1 2>&1)"
  trunc="$(dig A "${long}" +noedns +ignore @127.0.0.1 2>&1)"

  ./pihole-FTL sqlite3 /etc/pihole/gravity.db ".timeout 5000" "DELETE FROM domainlist WHERE domain LIKE '^cname-%';"
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  kill -SIGRTMIN "$(cat /run/pihole-FTL.pid)"
  run bash -c "./pihole-FTL wait-for 'deny regex for' /var/log/pihole/FTL.log 60 ${logsize_before}"
  assert_success

  printf "%s\n---\n%s\n---\n%s\n" "${reply}" "${ip}" "${trunc}"
  [[ "${reply}" == *"status: NOERROR"* ]]
  [[ "${reply}" =~ cname-reply\.ftl\.[[:space:]]+[0-9]+[[:space:]]+IN[[:space:]]+CNAME[[:space:]]+a\.ftl\. ]]
  # The address belongs to the target, not to the name with the CNAME
  [[ "${ip}" =~ cname-ip\.ftl\.[[:space:]]+[0-9]+[[:space:]]+IN[[:space:]]+CNAME[[:space:]]+cname-target\.ftl\. ]]
  [[ "${ip}" =~ cname-target\.ftl\.[[:space:]]+[0-9]+[[:space:]]+IN[[:space:]]+A[[:space:]]+1\.2\.3\.4 ]]
  # Truncated, the header counts only the CNAME that fit
  [[ "${trunc}" =~ flags:[a-z\ ]*\ tc ]]
  [[ "${trunc}" == *"ANSWER: 1,"* ]]
  [[ "${trunc}" != *"malformed"* ]]
}

@test "A new client's MAC address is looked up on its first query" {
  # hwlen starts at -1, which must compare below 1 on every architecture
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run dig +tries=1 +time=2 -b 127.0.0.41 A hwlen-lookup.ftl @127.0.0.1
  run bash -c "tail -c +$((logsize_before + 1)) /var/log/pihole/FTL.log | grep -c 'find_mac(\"127.0.0.41\")'"
  assert_output "1"
}

@test "A domain inside a cached CNAME chain is blocked for the clients it is denied for" {
  # cname-mid.ftl -> cname-ok.ftl -> a.ftl, with cname-ok.ftl denied only in
  # group 2 (client 127.0.0.2). 127.0.0.1 gets the chain into the cache first
  id="$(./pihole-FTL sqlite3 /etc/pihole/gravity.db ".timeout 5000" "INSERT INTO domainlist (type, domain, enabled) VALUES (1, 'cname-ok.ftl', 1) RETURNING id;")"
  ./pihole-FTL sqlite3 /etc/pihole/gravity.db ".timeout 5000" "UPDATE domainlist_by_group SET group_id = 2 WHERE domainlist_id = ${id};"
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  kill -SIGRTMIN "$(cat /run/pihole-FTL.pid)"
  run bash -c "./pihole-FTL wait-for 'deny regex for' /var/log/pihole/FTL.log 60 ${logsize_before}"
  assert_success

  first="$(dig +short A cname-mid.ftl -b 127.0.0.1 @127.0.0.1)"
  second="$(dig +short A cname-mid.ftl -b 127.0.0.2 @127.0.0.1)"

  ./pihole-FTL sqlite3 /etc/pihole/gravity.db ".timeout 5000" "DELETE FROM domainlist WHERE id = ${id};"
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  kill -SIGRTMIN "$(cat /run/pihole-FTL.pid)"
  run bash -c "./pihole-FTL wait-for 'deny regex for' /var/log/pihole/FTL.log 60 ${logsize_before}"
  assert_success

  printf "first:\n%s\nsecond:\n%s\n" "${first}" "${second}"
  [[ "${first}" == "cname-ok.ftl."$'\n'"a.ftl."$'\n'* ]]
  # From the cache, the chain ends at the denied domain, without an address
  [[ "${second}" == "cname-ok.ftl." ]]
}

@test "A failed MAC lookup is not repeated right away, and not done for ECS clients" {
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  for name in mac-1 mac-2; do
    dig +short +tries=1 +time=2 -b 127.0.0.32 "${name}.ftl" @127.0.0.1 > /dev/null
    dig +short +tries=1 +time=2 +subnet=10.0.32.1/32 "${name}-ecs.ftl" @127.0.0.1 > /dev/null
  done
  # A TCP worker only searches the ARP cache it inherited, its miss must not
  # keep the main process from asking the kernel on the next UDP query
  dig +short +tries=1 +time=2 +tcp -b 127.0.0.34 mac-tcp.ftl @127.0.0.1 > /dev/null
  dig +short +tries=1 +time=2 -b 127.0.0.34 mac-udp-1.ftl @127.0.0.1 > /dev/null
  dig +short +tries=1 +time=2 -b 127.0.0.34 mac-udp-2.ftl @127.0.0.1 > /dev/null
  run bash -c "tail -c +$((logsize_before + 1)) /var/log/pihole/FTL.log | grep -c 'find_mac(\"127.0.0.32\")'"
  assert_output "1"
  run bash -c "tail -c +$((logsize_before + 1)) /var/log/pihole/FTL.log | grep -c 'find_mac(\"10.0.32.1\")'"
  assert_output "0"
  run bash -c "tail -c +$((logsize_before + 1)) /var/log/pihole/FTL.log | grep -c 'find_mac(\"127.0.0.34\")'"
  assert_output "2"
}

@test "The reply to a duplicate of a query in flight is not logged as an unknown reply" {
  # test/slow_upstream.py answers delayed.ftl after 1.5 s. dnsmasq forwards
  # the first of two identical queries and attaches the second one to it
  python3 test/slow_upstream.py 5559 1.5 > "${BATS_TEST_TMPDIR}/slow_upstream.out" 2>&1 3>&- &
  pid=$!
  for i in $(seq 1 50); do
    grep -q ready "${BATS_TEST_TMPDIR}/slow_upstream.out" && break
    sleep 0.1
  done
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  dnsmasq_before=$(stat -c%s /var/log/pihole/pihole.log)
  dig +short +tries=1 +time=5 dup.delayed.ftl @127.0.0.1 > "${BATS_TEST_TMPDIR}/first.out" &
  first=$!
  dig +short +tries=1 +time=5 dup.delayed.ftl @127.0.0.1 > "${BATS_TEST_TMPDIR}/second.out" &
  second=$!
  wait "${first}" "${second}" || true
  kill "${pid}"
  # Queries move into the in-memory database once per second
  sleep 2

  answers="$(cat "${BATS_TEST_TMPDIR}/first.out" "${BATS_TEST_TMPDIR}/second.out")"
  duplicates="$(tail -c +$((dnsmasq_before + 1)) /var/log/pihole/pihole.log | grep -c 'reply query is duplicate' || true)"
  # debug.flags, which the warning needs, also logs each line FTL gets from
  # dnsmasq
  hooked="$(tail -c +$((logsize_before + 1)) /var/log/pihole/FTL.log | grep -c 'Processing FTL hook from .*name: "query"' || true)"
  unknown="$(tail -c +$((logsize_before + 1)) /var/log/pihole/FTL.log | grep -c 'Unknown upstream REPLY' || true)"
  statuses="$(curl -s '127.0.0.1/api/queries?domain=dup.delayed.ftl' | jq -c '[.queries[].status] | sort')"
  printf "answers: %s, duplicate replies: %s, hooked: %s, unknown replies: %s, statuses: %s\n" \
         "${answers//$'\n'/ }" "${duplicates}" "${hooked}" "${unknown}" "${statuses}"
  [[ "${answers}" == $'192.168.7.1\n192.168.7.1' ]]
  [[ "${duplicates}" == "1" ]]
  [[ "${hooked}" == "1" ]]
  [[ "${unknown}" == "0" ]]
  # The second one keeps the status it got when dnsmasq attached it
  [[ "${statuses}" == '["FORWARDED","IN_PROGRESS"]' ]]
}

@test "The EDE of an upstream reply is recorded, with and without records" {
  run bash -c "dig A ede-answer.ftl @127.0.0.1 +short"
  assert_output "192.0.2.18"
  run bash -c "dig A ede-nxdomain.ftl @127.0.0.1 | grep -c 'status: NXDOMAIN'"
  assert_output "1"

  # Queries move into the in-memory database once per second
  sleep 2
  run bash -c "curl -s '127.0.0.1/api/queries?domain=ede-answer.ftl' | jq -c '[.queries[].ede.code]'"
  assert_output "[18]"
  run bash -c "curl -s '127.0.0.1/api/queries?domain=ede-nxdomain.ftl' | jq -c '[.queries[].ede.code]'"
  assert_output "[18]"
}

@test "Setting ntp.sync.interval to 0 disables the NTP sync right away" {
  # FTL restarts and does not start the sync at all, instead of a sync that
  # is already running going on without any pause between the rounds
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  curl -s -o /dev/null --max-time 10 -X PATCH http://127.0.0.1/api/config \
       -d '{"config":{"ntp":{"sync":{"interval":0}}}}' || true
  # Wait for the end of the restart, the NTP line comes earlier in it
  run bash -c "./pihole-FTL wait-for ' -> Known forward destinations' /var/log/pihole/FTL.log 60 $logsize_before"
  assert_success
  run bash -c "tail -c +$((logsize_before + 1)) /var/log/pihole/FTL.log | grep -c 'NTP sync is disabled'"
  assert_output "1"

  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  curl -s -o /dev/null --max-time 10 -X PATCH http://127.0.0.1/api/config \
       -d '{"config":{"ntp":{"sync":{"interval":3600}}}}' || true
  run bash -c "./pihole-FTL wait-for ' -> Known forward destinations' /var/log/pihole/FTL.log 60 $logsize_before"
  assert_success
}

@test "An upstream's blocking page answered from the cache counts as blocked for every client" {
  # The first client gets the answers from upstream (or from the cache, if an
  # earlier test left them there), the second one certainly from the cache.
  # umbrella-multi.ftl mixes the blocking page with other addresses
  before="$(grep -c ^ /var/log/pihole/FTL.log)"
  for client in 127.0.0.54 127.0.0.55; do
    dig +short +tries=1 +time=2 -b "${client}" A umbrella-multi.ftl @127.0.0.1 > /dev/null
    dig +short +tries=1 +time=2 -b "${client}" AAAA umbrella.ftl @127.0.0.1 > /dev/null
  done
  log="$(sed -n "${before},\$p" /var/log/pihole/FTL.log)"
  [[ "${log}" == *"DEBUG_QUERIES: **** got cache reply: umbrella-multi.ftl is "* ]]

  # The query log is read from the in-memory database, which the database
  # thread fills once a second, also with queries still waiting for a reply
  for client in 127.0.0.54 127.0.0.55; do
    for i in $(seq 1 20); do
      run bash -c "curl -s '127.0.0.1/api/queries?client_ip=${client}' | jq -r '[.queries[] | .domain + \" \" + .type + \" \" + .status] | sort | .[]'"
      [[ "${output}" == $'umbrella-multi.ftl A EXTERNAL_BLOCKED_IP\numbrella.ftl AAAA EXTERNAL_BLOCKED_IP' ]] && break
      sleep 0.5
    done
    printf "%s:\n%s\n" "${client}" "${output}"
    assert_line --index 0 "umbrella-multi.ftl A EXTERNAL_BLOCKED_IP"
    assert_line --index 1 "umbrella.ftl AAAA EXTERNAL_BLOCKED_IP"
  done

  # An address=/.../0.0.0.0 line (test/01-pihole-tests.conf) is not an
  # upstream's answer, also not the second time it is given
  dig +short +tries=1 +time=2 -b 127.0.0.56 A address-null.ftl @127.0.0.1 > /dev/null
  run bash -c "dig +short +tries=1 +time=2 -b 127.0.0.56 A address-null.ftl @127.0.0.1"
  assert_output "0.0.0.0"
  for i in $(seq 1 20); do
    run bash -c "curl -s '127.0.0.1/api/queries?client_ip=127.0.0.56' | jq -r '.queries[] | .domain + \" \" + .status'"
    [[ "${output}" == $'address-null.ftl CACHE\naddress-null.ftl CACHE' ]] && break
    sleep 0.5
  done
  assert_output "address-null.ftl CACHE
address-null.ftl CACHE"
}

@test "Gravity action streams NUL bytes, reports a failure and refuses a second run" {
  # Stand-in for pihole -g: output with a NUL byte in it, then fail after a moment
  if [ -e /usr/local/bin/pihole ]; then
    mv /usr/local/bin/pihole /usr/local/bin/pihole.test-backup
  fi
  rm -f /tmp/gravity_started
  printf '#!/bin/sh\ntouch /tmp/gravity_started\nprintf "before\\000after\\n"\nsleep 2\nexit 3\n' > /usr/local/bin/pihole
  chmod +x /usr/local/bin/pihole
  curl -s -X POST 127.0.0.1/api/action/gravity -o /tmp/gravity_first.out &
  first=$!
  for i in $(seq 1 50); do
    [ -e /tmp/gravity_started ] && break
    sleep 0.1
  done
  run bash -c 'curl -s -o /tmp/gravity_second.out -w "%{http_code}" -X POST 127.0.0.1/api/action/gravity'
  wait "${first}"
  # Once the first run is done, a new one is accepted again
  third=$(curl -s -o /dev/null -w "%{http_code}" -X POST 127.0.0.1/api/action/gravity)
  rm -f /usr/local/bin/pihole
  if [ -e /usr/local/bin/pihole.test-backup ]; then
    mv /usr/local/bin/pihole.test-backup /usr/local/bin/pihole
  fi
  assert_output "409"
  [ "${third}" = "200" ]
  run jq -r .error.key /tmp/gravity_second.out
  assert_output "gravity_running"
  run bash -c 'tr "\000" "|" < /tmp/gravity_first.out'
  assert_output --partial "before|after"
  assert_output --partial "Gravity failed"
}

@test "The on-disk history database of database.forceDisk is not world-readable and removed on stop" {
  # Enabling it restarts FTL, which then keeps the history in files.tmp_db
  before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c 'curl -s -o /dev/null -w "%{http_code}" -X PATCH http://127.0.0.1/api/config -d "{\"config\":{\"database\":{\"forceDisk\":true}}}"'
  assert_output "200"
  run ./pihole-FTL wait-for "Web server ports:" /var/log/pihole/FTL.log 30 "$before"
  assert_success
  run stat -c %a /etc/pihole/pihole-tmp.db
  assert_output "640"

  # Disabling it restarts FTL again, the stopping instance removes the file
  before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c 'curl -s -o /dev/null -w "%{http_code}" -X PATCH http://127.0.0.1/api/config -d "{\"config\":{\"database\":{\"forceDisk\":false}}}"'
  assert_output "200"
  run ./pihole-FTL wait-for "Web server ports:" /var/log/pihole/FTL.log 30 "$before"
  assert_success
  run bash -c 'ls /etc/pihole/pihole-tmp.db*'
  assert_failure
}

@test "FTL keeps running when it cannot open its log file" {
  # With a directory in place of FTL.log every open of the file fails and FTL
  # logs to syslog instead. A list reload makes it log, the in-memory log shows
  # when the reload is done
  next=$(curl -s 127.0.0.1/api/logs/ftl | jq .nextID)
  mv /var/log/pihole/FTL.log /var/log/pihole/FTL.log.moved
  mkdir /var/log/pihole/FTL.log
  kill -SIGRTMIN "$(cat /run/pihole-FTL.pid)"
  for i in $(seq 1 60); do
    if curl -s "127.0.0.1/api/logs/ftl?nextID=${next}" | grep -q 'deny regex for'; then
      break
    fi
    sleep 0.5
  done
  run bash -c "curl -s '127.0.0.1/api/logs/ftl?nextID=${next}' | grep -c 'deny regex for'"
  logged="${output}"
  run bash -c 'kill -0 "$(cat /run/pihole-FTL.pid)"'
  alive=${status}
  rmdir /var/log/pihole/FTL.log
  mv /var/log/pihole/FTL.log.moved /var/log/pihole/FTL.log
  printf "reload logged: %s, FTL alive: %s\n" "${logged}" "${alive}"
  [[ ${logged} -ge 1 ]]
  [[ ${alive} == 0 ]]
}

@test "The gravity action does not hand FTL's sockets to the command" {
  # Stand-in for pihole -g that lists what its file descriptors point at. Those
  # of FTL's helper process waiting for it cannot be read here: FTL has file
  # capabilities, which keeps the pihole user out of the helper's /proc entry
  if [ -e /usr/local/bin/pihole ]; then
    mv /usr/local/bin/pihole /usr/local/bin/pihole.test-backup
  fi
  printf '#!/bin/sh\nfor fd in /proc/$$/fd/*; do echo "${fd##*/} $(readlink "$fd")"; done\n' > /usr/local/bin/pihole
  chmod +x /usr/local/bin/pihole
  run bash -c 'curl -s -X POST 127.0.0.1/api/action/gravity'
  rm -f /usr/local/bin/pihole
  if [ -e /usr/local/bin/pihole.test-backup ]; then
    mv /usr/local/bin/pihole.test-backup /usr/local/bin/pihole
  fi
  printf "%s\n" "${output}"
  assert_line --regexp '^1 pipe:'
  refute_output --partial "socket:"
  refute_output --partial "inotify"
}

@test "FTL terminates with message" {
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  # Kill pihole-FTL after having completed all tests
  pid=$(cat /run/pihole-FTL.pid)
  printf "Killing pihole-FTL with PID %s\n" "$pid"

  run bash -c "kill $pid"
  assert_success

  # Wait until pihole-FTL has terminated
  run bash -c "./pihole-FTL wait-for '########## FTL terminated after' /var/log/pihole/FTL.log 30 $logsize_before"
  assert_success
}

@test "Shutdown reason logged at INFO level (#2818)" {
  # Verify the shutdown path now logs at INFO level instead of DEBUG-only
  run bash -c 'grep "INFO: Shutting down (exit code" /var/log/pihole/FTL.log'
  assert_success
}

@test "SIGTERM source re-logged near final termination message (#2818)" {
  # Verify the SIGTERM sender is re-logged during cleanup so it appears
  # near the "FTL terminated" message even in truncated logs
  run bash -c 'grep "INFO: Terminated by" /var/log/pihole/FTL.log'
  assert_success

  # Verify ordering: "Terminated by" must appear AFTER "Shutting down" and
  # BEFORE the final "FTL terminated" message
  run bash -c 'grep -n "Shutting down (exit code\|Terminated by\|FTL terminated after" /var/log/pihole/FTL.log | tail -3'
  assert_line --partial --index 0 "Shutting down (exit code"
  assert_line --partial --index 1 "Terminated by"
  assert_line --partial --index 2 "FTL terminated after"
}

# Start FTL as on a first start: the suite's pihole.toml and its backups are
# put aside, and FTL runs on ports and files of its own with only the FTLCONF_
# variables below and in $1. Nothing here or in first_start_stop fails, so the
# suite's files are always put back before a test checks what it collected
first_start=/tmp/ftlconf-first-start
first_start_ftl() {
  rm -rf "${first_start}"
  mkdir -p "${first_start}/suite"
  touch "${first_start}/FTL.log"
  chown -R pihole:pihole "${first_start}"
  mv /etc/pihole/pihole.toml /etc/pihole/config_backups "${first_start}/suite/" || true
  cp -p /etc/pihole/dnsmasq.conf /etc/pihole/hosts/custom.list "${first_start}/suite/" || true
  unset "${!FTLCONF_@}"
  first_start_cli="$(FTLCONF_dns_port=5397 ./pihole-FTL --config dns.port 2> /dev/null || true)"
  su pihole -s /bin/sh -c "FTLCONF_files_log_ftl=${first_start}/FTL.log FTLCONF_files_log_webserver=${first_start}/webserver.log FTLCONF_files_log_dnsmasq=${first_start}/pihole.log FTLCONF_files_database=${first_start}/pihole-FTL.db FTLCONF_dns_port=5397 FTLCONF_webserver_port=127.0.0.1:8097 FTLCONF_misc_etc_dnsmasq_d=false FTLCONF_ntp_ipv4_active=false FTLCONF_ntp_ipv6_active=false FTLCONF_ntp_sync_active=false $1 /home/pihole/pihole-FTL" || true
  ./pihole-FTL wait-for ' -> Known forward destinations' "${first_start}/FTL.log" 60 0 > /dev/null || true
  for i in $(seq 1 60); do
    curl -s -f -m 1 -o /dev/null http://127.0.0.1:8097/api/config/dns/port && break
    sleep 0.5
  done
}

# Stop it, keep the pihole.toml it wrote and put the suite's files back
first_start_stop() {
  kill "$(cat /run/pihole-FTL.pid)" || true
  ./pihole-FTL wait-for '########## FTL terminated after' "${first_start}/FTL.log" 30 0 > /dev/null || true
  cp /etc/pihole/pihole.toml "${first_start}/pihole.toml" 2> /dev/null || true
  for f in pihole.toml config_backups; do
    if [[ -e "${first_start}/suite/${f}" ]]; then
      rm -rf "/etc/pihole/${f}"
      mv "${first_start}/suite/${f}" /etc/pihole/ || true
    fi
  done
  cp -p "${first_start}/suite/dnsmasq.conf" /etc/pihole/dnsmasq.conf || true
  cp -p "${first_start}/suite/custom.list" /etc/pihole/hosts/custom.list || true
}

@test "FTLCONF_ variables apply when FTL starts without pihole.toml" {
  # files.tmp_db names the database, which the rules a config file is held to
  # do not allow, so it is reset to its default
  first_start_ftl "FTLCONF_misc_privacylevel=2 FTLCONF_dns_upstreams='127.0.0.1#5555;127.0.0.2' FTLCONF_files_tmp_db=${first_start}/pihole-FTL.db FTLCONF_debug_config=true FTLCONF_debug_database=true"
  dns="$(dig +tries=1 +time=2 -p 5397 CHAOS TXT version.FTL @127.0.0.1 | grep -oE 'status: [A-Z]+' || true)"
  level="$(curl -s -m 5 http://127.0.0.1:8097/api/config/misc/privacylevel | jq -c '.config.misc.privacylevel' || true)"
  upstreams="$(curl -s -m 5 http://127.0.0.1:8097/api/config/dns/upstreams | jq -c '.config.dns.upstreams' || true)"
  tmp_db="$(curl -s -m 5 http://127.0.0.1:8097/api/config/files/tmp_db | jq -r '.config.files.tmp_db' || true)"
  # Only what the environment sets is forced
  forced="$(curl -s -m 5 'http://127.0.0.1:8097/api/config/misc/privacylevel?detailed=true' | jq -r '.config.misc.privacylevel.flags.env_var' || true)"
  unforced="$(curl -s -m 5 'http://127.0.0.1:8097/api/config/dns/blocking/mode?detailed=true' | jq -r '.config.dns.blocking.mode.flags.env_var' || true)"
  first_start_stop

  printf "DNS on port 5397: %s, privacy level: %s, upstreams: %s, tmp_db: %s, forced: %s/%s, CLI: %s\n" "${dns}" "${level}" "${upstreams}" "${tmp_db}" "${forced}" "${unforced}" "${first_start_cli}"
  [[ "${dns}" == "status: NOERROR" ]]
  [[ "${level}" == "2" ]]
  [[ "${upstreams}" == '["127.0.0.1#5555","127.0.0.2"]' ]]
  [[ "${tmp_db}" == "/etc/pihole/pihole-tmp.db" ]]
  [[ "${forced}" == "true" && "${unforced}" == "false" ]]
  # pihole-FTL --config still shows the plain defaults without a file
  [[ "${first_start_cli}" == "53" ]]
  # The new pihole.toml has them too, as forced through the environment
  run grep -c -x -E '#   - (dns\.port|webserver\.port|misc\.privacylevel|dns\.upstreams)' "${first_start}/pihole.toml"
  assert_output "4"
  # The log lists the variables, and the debug flags are on from the start,
  # debug.config already while the other variables are read
  run grep -c "FTLCONF environment variables found" "${first_start}/FTL.log"
  [[ ${lines[0]} -ge 1 ]]
  run grep -c "DEBUG_CONFIG: ENV FTLCONF_misc_privacylevel = 2" "${first_start}/FTL.log"
  [[ ${lines[0]} -ge 1 ]]
  run grep -c "DEBUG_DATABASE: " "${first_start}/FTL.log"
  [[ ${lines[0]} -ge 1 ]]
  # A missing file is not reported as a parse error, and the default port
  # detection leaves alone the ports the environment sets
  run grep -c "Cannot parse" "${first_start}/FTL.log"
  assert_output "0"
  run grep -c "Config initialized with webserver ports" "${first_start}/FTL.log"
  assert_output "0"
  run grep -c "Webserver ports set by environment variable" "${first_start}/FTL.log"
  assert_output "1"
}

@test "FTL writes the first pihole.toml when misc.readOnly is set through the environment" {
  # Read-only mode keeps an existing file as it is, there is none yet
  first_start_ftl "FTLCONF_misc_readOnly=true FTLCONF_misc_privacylevel=2"
  level="$(curl -s -m 5 http://127.0.0.1:8097/api/config/misc/privacylevel | jq -c '.config.misc.privacylevel' || true)"
  read_only="$(curl -s -m 5 http://127.0.0.1:8097/api/config/misc/readOnly | jq -c '.config.misc.readOnly' || true)"
  # Once it is there, it is kept: disabling blocking writes no config
  before="$(sha256sum /etc/pihole/pihole.toml 2> /dev/null || true)"
  blocking="$(curl -s -m 5 -X POST http://127.0.0.1:8097/api/dns/blocking -d '{"blocking":false}' | jq -r '.blocking' || true)"
  after="$(sha256sum /etc/pihole/pihole.toml 2> /dev/null || true)"
  first_start_stop

  printf "privacy level: %s, read-only: %s, blocking: %s\n" "${level}" "${read_only}" "${blocking}"
  [[ "${level}" == "2" && "${read_only}" == "true" ]]
  [[ "${blocking}" == "disabled" && -n "${before}" && "${before}" == "${after}" ]]
  run grep -c -x -E '#   - (misc\.privacylevel|misc\.readOnly)' "${first_start}/pihole.toml"
  assert_output "2"
  run grep -c "checksum of /etc/pihole/pihole.toml" "${first_start}/FTL.log"
  assert_output "0"
}

@test "Queries older than database.maxDBdays are deleted in the first nightly window after the start" {
  # Start FTL at 03:50 local time, after the random cleaning minute (03:10 to
  # 03:49), with 25000 queries older than 91 days in the database. They are
  # deleted 10000 at a time
  read -r hour minute <<< "$(date -u '+%H %M')"
  off=$(( (230 - 10#${hour} * 60 - 10#${minute} + 1440) % 1440 ))
  tz=$(printf 'TST-%02d:%02d' $((off / 60)) $((off % 60)))
  run bash -c "TZ=${tz} date +%H"
  assert_output "03"
  now=$(date +%s)
  run bash -c "./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db \".timeout 5000\" \"WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x<25000) INSERT INTO query_storage (id,timestamp,type,status,domain,client) SELECT -100-x,$((now-100*86400))+x,1,2,0,0 FROM c;\""
  assert_success

  logsize_restart=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c "su pihole -s /bin/sh -c 'TZ=${tz} /home/pihole/pihole-FTL'"
  assert_success
  run bash -c "./pihole-FTL wait-for ' MB, deleted ' /var/log/pihole/FTL.log 60 $logsize_restart"
  logged=$status
  tail -c +$((logsize_restart + 1)) /var/log/pihole/FTL.log > /tmp/FTL.maxdbdays.log

  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c "kill $(cat /run/pihole-FTL.pid)"
  assert_success
  run bash -c "./pihole-FTL wait-for '########## FTL terminated after' /var/log/pihole/FTL.log 30 $logsize_before"
  assert_success

  batches=$(grep -c "Deleted [0-9]* queries with timestamp" /tmp/FTL.maxdbdays.log || true)
  total=$(grep -o " MB, deleted [0-9]* of" /tmp/FTL.maxdbdays.log | head -n 1 || true)
  run bash -c './pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db ".timeout 5000" "SELECT COUNT(*) FROM query_storage WHERE id <= -100;"'
  remaining=${lines[0]}
  ./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db ".timeout 5000" "DELETE FROM query_storage WHERE id <= -100;"
  printf "batches: %s, logged: %s, left: %s\n" "${batches}" "${total}" "${remaining}"
  assert_equal "${logged}" "0"
  assert_equal "${remaining}" "0"
  assert_equal "${total}" " MB, deleted 25000 of"
  [[ ${batches} -ge 3 ]]

  # Its part of the log up to the end of the deletion
  run bash -c 'grep "WARNING:" /tmp/FTL.maxdbdays.log | grep -v -E "CAP_NET_ADMIN|CAP_NET_RAW|CAP_SYS_NICE|CAP_IPC_LOCK|CAP_CHOWN|CAP_NET_BIND_SERVICE|CAP_SYS_TIME|FTLCONF_|(negative DS reply without NS record received for ([a-z0-9-]+\.)*(ftl|icloud\.com|apple-dns\.net|in-addr\.arpa|ip6\.arpa),)|(nameserver 127.0.0.1 refused to do a recursive query)"'
  refute_output
  run bash -c 'grep "ERROR: " /tmp/FTL.maxdbdays.log | grep -v -E "(index\.html)|(Failed to create shared memory object)|(FTLCONF_debug_api is not a boolean)|(FTLCONF_files_pcap)|(Failed to set|adjust time during NTP sync: Insufficient permissions)|(nlrequest error)|(Failed to read ARP cache)"'
  refute_output
  run bash -c 'grep "CRIT:" /tmp/FTL.maxdbdays.log | grep -v "CRIT: pihole-FTL is already running"'
  refute_output
}

@test "Queries are stored with their own domain when database.DBimport is disabled" {
  # Restart FTL without importing the history. New domains must continue the
  # IDs of disk.domain_by_id instead of reusing those of older domains
  logsize_restart=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c 'su pihole -s /bin/sh -c "FTLCONF_database_DBimport=false /home/pihole/pihole-FTL"'
  assert_success
  run bash -c "./pihole-FTL wait-for ' -> Known forward destinations' /var/log/pihole/FTL.log 30 $logsize_restart"
  assert_success

  for i in $(seq 1 30); do
    if dig A dbimport-off.ftl @127.0.0.1 +tries=1 +time=1 > /dev/null; then
      break
    fi
    sleep 1
  done

  # Queries move into the in-memory database once per second, the final
  # export on termination then stores them on disk
  sleep 3
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c "kill $(cat /run/pihole-FTL.pid)"
  assert_success
  run bash -c "./pihole-FTL wait-for '########## FTL terminated after' /var/log/pihole/FTL.log 30 $logsize_before"
  assert_success

  # The log checks above ran before this restart, check its part of the log
  # with the same exclusions
  tail -c +$((logsize_restart + 1)) /var/log/pihole/FTL.log > /tmp/FTL.dbimport-off.log
  run bash -c 'grep "WARNING:" /tmp/FTL.dbimport-off.log | grep -v -E "CAP_NET_ADMIN|CAP_NET_RAW|CAP_SYS_NICE|CAP_IPC_LOCK|CAP_CHOWN|CAP_NET_BIND_SERVICE|CAP_SYS_TIME|FTLCONF_|(negative DS reply without NS record received for ([a-z0-9-]+\.)*(ftl|icloud\.com|apple-dns\.net|in-addr\.arpa|ip6\.arpa),)|(nameserver 127.0.0.1 refused to do a recursive query)"'
  refute_output
  run bash -c 'grep "ERROR: " /tmp/FTL.dbimport-off.log | grep -v -E "(index\.html)|(Failed to create shared memory object)|(FTLCONF_debug_api is not a boolean)|(FTLCONF_files_pcap)|(Failed to set|adjust time during NTP sync: Insufficient permissions)|(nlrequest error)|(Failed to read ARP cache)"'
  refute_output
  run bash -c 'grep "CRIT:" /tmp/FTL.dbimport-off.log | grep -v "CRIT: pihole-FTL is already running"'
  refute_output

  run bash -c "./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db \"SELECT COUNT(*) FROM queries WHERE domain = 'dbimport-off.ftl';\""
  printf "disk queries for dbimport-off.ftl: %s\n" "${lines[0]}"
  [[ ${lines[0]} -ge 1 ]]
}

@test "A gravity database swapped in right after a restart is loaded (#3162)" {
  # Swap like pihole -g: drop the tables of the database FTL has just opened,
  # then move the new one in. It carries the same timestamp here, so only the
  # file itself tells the two apart
  logsize_restart=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c 'su pihole -s /bin/sh -c /home/pihole/pihole-FTL'
  assert_success
  run bash -c "./pihole-FTL wait-for 'deny regex for' /var/log/pihole/FTL.log 30 $logsize_restart"
  assert_success

  logsize_swap=$(stat -c%s /var/log/pihole/FTL.log)
  cp -p /etc/pihole/gravity.db /etc/pihole/gravity_temp.db
  printf ".timeout 30000\nDROP TABLE IF EXISTS gravity;\nDROP TABLE IF EXISTS antigravity;\nVACUUM;\n" | ./pihole-FTL sqlite3 -ni /etc/pihole/gravity.db
  mv /etc/pihole/gravity.db /tmp/gravity_swapped_out.db
  mv /etc/pihole/gravity_temp.db /etc/pihole/gravity.db

  run bash -c "./pihole-FTL wait-for 'Gravity database has been replaced, reloading now' /var/log/pihole/FTL.log 5 $logsize_swap"
  assert_success
  run bash -c "./pihole-FTL wait-for 'deny regex for' /var/log/pihole/FTL.log 5 $logsize_swap"
  assert_success
  rm -f /tmp/gravity_swapped_out.db

  dig A swap.special.gravity.ftl @127.0.0.1 +tries=1 +time=2 > /dev/null
  run bash -c 'grep -c "gravity blocked swap.special.gravity.ftl is" /var/log/pihole/pihole.log'
  assert_output "1"
  run bash -c "tail -c +$((logsize_swap + 1)) /var/log/pihole/FTL.log | grep -c 'no such table'"
  assert_output "0"

  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c "kill $(cat /run/pihole-FTL.pid)"
  assert_success
  run bash -c "./pihole-FTL wait-for '########## FTL terminated after' /var/log/pihole/FTL.log 30 $logsize_before"
  assert_success
}

@test "A gravity database whose timestamp changes in place is reloaded each time" {
  # The update keeps the size of the file, only its modification time tells
  # FTL to read the timestamp again
  logsize_restart=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c 'su pihole -s /bin/sh -c /home/pihole/pihole-FTL'
  assert_success
  run bash -c "./pihole-FTL wait-for 'deny regex for' /var/log/pihole/FTL.log 30 $logsize_restart"
  assert_success

  for round in 1 2; do
    size_before=$(stat -c%s /etc/pihole/gravity.db)
    logsize_update=$(stat -c%s /var/log/pihole/FTL.log)
    printf ".timeout 30000\nUPDATE info SET value = CAST(value AS INTEGER) + 1 WHERE property = 'updated';\n" | ./pihole-FTL sqlite3 -ni /etc/pihole/gravity.db
    assert_equal "$(stat -c%s /etc/pihole/gravity.db)" "${size_before}"
    run bash -c "./pihole-FTL wait-for 'Gravity database has been updated, reloading now' /var/log/pihole/FTL.log 5 $logsize_update"
    assert_success
    # The reload follows in the database thread and reads the timestamp again
    # when it opens the database. Let it finish before the next update, or the
    # reload reads that one as well, and FTL never sees it as a change
    run bash -c "./pihole-FTL wait-for 'deny regex for' /var/log/pihole/FTL.log 30 $logsize_update"
    assert_success
  done

  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c "kill $(cat /run/pihole-FTL.pid)"
  assert_success
  run bash -c "./pihole-FTL wait-for '########## FTL terminated after' /var/log/pihole/FTL.log 30 $logsize_before"
  assert_success
}

@test "Pi-hole PTR records are generated once per address, however it is spelled" {
  # Start FTL afresh so no record exists yet, and ask for a non-canonical
  # spelling first: the record must still answer the canonical name. Further
  # spellings (leading zeros, extra leading labels) must not add records
  addr=$(ip -4 -o address show scope global | awk '{print $4}' | cut -d/ -f1 | head -n1)
  [ -n "${addr}" ]
  IFS=. read -r a b c d <<< "${addr}"
  logsize_restart=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c 'su pihole -s /bin/sh -c /home/pihole/pihole-FTL'
  assert_success
  run bash -c "./pihole-FTL wait-for ' -> Known forward destinations' /var/log/pihole/FTL.log 30 $logsize_restart"
  assert_success
  for i in $(seq 1 30); do
    if dig A ptr.ftl @127.0.0.1 +tries=1 +time=1 > /dev/null; then
      break
    fi
    sleep 1
  done

  dig +tries=1 +time=2 PTR "0${d}.0${c}.0${b}.0${a}.in-addr.arpa" @127.0.0.1 > /dev/null
  run dig +tries=1 +time=2 -x "${addr}" @127.0.0.1 +short
  assert_output "pi.hole."
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  for name in "00${d}.${c}.${b}.${a}" "9.${d}.${c}.${b}.${a}" "7.9.${d}.${c}.${b}.${a}" "${d}.${c}.${b}.${a}"; do
    dig +tries=1 +time=2 PTR "${name}.in-addr.arpa" @127.0.0.1 > /dev/null
  done
  run bash -c "tail -c +$((logsize_before + 1)) /var/log/pihole/FTL.log | grep -c 'Generating PTR record'"
  assert_output "0"

  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c "kill $(cat /run/pihole-FTL.pid)"
  assert_success
  run bash -c "./pihole-FTL wait-for '########## FTL terminated after' /var/log/pihole/FTL.log 30 $logsize_before"
  assert_success
}

@test "Raising misc.privacylevel at runtime hides known domains and clients in the database" {
  logsize_restart=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c 'su pihole -s /bin/sh -c /home/pihole/pihole-FTL'
  assert_success
  run bash -c "./pihole-FTL wait-for ' -> Known forward destinations' /var/log/pihole/FTL.log 30 $logsize_restart"
  assert_success
  for i in $(seq 1 30); do
    if dig A privacy-known.ftl @127.0.0.1 +tries=1 +time=1 > /dev/null; then
      break
    fi
    sleep 1
  done
  # Queries move into the in-memory database once per second
  sleep 2

  # Raising the level does not restart FTL. Every query from the next full
  # second on carries the new level
  run bash -c 'curl -s -o /dev/null -w "%{http_code}" -X PATCH http://127.0.0.1/api/config -H "Content-Type: application/json" -d "{\"config\":{\"misc\":{\"privacylevel\":1}}}"'
  assert_output "200"
  level1=$(( $(date +%s) + 1 ))
  sleep 2
  dig A privacy-known.ftl @127.0.0.1 +tries=1 +time=2 > /dev/null
  run bash -c 'curl -s -o /dev/null -w "%{http_code}" -X PATCH http://127.0.0.1/api/config -H "Content-Type: application/json" -d "{\"config\":{\"misc\":{\"privacylevel\":2}}}"'
  assert_output "200"
  level2=$(( $(date +%s) + 1 ))
  sleep 2
  dig A privacy-known.ftl @127.0.0.1 +tries=1 +time=2 > /dev/null
  sleep 2

  # The final export on termination stores everything on disk
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c "kill $(cat /run/pihole-FTL.pid)"
  assert_success
  run bash -c "./pihole-FTL wait-for '########## FTL terminated after' /var/log/pihole/FTL.log 30 $logsize_before"
  assert_success
  run ./pihole-FTL --config misc.privacylevel 0
  assert_success

  run bash -c "./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db \"SELECT (SELECT COUNT(*) FROM queries WHERE domain = 'privacy-known.ftl'), (SELECT COUNT(*) FROM queries WHERE timestamp >= ${level1} AND domain = 'privacy-known.ftl'), (SELECT COUNT(*) FROM queries WHERE timestamp >= ${level1} AND domain = 'hidden'), (SELECT COUNT(*) FROM queries WHERE timestamp >= ${level2} AND client = '127.0.0.1'), (SELECT COUNT(*) FROM queries WHERE timestamp >= ${level2} AND client = '0.0.0.0');\""
  printf "named, named after level 1, hidden, client after level 2, hidden client: %s\n" "${lines[0]}"
  IFS='|' read -r named named_hidden hidden client_shown client_hidden <<< "${lines[0]}"
  [[ ${named} -ge 1 ]]
  [[ ${named_hidden} == 0 ]]
  [[ ${hidden} -ge 2 ]]
  [[ ${client_shown} == 0 ]]
  [[ ${client_hidden} -ge 1 ]]

  tail -c +$((logsize_restart + 1)) /var/log/pihole/FTL.log > /tmp/FTL.privacylevel.log
  run bash -c 'grep "ERROR: " /tmp/FTL.privacylevel.log | grep -v -E "(index\.html)|(Failed to create shared memory object)|(FTLCONF_debug_api is not a boolean)|(FTLCONF_files_pcap)|(Failed to set|adjust time during NTP sync: Insufficient permissions)|(nlrequest error)|(Failed to read ARP cache)"'
  refute_output
  run bash -c 'grep "CRIT:" /tmp/FTL.privacylevel.log | grep -v "CRIT: pihole-FTL is already running"'
  refute_output
}

@test "Queries recorded at misc.privacylevel 3 are not stored after the level is lowered" {
  logsize_restart=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c 'su pihole -s /bin/sh -c /home/pihole/pihole-FTL'
  assert_success
  run bash -c "./pihole-FTL wait-for ' -> Known forward destinations' /var/log/pihole/FTL.log 30 $logsize_restart"
  assert_success
  for i in $(seq 1 30); do
    if dig A privacy-maximum.ftl @127.0.0.1 +tries=1 +time=1 > /dev/null; then
      break
    fi
    sleep 1
  done
  # Queries move into the in-memory database once per second
  sleep 2

  # Raising the level does not restart FTL. Every query from the next full
  # second on is recorded in maximum privacy mode
  run bash -c 'curl -s -o /dev/null -w "%{http_code}" -X PATCH http://127.0.0.1/api/config -H "Content-Type: application/json" -d "{\"config\":{\"misc\":{\"privacylevel\":3}}}"'
  assert_output "200"
  level3=$(( $(date +%s) + 1 ))
  sleep 2
  total_before=$(curl -s 127.0.0.1/api/stats/summary | jq '.queries.total')
  for i in 1 2 3; do
    dig A privacy-maximum.ftl @127.0.0.1 +tries=1 +time=2 > /dev/null
  done
  total_after=$(curl -s 127.0.0.1/api/stats/summary | jq '.queries.total')
  sleep 2

  # Lowering the level restarts FTL. The stopping instance exports the queries
  # that may still receive a reply with the lowered level in place
  logsize_lower=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c 'curl -s -o /dev/null -w "%{http_code}" -X PATCH http://127.0.0.1/api/config -H "Content-Type: application/json" -d "{\"config\":{\"misc\":{\"privacylevel\":0}}}"'
  assert_output "200"
  run bash -c "./pihole-FTL wait-for 'queries from the long-term database' /var/log/pihole/FTL.log 30 $logsize_lower"
  assert_success
  for i in $(seq 1 30); do
    if dig A privacy-maximum.ftl @127.0.0.1 +tries=1 +time=1 > /dev/null; then
      break
    fi
    sleep 1
  done

  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c "kill $(cat /run/pihole-FTL.pid)"
  assert_success
  run bash -c "./pihole-FTL wait-for '########## FTL terminated after' /var/log/pihole/FTL.log 30 $logsize_before"
  assert_success

  # They are counted, but none of them is on disk
  run bash -c "./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db \"SELECT (SELECT COUNT(*) FROM queries WHERE domain = 'privacy-maximum.ftl'), (SELECT COUNT(*) FROM queries WHERE timestamp >= ${level3} AND domain = 'hidden');\""
  printf "counted at level 3: %s, named and hidden on disk: %s\n" "$((total_after - total_before))" "${lines[0]}"
  IFS='|' read -r named hidden <<< "${lines[0]}"
  [[ $((total_after - total_before)) -ge 3 ]]
  [[ ${named} -ge 1 ]]
  [[ ${hidden} == 0 ]]

  tail -c +$((logsize_restart + 1)) /var/log/pihole/FTL.log > /tmp/FTL.privacylevel3.log
  run bash -c 'grep "WARNING:" /tmp/FTL.privacylevel3.log | grep -v -E "CAP_NET_ADMIN|CAP_NET_RAW|CAP_SYS_NICE|CAP_IPC_LOCK|CAP_CHOWN|CAP_NET_BIND_SERVICE|CAP_SYS_TIME|FTLCONF_|(negative DS reply without NS record received for ([a-z0-9-]+\.)*(ftl|icloud\.com|apple-dns\.net|in-addr\.arpa|ip6\.arpa),)|(nameserver 127.0.0.1 refused to do a recursive query)"'
  refute_output
  run bash -c 'grep "ERROR: " /tmp/FTL.privacylevel3.log | grep -v -E "(index\.html)|(Failed to create shared memory object)|(FTLCONF_debug_api is not a boolean)|(FTLCONF_files_pcap)|(Failed to set|adjust time during NTP sync: Insufficient permissions)|(nlrequest error)|(Failed to read ARP cache)"'
  refute_output
  run bash -c 'grep "CRIT:" /tmp/FTL.privacylevel3.log | grep -v "CRIT: pihole-FTL is already running"'
  refute_output
}

@test "A query stored with type 100 (DNS type 0) is imported into shared memory" {
  # Unmapped query types are stored as 100 + the DNS type, so 100 is a query
  # of type 0, written like this by older versions. It shows as TYPE0
  now=$(date +%s)
  run bash -c "./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db \".timeout 5000\" \"INSERT OR IGNORE INTO domain_by_id (domain) VALUES ('type0.import.ftl'); INSERT OR IGNORE INTO client_by_id (ip, name) VALUES ('10.0.100.0', ''); INSERT INTO query_storage (timestamp, type, status, domain, client) SELECT $((now - 60)), 100, 3, d.id, c.id FROM domain_by_id d, client_by_id c WHERE d.domain = 'type0.import.ftl' AND c.ip = '10.0.100.0' AND c.name = '';\""
  assert_success

  logsize_restart=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c 'su pihole -s /bin/sh -c /home/pihole/pihole-FTL'
  assert_success
  run bash -c "./pihole-FTL wait-for 'queries from the long-term database' /var/log/pihole/FTL.log 30 $logsize_restart"
  assert_success
  run bash -c "curl -s '127.0.0.1/api/queries?domain=type0.import.ftl' | jq -c '[.queries[] | [.type, .client.ip]]'"
  assert_output '[["TYPE0","10.0.100.0"]]'
  # It is counted in shared memory as well: every row read from the disk
  # is imported, the domain is in the top list with its one query, and the
  # query types count it as OTHER, as the long-term statistics do
  run bash -c "curl -s '127.0.0.1/api/stats/top_domains?count=100000' | jq -c '[.domains[] | select(.domain == \"type0.import.ftl\") | .count]'"
  assert_output '[1]'
  other=$(./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db ".timeout 5000" "SELECT COUNT(*) FROM query_storage WHERE type >= 100 AND timestamp > $((now - 86400));")
  run bash -c "curl -s 127.0.0.1/api/stats/query_types | jq '.types.OTHER'"
  assert_output "${other}"
  tail -c +$((logsize_restart + 1)) /var/log/pihole/FTL.log > /tmp/FTL.type0.log
  disk=$(grep -oE 'Imported [0-9]+ queries from the on-disk database' /tmp/FTL.type0.log | grep -oE '[0-9]+')
  shm=$(grep -oE 'Imported [0-9]+ queries from the long-term database' /tmp/FTL.type0.log | grep -oE '[0-9]+')
  printf "imported from disk: %s, into shared memory: %s\n" "${disk}" "${shm}"
  [[ -n "${disk}" ]]
  assert_equal "${shm}" "${disk}"

  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c "kill $(cat /run/pihole-FTL.pid)"
  assert_success
  run bash -c "./pihole-FTL wait-for '########## FTL terminated after' /var/log/pihole/FTL.log 30 $logsize_before"
  assert_success
  ./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db ".timeout 5000" "DELETE FROM query_storage WHERE type = 100; DELETE FROM domain_by_id WHERE domain = 'type0.import.ftl'; DELETE FROM client_by_id WHERE ip = '10.0.100.0';"

  # No "TYPE should not be 100" and no rows missing from the import
  run bash -c 'grep "WARNING:" /tmp/FTL.type0.log | grep -v -E "CAP_NET_ADMIN|CAP_NET_RAW|CAP_SYS_NICE|CAP_IPC_LOCK|CAP_CHOWN|CAP_NET_BIND_SERVICE|CAP_SYS_TIME|FTLCONF_|(negative DS reply without NS record received for ([a-z0-9-]+\.)*(ftl|icloud\.com|apple-dns\.net|in-addr\.arpa|ip6\.arpa),)|(nameserver 127.0.0.1 refused to do a recursive query)"'
  refute_output
  run bash -c 'grep "ERROR: " /tmp/FTL.type0.log | grep -v -E "(index\.html)|(Failed to create shared memory object)|(FTLCONF_debug_api is not a boolean)|(FTLCONF_files_pcap)|(Failed to set|adjust time during NTP sync: Insufficient permissions)|(nlrequest error)|(Failed to read ARP cache)"'
  refute_output
  run bash -c 'grep "CRIT:" /tmp/FTL.type0.log | grep -v "CRIT: pihole-FTL is already running"'
  refute_output
}

# Start FTL and wait until its API answers
sessions_start_ftl() {
  su pihole -s /bin/sh -c /home/pihole/pihole-FTL || true
  for i in $(seq 1 60); do
    [[ "$(curl -s -m 1 -o /dev/null -w '%{http_code}' http://127.0.0.1/api/auth)" != "000" ]] && break
    sleep 0.5
  done
}

sessions_stop_ftl() {
  local logsize
  logsize=$(stat -c%s /var/log/pihole/FTL.log)
  kill "$(cat /run/pihole-FTL.pid)" || true
  ./pihole-FTL wait-for '########## FTL terminated after' /var/log/pihole/FTL.log 30 "${logsize}" > /dev/null || true
}

@test "Sessions stored at shutdown are not restored once the password changed while FTL was stopped" {
  ./pihole-FTL --config webserver.api.password SESSIONS_PW1 > /dev/null
  sessions_start_ftl
  sid="$(curl -s -X POST 127.0.0.1/api/auth -d '{"password":"SESSIONS_PW1"}' | jq -r '.session.sid')"
  sessions_stop_ftl

  # A restart alone keeps the session
  sessions_start_ftl
  kept="$(curl -s -o /dev/null -w '%{http_code}' -H "X-FTL-SID: ${sid}" 127.0.0.1/api/auth)"
  sessions_stop_ftl

  logsize_change=$(stat -c%s /var/log/pihole/FTL.log)
  ./pihole-FTL --config webserver.api.password SESSIONS_PW2 > /dev/null
  sessions_start_ftl
  dropped="$(curl -s -o /dev/null -w '%{http_code}' -H "X-FTL-SID: ${sid}" 127.0.0.1/api/auth)"
  sessions_stop_ftl
  tail -c +$((logsize_change + 1)) /var/log/pihole/FTL.log > /tmp/FTL.sessions.log
  ./pihole-FTL --config webserver.api.password "" > /dev/null

  printf "after a restart: %s, after a password change while stopped: %s\n" "${kept}" "${dropped}"
  [[ -n "${sid}" && "${sid}" != "null" ]]
  assert_equal "${kept}" "200"
  assert_equal "${dropped}" "401"
  run grep -c "INFO: Not restoring 1 API session, they were stored for a different password" /tmp/FTL.sessions.log
  assert_output "1"
}

@test "Sessions stored without a credentials fingerprint are not restored" {
  ./pihole-FTL --config webserver.api.password SESSIONS_PW1 > /dev/null
  sessions_start_ftl
  sid="$(curl -s -X POST 127.0.0.1/api/auth -d '{"password":"SESSIONS_PW1"}' | jq -r '.session.sid')"
  sessions_stop_ftl

  # As stored by a version before the fingerprint
  ./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db ".timeout 5000" "DELETE FROM ftl WHERE id = 3;"
  logsize=$(stat -c%s /var/log/pihole/FTL.log)
  sessions_start_ftl
  dropped="$(curl -s -o /dev/null -w '%{http_code}' -H "X-FTL-SID: ${sid}" 127.0.0.1/api/auth)"
  sessions_stop_ftl
  tail -c +$((logsize + 1)) /var/log/pihole/FTL.log > /tmp/FTL.sessions-old.log
  ./pihole-FTL --config webserver.api.password "" > /dev/null

  [[ -n "${sid}" && "${sid}" != "null" ]]
  assert_equal "${dropped}" "401"
  run grep -c "INFO: Not restoring 1 API session, they were stored by an older version of FTL" /tmp/FTL.sessions-old.log
  assert_output "1"
}

@test "A TCP query keeps its client when dnsmasq adds an ECS option of its own" {
  # With a full-length address, add-subnet makes dnsmasq add the same ECS
  # option to every query. FTL has to see what the client sent, like for UDP
  saved="$(./pihole-FTL --config misc.dnsmasq_lines)"
  run ./pihole-FTL --config misc.dnsmasq_lines '["add-subnet=192.0.2.77/32"]'
  assert_success
  logsize_restart=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c 'su pihole -s /bin/sh -c /home/pihole/pihole-FTL'
  assert_success
  run bash -c "./pihole-FTL wait-for 'deny regex for' /var/log/pihole/FTL.log 30 $logsize_restart"
  assert_success

  dig +tries=1 +time=2 A ecs-udp.ftl @127.0.0.1 > /dev/null || true
  dig +tcp +tries=1 +time=2 A ecs-tcp.ftl @127.0.0.1 > /dev/null || true
  # Queries move into the in-memory database once per second
  sleep 2
  udp="$(curl -s '127.0.0.1/api/queries?domain=ecs-udp.ftl' | jq -c '[.queries[].client.ip]')"
  tcp="$(curl -s '127.0.0.1/api/queries?domain=ecs-tcp.ftl' | jq -c '[.queries[].client.ip]')"

  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c "kill $(cat /run/pihole-FTL.pid)"
  assert_success
  run bash -c "./pihole-FTL wait-for '########## FTL terminated after' /var/log/pihole/FTL.log 30 $logsize_before"
  assert_success
  run ./pihole-FTL --config misc.dnsmasq_lines "${saved}"
  assert_success

  printf "UDP: %s, TCP: %s\n" "${udp}" "${tcp}"
  [[ "${udp}" == '["127.0.0.1"]' ]]
  [[ "${tcp}" == '["127.0.0.1"]' ]]
}

@test "A regex CNAME reply keeps its target while the string pool grows" {
  # Each query adds a long name to the string pool, which moves when it grows.
  # The target has no address, so its reply is logged before the CNAME is
  # added. The second round blocks the names during CNAME inspection
  ./pihole-FTL sqlite3 /etc/pihole/gravity.db "INSERT INTO domainlist (type, domain, enabled) VALUES (3, '\.cname-reply\.ftl\$;reply=CNAME,cname-target.invalid', 1);"
  logsize_restart=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c 'su pihole -s /bin/sh -c /home/pihole/pihole-FTL'
  assert_success
  run bash -c "./pihole-FTL wait-for 'deny regex for' /var/log/pihole/FTL.log 30 $logsize_restart"
  assert_success
  pid=$(cat /run/pihole-FTL.pid)
  for i in $(seq 1 30); do
    if dig A cname-ready.ftl @127.0.0.1 +tries=1 +time=1 > /dev/null; then
      break
    fi
    sleep 1
  done

  long=$(printf 'x%.0s' $(seq 56))
  results=""
  for round in direct inspect; do
    logsize_round=$(stat -c%s /var/log/pihole/FTL.log)
    replies=0
    # 300 queries in batches of 25, FTL has to be alive after each batch
    for first in $(seq 1 25 300); do
      for i in $(seq "${first}" $((first + 24))); do
        if [[ ${round} == direct ]]; then
          echo "${i}.${long}.${long}.${long}.${long}.cname-reply.ftl"
        else
          echo "${i}.cname-inspect.ftl"
        fi
      done > /tmp/cname-reply.names
      n=$(dig +noall +answer +tries=1 +time=1 -f /tmp/cname-reply.names @127.0.0.1 | awk '$4 == "CNAME" && $5 == "cname-target.invalid."' | wc -l)
      replies=$((replies + n))
      kill -0 "${pid}" 2> /dev/null || break
    done
    resized=$(tail -c +$((logsize_round + 1)) /var/log/pihole/FTL.log | grep -c 'Resizing "[^"]*-strings"' || true)
    results="${results} ${round}:${replies}:${resized}"
  done

  kill -0 "${pid}" 2> /dev/null && alive=0 || alive=1
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  kill "${pid}" 2> /dev/null || true
  ./pihole-FTL wait-for '########## FTL terminated after' /var/log/pihole/FTL.log 30 "${logsize_before}" > /dev/null || true
  ./pihole-FTL sqlite3 /etc/pihole/gravity.db "DELETE FROM domainlist WHERE domain = '\.cname-reply\.ftl\$;reply=CNAME,cname-target.invalid';"
  rm -f /tmp/cname-reply.names

  # Replies with the target and string pool resizes per round
  printf "FTL alive: %s, results:%s\n" "${alive}" "${results}"
  [[ ${alive} == 0 ]]
  [[ ${results} =~ ^\ direct:300:[1-9][0-9]*\ inspect:300:[1-9][0-9]*$ ]]
}

# The GC thread stores the message within a second
wait_for_log_file_message() {
  local message=""
  for i in $(seq 1 50); do
    message=$(curl -s -m 5 127.0.0.1/api/info/messages | jq -r '.messages[] | select(.type == "LOG_FILE") | .plain' || true)
    [[ -n "${message}" ]] && break
    sleep 0.1
  done
  printf "%s" "${message}"
}

@test "A full disk under pihole.log is shown once in the diagnosis messages" {
  logsize_restart=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c 'su pihole -s /bin/sh -c /home/pihole/pihole-FTL'
  assert_success
  run bash -c "./pihole-FTL wait-for 'deny regex for' /var/log/pihole/FTL.log 30 $logsize_restart"
  assert_success
  for i in $(seq 1 30); do
    dig +short +tries=1 +time=1 full-ready.ftl @127.0.0.1 > /dev/null && break
    sleep 1
  done
  logsize_ftl=$(stat -c%s /var/log/pihole/FTL.log)

  # A copy of /dev/full in place of pihole.log fails every write with ENOSPC
  # once SIGUSR2 has reopened it
  mv /var/log/pihole/pihole.log /var/log/pihole/pihole.log.saved
  mknod -m 0640 /var/log/pihole/pihole.log c 1 7
  chown pihole:pihole /var/log/pihole/pihole.log
  kill -USR2 "$(cat /run/pihole-FTL.pid)" || true
  for i in $(seq 1 20); do
    dig +short +tries=1 +time=2 "full-${i}.ftl" @127.0.0.1 > /dev/null || true
  done
  message=$(wait_for_log_file_message)
  # Lines dnsmasq sends to syslog after giving up add no further message
  for i in $(seq 21 40); do
    dig +short +tries=1 +time=2 "full-${i}.ftl" @127.0.0.1 > /dev/null || true
  done
  sleep 1.5
  warnings=$(tail -c +$((logsize_ftl + 1)) /var/log/pihole/FTL.log | grep -c 'WARNING: Writing to /var/log/pihole/pihole.log failed' || true)

  # Queries are logged again once pihole.log is reopened
  rm -f /var/log/pihole/pihole.log
  mv /var/log/pihole/pihole.log.saved /var/log/pihole/pihole.log
  logsize_dnsmasq=$(stat -c%s /var/log/pihole/pihole.log)
  kill -USR2 "$(cat /run/pihole-FTL.pid)" || true
  recovered=1
  for i in $(seq 1 10); do
    dig +short +tries=1 +time=2 recovered.ftl @127.0.0.1 > /dev/null || true
    if tail -c +$((logsize_dnsmasq + 1)) /var/log/pihole/pihole.log | grep -q 'query\[A\] recovered\.ftl '; then
      recovered=0
      break
    fi
    sleep 0.2
  done

  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  kill "$(cat /run/pihole-FTL.pid)" || true
  stopped=0
  ./pihole-FTL wait-for '########## FTL terminated after' /var/log/pihole/FTL.log 30 "${logsize_before}" > /dev/null || stopped=$?

  printf "diagnosis message: %s\n" "${message}"
  printf "warnings in FTL.log: %s\n" "${warnings}"
  printf "recovered: %s, stopped: %s\n" "${recovered}" "${stopped}"
  [[ "${message}" == "Writing to /var/log/pihole/pihole.log failed: No space left on device" ]]
  [[ ${warnings} == 1 ]]
  [[ ${recovered} == 0 && ${stopped} == 0 ]]
}
