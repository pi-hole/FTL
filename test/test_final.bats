#!/usr/bin/env bats
# Final log validation and FTL termination tests.
# This file runs AFTER both test_suite.bats and the pytest API tests
# to catch any unexpected log messages produced during the entire run.

# Load BATS libraries for enhanced testing capabilities
bats_load_library 'bats-support'
bats_load_library 'bats-assert'
load 'bats_helper.bash'

# A value forced through the environment stays in pihole.toml, so the file is put
# back after every test that starts FTL itself
setup() {
  if ! pidof pihole-FTL > /dev/null; then
    cp -p /etc/pihole/pihole.toml "${BATS_TEST_TMPDIR}/pihole.toml"
  fi
}

teardown() {
  if [[ -e "${BATS_TEST_TMPDIR}/pihole.toml" ]]; then
    cp -p "${BATS_TEST_TMPDIR}/pihole.toml" /etc/pihole/pihole.toml
  fi
}

@test "No WARNING messages in FTL.log (besides known warnings)" {
  run bash -c 'grep "WARNING:" /var/log/pihole/FTL.log | grep -v -E "CAP_NET_ADMIN|CAP_NET_RAW|CAP_SYS_NICE|CAP_IPC_LOCK|CAP_CHOWN|CAP_NET_BIND_SERVICE|CAP_SYS_TIME|FTLCONF_|(negative DS reply without NS record received for ([a-z0-9-]+\.)*(ftl|icloud\.com|apple-dns\.net|in-addr\.arpa|ip6\.arpa),)|(nameserver 127.0.0.1 refused to do a recursive query)|API: Config item is invalid|API: Config item validation failed|API: Not found|API: Config items set via environment variables|API: Rate-limiting login attempts|API: You need to specify both|API: No request body data|API: Invalid request|API: Rate-limiting 2FA token requests|2FA code has already been used|API: Reused 2FA token|Invalid 2FA code from|API: Too many invalid 2FA tokens|(Teleporter import skipped )|(SSL/TLS certificate .* does not match domain "long-name-for-truncation-test-purpose-xxxxxxxxxxxxxxx\.long-name-for-truncation-test-purpose-yyyyyyyyyyyyyyy\.pi\.hole")|(Ignoring malformed TLS entry .(44s3|443xs|192\.168\.1\.256:443s). in webserver\.port)|(No web server ports configured!)|(format_dnsmasq_warn_message\(\): Buffer too small to hold plain message)|(cluster: the other nodes answer but do not accept this one)|(New dnsmasq configuration is not valid \(dnsmasq: CNAME loop involving (target\.)?loop\.ftl\))|(dotdoh: (QUIC handshake with (wrong\.pi\.hole|pi\.hole \(two-addresses\.ftl)|connect to 127\.0\.0\.1#9 failed))|(API: Invalid configuration)|(cluster: gravity exited with status 1)|(cluster: lists were taken but not rebuilt)"'
  refute_output
}

@test "No ERROR messages in FTL.log (besides known/intended errors)" {
  # webserver_tls_ports.bats starts the web server with every port of
  # 8085o,[::]:8085o taken, the thread that logs that failure logs its options
  # as errors, too
  run bash -c 'tid=$(grep -oE "\[[0-9]+/T[0-9]+\] ERROR: Webserver option [0-9]+/[0-9]+: listening_ports=8085o," /var/log/pihole/FTL.log | cut -d" " -f1); grep "ERROR: " /var/log/pihole/FTL.log | grep -v -F "${tid:-no such thread}" | grep -v -E "(index\.html)|(Failed to create shared memory object)|(FTLCONF_debug_api is not a boolean)|(FTLCONF_files_pcap)|(Failed to set|adjust time during NTP sync: Insufficient permissions)|(nlrequest error)|(Failed to read ARP cache)|(Teleporter: dns\.(hostRecord|cnameRecords|hosts|revServers)(\[|:))|(FOREIGN KEY constraint failed; \[INSERT INTO domainlist_by_group )|(UNIQUE constraint failed: domainlist\.domain, domainlist\.type; \[INSERT INTO domainlist )|(statement aborts at [0-9]+: pytest; )|(Invalid value: dns\.hosts\[1\]: invalid hostname)|(----> dns\.hosts\[1\] has been removed)|(Invalid value: webserver\.api\.excludeDomains\[1\]: not a valid regex)|(----> webserver\.api\.excludeDomains\[1\] has been removed)|(Start of webserver failed! Web interface will not be available!)|(Webserver option [0-9]+/[0-9]+: )|(Error:  \(error code 0\.0\))|(Hint: Check the webserver log at )|(Terminator: bind\(\) to 192\.0\.2\.1#9444 failed)|(Terminator: loading TLS certificate/key failed)|(Failed to reload TLS certificate )|(Could not extract a TLS port from .80o,\[::\]:80o,8081r,192\.168\.1\.256:443s,44s3.)|(ZIP TOML file is not valid: \(line [0-9]+\) (while parsing array: array too large|number too long))|(Invalid value: dns\.hosts: array too large \(16389 entries, limit 16384\))|(----> dns\.hosts has been truncated to the first 16384 entries \(dropped 5\))|(The configuration was applied but could not be written to /etc/pihole/pihole\.toml)|(Cannot parse config file: \(line [0-9]+\) missing right-bracket)"'
  refute_output
}

@test "The web server start blocked by restart.bats is logged once" {
  # restart.bats starts the web server once while its only port is taken. Not
  # one of the log checks the cluster job runs, as restart.bats is not part of it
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
  # BATS:   2x pihole.toml writes (dns.ignoreLocalhost API PATCH on + off)
  # BATS:   2x pihole.toml writes (webserver.interface.boxed PATCH + restore around a TCP worker fork)
  # BATS:   1x pihole.toml write (invalid dns.hosts entry removed on reload)
  # BATS:   4x pihole.toml writes (CLI password vs. API PATCH race, three rounds + restore)
  # BATS:   1x pihole.toml write (dns.specialDomains.designatedResolver mode changes)
  # pytest: 3x pihole.toml writes (password, app_pwhash, serve_all via API)
  # pytest: 2x pihole.toml writes (dns/hosts config array PUT + DELETE)
  # pytest: 2x pihole.toml writes (excludeDomains config array PUT + DELETE)
  # pytest: 2x pihole.toml writes (excludeDomains DEL character PATCH + restore)
  # pytest: 18x pihole.toml writes (MCP tokens, permissions, password, blocking, blockTTL, password change, pwhash cleared + password set and restore)
  # pytest: 2x pihole.toml writes (dns/blocking disable + enable)
  # pytest: 4x pihole.toml writes (config PATCH round-trips: bool + int, change + restore each)
  # pytest: 2x pihole.toml writes (disabled dns.revServers entry set + restore)
  # pytest: 2x pihole.toml writes (config array limit: at-limit set + restore around PUT guard)
  # pytest: 2x pihole.toml writes (auth stress test password set + remove)
  # pytest: 2x pihole.toml writes (TOTP stress test secret set + remove)
  # pytest: 2x pihole.toml writes (auth security test password set + remove)
  # pytest: 2x pihole.toml writes (auth security test TOTP secret set + remove)
  # pytest: 3x pihole.toml writes (auth security test legacy hash set, upgraded at login, password restored)
  # pytest: 3x pihole.toml writes (auth security test legacy hash set, file changed under the login, other password upgraded at login, password restored)
  # pytest: 2x pihole.toml writes (TOTP lockout test secret set + remove)
  # pytest: 5x pihole.toml writes (password changed during login: hash set, three rounds, restore)
  # pytest: 4x pihole.toml writes (Teleporter import of another password and app password, restore each)
  # pytest: 7x pihole.toml writes (MCP token set for four password changes, removed once, edited password + restore)
  # pytest: 4x pihole.toml writes (v5 Teleporter import of another password: migration, restart, hash upgrade on login, restore)
  # pytest: 2x pihole.toml writes (top_domains exclude filter set + reset)
  # pytest: 2x pihole.toml writes (history/clients exclude filter set + reset)
  # pytest: 2x pihole.toml writes (excludeClients cleared + restored around the sorted query log tests)
  # pytest: 3x pihole.toml writes (v5 Teleporter import migration, restart + ZIP restore)
  # pytest: 3x pihole.toml writes (v5 Teleporter import of an oversized custom.list: migration, restart + ZIP restore)
  # pytest: 4x pihole.toml writes (v5 setupVars.conf import twice, migration + restart each)
  # pytest: 48x pihole.toml writes (concurrent config mutations, 4 workers x 6 PUT+DELETE pairs)
  # pytest: 2x pihole.toml writes (API change right after a CLI change + restore)
  # dotdoh.bats: 5x pihole.toml writes (encrypted setup, then misc.restart_delay
  #              arm + reset around the two-request plaintext teardown)
  # dotdoh.bats: 2x pihole.toml writes (debug.dotdoh enable + disable)
  # dotdoh_server.bats: 1x pihole.toml write (reset dns.reply.host force to default)
  # dotdoh_server.bats: 2x pihole.toml writes (dns.doh disabled + enabled without a restart)
  # pytest: 6x pihole.toml writes (v5 Teleporter import: migration, restart and restoring the config, twice)
  # webserver_acl.bats: 10x pihole.toml writes (five ACLs + restore, two proxy ACLs + restore each)
  # webserver_tls_ports.bats: 13x pihole.toml writes (eleven port lists, two with another certificate, + two restores)
  # webserver_tls_ports.bats: 2x pihole.toml writes (webserver.tls.minVersion and groups set + restore)
  # restart.bats: 8x pihole.toml writes (blocking disabled permanently + enabled again, four times)
  # restart.bats: 2x pihole.toml writes (webserver.tls.cert set + restore around a certificate renewal, skipped on riscv64)
  # restart.bats: 2x pihole.toml writes (misc.restart_delay + dns.cache.size before a stop, restored by the CLI)
  # restart.bats: 6x pihole.toml writes (six accepted PATCHes to see whether FTL restarts)
  # pytest: 2x pihole.toml writes (auth workflow test 07k debug.api enable + restore)
  #
  # This count also depends on test/pihole.toml being what this build writes:
  # FTL rewrites the file at startup when it is not, which is one more write
  # before any test has run.
  run bash -c 'grep -c "INFO: Config file written to /etc/pihole/pihole.toml" /var/log/pihole/FTL.log'
  printf "pihole.toml write count: %s\n" "${lines[0]}"
  # On RISCV64, pytest AND both encrypted-DNS suites are skipped (too
  # slow), leaving the dns.reply.host PATCH, the dns.ignoreLocalhost PATCH
  # on + off, the boxed PATCH + restore, the removed dns.hosts entry, the CLI
  # password race, the dns.specialDomains.designatedResolver mode changes,
  # webserver_acl.bats, webserver_tls_ports.bats and restart.bats without its
  # certificate renewal. The CLI password set/remove do not write: the
  # in-memory config already matches, so they log "pihole.toml unchanged" -
  # which the next assertion below counts.
  if [[ "${CI_ARCH}" == "linux/riscv64" ]]; then
    assert_line --index 0 "52"
  else
    [[ ${lines[0]} == "213" ]]
  fi
  # CLI password set/remove trigger inotify reload but result in
  # "pihole.toml unchanged" as the in-memory config already matches
  run bash -c 'grep -c "pihole.toml unchanged" /var/log/pihole/FTL.log'
  printf "pihole.toml unchanged count: %s\n" "${lines[0]}"
  [[ ${lines[0]} -ge 2 ]]
  assert_success
  # One more than the deterministic baseline: the randomised DoT/DoH loopback
  # tuples change the encrypted-upstream config on every (re)start. Those tuples
  # need dns.upstreams to hold encrypted entries, which only the dotdoh suites
  # arrange - on riscv64 they are skipped, leaving a single write.
  # Unchanged by the split dotdoh teardown: clearing dns.upstreamCA leaves the
  # generated dnsmasq.conf identical, only the dns.upstreams change rewrites it.
  # pytest adds one more: the ZIP restore drops the reverse server of the v5
  # setupVars.conf import again
  # pytest adds two more: an upstream change through MCP whose pihole.toml
  # cannot be written, installed by the test and restored
  # restart.bats adds four on every architecture: dns.cache.size changed before
  # a stop, and changed, changed with dns.tcpLimit and both restored to see
  # whether FTL restarts
  run bash -c 'grep -c "DEBUG_CONFIG: Config file written to /etc/pihole/dnsmasq.conf" /var/log/pihole/FTL.log'
  printf "dnsmasq.conf write count: %s\n" "${lines[0]}"
  if [[ "${CI_ARCH}" == "linux/riscv64" ]]; then
    assert_line --index 0 "5"
  else
    assert_line --index 0 "11"
  fi
  run bash -c 'grep -c "DEBUG_CONFIG: HOSTS file written to /etc/pihole/hosts/custom.list" /var/log/pihole/FTL.log'
  printf "custom.list write count: %s\n" "${lines[0]}"
  # On RISCV64, pytest is skipped, so only BATS writes occur (9x)
  # Otherwise, pytest dns/hosts config array PUT + DELETE add 2 more, and
  # the config restore after the first v5 Teleporter import clears dns.hosts,
  # and the oversized v5 custom.list import adds one more (13x)
  if [[ "${CI_ARCH}" == "linux/riscv64" ]]; then
    assert_line --index 0 "9"
  else
    assert_line --index 0 "13"
  fi
}

@test "DS and DNSKEY bypass gravity but honor explicit denies" {
  run dig @127.0.0.1 gravity.ftl A
  assert_output --partial "EDE: 15 (Blocked): (gravity)"

  for type in DS DNSKEY; do
    # Only the upstream's negative answer includes the zone SOA.
    run dig @127.0.0.1 gravity.ftl "$type" +noall +authority
    assert_output --partial "SOA"

    run dig @127.0.0.1 denied.ftl "$type"
    assert_output --partial "EDE: 15 (Blocked): (denylist)"
    run dig @127.0.0.1 regex5.ftl "$type"
    assert_output --partial "EDE: 15 (Blocked): (regex)"
  done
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

@test "A rate-limiting interval of zero disables rate-limiting" {
  # Also after the config file rotations are counted, each change writes pihole.toml
  curl -s -X PATCH -d '{"config":{"dns":{"rateLimit":{"count":2,"interval":0}}}}' 127.0.0.1/api/config > /dev/null
  results=""
  for i in 1 2 3 4 5; do
    results="${results} $(dig +tries=1 +time=2 -b 127.0.0.36 a.ftl @127.0.0.1 | grep -o 'status: [A-Z]*')"
  done
  curl -s -X PATCH -d '{"config":{"dns":{"rateLimit":{"count":0,"interval":0}}}}' 127.0.0.1/api/config > /dev/null
  printf "results:%s\n" "${results}"
  [[ "${results}" == " status: NOERROR status: NOERROR status: NOERROR status: NOERROR status: NOERROR" ]]
}

@test "A regex in no group, or only in a disabled group, applies to no client" {
  # 127.0.0.1 joins the disabled group 1 for this test, a regex only in that
  # group must still not apply to it. The control regex is in the default group
  ./pihole-FTL sqlite3 /etc/pihole/gravity.db ".timeout 5000" \
    "INSERT INTO client_by_group (client_id,group_id) VALUES (1,1);" \
    "INSERT INTO domainlist (type,domain) VALUES (3,'^control-regex\.ftl$'),(3,'^nogroup-regex\.ftl$'),(3,'^disabledgroup-regex\.ftl$');" \
    "DELETE FROM domainlist_by_group WHERE domainlist_id IN (SELECT id FROM domainlist WHERE domain IN ('^nogroup-regex\.ftl$','^disabledgroup-regex\.ftl$'));" \
    "INSERT INTO domainlist_by_group (domainlist_id,group_id) SELECT id,1 FROM domainlist WHERE domain = '^disabledgroup-regex\.ftl$';"
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  kill -SIGRTMIN "$(cat /run/pihole-FTL.pid)"
  run bash -c "./pihole-FTL wait-for 'deny regex for' /var/log/pihole/FTL.log 10 ${logsize_before}"
  reloaded=$status
  blocked="$(dig +short +tries=1 +time=2 gravity.ftl @127.0.0.1)"
  results=""
  for name in control nogroup disabledgroup; do
    results="${results} ${name}:$(dig +short +tries=1 +time=2 ${name}-regex.ftl @127.0.0.1)"
  done

  ./pihole-FTL sqlite3 /etc/pihole/gravity.db ".timeout 5000" \
    "DELETE FROM client_by_group WHERE client_id = 1 AND group_id = 1;" \
    "DELETE FROM domainlist WHERE domain IN ('^control-regex\.ftl$','^nogroup-regex\.ftl$','^disabledgroup-regex\.ftl$');"
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  kill -SIGRTMIN "$(cat /run/pihole-FTL.pid)"
  run bash -c "./pihole-FTL wait-for 'deny regex for' /var/log/pihole/FTL.log 10 ${logsize_before}"
  assert_success

  printf "reload: %s, blocked: %s, results:%s\n" "${reloaded}" "${blocked}" "${results}"
  [[ "${reloaded}" == "0" && -n "${blocked}" ]]
  [[ "${results}" == " control:${blocked} nogroup: disabledgroup:" ]]
}

@test "Query with ID 0 has been saved to the database" {
  # FTL stores a query on disk at the first export after it is 30 s old.
  # Poll up to 60s for the export to complete.
  for i in $(seq 1 30); do
    run bash -c './pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db "SELECT COUNT(*) FROM queries WHERE id=0;"'
    if [[ ${lines[0]} == "1" ]]; then
      break
    fi
    sleep 2
  done
  assert_line --index 0 "1"
}

@test "New clients skip the alias-client lookup when no alias-client is configured" {
  # Reimport without the alias-client of the test database, then put it back
  # for the reimport test below
  saved="$(./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db ".mode insert aliasclient" "SELECT * FROM aliasclient;")"
  [[ -n "${saved}" ]]
  ./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db ".timeout 5000" "DELETE FROM aliasclient;"
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  kill -SIGRTMIN+3 "$(cat /run/pihole-FTL.pid)"
  run bash -c "./pihole-FTL wait-for 'Imported 0 alias-clients' /var/log/pihole/FTL.log 30 ${logsize_before}"
  imported=$status

  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  dig +short +tries=1 +time=2 -b 127.0.0.33 alias-lookup.ftl @127.0.0.1 > /dev/null
  lookups="$(tail -c +$((logsize_before + 1)) /var/log/pihole/FTL.log | grep -c 'Looking for the alias-client for client 127.0.0.33' || true)"
  queries="$(tail -c +$((logsize_before + 1)) /var/log/pihole/FTL.log | grep -c 'query "alias-lookup.ftl" from lo/127.0.0.33#' || true)"

  ./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db ".timeout 5000" "${saved}"
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  kill -SIGRTMIN+3 "$(cat /run/pihole-FTL.pid)"
  run bash -c "./pihole-FTL wait-for 'Imported 1 alias-client' /var/log/pihole/FTL.log 30 ${logsize_before}"
  assert_success

  printf "reimport: %s, queries: %s, lookups: %s\n" "${imported}" "${queries}" "${lookups}"
  [[ "${imported}" == "0" ]]
  [[ "${queries}" -ge 1 ]]
  [[ "${lookups}" == "0" ]]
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

@test "An answer from the cache does not look up a known CNAME target again until the lists change" {
  # The upstream answer checks memo-target-1.ftl, the answer from the cache
  # (one check per address record) reuses that result. The target is never
  # queried directly, so it has no domain record
  blocked="$(dig +short +tries=1 +time=2 gravity.ftl @127.0.0.1)"
  first="$(dig +short +tries=1 +time=2 -b 127.0.0.42 cname-memo-1.ftl @127.0.0.1)"
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  cached="$(dig +short +tries=1 +time=2 -b 127.0.0.42 cname-memo-1.ftl @127.0.0.1)"
  log="$(tail -c +$((logsize_before + 1)) /var/log/pihole/FTL.log)"
  lookups="$(grep -c 'domain_in_list("memo-target-1.ftl"' <<< "${log}" || true)"
  known="$(grep -c 'memo-target-1.ftl is known as not to be blocked (CNAME target)' <<< "${log}" || true)"

  # Denying the target reloads the lists, the next answer from the cache checks it again
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  curl -s -o /dev/null -X POST 127.0.0.1/api/domains/deny/exact -d '{"domain":"memo-target-1.ftl"}'
  run bash -c "./pihole-FTL wait-for 'deny regex for' /var/log/pihole/FTL.log 10 ${logsize_before}"
  reloaded=$status
  denied="$(dig +short +tries=1 +time=2 -b 127.0.0.42 cname-memo-1.ftl @127.0.0.1)"
  again="$(dig +short +tries=1 +time=2 -b 127.0.0.42 cname-memo-1.ftl @127.0.0.1)"

  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  curl -s -o /dev/null -X DELETE 127.0.0.1/api/domains/deny/exact/memo-target-1.ftl
  run bash -c "./pihole-FTL wait-for 'deny regex for' /var/log/pihole/FTL.log 10 ${logsize_before}"

  printf "blocked: %s, first: %s, cached: %s, lookups: %s, known: %s, reloaded: %s, denied: %s, again: %s\n" \
         "${blocked}" "${first//$'\n'/ }" "${cached//$'\n'/ }" "${lookups}" "${known}" "${reloaded}" "${denied//$'\n'/ }" "${again}"
  [[ -n "${blocked}" && "${blocked}" != *"192.168.6."* ]]
  [[ "${first}" == *"192.168.6.4"* && "${cached}" == *"192.168.6.4"* ]]
  [[ "${lookups}" == "0" && "${known}" -gt 0 ]]
  [[ "${reloaded}" == "0" ]]
  [[ "${denied}" != *"192.168.6."* ]]
  [[ "${again}" == "${blocked}" ]]
}

@test "A remembered CNAME target is blocked by a deny regex added later" {
  blocked="$(dig +short +tries=1 +time=2 gravity.ftl @127.0.0.1)"
  dig +short +tries=1 +time=2 -b 127.0.0.42 cname-memo-2.ftl @127.0.0.1 > /dev/null
  cached="$(dig +short +tries=1 +time=2 -b 127.0.0.42 cname-memo-2.ftl @127.0.0.1)"

  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  curl -s -o /dev/null -X POST 127.0.0.1/api/domains/deny/regex -d '{"domain":"^memo-target-2\\.ftl$"}'
  run bash -c "./pihole-FTL wait-for 'deny regex for' /var/log/pihole/FTL.log 10 ${logsize_before}"
  reloaded=$status
  denied="$(dig +short +tries=1 +time=2 -b 127.0.0.42 cname-memo-2.ftl @127.0.0.1)"
  again="$(dig +short +tries=1 +time=2 -b 127.0.0.42 cname-memo-2.ftl @127.0.0.1)"

  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  curl -s -o /dev/null -X POST 127.0.0.1/api/domains:batchDelete -d '[{"item":"^memo-target-2\\.ftl$","type":"deny","kind":"regex"}]'
  run bash -c "./pihole-FTL wait-for 'deny regex for' /var/log/pihole/FTL.log 10 ${logsize_before}"

  printf "blocked: %s, cached: %s, reloaded: %s, denied: %s, again: %s\n" \
         "${blocked}" "${cached//$'\n'/ }" "${reloaded}" "${denied//$'\n'/ }" "${again}"
  [[ "${cached}" == *"192.168.6.5"* ]]
  [[ "${reloaded}" == "0" ]]
  [[ "${denied}" != *"192.168.6.5"* ]]
  [[ "${again}" == "${blocked}" ]]
}

@test "A remembered CNAME target is checked again for a client that moved to other groups" {
  # memo-target-3.ftl is denied in group 4 only. The MAC address puts the
  # client into that group, which does not reload the lists
  blocked="$(dig +short +tries=1 +time=2 gravity.ftl @127.0.0.1)"
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  curl -s -o /dev/null -X POST 127.0.0.1/api/domains/deny/exact -d '{"domain":"memo-target-3.ftl","groups":[4]}'
  run bash -c "./pihole-FTL wait-for 'deny regex for' /var/log/pihole/FTL.log 10 ${logsize_before}"
  reloaded=$status
  dig +short +tries=1 +time=2 -b 127.0.0.43 cname-memo-3.ftl @127.0.0.1 > /dev/null
  cached="$(dig +short +tries=1 +time=2 -b 127.0.0.43 cname-memo-3.ftl @127.0.0.1)"
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  moved="$(dig +short +tries=1 +time=2 -b 127.0.0.43 +ednsopt=65001:aabbccddeeff cname-memo-3.ftl @127.0.0.1)"
  again="$(dig +short +tries=1 +time=2 -b 127.0.0.43 +ednsopt=65001:aabbccddeeff cname-memo-3.ftl @127.0.0.1)"
  reloads="$(tail -c +$((logsize_before + 1)) /var/log/pihole/FTL.log | grep -c 'deny regex for' || true)"

  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  curl -s -o /dev/null -X DELETE 127.0.0.1/api/domains/deny/exact/memo-target-3.ftl
  run bash -c "./pihole-FTL wait-for 'deny regex for' /var/log/pihole/FTL.log 10 ${logsize_before}"

  printf "blocked: %s, reloaded: %s, cached: %s, moved: %s, again: %s, reloads: %s\n" \
         "${blocked}" "${reloaded}" "${cached//$'\n'/ }" "${moved//$'\n'/ }" "${again}" "${reloads}"
  [[ "${reloaded}" == "0" ]]
  [[ "${cached}" == *"192.168.6.6"* ]]
  [[ "${moved}" != *"192.168.6.6"* ]]
  [[ "${again}" == "${blocked}" ]]
  [[ "${reloads}" == "0" ]]
}

@test "A CNAME target is blocked again after blocking was disabled and enabled" {
  blocked="$(dig +short +tries=1 +time=2 gravity.ftl @127.0.0.1)"
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  curl -s -o /dev/null -X POST 127.0.0.1/api/domains/deny/exact -d '{"domain":"memo-target-4.ftl"}'
  run bash -c "./pihole-FTL wait-for 'deny regex for' /var/log/pihole/FTL.log 10 ${logsize_before}"
  before="$(dig +short +tries=1 +time=2 -b 127.0.0.44 cname-memo-4.ftl @127.0.0.1)"

  # Only enabling flushes the cache and reloads the lists, the second answer
  # comes from the cache
  results=""
  for state in false true; do
    logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
    curl -s -o /dev/null -X POST 127.0.0.1/api/dns/blocking -d "{\"blocking\":${state}}"
    [[ "${state}" == "true" ]] && expect="deny regex for" || expect="Blocking status is disabled"
    run bash -c "./pihole-FTL wait-for '${expect}' /var/log/pihole/FTL.log 10 ${logsize_before}"
    first="$(dig +short +tries=1 +time=2 -b 127.0.0.44 cname-memo-4.ftl @127.0.0.1)"
    second="$(dig +short +tries=1 +time=2 -b 127.0.0.44 cname-memo-4.ftl @127.0.0.1)"
    flushed="$(tail -c +$((logsize_before + 1)) /var/log/pihole/FTL.log | grep -c 'Flushing cache' || true)"
    results="${results} ${state}:${status}:${flushed}:${first//$'\n'/,}/${second//$'\n'/,}"
  done

  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  curl -s -o /dev/null -X DELETE 127.0.0.1/api/domains/deny/exact/memo-target-4.ftl
  run bash -c "./pihole-FTL wait-for 'deny regex for' /var/log/pihole/FTL.log 10 ${logsize_before}"

  printf "blocked: %s, before: %s, results:%s\n" "${blocked}" "${before}" "${results}"
  [[ "${before}" == "${blocked}" ]]
  [[ "${results}" == " false:0:0:memo-target-4.ftl.,192.168.6.7/memo-target-4.ftl.,192.168.6.7 true:0:1:${blocked}/${blocked}" ]]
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
  next_id="$(curl -s 127.0.0.1/api/logs/dnsmasq | jq .nextID)"
  run bash -c 'curl -s -X POST 127.0.0.1/api/action/flush/logs | jq -r .status'
  assert_line --index 0 "success"
  # The log is empty but its IDs continue, so a live log misses no line. FTL does
  # not count queries for pi.hole
  dig +short pi.hole @127.0.0.1 > /dev/null
  run bash -c "curl -s 127.0.0.1/api/logs/dnsmasq | jq '.nextID > ${next_id}'"
  assert_output "true"
  run bash -c "curl -s '127.0.0.1/api/logs/dnsmasq?nextID=${next_id}' | jq 'any(.log[].message; contains(\"query[A] pi.hole\"))'"
  assert_output "true"
  run bash -c './pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db ".timeout 5000" "SELECT group_concat(id) FROM query_storage WHERE id < 0;"'
  assert_line --index 0 "-10"
  # The overTime window still ends now and covers the past 24 hours
  run bash -c "curl -s 127.0.0.1/api/history | jq '.history[0].timestamp < $((now-23*3600)) and .history[-1].timestamp < $((now+2*3600))'"
  assert_line --index 0 "true"
  # Leave no negative ID behind, the ids of the restart with database.DBimport
  # disabled below would otherwise continue from it
  run bash -c './pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db ".timeout 5000" "DELETE FROM query_storage WHERE id < 0;"'
  assert_success
  # A pihole.log linked to /dev/null has nothing to truncate, which is no error
  mv /var/log/pihole/pihole.log /var/log/pihole/pihole.log.saved
  ln -s /dev/null /var/log/pihole/pihole.log
  kill -USR2 "$(cat /run/pihole-FTL.pid)"
  flushed="$(curl -s -X POST 127.0.0.1/api/action/flush/logs | jq -r .status)"
  rm /var/log/pihole/pihole.log
  mv /var/log/pihole/pihole.log.saved /var/log/pihole/pihole.log
  kill -USR2 "$(cat /run/pihole-FTL.pid)"
  assert_equal "${flushed}" "success"
}

@test "A recycled client leaves the summary's client total" {
  dig +short +tries=1 +time=2 -b 127.0.0.57 recycled-total.ftl @127.0.0.1 > /dev/null
  before="$(curl -s 127.0.0.1/api/stats/summary | jq .clients.total)"
  # Flush immediately. Queries in the current second must also
  # release their clients, including 127.0.0.57.
  run bash -c 'curl -s -X POST 127.0.0.1/api/action/flush/logs | jq -r .status'
  assert_output "success"
  flushed="$(curl -s 127.0.0.1/api/stats/summary | jq .clients.total)"
  dig +short +tries=1 +time=2 -b 127.0.0.57 recycled-total.ftl @127.0.0.1 > /dev/null
  after="$(curl -s 127.0.0.1/api/stats/summary | jq .clients.total)"
  printf "clients.total: before %s, after the flush %s, after a new query %s\n" "${before}" "${flushed}" "${after}"
  [[ ${flushed} -lt ${before} ]]
  # The client counts once more
  [[ ${after} -eq $((flushed + 1)) ]]
}

@test "Clients in recycled slots do not make the clients array longer" {
  # The regex reload logs the length of the clients array. 50 clients, a
  # flush that recycles all clients, 50 other clients: the second 50 reuse
  # recycled slots, so the array has to stay as long as it was
  for i in $(seq 1 50); do
    dig +short +tries=1 +time=2 -b 127.0.2.${i} slots.ftl @127.0.0.1 > /dev/null
  done
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  kill -SIGRTMIN "$(cat /run/pihole-FTL.pid)"
  run bash -c "./pihole-FTL wait-for 'deny regex for' /var/log/pihole/FTL.log 30 $logsize_before"
  assert_success
  before="$(tail -c +$((logsize_before + 1)) /var/log/pihole/FTL.log | grep -o 'deny regex for [0-9]* client' | head -n 1 | grep -o '[0-9]*')"

  run bash -c 'curl -s -X POST 127.0.0.1/api/action/flush/logs | jq -r .status'
  assert_line --index 0 "success"
  for i in $(seq 1 50); do
    dig +short +tries=1 +time=2 -b 127.0.3.${i} slots.ftl @127.0.0.1 > /dev/null
  done
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  kill -SIGRTMIN "$(cat /run/pihole-FTL.pid)"
  run bash -c "./pihole-FTL wait-for 'deny regex for' /var/log/pihole/FTL.log 30 $logsize_before"
  assert_success
  after="$(tail -c +$((logsize_before + 1)) /var/log/pihole/FTL.log | grep -o 'deny regex for [0-9]* client' | head -n 1 | grep -o '[0-9]*')"

  printf "clients array before: %s, after: %s\n" "${before}" "${after}"
  [[ -n "${before}" && "${before}" == "${after}" ]]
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

@test "A regex CNAME target is looked up and keeps its address across a list reload" {
  # The test config disables the client resolver, which must not matter here.
  # An address given with ;reply= is never replaced by the looked up one, and
  # the IPv6-only lookup of that regex comes first for the shared target
  ./pihole-FTL sqlite3 /etc/pihole/gravity.db ".timeout 5000" "INSERT INTO domainlist (type, domain, enabled) VALUES (3, '\.cname-fixed\.ftl\$;reply=1.2.3.4;reply=CNAME,localhost', 1), (3, '\.cname-lookup\.ftl\$;reply=CNAME,localhost', 1);"
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  kill -SIGRTMIN "$(cat /run/pihole-FTL.pid)"
  run bash -c "./pihole-FTL wait-for 'deny regex for' /var/log/pihole/FTL.log 60 ${logsize_before}"
  assert_success
  for i in $(seq 1 60); do
    looked_up="$(dig +short A "p${i}.cname-lookup.ftl" @127.0.0.1)"
    [[ "${looked_up}" == *"127.0.0.1"* ]] && break
    sleep 1
  done
  fixed4="$(dig +short A a.cname-fixed.ftl @127.0.0.1)"
  fixed6="$(dig +short AAAA a.cname-fixed.ftl @127.0.0.1)"

  # Right after the next reload, before the target is looked up again
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  kill -SIGRTMIN "$(cat /run/pihole-FTL.pid)"
  run bash -c "./pihole-FTL wait-for 'deny regex for' /var/log/pihole/FTL.log 60 ${logsize_before}"
  assert_success
  reloaded="$(dig +short A b.cname-lookup.ftl @127.0.0.1)"
  fixed_reloaded="$(dig +short A b.cname-fixed.ftl @127.0.0.1)"

  ./pihole-FTL sqlite3 /etc/pihole/gravity.db ".timeout 5000" "DELETE FROM domainlist WHERE domain LIKE '\.cname-lookup%' OR domain LIKE '\.cname-fixed%';"
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  kill -SIGRTMIN "$(cat /run/pihole-FTL.pid)"
  run bash -c "./pihole-FTL wait-for 'deny regex for' /var/log/pihole/FTL.log 60 ${logsize_before}"
  assert_success

  printf "looked up: %s\nfixed A: %s\nfixed AAAA: %s\nafter reload: %s\nfixed A after reload: %s\n" "${looked_up}" "${fixed4}" "${fixed6}" "${reloaded}" "${fixed_reloaded}"
  [[ "${looked_up}" == *"127.0.0.1"* ]]
  [[ "${fixed4}" == *"1.2.3.4"* && "${fixed4}" != *"127.0.0.1"* ]]
  # Docker leaves ::1 out of /etc/hosts when IPv6 is disabled
  if awk '$1 == "::1" { for(i = 2; i <= NF; i++) if($i == "localhost") f = 1 } END { exit !f }' /etc/hosts; then
    [[ "${fixed6}" == *"::1"* ]]
  fi
  [[ "${reloaded}" == *"127.0.0.1"* ]]
  [[ "${fixed_reloaded}" == *"1.2.3.4"* && "${fixed_reloaded}" != *"127.0.0.1"* ]]
}

@test "A TCP worker keeps the address of a regex CNAME target across a list reload" {
  # The worker reloads its own copy of the regex on its next query and cannot
  # look up the target itself
  ./pihole-FTL sqlite3 /etc/pihole/gravity.db ".timeout 5000" "INSERT INTO domainlist (type, domain, enabled) VALUES (3, '\.cname-tcp\.ftl\$;reply=CNAME,localhost', 1);"
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  kill -SIGRTMIN "$(cat /run/pihole-FTL.pid)"
  run bash -c "./pihole-FTL wait-for 'deny regex for' /var/log/pihole/FTL.log 60 ${logsize_before}"
  assert_success
  for i in $(seq 1 60); do
    [[ "$(dig +short A "p${i}.cname-tcp.ftl" @127.0.0.1)" == *"127.0.0.1"* ]] && break
    sleep 1
  done

  # Answer records of a query before and after the reload on one connection
  run python3 -c '
import os, signal, socket, struct, sys, time
def ask(s, name):
    m = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    m += b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0"
    m += struct.pack(">HH", 1, 1)
    s.sendall(struct.pack(">H", len(m)) + m)
    n = struct.unpack(">H", s.recv(2))[0]
    buf = b""
    while len(buf) < n:
        buf += s.recv(n - len(buf))
    return struct.unpack(">H", buf[6:8])[0]
s = socket.create_connection(("127.0.0.1", 53), timeout=10)
before = ask(s, "t1.cname-tcp.ftl")
log = "/var/log/pihole/FTL.log"
size = os.path.getsize(log)
os.kill(int(sys.argv[1]), signal.SIGRTMIN)
for _ in range(600):
    with open(log, "rb") as f:
        f.seek(size)
        if b"deny regex for" in f.read():
            break
    time.sleep(0.1)
print(before, ask(s, "t2.cname-tcp.ftl"))
' "$(cat /run/pihole-FTL.pid)"
  answers="${output}"

  ./pihole-FTL sqlite3 /etc/pihole/gravity.db ".timeout 5000" "DELETE FROM domainlist WHERE domain LIKE '\.cname-tcp%';"
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  kill -SIGRTMIN "$(cat /run/pihole-FTL.pid)"
  run bash -c "./pihole-FTL wait-for 'deny regex for' /var/log/pihole/FTL.log 60 ${logsize_before}"
  assert_success

  # The CNAME and the target's addresses, the same before and after
  printf "answer records before and after the reload: %s\n" "${answers}"
  read -r before after <<< "${answers}"
  [[ "${before}" -ge 2 && "${after}" == "${before}" ]]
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
  # dnsmasq runs the FTL hook for the reply to the second query and logs
  # "reply query is duplicate" only after it has answered that client
  run bash -c "./pihole-FTL wait-for 'reply query is duplicate' /var/log/pihole/pihole.log 5 ${dnsmasq_before}"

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

@test "Clients answered from stale cache keep their status when the refresh gets no reply" {
  # The upstream answers only the first query, with a TTL of one second
  python3 test/slow_upstream.py 5559 0 1 once > "${BATS_TEST_TMPDIR}/slow_upstream.out" 2>&1 3>&- &
  pid=$!
  for i in $(seq 1 50); do
    grep -q ready "${BATS_TEST_TMPDIR}/slow_upstream.out" && break
    sleep 0.1
  done
  dig +short +tries=1 +time=2 stale.delayed.ftl @127.0.0.1 > /dev/null
  sleep 2.2
  # Both are answered from the expired record, the second one joins the
  # refresh the first one started
  dig +short +tries=1 +time=2 stale.delayed.ftl @127.0.0.1 > "${BATS_TEST_TMPDIR}/first.out"
  dig +short +tries=1 +time=2 stale.delayed.ftl @127.0.0.1 > "${BATS_TEST_TMPDIR}/second.out"
  kill "${pid}"

  answers="$(cat "${BATS_TEST_TMPDIR}/first.out" "${BATS_TEST_TMPDIR}/second.out")"
  statuses="$(curl -s '127.0.0.1/api/queries?domain=stale.delayed.ftl' | jq -c '[.queries[].status] | sort')"
  printf "answers: %s, statuses: %s\n" "${answers//$'\n'/ }" "${statuses}"
  [[ "${answers}" == $'192.168.7.1\n192.168.7.1' ]]
  [[ "${statuses}" == '["CACHE_STALE","CACHE_STALE","FORWARDED"]' ]]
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
  assert_line --index 0 "0.0.0.0"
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

@test "A record added for a new IPv6 client names it before its postponed lookup" {
  # Only the network table fallback postpones an unnamed IPv6 client.
  first_start_ftl "FTLCONF_debug_resolver=true FTLCONF_dns_upstreams=127.0.0.1#5555 FTLCONF_resolver_networkNames=true"
  postponed=0
  for ip in fd00::77 fd00::78; do
    dig A new-client.ftl +subnet=${ip}/128 -p 5397 @127.0.0.1 +tries=1 +time=2 > /dev/null || true
    ./pihole-FTL wait-for "Postponing resolution of new client ${ip} " "${first_start}/FTL.log" 30 0 > /dev/null || postponed=1
  done
  code="$(curl -s -o /dev/null -w '%{http_code}' -X PATCH http://127.0.0.1:8097/api/config -d '{"config": {"dns": {"hosts": ["fd00::77 new-client-name.ftl"]}}}')"
  for i in $(seq 1 20); do
    clients="$(curl -s 'http://127.0.0.1:8097/api/stats/top_clients?count=100' | jq -c '[.clients[] | select(.ip | startswith("fd00")) | [.ip, .name]] | sort')"
    [[ "${clients}" == *new-client-name* ]] && break
    sleep 0.5
  done
  first_start_stop

  assert_equal "${postponed}" 0
  assert_equal "${code}" 200
  assert_equal "${clients}" '[["fd00::77","new-client-name.ftl"],["fd00::78",""]]'
}

@test "An IPv6 client without a name gets the one its device receives later" {
  first_start_ftl "FTLCONF_debug_resolver=true FTLCONF_dns_upstreams=127.0.0.1#5555 FTLCONF_database_DBinterval=3 FTLCONF_misc_dnsmasq_lines=no-hosts"
  dig A device.ftl -b 127.0.0.1 -p 5397 @127.0.0.1 +tries=1 +time=2 > /dev/null || true
  dig A device.ftl -b ::1 -p 5397 @::1 +tries=1 +time=2 > /dev/null || true
  ./pihole-FTL wait-for 'Client ::1 -> "" could not be resolved' "${first_start}/FTL.log" 30 0 > /dev/null || true
  curl -s -o /dev/null -X PATCH http://127.0.0.1:8097/api/config -d '{"config": {"dns": {"hosts": ["127.0.0.1 device-name.ftl"]}}}'
  # The network table gets the name with the next database interval
  sleep 8
  kill -SIGRTMIN+4 "$(cat /run/pihole-FTL.pid)" || true
  for i in $(seq 1 20); do
    clients="$(curl -s 'http://127.0.0.1:8097/api/stats/top_clients?count=100' | jq -c '[.clients[] | [.ip, .name]] | sort')"
    [[ "${clients}" == *'"::1","device-name.ftl"'* ]] && break
    sleep 0.5
  done
  first_start_stop

  assert_equal "${clients}" '[["127.0.0.1","device-name.ftl"],["::1","device-name.ftl"]]'
}

@test "A reverse server domain is not local, however it is spelled" {
  first_start_ftl "FTLCONF_dns_domain_name=lan. FTLCONF_dns_revServers='true,192.168.7.0/24,127.0.0.1#5559,lan;true,192.168.8.0/24,127.0.0.1#5559,Home.Arpa.'"
  local_domains="$(grep -E '^local=/(lan|home\.arpa|internal)\.?/' /etc/pihole/dnsmasq.conf || true)"
  first_start_stop

  assert_equal "${local_domains}" 'local=/internal/'
}

# Name the two upstreams through dns.hosts, then do what the hourly refresh does
refresh_upstreams() {
  curl -s -o /dev/null -X PATCH http://127.0.0.1:8097/api/config -d "{\"config\": {\"dns\": {\"hosts\": [\"127.0.0.1 v4-$1.ftl\", \"::1 v6-$1.ftl\"]}}}"
  for i in $(seq 1 25); do
    [[ "$(dig +short +tries=1 +time=1 -p 5397 -x ::1 @127.0.0.1)" == "v6-$1.ftl." ]] && break
    sleep 0.2
  done
  kill -SIGRTMIN+4 "$(cat /run/pihole-FTL.pid)" || true
  for i in $(seq 1 25); do
    upstreams="$(curl -s http://127.0.0.1:8097/api/stats/upstreams | jq -c '[.upstreams[] | select(.port > 0) | [.ip, .name]] | sort')"
    [[ "${upstreams}" == *"v4-$1.ftl"* ]] && break
    sleep 0.2
  done
}

@test "Refreshing upstream names follows resolver.refreshNames" {
  first_start_ftl "FTLCONF_debug_resolver=true FTLCONF_dns_upstreams=127.0.0.1#5555 FTLCONF_resolver_refreshNames=IPV4_ONLY FTLCONF_misc_dnsmasq_lines='no-hosts;server=/six.ftl/::1#5559'"
  for domain in six.ftl four.ftl; do
    dig A "${domain}" -p 5397 @127.0.0.1 +tries=1 +time=1 > /dev/null || true
  done
  for ip in 127.0.0.1 ::1; do
    ./pihole-FTL wait-for "Upstream ${ip} -> \"\" could not be resolved" "${first_start}/FTL.log" 30 0 > /dev/null || true
  done
  refresh_upstreams one
  one="${upstreams}"
  refresh_upstreams two
  first_start_stop

  # An IPv6 upstream is only refreshed until it has a name
  assert_equal "${one}" '[["127.0.0.1","v4-one.ftl"],["::1","v6-one.ftl"]]'
  assert_equal "${upstreams}" '[["127.0.0.1","v4-two.ftl"],["::1","v6-one.ftl"]]'
}

@test "A failed flush of the network tables leaves both of them alone" {
  first_start_ftl "FTLCONF_dns_upstreams=127.0.0.1#5555"
  dig A flush.ftl -p 5397 @127.0.0.1 +tries=1 +time=2 > /dev/null || true
  # Trigger a network table update
  kill -SIGRTMIN+5 "$(cat /run/pihole-FTL.pid)" || true
  rows="SELECT (SELECT COUNT(*) FROM network) > 0, (SELECT COUNT(*) FROM network_addresses) > 0;"
  for i in $(seq 1 50); do
    before="$(./pihole-FTL sqlite3 "${first_start}/pihole-FTL.db" "${rows}" || true)"
    [[ "${before}" == "1|1" ]] && break
    sleep 0.2
  done
  ./pihole-FTL sqlite3 "${first_start}/pihole-FTL.db" "CREATE TRIGGER keep BEFORE DELETE ON network BEGIN SELECT RAISE(ABORT, 'keep'); END;" || true
  code="$(curl -s -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:8097/api/action/flush/network)"
  after="$(./pihole-FTL sqlite3 "${first_start}/pihole-FTL.db" "${rows}" || true)"
  first_start_stop

  assert_equal "${before}" "1|1"
  assert_equal "${code}" 500
  assert_equal "${after}" "1|1"
}

# Succeeds once client 127.0.0.23 is called $1
wait_client_name() {
  for i in $(seq 1 75); do
    [[ "$(curl -s -m 2 'http://127.0.0.1:8097/api/stats/top_clients?count=100' | jq -r '.clients[] | select(.ip == "127.0.0.23") | .name')" == "$1" ]] && return 0
    sleep 0.2
  done
  return 1
}

@test "Refreshing client names is not stuck on an expired PTR in the cache" {
  # The router takes longer than the resolver's usual one second between passes
  python3 test/slow_upstream.py 5559 1.5 1 rename > /dev/null 2>&1 3>&- &
  router=$!
  first_start_ftl "FTLCONF_dns_revServers=true,127.0.0.23/32,127.0.0.1#5559"
  dig +tries=1 +time=2 -b 127.0.0.23 -p 5397 @127.0.0.1 pi.test A > /dev/null || true
  first="$(wait_client_name first.home && echo seen || true)"
  # Let the PTR expire, then do what the hourly refresh does
  sleep 2.5
  kill -SIGRTMIN+4 "$(cat /run/pihole-FTL.pid)" || true
  second="$(wait_client_name second.home && echo seen || true)"
  first_start_stop
  kill "$router" || true

  printf "first: %s, second: %s\n" "${first}" "${second}"
  [[ "${first}" == "seen" ]]
  [[ "${second}" == "seen" ]]
  # The refresh itself got the old name
  run grep -c 'cached-stale 127.0.0.23 is first.home' "${first_start}/pihole.log"
  assert_output "1"
}

@test "Refreshing client names finds the name of a device that had none" {
  python3 test/slow_upstream.py 5559 0 1 appear > /dev/null 2>&1 3>&- &
  router=$!
  first_start_ftl "FTLCONF_dns_revServers=true,127.0.0.23/32,127.0.0.1#5559"
  dig +tries=1 +time=2 -b 127.0.0.23 -p 5397 @127.0.0.1 pi.test A > /dev/null || true
  for i in $(seq 1 50); do
    grep -q 'reply 23.0.0.127.in-addr.arpa is NXDOMAIN' "${first_start}/pihole.log" && break
    sleep 0.2
  done
  # Let the NXDOMAIN expire, then do what the hourly refresh does
  sleep 2.5
  kill -SIGRTMIN+4 "$(cat /run/pihole-FTL.pid)" || true
  second="$(wait_client_name second.home && echo seen || true)"
  first_start_stop
  kill "$router" || true

  [[ "${second}" == "seen" ]]
  # The refresh itself still got no name
  run grep -c 'cached-stale 23.0.0.127.in-addr.arpa is NXDOMAIN' "${first_start}/pihole.log"
  assert_output "1"
}

@test "Deleting a local DNS record drops the name of its client" {
  first_start_ftl "FTLCONF_dns_upstreams=127.0.0.1#5555 FTLCONF_database_DBinterval=2 FTLCONF_dns_domain_name=lan FTLCONF_dns_expandHosts=true"
  set_hosts() {
    curl -s -o /dev/null -X PATCH http://127.0.0.1:8097/api/config -d "{\"config\": {\"dns\": {\"hosts\": $1}}}"
  }
  # Names as shown by the API and as stored in the network table
  names() {
    echo "$(curl -s 'http://127.0.0.1:8097/api/stats/top_clients?count=100' | jq -r '[.clients[] | select(.ip | startswith("127.0.0.2")) | .ip + "=" + .name] | sort | join(" ")')"
    ./pihole-FTL sqlite3 "${first_start}/pihole-FTL.db" ".timeout 5000" "SELECT ip || '=' || COALESCE(name, '') FROM network_addresses WHERE ip GLOB '127.0.0.2?' ORDER BY ip;" | paste -s -d ' '
  }
  set_hosts '["127.0.0.22 short-name", "127.0.0.23 long-name.ftl", "127.0.0.24 kept-name.ftl"]'
  for i in 22 23 24; do
    dig +tries=1 +time=2 -b "127.0.0.$i" -p 5397 @127.0.0.1 pi.test A > /dev/null || true
  done
  before="127.0.0.22=short-name.lan 127.0.0.23=long-name.ftl 127.0.0.24=kept-name.ftl"
  after="127.0.0.22= 127.0.0.23= 127.0.0.24=kept-name.ftl"
  for i in $(seq 1 30); do
    named="$(names)"
    [[ "${named}" == "${before}"$'\n'"${before}" ]] && break
    sleep 0.5
  done
  set_hosts '["127.0.0.24 kept-name.ftl"]'
  for i in $(seq 1 30); do
    deleted="$(names)"
    [[ "${deleted}" == "${after}"$'\n'"${after}" ]] && break
    sleep 0.5
  done
  first_start_stop

  assert_equal "${named}" "${before}"$'\n'"${before}"
  assert_equal "${deleted}" "${after}"$'\n'"${after}"
}

@test "Flushing the network table keeps the name an IPv6 client has from its device" {
  first_start_ftl "FTLCONF_debug_resolver=true FTLCONF_dns_upstreams=127.0.0.1#5555 FTLCONF_database_DBinterval=3 FTLCONF_dns_hosts='127.0.0.23 device.ftl'"
  mac="+ednsopt=65001:020000000023"
  # The first query of the IPv4 client is handled by a forked TCP worker
  dig A device.ftl +tcp "${mac}" -b 127.0.0.23 -p 5397 @127.0.0.1 +tries=1 +time=2 > /dev/null || true
  tcp="$(wait_client_name device.ftl && echo seen || true)"
  v6_name() {
    curl -s -m 2 'http://127.0.0.1:8097/api/stats/top_clients?count=100' | jq -r '.clients[] | select(.ip == "fd00::23") | .name'
  }
  dig A device.ftl +subnet=fd00::23/128 "${mac}" -p 5397 @127.0.0.1 +tries=1 +time=2 > /dev/null || true
  for i in $(seq 1 40); do
    before="$(v6_name)"
    [[ "${before}" == "device.ftl" ]] && break
    kill -SIGRTMIN+4 "$(cat /run/pihole-FTL.pid)" || true
    sleep 1
  done
  # The name is looked up again when the table had time to be refilled
  pos=$(stat -c%s "${first_start}/FTL.log")
  curl -s -o /dev/null -X POST http://127.0.0.1:8097/api/action/flush/network
  postponed="$(./pihole-FTL wait-for 'Postponing resolution of new client fd00::23 ' "${first_start}/FTL.log" 15 "${pos}" > /dev/null && echo yes || true)"
  after="$(v6_name)"
  first_start_stop

  assert_equal "${tcp}" "seen"
  assert_equal "${before}" "device.ftl"
  assert_equal "${postponed}" "yes"
  assert_equal "${after}" "device.ftl"
}

@test "A truncated DNSSEC lookup is distinct from a negative DS answer" {
  python3 test/slow_upstream.py 5559 0 60 truncate > "${BATS_TEST_TMPDIR}/upstream" 2>&1 3>&- &
  pid=$!
  first_start_ftl "FTLCONF_dns_dnssec=true FTLCONF_dns_upstreams=127.0.0.1#5559"
  # The A record needs a DS lookup. Only check the initial UDP attempt,
  # as this fixture does not listen for the subsequent TCP retry.
  dig +tries=1 +time=5 -p 5397 a.testsec @127.0.0.1 > /dev/null || true
  result=$(curl -sf -m 5 '127.0.0.1:8097/api/queries?type=DS' | jq -c '.queries | min_by(.id) | [.domain, .dnssec, .reply.type]' || true)
  first_start_stop
  kill "${pid}" || true
  assert_equal "${result}" '["testsec","TRUNCATED","NONE"]'
}

@test "A client query retried over TCP is logged with its final reply" {
  # The suite's trust anchors, FTL reads no files from /etc/dnsmasq.d here
  anchors="$(paste -sd ';' /etc/dnsmasq.d/02-trust-anchor.conf)"
  first_start_ftl "FTLCONF_dns_dnssec=true FTLCONF_dns_upstreams=127.0.0.1#5555 FTLCONF_misc_dnsmasq_lines='${anchors}'"
  # Without DO, dnsmasq fetches the truncated answer over TCP itself and
  # returns it without the signature that made it too large
  dig +ignore +tries=1 +time=5 -p 5397 big.dnssec @127.0.0.1 > /dev/null || true
  result=$(curl -sf -m 5 '127.0.0.1:8097/api/queries?type=A' | jq -c '.queries[0] | [.domain, .dnssec, .reply.type]' || true)
  first_start_stop
  assert_equal "${result}" '["big.dnssec","SECURE","IP"]'
}

# Print debug.all, debug.api, debug.config and debug.gc after changing debug.all
switch_all_debug() {
  curl -s -m 5 -X PATCH http://127.0.0.1:8097/api/config -d "{\"config\":{\"debug\":{\"all\":$1}}}" | jq -c '.config.debug | [.all, .api, .config, .gc]' || true
}

@test "debug.all switches all debug flags not set through the environment" {
  first_start_ftl "FTLCONF_debug_api=false FTLCONF_debug_config=true"
  on="$(switch_all_debug true)"
  off="$(switch_all_debug false)"
  curl -s -m 5 -o /dev/null -X PATCH http://127.0.0.1:8097/api/config -d '{"config":{"debug":{"gc":true}}}' || true
  single="$(curl -s -m 5 http://127.0.0.1:8097/api/config/debug | jq -c '.config.debug | [.all, .api, .config, .gc]' || true)"
  off_single="$(switch_all_debug false)"
  first_start_stop

  assert_equal "${on}" '[false,false,true,true]'
  assert_equal "${off}" '[false,false,true,false]'
  assert_equal "${single}" '[false,false,true,true]'
  assert_equal "${off_single}" '[false,false,true,false]'
}

@test "FTLCONF_ variables apply when FTL starts without pihole.toml" {
  first_start_ftl "FTLCONF_misc_privacylevel=2 FTLCONF_dns_upstreams='127.0.0.1#5555;127.0.0.2' FTLCONF_debug_config=true FTLCONF_debug_database=true"
  dns="$(dig +tries=1 +time=2 -p 5397 CHAOS TXT version.FTL @127.0.0.1 | grep -oE 'status: [A-Z]+' || true)"
  level="$(curl -s -m 5 http://127.0.0.1:8097/api/config/misc/privacylevel | jq -c '.config.misc.privacylevel' || true)"
  upstreams="$(curl -s -m 5 http://127.0.0.1:8097/api/config/dns/upstreams | jq -c '.config.dns.upstreams' || true)"
  # Only what the environment sets is forced
  forced="$(curl -s -m 5 'http://127.0.0.1:8097/api/config/misc/privacylevel?detailed=true' | jq -r '.config.misc.privacylevel.flags.env_var' || true)"
  unforced="$(curl -s -m 5 'http://127.0.0.1:8097/api/config/dns/blocking/mode?detailed=true' | jq -r '.config.dns.blocking.mode.flags.env_var' || true)"
  first_start_stop

  printf "DNS on port 5397: %s, privacy level: %s, upstreams: %s, forced: %s/%s, CLI: %s\n" "${dns}" "${level}" "${upstreams}" "${forced}" "${unforced}" "${first_start_cli}"
  [[ "${dns}" == "status: NOERROR" ]]
  [[ "${level}" == "2" ]]
  [[ "${upstreams}" == '["127.0.0.1#5555","127.0.0.2"]' ]]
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

@test "A root config change does not copy the target of a symlink into the backups" {
  # FTL is not running, so only the command line works on the files
  mkdir -p /tmp/link-source
  mv /etc/pihole/pihole.toml /etc/pihole/config_backups /tmp/link-source/
  echo "# only for root" > /tmp/link-source/secret
  chmod 0600 /tmp/link-source/secret
  ln -s /tmp/link-source/secret /etc/pihole/pihole.toml
  result=0
  ./pihole-FTL --config dns.blockTTL 7 > /dev/null 2>&1 || result=$?
  secret="$(cat /tmp/link-source/secret)"
  copies="$(grep -rl "only for root" /etc/pihole/config_backups 2> /dev/null || true)"
  rm -rf /etc/pihole/pihole.toml /etc/pihole/config_backups
  mv /tmp/link-source/pihole.toml /tmp/link-source/config_backups /etc/pihole/
  rm -rf /tmp/link-source

  assert_equal "${result}" 0
  assert_equal "${secret}" "# only for root"
  assert_equal "${copies}" ""
}

@test "NTP replies come from the address the client has asked" {
  first_start_ftl "FTLCONF_ntp_ipv4_active=true"
  # A connected socket only accepts a reply from the address it asked
  run python3 -c 'import socket
for address in ("127.0.0.1", "127.0.0.2"):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(5)
        s.connect((address, 123))
        s.send(b"\x23" + bytes(47))
        assert len(s.recv(64)) == 48, address'
  first_start_stop
  printf "%s\n" "${output}"
  assert_success
}

@test "An empty database file is set up like a missing one" {
  db=/etc/pihole/empty-file.db
  rm -f "${db}"*
  install -o pihole -g pihole -m 0640 /dev/null "${db}"
  first_start_ftl "FTLCONF_files_database=${db}"
  code="$(curl -s -m 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:8097/api/info/messages || true)"
  first_start_stop
  tables="$(./pihole-FTL sqlite3 "${db}" "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name IN ('ftl', 'message', 'query_storage');" || true)"
  rm -f "${db}"*

  assert_equal "${code}" "200"
  assert_equal "${tables}" "3"
}

@test "A dnsmasq failing at startup lists its error and the missing capability in the web interface" {
  # Without CAP_NET_ADMIN, dnsmasq refuses to start the DHCP server
  first_start_ftl "FTLCONF_dhcp_active=true FTLCONF_dhcp_start=10.99.0.10 FTLCONF_dhcp_end=10.99.0.20 FTLCONF_dhcp_router=10.99.0.1"
  messages="$(curl -s -m 5 http://127.0.0.1:8097/api/info/messages | jq -r '.messages[] | "\(.type): \(.plain)"' || true)"
  first_start_stop

  printf "%s\n" "${messages}"
  run grep -c -x "DNSMASQ_CONFIG: Error in dnsmasq configuration: process is missing required capability NET_ADMIN" <<< "${messages}"
  assert_output "1"
  run grep -c -x "CAPABILITY: Linux capability CAP_NET_ADMIN is not available, needed for ARP injection while acting as the DHCP server" <<< "${messages}"
  assert_output "1"
  # The error is not written before the database is initialized
  run grep -c "SQLite3: cannot open file" "${first_start}/FTL.log"
  assert_output "0"
}

@test "An empty files.log.dnsmasq is kept and no pihole.log is written" {
  # The log flush below deletes the queries of the last 24 hours
  for f in /etc/pihole/pihole-FTL.db /etc/pihole/pihole-FTL.db-wal /etc/pihole/pihole-FTL.db-shm; do
    if [[ -e "${f}" ]]; then cp -p "${f}" "${f}.logempty"; fi
  done
  cp -p /etc/pihole/pihole.toml /tmp/pihole.toml.logempty
  cp -p /etc/pihole/dnsmasq.conf /tmp/dnsmasq.conf.logempty
  mv /var/log/pihole/pihole.log /var/log/pihole/pihole.log.kept
  sed -i 's|^    dnsmasq = "/var/log/pihole/pihole.log"$|    dnsmasq = ""|' /etc/pihole/pihole.toml
  # Receive what FTL sends to syslog, unless a syslog daemon listens already
  syslog_file=""
  if [[ ! -e /dev/log && ! -L /dev/log ]]; then
    syslog_file=/tmp/syslog.logempty
    : > "${syslog_file}"
    python3 -c 'import os, socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
s.bind("/dev/log")
os.chmod("/dev/log", 0o666)
with open(sys.argv[1], "ab", buffering=0) as f:
    while True:
        f.write(s.recv(65536) + b"\n")' "${syslog_file}" > /dev/null 2>&1 3>&- &
    syslog_pid=$!
    for i in $(seq 1 50); do
      [[ -S /dev/log ]] && break
      sleep 0.1
    done
  fi
  logsize_restart=$(stat -c%s /var/log/pihole/FTL.log)
  # The cache size makes dnsmasq warn at startup
  su pihole -s /bin/sh -c "FTLCONF_dns_cache_size=20000 /home/pihole/pihole-FTL" || true
  ./pihole-FTL wait-for 'Web server ports:' /var/log/pihole/FTL.log 30 "$logsize_restart" > /dev/null || true
  for i in $(seq 1 30); do
    if dig A a.ftl @127.0.0.1 +tries=1 +time=1 > /dev/null; then
      break
    fi
    sleep 1
  done
  reply="$(dig A a.ftl @127.0.0.1 +short +tries=1 +time=2 || true)"
  value="$(curl -s -m 5 http://127.0.0.1/api/config/files/log/dnsmasq | jq -c '.config.files.log.dnsmasq' || true)"
  logs="$(curl -s -m 5 http://127.0.0.1/api/logs/dnsmasq | jq -c '[.file, any(.log[]; .message | test("query\\[A\\] a\\.ftl from 127\\.0\\.0\\.1$"))]' || true)"
  flushed="$(curl -s -m 5 -X POST http://127.0.0.1/api/action/flush/logs | jq -r '.status' || true)"

  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  kill "$(cat /run/pihole-FTL.pid)" || true
  ./pihole-FTL wait-for '########## FTL terminated after' /var/log/pihole/FTL.log 30 "$logsize_before" > /dev/null || true
  kept="$(grep -c -E '^    dnsmasq = ""( ###|$)' /etc/pihole/pihole.toml || true)"
  written="$([[ -e /var/log/pihole/pihole.log ]] && echo yes || echo no)"
  problems="$(tail -c +$((logsize_restart + 1)) /var/log/pihole/FTL.log | grep -E "(WARNING|ERROR): .*(files\.log\.dnsmasq|pihole\.log|truncate|Not changing ownership)" || true)"
  syslog_query="none"
  syslog_warning="none"
  if [[ -n "${syslog_file}" ]]; then
    kill "${syslog_pid}" || true
    rm -f /dev/log
    # Daemon facility, info level, tagged as dnsmasq tags its own lines. With
    # misc.extraLogging, a serial number and the client come first
    syslog_query="$(grep -a -c -E '^<30>.{16}dnsmasq\[[0-9]+\]: .*query\[A\] a\.ftl from 127\.0\.0\.1$' "${syslog_file}" || true)"
    syslog_warning="$(grep -a -c -E '^<28>.{16}dnsmasq\[[0-9]+\]: cache size greater than 10000 ' "${syslog_file}" || true)"
    rm -f "${syslog_file}"
  fi

  # Put the suite's config, database and pihole.log back before checking anything
  mv /tmp/pihole.toml.logempty /etc/pihole/pihole.toml
  mv /tmp/dnsmasq.conf.logempty /etc/pihole/dnsmasq.conf
  rm -f /etc/pihole/pihole-FTL.db /etc/pihole/pihole-FTL.db-wal /etc/pihole/pihole-FTL.db-shm
  for f in /etc/pihole/pihole-FTL.db /etc/pihole/pihole-FTL.db-wal /etc/pihole/pihole-FTL.db-shm; do
    if [[ -e "${f}.logempty" ]]; then mv "${f}.logempty" "${f}"; fi
  done
  rm -f /var/log/pihole/pihole.log
  mv /var/log/pihole/pihole.log.kept /var/log/pihole/pihole.log

  printf "reply: %s, value: %s, logs: %s, flush: %s, kept: %s, pihole.log written: %s, syslog query/warning lines: %s/%s\n" "${reply}" "${value}" "${logs}" "${flushed}" "${kept}" "${written}" "${syslog_query}" "${syslog_warning}"
  [[ "${reply}" == "192.168.1.1" ]]
  [[ "${value}" == '""' ]]
  [[ "${logs}" == '["",true]' ]]
  [[ "${flushed}" == "success" ]]
  [[ "${kept}" == "1" ]]
  [[ "${written}" == "no" ]]
  [[ -z "${syslog_file}" || ${syslog_query} -ge 1 ]]
  [[ -z "${syslog_file}" || ${syslog_warning} -ge 1 ]]
  assert_equal "${problems}" ""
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
  run bash -c 'grep "WARNING:" /tmp/FTL.maxdbdays.log | grep -v -E "CAP_NET_ADMIN|CAP_NET_RAW|CAP_SYS_NICE|CAP_IPC_LOCK|CAP_CHOWN|CAP_NET_BIND_SERVICE|CAP_SYS_TIME|FTLCONF_|(negative DS reply without NS record received for ([a-z0-9-]+\.)*(ftl|icloud\.com|apple-dns\.net|in-addr\.arpa|ip6\.arpa),)|(nameserver 127.0.0.1 refused to do a recursive query)|(SSL/TLS certificate .* does not match domain "long-name-for-truncation-test-purpose-xxxxxxxxxxxxxxx\.long-name-for-truncation-test-purpose-yyyyyyyyyyyyyyy\.pi\.hole")|(Ignoring malformed TLS entry .(44s3|443xs). in webserver\.port)"'
  refute_output
  run bash -c 'grep "ERROR: " /tmp/FTL.maxdbdays.log | grep -v -E "(index\.html)|(Failed to create shared memory object)|(FTLCONF_debug_api is not a boolean)|(FTLCONF_files_pcap)|(Failed to set|adjust time during NTP sync: Insufficient permissions)|(nlrequest error)|(Failed to read ARP cache)|(Terminator: bind\(\) to 192\.0\.2\.1#9444 failed)|(Terminator: loading TLS certificate/key failed)|(Failed to reload TLS certificate )"'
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
  run bash -c 'grep "WARNING:" /tmp/FTL.dbimport-off.log | grep -v -E "CAP_NET_ADMIN|CAP_NET_RAW|CAP_SYS_NICE|CAP_IPC_LOCK|CAP_CHOWN|CAP_NET_BIND_SERVICE|CAP_SYS_TIME|FTLCONF_|(negative DS reply without NS record received for ([a-z0-9-]+\.)*(ftl|icloud\.com|apple-dns\.net|in-addr\.arpa|ip6\.arpa),)|(nameserver 127.0.0.1 refused to do a recursive query)|(SSL/TLS certificate .* does not match domain "long-name-for-truncation-test-purpose-xxxxxxxxxxxxxxx\.long-name-for-truncation-test-purpose-yyyyyyyyyyyyyyy\.pi\.hole")|(Ignoring malformed TLS entry .(44s3|443xs). in webserver\.port)"'
  refute_output
  run bash -c 'grep "ERROR: " /tmp/FTL.dbimport-off.log | grep -v -E "(index\.html)|(Failed to create shared memory object)|(FTLCONF_debug_api is not a boolean)|(FTLCONF_files_pcap)|(Failed to set|adjust time during NTP sync: Insufficient permissions)|(nlrequest error)|(Failed to read ARP cache)|(Terminator: bind\(\) to 192\.0\.2\.1#9444 failed)|(Terminator: loading TLS certificate/key failed)|(Failed to reload TLS certificate )"'
  refute_output
  run bash -c 'grep "CRIT:" /tmp/FTL.dbimport-off.log | grep -v "CRIT: pihole-FTL is already running"'
  refute_output

  run bash -c "./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db \"SELECT COUNT(*) FROM queries WHERE domain = 'dbimport-off.ftl';\""
  printf "disk queries for dbimport-off.ftl: %s\n" "${lines[0]}"
  [[ ${lines[0]} -ge 1 ]]
}

@test "Queries go to disk as the query log shows them, with their list IDs and the totals" {
  # The final export at the stop stores the queries, a restart reads them back
  ids_before=$(./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db ".timeout 5000" "SELECT IFNULL(MAX(id), -1) FROM query_storage;")
  totals_before=$(./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db ".timeout 5000" "SELECT (SELECT value FROM counters WHERE id = 0) || ' ' || (SELECT value FROM counters WHERE id = 1);")
  read -r total_before blocked_before <<< "${totals_before}"
  logsize_restart=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c 'su pihole -s /bin/sh -c /home/pihole/pihole-FTL'
  assert_success
  run bash -c "./pihole-FTL wait-for ' -> Known forward destinations' /var/log/pihole/FTL.log 30 $logsize_restart"
  assert_success
  run bash -c "./pihole-FTL wait-for 'Web server ports:' /var/log/pihole/FTL.log 30 $logsize_restart"
  assert_success
  for i in $(seq 1 30); do
    if dig A export-start.ftl @127.0.0.1 +tries=1 +time=1 > /dev/null; then
      break
    fi
    sleep 1
  done

  # Blocked by gravity, the exact denylist, a deny regex and through a CNAME,
  # allowed by the exact allowlist, an allow regex and antigravity, and one
  # on no list
  first=$(date +%s)
  for domain in gravity.ftl denied.ftl regex5.ftl cname-1.ftl allowed.ftl gravity-allowed.ftl antigravity.ftl a.ftl; do
    dig A "${domain}" -b 127.0.0.77 @127.0.0.1 +tries=1 +time=2 > /dev/null
  done
  # A query keeps the list ID of its verdict when the lists are reloaded
  # right after it
  logsize_reload=$(stat -c%s /var/log/pihole/FTL.log)
  dig A gravity.ftl -b 127.0.0.78 @127.0.0.1 +tries=1 +time=2 > /dev/null
  kill -SIGRTMIN "$(cat /run/pihole-FTL.pid)"
  run bash -c "./pihole-FTL wait-for 'deny regex for' /var/log/pihole/FTL.log 10 ${logsize_reload}"
  assert_success

  rows() {
    for client in 127.0.0.77 127.0.0.78; do
      curl -s "127.0.0.1/api/queries?client_ip=${client}&length=100$1"
    done | jq -sc '[.[].queries[] | [.id, .domain, .client.ip, .client.name, .status, .type, .reply.type, .dnssec, .list_id, .ede.code, .cname, .upstream]] | sort'
  }
  # None of them is ready yet, unless a slow runner took close to the 30 s
  # until the first one is
  if (( $(date +%s) - first < 25 )); then
    run rows "&disk=true"
    assert_output "[]"
  fi
  memory=$(rows "")
  run jq -c '[.[] | [.[1], .[8] != null]]' <<< "${memory}"
  assert_output '[["gravity.ftl",true],["denied.ftl",true],["regex5.ftl",true],["cname-1.ftl",true],["allowed.ftl",true],["gravity-allowed.ftl",true],["antigravity.ftl",true],["a.ftl",false],["gravity.ftl",true]]'

  # The final export stores them. The totals count what is stored, and the
  # time of the newest query is that of the newest row
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c "kill $(cat /run/pihole-FTL.pid)"
  assert_success
  run bash -c "./pihole-FTL wait-for '########## FTL terminated after' /var/log/pihole/FTL.log 30 $logsize_before"
  assert_success
  run bash -c "./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db \".timeout 5000\" \"SELECT (SELECT value FROM counters WHERE id = 0) - ${total_before} - COUNT(*), (SELECT value FROM counters WHERE id = 1) - ${blocked_before} - COUNT(*) FILTER (WHERE status IN (1, 4, 5, 6, 7, 8, 9, 10, 11, 15, 16, 18)), ABS((SELECT value FROM ftl WHERE id = 1) - MAX(timestamp)) < 0.001, COUNT(*) > 9 FROM query_storage WHERE id > ${ids_before};\""
  printf "total and blocked beyond the rows stored, newest timestamp, rows: %s\n" "${lines[0]}"
  assert_output "0|0|1|1"

  # On disk they are what the query log showed before the stop
  totals=$(./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db "SELECT COUNT(*), CAST(MIN(timestamp) AS INTEGER) FROM query_storage;")
  logsize_import=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c 'su pihole -s /bin/sh -c /home/pihole/pihole-FTL'
  assert_success
  run bash -c "./pihole-FTL wait-for 'queries from the long-term database' /var/log/pihole/FTL.log 30 $logsize_import"
  assert_success
  run bash -c "./pihole-FTL wait-for 'Web server ports:' /var/log/pihole/FTL.log 30 $logsize_import"
  assert_success
  # The import completion message covers the disk totals as well
  run jq -r '[.queries_disk, (.earliest_timestamp_disk | floor)] | join("|")' <<< "$(curl -s 127.0.0.1/api/info/database)"
  assert_output "${totals}"
  disk=$(rows "&disk=true")
  printf "in memory before the stop: %s\non disk: %s\n" "${memory}" "${disk}"
  assert_equal "${disk}" "${memory}"
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c "kill $(cat /run/pihole-FTL.pid)"
  assert_success
  run bash -c "./pihole-FTL wait-for '########## FTL terminated after' /var/log/pihole/FTL.log 30 $logsize_before"
  assert_success

  tail -c +$((logsize_restart + 1)) /var/log/pihole/FTL.log > /tmp/FTL.export.log
  run bash -c 'grep "WARNING:" /tmp/FTL.export.log | grep -v -E "CAP_NET_ADMIN|CAP_NET_RAW|CAP_SYS_NICE|CAP_IPC_LOCK|CAP_CHOWN|CAP_NET_BIND_SERVICE|CAP_SYS_TIME|FTLCONF_|(negative DS reply without NS record received for ([a-z0-9-]+\.)*(ftl|icloud\.com|apple-dns\.net|in-addr\.arpa|ip6\.arpa),)|(nameserver 127.0.0.1 refused to do a recursive query)|(SSL/TLS certificate .* does not match domain "long-name-for-truncation-test-purpose-xxxxxxxxxxxxxxx\.long-name-for-truncation-test-purpose-yyyyyyyyyyyyyyy\.pi\.hole")|(Ignoring malformed TLS entry .(44s3|443xs). in webserver\.port)"'
  refute_output
  run bash -c 'grep "ERROR: " /tmp/FTL.export.log | grep -v -E "(index\.html)|(Failed to create shared memory object)|(FTLCONF_debug_api is not a boolean)|(FTLCONF_files_pcap)|(Failed to set|adjust time during NTP sync: Insufficient permissions)|(nlrequest error)|(Failed to read ARP cache)|(Terminator: bind\(\) to 192\.0\.2\.1#9444 failed)|(Terminator: loading TLS certificate/key failed)|(Failed to reload TLS certificate )"'
  refute_output
  run bash -c 'grep "CRIT:" /tmp/FTL.export.log | grep -v "CRIT: pihole-FTL is already running"'
  refute_output
}

@test "A query stored after its client was renamed keeps the name it was made with" {
  # The test configuration resolves no client names. This instance resolves
  # 127.0.0.23 through dns.hosts and renames it between two of its queries.
  # The final export at the stop stores them with a third one, made after the
  # rename and more than one chunk of the export later
  cp -p /etc/pihole/pihole.toml /tmp/pihole.toml.rename
  logsize_restart=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c 'su pihole -s /bin/sh -c "FTLCONF_database_DBimport=false FTLCONF_resolver_resolveIPv4=true FTLCONF_resolver_refreshNames=ALL /home/pihole/pihole-FTL"'
  assert_success
  run bash -c "./pihole-FTL wait-for ' -> Known forward destinations' /var/log/pihole/FTL.log 30 $logsize_restart"
  assert_success
  run bash -c "./pihole-FTL wait-for 'Web server ports:' /var/log/pihole/FTL.log 30 $logsize_restart"
  assert_success
  hosts=$(curl -s 127.0.0.1/api/config/dns/hosts | jq -c '.config.dns.hosts')
  # Point 127.0.0.23 at a name, then wait until FTL's client has it
  set_name() {
    [[ "$(curl -s -o /dev/null -w '%{http_code}' -X PATCH 127.0.0.1/api/config -d "$(jq -c --arg host "127.0.0.23 $1" '{config: {dns: {hosts: (. + [$host])}}}' <<< "${hosts}")")" == "200" ]] || return 1
    for i in $(seq 1 30); do
      [[ "$(dig -x 127.0.0.23 @127.0.0.1 +short)" == "$1." ]] && break
      sleep 1
    done
    kill -SIGRTMIN+4 "$(cat /run/pihole-FTL.pid)"
    for i in $(seq 1 30); do
      [[ "$(curl -s '127.0.0.1/api/stats/top_clients?count=1000' | jq -r '.clients[] | select(.ip == "127.0.0.23") | .name')" == "$1" ]] && return 0
      sleep 1
    done
    return 1
  }
  first=$(date +%s)
  dig A one.rename.ftl -b 127.0.0.23 @127.0.0.1 +tries=1 +time=2 > /dev/null
  run set_name old-rename.ftl
  assert_success
  dig A two.rename.ftl -b 127.0.0.23 @127.0.0.1 +tries=1 +time=2 > /dev/null
  run set_name new-rename.ftl
  assert_success
  stored() {
    ./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db ".timeout 5000" "SELECT d.domain, IFNULL(c.name, '') FROM query_storage q JOIN domain_by_id d ON d.id = q.domain JOIN client_by_id c ON c.id = q.client WHERE d.domain GLOB '*.rename.ftl' ORDER BY q.id;"
  }
  # Not stored before the rename, unless a slow runner took close to the
  # 30 s until the first one is ready
  if (( $(date +%s) - first < 25 )); then
    run stored
    refute_output
  fi
  # The rows found for the first two do not serve the third one, which gets
  # the row of the current name
  for i in $(seq 1 70); do
    echo "A pad-${i}.chunk.ftl -b 127.0.0.24 @127.0.0.1 +tries=1 +time=2"
  done | dig -f - > /dev/null
  dig A three.rename.ftl -b 127.0.0.23 @127.0.0.1 +tries=1 +time=2 > /dev/null
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c "kill $(cat /run/pihole-FTL.pid)"
  assert_success
  run bash -c "./pihole-FTL wait-for '########## FTL terminated after' /var/log/pihole/FTL.log 30 $logsize_before"
  assert_success
  run stored
  assert_output "one.rename.ftl|
two.rename.ftl|old-rename.ftl
three.rename.ftl|new-rename.ftl"

  cp -p /tmp/pihole.toml.rename /etc/pihole/pihole.toml
  ./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db ".timeout 5000" "DELETE FROM query_storage WHERE client IN (SELECT id FROM client_by_id WHERE ip IN ('127.0.0.23', '127.0.0.24')); DELETE FROM client_by_id WHERE ip IN ('127.0.0.23', '127.0.0.24'); DELETE FROM domain_by_id WHERE domain GLOB '*.rename.ftl' OR domain GLOB '*.chunk.ftl';"
}

@test "Client names of older queries survive a compaction of the string pool" {
  # Filling a large /dev/shm would take too much memory
  size=$(df -k /dev/shm | awk 'END {print $2}')
  (( size <= 131072 )) || skip "/dev/shm is too large"
  db=/tmp/compaction.db
  now=$(date +%s)
  # Many old queries whose domains can go, and two names of one client
  ./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db ".timeout 5000" ".backup ${db}"
  ./pihole-FTL sqlite3 "${db}" "DELETE FROM query_storage;
    INSERT INTO client_by_id (id,ip,name) VALUES (900001,'10.9.9.9','old.lab'),(900002,'10.9.9.9','new.lab');
    WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x<2000) INSERT INTO domain_by_id (id,domain) SELECT 900000+x, printf('%0200d',x) FROM c;
    INSERT INTO query_storage (id,timestamp,type,status,domain,client,reply_type,dnssec) SELECT id-900000,${now}-70000+30*(id-900000),1,2,id,900002,3,2 FROM domain_by_id WHERE id > 900000;
    INSERT INTO query_storage (id,timestamp,type,status,domain,client,reply_type,dnssec) VALUES (2001,${now}-7000,1,2,900001,900001,3,2),(2002,${now}-6000,1,2,900001,900002,3,2);"
  chown pihole:pihole "${db}"
  first_start_ftl "FTLCONF_files_database=${db}"
  ./pihole-FTL wait-for 'Imported 2002 queries' "${first_start}/FTL.log" 30 0 > /dev/null || true
  names() { curl -s "http://127.0.0.1:8097/api/queries?client_ip=10.9.9.9&from=$((now-7200))" | jq -c '[.queries[].client.name]'; }
  before="$(names)"
  fallocate -l "$(( $(df -k /dev/shm | awk 'END {print $4}') - size * 8 / 100 ))K" /dev/shm/filler
  # Only until the first compaction, later ones remove the two queries, too
  for i in $(seq 1 60); do
    for j in $(seq 1 20); do
      printf 'A %060d.%060d.%060d.test -p 5397 @127.0.0.1 +tries=1 +time=1\n' "$i" "$j" "$i"
    done | dig -f - > /dev/null || true
    grep -q 'Compacted the string pool' "${first_start}/FTL.log" && break
    sleep 0.1
  done
  compacted=$(grep -c 'Compacted the string pool' "${first_start}/FTL.log" || true)
  after="$(names)"
  rm -f /dev/shm/filler
  first_start_stop
  rm -f "${db}"*

  printf "compacted: %s, before: %s, after: %s\n" "${compacted}" "${before}" "${after}"
  assert_equal "${compacted}" "1"
  assert_equal "${before}" '["new.lab","old.lab"]'
  assert_equal "${after}" "${before}"
}

@test "FTL starts with the newest part of a history that does not fit into /dev/shm" {
  # Filling a large /dev/shm would take too much memory
  size=$(df -k /dev/shm | awk 'END {print $2}')
  (( size <= 131072 )) || skip "/dev/shm is too large"
  db=/tmp/small-shm.db
  now=$(date +%s)
  results=()
  # Too many queries, then too many names. FTL has about 5 MB until the garbage
  # collection would make room, and /dev/shm is full another tenth later
  for case in "200000 1 queries" "30000 30000 domains"; do
    read -r rows names what <<< "${case}"
    ./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db ".timeout 5000" ".backup ${db}"
    ./pihole-FTL sqlite3 "${db}" "DELETE FROM query_storage;
      INSERT INTO client_by_id (id,ip,name) VALUES (900001,'10.9.9.9','');
      WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x<${names}) INSERT INTO domain_by_id (id,domain) SELECT 900000+x, printf('%0240d',x) FROM c;
      WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x<${rows}) INSERT INTO query_storage (id,timestamp,type,status,domain,client,reply_type,dnssec) SELECT x,${now}-80000+x*70000.0/${rows},1,2,900001+x%${names},900001,3,2 FROM c;"
    chown pihole:pihole "${db}"
    fallocate -l "$(( size * 9 / 10 - 5120 - $(df -k /dev/shm | awk 'END {print $3}') ))K" /dev/shm/filler
    first_start_ftl "FTLCONF_files_database=${db} FTLCONF_misc_check_shmem=50"
    ./pihole-FTL wait-for ' queries from the long-term database' "${first_start}/FTL.log" 60 0 > /dev/null || true
    left_out=$(grep -c "Not enough room in /dev/shm for the ${what}\|Not enough room in /dev/shm for the ${rows} ${what}" "${first_start}/FTL.log" || true)
    history=$(curl -s "http://127.0.0.1:8097/api/queries?client_ip=10.9.9.9&length=1" | jq -c "[.queries[0].id == ${rows}, .recordsTotal > 1000, .recordsTotal < ${rows}]" || true)
    dig +tries=1 +time=5 -p 5397 @127.0.0.1 pi.hole > /dev/null && answers=1 || answers=0
    # The garbage collection thread stores the warning
    for i in $(seq 1 50); do
      shortage=$(curl -s http://127.0.0.1:8097/api/info/messages | jq '[.messages[] | select(.type == "SHMEM")] | length' || true)
      [[ "${shortage}" == "1" ]] && break
      sleep 0.2
    done
    rm -f /dev/shm/filler
    first_start_stop
    rm -f "${db}"*
    results+=("${what} ${left_out} ${history:-none} ${answers} ${shortage:-none}")
  done

  printf "limited by, left out, [newest, some, not all], answers, shortage: %s\n" "${results[@]}"
  assert_equal "${results[0]}" "queries 1 [true,true,true] 1 1"
  assert_equal "${results[1]}" "domains 1 [true,true,true] 1 1"
}

@test "Queries answered during the history import are stored when FTL stops before it is done" {
  # The environment variable ends up in pihole.toml, so it is restored
  cp -p /etc/pihole/pihole.toml /tmp/pihole.toml.import-stop
  db=/etc/pihole/import-stop.db
  now=$(date +%s)
  ./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db ".timeout 5000" ".backup ${db}"
  ./pihole-FTL sqlite3 "${db}" "DELETE FROM query_storage;
    INSERT INTO client_by_id (id,ip,name) VALUES (900001,'10.9.9.9','');
    WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x<60000) INSERT INTO domain_by_id (id,domain) SELECT 900000+x, 'imported-'||x||'.ftl' FROM c;
    INSERT INTO query_storage (id,timestamp,type,status,domain,client,reply_type,dnssec) SELECT id-900000,${now}-70000+(id-900000)/2,1,2,id,900001,3,2 FROM domain_by_id WHERE id > 900000;"
  chown pihole:pihole "${db}"
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  su pihole -s /bin/sh -c "FTLCONF_files_database=${db} /home/pihole/pihole-FTL" || true
  answers=0
  for i in $(seq 1 60); do
    dig +tries=1 +time=1 @127.0.0.1 during-import.ftl > /dev/null && answers=1 && break
    sleep 0.1
  done
  kill "$(cat /run/pihole-FTL.pid)" || true
  ./pihole-FTL wait-for '########## FTL terminated after' /var/log/pihole/FTL.log 30 "${logsize_before}" > /dev/null || true
  aborted=$(tail -c +$((logsize_before + 1)) /var/log/pihole/FTL.log | grep -c "Aborted import after" || true)
  stored=$(./pihole-FTL sqlite3 "${db}" "SELECT COUNT(*) FROM queries WHERE domain = 'during-import.ftl';")
  rm -f "${db}"*
  cp -p /tmp/pihole.toml.import-stop /etc/pihole/pihole.toml

  printf "import aborted: %s, answered: %s, stored: %s\n" "${aborted}" "${answers}" "${stored}"
  assert_equal "${answers}" "1"
  # A reply later than dig's 1 s makes the loop ask again, and FTL stores both
  [[ ${stored} -ge 1 ]]
}

@test "Garbage collection removes old queries when webserver.api.maxHistory is 0" {
  # The garbage collector runs once per minute then and keeps only the
  # queries that can still receive a reply or are not stored yet. The export
  # runs every 45 s here, so the collector also runs between two exports. All
  # of them reach the disk, and a rate-limited client stays limited when none
  # of its queries is left
  # With debug.gc, each run replaces the string dump of the run before
  rm -f /tmp/stringdump.txt
  su pihole -s /bin/sh -c 'echo "String dump starting at an earlier run" > /tmp/stringdump.txt'
  logsize_restart=$(stat -c%s /var/log/pihole/FTL.log)
  logsize_dnsmasq=$(stat -c%s /var/log/pihole/pihole.log)
  run bash -c 'su pihole -s /bin/sh -c "FTLCONF_webserver_api_maxHistory=0 FTLCONF_database_DBinterval=45 FTLCONF_dns_rateLimit_count=250 FTLCONF_dns_rateLimit_interval=3600 /home/pihole/pihole-FTL"'
  assert_success
  run bash -c "./pihole-FTL wait-for ' -> Known forward destinations' /var/log/pihole/FTL.log 30 $logsize_restart"
  assert_success
  for i in $(seq 1 30); do
    if dig A maxhistory-zero-0.ftl @127.0.0.1 +tries=1 +time=1 > /dev/null; then
      break
    fi
    sleep 1
  done

  # The activity graph shows a recent, aligned interval right after the start
  run bash -c "curl -s 127.0.0.1/api/history | jq '.history[0].timestamp | . % 600 == 300 and . > $(date +%s) - 600'"
  assert_output "true"

  # 127.0.0.2 exceeds the rate limit
  for i in $(seq 1 251); do
    dig A "ratelimit-${i}.ftl" -b 127.0.0.2 @127.0.0.1 +tries=1 +time=1 > /dev/null || true
  done
  run bash -c "dig A ratelimit-0.ftl -b 127.0.0.2 @127.0.0.1 +tries=1 +time=1 | grep -oE 'status: [A-Z]+'"
  assert_output "status: REFUSED"
  limited=$(date +%s)

  # One query per second until a run whose cutoff lies past the burst has
  # removed queries, the second run after it does at the latest
  for i in $(seq 1 150); do
    dig A "maxhistory-zero-${i}.ftl" @127.0.0.1 +tries=1 +time=1 > /dev/null || true
    if tail -c +$((logsize_restart + 1)) /var/log/pihole/FTL.log | awk -v t="${limited}" '
         /GC starting, mintime:/ { match($0, /\([0-9]+\)/); past = substr($0, RSTART + 1, RLENGTH - 2) + 0 >= t }
         /GC removed [1-9][0-9]* queries/ { if(past) done = 1 }
         END { exit !done }'; then
      break
    fi
    sleep 1
  done
  run bash -c "tail -c +$((logsize_restart + 1)) /var/log/pihole/FTL.log | grep -E 'GC (starting|removed)'"
  printf "%s\n" "${lines[@]}"
  assert_output --regexp "GC removed [1-9][0-9]* queries"

  # The file holds one complete dump, the earlier one is gone
  run bash -c "./pihole-FTL wait-for 'Summary:' /tmp/stringdump.txt 30 0"
  assert_success
  run grep -c "^String dump starting at" /tmp/stringdump.txt
  assert_output "1"

  # None of the queries of 127.0.0.2 is left in memory, it is still limited
  run bash -c "dig A ratelimit-after.ftl -b 127.0.0.2 @127.0.0.1 +tries=1 +time=1 | grep -oE 'status: [A-Z]+'"
  assert_output "status: REFUSED"

  # The final export on termination stores what is left in memory
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c "kill $(cat /run/pihole-FTL.pid)"
  assert_success
  run bash -c "./pihole-FTL wait-for '########## FTL terminated after' /var/log/pihole/FTL.log 30 $logsize_before"
  assert_success
  sent=$(tail -c +$((logsize_dnsmasq + 1)) /var/log/pihole/pihole.log | grep -cE "query\[A\] maxhistory-zero-[0-9]+\.ftl ")
  run bash -c "./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db \"SELECT COUNT(*) FROM queries WHERE domain GLOB 'maxhistory-zero-*.ftl';\""
  printf "queries sent: %s, stored on disk: %s\n" "${sent}" "${lines[0]}"
  [[ ${sent} -ge 1 ]]
  assert_equal "${lines[0]}" "${sent}"

  tail -c +$((logsize_restart + 1)) /var/log/pihole/FTL.log > /tmp/FTL.maxhistory-zero.log
  run bash -c 'grep "WARNING:" /tmp/FTL.maxhistory-zero.log | grep -v -E "CAP_NET_ADMIN|CAP_NET_RAW|CAP_SYS_NICE|CAP_IPC_LOCK|CAP_CHOWN|CAP_NET_BIND_SERVICE|CAP_SYS_TIME|FTLCONF_|(negative DS reply without NS record received for ([a-z0-9-]+\.)*(ftl|icloud\.com|apple-dns\.net|in-addr\.arpa|ip6\.arpa),)|(nameserver 127.0.0.1 refused to do a recursive query)|(SSL/TLS certificate .* does not match domain "long-name-for-truncation-test-purpose-xxxxxxxxxxxxxxx\.long-name-for-truncation-test-purpose-yyyyyyyyyyyyyyy\.pi\.hole")|(Ignoring malformed TLS entry .(44s3|443xs). in webserver\.port)"'
  refute_output
  run bash -c 'grep "ERROR: " /tmp/FTL.maxhistory-zero.log | grep -v -E "(index\.html)|(Failed to create shared memory object)|(FTLCONF_debug_api is not a boolean)|(FTLCONF_files_pcap)|(Failed to set|adjust time during NTP sync: Insufficient permissions)|(nlrequest error)|(Failed to read ARP cache)|(Terminator: bind\(\) to 192\.0\.2\.1#9444 failed)|(Terminator: loading TLS certificate/key failed)|(Failed to reload TLS certificate )"'
  refute_output
  run bash -c 'grep "CRIT:" /tmp/FTL.maxhistory-zero.log | grep -v "CRIT: pihole-FTL is already running"'
  refute_output
}

@test "Clients and domains left with only hidden queries are hidden again" {
  # 127.0.0.1 asks once visibly, then only hidden once dns.ignoreLocalhost is
  # enabled. After GC removed the visible query, neither may still be listed
  logsize_restart=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c 'su pihole -s /bin/sh -c "FTLCONF_webserver_api_maxHistory=0 /home/pihole/pihole-FTL"'
  assert_success
  run bash -c "./pihole-FTL wait-for ' -> Known forward destinations' /var/log/pihole/FTL.log 30 $logsize_restart"
  assert_success
  for i in $(seq 1 30); do
    if dig A hidden-again.ftl @127.0.0.1 +tries=1 +time=1 > /dev/null; then
      break
    fi
    sleep 1
  done
  visible=$(date +%s)
  clients_visible=$(curl -s "127.0.0.1/api/history/clients?N=0" | jq '.clients | has("127.0.0.1")')
  domains_visible=$(curl -s 127.0.0.1/api/stats/summary | jq '.queries.unique_domains')

  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c 'curl -s -X PATCH http://127.0.0.1/api/config -d "{\"config\":{\"dns\":{\"ignoreLocalhost\":true}}}"'
  run bash -c "./pihole-FTL wait-for 'INFO: Config file written to /etc/pihole/pihole.toml' /var/log/pihole/FTL.log 5 $logsize_before"
  assert_success

  # Hidden queries until a run whose cutoff lies past the visible query has
  # removed queries
  for i in $(seq 1 180); do
    dig A hidden-again.ftl @127.0.0.1 +tries=1 +time=1 > /dev/null || true
    if tail -c +$((logsize_restart + 1)) /var/log/pihole/FTL.log | awk -v t="$((visible + 1))" '
         /GC starting, mintime:/ { match($0, /\([0-9]+\)/); past = substr($0, RSTART + 1, RLENGTH - 2) + 0 >= t }
         /GC removed [1-9][0-9]* queries/ { if(past) done = 1 }
         END { exit !done }'; then
      break
    fi
    sleep 1
  done
  clients_hidden=$(curl -s "127.0.0.1/api/history/clients?N=0" | jq '.clients | has("127.0.0.1")')
  domains_hidden=$(curl -s 127.0.0.1/api/stats/summary | jq '.queries.unique_domains')

  # Restore before asserting, the tests after this one start FTL afresh
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c 'curl -s -X PATCH http://127.0.0.1/api/config -d "{\"config\":{\"dns\":{\"ignoreLocalhost\":false}}}"'
  run bash -c "./pihole-FTL wait-for 'INFO: Config file written to /etc/pihole/pihole.toml' /var/log/pihole/FTL.log 5 $logsize_before"
  assert_success
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c "kill $(cat /run/pihole-FTL.pid)"
  assert_success
  run bash -c "./pihole-FTL wait-for '########## FTL terminated after' /var/log/pihole/FTL.log 30 $logsize_before"
  assert_success

  printf "127.0.0.1 listed: %s -> %s\nunique domains: %s -> %s\n" "${clients_visible}" "${clients_hidden}" "${domains_visible}" "${domains_hidden}"
  [[ "${clients_visible}" == "true" ]]
  [[ "${clients_hidden}" == "false" ]]
  [[ ${domains_hidden} -lt ${domains_visible} ]]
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

@test "Raising misc.privacylevel at runtime hides known domains and clients in the database, and stores nothing at level 3" {
  logsize_restart=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c 'su pihole -s /bin/sh -c /home/pihole/pihole-FTL'
  assert_success
  run bash -c "./pihole-FTL wait-for ' -> Known forward destinations' /var/log/pihole/FTL.log 30 $logsize_restart"
  assert_success
  run bash -c "./pihole-FTL wait-for 'Web server ports:' /var/log/pihole/FTL.log 30 $logsize_restart"
  assert_success
  for i in $(seq 1 30); do
    if dig A privacy-known.ftl @127.0.0.1 +tries=1 +time=1 > /dev/null; then
      break
    fi
    sleep 1
  done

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
  run bash -c 'curl -s -o /dev/null -w "%{http_code}" -X PATCH http://127.0.0.1/api/config -H "Content-Type: application/json" -d "{\"config\":{\"misc\":{\"privacylevel\":3}}}"'
  assert_output "200"
  level3=$(( $(date +%s) + 1 ))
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

  run bash -c "./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db \"SELECT (SELECT COUNT(*) FROM queries WHERE domain = 'privacy-known.ftl'), (SELECT COUNT(*) FROM queries WHERE timestamp >= ${level1} AND domain = 'privacy-known.ftl'), (SELECT COUNT(*) FROM queries WHERE timestamp >= ${level1} AND domain = 'hidden'), (SELECT COUNT(*) FROM queries WHERE timestamp >= ${level2} AND client = '127.0.0.1'), (SELECT COUNT(*) FROM queries WHERE timestamp >= ${level2} AND client = '0.0.0.0'), (SELECT COUNT(*) FROM queries WHERE timestamp >= ${level3});\""
  printf "named, named after level 1, hidden, client after level 2, hidden client, after level 3: %s\n" "${lines[0]}"
  IFS='|' read -r named named_hidden hidden client_shown client_hidden level3_stored <<< "${lines[0]}"
  [[ ${named} -ge 1 ]]
  [[ ${named_hidden} == 0 ]]
  [[ ${hidden} -ge 2 ]]
  [[ ${client_shown} == 0 ]]
  [[ ${client_hidden} -ge 1 ]]
  [[ ${level3_stored} == 0 ]]

  tail -c +$((logsize_restart + 1)) /var/log/pihole/FTL.log > /tmp/FTL.privacylevel.log
  run bash -c 'grep "ERROR: " /tmp/FTL.privacylevel.log | grep -v -E "(index\.html)|(Failed to create shared memory object)|(FTLCONF_debug_api is not a boolean)|(FTLCONF_files_pcap)|(Failed to set|adjust time during NTP sync: Insufficient permissions)|(nlrequest error)|(Failed to read ARP cache)|(Terminator: bind\(\) to 192\.0\.2\.1#9444 failed)|(Terminator: loading TLS certificate/key failed)|(Failed to reload TLS certificate )"'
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
  run bash -c "./pihole-FTL wait-for 'Web server ports:' /var/log/pihole/FTL.log 30 $logsize_restart"
  assert_success
  for i in $(seq 1 30); do
    if dig A privacy-maximum.ftl @127.0.0.1 +tries=1 +time=1 > /dev/null; then
      break
    fi
    sleep 1
  done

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

  # Lowering the level restarts FTL. The stopping instance stores every query
  # not on disk yet, with the lowered level in place
  logsize_lower=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c 'curl -s -o /dev/null -w "%{http_code}" -X PATCH http://127.0.0.1/api/config -H "Content-Type: application/json" -d "{\"config\":{\"misc\":{\"privacylevel\":0}}}"'
  assert_output "200"
  run bash -c "./pihole-FTL wait-for 'queries from the long-term database' /var/log/pihole/FTL.log 30 $logsize_lower"
  assert_success
  run bash -c "./pihole-FTL wait-for 'Web server ports:' /var/log/pihole/FTL.log 30 $logsize_lower"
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
  run bash -c 'grep "WARNING:" /tmp/FTL.privacylevel3.log | grep -v -E "CAP_NET_ADMIN|CAP_NET_RAW|CAP_SYS_NICE|CAP_IPC_LOCK|CAP_CHOWN|CAP_NET_BIND_SERVICE|CAP_SYS_TIME|FTLCONF_|(negative DS reply without NS record received for ([a-z0-9-]+\.)*(ftl|icloud\.com|apple-dns\.net|in-addr\.arpa|ip6\.arpa),)|(nameserver 127.0.0.1 refused to do a recursive query)|(SSL/TLS certificate .* does not match domain "long-name-for-truncation-test-purpose-xxxxxxxxxxxxxxx\.long-name-for-truncation-test-purpose-yyyyyyyyyyyyyyy\.pi\.hole")|(Ignoring malformed TLS entry .(44s3|443xs). in webserver\.port)"'
  refute_output
  run bash -c 'grep "ERROR: " /tmp/FTL.privacylevel3.log | grep -v -E "(index\.html)|(Failed to create shared memory object)|(FTLCONF_debug_api is not a boolean)|(FTLCONF_files_pcap)|(Failed to set|adjust time during NTP sync: Insufficient permissions)|(nlrequest error)|(Failed to read ARP cache)|(Terminator: bind\(\) to 192\.0\.2\.1#9444 failed)|(Terminator: loading TLS certificate/key failed)|(Failed to reload TLS certificate )"'
  refute_output
  run bash -c 'grep "CRIT:" /tmp/FTL.privacylevel3.log | grep -v "CRIT: pihole-FTL is already running"'
  refute_output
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

  logsize_dnsmasq=$(stat -c%s /var/log/pihole/pihole.log)
  dig A swap.special.gravity.ftl @127.0.0.1 +tries=1 +time=2 > /dev/null
  run bash -c "./pihole-FTL wait-for 'gravity blocked swap.special.gravity.ftl is' /var/log/pihole/pihole.log 5 $logsize_dnsmasq"
  assert_success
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

@test "dnsmasq writes the PCAP header to a fresh or empty files.pcap" {
  rm -rf /tmp/pcap-run
  mkdir /tmp/pcap-run
  touch /tmp/pcap-run/empty.pcap
  chown -R pihole:pihole /tmp/pcap-run
  for f in /tmp/pcap-run/new.pcap /tmp/pcap-run/empty.pcap; do
    logsize_restart=$(stat -c%s /var/log/pihole/FTL.log)
    # FTL stays up if dnsmasq refuses the file, so do not wait on its output
    run bash -c "su pihole -s /bin/sh -c 'FTLCONF_files_pcap=$f /home/pihole/pihole-FTL' > /dev/null 2>&1"
    assert_success
    run bash -c "./pihole-FTL wait-for ' -> Known forward destinations' /var/log/pihole/FTL.log 30 $logsize_restart"
    assert_success

    run bash -c "dig A pcap.ftl @127.0.0.1 +tries=3 +time=2 +short"
    assert_success
    run bash -c "od -An -tx4 -N4 $f | tr -d ' '"
    assert_output 'a1b2c3d4'

    logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
    run bash -c "kill $(cat /run/pihole-FTL.pid)"
    assert_success
    run bash -c "./pihole-FTL wait-for '########## FTL terminated after' /var/log/pihole/FTL.log 30 $logsize_before"
    assert_success

    run bash -c "tail -c +$((logsize_restart + 1)) /var/log/pihole/FTL.log | grep -E 'CRIT:|disabling PCAP'"
    refute_output
  done
  # pihole.toml keeps the value set via the environment
  run bash -c './pihole-FTL --config files.pcap ""'
  assert_success
  rm -rf /tmp/pcap-run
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

start_ftl_afresh() {
  logsize_restart=$(stat -c%s /var/log/pihole/FTL.log)
  su pihole -s /bin/sh -c "$1 /home/pihole/pihole-FTL"
  ./pihole-FTL wait-for ' -> Known forward destinations' /var/log/pihole/FTL.log 30 "$logsize_restart" > /dev/null
}

# Stop FTL in any case, so a failed test does not leave it running for the next
stop_ftl() {
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  pid=$(cat /run/pihole-FTL.pid 2> /dev/null)
  [[ -n "${pid}" ]] || return 0
  kill "${pid}"
  if ! ./pihole-FTL wait-for '########## FTL terminated after' /var/log/pihole/FTL.log 30 "$logsize_before" > /dev/null; then
    kill -9 "${pid}"
    return 1
  fi
}

@test "pihole.log lists a UDP query before a TCP query sent after it" {
  started=0
  start_ftl_afresh || started=$?

  logsize_dnsmasq=$(stat -c%s /var/log/pihole/pihole.log)
  for i in $(seq 1 30); do
    dig @127.0.0.1 +tries=1 +time=2 "order-u${i}.home.arpa" +notcp "order-t${i}.home.arpa" +tcp > /dev/null
  done
  ./pihole-FTL wait-for 'query[A] order-u30.home.arpa ' /var/log/pihole/pihole.log 5 "$logsize_dnsmasq" > /dev/null || true
  ./pihole-FTL wait-for 'query[A] order-t30.home.arpa ' /var/log/pihole/pihole.log 5 "$logsize_dnsmasq" > /dev/null || true

  # Count the pairs whose TCP query is not listed after the UDP query
  misordered=$(tail -c +$((logsize_dnsmasq + 1)) /var/log/pihole/pihole.log | awk '
    /query\[A\] order-/ { for(i = 1; i <= NF; i++) if($i ~ /^order-/ && !($i in seen)) seen[$i] = NR }
    END { bad = 0; for(i = 1; i <= 30; i++) { u = seen["order-u" i ".home.arpa"]; t = seen["order-t" i ".home.arpa"]; if(!u || !t || t < u) bad++ } print bad }')
  stopped=0
  stop_ftl || stopped=$?

  printf "pairs out of order: %s\n" "${misordered}"
  [[ ${started} == 0 && ${stopped} == 0 ]]
  [[ ${misordered} == 0 ]]
}

@test "A TCP query or many warnings do not stall DNS while pihole.log cannot be written" {
  # A FIFO whose reader is stopped blocks writes to pihole.log like a stuck disk.
  # Each missing addn-hosts file logs an error on every SIGHUP
  missing=$(for i in $(seq 1 40); do printf 'addn-hosts=/nonexistent/hosts%s;' "$i"; done)
  mv /var/log/pihole/pihole.log /var/log/pihole/pihole.log.saved
  mkfifo -m 0640 /var/log/pihole/pihole.log
  chown pihole:pihole /var/log/pihole/pihole.log
  cat /var/log/pihole/pihole.log > /dev/null 3>&- &
  reader=$!
  started=0
  start_ftl_afresh "FTLCONF_dns_rateLimit_count=0 FTLCONF_misc_dnsmasq_lines='${missing}'" || started=$?

  kill -STOP "${reader}"
  for i in $(seq 1 1500); do echo "fill-${i}.home.arpa"; done > /tmp/pihole_log_fill
  timeout 60 dig -f /tmp/pihole_log_fill @127.0.0.1 +tries=1 +time=1 > /dev/null || true
  dig +tcp +tries=1 +time=5 tcp-stall.home.arpa @127.0.0.1 > /dev/null 3>&- &
  sleep 0.5
  status_udp=$(dig +tries=1 +time=2 udp-after-tcp.home.arpa @127.0.0.1 | grep -oE 'status: [A-Z]+' || true)
  kill -HUP "$(cat /run/pihole-FTL.pid)" || true
  sleep 0.5
  status_warn=$(dig +tries=1 +time=2 udp-after-warnings.home.arpa @127.0.0.1 | grep -oE 'status: [A-Z]+' || true)

  # Clean up before asserting, so a failure does not leave the FIFO behind
  kill -CONT "${reader}"
  # QEMU has no robust mutexes: a TCP worker killed on shutdown while holding the
  # SHM lock would block FTL forever there, so let it finish first
  for i in $(seq 1 100); do
    pgrep -P "$(cat /run/pihole-FTL.pid)" > /dev/null || break
    sleep 0.1
  done
  stopped=0
  stop_ftl || stopped=$?
  kill "${reader}" 2> /dev/null || true
  rm -f /var/log/pihole/pihole.log /tmp/pihole_log_fill
  mv /var/log/pihole/pihole.log.saved /var/log/pihole/pihole.log

  printf "UDP query after the TCP query: %s\n" "${status_udp}"
  printf "UDP query after 40 errors: %s\n" "${status_warn}"
  [[ ${started} == 0 && ${stopped} == 0 ]]
  [[ "${status_udp}" == "status: NXDOMAIN" ]]
  [[ "${status_warn}" == "status: NXDOMAIN" ]]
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

@test "Warnings are relayed to syslog when pihole.log stops being writable" {
  rm -f /dev/log /tmp/ftl_syslog.txt
  python3 -c '
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
s.bind("/dev/log")
with open(sys.argv[1], "ab", buffering=0) as f:
    while True:
        f.write(s.recv(65536) + b"\n")
' /tmp/ftl_syslog.txt > /dev/null 2>&1 3>&- &
  syslogd=$!
  for i in $(seq 1 50); do [[ -S /dev/log ]] && break; sleep 0.1; done
  chmod 0666 /dev/log
  # More errors than one queued batch keeps for relaying
  missing=$(for i in $(seq 1 40); do printf 'addn-hosts=/nonexistent/hosts%s;' "$i"; done)
  started=0
  start_ftl_afresh "FTLCONF_misc_dnsmasq_lines='${missing}'" || started=$?
  ./pihole-FTL wait-for 'failed to load names from /nonexistent/hosts40:' /var/log/pihole/pihole.log 5 0 > /dev/null || true

  # A directory in place of pihole.log makes the reopen after SIGUSR2 fail,
  # then SIGHUP logs the errors again
  mv /var/log/pihole/pihole.log /var/log/pihole/pihole.log.saved
  mkdir /var/log/pihole/pihole.log
  kill -USR2 "$(cat /run/pihole-FTL.pid)" || true
  kill -HUP "$(cat /run/pihole-FTL.pid)" || true
  for i in $(seq 1 50); do
    [[ $(grep -c 'failed to load names from /nonexistent/hosts' /tmp/ftl_syslog.txt 2> /dev/null) -ge 40 ]] && break
    sleep 0.1
  done
  sleep 0.5
  relayed=$(grep -c 'failed to load names from /nonexistent/hosts' /tmp/ftl_syslog.txt || true)
  message=$(wait_for_log_file_message)

  stopped=0
  stop_ftl || stopped=$?
  rmdir /var/log/pihole/pihole.log
  mv /var/log/pihole/pihole.log.saved /var/log/pihole/pihole.log
  kill "${syslogd}"
  rm -f /dev/log /tmp/ftl_syslog.txt

  printf "relayed to syslog: %s\n" "${relayed}"
  printf "diagnosis message: %s\n" "${message}"
  [[ ${started} == 0 && ${stopped} == 0 ]]
  [[ ${relayed} == 40 ]]
  [[ "${message}" == "Writing to /var/log/pihole/pihole.log failed: Is a directory" ]]
}

@test "A full disk under pihole.log is shown once in the diagnosis messages" {
  started=0
  start_ftl_afresh || started=$?
  logsize_ftl=$(stat -c%s /var/log/pihole/FTL.log)

  # A copy of /dev/full in place of pihole.log fails every write with ENOSPC
  # once SIGUSR2 has reopened it
  mv /var/log/pihole/pihole.log /var/log/pihole/pihole.log.saved
  mknod -m 0640 /var/log/pihole/pihole.log c 1 7
  chown pihole:pihole /var/log/pihole/pihole.log
  kill -USR2 "$(cat /run/pihole-FTL.pid)" || true
  for i in $(seq 1 20); do
    dig +short +tries=1 +time=2 "full-${i}.home.arpa" @127.0.0.1 > /dev/null || true
  done
  message=$(wait_for_log_file_message)
  # Failing lines after the message add no further one
  for i in $(seq 21 40); do
    dig +short +tries=1 +time=2 "full-${i}.home.arpa" @127.0.0.1 > /dev/null || true
  done
  sleep 1.5
  warnings=$(tail -c +$((logsize_ftl + 1)) /var/log/pihole/FTL.log | grep -c 'WARNING: Writing to /var/log/pihole/pihole.log failed' || true)

  # Queries are logged again once pihole.log can be written
  rm -f /var/log/pihole/pihole.log
  mv /var/log/pihole/pihole.log.saved /var/log/pihole/pihole.log
  logsize_dnsmasq=$(stat -c%s /var/log/pihole/pihole.log)
  kill -USR2 "$(cat /run/pihole-FTL.pid)" || true
  dig +short +tries=1 +time=2 recovered.home.arpa @127.0.0.1 > /dev/null || true
  recovered=0
  ./pihole-FTL wait-for 'query[A] recovered.home.arpa ' /var/log/pihole/pihole.log 5 "$logsize_dnsmasq" > /dev/null || recovered=$?

  stopped=0
  stop_ftl || stopped=$?

  printf "diagnosis message: %s\n" "${message}"
  printf "warnings in FTL.log: %s\n" "${warnings}"
  [[ ${started} == 0 && ${stopped} == 0 ]]
  [[ "${message}" == "Writing to /var/log/pihole/pihole.log failed: No space left on device" ]]
  [[ ${warnings} == 1 ]]
  [[ ${recovered} == 0 ]]
}

@test "Query IDs are kept across a restart and continue above the imported ones" {
  # The TCP queries are created in forked TCP workers, which number them from
  # the same counter as the main process
  logsize_restart=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c 'su pihole -s /bin/sh -c /home/pihole/pihole-FTL'
  assert_success
  run bash -c "./pihole-FTL wait-for 'queries from the long-term database' /var/log/pihole/FTL.log 30 $logsize_restart"
  assert_success
  run bash -c "./pihole-FTL wait-for 'Web server ports:' /var/log/pihole/FTL.log 30 $logsize_restart"
  assert_success
  for i in $(seq 1 30); do
    if dig A udp-1.ids.ftl @127.0.0.1 +tries=1 +time=1 > /dev/null; then
      break
    fi
    sleep 1
  done
  dig +tcp A tcp-1.ids.ftl @127.0.0.1 +tries=1 +time=2 > /dev/null
  dig A udp-2.ids.ftl @127.0.0.1 +tries=1 +time=2 > /dev/null
  before=$(curl -s "127.0.0.1/api/queries?domain=*.ids.ftl&length=100" | jq -c '.queries')

  # The final export on termination stores them on disk
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c "kill $(cat /run/pihole-FTL.pid)"
  assert_success
  run bash -c "./pihole-FTL wait-for '########## FTL terminated after' /var/log/pihole/FTL.log 30 $logsize_before"
  assert_success
  run bash -c './pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db "SELECT MAX(id) FROM query_storage;"'
  maxid=${lines[0]}

  logsize_import=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c 'su pihole -s /bin/sh -c /home/pihole/pihole-FTL'
  assert_success
  run bash -c "./pihole-FTL wait-for 'queries from the long-term database' /var/log/pihole/FTL.log 30 $logsize_import"
  assert_success
  run bash -c "./pihole-FTL wait-for 'Web server ports:' /var/log/pihole/FTL.log 30 $logsize_import"
  assert_success
  imported=$(curl -s "127.0.0.1/api/queries?domain=*.ids.ftl&length=100" | jq -c '.queries')
  for i in $(seq 1 30); do
    if dig A udp-3.ids.ftl @127.0.0.1 +tries=1 +time=1 > /dev/null; then
      break
    fi
    sleep 1
  done
  dig +tcp A tcp-2.ids.ftl @127.0.0.1 +tries=1 +time=2 > /dev/null
  sleep 2
  all=$(curl -s "127.0.0.1/api/queries?domain=*.ids.ftl&length=100" | jq -c '[.queries[] | [.id, .domain]]')

  # Page through all of them two at a time, from the new queries into the
  # imported ones
  cursor=$(curl -s "127.0.0.1/api/queries?domain=*.ids.ftl&length=2" | jq '.cursor')
  paged="[]"
  for start in $(seq 0 2 98); do
    page=$(curl -s "127.0.0.1/api/queries?domain=*.ids.ftl&length=2&start=${start}&cursor=${cursor}" | jq -c '[.queries[] | [.id, .domain]]')
    if [[ "${page}" == "[]" ]]; then
      break
    fi
    paged=$(jq -cn --argjson a "${paged}" --argjson b "${page}" '$a + $b')
  done

  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c "kill $(cat /run/pihole-FTL.pid)"
  assert_success
  run bash -c "./pihole-FTL wait-for '########## FTL terminated after' /var/log/pihole/FTL.log 30 $logsize_before"
  assert_success

  printf "disk max ID: %s\nbefore: %s\nimported: %s\nall: %s\npaged: %s\n" "${maxid}" "${before}" "${imported}" "${all}" "${paged}"
  # The imported queries are the same as before the restart, IDs included
  [[ "${before}" != "[]" ]]
  assert_equal "${imported}" "${before}"
  # The new queries, also the one over TCP, continue above the highest ID on
  # disk, the imported ones are at or below it
  run jq -n --argjson all "${all}" --argjson max "${maxid}" '
    def ids($name): [$all[] | select(.[1] == $name + ".ids.ftl") | .[0]];
    ([ids("udp-1", "tcp-1", "udp-2", "udp-3", "tcp-2")] | all(length > 0)) and
    ([ids("udp-1", "tcp-1", "udp-2")[]] | all(. <= $max)) and
    ([ids("udp-3", "tcp-2")[]] | all(. > $max))'
  assert_output "true"
  # Paging with the cursor walks across both without a gap or a duplicate
  assert_equal "${paged}" "${all}"
  run jq -n --argjson all "${all}" '[$all[][0]] | . == (unique | reverse)'
  assert_output "true"

  tail -c +$((logsize_restart + 1)) /var/log/pihole/FTL.log > /tmp/FTL.query-ids.log
  run bash -c 'grep "WARNING:" /tmp/FTL.query-ids.log | grep -v -E "CAP_NET_ADMIN|CAP_NET_RAW|CAP_SYS_NICE|CAP_IPC_LOCK|CAP_CHOWN|CAP_NET_BIND_SERVICE|CAP_SYS_TIME|FTLCONF_|(negative DS reply without NS record received for ([a-z0-9-]+\.)*(ftl|icloud\.com|apple-dns\.net|in-addr\.arpa|ip6\.arpa),)|(nameserver 127.0.0.1 refused to do a recursive query)|(SSL/TLS certificate .* does not match domain "long-name-for-truncation-test-purpose-xxxxxxxxxxxxxxx\.long-name-for-truncation-test-purpose-yyyyyyyyyyyyyyy\.pi\.hole")|(Ignoring malformed TLS entry .(44s3|443xs). in webserver\.port)"'
  refute_output
  run bash -c 'grep "ERROR: " /tmp/FTL.query-ids.log | grep -v -E "(index\.html)|(Failed to create shared memory object)|(FTLCONF_debug_api is not a boolean)|(FTLCONF_files_pcap)|(Failed to set|adjust time during NTP sync: Insufficient permissions)|(nlrequest error)|(Failed to read ARP cache)|(Terminator: bind\(\) to 192\.0\.2\.1#9444 failed)|(Terminator: loading TLS certificate/key failed)|(Failed to reload TLS certificate )"'
  refute_output
  run bash -c 'grep "CRIT:" /tmp/FTL.query-ids.log | grep -v "CRIT: pihole-FTL is already running"'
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
  run bash -c "./pihole-FTL wait-for 'Web server ports:' /var/log/pihole/FTL.log 30 $logsize_restart"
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
  disk=$(grep -oE 'from the long-term database \([0-9]+ rows read' /tmp/FTL.type0.log | grep -oE '[0-9]+')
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
  run bash -c 'grep "WARNING:" /tmp/FTL.type0.log | grep -v -E "CAP_NET_ADMIN|CAP_NET_RAW|CAP_SYS_NICE|CAP_IPC_LOCK|CAP_CHOWN|CAP_NET_BIND_SERVICE|CAP_SYS_TIME|FTLCONF_|(negative DS reply without NS record received for ([a-z0-9-]+\.)*(ftl|icloud\.com|apple-dns\.net|in-addr\.arpa|ip6\.arpa),)|(nameserver 127.0.0.1 refused to do a recursive query)|(SSL/TLS certificate .* does not match domain "long-name-for-truncation-test-purpose-xxxxxxxxxxxxxxx\.long-name-for-truncation-test-purpose-yyyyyyyyyyyyyyy\.pi\.hole")|(Ignoring malformed TLS entry .(44s3|443xs). in webserver\.port)"'
  refute_output
  run bash -c 'grep "ERROR: " /tmp/FTL.type0.log | grep -v -E "(index\.html)|(Failed to create shared memory object)|(FTLCONF_debug_api is not a boolean)|(FTLCONF_files_pcap)|(Failed to set|adjust time during NTP sync: Insufficient permissions)|(nlrequest error)|(Failed to read ARP cache)|(Terminator: bind\(\) to 192\.0\.2\.1#9444 failed)|(Terminator: loading TLS certificate/key failed)|(Failed to reload TLS certificate )"'
  refute_output
  run bash -c 'grep "CRIT:" /tmp/FTL.type0.log | grep -v "CRIT: pihole-FTL is already running"'
  refute_output
}

@test "A slow first DoT address does not delay a working second address" {
  first_start_ftl "FTLCONF_dns_upstreams='tls://pi.hole@localhost#8853' FTLCONF_dns_upstreamCA=$(pwd)/test/test_ca.crt"
  run env PYTHONPATH=test python3 - <<'PY'
import socket, sys
from dotdoh_query import build_query, validate

# The DoT shim listens on IPv4. Leave the IPv6 listener's single
# queue slot occupied so a new connect stays pending.
hosts = socket.getaddrinfo("localhost", 8853, 0, socket.SOCK_STREAM)
if hosts[0][4][0] != "::1" or not any(h[4][0] == "127.0.0.1" for h in hosts):
    sys.exit(77)
with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as listener:
    try:
        listener.bind(("::1", 8853))
    except OSError:
        sys.exit(77)
    listener.listen(0)
    with socket.create_connection(("::1", 8853), timeout=2), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as dns:
        dns.settimeout(3)
        dns.sendto(build_query("a.ftl"), ("127.0.0.1", 5397))
        validate(dns.recv(4096), "192.168.1.1")
PY
  first_start_stop
  if [[ "$status" == 77 ]]; then skip "requires IPv6 loopback first on localhost"; fi
  assert_success
}

@test "A DoT address that answers late stays in the race with later ones" {
  cp /etc/hosts "${BATS_TEST_TMPDIR}/hosts"
  printf '127.0.0.%s three-addresses.ftl\n' 2 3 4 >> /etc/hosts
  first_start_ftl "FTLCONF_dns_upstreams='tls://pi.hole@three-addresses.ftl#8953' FTLCONF_dns_upstreamCA=$(pwd)/test/test_ca.crt"
  run env PYTHONPATH=test python3 - <<'PY'
import contextlib, socket, sys, threading, time
from dotdoh_query import build_query, validate

hosts = [h[4][0] for h in socket.getaddrinfo("three-addresses.ftl", 8953, 0, socket.SOCK_STREAM)]
if hosts != ["127.0.0.2", "127.0.0.3", "127.0.0.4"]:
    sys.exit(77)

def pump(src, dst):
    with contextlib.suppress(OSError):
        while data := src.recv(4096):
            dst.sendall(data)

# A full listen queue keeps new connects pending. Only the middle address
# makes room, after the last one has joined, and hands over to the DoT shim
listeners, fillers = [], []
for host in hosts:
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((host, 8953))
    listener.listen(0)
    listeners.append(listener)
    fillers.append(socket.create_connection((host, 8953), timeout=2))

def middle():
    time.sleep(0.7)
    listeners[1].accept()
    while True:
        client = listeners[1].accept()[0]
        shim = socket.create_connection(("127.0.0.1", 8853))
        for pair in (client, shim), (shim, client):
            threading.Thread(target=pump, args=pair, daemon=True).start()

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as dns:
    dns.settimeout(4)
    threading.Thread(target=middle, daemon=True).start()
    dns.sendto(build_query("a.ftl"), ("127.0.0.1", 5397))
    validate(dns.recv(4096), "192.168.1.1")
PY
  first_start_stop
  cat "${BATS_TEST_TMPDIR}/hosts" > /etc/hosts
  if [[ "$status" == 77 ]]; then skip "requires the addresses in the order of /etc/hosts"; fi
  assert_success
}

@test "Stored values that would end DNS or the web interface are replaced" {
  first_start_ftl "FTLCONF_dns_dnssec=true FTLCONF_dns_cache_size=0 FTLCONF_files_log_dnsmasq=-"
  cache_size="$(grep '^cache-size=' /etc/pihole/dnsmasq.conf || true)"

  # pihole.toml with more hosts than the parser takes and what v6.9.1 accepted
  logsize="$(stat -c%s "${first_start}/FTL.log")"
  python3 - <<'PY' || true
import re
path = "/etc/pihole/pihole.toml"
with open(path) as f:
    toml = f.read()
hosts = ",\n".join(f'    "10.1.{i >> 8}.{i & 255} h{i}.big"' for i in range(16384 + 7))
toml, n = re.subn(r"(?m)^  hosts = \[\].*$", lambda m: f"  hosts = [\n{hosts}\n  ]", toml, count=1)
assert n == 1
for key, value in (("timeout", 0), ("max_sessions", 0), ("validity", 99999), ("limit", 70)):
    toml, n = re.subn(rf"(?m)^( +{key} =) .*$", rf"\g<1> {value}", toml, count=1)
    assert n == 1, key
with open(path, "w") as f:
    f.write(toml)
PY
  ./pihole-FTL wait-for 'HOSTS file written to /etc/pihole/hosts/custom.list' "${first_start}/FTL.log" 30 "${logsize}" > /dev/null || true
  hosts="$(dig +short -p 5397 @127.0.0.1 h16383.big; dig +short -p 5397 @127.0.0.1 h16384.big)"
  values="$(curl -s http://127.0.0.1:8097/api/config/webserver | jq -c '.config.webserver | [.session.timeout, .api.max_sessions, .tls.validity, .api.temp.limit]')"
  first_start_stop

  assert_equal "${cache_size}" "cache-size=150"
  assert_equal "${hosts}" "10.1.63.255"
  assert_equal "${values}" "[1800,16,36500,70]"
  run grep -c "Too many entries in dns.hosts: Ignoring the last 7, the limit is 16384" "${first_start}/FTL.log"
  assert_success
  # None of this needs the restart it would cause on every reload
  run grep "Restarting FTL due to migration" "${first_start}/FTL.log"
  refute_output
}

@test "Encrypted upstreams still work if dnsmasq.conf cannot be written at start" {
  first_start_ftl "FTLCONF_dns_upstreams='127.0.0.1#5559;tls://pi.hole@127.0.0.1#8853' FTLCONF_dns_upstreamCA=$(pwd)/test/test_ca.crt"
  before="$(grep '^server=127' /etc/pihole/dnsmasq.conf || true)"
  mkdir /etc/pihole/dnsmasq.conf.temp || true
  logsize="$(stat -c%s "${first_start}/FTL.log")"
  curl -s -o /dev/null -X POST http://127.0.0.1:8097/api/action/restartdns || true
  ./pihole-FTL wait-for 'DoT upstream pi.hole armed' "${first_start}/FTL.log" 60 "${logsize}" > /dev/null || true
  ./pihole-FTL wait-for ' -> Known forward destinations' "${first_start}/FTL.log" 60 "${logsize}" > /dev/null || true
  after="$(grep '^server=127' /etc/pihole/dnsmasq.conf || true)"
  answer="$(dig +short +tries=2 +time=5 -p 5397 @127.0.0.1 a.ftl)" || true
  first_start_stop
  rmdir /etc/pihole/dnsmasq.conf.temp || true

  assert_equal "${after}" "${before}"
  assert_equal "${answer}" "192.168.1.1"
  run grep -c "Keeping the addresses /etc/pihole/dnsmasq.conf has for the encrypted upstreams" "${first_start}/FTL.log"
  assert_output "1"
}

@test "An encrypted upstream keeps its URI through the long-term database" {
  # An encrypted upstream is recorded by its dns.upstreams URI, which gives
  # the port after a '#' and can be longer than an IP address. A query sent
  # to it through the shim of dotdoh.bats is stored as "<URI>#<port>", comes
  # back as the same upstream after a restart, and the long-term statistics
  # show the URI and the port. This runs on a copy of the database without
  # other queries. The environment variables end up in pihole.toml, so FTL is
  # stopped and pihole.toml restored before anything is checked
  cp -p /etc/pihole/pihole.toml /tmp/pihole.toml.upstream-uri
  db=/etc/pihole/upstream-uri.db
  uri="https://pi.hole@127.0.0.1#8443/dns-query/a-path-that-makes-the-uri-long"
  rm -f "${db}" "${db}-journal" "${db}-wal" "${db}-shm"
  run ./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db ".timeout 5000" ".backup ${db}"
  assert_success
  run ./pihole-FTL sqlite3 "${db}" "DELETE FROM query_storage;"
  assert_success
  chown pihole:pihole "${db}"
  start_uri_ftl() {
    local logsize
    logsize=$(stat -c%s /var/log/pihole/FTL.log)
    su pihole -s /bin/sh -c "FTLCONF_files_database=${db} FTLCONF_dns_upstreams='${uri}' FTLCONF_dns_upstreamCA=$(pwd)/test/test_ca.crt /home/pihole/pihole-FTL" || return 1
    ./pihole-FTL wait-for 'dotdoh: DoH upstream pi.hole armed' /var/log/pihole/FTL.log 30 "${logsize}" > /dev/null || return 1
    ./pihole-FTL wait-for ' -> Known forward destinations' /var/log/pihole/FTL.log 30 "${logsize}" > /dev/null || return 1
    ./pihole-FTL wait-for 'Web server ports:' /var/log/pihole/FTL.log 30 "${logsize}" > /dev/null
  }
  stop_uri_ftl() {
    local logsize
    logsize=$(stat -c%s /var/log/pihole/FTL.log)
    kill "$(cat /run/pihole-FTL.pid)" || return 1
    ./pihole-FTL wait-for '########## FTL terminated after' /var/log/pihole/FTL.log 30 "${logsize}" > /dev/null
  }
  # The upstream statistics also count the DNSSEC queries for the zone, the
  # query log has the A queries of this test
  upstreams() {
    curl -s 127.0.0.1/api/stats/upstreams | jq -c '[.upstreams[] | select(.ip | startswith("https://")) | [.ip, .port]]' || true
  }
  query_log() {
    curl -s '127.0.0.1/api/queries?domain=*.upstream-uri.dnssec' | jq -c '[.queries[] | [.domain, .type, .upstream]]' || true
  }

  started=0; stopped=0
  start_uri_ftl && started=$((started + 1))
  dig A first.upstream-uri.dnssec @127.0.0.1 +tries=1 +time=10 > /dev/null || true
  first=$(upstreams)
  first_log=$(query_log)
  stop_uri_ftl && stopped=$((stopped + 1))
  stored=$(./pihole-FTL sqlite3 "${db}" "SELECT IFNULL(forward, 'NULL') FROM queries WHERE domain = 'first.upstream-uri.dnssec';" || true)

  start_uri_ftl && started=$((started + 1))
  dig A second.upstream-uri.dnssec @127.0.0.1 +tries=1 +time=10 > /dev/null || true
  second=$(upstreams)
  second_log=$(query_log)
  long_term=$(curl -s "127.0.0.1/api/stats/database/upstreams?from=$(( $(date +%s) - 3600 ))&until=$(( $(date +%s) + 60 ))" | jq -c '[.upstreams[] | select(.ip | startswith("https://")) | [.ip, .port]]' || true)
  stop_uri_ftl && stopped=$((stopped + 1))
  rm -f "${db}" "${db}-journal" "${db}-wal" "${db}-shm"
  cp -p /tmp/pihole.toml.upstream-uri /etc/pihole/pihole.toml

  printf "started: %s, stopped: %s\nbefore the restart: %s %s\nstored: %s\nafter the restart: %s %s\nlong-term: %s\n" \
         "${started}" "${stopped}" "${first}" "${first_log}" "${stored}" "${second}" "${second_log}" "${long_term}"
  assert_equal "${started}" "2"
  assert_equal "${stopped}" "2"
  assert_equal "${first}" "[[\"${uri}\",8443]]"
  assert_equal "${first_log}" "[[\"first.upstream-uri.dnssec\",\"A\",\"${uri}#8443\"]]"
  assert_equal "${stored}" "${uri}#8443"
  assert_equal "${second}" "[[\"${uri}\",8443]]"
  assert_equal "${second_log}" "[[\"second.upstream-uri.dnssec\",\"A\",\"${uri}#8443\"],[\"first.upstream-uri.dnssec\",\"A\",\"${uri}#8443\"]]"
  assert_equal "${long_term}" "[[\"${uri}\",8443]]"
}

@test "Rows the history import skips leave nothing behind in shared memory" {
  # One row for each check that makes the import skip a row, next to two rows
  # it imports, type 0 being the lowest mapped type. A domain or client ID
  # without a row in its linking table reads as NULL. Only the two imported
  # rows are counted, and only the forwarded one adds its upstream, not the
  # one skipped for its negative reply time. This runs on a copy of the
  # database that holds only these rows
  db=/etc/pihole/import-skip.db
  rm -f "${db}"
  run ./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db ".timeout 5000" ".backup ${db}"
  assert_success
  chown pihole:pihole "${db}"
  now=$(date +%s)
  sql="DELETE FROM query_storage; DELETE FROM aliasclient;
  CREATE TEMP TABLE r (domain TEXT, ip TEXT, type INTEGER, status INTEGER, reply INTEGER, rtime REAL, dnssec INTEGER, fwd TEXT, missing TEXT);
  INSERT INTO r VALUES
    ('imported-a.import-skip.ftl',    '10.0.201.1',  1,     2,  4,  0.01, 0,  '10.0.201.54#53', NULL),
    ('imported-0.import-skip.ftl',    '10.0.201.2',  0,     3,  1,  0.0,  0,  NULL, NULL),
    ('type-50.import-skip.ftl',       '10.0.201.3',  50,    2,  4,  0.01, 0,  NULL, NULL),
    ('type-negative.import-skip.ftl', '10.0.201.4',  -1,    2,  4,  0.01, 0,  NULL, NULL),
    ('type-65636.import-skip.ftl',    '10.0.201.5',  65636, 2,  4,  0.01, 0,  NULL, NULL),
    ('status.import-skip.ftl',        '10.0.201.6',  1,     99, 4,  0.01, 0,  NULL, NULL),
    ('reply.import-skip.ftl',         '10.0.201.7',  1,     2,  99, 0.01, 0,  NULL, NULL),
    ('dnssec.import-skip.ftl',        '10.0.201.8',  1,     2,  4,  0.01, 99, NULL, NULL),
    ('reply-time.import-skip.ftl',    '10.0.201.9',  1,     2,  4,  -1.0, 0,  '10.0.201.53#53', NULL),
    ('domain.import-skip.ftl',        '10.0.201.10', 1,     2,  4,  0.01, 0,  NULL, 'domain'),
    ('client.import-skip.ftl',        '10.0.201.11', 1,     2,  4,  0.01, 0,  NULL, 'client');
  INSERT OR IGNORE INTO domain_by_id (domain) SELECT domain FROM r;
  INSERT OR IGNORE INTO client_by_id (ip, name) SELECT ip, '' FROM r;
  INSERT OR IGNORE INTO forward_by_id (forward) SELECT fwd FROM r WHERE fwd IS NOT NULL;
  INSERT INTO query_storage (timestamp, type, status, domain, client, forward, reply_type, reply_time, dnssec)
    SELECT $((now - 60)), r.type, r.status,
           CASE r.missing WHEN 'domain' THEN 2147483000 ELSE d.id END,
           CASE r.missing WHEN 'client' THEN 2147483000 ELSE c.id END,
           f.id, r.reply, r.rtime, r.dnssec
    FROM r JOIN domain_by_id d ON d.domain = r.domain
           JOIN client_by_id c ON c.ip = r.ip AND c.name = ''
           LEFT JOIN forward_by_id f ON f.forward = r.fwd;"
  run ./pihole-FTL sqlite3 "${db}" ".timeout 5000" "${sql}"
  assert_success

  # The counters are logged once the import has closed its gaps
  logsize_restart=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c "su pihole -s /bin/sh -c 'FTLCONF_files_database=${db} /home/pihole/pihole-FTL'"
  assert_success
  run bash -c "./pihole-FTL wait-for ' -> Known forward destinations' /var/log/pihole/FTL.log 30 $logsize_restart"
  assert_success
  run bash -c "./pihole-FTL wait-for 'Web server ports:' /var/log/pihole/FTL.log 30 $logsize_restart"
  assert_success
  sums=$(curl -s 127.0.0.1/api/stats/summary | jq -c '[.queries.total, ([.queries.status[]] | add), ([.queries.replies[]] | add)]')
  clients=$(curl -s '127.0.0.1/api/stats/top_clients?count=100000' | jq -c '[.clients[] | select(.ip | startswith("10.0.201.")) | [.ip, .count]] | sort')
  upstreams=$(tail -c +$((logsize_restart + 1)) /var/log/pihole/FTL.log | grep -oE 'New upstream server: 10\.0\.201\.[0-9]+:[0-9]+' || true)
  cursor=$(curl -s '127.0.0.1/api/queries?length=1&disk=true' | jq '.cursor')
  cursor_status=$(curl -s -o /dev/null -w '%{http_code}' "127.0.0.1/api/queries?length=1&cursor=${cursor}")
  changed=$(tail -c +$((logsize_restart + 1)) /var/log/pihole/FTL.log | grep -c 'has changed during import' || true)

  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c "kill $(cat /run/pihole-FTL.pid)"
  assert_success
  run bash -c "./pihole-FTL wait-for '########## FTL terminated after' /var/log/pihole/FTL.log 30 $logsize_before"
  assert_success
  rm -f "${db}" "${db}-journal" "${db}-wal" "${db}-shm"

  # Every query has one status and one reply type, and the skipped rows count
  # neither for a client nor add an upstream. They were all read, so the
  # database has not changed, and the ID of a skipped row is a valid cursor
  printf "total, status and reply sums: %s\nclients: %s\nupstreams: %s\n" "${sums}" "${clients}" "${upstreams}"
  assert_equal "$(jq 'unique | length' <<< "${sums}")" "1"
  assert_equal "${clients}" '[["10.0.201.1",1],["10.0.201.2",1]]'
  assert_equal "${upstreams}" "New upstream server: 10.0.201.54:53"
  assert_equal "${changed}" "0"
  assert_equal "${cursor_status}" "200"
}

@test "API totals during import distinguish live counters from the full query log" {
  # The counters exclude reserved slots. The query log can already read
  # the whole import window from disk. Both leave out the localhost queries.
  # The environment variables end up in pihole.toml, so it is restored
  cp -p /etc/pihole/pihole.toml /tmp/pihole.toml.import-totals
  rows=60000
  db=/etc/pihole/import-totals.db
  run ./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db ".timeout 5000" ".backup ${db}"
  assert_success
  run ./pihole-FTL sqlite3 "${db}" "DELETE FROM query_storage; DELETE FROM aliasclient;
    INSERT OR IGNORE INTO domain_by_id (domain) VALUES ('import-totals.ftl');
    INSERT OR IGNORE INTO client_by_id (ip, name) VALUES ('10.0.203.1', ''), ('127.0.0.1', '');
    WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n WHERE x < ${rows} + 100)
    INSERT INTO query_storage (timestamp, type, status, domain, client)
      SELECT $(($(date +%s) - 60)), 1, 3, d.id, c.id FROM n, domain_by_id d, client_by_id c
      WHERE d.domain = 'import-totals.ftl' AND c.name = '' AND
            c.ip = CASE WHEN x > ${rows} THEN '127.0.0.1' ELSE '10.0.203.1' END;"
  assert_success
  chown pihole:pihole "${db}"

  run su pihole -s /bin/sh -c "FTLCONF_files_database=${db} FTLCONF_dns_ignoreLocalhost=true FTLCONF_webserver_api_excludeClients='' FTLCONF_webserver_api_excludeDomains='' /home/pihole/pihole-FTL"
  assert_success
  run python3 -c 'import json, sys, time, urllib.request
rows = int(sys.argv[1])
def get(path):
    with urllib.request.urlopen("http://127.0.0.1/api/" + path, timeout=5) as reply:
        return json.load(reply)

def imported():
    return sum(get("stats/summary")["queries"]["status"].values())

totals = {
    "stats/summary": lambda d: d["queries"]["total"],
    "padd": lambda d: d["queries"]["total"],
    "stats/top_domains": lambda d: d["total_queries"],
    "stats/top_clients": lambda d: d["total_queries"],
    "stats/upstreams": lambda d: d["total_queries"],
    "info/database": lambda d: d["queries"],
}
log = "queries?length=1"
during, deadline = set(), time.monotonic() + 120
while time.monotonic() < deadline:
    try:
        before = imported()
    except OSError:
        time.sleep(0.01)
        continue
    for path in [*totals, log]:
        data, after = get(path), imported()
        if path == log:
            if not (len(data["queries"]) == 1 and
                    rows <= data["recordsFiltered"] == data["recordsTotal"] <= max(rows, after)):
                sys.exit(f"Unexpected query log window: {data}")
        else:
            value = totals[path](data)
            if not before <= value <= after:
                sys.exit(f"{path}: {value} outside [{before}, {after}]")
        if 0 < before <= after < rows:
            during.add(path)
        before = after
    if before >= rows:
        break
else:
    sys.exit("Import did not complete before the deadline")
filtered = get(log + "&domain=import-totals.ftl")
if filtered["recordsFiltered"] != rows:
    sys.exit(f"Unexpected fixture count after import: {filtered}")
missing = (set(totals) | {log}) - during
if missing:
    print("Import finished too soon to sample", sorted(missing))
    sys.exit(77)' "${rows}"
  result=${output}
  check_status=${status}
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  kill "$(cat /run/pihole-FTL.pid)"
  run ./pihole-FTL wait-for '########## FTL terminated after' /var/log/pihole/FTL.log 30 "${logsize_before}"
  assert_success
  rm -f "${db}"*
  cp -p /tmp/pihole.toml.import-totals /etc/pihole/pihole.toml
  if [[ "${check_status}" == 77 ]]; then skip "${result}"; fi
  echo "${result}"
  assert_equal "${check_status}" 0
}

@test "A history import that cannot run leaves no reserved slots behind" {
  # The import reserves a slot for each query it counts on disk. A damaged
  # message table is found before the count, which is skipped then. A damaged
  # session table is found after it, before the database thread imports, and
  # the reserved slots are released. Either way every query in memory has one
  # status and one reply type. This runs on copies of the database with 50
  # queries in the history window. The environment variable ends up in
  # pihole.toml, so FTL is stopped and pihole.toml restored before anything
  # is checked
  cp -p /etc/pihole/pihole.toml /tmp/pihole.toml.import-broken
  db=/etc/pihole/import-broken.db
  now=$(date +%s)
  results=()
  for table in message session; do
    rm -f "${db}" "${db}-journal" "${db}-wal" "${db}-shm"
    run ./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db ".timeout 5000" ".backup ${db}"
    assert_success
    run ./pihole-FTL sqlite3 "${db}" "PRAGMA journal_mode = DELETE; DELETE FROM query_storage; DELETE FROM aliasclient;
      INSERT OR IGNORE INTO domain_by_id (domain) VALUES ('reserved.import-broken.ftl');
      INSERT OR IGNORE INTO client_by_id (ip, name) VALUES ('10.0.202.1', '');
      WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n WHERE x < 50)
      INSERT INTO query_storage (timestamp, type, status, domain, client)
        SELECT $((now - 60)), 1, 3, d.id, c.id FROM n, domain_by_id d, client_by_id c
        WHERE d.domain = 'reserved.import-broken.ftl' AND c.ip = '10.0.202.1' AND c.name = '';"
    assert_success
    # An invalid page type at the root page of the table
    page_size=$(./pihole-FTL sqlite3 "${db}" "PRAGMA page_size;")
    root=$(./pihole-FTL sqlite3 "${db}" "SELECT rootpage FROM sqlite_master WHERE type = 'table' AND name = '${table}';")
    printf '\xff' | dd of="${db}" bs=1 seek=$(( (root - 1) * page_size )) conv=notrunc status=none
    chown pihole:pihole "${db}"

    logsize_restart=$(stat -c%s /var/log/pihole/FTL.log)
    started=0
    su pihole -s /bin/sh -c "FTLCONF_files_database=${db} /home/pihole/pihole-FTL" &&
      ./pihole-FTL wait-for ' -> Known forward destinations' /var/log/pihole/FTL.log 30 "${logsize_restart}" > /dev/null &&
      ./pihole-FTL wait-for 'Web server ports:' /var/log/pihole/FTL.log 30 "${logsize_restart}" > /dev/null &&
      started=1
    sums=$(curl -s 127.0.0.1/api/stats/summary | jq -c '[.queries.total, ([.queries.status[]] | add), ([.queries.replies[]] | add)]' || true)

    logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
    kill "$(cat /run/pihole-FTL.pid)" || true
    stopped=0
    ./pihole-FTL wait-for '########## FTL terminated after' /var/log/pihole/FTL.log 30 "${logsize_before}" > /dev/null || stopped=$?
    rm -f "${db}" "${db}-journal" "${db}-wal" "${db}-shm"
    cp -p /tmp/pihole.toml.import-broken /etc/pihole/pihole.toml

    tail -c +$((logsize_restart + 1)) /var/log/pihole/FTL.log > /tmp/FTL.import-broken.log
    damaged=$(grep -c "is damaged and cannot be used" /tmp/FTL.import-broken.log || true)
    counted=$(grep -c "count_queries_on_disk(): Going to import 50 queries" /tmp/FTL.import-broken.log || true)
    results+=("${table} ${started} ${stopped} ${damaged} ${counted} ${sums:-none}")
  done

  printf "table, started, stopped, damaged, counted, total/status/reply sums: %s\n" "${results[@]}"
  for result in "${results[@]}"; do
    read -r table started stopped damaged counted sums <<< "${result}"
    assert_equal "${started}" "1"
    assert_equal "${stopped}" "0"
    [[ ${damaged} -ge 1 ]]
    if [[ "${table}" == "message" ]]; then
      assert_equal "${counted}" "0"
    else
      assert_equal "${counted}" "1"
    fi
    assert_equal "$(jq 'unique | length' <<< "${sums}")" "1"
  done
}

@test "A new IPv6 client with a local DNS record gets its name before network table correlation" {
  if ! grep -qs '^00000000000000000000000000000001 ' /proc/net/if_inet6; then
    skip "No IPv6 loopback address"
  fi
  log=/var/log/pihole/FTL.log
  pos=$(stat -c%s "$log")
  # Exclude the container's /etc/hosts entry for ::1. Use a different
  # spelling of the address in dns.hosts to exercise address matching.
  run su pihole -s /bin/sh -c 'FTLCONF_database_DBimport=false FTLCONF_database_DBinterval=60 FTLCONF_resolver_resolveIPv6=true FTLCONF_resolver_networkNames=true FTLCONF_misc_dnsmasq_lines=no-hosts FTLCONF_dns_hosts="0:0:0:0:0:0:0:1 local-v6.ftl" /home/pihole/pihole-FTL'
  assert_success
  run ./pihole-FTL wait-for 'Web server ports:' "$log" 30 "$pos"
  assert_success
  dig -6 +short +tries=1 +time=2 @::1 local-v6.ftl AAAA >/dev/null
  name=""
  for i in $(seq 1 10); do
    name=$(curl -s '127.0.0.1/api/stats/top_clients?count=100' | jq -r '.clients[] | select(.ip == "::1") | .name')
    [[ "$name" == "local-v6.ftl" ]] && break
    sleep 1
  done
  pos=$(stat -c%s "$log")
  kill "$(cat /run/pihole-FTL.pid)"
  run ./pihole-FTL wait-for '########## FTL terminated after' "$log" 30 "$pos"
  assert_success
  assert_equal "$name" "local-v6.ftl"
}

@test "Queries keep the client name they were made with, in memory, on disk and after a restart" {
  # The test configuration resolves no client names. This instance resolves
  # 127.0.0.20 through dns.hosts, which names it old-name.ftl after its first
  # query and renames it to new-name.ftl after its second
  cp -p /etc/pihole/pihole.toml /tmp/pihole.toml.names
  logsize_restart=$(stat -c%s /var/log/pihole/FTL.log)
  # Without the history of the earlier tests, the resolver has only the names
  # of this test to look up
  run bash -c 'su pihole -s /bin/sh -c "FTLCONF_database_DBimport=false FTLCONF_resolver_resolveIPv4=true FTLCONF_resolver_refreshNames=ALL /home/pihole/pihole-FTL"'
  assert_success
  run bash -c "./pihole-FTL wait-for ' -> Known forward destinations' /var/log/pihole/FTL.log 30 $logsize_restart"
  assert_success
  run bash -c "./pihole-FTL wait-for 'Web server ports:' /var/log/pihole/FTL.log 30 $logsize_restart"
  assert_success
  patch() {
    [[ "$(curl -s -o /dev/null -w '%{http_code}' -X PATCH 127.0.0.1/api/config -d "{\"config\": $1}")" == "200" ]]
  }
  hosts=$(curl -s 127.0.0.1/api/config/dns/hosts | jq -c '.config.dns.hosts')
  # Point 127.0.0.20 at a name, then wait until FTL's client has it
  set_name() {
    patch "$(jq -c --arg host "127.0.0.20 $1" '{dns: {hosts: (. + [$host])}}' <<< "${hosts}")" || return 1
    for i in $(seq 1 30); do
      [[ "$(dig -x 127.0.0.20 @127.0.0.1 +short)" == "$1." ]] && return 0
      sleep 1
    done
    return 1
  }
  wait_for_name() {
    for i in $(seq 1 30); do
      [[ "$(curl -s '127.0.0.1/api/stats/top_clients?count=1000' | jq -r '.clients[] | select(.ip == "127.0.0.20") | .name')" == "$1" ]] && return 0
      sleep 1
    done
    return 1
  }
  names() {
    curl -s "127.0.0.1/api/queries?domain=*.names.ftl$1" | jq -c '[.queries[] | [.domain, .client.name]]'
  }
  # Output, filter, column search and sort all go by the name a query was
  # made with. Without the exclusion regex of the test configuration, which
  # needs the name, so that a filter by IP alone does not look it up
  check_names() {
    run names "$1"
    assert_output '[["three.names.ftl","new-name.ftl"],["two.names.ftl","old-name.ftl"],["one.names.ftl",null]]'
    # Paging must retain the full filtered count, even past the last row
    run bash -c "curl -s '127.0.0.1/api/queries?domain=*.names.ftl&start=1&length=1$1' | jq -c '[.recordsFiltered, .queries[].domain]'"
    assert_output '[3,"two.names.ftl"]'
    run bash -c "curl -s '127.0.0.1/api/queries?domain=*.names.ftl&start=3&length=1$1' | jq -c '[.recordsFiltered, .queries]'"
    assert_output '[3,[]]'
    run names "&client_name=old-name.ftl$1"
    assert_output '[["two.names.ftl","old-name.ftl"]]'
    run names "&columns%5B4%5D%5Bdata%5D=client&columns%5B4%5D%5Bsearch%5D%5Bvalue%5D=old-name$1"
    assert_output '[["two.names.ftl","old-name.ftl"]]'
    run bash -c "curl -s '127.0.0.1/api/queries?domain=*.names.ftl&columns%5B5%5D%5Bdata%5D=client.name&order%5B0%5D%5Bcolumn%5D=5&order%5B0%5D%5Bdir%5D=asc$1' | jq -c '[.queries[] | .client.name]'"
    assert_output '[null,"new-name.ftl","old-name.ftl"]'
    run names "&client_ip=127.0.0.20$1"
    assert_output "$(names "$1")"
  }
  run patch '{"webserver": {"api": {"excludeClients": []}}}'
  assert_success

  run set_name old-name.ftl
  assert_success
  dig A one.names.ftl -b 127.0.0.20 @127.0.0.1 +tries=1 +time=2 > /dev/null
  run wait_for_name old-name.ftl
  assert_success
  dig A two.names.ftl -b 127.0.0.20 @127.0.0.1 +tries=1 +time=2 > /dev/null
  run set_name new-name.ftl
  assert_success
  # An edit to dns.hosts must update existing clients without a manual refresh.
  run wait_for_name new-name.ftl
  assert_success
  dig A three.names.ftl -b 127.0.0.20 @127.0.0.1 +tries=1 +time=2 > /dev/null
  check_names ""

  # The final export on termination stores them with these names, the import
  # gives them back. On disk and in memory alike
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c "kill $(cat /run/pihole-FTL.pid)"
  assert_success
  run bash -c "./pihole-FTL wait-for '########## FTL terminated after' /var/log/pihole/FTL.log 30 $logsize_before"
  assert_success
  # Plus two queries of 127.0.0.21 with IDs right after each other, stored
  # with different names
  now=$(date +%s)
  run bash -c "./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db \".timeout 5000\" \"INSERT OR IGNORE INTO client_by_id (ip, name) VALUES ('127.0.0.21', 'row-a.ftl'), ('127.0.0.21', 'row-b.ftl'); INSERT OR IGNORE INTO domain_by_id (domain) VALUES ('a.rows.ftl'), ('b.rows.ftl'); INSERT INTO query_storage (timestamp, type, status, domain, client) SELECT $((now - 10)) + (n = 'b'), 1, 3, (SELECT id FROM domain_by_id WHERE domain = n || '.rows.ftl'), (SELECT id FROM client_by_id WHERE ip = '127.0.0.21' AND name = 'row-' || n || '.ftl') FROM (SELECT 'a' AS n UNION ALL SELECT 'b') ORDER BY n;\""
  assert_success
  logsize_import=$(stat -c%s /var/log/pihole/FTL.log)
  # The names come from the import, this instance resolves none. The API
  # writes above put some of the first instance's settings into pihole.toml
  run bash -c 'su pihole -s /bin/sh -c "FTLCONF_database_DBimport=true FTLCONF_resolver_resolveIPv4=false FTLCONF_resolver_refreshNames=NONE /home/pihole/pihole-FTL"'
  assert_success
  run bash -c "./pihole-FTL wait-for 'queries from the long-term database' /var/log/pihole/FTL.log 30 $logsize_import"
  assert_success
  run bash -c "./pihole-FTL wait-for 'Web server ports:' /var/log/pihole/FTL.log 30 $logsize_import"
  assert_success
  for disk in "" "&disk=true"; do
    check_names "${disk}"
    run bash -c "curl -s '127.0.0.1/api/queries?domain=*.rows.ftl${disk}' | jq -c '[.queries[] | [.domain, .client.name]]'"
    assert_output '[["b.rows.ftl","row-b.ftl"],["a.rows.ftl","row-a.ftl"]]'
  done
  # Sorting by domain must apply the offset once and keep the total
  by_domain="columns%5B3%5D%5Bdata%5D=domain&order%5B0%5D%5Bcolumn%5D=3&order%5B0%5D%5Bdir%5D=asc"
  run bash -c "curl -s '127.0.0.1/api/queries?disk=true&domain=*.rows.ftl&start=1&length=1&${by_domain}' | jq -c '[.recordsFiltered,.queries[].domain]'"
  assert_output '[2,"b.rows.ftl"]'
  run bash -c "curl -s '127.0.0.1/api/queries?disk=true&domain=*.rows.ftl&start=2&length=1&${by_domain}' | jq -c '[.recordsFiltered,.queries]'"
  assert_output '[2,[]]'
  # And so do the exclusion regexes
  run patch '{"webserver": {"api": {"excludeClients": ["^old-name\\.ftl$"]}}}'
  assert_success
  for disk in "" "&disk=true"; do
    run names "${disk}"
    assert_output '[["three.names.ftl","new-name.ftl"],["one.names.ftl",null]]'
    run bash -c "curl -s '127.0.0.1/api/queries?domain=*.names.ftl&start=1&length=1${disk}' | jq -c '[.recordsFiltered, .queries[].domain]'"
    assert_output '[2,"one.names.ftl"]'
  done

  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c "kill $(cat /run/pihole-FTL.pid)"
  assert_success
  run bash -c "./pihole-FTL wait-for '########## FTL terminated after' /var/log/pihole/FTL.log 30 $logsize_before"
  assert_success
  cp -p /tmp/pihole.toml.names /etc/pihole/pihole.toml
  ./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db ".timeout 5000" "DELETE FROM query_storage WHERE client IN (SELECT id FROM client_by_id WHERE ip IN ('127.0.0.20', '127.0.0.21')); DELETE FROM client_by_id WHERE ip IN ('127.0.0.20', '127.0.0.21'); DELETE FROM domain_by_id WHERE domain GLOB '*.names.ftl' OR domain GLOB '*.rows.ftl';"

  tail -c +$((logsize_restart + 1)) /var/log/pihole/FTL.log > /tmp/FTL.names.log
  run bash -c 'grep "WARNING:" /tmp/FTL.names.log | grep -v -E "CAP_NET_ADMIN|CAP_NET_RAW|CAP_SYS_NICE|CAP_IPC_LOCK|CAP_CHOWN|CAP_NET_BIND_SERVICE|CAP_SYS_TIME|FTLCONF_|(negative DS reply without NS record received for ([a-z0-9-]+\.)*(ftl|icloud\.com|apple-dns\.net|in-addr\.arpa|ip6\.arpa),)|(nameserver 127.0.0.1 refused to do a recursive query)|(SSL/TLS certificate .* does not match domain "long-name-for-truncation-test-purpose-xxxxxxxxxxxxxxx\.long-name-for-truncation-test-purpose-yyyyyyyyyyyyyyy\.pi\.hole")|(Ignoring malformed TLS entry .(44s3|443xs). in webserver\.port)"'
  refute_output
  run bash -c 'grep "ERROR: " /tmp/FTL.names.log | grep -v -E "(index\.html)|(Failed to create shared memory object)|(FTLCONF_debug_api is not a boolean)|(FTLCONF_files_pcap)|(Failed to set|adjust time during NTP sync: Insufficient permissions)|(nlrequest error)|(Failed to read ARP cache)|(Terminator: bind\(\) to 192\.0\.2\.1#9444 failed)|(Terminator: loading TLS certificate/key failed)|(Failed to reload TLS certificate )"'
  refute_output
  run bash -c 'grep "CRIT:" /tmp/FTL.names.log | grep -v "CRIT: pihole-FTL is already running"'
  refute_output
}

@test "First config changes of two CLI processes are both kept" {
  mkdir -p /tmp/cli-first-write
  mv /etc/pihole/pihole.toml /etc/pihole/config_backups /tmp/cli-first-write/
  # Both processes have read the defaults once they wait for the lock
  run env -i bash -c 'exec 9>>/etc/pihole/pihole.toml.lock; flock 9
    ./pihole-FTL --config misc.nice 5 9>&- & a=$!
    ./pihole-FTL --config dns.blockTTL 77 9>&- & b=$!
    sleep 1; exec 9>&-; wait $a && wait $b
    echo "$(./pihole-FTL --config misc.nice) $(./pihole-FTL --config dns.blockTTL)"'
  written="${lines[-1]}"
  # One flag switched off again stays off in the next process
  run env -i bash -c './pihole-FTL --config debug.all true; ./pihole-FTL --config debug.arp false
    ./pihole-FTL --config debug.arp; ./pihole-FTL --config debug.all'
  flags="${output//$'\n'/ }"
  # An unchanged value is tested as well
  sed -i 's/^\( *dnsmasq_lines = \).*/\1[ "no-such-option" ]/' /etc/pihole/pihole.toml
  run env -i ./pihole-FTL --config -t misc.nice 5
  rm -rf /etc/pihole/pihole.toml /etc/pihole/config_backups
  mv /tmp/cli-first-write/* /etc/pihole/
  rmdir /tmp/cli-first-write
  assert_equal "${status}" 3
  assert_equal "${written}" "5 77"
  assert_equal "${flags}" "true false false false"
}

@test "Sessions are restored and earlier messages flushed when FTL starts" {
  # An expired session is deleted and a valid one restored and removed from
  # the database. Of the messages only those of type TELEPORTER_SKIPPED stay
  now=$(date +%s)
  run bash -c "./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db \".timeout 5000\" \"DELETE FROM session; INSERT INTO session (login_at, valid_until, remote_addr, user_agent, sid, csrf, tls_login, tls_mixed, app, cli) VALUES (${now}, $((now + 3600)), '127.0.0.1', 'bats', 'restore-sid', 'restore-csrf', 0, 0, 0, 0), ($((now - 7200)), $((now - 3600)), '127.0.0.1', 'bats', 'expired-sid', 'expired-csrf', 0, 0, 0, 0); INSERT INTO message (timestamp, type, message) VALUES (${now}, 'TELEPORTER_SKIPPED', 'restart.kept'), (${now}, 'LOAD', 'restart.flushed');\""
  assert_success

  logsize_restart=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c 'su pihole -s /bin/sh -c /home/pihole/pihole-FTL'
  assert_success
  run bash -c "./pihole-FTL wait-for ' -> Known forward destinations' /var/log/pihole/FTL.log 30 $logsize_restart"
  assert_success
  run bash -c "tail -c +$((logsize_restart + 1)) /var/log/pihole/FTL.log | grep -c 'Restored 1 API session from the database'"
  assert_output "1"
  run bash -c "./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db \".timeout 5000\" \"SELECT (SELECT COUNT(*) FROM session), (SELECT group_concat(message) FROM message WHERE message GLOB 'restart.*');\""
  assert_output "0|restart.kept"

  # The restored session is stored again on termination
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c "kill $(cat /run/pihole-FTL.pid)"
  assert_success
  run bash -c "./pihole-FTL wait-for '########## FTL terminated after' /var/log/pihole/FTL.log 30 $logsize_before"
  assert_success
  run bash -c "./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db \".timeout 5000\" \"SELECT group_concat(sid) FROM session; DELETE FROM session; DELETE FROM message WHERE message GLOB 'restart.*';\""
  assert_output "restore-sid"

  tail -c +$((logsize_restart + 1)) /var/log/pihole/FTL.log > /tmp/FTL.startup-db.log
  run bash -c 'grep "WARNING:" /tmp/FTL.startup-db.log | grep -v -E "CAP_NET_ADMIN|CAP_NET_RAW|CAP_SYS_NICE|CAP_IPC_LOCK|CAP_CHOWN|CAP_NET_BIND_SERVICE|CAP_SYS_TIME|FTLCONF_|(negative DS reply without NS record received for ([a-z0-9-]+\.)*(ftl|icloud\.com|apple-dns\.net|in-addr\.arpa|ip6\.arpa),)|(nameserver 127.0.0.1 refused to do a recursive query)|(SSL/TLS certificate .* does not match domain "long-name-for-truncation-test-purpose-xxxxxxxxxxxxxxx\.long-name-for-truncation-test-purpose-yyyyyyyyyyyyyyy\.pi\.hole")|(Ignoring malformed TLS entry .(44s3|443xs). in webserver\.port)"'
  refute_output
  run bash -c 'grep "ERROR: " /tmp/FTL.startup-db.log | grep -v -E "(index\.html)|(Failed to create shared memory object)|(FTLCONF_debug_api is not a boolean)|(FTLCONF_files_pcap)|(Failed to set|adjust time during NTP sync: Insufficient permissions)|(nlrequest error)|(Failed to read ARP cache)|(Terminator: bind\(\) to 192\.0\.2\.1#9444 failed)|(Terminator: loading TLS certificate/key failed)|(Failed to reload TLS certificate )"'
  refute_output
  run bash -c 'grep "CRIT:" /tmp/FTL.startup-db.log | grep -v "CRIT: pihole-FTL is already running"'
  refute_output
}

@test "Long domains of imported queries fill several string blocks of one request" {
  # 600 domains of 608 bytes: the strings of 64 rows are more than a block
  # keeps free, so a chunk has to end early for a new block
  run bash -c "./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db \".timeout 5000\" \"WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 600) INSERT INTO domain_by_id (domain) SELECT printf('%04d-%s.blocks.ftl', x, hex(zeroblob(296))) FROM c; INSERT OR IGNORE INTO client_by_id (ip, name) VALUES ('10.0.6.0', ''); INSERT INTO query_storage (timestamp, type, status, domain, client) SELECT $(( $(date +%s) - 60 )), 1, 3, d.id, c.id FROM domain_by_id d, client_by_id c WHERE d.domain LIKE '%.blocks.ftl' AND c.ip = '10.0.6.0' ORDER BY d.id;\""
  assert_success
  logsize_restart=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c 'su pihole -s /bin/sh -c /home/pihole/pihole-FTL'
  assert_success
  run bash -c "./pihole-FTL wait-for 'queries from the long-term database' /var/log/pihole/FTL.log 30 $logsize_restart"
  assert_success
  run bash -c "./pihole-FTL wait-for 'Web server ports:' /var/log/pihole/FTL.log 30 $logsize_restart"
  assert_success
  reply=$(curl -s "127.0.0.1/api/queries?domain=*.blocks.ftl&length=1000" | jq -c '[(.queries | length), ([.queries[]?.domain | length] | unique), ([.queries[]?.domain[0:4]] | unique | length), .recordsFiltered]')

  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c "kill $(cat /run/pihole-FTL.pid)"
  run bash -c "./pihole-FTL wait-for '########## FTL terminated after' /var/log/pihole/FTL.log 30 $logsize_before"
  stopped=${status}
  ./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db ".timeout 5000" "DELETE FROM query_storage WHERE domain IN (SELECT id FROM domain_by_id WHERE domain LIKE '%.blocks.ftl'); DELETE FROM domain_by_id WHERE domain LIKE '%.blocks.ftl'; DELETE FROM client_by_id WHERE ip = '10.0.6.0';"
  assert_equal "${stopped}" "0"

  printf "rows, domain lengths, distinct domains, recordsFiltered: %s\n" "${reply}"
  assert_equal "${reply}" "[600,[608],600,600]"
}

@test "The in-memory query log has a null cursor before the first query" {
  # FTL starts on a new database, so there is no query a cursor could point to
  for f in /etc/pihole/pihole-FTL.db /etc/pihole/pihole-FTL.db-wal /etc/pihole/pihole-FTL.db-shm; do
    if [[ -e "${f}" ]]; then mv "${f}" "${f}.kept"; fi
  done
  logsize_restart=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c 'su pihole -s /bin/sh -c /home/pihole/pihole-FTL'
  assert_success
  run bash -c "./pihole-FTL wait-for 'queries from the long-term database' /var/log/pihole/FTL.log 30 $logsize_restart"
  assert_success
  run bash -c "./pihole-FTL wait-for 'Web server ports:' /var/log/pihole/FTL.log 30 $logsize_restart"
  assert_success
  reply=$(curl -s "127.0.0.1/api/queries" | jq -c '[.cursor, .recordsTotal, (.queries | length)]')

  # The database of the suite comes back also if FTL does not stop in time.
  # Not in the shell of the kill: FTL logs the command line of the process
  # that signals it, which would hold the string waited for
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c "kill $(cat /run/pihole-FTL.pid)"
  run bash -c "./pihole-FTL wait-for '########## FTL terminated after' /var/log/pihole/FTL.log 30 $logsize_before"
  stopped=${status}
  rm -f /etc/pihole/pihole-FTL.db /etc/pihole/pihole-FTL.db-wal /etc/pihole/pihole-FTL.db-shm
  for f in /etc/pihole/pihole-FTL.db /etc/pihole/pihole-FTL.db-wal /etc/pihole/pihole-FTL.db-shm; do
    if [[ -e "${f}.kept" ]]; then mv "${f}.kept" "${f}"; fi
  done
  assert_equal "${stopped}" "0"

  printf "cursor, recordsTotal, rows: %s\n" "${reply}"
  assert_equal "${reply}" "[null,0,0]"
}

@test "Long-term statistics report an unreadable database instead of a part of the queries" {
  # A database of its own with a damaged page in the middle of the queries
  for f in /etc/pihole/pihole-FTL.db /etc/pihole/pihole-FTL.db-wal /etc/pihole/pihole-FTL.db-shm; do
    if [[ -e "${f}" ]]; then mv "${f}" "${f}.kept"; fi
  done
  logsize_restart=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c 'su pihole -s /bin/sh -c /home/pihole/pihole-FTL'
  assert_success
  run bash -c "./pihole-FTL wait-for 'queries from the long-term database' /var/log/pihole/FTL.log 30 $logsize_restart"
  assert_success
  run bash -c "./pihole-FTL wait-for 'Web server ports:' /var/log/pihole/FTL.log 30 $logsize_restart"
  assert_success

  codes() {
    for endpoint in history/database history/database/clients stats/database/{query_types,top_domains,top_clients,upstreams,summary}; do
      curl -s -o /dev/null -w '%{http_code} ' "127.0.0.1/api/${endpoint}?from=1&until=9999999999"
    done
  }
  db=/etc/pihole/pihole-FTL.db
  ./pihole-FTL sqlite3 "${db}" ".timeout 5000" "INSERT INTO domain_by_id (domain) VALUES ('damaged.ftl'); INSERT INTO client_by_id (ip, name) VALUES ('10.0.7.0', ''); WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 5000) INSERT INTO query_storage (timestamp, type, status, domain, client) SELECT $(( $(date +%s) - 172800 )) + x, 1, 3, (SELECT MAX(id) FROM domain_by_id), (SELECT MAX(id) FROM client_by_id) FROM c; PRAGMA wal_checkpoint(TRUNCATE);"
  before=$(codes)
  page=$(./pihole-FTL sqlite3 "${db}" "SELECT pageno FROM dbstat WHERE name = 'query_storage' AND pagetype = 'leaf' ORDER BY path LIMIT 1 OFFSET 10;")
  size=$(./pihole-FTL sqlite3 "${db}" "PRAGMA page_size;")
  dd if=/dev/zero of="${db}" bs="${size}" seek=$(( page - 1 )) count=1 conv=notrunc 2> /dev/null
  after=$(codes)

  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c "kill $(cat /run/pihole-FTL.pid)"
  run bash -c "./pihole-FTL wait-for '########## FTL terminated after' /var/log/pihole/FTL.log 30 $logsize_before"
  stopped=${status}
  rm -f /etc/pihole/pihole-FTL.db /etc/pihole/pihole-FTL.db-wal /etc/pihole/pihole-FTL.db-shm
  for f in /etc/pihole/pihole-FTL.db /etc/pihole/pihole-FTL.db-wal /etc/pihole/pihole-FTL.db-shm; do
    if [[ -e "${f}.kept" ]]; then mv "${f}.kept" "${f}"; fi
  done
  assert_equal "${stopped}" "0"

  printf "damaged page %s, before: %s, after: %s\n" "${page}" "${before}" "${after}"
  assert_equal "${before}" "200 200 200 200 200 200 200 "
  assert_equal "${after}" "500 500 500 500 500 500 500 "
}

@test "A regex with ;reply=CNAME answers with its target" {
  ./pihole-FTL sqlite3 /etc/pihole/gravity.db "INSERT INTO domainlist (type, domain, enabled) VALUES (3, '\.cname-reply\.ftl\$;reply=CNAME,cname-target.invalid', 1);"
  logsize_restart=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c 'su pihole -s /bin/sh -c /home/pihole/pihole-FTL'
  assert_success
  run bash -c "./pihole-FTL wait-for 'deny regex for' /var/log/pihole/FTL.log 30 $logsize_restart"
  assert_success
  for i in $(seq 1 30); do
    if dig A cname-ready.ftl @127.0.0.1 +tries=1 +time=1 > /dev/null; then
      break
    fi
    sleep 1
  done
  reply=$(dig +noall +answer +tries=1 +time=5 A one.cname-reply.ftl @127.0.0.1 | awk '{print $4, $5}')

  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  kill "$(cat /run/pihole-FTL.pid)" 2> /dev/null || true
  ./pihole-FTL wait-for '########## FTL terminated after' /var/log/pihole/FTL.log 30 "${logsize_before}" > /dev/null || true
  ./pihole-FTL sqlite3 /etc/pihole/gravity.db "DELETE FROM domainlist WHERE domain = '\.cname-reply\.ftl\$;reply=CNAME,cname-target.invalid';"

  printf "reply: %s\n" "${reply}"
  assert_equal "${reply}" "CNAME cname-target.invalid."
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
  # The CLI does not print the array as JSON
  saved="$(python3 -c 'import json, tomllib; print(json.dumps(tomllib.load(open("/etc/pihole/pihole.toml", "rb"))["misc"]["dnsmasq_lines"]))')"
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

@test "Wide query log pages skip missing client and domain IDs" {
  db=/etc/pihole/query-page.db
  ./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db ".backup ${db}"
  now=$(date +%s)
  # The name order is the reverse of the ID order, with a large gap.
  # The first and last stored rows have missing lookups. A gap inside
  # either ID range and an old text domain must also stay off the page.
  ./pihole-FTL sqlite3 "${db}" "
    DELETE FROM query_storage;
    DELETE FROM domain_by_id;
    DELETE FROM client_by_id;
    INSERT INTO domain_by_id (id,domain) VALUES (262143,'first.ftl'),(0,'last.ftl');
    INSERT INTO client_by_id (id,ip,name) VALUES (1,'192.0.2.1','old'),(16383,'192.0.2.1','new');
    INSERT INTO query_storage (timestamp,type,status,domain,client) VALUES
      (${now},1,1,-1,1),(${now},1,3,262143,1),(${now},1,1,1,1),
      (${now},1,1,'legacy.ftl',1),(${now},1,3,0,2),
      (${now},1,1,0,16383),(${now},1,1,262144,1);
    UPDATE query_storage SET forward=-23 WHERE domain=0;"
  chown pihole:pihole "${db}"
  logsize=$(stat -c%s /var/log/pihole/FTL.log)
  run su pihole -s /bin/sh -c "FTLCONF_files_database=${db} FTLCONF_database_DBimport=false FTLCONF_webserver_api_excludeClients='' FTLCONF_webserver_api_excludeDomains='' /home/pihole/pihole-FTL"
  assert_success
  run ./pihole-FTL wait-for 'Web server ports:' /var/log/pihole/FTL.log 30 "${logsize}"
  assert_success
  url="127.0.0.1/api/queries?disk=true&from=$((now-172800))&until=$((now+1))&length=1"
  first=$(curl -fsS "${url}" | jq -c '[.recordsFiltered,.queries[].domain]')
  second=$(curl -fsS "${url}&start=1" | jq -c '[.recordsFiltered,.queries[].domain]')
  empty=$(curl -fsS "${url}&start=2" | jq -c '[.recordsFiltered,.queries]')
  by_status="columns%5B0%5D%5Bdata%5D=status&order%5B0%5D%5Bcolumn%5D=0&order%5B0%5D%5Bdir%5D=desc"
  sorted=$(curl -fsS "${url}&start=1&${by_status}" | jq -c '[.recordsFiltered,.queries[].domain]')
  # Missing forwarders are optional, unlike domains and clients.
  by_text="order%5B0%5D%5Bcolumn%5D=0&order%5B0%5D%5Bdir%5D=asc&columns%5B0%5D%5Bdata%5D"
  domain=$(curl -fsS "${url}&start=1&${by_text}=domain" | jq -c '[.recordsFiltered,.queries[].domain]')
  client=$(curl -fsS "${url}&${by_text}=client.name" | jq -c '[.recordsFiltered,.queries[].client.name]')
  upstream=$(curl -fsS "${url}&start=1&${by_text}=upstream" | jq -c '[.recordsFiltered,(.queries | length)]')
  # No time bounds means the page can supply the first WHERE.
  all_rows="127.0.0.1/api/queries?disk=true&length=1"
  by_domain="columns%5B0%5D%5Bdata%5D=domain&order%5B0%5D%5Bcolumn%5D=0&order%5B0%5D%5Bdir%5D=desc"
  descending=$(curl -fsS "${all_rows}&${by_domain}" | jq -c '[.queries[].domain]')
  next_page=$(curl -fsS "${all_rows}&${by_domain}&start=1" | jq -c '[.queries[].domain]')
  blocked=$(curl -fsS "${url}&${by_domain}&upstream=blocklist" | jq -c '[.recordsFiltered,.queries[].domain]')
  all_sorted=$(curl -fsS "${all_rows}&start=1&${by_status}" | jq -c '[.queries[].domain]')
  all_blocked=$(curl -fsS "${all_rows}&upstream=blocklist" | jq -c '[.recordsFiltered,.queries[].domain]')
  # Both historical names of this IP match. A column search narrows
  # the result to one ID, without admitting orphaned queries.
  one_ip="${all_rows}&client_ip=192.0.2.1"
  previous=$(curl -fsS "${one_ip}&start=1" | jq -c '[.recordsFiltered,.queries[].client.name]')
  search="columns%5B4%5D%5Bdata%5D=client&columns%5B4%5D%5Bsearch%5D%5Bvalue%5D"
  renamed=$(curl -fsS "${one_ip}&${search}=NEW&domain=last.*" | jq -c '[.recordsFiltered,.queries[].domain]')
  absent=$(curl -fsS "${url}&${search}=absent" | jq -c '[.recordsFiltered,.queries]')
  conflict=$(curl -fsS "${url}&client_name=old&domain=last.*" | jq -c '[.recordsFiltered,.queries]')
  sorted_ip=$(curl -fsS "${one_ip}&${by_status}" | jq -c '[.recordsFiltered,.queries[].domain]')
  absent_domain=$(curl -fsS "${url}&domain=absent.*" | jq -c '[.recordsFiltered,.queries]')
  # Both upstreams also have orphaned queries. Count only the valid rows,
  # also when sorting and paging a wildcard search.
  ./pihole-FTL sqlite3 "${db}" ".timeout 5000" "
    INSERT INTO forward_by_id VALUES (-23,'192.0.2.53#53'),(-24,'192.0.2.54#53');
    UPDATE query_storage SET forward=-24 WHERE domain IN (262143,262144);"
  server=$(curl -fsS "${url}&upstream=192.0.2.53%2353" | jq -c '[.recordsFiltered,.queries[].domain]')
  servers=$(curl -fsS "${all_rows}&upstream=192.0.2.*&${by_text}=upstream&start=1" | jq -c '[.recordsFiltered,.queries[].upstream]')
  pair=$(curl -fsS "${one_ip}&upstream=*54%2353&domain=first.*" | jq -c '[.recordsFiltered,.queries[].client.name]')
  no_server=$(curl -fsS "${url}&upstream=missing*" | jq -c '[.recordsFiltered,.queries]')
  kill "$(cat /run/pihole-FTL.pid)"
  run ./pihole-FTL wait-for '########## FTL terminated after' /var/log/pihole/FTL.log 30 "${logsize}"
  assert_success
  # A failed statement only disables the bitmaps, the page looks the same
  errors=$(tail -c "+$((logsize + 1))" /var/log/pihole/FTL.log | grep -a "ERROR: SQLite3" || true)
  assert_equal "${first}" '[2,"last.ftl"]'
  assert_equal "${second}" '[2,"first.ftl"]'
  assert_equal "${empty}" '[2,[]]'
  assert_equal "${sorted}" '[2,"last.ftl"]'
  assert_equal "${domain}" '[2,"last.ftl"]'
  assert_equal "${client}" '[2,"new"]'
  assert_equal "${upstream}" '[2,1]'
  assert_equal "${descending}" '["last.ftl"]'
  assert_equal "${next_page}" '["first.ftl"]'
  assert_equal "${blocked}" '[1,"last.ftl"]'
  assert_equal "${all_sorted}" '["last.ftl"]'
  assert_equal "${all_blocked}" '[1,"last.ftl"]'
  assert_equal "${previous}" '[2,"old"]'
  assert_equal "${renamed}" '[1,"last.ftl"]'
  assert_equal "${absent}" '[0,[]]'
  assert_equal "${conflict}" '[0,[]]'
  assert_equal "${sorted_ip}" '[2,"first.ftl"]'
  assert_equal "${absent_domain}" '[0,[]]'
  assert_equal "${server}" '[1,"last.ftl"]'
  assert_equal "${servers}" '[2,"192.0.2.54#53"]'
  assert_equal "${pair}" '[1,"old"]'
  assert_equal "${no_server}" '[0,[]]'
  assert_equal "${errors}" ""
}

@test "Query log exclusions apply to the count and the page of wide ranges" {
  db=/etc/pihole/query-excl.db
  ./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db ".backup ${db}"
  now=$(date +%s)
  ./pihole-FTL sqlite3 "${db}" "
    DELETE FROM query_storage;
    DELETE FROM domain_by_id;
    DELETE FROM client_by_id;
    INSERT INTO domain_by_id (id,domain) VALUES (1,'first.ftl'),(2,'second.ftl'),(3,'hidden.ftl');
    INSERT INTO client_by_id (id,ip,name) VALUES (1,'192.0.2.1',''),(2,'192.0.2.2','hidden-client');
    INSERT INTO query_storage (timestamp,type,status,domain,client) VALUES
      ($((now-90000)),1,2,1,1),(${now},1,2,2,1),(${now},1,2,3,1),(${now},1,2,1,2),(${now},1,1,2,1);"
  chown pihole:pihole "${db}"
  logsize=$(stat -c%s /var/log/pihole/FTL.log)
  run su pihole -s /bin/sh -c "FTLCONF_files_database=${db} FTLCONF_database_DBimport=false FTLCONF_webserver_api_excludeDomains='^hidden\.ftl$' FTLCONF_webserver_api_excludeClients='^hidden-client$' /home/pihole/pihole-FTL"
  assert_success
  run ./pihole-FTL wait-for 'Web server ports:' /var/log/pihole/FTL.log 30 "${logsize}"
  assert_success
  # Two days take the SQL path, one hour the check in C
  wide="127.0.0.1/api/queries?disk=true&from=$((now-172800))&until=$((now+1))&length=1"
  short="127.0.0.1/api/queries?disk=true&from=$((now-3600))&until=$((now+1))&length=10"
  by_domain="columns%5B0%5D%5Bdata%5D=domain&order%5B0%5D%5Bcolumn%5D=0&order%5B0%5D%5Bdir%5D=asc"
  first=$(curl -fsS "${wide}" | jq -c '[.recordsFiltered,.queries[].domain]')
  last=$(curl -fsS "${wide}&start=2" | jq -c '[.recordsFiltered,.queries[].domain]')
  sorted=$(curl -fsS "${wide}&start=1&${by_domain}" | jq -c '[.recordsFiltered,.queries[].domain]')
  hour=$(curl -fsS "${short}" | jq -c '[.recordsFiltered,.queries[].domain]')
  kill "$(cat /run/pihole-FTL.pid)"
  run ./pihole-FTL wait-for '########## FTL terminated after' /var/log/pihole/FTL.log 30 "${logsize}"
  assert_success
  assert_equal "${first}" '[3,"second.ftl"]'
  assert_equal "${last}" '[3,"first.ftl"]'
  assert_equal "${sorted}" '[3,"second.ftl"]'
  assert_equal "${hour}" '[2,"second.ftl","second.ftl"]'
}

@test "A clean service stop flushes the last UDP query to both logs exactly once" {
  db=/etc/pihole/stop.db
  dnslog=/var/log/pihole/stop.log
  log=/var/log/pihole/FTL.log
  pos=$(stat -c%s "$log")
  run su pihole -s /bin/sh -c "FTLCONF_files_database=${db} FTLCONF_files_log_dnsmasq=${dnslog} /home/pihole/pihole-FTL"
  assert_success
  run ./pihole-FTL wait-for ' -> Known forward destinations' "$log" 30 "$pos"
  assert_success
  pid=$(cat /run/pihole-FTL.pid)
  dig +short +tries=1 +time=2 @127.0.0.1 a.ftl A >/dev/null
  kill "$pid"
  run ./pihole-FTL wait-for '########## FTL terminated after' "$log" 30 "$pos"
  assert_success
  tail -c +$((pos + 1)) "$log" > /tmp/FTL.stop.log
  run grep -Fc 'Finished final database update' /tmp/FTL.stop.log
  assert_output '1'
  # An idle timer must return through its own cleanup path.
  run grep -Fc 'Terminating timer thread' /tmp/FTL.stop.log
  assert_output '1'
  run grep -Fc 'All threads joined' /tmp/FTL.stop.log
  assert_output '1'
  run grep -Fc 'query[A] a.ftl from ' "$dnslog"
  assert_output '1'
  run ./pihole-FTL sqlite3 "$db" "SELECT COUNT(*) FROM queries WHERE domain = 'a.ftl';"
  assert_output '1'
}

@test "A pending client name lookup does not delay the shutdown" {
  log=/var/log/pihole/FTL.log
  dnslog=/var/log/pihole/stop-ptr.log
  upstream="${BATS_TEST_TMPDIR}/ptr.out"
  python3 test/slow_upstream.py 5559 5 > "$upstream" 2>&1 3>&- &
  pid=$!
  pos=$(stat -c%s "$log")
  run su pihole -s /bin/sh -c "FTLCONF_database_DBimport=false FTLCONF_files_log_dnsmasq=${dnslog} FTLCONF_resolver_resolveIPv4=true FTLCONF_dns_revServers='true,127.0.0.46/32,127.0.0.1#5559' /home/pihole/pihole-FTL"
  assert_success
  run ./pihole-FTL wait-for ' -> Known forward destinations' "$log" 30 "$pos"
  assert_success
  dig +short +tries=1 +time=2 -b 127.0.0.46 @127.0.0.1 a.ftl A >/dev/null
  # Stop while FTL waits for the name of 127.0.0.46
  run ./pihole-FTL wait-for 'forwarded 46.0.0.127.in-addr.arpa to 127.0.0.1#5559' "$dnslog" 10 0
  forwarded=$status
  pos=$(stat -c%s "$log")
  kill "$(cat /run/pihole-FTL.pid)"
  run ./pihole-FTL wait-for '########## FTL terminated after' "$log" 30 "$pos"
  kill "$pid"
  assert_success
  assert_equal "$forwarded" "0"
  run tail -c +$((pos + 1)) "$log"
  assert_output --partial 'Terminating resolver thread'
  refute_output --partial 'Timed out after'
}

@test "An internal restart reaps the open TCP worker and saves its query" {
  db=/etc/pihole/stop-tcp.db
  log=/var/log/pihole/FTL.log
  pos=$(stat -c%s "$log")
  run su pihole -s /bin/sh -c "FTLCONF_files_database=${db} /home/pihole/pihole-FTL"
  assert_success
  run ./pihole-FTL wait-for ' -> Known forward destinations' "$log" 30 "$pos"
  assert_success
  run ./pihole-FTL wait-for 'Web server ports:' "$log" 30 "$pos"
  assert_success
  pos=$(stat -c%s "$log")
  # Identify the new worker after a complete answer. Hold the connection
  # open until the restart and check that the worker was reaped before exec.
  run python3 -c 'import json, socket, struct, sys, urllib.request
from pathlib import Path
children = Path("/proc/{0}/task/{0}/children".format(sys.argv[1]))
before = set(children.read_text().split())
with socket.create_connection(("127.0.0.1", 53), timeout=10) as s:
    data = struct.pack("!6H", 42, 256, 1, 0, 0, 0) + b"\x01a\x03ftl\0\0\1\0\1"
    s.sendall(struct.pack("!H", len(data)) + data)
    with s.makefile("rb") as f:
        size, = struct.unpack("!H", f.read(2))
        reply = f.read(size)
        assert len(reply) == size and reply[:2] == data[:2]
        worker, = set(children.read_text().split()) - before
        with urllib.request.urlopen("http://127.0.0.1/api/action/restartdns", data=b"", timeout=10) as r:
            assert json.load(r)["status"] == "success"
        assert f.read(1) == b""
        print(worker)' "$(cat /run/pihole-FTL.pid)"
  assert_success
  worker=$output
  run ./pihole-FTL wait-for ' -> Known forward destinations' "$log" 30 "$pos"
  assert_success
  pos=$(stat -c%s "$log")
  run test ! -e "/proc/${worker}"
  reaped=$status
  kill "$(cat /run/pihole-FTL.pid)"
  run ./pihole-FTL wait-for '########## FTL terminated after' "$log" 30 "$pos"
  assert_success
  assert_equal "$reaped" "0"
  run ./pihole-FTL sqlite3 "$db" "SELECT COUNT(*) FROM queries WHERE domain = 'a.ftl';"
  assert_output '1'
}

@test "pihole.log lines logged before a rotation stay in the rotated file" {
  log=/var/log/pihole/rotation-test.log
  logsize=$(stat -c%s /var/log/pihole/FTL.log)
  run su pihole -s /bin/sh -c "FTLCONF_files_log_dnsmasq=${log} /home/pihole/pihole-FTL"
  assert_success
  run ./pihole-FTL wait-for ' -> Known forward destinations' /var/log/pihole/FTL.log 30 "${logsize}"
  assert_success
  pid=$(cat /run/pihole-FTL.pid)
  dig +short +tries=1 +time=2 @127.0.0.1 a.ftl A >/dev/null
  mv "${log}" "${log}.old"
  kill -USR2 "${pid}"
  # The first parent write after SIGUSR2 must reopen the log before a
  # TCP child inherits the descriptor.
  dig +short +tries=1 +time=2 @127.0.0.1 gravity.ftl A >/dev/null
  dig +tcp +short +tries=1 +time=2 @127.0.0.1 gravity.ftl A >/dev/null
  dig +short +tries=1 +time=2 @127.0.0.1 gravity.ftl A >/dev/null
  kill "${pid}"
  run ./pihole-FTL wait-for '########## FTL terminated after' /var/log/pihole/FTL.log 30 "${logsize}"
  assert_success
  run grep -Fc 'query[A] a.ftl from ' "${log}.old"
  assert_output '1'
  run grep -Fc 'query[A] gravity.ftl from ' "${log}.old"
  assert_output '0'
  run grep -Fc 'query[A] a.ftl from ' "${log}"
  assert_output '0'
  run grep -Fc 'query[A] gravity.ftl from ' "${log}"
  assert_output '3'
}

@test "A stop during a cluster poll ends the round without forced thread cancellation" {
  cp -p /etc/pihole/pihole.toml /tmp/pihole.toml.stop-poll
  run python3 -c '
import os, select, socket, subprocess
peers = [socket.socket(), socket.socket()]
for s in peers:
    s.bind(("127.0.0.1", 0))
    s.listen()
    s.settimeout(15)
urls = ["http://127.0.0.1:" + str(s.getsockname()[1]) for s in peers]
os.environ.update(FTLCONF_cluster_enabled="true", FTLCONF_cluster_sync_credentials="false",
                  FTLCONF_cluster_members=";".join(urls), FTLCONF_cluster_interval="50",
                  FTLCONF_database_DBimport="false")
log = open("/var/log/pihole/FTL.log")
log.seek(0, 2)
p = subprocess.Popen(["/home/pihole/pihole-FTL", "no-daemon"], user="pihole", group="pihole",
                     stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
try:
    # Let the first poll start but keep its answer outstanding.
    first, _ = peers[0].accept()
    first.settimeout(5)
    assert first.makefile("rb").readline(128).startswith(b"GET /api/cluster/status")
    p.terminate()
    assert p.wait(timeout=20) == 0
    assert "cluster: terminating" in log.read()
    assert not select.select(peers[1:], [], [], 0)[0]
finally:
    if p.poll() is None:
        p.kill()
        p.wait()
'
  mv /tmp/pihole.toml.stop-poll /etc/pihole/pihole.toml
  assert_success
}

@test "An environment override retires only that setting's cluster version" {
  # The suite pins this setting in test/run.sh. It is the unpinned control here.
  unset FTLCONF_MISC_CHECK_SHMEM
  state=/etc/pihole/cluster.state
  cp -p /etc/pihole/pihole.toml /tmp/pihole.toml.pin
  if [[ -f "$state" ]]; then mv "$state" /tmp/cluster.state.pin; fi
  # The disk setting is pinned now. The load setting was saved while
  # pinned by an older build. The shared memory setting is unchanged.
  printf 'version previous\nitem misc.check.disk 11 1234\nitem misc.check.load 12 0\nitem misc.check.shmem 13 5678\n' > "$state"
  chown pihole:pihole "$state"
  log=/var/log/pihole/FTL.log
  pos=$(stat -c%s "$log")
  su pihole -s /bin/sh -c "FTLCONF_cluster_enabled=true FTLCONF_cluster_sync_credentials=false FTLCONF_cluster_members='http://127.0.0.1:9;http://127.0.0.1:10' FTLCONF_misc_check_disk=73 FTLCONF_database_DBimport=false /home/pihole/pihole-FTL" || true
  run ./pihole-FTL wait-for 'cluster: this node is "' "$log" 30 "$pos"
  started=$status
  kill "$(cat /run/pihole-FTL.pid)"
  run ./pihole-FTL wait-for '########## FTL terminated after' "$log" 30 "$pos"
  versions=$(awk '$1 == "item" && $2 ~ /^misc[.]check[.]/ && $3 > 0 {print $2, $3}' "$state")
  mv /tmp/pihole.toml.pin /etc/pihole/pihole.toml
  rm -f "$state"
  if [[ -f /tmp/cluster.state.pin ]]; then mv /tmp/cluster.state.pin "$state"; fi
  assert_success
  assert_equal "$started" 0
  assert_equal "$versions" "misc.check.shmem 13"
}

@test "DNS keeps answering while a list reload stores its warnings" {
  # Use private copies so the test cannot change the status of the fixture lists
  gravity=/etc/pihole/reload-warnings.db
  db=/etc/pihole/reload-messages.db
  log=/var/log/pihole/FTL.log
  ./pihole-FTL sqlite3 /etc/pihole/gravity.db ".backup ${gravity}"
  ./pihole-FTL sqlite3 "${gravity}" "
    INSERT INTO client(ip) VALUES ('127.7.0.0/24'),('127.7.0.2/24');
    INSERT INTO adlist(id,address,status,enabled) VALUES (101,'https://first.invalid',3,1),(102,'https://second.invalid',4,1),(103,'https://disabled.invalid',4,0);
    INSERT OR REPLACE INTO info(property,value) VALUES ('gravity_restored','failed');
    INSERT INTO domainlist(type,domain) VALUES (3,'it''s[invalid'),(3,'also[invalid');"
  chown pihole:pihole "${gravity}"

  pos=$(stat -c%s "${log}")
  run su pihole -s /bin/sh -c "FTLCONF_files_gravity=${gravity} FTLCONF_files_database=${db} FTLCONF_dns_blocking_active=true FTLCONF_dns_blocking_mode=NULL /home/pihole/pihole-FTL"
  assert_success
  run ./pihole-FTL wait-for ' -> Known forward destinations' "${log}" 30 "${pos}"
  assert_success

  # Hold the write lock for longer than the reload takes. A late DNS reply
  # means that the warnings waited for it with the lists still locked
  run python3 -c 'import os, signal, sqlite3, subprocess, sys, time
def dig(ip, transport, timeout=1):
    return subprocess.run(["dig", transport, "+short", "+tries=1", f"+time={timeout}", "-b", ip, "@127.0.0.1", "gravity.ftl", "A"],
                          capture_output=True, text=True).stdout.strip()

assert dig("127.0.0.1", "+notcp") == "0.0.0.0"
with open(sys.argv[2]) as log:
    log.seek(0, 2)
    db = sqlite3.connect(sys.argv[1])
    db.execute("DELETE FROM message")
    db.commit()
    db.execute("BEGIN IMMEDIATE")
    os.kill(int(open("/run/pihole-FTL.pid").read()), signal.SIGRTMIN)
    seen, deadline = "", time.monotonic() + 5
    while "its[invalid" not in seen.replace("\x27", ""):
        assert time.monotonic() < deadline
        time.sleep(0.005)
        seen += log.read()
    # Each first query resolves overlapping subnets under the SHM lock.
    # Both the UDP thread and a TCP child must return before we unlock.
    assert dig("127.7.0.1", "+notcp") == "0.0.0.0"
    assert dig("127.7.0.3", "+tcp") == "0.0.0.0"
    # SIGHUP checks the capabilities in the DNS thread, two are missing here
    os.kill(int(open("/run/pihole-FTL.pid").read()), signal.SIGHUP)
    seen, deadline = "", time.monotonic() + 5
    while "Flushing cache and re-reading config" not in seen:
        assert time.monotonic() < deadline
        time.sleep(0.005)
        seen += log.read()
    assert dig("127.0.0.1", "+notcp", 2) == "0.0.0.0"
    db.rollback()' "${db}" "${log}"
  result=$status
  printf "%s\n" "${output}"
  for _ in {1..100}; do
    messages=$(./pihole-FTL sqlite3 "${db}" ".timeout 5000" "SELECT type,message,blob1,CASE WHEN type='SUBNET' THEN blob4 ELSE blob2 END FROM message WHERE type IN ('LIST','GRAVITY_RESTORED','REGEX','SUBNET') OR message = 'CAP_CHOWN' ORDER BY type,message;")
    [[ "${messages}" == *"CAP_CHOWN"*"SUBNET|127.7.0.3"* ]] && break
    sleep 0.1
  done
  pid=$(cat /run/pihole-FTL.pid)
  kill "${pid}"
  run ./pihole-FTL wait-for '########## FTL terminated after' "${log}" 30 "${pos}"
  assert_success
  rm -f "${gravity}" "${db}"*

  printf "%s\n" "${messages}"
  assert_equal "${result}" 0
  assert_equal "${messages}" "CAPABILITY|CAP_CHOWN|taking ownership of the files FTL creates|
GRAVITY_RESTORED|failed||
LIST|https://first.invalid|101|
LIST|https://second.invalid|102|
REGEX|also[invalid|deny|Missing ']'
REGEX|it's[invalid|deny|Missing ']'
SUBNET|127.7.0.1|2|127.7.0.2/24
SUBNET|127.7.0.3|2|127.7.0.2/24"
  # A regex that did not compile has no list of groups to free
  run bash -c "tail -c +$((pos + 1)) ${log} | grep -c 'Trying to free NULL pointer' || true"
  assert_output "0"
}

@test "Host names inherited from the network table expire, do not follow a moved address and stay gone after a flush" {
  # The resolver is off for the main suite. With it on and no PTR record, a
  # new client takes the name its address has in network_addresses.
  # 127.0.0.94 passes from device A0:94 to B0:94, which also has 127.0.0.95.
  # 127.0.0.98 shows when the resolver has handled 127.0.0.95
  # An expiry before 1970 removes nothing
  now=$(date +%s)
  db=/etc/pihole/pihole-FTL.db
  run ./pihole-FTL sqlite3 "${db}" ".timeout 5000" "DELETE FROM network_addresses WHERE ip IN ('127.0.0.92', '127.0.0.93', '127.0.0.94', '127.0.0.95', '127.0.0.98'); DELETE FROM network WHERE hwaddr IN ('ip-127.0.0.92', 'ip-127.0.0.93', '02:00:00:00:A0:94', '02:00:00:00:B0:94', 'ip-127.0.0.98'); DELETE FROM aliasclient WHERE id = 9001;
    INSERT INTO aliasclient (id, name) VALUES (9001, 'flush-alias');
    INSERT INTO network (hwaddr, interface, firstSeen, lastQuery, numQueries, macVendor) VALUES ('ip-127.0.0.92', 'lo', ${now}, ${now}, 0, '');
    INSERT INTO network_addresses (network_id, ip, lastSeen, name, nameUpdated) VALUES (last_insert_rowid(), '127.0.0.92', ${now}, 'stale-name.lan', $((now - 3600)));
    INSERT INTO network (hwaddr, interface, firstSeen, lastQuery, numQueries, macVendor, aliasclient_id) VALUES ('ip-127.0.0.93', 'lo', ${now}, ${now}, 0, '', 9001);
    INSERT INTO network_addresses (network_id, ip, lastSeen) VALUES (last_insert_rowid(), '127.0.0.93', ${now});
    INSERT INTO network (hwaddr, interface, firstSeen, lastQuery, numQueries, macVendor) VALUES ('02:00:00:00:A0:94', 'lo', ${now}, ${now}, 0, '');
    INSERT INTO network_addresses (network_id, ip, lastSeen, name, nameUpdated) VALUES (last_insert_rowid(), '127.0.0.94', ${now}, 'old-owner.lan', ${now});
    INSERT INTO network (hwaddr, interface, firstSeen, lastQuery, numQueries, macVendor) VALUES ('02:00:00:00:B0:94', 'lo', ${now}, ${now}, 0, '');
    INSERT INTO network_addresses (network_id, ip, lastSeen) VALUES (last_insert_rowid(), '127.0.0.95', ${now});
    INSERT INTO network (hwaddr, interface, firstSeen, lastQuery, numQueries, macVendor) VALUES ('ip-127.0.0.98', 'lo', ${now}, ${now}, 0, '');
    INSERT INTO network_addresses (network_id, ip, lastSeen, name, nameUpdated) VALUES (last_insert_rowid(), '127.0.0.98', ${now}, 'marker.lan', ${now});"
  assert_success

  # pihole.toml keeps values set via the environment, restore them below
  keys="resolver.resolveIPv4 resolver.networkNames resolver.refreshNames dns.piholePTR database.network.expire"
  declare -A saved
  for key in ${keys}; do
    saved[${key}]="$(./pihole-FTL --config "${key}")"
  done

  logsize_restart=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c 'su pihole -s /bin/sh -c "FTLCONF_resolver_resolveIPv4=true FTLCONF_resolver_networkNames=true FTLCONF_resolver_refreshNames=ALL FTLCONF_dns_piholePTR=NONE FTLCONF_database_network_expire=36500 /home/pihole/pihole-FTL"'
  assert_success
  run bash -c "./pihole-FTL wait-for ' -> Known forward destinations' /var/log/pihole/FTL.log 30 $logsize_restart"
  assert_success
  dig +short +tries=3 +time=2 -b 127.0.0.92 stale-name.ftl @127.0.0.1 > /dev/null
  dig +short +tries=3 +time=2 -b 127.0.0.93 flush-alias.ftl @127.0.0.1 > /dev/null
  dig +short +tries=3 +time=2 -b 127.0.0.94 moved-name.ftl @127.0.0.1 > /dev/null

  # Wait until the resolver has picked up the inherited names
  top_name() {
    curl -s "127.0.0.1/api/stats/top_clients?count=10000" | jq -r --arg ip "$1" '.clients[] | select(.ip == $ip) | .name'
  }
  for i in $(seq 1 60); do
    name="$(top_name 127.0.0.92)"
    moved_before="$(top_name 127.0.0.94)"
    [[ "${name}" == "stale-name.lan" && "${moved_before}" == "old-owner.lan" ]] && break
    kill -SIGRTMIN+4 "$(cat /run/pihole-FTL.pid)"
    sleep 1
  done
  alias_before="$(top_name aliasclient-9001)"

  # 127.0.0.94 is now used by B0:94
  dig +short +tries=3 +time=2 -b 127.0.0.94 +ednsopt=65001:02000000b094 moved-name.ftl @127.0.0.1 > /dev/null

  # Two network table updates must not refresh the inherited name
  for round in 1 2; do
    ./pihole-FTL sqlite3 "${db}" ".timeout 5000" "UPDATE network SET numQueries = 0 WHERE hwaddr = 'ip-127.0.0.92';"
    dig +short +tries=3 +time=2 -b 127.0.0.92 stale-name.ftl @127.0.0.1 > /dev/null
    kill -SIGRTMIN+5 "$(cat /run/pihole-FTL.pid)"
    for i in $(seq 1 30); do
      [[ "$(./pihole-FTL sqlite3 "${db}" "SELECT numQueries FROM network WHERE hwaddr = 'ip-127.0.0.92';")" -ge 1 ]] && break
      sleep 1
    done
  done
  sleep 1
  updated="$(./pihole-FTL sqlite3 "${db}" "SELECT nameUpdated FROM network_addresses WHERE ip = '127.0.0.92';")"

  # These updates moved 127.0.0.94 to B0:94. Its name stays behind, in the
  # table and in memory, and does not reach B0:94's other address either
  for i in $(seq 1 30); do
    [[ "$(top_name 127.0.0.94)" != "old-owner.lan" ]] && break
    sleep 1
  done
  moved_after="$(top_name 127.0.0.94)"
  moved_row="$(./pihole-FTL sqlite3 "${db}" "SELECT n.hwaddr || ' ' || quote(a.name) FROM network_addresses a JOIN network n ON n.id = a.network_id WHERE a.ip = '127.0.0.94';")"
  dig +short +tries=3 +time=2 -b 127.0.0.95 +ednsopt=65001:02000000b094 moved-name.ftl @127.0.0.1 > /dev/null
  dig +short +tries=3 +time=2 -b 127.0.0.98 moved-name.ftl @127.0.0.1 > /dev/null
  for i in $(seq 1 30); do
    [[ "$(top_name 127.0.0.98)" == "marker.lan" ]] && break
    sleep 1
  done
  next_address="$(curl -s "127.0.0.1/api/stats/top_clients?count=10000" | jq -c '[.clients[] | select(.ip == "127.0.0.95") | .name]')"

  # A flush drops the name for good, but keeps the alias-client's own name
  curl -s -X POST 127.0.0.1/api/action/flush/network > /dev/null
  alias_after="$(top_name aliasclient-9001)"
  dig +short +tries=3 +time=2 -b 127.0.0.92 stale-name.ftl @127.0.0.1 > /dev/null
  kill -SIGRTMIN+5 "$(cat /run/pihole-FTL.pid)"
  for i in $(seq 1 30); do
    [[ "$(./pihole-FTL sqlite3 "${db}" "SELECT COUNT(*) FROM network_addresses WHERE ip = '127.0.0.92';")" -ge 1 ]] && break
    sleep 1
  done
  sleep 1
  flushed="$(./pihole-FTL sqlite3 "${db}" "SELECT COUNT(*) FROM network_addresses WHERE ip = '127.0.0.92' AND COALESCE(name, '') != '';")"
  # The queries made with the name keep it in the query log
  kept="$(curl -s "127.0.0.1/api/queries?domain=stale-name.ftl&length=100" | jq '[.queries[] | select(.client.name == "stale-name.lan")] | length')"

  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c "kill $(cat /run/pihole-FTL.pid)"
  assert_success
  run bash -c "./pihole-FTL wait-for '########## FTL terminated after' /var/log/pihole/FTL.log 30 $logsize_before"
  assert_success
  for key in ${keys}; do
    run ./pihole-FTL --config "${key}" "${saved[${key}]}"
    assert_success
  done

  printf "name: %s, nameUpdated: %s (seeded %s), named after flush: %s, kept in the query log: %s, alias: %s -> %s\n" "${name}" "${updated}" "$((now - 3600))" "${flushed}" "${kept}" "${alias_before}" "${alias_after}"
  printf "moved address: %s -> %s, row: %s, next address: %s\n" "${moved_before}" "${moved_after}" "${moved_row}" "${next_address}"
  [[ "${name}" == "stale-name.lan" ]]
  [[ "${updated}" == "$((now - 3600))" ]]
  [[ "${moved_before}" == "old-owner.lan" ]]
  [[ "${moved_after}" == "" ]]
  [[ "${moved_row}" == "02:00:00:00:B0:94 NULL" ]]
  [[ "${next_address}" == '[""]' ]]
  [[ "${flushed}" == "0" ]]
  [[ "${kept}" -ge 2 ]]
  [[ "${alias_before}" == "flush-alias" ]]
  [[ "${alias_after}" == "flush-alias" ]]
}

@test "A deferred IPv6 client lookup runs even without a second client" {
  if ! grep -qs '^00000000000000000000000000000001 ' /proc/net/if_inet6; then
    skip "No IPv6 loopback address"
  fi
  log=/var/log/pihole/FTL.log
  pos=$(stat -c%s "$log")
  run su pihole -s /bin/sh -c "FTLCONF_database_DBimport=false FTLCONF_database_DBinterval=2 FTLCONF_resolver_resolveIPv6=true FTLCONF_resolver_networkNames=true FTLCONF_debug_resolver=true /home/pihole/pihole-FTL"
  assert_success
  run ./pihole-FTL wait-for 'Web server ports:' "$log" 30 "$pos"
  assert_success
  # The first four seconds are reserved for address correlation. No
  # subsequent DNS question or force-refresh signal should be needed.
  pos=$(stat -c%s "$log")
  dig -6 +short +tries=1 +time=2 @::1 a.ftl A >/dev/null
  run ./pihole-FTL wait-for 'Postponing resolution of new client ::1 ' "$log" 10 "$pos"
  deferred=$status
  run ./pihole-FTL wait-for 'Trying to resolve ::1' "$log" 10 "$pos"
  resolved=$status
  pos=$(stat -c%s "$log")
  kill "$(cat /run/pihole-FTL.pid)"
  run ./pihole-FTL wait-for '########## FTL terminated after' "$log" 30 "$pos"
  assert_success
  assert_equal "$deferred" "0"
  assert_equal "$resolved" "0"
}

@test "Configured clients are matched to network devices in any spelling" {
  db=/etc/pihole/client-queries.db
  gravity=/etc/pihole/client-gravity.db
  log=/var/log/pihole/FTL.log
  ./pihole-FTL sqlite3 "$gravity" < test/gravity.db.sql
  chown pihole:pihole "$gravity"
  pos=$(stat -c%s "$log")
  run su pihole -s /bin/sh -c "FTLCONF_files_gravity=${gravity} FTLCONF_files_database=${db} FTLCONF_resolver_resolveIPv6=true /home/pihole/pihole-FTL"
  assert_success
  run ./pihole-FTL wait-for 'Web server ports:' "$log" 30 "$pos"
  assert_success

  now=$(date +%s)
  ./pihole-FTL sqlite3 "$db" ".timeout 5000" "
    INSERT INTO network (id, hwaddr, interface, firstSeen, lastQuery, numQueries) VALUES (901, '02:00:00:00:C0:01', 'lo', ${now}, ${now}, 1), (902, 'ip-2001:db8::ab', 'lo', ${now}, ${now}, 1), (903, '02:00:00:00:C0:03', 'lo', ${now}, ${now}, 1);
    INSERT INTO network_addresses (network_id, ip, lastSeen, name, nameUpdated) VALUES (902, '2001:db8::ab', ${now}, 'six.lan', ${now});"
  suggested="$(curl -s 127.0.0.1/api/clients/_suggestions | jq -c '[.clients[].hwaddr | select(test("C0:|db8"))] | sort')"
  added="$(curl -s -X POST 127.0.0.1/api/clients -d '{"client":["02:00:00:00:c0:01","2001:0DB8::AB"]}' -o /dev/null -w '%{http_code}')"
  left="$(curl -s 127.0.0.1/api/clients/_suggestions | jq -c '[.clients[].hwaddr | select(test("C0:|db8"))] | sort')"
  name="$(curl -s 127.0.0.1/api/clients/2001%3A0DB8%3A%3AAB | jq -c '.clients[] | [.client, .name]')"

  pos=$(stat -c%s "$log")
  kill "$(cat /run/pihole-FTL.pid)"
  run ./pihole-FTL wait-for '########## FTL terminated after' "$log" 30 "$pos"
  assert_success
  rm -f "$db"* "$gravity"*
  assert_equal "$added" "201"
  assert_equal "$suggested" '["02:00:00:00:C0:01","02:00:00:00:C0:03","ip-2001:db8::ab"]'
  assert_equal "$left" '["02:00:00:00:C0:03"]'
  assert_equal "$name" '["2001:0DB8::AB","six.lan"]'
}

@test "A silent encrypted upstream does not hold up FTL shutdown" {
  [ "${CI_ARCH}" != "linux/riscv64" ] || skip "Encrypted DNS is too slow under emulation"
  # Wait for the first handshake bytes on each transport. Keep every socket
  # open without answering until FTL exits, so nothing else wakes its workers.
  cp -p /etc/pihole/pihole.toml /tmp/pihole.toml.stop
  run python3 -c '
import os, re, socket, struct, subprocess, time
from pathlib import Path
servers, uris = [], []
for scheme in ("tls", "https", "doq", "h3"):
    udp = scheme in ("doq", "h3")
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    if not udp:
        s.listen()
    s.settimeout(8)
    servers.append(s)
    path = "/dns-query" if scheme in ("https", "h3") else ""
    uris.append(f"{scheme}://pi.hole@127.0.0.1#{s.getsockname()[1]}{path}")
os.environ.update(FTLCONF_dns_upstreams=";".join(uris), FTLCONF_database_DBimport="false",
                  FTLCONF_dns_upstreamCA=str(Path("test/test_ca.crt").resolve()))
log = open("/var/log/pihole/FTL.log")
log.seek(0, 2)
p = subprocess.Popen(["/home/pihole/pihole-FTL", "no-daemon"], user="pihole", group="pihole",
                     stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
try:
    text = ""
    for _ in range(300):
        text += log.read()
        proxies = re.findall(r"armed on (127\.[.0-9]+)#(\d+)\n", text)
        if len(proxies) == len(servers):
            break
        time.sleep(0.05)
    assert len(proxies) == len(servers)
    client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    query = struct.pack("!6H", 42, 256, 1, 0, 0, 0) + b"\x01a\x03ftl\0\0\1\0\1"
    for host, port in proxies:
        client.sendto(query, (host, int(port)))
    peers = [s.accept()[0] if s.type == socket.SOCK_STREAM else s for s in servers]
    for peer in peers:
        peer.settimeout(8)
        assert peer.recv(4096)
    start = time.monotonic()
    p.terminate()
    assert p.wait(timeout=20) == 0
    elapsed = time.monotonic() - start
    assert elapsed < 7, elapsed
finally:
    if p.poll() is None:
        p.kill()
        p.wait()
'
  mv /tmp/pihole.toml.stop /etc/pihole/pihole.toml
  assert_success
}

@test "DNS keeps answering while a list edit waits for another gravity writer" {
  db=/etc/pihole/writer-gravity.db
  log=/var/log/pihole/FTL.log
  ./pihole-FTL sqlite3 "$db" < test/gravity.db.sql
  chown pihole:pihole "$db"
  pos=$(stat -c%s "$log")
  run su pihole -s /bin/sh -c "FTLCONF_files_gravity=${db} FTLCONF_files_database=/etc/pihole/writer-queries.db FTLCONF_debug_database=true FTLCONF_dns_blocking_active=true FTLCONF_dns_blocking_mode=NULL /home/pihole/pihole-FTL"
  assert_success
  run ./pihole-FTL wait-for 'Web server ports:' "$log" 30 "$pos"
  assert_success
  run ./pihole-FTL wait-for ' -> Known forward destinations' "$log" 30 "$pos"
  assert_success
  # The other writer can coexist with readers. Wait for the API request to
  # enter its busy handler, then require a DNS reply before releasing it.
  run python3 -c 'import concurrent.futures, json, os, sqlite3, subprocess, sys, time, urllib.request
def edit(method):
    url = "http://127.0.0.1/api/domains/deny/exact/writer-wait.ftl"
    body = b"{\"enabled\":true}" if method == "PUT" else None
    with urllib.request.urlopen(urllib.request.Request(url, body, method=method), timeout=5) as r:
        return r.status

def batch(items):
    body = json.dumps({"domain": items}).encode()
    try:
        with urllib.request.urlopen(urllib.request.Request("http://127.0.0.1/api/domains/deny/exact", body), timeout=9) as r:
            return r.status, None
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)["error"]

def check_dns():
    answer = subprocess.check_output(["dig", "+short", "+tries=1", "+time=1",
                                      "@127.0.0.1", "gravity.ftl", "A"], text=True)
    assert answer.strip() == "0.0.0.0", repr(answer)

check_dns()
with sqlite3.connect(sys.argv[1]) as db, open(sys.argv[2]) as log, concurrent.futures.ThreadPoolExecutor(1) as pool:
    for method, code in (("PUT", 200), ("DELETE", 204)):
        log.seek(0, 2)
        db.execute("BEGIN IMMEDIATE")
        try:
            job = pool.submit(edit, method)
            deadline = time.monotonic() + 3
            while "Database busy - waiting" not in log.read():
                assert time.monotonic() < deadline and not job.done()
                time.sleep(0.005)
            check_dns()
            assert not job.done(), (method, job.result())
        finally:
            db.rollback()
        assert job.result() == code
    # Hold the database until the request gives up. The whole batch waits once
    # and nothing of it is written
    items = [f"writer-timeout{i}.ftl" for i in range(3)]
    db.execute("BEGIN IMMEDIATE")
    try:
        job = pool.submit(batch, items)
        while not job.done():
            check_dns()
        code, error = job.result()
    finally:
        db.rollback()
    assert (code, error["key"], error["hint"]) == (400, "database_error", "database is locked"), (code, error)
    rows = db.execute("SELECT COUNT(*) FROM domainlist WHERE domain LIKE \"writer-timeout%\"").fetchone()
    assert rows == (0,), rows
    assert batch(items)[0] == 201
    # The check for changed lists is repeated, a locked database is no error
    log.seek(0, 2)
    os.utime(sys.argv[1])
    db.execute("BEGIN EXCLUSIVE")
    try:
        text, deadline = "", time.monotonic() + 5
        while "SQLite3: database is locked" not in text:
            assert time.monotonic() < deadline
            time.sleep(0.05)
            text += log.read()
    finally:
        db.rollback()
    assert "ERROR: SQLite3" not in text, text' "$db" "$log"
  result=$status
  printf "%s\n" "$output"
  kill "$(cat /run/pihole-FTL.pid)"
  run ./pihole-FTL wait-for '########## FTL terminated after' "$log" 30 "$pos"
  assert_success
  assert_equal "$result" "0"
}

# FTL is stopped from here on, the log has been checked and the writes counted

@test "An unusable certificate is logged once, and DoT leaves its port to a program using it" {
  local log pos holder count
  log="/var/log/pihole/FTL.log"
  pos=$(stat -c%s "$log")
  # A pihole.toml without dns.dot is one of a version that did not have it
  sed -i '/^  dot = /d' /etc/pihole/pihole.toml
  python3 -c 'import socket, sys, time
s = socket.create_server(("0.0.0.0", 853))
open(sys.argv[1], "w").close()
time.sleep(60)' "${BATS_TEST_TMPDIR}/ready" > /dev/null 2>&1 3>&- &
  holder=$!
  for _ in $(seq 1 100); do [[ -f "${BATS_TEST_TMPDIR}/ready" ]] && break; sleep 0.1; done
  # test.crt has no private key
  FTLCONF_webserver_tls_cert=/etc/pihole/test.crt su pihole -s /bin/sh -c /home/pihole/pihole-FTL > /dev/null 2>&1 3>&-
  run ./pihole-FTL wait-for "could not load DoQ private key" "$log" 30 "$pos"
  assert_success
  sleep 4
  count=$(tail -c "+$((pos + 1))" "$log" | grep -c "could not load DoQ private key")
  kill "$(cat /run/pihole-FTL.pid)" "$holder"
  run ./pihole-FTL wait-for "########## FTL terminated after" "$log" 30 "$pos"
  assert_success
  assert_equal "$count" "1"
  run grep -F "Another program uses TCP port 853, setting dns.dot to false" "$log"
  assert_success
  run grep -E "^  dot = false" /etc/pihole/pihole.toml
  assert_success
}
