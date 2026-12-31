#!/usr/bin/env bats
# A temporary blocking status (set with a timer) is kept in memory only, a
# permanent one in pihole.toml. Run after pytest, as the restarts perturb the
# query statistics the API tests assert on.

bats_load_library 'bats-support'
bats_load_library 'bats-assert'
load 'bats_helper.bash'

FTL_URL="http://127.0.0.1"
FTL_LOG="/var/log/pihole/FTL.log"

set_blocking() {  # $1 = JSON payload
  curl -s -X POST "${FTL_URL}/api/dns/blocking" -d "$1"
}

toml_active() {
  sed -n "/^  \[dns.blocking\]/,/active =/p" /etc/pihole/pihole.toml | grep "active ="
}

# Restart FTL through the API and wait until the new process has started
restart_ftl() {
  local before
  before=$(stat -c%s "$FTL_LOG")
  # A prompt restart must still finish the request that triggered it
  curl -fsS --max-time 10 -X POST "${FTL_URL}/api/action/restartdns" |
    jq -e '.status == "success"' >/dev/null || return 1
  ./pihole-FTL wait-for "########## FTL started" "$FTL_LOG" 30 "$before"
}

# Poll GET /api/stats/dns until .insights.enabled is $1, for at most 30 seconds
wait_for_insights() {
  local i
  for i in $(seq 1 150); do
    curl -fsS --max-time 2 "${FTL_URL}/api/stats/dns" 2>/dev/null |
      jq -e --argjson value "$1" '.insights.enabled == $value' >/dev/null && return 0
    sleep 0.2
  done
  return 1
}

# Poll GET /api/dns/blocking until it matches $1, for at most 30 seconds
wait_for_blocking() {
  local i
  for i in $(seq 1 150); do
    curl -s --max-time 2 "${FTL_URL}/api/dns/blocking" | grep -q "$1" && return 0
    sleep 0.2
  done
  curl -s --max-time 2 "${FTL_URL}/api/dns/blocking" >&2
  return 1
}

@test "A temporary blocking status does not change pihole.toml" {
  run set_blocking '{"blocking":false,"timer":60}'
  assert_output --partial '"blocking":"disabled","timer":'
  run toml_active
  assert_output --partial "active = true"

  # Ending it early is a permanent change to the status pihole.toml has anyway
  before=$(stat -c%s "$FTL_LOG")
  run set_blocking '{"blocking":true}'
  assert_output --partial '"blocking":"enabled","timer":null'
  run ./pihole-FTL wait-for "Flushing cache and re-reading config" "$FTL_LOG" 3 "$before"
  assert_success
}

@test "A config change masked by a temporary status does not reload" {
  run set_blocking '{"blocking":false,"timer":60}'
  assert_output --partial '"blocking":"disabled","timer":'
  before=$(stat -c%s "$FTL_LOG")
  curl -s -o /dev/null -X PATCH -d '{"config":{"dns":{"blocking":{"active":false}}}}' "${FTL_URL}/api/config"
  run ./pihole-FTL wait-for "Flushing cache and re-reading config" "$FTL_LOG" 3 "$before"
  assert_failure

  before=$(stat -c%s "$FTL_LOG")
  run set_blocking '{"blocking":true}'
  assert_output --partial '"blocking":"enabled","timer":null'
  run ./pihole-FTL wait-for "Flushing cache and re-reading config" "$FTL_LOG" 3 "$before"
  assert_success
  run toml_active
  assert_output --partial "active = true"
}

@test "A temporary disable keeps the DNS cache, its end flushes it" {
  before=$(stat -c%s "$FTL_LOG")
  run set_blocking '{"blocking":false,"timer":60}'
  assert_output --partial '"blocking":"disabled","timer":'
  run ./pihole-FTL wait-for "Blocking status is disabled" "$FTL_LOG" 3 "$before"
  assert_success
  run bash -c "tail -c +$((before + 1)) $FTL_LOG | grep -c 'Flushing cache' || true"
  assert_output "0"

  before=$(stat -c%s "$FTL_LOG")
  run set_blocking '{"blocking":true}'
  assert_output --partial '"blocking":"enabled","timer":null'
  run ./pihole-FTL wait-for "Flushing cache and re-reading config" "$FTL_LOG" 3 "$before"
  assert_success
}

@test "Flipping the setting under a temporary status does not reload" {
  # The timer returns to the opposite of the requested status, so the setting is
  # flipped to disabled while the temporary status keeps blocking enabled
  before=$(stat -c%s "$FTL_LOG")
  run set_blocking '{"blocking":true,"timer":60}'
  assert_output --partial '"blocking":"enabled","timer":'
  run toml_active
  assert_output --partial "active = false"

  run set_blocking '{"blocking":true}'
  assert_output --partial '"blocking":"enabled","timer":null'
  run toml_active
  assert_output --partial "active = true"
  run ./pihole-FTL wait-for "Flushing cache and re-reading config" "$FTL_LOG" 3 "$before"
  assert_failure
  run bash -c "tail -c +$((before + 1)) $FTL_LOG | grep -c 'Blocking status is disabled' || true"
  assert_output "0"
}

@test "A temporary status works while blocking is disabled permanently" {
  blocked=$(dig +short gravity.ftl @127.0.0.1)
  [[ -n "$blocked" && "$blocked" != "192.168.1.2" ]]
  set_blocking '{"blocking":false}' >/dev/null
  # An explicit enable of one client has no effect now
  set_blocking '{"blocking":true,"client":"127.0.0.1"}' >/dev/null
  run dig +short gravity.ftl @127.0.0.1
  assert_output "192.168.1.2"
  set_blocking '{"blocking":null,"client":"127.0.0.1"}' >/dev/null

  # Enabled for a while, then disabled again
  run set_blocking '{"blocking":true,"timer":60}'
  assert_output --partial '"blocking":"enabled","timer":'
  run dig +short gravity.ftl @127.0.0.1
  assert_output "$blocked"
  run set_blocking '{"blocking":null}'
  assert_output --partial '"blocking":"disabled","timer":null'

  # Disabled for a while, then enabled. The timer already runs while
  # pihole.toml is written before the reply
  run set_blocking '{"blocking":false,"timer":5}'
  assert_output --partial '"blocking":"disabled","timer":'
  run toml_active
  assert_output --partial "active = true"
  run wait_for_blocking '"blocking":"enabled","timer":null'
  assert_success
  run dig +short gravity.ftl @127.0.0.1
  assert_output "$blocked"
}

@test "A session ID in the payload is accepted" {
  run set_blocking '{"sid":"invalid","blocking":true}'
  assert_output --partial '"blocking":"enabled","timer":null'
}

@test "A scoped timer expires independently and restores the underlying group decision" {
  blocked=$(dig +short gravity.ftl @127.0.0.1)
  [[ -n "$blocked" && "$blocked" != "192.168.1.2" ]]
  run set_blocking '{"blocking":false,"group":"Second test group","timer":60}'
  assert_success
  echo "$output" | jq -e '.blocking == "enabled" and .timer == null and
    .overrides[0].group == "Second test group" and .overrides[0].timer > 0 and
    (.overrides[0] | has("name") | not)' >/dev/null
  run dig +short -b 127.0.0.2 gravity.ftl @127.0.0.1
  assert_output "192.168.1.2"
  run dig +short gravity.ftl @127.0.0.1
  assert_output "$blocked"

  # An explicit enable wins while its own timer is running. Poll DNS
  # directly so reading the API cannot be what expires the timer.
  run set_blocking '{"blocking":true,"client":"127.0.0.2","timer":1.5}'
  echo "$output" | jq -e '.overrides[] | select(.client == "127.0.0.2") |
    has("name") and .blocking == true and .timer > 0 and .timer <= 1.5' >/dev/null
  run dig +short +tcp -b 127.0.0.2 gravity.ftl @127.0.0.1
  assert_output "$blocked"
  for i in $(seq 1 50); do
    run dig +short -b 127.0.0.2 gravity.ftl @127.0.0.1
    [[ "$output" == "192.168.1.2" ]] && break
    sleep 0.1
  done
  assert_output "192.168.1.2"
  set_blocking '{"blocking":null,"group":"Second test group"}' >/dev/null
  run dig +short -b 127.0.0.2 gravity.ftl @127.0.0.1
  assert_output "$blocked"
}

@test "A pause follows group changes and a client can override a global pause" {
  blocked=$(dig +short gravity.ftl @127.0.0.1)
  set_blocking '{"blocking":false,"group":"Second test group","timer":60}' >/dev/null
  # First seen after the timer started, 127.0.0.81 initially uses Default.
  run dig +short -b 127.0.0.81 gravity.ftl @127.0.0.1
  assert_output "$blocked"
  before=$(stat -c%s "$FTL_LOG")
  curl -fsS -X POST -d '{"client":"127.0.0.81","groups":[0,2]}' "$FTL_URL/api/clients" >/dev/null
  ./pihole-FTL wait-for "deny regex for" "$FTL_LOG" 10 "$before"
  run dig +short -b 127.0.0.81 gravity.ftl @127.0.0.1
  assert_output "192.168.1.2"
  set_blocking '{"blocking":true,"group":"Default","timer":60}' >/dev/null
  run dig +short -b 127.0.0.81 gravity.ftl @127.0.0.1
  assert_output "$blocked"
  set_blocking '{"blocking":null,"group":"Default"}' >/dev/null
  before=$(stat -c%s "$FTL_LOG")
  curl -fsS -X DELETE "$FTL_URL/api/clients/127.0.0.81" >/dev/null
  ./pihole-FTL wait-for "deny regex for" "$FTL_LOG" 10 "$before"
  run dig +short -b 127.0.0.81 gravity.ftl @127.0.0.1
  assert_output "$blocked"
  set_blocking '{"blocking":null,"group":"Second test group"}' >/dev/null

  set_blocking '{"blocking":false,"timer":60}' >/dev/null
  set_blocking '{"blocking":true,"client":"127.0.0.81"}' >/dev/null
  run dig +short -b 127.0.0.81 gravity.ftl @127.0.0.1
  assert_output "$blocked"
  run dig +short gravity.ftl @127.0.0.1
  assert_output "192.168.1.2"
  set_blocking '{"blocking":null,"client":"127.0.0.81"}' >/dev/null
  set_blocking '{"blocking":true}' >/dev/null
}

@test "A pause follows a renamed group but not another one imported under its ID" {
  set_blocking '{"blocking":false,"group":"Second test group"}' >/dev/null
  before=$(stat -c%s "$FTL_LOG")
  curl -fsS -X PUT -d '{"name":"Renamed group"}' "$FTL_URL/api/groups/Second%20test%20group" >/dev/null
  ./pihole-FTL wait-for "deny regex for" "$FTL_LOG" 10 "$before"
  curl -fsS "$FTL_URL/api/dns/blocking" | jq -e '.overrides[0].group == "Renamed group"' >/dev/null

  # A Teleporter archive or another cluster node brings its own rows
  added=$(./pihole-FTL sqlite3 /etc/pihole/gravity.db "SELECT date_added FROM \"group\" WHERE name = 'Renamed group';")
  before=$(stat -c%s "$FTL_LOG")
  ./pihole-FTL sqlite3 /etc/pihole/gravity.db "UPDATE \"group\" SET name = 'Second test group', date_added = 1 WHERE name = 'Renamed group';"
  kill -HUP "$(cat /run/pihole-FTL.pid)"
  ./pihole-FTL wait-for "deny regex for" "$FTL_LOG" 10 "$before"
  run curl -fsS "$FTL_URL/api/dns/blocking"
  ./pihole-FTL sqlite3 /etc/pihole/gravity.db "UPDATE \"group\" SET date_added = $added WHERE name = 'Second test group';"
  echo "$output" | jq -e '.overrides == []' >/dev/null
}

@test "A configured client is found in either case and may be gone from the database" {
  ./pihole-FTL sqlite3 /etc/pihole/gravity.db "INSERT INTO client (ip) VALUES ('2001:DB8::81');"
  set_blocking '{"blocking":false,"client":"2001:DB8::81"}' >/dev/null
  run set_blocking '{"blocking":null,"client":"2001:db8::81"}'
  echo "$output" | jq -e '.overrides == []' >/dev/null

  set_blocking '{"blocking":false,"client":"2001:db8::81"}' >/dev/null
  before=$(stat -c%s "$FTL_LOG")
  ./pihole-FTL sqlite3 /etc/pihole/gravity.db "DELETE FROM client WHERE ip = '2001:DB8::81';"
  run curl -fsS "$FTL_URL/api/dns/blocking"
  echo "$output" | jq -e '.overrides == []' >/dev/null
  kill -HUP "$(cat /run/pihole-FTL.pid)"
  ./pihole-FTL wait-for "deny regex for" "$FTL_LOG" 10 "$before"
  run bash -c "tail -c +$((before + 1)) $FTL_LOG | grep 'NULL pointer'"
  assert_failure
}

@test "A scoped pause cannot leave a CNAME allowed in another client's cache" {
  run dig +short -b 127.0.0.82 a.ftl @127.0.0.1
  assert_output "192.168.1.1"
  set_blocking '{"blocking":false,"client":"127.0.0.82","timer":30}' >/dev/null
  run dig +short -b 127.0.0.82 cname-1.ftl @127.0.0.1
  assert_output --partial "192.168.1.2"
  run dig +short -b 127.0.0.83 cname-1.ftl @127.0.0.1
  refute_output --partial "192.168.1.2"
  set_blocking '{"blocking":null,"client":"127.0.0.82"}' >/dev/null
  run dig +short -b 127.0.0.82 cname-1.ftl @127.0.0.1
  refute_output --partial "192.168.1.2"
}

@test "An invalid target never becomes a global pause" {
  for payload in '{"blocking":false,"client":3}' '{"blocking":false,"group":""}' \
                 '{"blocking":false,"clients":"127.0.0.1"}' '{"blocking":false,"timer":-1}' \
                 '{"blocking":false,"group":"Default","client":"127.0.0.1"}'; do
    run curl -s -o /dev/null -w '%{http_code}' -d "$payload" "$FTL_URL/api/dns/blocking"
    assert_output "400"
  done
  run curl -s -o /dev/null -w '%{http_code}' -d '{"blocking":false,"group":"nonexistent group"}' "$FTL_URL/api/dns/blocking"
  assert_output "404"
  run wait_for_blocking '"blocking":"enabled","timer":null'
  assert_success
}

@test "A temporary blocking status ends when FTL restarts" {
  dig +short gravity.ftl @127.0.0.1 >/dev/null
  set_blocking '{"client":"127.0.0.1","domain":"gravity.ftl","blocking":false,"timer":300}' |
    jq -e '.allowances[0].domain == "gravity.ftl"' >/dev/null
  set_blocking '{"blocking":true,"group":"Default"}' >/dev/null
  run set_blocking '{"blocking":false,"timer":300}'
  assert_output --partial '"blocking":"disabled"'
  run restart_ftl
  assert_success
  run wait_for_blocking '"blocking":"enabled","timer":null'
  assert_success
  curl -fsS "$FTL_URL/api/dns/blocking" | jq -e '.overrides == [] and .allowances == []' >/dev/null
}

@test "DNS Insights keeps hourly measurements separate from the new process" {
  run curl -fsS "${FTL_URL}/api/stats/dns"
  assert_success
  jq -e '.insights | .enabled and .restored and (.partial | not) and
         ([.upstreams[].replies] | add > 0) and
         all(.upstreams[]; .replies == ([.history[].replies] | add))' <<< "$output"
}

@test "Disabling DNS Insights storage clears both histories and keeps the Query Log" {
  local value i before
  for value in false true; do
    before=$(stat -c%s "$FTL_LOG")
    run ./pihole-FTL --config database.insightsHistory "$value"
    assert_success
    # The outgoing process can report the new setting before the new
    # process has opened the database and cleared the histories.
    run ./pihole-FTL wait-for "########## FTL started" "$FTL_LOG" 30 "$before"
    assert_success
    for i in $(seq 1 150); do
      if curl -fsS --max-time 2 "${FTL_URL}/api/stats/dns" 2>/dev/null |
         jq -e --argjson value "$value" '.insights | .configured == $value and .enabled == $value and (.restored | not) and (.partial | not)' >/dev/null; then
        break
      fi
      sleep 0.2
    done
    run curl -fsS "${FTL_URL}/api/stats/dns"
    assert_success
    jq -e --argjson value "$value" '.insights | .configured == $value and .enabled == $value and (.restored | not) and (.partial | not)' <<< "$output"
    run ./pihole-FTL sqlite3 -readonly /etc/pihole/pihole-FTL.db \
      "SELECT (SELECT COUNT(*) FROM dns_insights), (SELECT COUNT(*) FROM upstream_attempts), EXISTS(SELECT 1 FROM query_storage);"
    assert_success
    assert_output "0|0|1"
  done
}

@test "DNS Insights history is saved after enabling the database import at runtime" {
  local before
  curl -s -o /dev/null -X PATCH -d '{"config":{"database":{"DBimport":false}}}' "${FTL_URL}/api/config"
  run restart_ftl
  assert_success
  run wait_for_insights false
  assert_success
  # The API applies this without a restart. The shutdown save must load
  # the stored hours first instead of failing on every database interval.
  curl -s -o /dev/null -X PATCH -d '{"config":{"database":{"DBimport":true}}}' "${FTL_URL}/api/config"
  run wait_for_insights true
  assert_success
  before=$(stat -c%s "$FTL_LOG")
  run restart_ftl
  assert_success
  run wait_for_insights true
  assert_success
  run bash -c "tail -c +$((before + 1)) $FTL_LOG | grep -c 'Could not save DNS Insights' || true"
  assert_output "0"
}

@test "A permanent blocking status survives an FTL restart" {
  run set_blocking '{"blocking":false}'
  assert_output --partial '"blocking":"disabled","timer":null'
  run toml_active
  assert_output --partial "active = false"
  run restart_ftl
  assert_success
  run wait_for_blocking '"blocking":"disabled","timer":null'
  assert_success

  run set_blocking '{"blocking":true}'
  assert_output --partial '"blocking":"enabled","timer":null'
}

@test "Log files moved to another place are written through their symbolic links" {
  # FTL runs as user pihole here and reopens its logs on SIGUSR2
  mkdir -p /tmp/moved-logs
  for log in pihole webserver; do
    install -o pihole -g pihole -m 0640 /dev/null "/tmp/moved-logs/${log}.log"
    mv "/var/log/pihole/${log}.log" "/var/log/pihole/${log}.log.saved"
    ln -s "/tmp/moved-logs/${log}.log" "/var/log/pihole/${log}.log"
  done
  kill -USR2 "$(cat /run/pihole-FTL.pid)"
  dig +short +tries=1 +time=2 moved-log.ftl @127.0.0.1 > /dev/null || true
  written=0
  ./pihole-FTL wait-for 'query[A] moved-log.ftl ' /tmp/moved-logs/pihole.log 10 0 > /dev/null || written=$?

  # Put the logs back before checking anything
  for log in pihole webserver; do
    rm -f "/var/log/pihole/${log}.log"
    mv "/var/log/pihole/${log}.log.saved" "/var/log/pihole/${log}.log"
  done
  kill -USR2 "$(cat /run/pihole-FTL.pid)"
  rm -rf /tmp/moved-logs
  assert_equal "${written}" 0
}

@test "A config change while FTL starts does not break the TLS certificate" {
  # Each change restarts FTL, the next one arrives while the new process loads
  # the certificate and installs the changed config at the same time
  before=$(stat -c%s "$FTL_LOG")
  for value in true false true false; do
    logsize=$(stat -c%s "$FTL_LOG")
    run ./pihole-FTL --config dns.expandHosts "$value"
    assert_success
    run ./pihole-FTL wait-for "Parsed config file /etc/pihole/pihole.toml successfully" "$FTL_LOG" 30 "$logsize"
    assert_success
  done
  run ./pihole-FTL wait-for "dotdoh: DoQ server listening" "$FTL_LOG" 30 "$logsize"
  assert_success
  run ./pihole-FTL wait-for "dotdoh: DoT server listening" "$FTL_LOG" 30 "$logsize"
  assert_success

  # Every restart must let the listeners leave their waits and join cleanly.
  run bash -c "tail -c +$((before + 1)) $FTL_LOG | grep -cE 'Thread dotdoh-do[tq] .* (is still busy, cancelling it|did not terminate)' || true"
  assert_output "0"

  run bash -c "tail -c +$((before + 1)) $FTL_LOG | grep -cE 'dotdoh: could not load|Terminator: loading' || true"
  assert_output "0"
}

@test "An unanswered DoH3 query does not hold up a restart" {
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  local upstream client ready i start idle
  wait_for_blocking '"blocking":'
  start=$SECONDS
  run restart_ftl
  assert_success
  idle=$((SECONDS - start))
  wait_for_blocking '"blocking":'
  # Longer than the 12 s DoH waits for dnsmasq
  ready="${BATS_TEST_TMPDIR}/slow_upstream.ready"
  python3 test/dotdoh_query.py slowdns 5556 30000 "$ready" 60 > /dev/null 2>&1 3>&- &
  upstream=$!
  for i in $(seq 1 100); do [[ -f "$ready" ]] && break; sleep 0.1; done
  python3 test/dotdoh_query.py doh3abandon 127.0.0.1 443 restart.slow.ftl 4 close 20 > /dev/null 2>&1 3>&- &
  client=$!
  sleep 2
  start=$SECONDS
  run restart_ftl
  echo "restarted after $((SECONDS - start)) s, ${idle} s without the query"
  kill "$client" "$upstream" 2> /dev/null || true
  assert_success
  [[ $((SECONDS - start)) -lt $((idle + 7)) ]]
  # The next test needs the API
  wait_for_blocking '"blocking":'
}

@test "The webserver comes back after renewing its certificate while a TCP worker is alive" {
  # dnsmasq forks a worker for every TCP DNS connection. If it keeps a copy of
  # the webserver's listening sockets, the restart after the renewal cannot
  # bind the ports again (#3368)
  # Under QEMU on riscv64, dnsmasq only answers after the restart, so the
  # worker cannot be forked in time
  if [[ "${CI_ARCH}" == "linux/riscv64" ]]; then
    skip "too timing-dependent on ${CI_ARCH}"
  fi
  run bash -c "python3 test/webserver_renew_fork.py"
  printf "%s\n" "${lines[@]}"
  # A timing outcome, not a regression: the worker came too late or too early
  if [[ "${output}" == "SKIP: "* ]]; then
    skip "${output#SKIP: }"
  fi
  assert_output "up"
}

@test "PATCH /api/config tells whether FTL restarts" {
  patch_restart() {  # $1 = config object, $2 = query string
    curl -s -X PATCH -d "{\"config\":$1}" "${FTL_URL}/api/config$2" | jq -c .restart
  }
  for _ in $(seq 1 150); do
    curl -s -o /dev/null --max-time 2 "${FTL_URL}/api/auth" && break
    sleep 0.2
  done
  # Long enough that nothing restarts before the end of this test
  run patch_restart '{"misc":{"restart_delay":60}}'
  assert_output "false"

  # A rejected change
  run patch_restart '{"dns":{"cache":{"size":"many"}}}'
  assert_output "null"
  run patch_restart '{"dns":{"cache":{"size":10001}}}' "?restart=false"
  assert_output "false"

  # This save itself needs no restart, but the edit of the file it takes in does
  ./pihole-FTL --config dns.cache.size 10002 >/dev/null
  run patch_restart '{"misc":{"check":{"load":true}}}'
  assert_output "true"
  # Still waiting for the delay. The edit of the file it takes in is part of
  # the dnsmasq.conf this save tests and installs
  ./pihole-FTL --config dns.cache.size 10003 >/dev/null
  run patch_restart '{"dns":{"tcpLimit":61}}' "?restart=false"
  assert_output "true"
  run grep -xcE "cache-size=10003|max-tcp-connections=61" /etc/pihole/dnsmasq.conf
  assert_output "2"

  # Refused by dnsmasq only, for a file it has read already
  run patch_restart '{"dns":{"cnameRecords":["target.loop.ftl,loop.ftl"]}}'
  assert_output "null"

  # Without a delay, FTL restarts right away
  patch_restart '{"misc":{"restart_delay":0}}'
  before=$(stat -c%s "$FTL_LOG")
  run patch_restart '{"dns":{"cache":{"size":10000},"tcpLimit":60},"misc":{"check":{"load":false}}}'
  assert_output "true"
  run ./pihole-FTL wait-for "########## FTL started" "$FTL_LOG" 30 "$before"
  assert_success
}

@test "A stop wins over a delayed restart that falls due at the same time" {
  # FTL is frozen until the restart is due and the stop is pending, so the
  # housekeeping thread meets both in the same round
  local pid before
  # The test before restarts FTL, which takes a while on slow runners
  for _ in $(seq 1 150); do
    curl -s -o /dev/null --max-time 2 "${FTL_URL}/api/auth" && break
    sleep 0.2
  done
  pid=$(cat /run/pihole-FTL.pid)
  curl -fsS -X PATCH -d '{"config":{"misc":{"restart_delay":2}}}' "${FTL_URL}/api/config" |
    jq -e '.restart == false' >/dev/null
  before=$(stat -c%s "$FTL_LOG")
  curl -fsS -X PATCH -d '{"config":{"dns":{"cache":{"size":10001}}}}' "${FTL_URL}/api/config" |
    jq -e '.restart == true' >/dev/null
  run ./pihole-FTL wait-for "Restart requested" "$FTL_LOG" 10 "$before"
  assert_success
  kill -STOP "$pid"
  sleep 3
  kill -TERM "$pid"
  kill -CONT "$pid"

  run ./pihole-FTL wait-for "########## FTL terminated" "$FTL_LOG" 30 "$before"
  assert_success
  for _ in $(seq 1 100); do
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.2
  done
  run kill -0 "$pid"
  assert_failure
  run bash -c "tail -c +$((before + 1)) $FTL_LOG | grep -c 'internal restart' || true"
  assert_output "0"

  # Start FTL again for the remaining suites, with the settings from before
  ./pihole-FTL --config misc.restart_delay 0 >/dev/null
  ./pihole-FTL --config dns.cache.size 10000 >/dev/null
  before=$(stat -c%s "$FTL_LOG")
  su pihole -s /bin/sh -c /home/pihole/pihole-FTL >/dev/null 2>&1 3>&-
  run ./pihole-FTL wait-for "########## FTL started" "$FTL_LOG" 30 "$before"
  assert_success
}
