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

@test "A temporary blocking status ends when FTL restarts" {
  run set_blocking '{"blocking":false,"timer":300}'
  assert_output --partial '"blocking":"disabled"'
  run restart_ftl
  assert_success
  run wait_for_blocking '"blocking":"enabled","timer":null'
  assert_success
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
  curl -s -o /dev/null -X PATCH -d '{"config":{"misc":{"restart_delay":2}}}' "${FTL_URL}/api/config"
  before=$(stat -c%s "$FTL_LOG")
  curl -s -o /dev/null -X PATCH -d '{"config":{"dns":{"cache":{"size":10001}}}}' "${FTL_URL}/api/config"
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
