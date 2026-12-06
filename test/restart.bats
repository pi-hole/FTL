#!/usr/bin/env bats
# A temporary blocking status (set with a timer) is kept in memory only, a
# permanent one in pihole.toml. FTL also restarts while its web server could not
# bind any port. Run after pytest, as the restarts perturb the query statistics
# the API tests assert on.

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
  curl -s -o /dev/null --max-time 10 -X POST "${FTL_URL}/api/action/restartdns" || true
  ./pihole-FTL wait-for "########## FTL started" "$FTL_LOG" 30 "$before"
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

@test "FTL restarts while none of the web server ports could be bound" {
  # Another process holds 8085, the only port of the list
  python3 -c 'import socket, time
s = socket.socket(socket.AF_INET)
s.bind(("0.0.0.0", 8085))
s.listen()
time.sleep(120)' > /dev/null 2>&1 3>&- &
  holder=$!
  run bash -c 'for _ in $(seq 1 300); do netstat -ltn | grep -q ":8085 " && exit 0; sleep 0.1; done; exit 1'
  assert_success
  ports="$(./pihole-FTL --config webserver.port | head -n 1)"
  before=$(stat -c%s "$FTL_LOG")
  run ./pihole-FTL --config webserver.port "8085o"
  assert_success
  run ./pihole-FTL wait-for "Start of webserver failed!" "$FTL_LOG" 60 "$before"
  assert_success

  # Without the API, restore the list through the CLI. The restart stops a web
  # server that has no listening port
  before=$(stat -c%s "$FTL_LOG")
  run ./pihole-FTL --config webserver.port "$ports"
  assert_success
  run ./pihole-FTL wait-for "Web server ports:" "$FTL_LOG" 60 "$before"
  kill "$holder"
  assert_success
}

@test "A temporary blocking status ends when FTL restarts" {
  run set_blocking '{"blocking":false,"timer":300}'
  assert_output --partial '"blocking":"disabled"'
  run restart_ftl
  assert_success
  run wait_for_blocking '"blocking":"enabled","timer":null'
  assert_success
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
  assert_output "up"
}
