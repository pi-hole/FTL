#!/usr/bin/env bats
# webserver.port combinations for the TLS terminator: several secure entries,
# address-scoped and IPv4/IPv6 entries on one port, an optional entry that
# cannot be bound, the renewal of the certificate DoT and DoQ use while no
# secure entry is bound, a restart while none of the optional ports could be
# bound, and secure entries that are all malformed.
#
# Changing webserver.port restarts FTL, so this file runs after the pytest API
# tests.

bats_load_library 'bats-support'
bats_load_library 'bats-assert'
load 'bats_helper.bash'

PORTS="80o,443os,[::]:80o,[::]:443os,8081r"

# PATCH webserver.port and block until the restart it triggers has logged $2,
# by default the terminator coming back up. LOG_OFFSET is where FTL.log stood
# before the change.
set_ports() {  # $1 = webserver.port, $2 = log line to wait for
  LOG_OFFSET=$(stat -c%s /var/log/pihole/FTL.log)
  curl -s -o /dev/null --max-time 10 -X PATCH "http://127.0.0.1/api/config" \
       -H "Content-Type: application/json" \
       -d "{\"config\":{\"webserver\":{\"port\":\"$1\"}}}" || true
  ./pihole-FTL wait-for "${2:-TLS terminator listening}" /var/log/pihole/FTL.log 60 "$LOG_OFFSET"
}

# Wait for the HTTP/3 listener the log line $1 names since the last set_ports
wait_h3() {  # $1 = "HTTP/3 (QUIC) listening on <address>#<port>"
  ./pihole-FTL wait-for "$1" /var/log/pihole/FTL.log 60 "$LOG_OFFSET"
}

# HTTP status of GET https://pi.hole:$2/api/auth sent to address $1, "000" when
# nothing listens there
status_at() {  # $1 = address, $2 = port, $3.. = curl arguments
  local addr=$1 port=$2
  shift 2
  curl -s -o /dev/null -w '%{http_code}' --max-time 5 --cacert /etc/pihole/test.crt \
       --resolve "pi.hole:${port}:${addr}" "$@" "https://pi.hole:${port}/api/auth"
}

# Alt-Svc header of an HTTP/2 GET https://pi.hole:$2/api/auth sent to address $1
altsvc_at() {  # $1 = address, $2 = port
  curl -s -D - -o /dev/null --max-time 5 --http2 --cacert /etc/pihole/test.crt \
       --resolve "pi.hole:$2:$1" "https://pi.hole:$2/api/auth" | grep -i '^alt-svc'
}

# True if this environment has an IPv6 loopback (some CI containers do not)
ipv6_loopback_available() {
  python3 -c 'import socket; socket.socket(socket.AF_INET6).bind(("::1", 0))' 2>/dev/null
}

# PATCH webserver.port, webserver.tls.cert, dns.dot and dns.doq together and
# block until the restart it triggers has logged $4
set_ports_cert() {  # $1 = webserver.port, $2 = webserver.tls.cert, $3 = dns.dot and dns.doq, $4 = log line
  LOG_OFFSET=$(stat -c%s /var/log/pihole/FTL.log)
  python3 -c 'import json,sys; dot = sys.argv[3] == "true"
print(json.dumps({"config":{"webserver":{"port":sys.argv[1],"tls":{"cert":sys.argv[2]}},"dns":{"dot":dot,"doq":dot}}}))' "$1" "$2" "$3" |
    curl -s -o /dev/null --max-time 10 -X PATCH "http://127.0.0.1/api/config" -H "Content-Type: application/json" -d @- || true
  ./pihole-FTL wait-for "$4" /var/log/pihole/FTL.log 60 "$LOG_OFFSET"
}

# PATCH webserver.tls.minVersion and webserver.tls.groups together and block until
# the restart it triggers has brought the terminator back up
set_tls() {  # $1 = webserver.tls.minVersion, $2 = webserver.tls.groups
  # Remember a non-default policy, so teardown() can restore the defaults if a
  # test fails before it does so itself
  if [[ "$1" == "1.2" && -z "$2" ]]; then
    rm -f "${BATS_FILE_TMPDIR}/tls_policy_changed"
  else
    touch "${BATS_FILE_TMPDIR}/tls_policy_changed"
  fi
  LOG_OFFSET=$(stat -c%s /var/log/pihole/FTL.log)
  curl -s -o /dev/null --max-time 10 -X PATCH "http://127.0.0.1/api/config" \
       -H "Content-Type: application/json" \
       -d "{\"config\":{\"webserver\":{\"tls\":{\"minVersion\":\"$1\",\"groups\":\"$2\"}}}}" || true
  ./pihole-FTL wait-for "TLS terminator listening" /var/log/pihole/FTL.log 60 "$LOG_OFFSET"
  ./pihole-FTL wait-for "DoT server listening on port 853" /var/log/pihole/FTL.log 60 "$LOG_OFFSET"
  ./pihole-FTL wait-for "DoQ server listening on UDP port 853" /var/log/pihole/FTL.log 60 "$LOG_OFFSET"
  ./pihole-FTL wait-for "HTTP/3 (QUIC) listening on " /var/log/pihole/FTL.log 60 "$LOG_OFFSET"
}

# TLS handshake with 127.0.0.1:$1, extra openssl s_client arguments after it.
# Prints the protocol and the group negotiated (s_client names a hybrid group on
# "Negotiated TLS1.3 group:" and a classical one on "Peer Temp Key:"); fails if
# the handshake fails.
handshake() {  # $1 = port, $2.. = s_client arguments
  local port=$1
  shift
  local out
  out=$(openssl s_client -connect "127.0.0.1:${port}" -servername pi.hole "$@" < /dev/null 2>&1) || return 1
  grep -E '^(Protocol *:|Negotiated TLS1.3 group:|Peer Temp Key:)' <<< "$out" | sed -E 's/ +/ /g'
}

# QUIC handshake with 127.0.0.1:$2 using ALPN $1 (h3 or doq) and only the group
# $3 offered. s_client -quic does not exit at the end of its input, so success is
# the QUIC protocol line in what it printed before the timeout, not its exit code.
quic_handshake() {  # $1 = ALPN, $2 = port, $3 = group
  local out
  out=$(timeout 4 openssl s_client -quic -alpn "$1" -connect "127.0.0.1:$2" -servername pi.hole -groups "$3" < /dev/null 2>&1)
  grep -q '^Protocol: QUICv1' <<< "$out" || return 1
  grep -E '^Peer Temp Key:' <<< "$out" | sed -E 's/ +/ /g'
  return 0
}

setup_file() {
  # The list, the certificate and DoT/DoQ as test/pihole.toml sets them,
  # restored at the end
  ./pihole-FTL --config webserver.port | head -n 1 > "${BATS_FILE_TMPDIR}/ports"
  ./pihole-FTL --config webserver.tls.cert | head -n 1 > "${BATS_FILE_TMPDIR}/cert"
  ./pihole-FTL --config dns.dot | head -n 1 > "${BATS_FILE_TMPDIR}/dot"
}

teardown() {
  # Only after a test that failed with webserver.tls.minVersion or groups changed
  if [[ -f "${BATS_FILE_TMPDIR}/tls_policy_changed" ]]; then
    set_tls "1.2" ""
  fi
  if [[ -f "${BATS_FILE_TMPDIR}/ddr_changed" ]]; then
    rm -f "${BATS_FILE_TMPDIR}/ddr_changed"
    ./pihole-FTL --config dns.specialDomains.designatedResolver BLOCK || true
  fi
}

teardown_file() {
  if [[ -f "${BATS_FILE_TMPDIR}/holder.pid" ]]; then
    kill "$(cat "${BATS_FILE_TMPDIR}/holder.pid")" 2>/dev/null || true
  fi
  set_ports_cert "$(cat "${BATS_FILE_TMPDIR}/ports")" "$(cat "${BATS_FILE_TMPDIR}/cert")" "$(cat "${BATS_FILE_TMPDIR}/dot")" "TLS terminator listening"
  rm -f /etc/pihole/renew.pem /etc/pihole/renew.crt /etc/pihole/renew_ca.crt /etc/pihole/reload.pem
}

@test "webserver.tls: minVersion and groups apply to HTTPS, DoT, HTTP/3 and DoQ" {
  # The defaults keep what FTL did before both settings existed
  for port in 443 853; do
    run handshake "$port" -tls1_2
    assert_success
    assert_output --partial "Protocol: TLSv1.2"
  done

  set_tls "1.3" "X25519MLKEM768:secp384r1"
  for port in 443 853; do
    # TLS 1.2 is refused
    run handshake "$port" -tls1_2
    assert_failure
    # TLS 1.3 with one of the listed groups is served
    run handshake "$port" -tls1_3 -groups secp384r1
    assert_success
    assert_output --partial "Protocol: TLSv1.3"
    assert_output --partial "Peer Temp Key: ECDH, secp384r1"
    run handshake "$port" -tls1_3 -groups X25519MLKEM768
    assert_success
    assert_output --partial "Negotiated TLS1.3 group: X25519MLKEM768"
    # A group left out of the list is not
    run handshake "$port" -tls1_3 -groups X25519
    assert_failure
  done
  # HTTP/3 and DoQ take the same groups (QUIC is always TLS 1.3)
  for target in "h3 443" "doq 853"; do
    read -r alpn port <<< "$target"
    run quic_handshake "$alpn" "$port" secp384r1
    assert_success
    assert_output --partial "Peer Temp Key: ECDH, secp384r1"
    run quic_handshake "$alpn" "$port" X25519
    assert_failure
  done

  set_tls "1.2" ""
  for port in 443 853; do
    run handshake "$port" -tls1_2
    assert_success
    run handshake "$port" -tls1_3 -groups X25519
    assert_success
  done
  for target in "h3 443" "doq 853"; do
    read -r alpn port <<< "$target"
    run quic_handshake "$alpn" "$port" X25519
    assert_success
  done
}

@test "HTTP/2 delivers parallel dashboard files beyond one output batch" {
  mkdir -p /var/www/html/admin
  run env PYTHONPATH=test python3 - <<'PY'
import os, socket, ssl, struct, tempfile
from dotdoh_shim import (H2_PREFACE, H2_SETTINGS, H2_ACK, H2_HEADERS, H2_DATA,
                         H2_END_HEADERS, H2_END_STREAM, h2_frame, h2_literal_header, recvall)

ctx = ssl.create_default_context(cafile="/etc/pihole/test.crt")
ctx.set_alpn_protocols(["h2"])
with tempfile.NamedTemporaryFile(dir="/var/www/html/admin") as asset, \
     socket.create_connection(("127.0.0.1", 443), timeout=5) as raw, \
     ctx.wrap_socket(raw, server_hostname="pi.hole") as conn:
    assert conn.selected_alpn_protocol() == "h2"
    content = b"x" * (192 * 1024)
    asset.write(content)
    asset.flush()
    os.chmod(asset.name, 0o644)
    path = "/admin/" + os.path.basename(asset.name)
    headers = b"\x82\x87" + h2_literal_header(":authority", "pi.hole") + h2_literal_header(":path", path)
    bodies = {i: bytearray() for i in (1, 3, 5, 7)}
    # Let the backend fill all four streams before opening their windows.
    initial_window, window_update = 4, 8
    conn.sendall(H2_PREFACE + h2_frame(H2_SETTINGS, 0, 0, struct.pack("!HI", initial_window, 0)) +
                 b"".join(h2_frame(H2_HEADERS, H2_END_HEADERS | H2_END_STREAM, i, headers) for i in bodies))
    started = set()
    while bodies:
        header = recvall(conn, 9)
        assert header, "connection closed with incomplete responses"
        size, kind, flags, stream = struct.unpack("!3sBBI", header)
        data = recvall(conn, int.from_bytes(size, "big"))
        if kind == H2_SETTINGS and not flags & H2_ACK:
            conn.sendall(h2_frame(H2_SETTINGS, H2_ACK, 0))
        elif kind == H2_HEADERS:
            started.add(stream)
            if len(started) == len(bodies):
                # Grant enough connection and stream credit for more than 512 KiB at once.
                conn.sendall(h2_frame(window_update, 0, 0, struct.pack("!I", 1024 * 1024)) +
                             h2_frame(H2_SETTINGS, 0, 0, struct.pack("!HI", initial_window, len(content))))
        elif kind == H2_DATA:
            bodies[stream].extend(data)
            if flags & H2_END_STREAM:
                assert bodies.pop(stream) == content
PY
  assert_success
}

@test "HTTP/2 falls back to the Host header when :authority is omitted" {
  run env PYTHONPATH=test python3 - <<'PY'
import socket, ssl, struct
from dotdoh_shim import (H2_PREFACE, H2_SETTINGS, H2_ACK, H2_HEADERS,
                         H2_END_HEADERS, H2_END_STREAM, h2_frame, h2_literal_header, recvall)

def req_status(host):
    ctx = ssl.create_default_context(cafile="/etc/pihole/test.crt")
    ctx.set_alpn_protocols(["h2"])
    with socket.create_connection(("127.0.0.1", 443), timeout=5) as raw, \
         ctx.wrap_socket(raw, server_hostname="pi.hole") as conn:
        assert conn.selected_alpn_protocol() == "h2"
        headers = b"\x82\x87\x84" + h2_literal_header("host", host)
        conn.sendall(H2_PREFACE + h2_frame(H2_SETTINGS, 0, 0) +
                     h2_frame(H2_HEADERS, H2_END_HEADERS | H2_END_STREAM, 1, headers))
        while True:
            hdr = recvall(conn, 9)
            assert hdr, "connection closed before HEADERS"
            size, kind, flags, stream = struct.unpack("!3sBBI", hdr)
            data = recvall(conn, int.from_bytes(size, "big"))
            if kind == H2_SETTINGS and not flags & H2_ACK:
                conn.sendall(h2_frame(H2_SETTINGS, H2_ACK, 0))
            elif kind == H2_HEADERS and stream == 1:
                if data[:1] == b"\x88":
                    return 200
                if data[:1] == b"\x8d":
                    return 404
                if b"308" in data:
                    return 308
                return data
assert req_status("example.test") == 404
assert req_status("pi.hole") == 308
PY
  assert_success
}

@test "HTTP/3 falls back to the Host header when :authority is omitted" {
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  run env PYTHONPATH=test python3 - <<'PY'
import asyncio
from dotdoh_query import doh3_client

async def main():
    c = await doh3_client("127.0.0.1", 443)("127.0.0.1")
    try:
        assert await c.wait(c.request(b"GET", b"/", host=b"example.test")) == "404"
        assert await c.wait(c.request(b"GET", b"/", host=b"pi.hole")) == "308"
    finally:
        c.close()

asyncio.run(main())
PY
  assert_success
}

@test "webserver.port: every secure entry is served, not only the first" {
  # An HTTP/3 connection open during the restart is closed with H3_NO_ERROR (0x100)
  local ready="${BATS_TEST_TMPDIR}/h3closed.ready" i
  python3 test/dotdoh_query.py h3closed 127.0.0.1 443 "$ready" 25 > "${BATS_TEST_TMPDIR}/h3closed" 2>&1 3>&- &
  local client=$!
  for i in $(seq 1 300); do [[ -f "$ready" ]] && break; sleep 0.1; done
  set_ports "$PORTS,4443s,127.0.0.2:9443s"
  wait "$client" || true
  run cat "${BATS_TEST_TMPDIR}/h3closed"
  assert_output "closed 256"
  for proto in --http1.1 --http2; do
    run status_at 127.0.0.1 443 "$proto"
    assert_output "200"
    run status_at 127.0.0.1 4443 "$proto"
    assert_output "200"
    run status_at 127.0.0.2 9443 "$proto"
    assert_output "200"
  done
  # 9443 is scoped to 127.0.0.2
  run status_at 127.0.0.1 9443 --http2
  assert_output "000"
  # HTTP/2 clients are pointed to HTTP/3 on the port they connected to, and
  # HTTP/3 works on both added entries (DoH, as curl in CI has no HTTP/3)
  wait_h3 "HTTP/3 (QUIC) listening on 127.0.0.2#9443"
  run altsvc_at 127.0.0.1 4443
  assert_output --partial 'h3=":4443"'
  run altsvc_at 127.0.0.2 9443
  assert_output --partial 'h3=":9443"'
  run python3 test/dotdoh_query.py doh3 127.0.0.1 4443 a.ftl 192.168.1.1
  assert_output "OK"
  run python3 test/dotdoh_query.py doh3 127.0.0.2 9443 a.ftl 192.168.1.1
  assert_output "OK"
}

@test "webserver.port: an optional TLS entry that cannot be bound does not stop the others" {
  # Another process holds 5443, the first and optional TLS entry
  python3 -c 'import socket, time
s = socket.socket(socket.AF_INET6)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
s.bind(("::", 5443))
s.listen()
time.sleep(120)' > /dev/null 2>&1 3>&- &
  echo $! > "${BATS_FILE_TMPDIR}/holder.pid"
  run bash -c 'for _ in $(seq 1 300); do netstat -ltn | grep -q ":5443 " && exit 0; sleep 0.1; done; exit 1'
  assert_success
  set_ports "80o,[::]:80o,8081r,5443os,[::]:5443os,4443s"
  run status_at 127.0.0.1 4443 --http2
  assert_output "200"
  # The HTTPS port the web interface is told about is the one that is served
  run bash -c 'curl -s http://127.0.0.1/api/info/login | jq .https_port'
  assert_output "4443"
  # and the 'r' port redirects there
  run bash -c 'curl -s -o /dev/null -w "%{redirect_url}" http://127.0.0.1:8081/admin/'
  assert_output "https://pi.hole:4443/admin/"
  # An optional port that is taken is no error, and the port list marks the
  # optional entry, not the mandatory one
  run bash -c "tail -c +$((LOG_OFFSET + 1)) /var/log/pihole/FTL.log | grep -E 'ERROR: .*5443'"
  refute_output
  run bash -c "tail -c +$((LOG_OFFSET + 1)) /var/log/pihole/FTL.log | grep -cF 'Terminator: optional TLS port 0.0.0.0#5443 not available'"
  assert_output "1"
  run bash -c "tail -c +$((LOG_OFFSET + 1)) /var/log/pihole/FTL.log | grep -cF 'Terminator: optional TLS port ::#5443 not available'"
  assert_output "1"
  run bash -c "tail -c +$((LOG_OFFSET + 1)) /var/log/pihole/FTL.log | grep -E ':5443 \(HTTPS[^)]*optional[^)]*NOT bound\)'"
  assert_success
  run bash -c "tail -c +$((LOG_OFFSET + 1)) /var/log/pihole/FTL.log | grep -E ':4443 \(HTTPS[^)]*optional'"
  refute_output
  # With every TLS entry optional and taken, TLS is unavailable without an error
  set_ports "80o,[::]:80o,5443os,[::]:5443os" "Web server ports:"
  run bash -c "tail -c +$((LOG_OFFSET + 1)) /var/log/pihole/FTL.log | grep -E 'ERROR: .*(Terminator|TLS)'"
  refute_output
  run bash -c "tail -c +$((LOG_OFFSET + 1)) /var/log/pihole/FTL.log | grep -cF 'None of the optional TLS ports could be bound'"
  assert_output "1"
  kill "$(cat "${BATS_FILE_TMPDIR}/holder.pid")"
  rm -f "${BATS_FILE_TMPDIR}/holder.pid"
}

@test "webserver.port: IPv4 and IPv6 entries on one port, and an IPv4 entry before a wildcard" {
  set_ports "80o,[::]:80o,8081r,0.0.0.0:4443s,[::]:4443s,127.0.0.1:9443s,9443s,localhost:9445s"
  run status_at 127.0.0.1 4443 --http2
  assert_output "200"
  # The rows mirroring the optional plaintext ports keep 4443 mandatory
  run bash -c "tail -c +$((LOG_OFFSET + 1)) /var/log/pihole/FTL.log | grep -E ':4443 \(HTTPS[^)]*optional'"
  refute_output
  # A host name is resolved
  run status_at 127.0.0.1 9445 --http2
  assert_output "200"
  run status_at 127.0.0.2 9445 --http2
  assert_output "000"
  # The bare 9443 covers 127.0.0.1:9443 and every other IPv4 address
  run status_at 127.0.0.2 9443 --http2
  assert_output "200"
  if ipv6_loopback_available; then
    run status_at "[::1]" 4443 --http2
    assert_output "200"
    run status_at "[::1]" 9443 --http2
    assert_output "000"
  fi
  wait_h3 "HTTP/3 (QUIC) listening on 0.0.0.0#9443"
  run python3 test/dotdoh_query.py doh3 127.0.0.1 4443 a.ftl 192.168.1.1
  assert_output "OK"
  if ipv6_loopback_available; then
    run python3 test/dotdoh_query.py doh3 ::1 4443 a.ftl 192.168.1.1
    assert_output "OK"
  fi
}

@test "webserver.port: a '+' TLS entry after two address-scoped ones on its port" {
  set_ports "80o,[::]:80o,8081r,0.0.0.0:4443s,[::]:4443s,+4443s"
  run status_at 127.0.0.1 4443 --http2
  assert_output "200"
  if ipv6_loopback_available; then
    run status_at "[::1]" 4443 --http2
    assert_output "200"
  fi
  # The '+' entry serves both halves, so neither half is bound on its own
  run bash -c "tail -c +$((LOG_OFFSET + 1)) /var/log/pihole/FTL.log | grep 'Terminator: bind'"
  refute_output
  run bash -c "tail -c +$((LOG_OFFSET + 1)) /var/log/pihole/FTL.log | grep -c 'TLS terminator listening on'"
  assert_output "1"
}

@test "webserver.port: a bare TLS entry is IPv4 only, a '+' entry serves both families" {
  set_ports "80o,[::]:80o,8081r,4443s,+9443s"
  run status_at 127.0.0.1 4443 --http2
  assert_output "200"
  run status_at 127.0.0.1 9443 --http2
  assert_output "200"
  if ipv6_loopback_available; then
    run status_at "[::1]" 4443 --http2
    assert_output "000"
    run status_at "[::1]" 9443 --http2
    assert_output "200"
  fi
  # The port list names each entry with the family it serves
  run ./pihole-FTL wait-for "[::]:9443 (HTTPS" /var/log/pihole/FTL.log 30 "$LOG_OFFSET"
  assert_success
  run bash -c "tail -c +$((LOG_OFFSET + 1)) /var/log/pihole/FTL.log | grep -oE '[^ ]+:(4443|9443) \(HTTPS'"
  assert_output $'0.0.0.0:4443 (HTTPS\n0.0.0.0:9443 (HTTPS\n[::]:9443 (HTTPS'
  wait_h3 "HTTP/3 (QUIC) listening on *#9443"
  run python3 test/dotdoh_query.py doh3 127.0.0.1 9443 a.ftl 192.168.1.1
  assert_output "OK"
  if ipv6_loopback_available; then
    run python3 test/dotdoh_query.py doh3 ::1 9443 a.ftl 192.168.1.1
    assert_output "OK"
  fi
}

@test "webserver.port: wildcard TLS entry is not narrowed by an address-scoped plaintext entry" {
  touch "${BATS_FILE_TMPDIR}/ddr_changed"
  LOG_OFFSET=$(stat -c%s /var/log/pihole/FTL.log)
  run ./pihole-FTL --config dns.specialDomains.designatedResolver SYNTHESIZE
  assert_success
  ./pihole-FTL wait-for "pihole.toml unchanged" /var/log/pihole/FTL.log 15 "$LOG_OFFSET"
  LOG_OFFSET=$(stat -c%s /var/log/pihole/FTL.log)
  run ./pihole-FTL --config webserver.port "127.0.0.1:80,[::1]:80o,4443s,[0:0:0:0:0:0:0:0]:4443os"
  assert_success
  ./pihole-FTL wait-for "[::]:4443 (HTTPS" /var/log/pihole/FTL.log 60 "$LOG_OFFSET"
  run status_at 127.0.0.2 4443 --http2
  assert_output "200"
  run bash -c "tail -c +$((LOG_OFFSET + 1)) /var/log/pihole/FTL.log | grep -oE '[^ ]+:4443 \(HTTPS'"
  assert_output $'0.0.0.0:4443 (HTTPS\n[::]:4443 (HTTPS'
  run bash -c "dig +short SVCB _dns.resolver.arpa @127.0.0.2"
  assert_output --partial "port=4443"
  if ipv6_loopback_available; then
    run bash -c "dig -6 +short SVCB _dns.resolver.arpa @::1"
    assert_output --partial "port=4443"
  fi
  rm -f "${BATS_FILE_TMPDIR}/ddr_changed"
  LOG_OFFSET=$(stat -c%s /var/log/pihole/FTL.log)
  run ./pihole-FTL --config dns.specialDomains.designatedResolver BLOCK
  assert_success
  ./pihole-FTL wait-for "pihole.toml unchanged" /var/log/pihole/FTL.log 15 "$LOG_OFFSET"
}

# Write a Pi-hole certificate to /etc/pihole/renew.pem that expires within the
# two days the renewal check looks ahead
short_lived_cert() {
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
          -subj "/CN=pi.hole/O=Pi-hole/C=DE" -addext "subjectAltName=DNS:pi.hole" \
          -keyout "${BATS_FILE_TMPDIR}/renew.key" -out "${BATS_FILE_TMPDIR}/renew.crt" 2> /dev/null
  cat "${BATS_FILE_TMPDIR}/renew.key" "${BATS_FILE_TMPDIR}/renew.crt" > /etc/pihole/renew.pem
  chown pihole:pihole /etc/pihole/renew.pem
  ! openssl x509 -in /etc/pihole/renew.pem -noout -checkend 172800
}

@test "webserver.port: the certificate DoT and DoQ serve is renewed while no TLS port can be bound" {
  local web_offset
  run short_lived_cert
  assert_success
  # Another process holds 5443, the only TLS entry, and it is optional
  python3 -c 'import socket, time
s = socket.socket(socket.AF_INET6)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
s.bind(("::", 5443))
s.listen()
time.sleep(120)' > /dev/null 2>&1 3>&- &
  echo $! > "${BATS_FILE_TMPDIR}/holder.pid"
  run bash -c 'for _ in $(seq 1 300); do netstat -ltn | grep -q ":5443 " && exit 0; sleep 0.1; done; exit 1'
  assert_success
  # With DoT and DoQ off, only the TLS entries use the certificate
  web_offset=$(stat -c%s /var/log/pihole/webserver.log)
  set_ports_cert "80o,[::]:80o,5443os,[::]:5443os" "/etc/pihole/renew.pem" false \
                 "None of the optional TLS ports could be bound"
  run ./pihole-FTL wait-for "TLS certificate at /etc/pihole/renew.pem is about to expire soon, generating new one" \
                            /var/log/pihole/webserver.log 30 "$web_offset"
  assert_success
  run ./pihole-FTL wait-for "Done. The new certificate is valid for" /var/log/pihole/webserver.log 30 "$web_offset"
  assert_success
  run openssl x509 -in /etc/pihole/renew.pem -noout -checkend 172800
  assert_success
  # The TLS entry is configured but the terminator is not running, so there
  # is no in-memory context to reload; the renewed file is picked up on start.
  run bash -c "tail -c +$((web_offset + 1)) /var/log/pihole/webserver.log | grep -E 'Reloaded TLS certificate|Reloading TLS certificate|reloading TLS terminator'"
  refute_output
  kill "$(cat "${BATS_FILE_TMPDIR}/holder.pid")" 2>/dev/null || true
  rm -f "${BATS_FILE_TMPDIR}/holder.pid"

  # Without any TLS entry in webserver.port, DoT and DoQ use it
  run short_lived_cert
  assert_success
  web_offset=$(stat -c%s /var/log/pihole/webserver.log)
  set_ports_cert "80o,[::]:80o" "/etc/pihole/renew.pem" true "Web server ports:"
  run ./pihole-FTL wait-for "Done. The new certificate is valid for" /var/log/pihole/webserver.log 30 "$web_offset"
  assert_success
  run openssl x509 -in /etc/pihole/renew.pem -noout -checkend 172800
  assert_success
  # DoT and DoQ reload the file themselves, the web server does not use it
  run bash -c "tail -c +$((web_offset + 1)) /var/log/pihole/webserver.log | grep -E 'Reloaded TLS certificate|Reloading TLS certificate|reloading TLS terminator'"
  refute_output

  set_ports_cert "$(cat "${BATS_FILE_TMPDIR}/ports")" "$(cat "${BATS_FILE_TMPDIR}/cert")" "$(cat "${BATS_FILE_TMPDIR}/dot")" "TLS terminator listening"
}

@test "webserver.port: FTL restarts while none of its optional ports could be bound" {
  # Another process holds 8085, the only port of the list
  python3 -c 'import socket, time
s = socket.socket(socket.AF_INET6)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
s.bind(("::", 8085))
s.listen()
time.sleep(120)' > /dev/null 2>&1 3>&- &
  echo $! > "${BATS_FILE_TMPDIR}/holder.pid"
  run bash -c 'for _ in $(seq 1 300); do netstat -ltn | grep -q ":8085 " && exit 0; sleep 0.1; done; exit 1'
  assert_success
  set_ports "8085o,[::]:8085o" "Start of webserver failed!"
  # Without the API, restore the list through the CLI. The restart stops a
  # web server that has no listening port
  LOG_OFFSET=$(stat -c%s /var/log/pihole/FTL.log)
  run ./pihole-FTL --config webserver.port "$(cat "${BATS_FILE_TMPDIR}/ports")"
  assert_success
  run ./pihole-FTL wait-for "TLS terminator listening" /var/log/pihole/FTL.log 60 "$LOG_OFFSET"
  assert_success
  kill "$(cat "${BATS_FILE_TMPDIR}/holder.pid")" 2>/dev/null || true
  rm -f "${BATS_FILE_TMPDIR}/holder.pid"
}

@test "webserver.port: TLS entries that are all malformed leave the plaintext ports up" {
  # No TLS entry is usable, so the terminator does not start
  set_ports "80o,[::]:80o,8081r,192.168.1.256:443s,44s3,localhost:8082" "Web server ports:"
  run curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://127.0.0.1/api/auth
  assert_output "200"
  if ipv6_loopback_available; then
    run curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://[::1]/api/auth"
    assert_output "200"
  fi
  # The 's' in a host name is not the TLS flag
  run curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://127.0.0.1:8082/api/auth
  assert_output "200"
  # The redirect entry has no TLS port to send clients to
  run curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://127.0.0.1:8081/admin/
  assert_output "503"
}

@test "webserver: a replaced certificate file is reloaded automatically" {
  # Create two distinct certificates
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 \
          -subj "/CN=pi.hole/O=Pi-hole/C=DE" -addext "subjectAltName=DNS:pi.hole" \
          -keyout "${BATS_FILE_TMPDIR}/reload_a.key" -out "${BATS_FILE_TMPDIR}/reload_a.crt" 2> /dev/null
  cat "${BATS_FILE_TMPDIR}/reload_a.key" "${BATS_FILE_TMPDIR}/reload_a.crt" > "${BATS_FILE_TMPDIR}/reload_a.pem"
  install -o pihole -g pihole -m 0644 "${BATS_FILE_TMPDIR}/reload_a.pem" /etc/pihole/reload.pem

  # B is RSA, so the reload also changes the key type
  openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
          -subj "/CN=pi.hole/O=Pi-hole/C=DE" -addext "subjectAltName=DNS:pi.hole" \
          -keyout "${BATS_FILE_TMPDIR}/reload_b.key" -out "${BATS_FILE_TMPDIR}/reload_b.crt" 2> /dev/null
  cat "${BATS_FILE_TMPDIR}/reload_b.key" "${BATS_FILE_TMPDIR}/reload_b.crt" > "${BATS_FILE_TMPDIR}/reload_b.pem"

  # Start serving certificate A
  set_ports_cert "80o,[::]:80o,8081r,443s" "/etc/pihole/reload.pem" false "TLS terminator listening"
  wait_h3 "HTTP/3 (QUIC) listening on 0.0.0.0#443"

  run bash -c 'echo | openssl s_client -connect 127.0.0.1:443 -servername pi.hole 2>/dev/null | openssl x509 -noout -sha256 -fingerprint'
  assert_success
  local fp_a="$output"
  run bash -c "openssl x509 -in ${BATS_FILE_TMPDIR}/reload_b.pem -noout -sha256 -fingerprint"
  assert_success
  local fp_b="$output"
  [ "$fp_a" != "$fp_b" ]

  # Replace with certificate B while FTL is running
  local web_offset
  web_offset=$(stat -c%s /var/log/pihole/webserver.log)
  install -o pihole -g pihole -m 0644 "${BATS_FILE_TMPDIR}/reload_b.pem" /etc/pihole/reload.pem

  run ./pihole-FTL wait-for "Reloaded TLS certificate" /var/log/pihole/webserver.log 90 "$web_offset"
  assert_success

  run bash -c 'echo | openssl s_client -connect 127.0.0.1:443 -servername pi.hole 2>/dev/null | openssl x509 -noout -sha256 -fingerprint'
  assert_success
  assert_output "$fp_b"
  run bash -c 'timeout 6 openssl s_client -quic -alpn h3 -connect 127.0.0.1:443 -servername pi.hole -groups X25519 < /dev/null 2>/dev/null | openssl x509 -noout -sha256 -fingerprint'
  assert_success
  assert_output "$fp_b"
}

@test "webserver: a broken certificate replacement keeps the old certificate serving" {
  # Create two valid certificates and one broken file (certificate without key)
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 \
          -subj "/CN=pi.hole/O=Pi-hole/C=DE" -addext "subjectAltName=DNS:pi.hole" \
          -keyout "${BATS_FILE_TMPDIR}/reload_a.key" -out "${BATS_FILE_TMPDIR}/reload_a.crt" 2> /dev/null
  cat "${BATS_FILE_TMPDIR}/reload_a.key" "${BATS_FILE_TMPDIR}/reload_a.crt" > "${BATS_FILE_TMPDIR}/reload_a.pem"

  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 \
          -subj "/CN=pi.hole/O=Pi-hole/C=DE" -addext "subjectAltName=DNS:pi.hole" \
          -keyout "${BATS_FILE_TMPDIR}/reload_b.key" -out "${BATS_FILE_TMPDIR}/reload_b.crt" 2> /dev/null
  cat "${BATS_FILE_TMPDIR}/reload_b.key" "${BATS_FILE_TMPDIR}/reload_b.crt" > "${BATS_FILE_TMPDIR}/reload_b.pem"

  run bash -c "openssl x509 -in ${BATS_FILE_TMPDIR}/reload_a.pem -noout -sha256 -fingerprint"
  assert_success
  local fp_a="$output"
  run bash -c "openssl x509 -in ${BATS_FILE_TMPDIR}/reload_b.pem -noout -sha256 -fingerprint"
  assert_success
  local fp_b="$output"
  [ "$fp_a" != "$fp_b" ]

  # The previous test left FTL serving reload_b on /etc/pihole/reload.pem.
  # Install certificate A and wait for the watcher to reload it.
  local web_offset
  web_offset=$(stat -c%s /var/log/pihole/webserver.log)
  install -o pihole -g pihole -m 0644 "${BATS_FILE_TMPDIR}/reload_a.pem" /etc/pihole/reload.pem
  run ./pihole-FTL wait-for "Reloaded TLS certificate" /var/log/pihole/webserver.log 90 "$web_offset"
  assert_success

  run bash -c 'echo | openssl s_client -connect 127.0.0.1:443 -servername pi.hole 2>/dev/null | openssl x509 -noout -sha256 -fingerprint'
  assert_success
  assert_output "$fp_a"

  # Replace with a broken certificate (no private key). The old certificate
  # must keep serving and the bad file must not be retried until it changes.
  local ftl_offset
  ftl_offset=$(stat -c%s /var/log/pihole/FTL.log)
  install -o pihole -g pihole -m 0644 "${BATS_FILE_TMPDIR}/reload_b.crt" /etc/pihole/reload.pem

  run ./pihole-FTL wait-for "Failed to reload TLS certificate /etc/pihole/reload.pem, keeping the existing one" /var/log/pihole/FTL.log 90 "$ftl_offset"
  assert_success

  run bash -c 'echo | openssl s_client -connect 127.0.0.1:443 -servername pi.hole 2>/dev/null | openssl x509 -noout -sha256 -fingerprint'
  assert_success
  assert_output "$fp_a"

  # A good replacement is picked up on the next change.
  web_offset=$(stat -c%s /var/log/pihole/webserver.log)
  install -o pihole -g pihole -m 0644 "${BATS_FILE_TMPDIR}/reload_b.pem" /etc/pihole/reload.pem

  run ./pihole-FTL wait-for "Reloaded TLS certificate" /var/log/pihole/webserver.log 90 "$web_offset"
  assert_success

  run bash -c 'echo | openssl s_client -connect 127.0.0.1:443 -servername pi.hole 2>/dev/null | openssl x509 -noout -sha256 -fingerprint'
  assert_success
  assert_output "$fp_b"
}
