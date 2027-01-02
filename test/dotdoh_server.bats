#!/usr/bin/env bats
# Inbound (server-side) DoT/DoH end-to-end tests.
#
# These exercise FTL terminating encrypted DNS from downstream clients:
#   - DoH: an HTTPS POST of application/dns-message to /dns-query on the pi.hole
#     webserver (port 443, TLS by the repo test cert, CN/SAN "pi.hole").
#   - DoT: raw TLS + 2-byte length-prefixed DNS on port 853.
#   - DoQ: QUIC + the same 2-byte length-prefixed DNS on UDP port 853 (RFC 9250),
#     one query per bidirectional stream.
#
# The point of the inbound server is that the query is attributed to the real
# downstream client, carried into dnsmasq via a private EDNS option that is
# trusted only when the query source is loopback. To prove that end to end we
# source both clients from 127.0.0.2 (the whole 127.0.0.0/8 is loopback) and
# then assert via the API that the query was attributed to 127.0.0.2 - not to
# 127.0.0.1, which is what a naive "attribute to the connection source" would
# record for the loopback handoff.

bats_load_library 'bats-support'
bats_load_library 'bats-assert'
load 'bats_helper.bash'

FTL_URL="http://127.0.0.1"
CLIENT="127.0.0.2"
DOMAIN="a.ftl"
EXPECT_IP="192.168.1.1"

# True if this environment has an IPv6 loopback (some CI containers do not). Used
# to skip the IPv6 case rather than fail it where IPv6 is simply unavailable.
ipv6_loopback_available() {
  python3 -c 'import socket, sys
s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
try:
    s.bind(("::1", 0))
except OSError:
    sys.exit(1)' 2>/dev/null
}

setup_file() {
  # An earlier suite (test_suite.bats) leaves dns.reply.host.force4/force6 = true,
  # pinning pi.hole/<hostname> to a fixed IP. The pi.hole tests below exercise the
  # DEFAULT (force off), where the answer is interface-derived and an encrypted
  # client's connected address applies - so restore the default for this file. The
  # same goes for the reply to blocked domains, forced in test/pihole.toml.
  local before
  before=$(stat -c%s /var/log/pihole/FTL.log 2>/dev/null || echo 0)
  curl -s -X PATCH http://127.0.0.1/api/config \
    -d '{"config":{"dns":{"reply":{"host":{"force4":false,"IPv4":"","force6":false,"IPv6":""},"blocking":{"force4":false,"force6":false}}}}}' >/dev/null 2>&1
  ./pihole-FTL wait-for 'INFO: Config file written to /etc/pihole/pihole.toml' \
    /var/log/pihole/FTL.log 5 "$before" >/dev/null 2>&1 || true
}

teardown() {
  # Free the ports of the upstreams a test started, they would outlive it
  pkill -f 'dotdoh_query.py slowserver' 2>/dev/null || true
}

@test "dotdoh-server: the inbound DoT listener came up on port 853" {
  run bash -c 'grep -F "dotdoh: DoT server listening on port 853" /var/log/pihole/FTL.log'
  assert_success
}

@test "dotdoh-server: a DoH query resolves and returns the expected answer" {
  local ca q a
  ca="$(pwd)/test/test_ca.crt"
  q="${BATS_FILE_TMPDIR}/doh_q.bin"
  a="${BATS_FILE_TMPDIR}/doh_a.bin"
  python3 test/dotdoh_query.py emit "$DOMAIN" "$q"
  # --interface binds the source address, so FTL sees the query coming from
  # $CLIENT. --resolve maps the cert name to loopback; --cacert trusts our test CA.
  run curl -s --cacert "$ca" --resolve "pi.hole:443:127.0.0.1" \
           --interface "$CLIENT" \
           -H 'content-type: application/dns-message' \
           --data-binary "@$q" \
           "https://pi.hole/dns-query" --output "$a"
  assert_success
  run python3 test/dotdoh_query.py check "$a" "$EXPECT_IP"
  assert_output "OK"
}

@test "dotdoh-server: a DoH GET query resolves and returns the expected answer" {
  local ca dns a
  ca="$(pwd)/test/test_ca.crt"
  a="${BATS_FILE_TMPDIR}/doh_get_a.bin"
  # RFC 8484 GET: the query is base64url in the ?dns= parameter, no body.
  dns=$(python3 test/dotdoh_query.py emiturl "$DOMAIN")
  run curl -s --cacert "$ca" --resolve "pi.hole:443:127.0.0.1" \
           --interface "$CLIENT" \
           "https://pi.hole/dns-query?dns=${dns}" --output "$a"
  assert_success
  run python3 test/dotdoh_query.py check "$a" "$EXPECT_IP"
  assert_output "OK"
}

@test "dotdoh-server: a DoH answer larger than a UDP reply arrives complete" {
  # big.ftl has six TXT records of 250 bytes, more than dnsmasq answers over
  # UDP, so the handoff fetches the answer again over TCP
  local ca q a
  ca="$(pwd)/test/test_ca.crt"
  q="${BATS_FILE_TMPDIR}/doh_big_q.bin"
  a="${BATS_FILE_TMPDIR}/doh_big_a.bin"
  python3 test/dotdoh_query.py emit big.ftl "$q" 16
  run curl -s --cacert "$ca" --resolve "pi.hole:443:127.0.0.1" \
           -H 'content-type: application/dns-message' \
           --data-binary "@$q" \
           "https://pi.hole/dns-query" --output "$a"
  assert_success
  run python3 test/dotdoh_query.py checkcount "$a" 6
  assert_output "OK"
}

@test "dotdoh-server: a DoH query too long for a UDP query to dnsmasq resolves" {
  # 1250 bytes plus the client attribution exceed the 1232 bytes dnsmasq reads
  # from a UDP query, so the handoff has to use TCP
  local ca q a
  ca="$(pwd)/test/test_ca.crt"
  q="${BATS_FILE_TMPDIR}/doh_long_q.bin"
  a="${BATS_FILE_TMPDIR}/doh_long_a.bin"
  python3 test/dotdoh_query.py emitpad "$DOMAIN" 1250 "$q"
  run curl -s --max-time 5 --cacert "$ca" --resolve "pi.hole:443:127.0.0.1" \
           --interface "$CLIENT" \
           -H 'content-type: application/dns-message' \
           --data-binary "@$q" \
           "https://pi.hole/dns-query" --output "$a"
  assert_success
  run python3 test/dotdoh_query.py check "$a" "$EXPECT_IP"
  assert_output "OK"
}

@test "dotdoh-server: the client attribution does not reach the upstream, over UDP and TCP" {
  # The padded query is handed to dnsmasq over TCP, the other one over UDP
  local ca q a ready opts name
  ca="$(pwd)/test/test_ca.crt"
  q="${BATS_FILE_TMPDIR}/doh_priv_q.bin"
  a="${BATS_FILE_TMPDIR}/doh_priv_a.bin"
  ready="${BATS_FILE_TMPDIR}/priv_upstream.ready"
  opts="${BATS_FILE_TMPDIR}/priv_upstream.opts"
  python3 test/dotdoh_query.py slowdns 5556 0 "$ready" 15 - "$opts" >/dev/null 2>&1 3>&- &
  for i in $(seq 1 100); do [[ -f "$ready" ]] && break; sleep 0.1; done
  for name in privudp.slow.ftl privtcp.slow.ftl; do
    if [[ "$name" == privtcp.* ]]; then
      python3 test/dotdoh_query.py emitpad "$name" 1250 "$q"
    else
      python3 test/dotdoh_query.py emit "$name" "$q"
    fi
    run curl -s --max-time 10 --cacert "$ca" --resolve "pi.hole:443:127.0.0.1" \
             --interface "$CLIENT" \
             -H 'content-type: application/dns-message' \
             --data-binary "@$q" \
             "https://pi.hole/dns-query" --output "$a"
    assert_success
    run python3 test/dotdoh_query.py check "$a" "$EXPECT_IP"
    assert_output "OK"
  done
  pkill -f 'dotdoh_query.py slowdns 5556 0' || true
  cat "$opts"
  # The options stay in place with their payload zeroed
  for name in privudp.slow.ftl privtcp.slow.ftl; do
    run grep -E "^${name} 65432:0+( |$)" "$opts"
    assert_success
  done
  run grep -E " 6543[12]:0*[1-9a-f]" "$opts"
  assert_failure
}

@test "dotdoh-server: a slow DoH query is counted once" {
  # The upstream for slow.ftl answers after 1.5 s. A resend of the handoff in
  # the meantime would be another query for FTL
  local ca q a ready name i out
  ca="$(pwd)/test/test_ca.crt"
  q="${BATS_FILE_TMPDIR}/doh_slow_q.bin"
  a="${BATS_FILE_TMPDIR}/doh_slow_a.bin"
  ready="${BATS_FILE_TMPDIR}/slow_upstream.ready"
  name="once.slow.ftl"
  python3 test/dotdoh_query.py slowserver 5556 1500 "$ready" 20 >/dev/null 2>&1 3>&- &
  for i in $(seq 1 20); do [[ -f "$ready" ]] && break; sleep 0.1; done
  python3 test/dotdoh_query.py emit "$name" "$q"
  run curl -s --max-time 10 --cacert "$ca" --resolve "pi.hole:443:127.0.0.1" \
           --interface "$CLIENT" \
           -H 'content-type: application/dns-message' \
           --data-binary "@$q" \
           "https://pi.hole/dns-query" --output "$a"
  assert_success
  run python3 test/dotdoh_query.py check "$a" "$EXPECT_IP"
  assert_output "OK"
  out=$(curl -s "${FTL_URL}/api/queries?domain=${name}")
  run python3 -c 'import json, sys; print(len(json.loads(sys.argv[1])["queries"]))' "$out"
  assert_output "1"
}

# Starts the slow.ftl upstream on 5556 answering at once, apart from the first
# copy of a drop-* name
start_dropping_upstream() {
  local ready i
  ready="${BATS_TEST_TMPDIR}/drop_upstream.ready"
  python3 test/dotdoh_query.py slowserver 5556 0 "$ready" 10 >/dev/null 2>&1 3>&- &
  for i in $(seq 1 20); do [[ -f "$ready" ]] && break; sleep 0.1; done
}

# Prints how often the query log holds the name $1 and the reply type of its first entry
queries_and_reply() {
  local out
  # Queries reach the database the API reads from once a second
  sleep 1.5
  out=$(curl -s "${FTL_URL}/api/queries?domain=${1}")
  python3 -c 'import json, sys; q = json.loads(sys.argv[1])["queries"]
print(len(q), q[0]["reply"]["type"] if q else "-")' "$out"
}

@test "dotdoh-server: a DoH query whose upstream query is lost is answered once" {
  # The handoff repeats a query unanswered after 0.9 s, which dnsmasq
  # forwards again. The repeat is not another query
  local ca q a name
  ca="$(pwd)/test/test_ca.crt"
  q="${BATS_FILE_TMPDIR}/doh_drop_q.bin"
  a="${BATS_FILE_TMPDIR}/doh_drop_a.bin"
  name="drop-doh.slow.ftl"
  start_dropping_upstream
  python3 test/dotdoh_query.py emit "$name" "$q"
  run curl -s --max-time 8 --cacert "$ca" --resolve "pi.hole:443:127.0.0.1" \
           --interface "$CLIENT" \
           -H 'content-type: application/dns-message' \
           --data-binary "@$q" \
           "https://pi.hole/dns-query" --output "$a"
  assert_success
  run python3 test/dotdoh_query.py check "$a" "$EXPECT_IP"
  assert_output "OK"
  run queries_and_reply "$name"
  assert_output "1 IP"
}

@test "dotdoh-server: a pending HTTP/2 lookup does not hold up the next stream" {
  start_dropping_upstream
  run python3 test/dotdoh_query.py doh2order 127.0.0.1 443 "$CLIENT" "$(pwd)/test/test_ca.crt" "$EXPECT_IP"
  assert_success
  assert_output "3 1"
}

@test "dotdoh-server: a DoH3 query whose upstream query is lost is answered once" {
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  local name="drop-doh3.slow.ftl"
  start_dropping_upstream
  run python3 test/dotdoh_query.py doh3 127.0.0.1 443 "$name" "$EXPECT_IP"
  assert_output "OK"
  run queries_and_reply "$name"
  assert_output "1 IP"
}

@test "dotdoh-server: a DoH query fails over when the preferred upstream goes silent" {
  # The first failover.ftl query goes to both upstreams, and the one answering
  # at once becomes dnsmasq's choice. It stops after that query, so only the
  # repeat of the next one has dnsmasq try the other upstream
  local ca q a fast slow pid name i
  ca="$(pwd)/test/test_ca.crt"
  q="${BATS_FILE_TMPDIR}/doh_failover_q.bin"
  a="${BATS_FILE_TMPDIR}/doh_failover_a.bin"
  fast="${BATS_TEST_TMPDIR}/failover_fast.ready"
  slow="${BATS_TEST_TMPDIR}/failover_slow.ready"
  python3 test/dotdoh_query.py slowserver 5557 0 "$fast" 3 >/dev/null 2>&1 3>&- &
  pid=$!
  python3 test/dotdoh_query.py slowserver 5558 300 "$slow" 20 >/dev/null 2>&1 3>&- &
  for i in $(seq 1 20); do [[ -f "$fast" && -f "$slow" ]] && break; sleep 0.1; done
  python3 test/dotdoh_query.py emit "first.failover.ftl" "$q"
  run curl -s --max-time 5 --cacert "$ca" --resolve "pi.hole:443:127.0.0.1" \
           --interface "$CLIENT" \
           -H 'content-type: application/dns-message' \
           --data-binary "@$q" \
           "https://pi.hole/dns-query" --output "$a"
  assert_success
  run python3 test/dotdoh_query.py check "$a" "$EXPECT_IP"
  assert_output "OK"
  wait "$pid"

  name="second.failover.ftl"
  python3 test/dotdoh_query.py emit "$name" "$q"
  run curl -s --max-time 8 --cacert "$ca" --resolve "pi.hole:443:127.0.0.1" \
           --interface "$CLIENT" \
           -H 'content-type: application/dns-message' \
           --data-binary "@$q" \
           "https://pi.hole/dns-query" --output "$a"
  assert_success
  run python3 test/dotdoh_query.py check "$a" "$EXPECT_IP"
  assert_output "OK"
  run queries_and_reply "$name"
  assert_output "1 IP"
}

@test "dotdoh-server: a DoT answer larger than a UDP reply arrives complete" {
  local ca
  ca="$(pwd)/test/test_ca.crt"
  run python3 test/dotdoh_query.py dotcount 127.0.0.1 853 big.ftl "$CLIENT" "$ca" 16 6
  assert_output "OK"
}

@test "dotdoh-server: a DoQ answer larger than a UDP reply arrives complete" {
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  run python3 test/dotdoh_query.py doqcount 127.0.0.1 853 big.ftl "$CLIENT" 16 6
  assert_output "OK"
}

# Prints the status of the newest query for the name $1 from the client $2
newest_status() {
  local out
  out=$(curl -s "${FTL_URL}/api/queries?domain=${1}&client_ip=${2}")
  python3 -c 'import json, sys; q = json.loads(sys.argv[1])["queries"]
print(q[0]["status"] if q else "-")' "$out"
}

@test "dotdoh-server: a DoT query is answered from the cache of dnsmasq's main process" {
  # A forked dnsmasq child answers from the cache it inherited. The name is
  # cached only after the handoff was used, and the slow.ftl upstream does not
  # answer over TCP, so only a UDP handoff gets this answer
  local ca name="fresh-dot.slow.ftl"
  ca="$(pwd)/test/test_ca.crt"
  start_dropping_upstream
  run python3 test/dotdoh_query.py dot 127.0.0.1 853 "$DOMAIN" "$CLIENT" "$ca" "$EXPECT_IP"
  assert_output "OK"
  run dig +short @127.0.0.1 "$name"
  assert_output "$EXPECT_IP"
  run python3 test/dotdoh_query.py dot 127.0.0.1 853 "$name" "$CLIENT" "$ca" "$EXPECT_IP"
  assert_output "OK"
  run newest_status "$name" "$CLIENT"
  assert_output "CACHE"
}

@test "dotdoh-server: a DoQ query is answered from the cache of dnsmasq's main process" {
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  local name="fresh-doq.slow.ftl"
  start_dropping_upstream
  run python3 test/dotdoh_query.py doq 127.0.0.1 853 "$DOMAIN" "$CLIENT" "$EXPECT_IP"
  assert_output "OK"
  run dig +short @127.0.0.1 "$name"
  assert_output "$EXPECT_IP"
  run python3 test/dotdoh_query.py doq 127.0.0.1 853 "$name" "$CLIENT" "$EXPECT_IP"
  assert_output "OK"
  run newest_status "$name" "$CLIENT"
  assert_output "CACHE"
}

@test "dotdoh-server: a DoT query whose upstream query is lost is answered once" {
  local ca name="drop-dot.slow.ftl"
  ca="$(pwd)/test/test_ca.crt"
  start_dropping_upstream
  run python3 test/dotdoh_query.py dot 127.0.0.1 853 "$name" "$CLIENT" "$ca" "$EXPECT_IP"
  assert_output "OK"
  run queries_and_reply "$name"
  assert_output "1 IP"
}

@test "dotdoh-server: a DoQ query whose upstream query is lost is answered once" {
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  local name="drop-doq.slow.ftl"
  start_dropping_upstream
  run python3 test/dotdoh_query.py doq 127.0.0.1 853 "$name" "$CLIENT" "$EXPECT_IP"
  assert_output "OK"
  run queries_and_reply "$name"
  assert_output "1 IP"
}

@test "dotdoh-server: a DoH answer carries a Cache-Control max-age (RFC 8484)" {
  local ca q; ca="$(pwd)/test/test_ca.crt"; q="${BATS_FILE_TMPDIR}/cc_q.bin"
  python3 test/dotdoh_query.py emit "$DOMAIN" "$q"
  run curl -s -D - -o /dev/null --cacert "$ca" --resolve "pi.hole:443:127.0.0.1" \
           --interface "$CLIENT" -H 'content-type: application/dns-message' \
           --data-binary "@$q" "https://pi.hole/dns-query"
  # curl negotiates HTTP/2 with the terminator, which lowercases header names, so
  # match case-insensitively.
  run bash -c 'grep -iqF "cache-control: private, max-age=" <<< "$1"' _ "$output"
  assert_success
}

@test "dotdoh-server: a DoH POST over HTTP/2 resolves and is attributed to the client" {
  # The front terminator serves HTTP/2 (ALPN h2) and reverse-proxies to the DoH
  # handler over the loopback backend, conveying the real client and the HTTPS
  # marking via PROXY v2, so DoH works over h2 with no DoH-specific h2 code.
  local ca q a ver i out
  ca="$(pwd)/test/test_ca.crt"
  q="${BATS_FILE_TMPDIR}/h2_q.bin"
  a="${BATS_FILE_TMPDIR}/h2_a.bin"
  python3 test/dotdoh_query.py emit "$DOMAIN" "$q"
  ver=$(curl -s --http2 --cacert "$ca" --resolve "pi.hole:443:127.0.0.1" \
             --interface "$CLIENT" -H 'content-type: application/dns-message' \
             --data-binary "@$q" -o "$a" -w '%{http_version}' \
             "https://pi.hole/dns-query")
  # Confirm it really was HTTP/2, not a silent fallback to 1.1.
  [[ "$ver" == "2" ]] || { echo "http_version=$ver, expected 2"; false; }
  run python3 test/dotdoh_query.py check "$a" "$EXPECT_IP"
  assert_output "OK"
  # The real client (not the loopback backend) must be recorded, proving the
  # terminator forwarded the client address over h2.
  for i in $(seq 1 10); do
    out=$(curl -s "${FTL_URL}/api/queries?client_ip=${CLIENT}")
    grep -qF "$DOMAIN" <<< "$out" && break
    sleep 0.3
  done
  run bash -c 'grep -F "$1" <<< "$2"' _ "$DOMAIN" "$out"
  assert_success
}

@test "dotdoh-server: a DoH POST over HTTP/3 resolves (RFC 8484 over h3)" {
  # The front terminator serves HTTP/3 (ALPN h3, OpenSSL QUIC) ahead of CivetWeb, so
  # DoH works over h3 with no DoH-specific code. curl in CI is built without HTTP/3,
  # so an aioquic client drives the QUIC listener directly; skip if aioquic is absent.
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  run python3 test/dotdoh_query.py doh3 127.0.0.1 443 "$DOMAIN" "$EXPECT_IP"
  assert_output "OK"
}

@test "dotdoh-server: HTTP/3 accepts a PRIORITY_UPDATE ahead of its request" {
  # More requests than the 100 streams a client may open at first
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  run python3 test/dotdoh_query.py doh3 127.0.0.1 443 "$DOMAIN" "$EXPECT_IP" 120
  assert_output "OK"
}

@test "dotdoh-server: HTTP/3 completes a handshake whose ClientHello spans two Initial packets" {
  # An X25519MLKEM768 key share does not fit into one Initial packet, so the
  # ClientHello spans two
  openssl s_client -help 2>&1 | grep -q -- '-quic' || skip "openssl CLI without QUIC"
  run bash -c 'timeout 10 openssl s_client -quic -alpn h3 -connect 127.0.0.1:443 -servername pi.hole -groups X25519MLKEM768 </dev/null 2>&1'
  assert_output --partial "Protocol: QUICv1"
  assert_output --partial "ALPN protocol: h3"
}

@test "dotdoh-server: the DoT listener presents the expected certificate" {
  # The DoH curl cases validate the full chain against the test CA; over DoT the
  # keyUsage-less test CA is rejected by OpenSSL >= 4.0, so we assert the listener
  # presents exactly the pi.hole leaf certificate instead of the wrong/self-signed one.
  local crt; crt="$(pwd)/test/test.crt"
  run python3 test/dotdoh_query.py dotcert 127.0.0.1 853 "$CLIENT" "$crt"
  assert_output "OK"
}

@test "dotdoh-server: the inbound DoQ listener came up on UDP port 853" {
  run bash -c 'grep -F "dotdoh: DoQ server listening on UDP port 853" /var/log/pihole/FTL.log'
  assert_success
}

@test "dotdoh-server: a DoQ query resolves and returns the expected answer" {
  # curl cannot speak DoQ (it is not HTTP), so an aioquic client drives FTL's QUIC
  # listener directly; skip cleanly where aioquic is not installed.
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  run python3 test/dotdoh_query.py doq 127.0.0.1 853 "$DOMAIN" "$CLIENT" "$EXPECT_IP"
  assert_output "OK"
}

@test "dotdoh-server: a DoQ query is attributed to the real downstream client" {
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  # 127.0.0.4 is used by no other test, so a.ftl showing up under it can only
  # have come from this DoQ query. If the private EDNS client option survived the
  # loopback handoff, the API lists it there - not under 127.0.0.1, which is what
  # a naive "attribute to the handoff source" would record.
  local src="127.0.0.4" i out
  run python3 test/dotdoh_query.py doq 127.0.0.1 853 "$DOMAIN" "$src" "$EXPECT_IP"
  assert_output "OK"
  for i in $(seq 1 10); do
    out=$(curl -s "${FTL_URL}/api/queries?client_ip=${src}")
    grep -qF "$DOMAIN" <<< "$out" && break
    sleep 0.3
  done
  run bash -c 'grep -F "$1" <<< "$2"' _ "$DOMAIN" "$out"
  assert_success
}

@test "dotdoh-server: several DoQ queries multiplex over one QUIC connection" {
  # RFC 9250 Sec. 4.2: each query gets its own bidirectional stream on the same
  # connection, so this exercises concurrent per-stream resolves in the reactor.
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  run python3 test/dotdoh_query.py doqmulti 127.0.0.1 853 "$DOMAIN" "$CLIENT" "$EXPECT_IP" 5
  assert_output "OK"
}

@test "dotdoh-server: a burst of 30 DoQ queries on one connection is answered in full" {
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  # More than the 16 streams one client may hold at once: the others wait
  # for a free slot instead of being reset
  run python3 test/dotdoh_query.py doqmulti 127.0.0.1 853 "$DOMAIN" "$CLIENT" "$EXPECT_IP" 30
  assert_output "OK"
}

@test "dotdoh-server: a burst of 100 DoQ queries on one connection is answered in full" {
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  # As many as OpenSSL lets a client open on one connection: 16 take a stream
  # slot and the other 84 wait for one, none is reset
  run python3 test/dotdoh_query.py doqmulti 127.0.0.1 853 "$DOMAIN" "$CLIENT" "$EXPECT_IP" 100
  assert_output "OK"
}

@test "dotdoh-server: a DoQ client holding many streams leaves slots for another one" {
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  # 127.0.0.7 opens 32 streams that never deliver their query, as many as the
  # listener has slots (DOQ_MAX_STREAMS). It gets 16 of them
  # (DOQ_MAX_STREAMS_PER_SOURCE), so the query from $CLIENT is answered, and
  # those 16 are reset together with DOQ_INTERNAL_ERROR after the read deadline
  # (DOQ_READ_TIMEOUT_S). Update the numbers here when these constants change.
  run python3 test/dotdoh_query.py doqhold 127.0.0.1 853 "$DOMAIN" "$CLIENT" "$EXPECT_IP" 127.0.0.7
  assert_output "other client answered True, 16 held streams reset with codes [1]"
}

@test "dotdoh-server: DoQ resets the queries beyond those that may wait for a slot" {
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  # 127.0.0.10 holds its 16 stream slots (DOQ_MAX_STREAMS_PER_SOURCE) with
  # streams that never deliver their query and then asks 120 queries, 60 on the
  # same connection and 60 on a second one. 100 of them wait
  # (DOQ_MAX_WAITING_PER_SOURCE, counted over both connections) and are
  # answered once the held streams reach their read deadline, the other 20 are
  # reset at once with DOQ_EXCESSIVE_LOAD (0x4). Update the numbers here when
  # these constants change.
  run python3 test/dotdoh_query.py doqwaiting 127.0.0.1 853 "$DOMAIN" 127.0.0.10 "$EXPECT_IP" 120
  assert_output "answered 100, 20 reset at once with codes [4]"
}

@test "dotdoh-server: DoQ resets the queries beyond the waiting slots of the listener" {
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  # 127.0.0.13 and 127.0.0.14 hold all 32 stream slots (DOQ_MAX_STREAMS) with
  # streams that never deliver their query. Then 127.0.0.15 to 127.0.0.19 ask
  # 100 queries each, one address after the other: the first four fill the 400
  # waiting slots (DOQ_MAX_WAITING), and the queries of the fifth are reset at
  # once. Update the numbers here when these constants change.
  run python3 test/dotdoh_query.py doqwaitingall 127.0.0.1 853 "$DOMAIN" \
    127.0.0.13,127.0.0.14 127.0.0.15,127.0.0.16,127.0.0.17,127.0.0.18,127.0.0.19 100
  assert_output "reset at once per address [0, 0, 0, 0, 100]"
}

@test "dotdoh-server: DoQ closes a connection that keeps replacing its reset streams" {
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  # 127.0.0.12 opens 100 one-byte streams on one connection, so 16 take its
  # stream slots and 84 wait. It keeps 100 more open on a second connection: 16
  # of those wait as well (DOQ_MAX_WAITING_PER_SOURCE) and the rest are reset,
  # and every reset lets it open another. The resets count against
  # DOQ_MAX_CONN_STREAMS (1000), and once the next round would exceed it the
  # second connection is closed with DOQ_EXCESSIVE_LOAD (0x4), or with
  # DOQ_NO_ERROR (0x0) if a round used up the budget exactly and the connection
  # retired. On a slow runner held streams reach their read deadline first and
  # their slots take more streams, which leaves fewer resets in the budget.
  # Update the numbers here when these constants change.
  run python3 test/dotdoh_query.py doqcycle 127.0.0.1 853 127.0.0.12
  assert_output --regexp '^closed (0|4) after (8[5-9][0-9]|9[0-9][0-9]|1000) resets$'
}

@test "dotdoh-server: the DoQ listener rejects a client not offering the doq ALPN" {
  # QUIC mandates ALPN and RFC 9250 defines exactly one token for DoQ, so a client
  # offering "h3" instead must not be served.
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  run python3 test/dotdoh_query.py doqalpn 127.0.0.1 853 h3 "$CLIENT"
  assert_output "OK"
}

@test "dotdoh-server: the DoQ listener survives a malformed (non-DNS) query" {
  # Send garbage framed as a DoQ message, then confirm the listener still serves a
  # normal query - i.e. bad input did not crash or wedge the reactor.
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  run python3 test/dotdoh_query.py doqgarbage 127.0.0.1 853 "$CLIENT"
  assert_output "OK"
  run python3 test/dotdoh_query.py doq 127.0.0.1 853 "$DOMAIN" "$CLIENT" "$EXPECT_IP"
  assert_output "OK"
}

@test "dotdoh-server: DoQ closes the connection on a non-zero Message ID, a runt query or QR set" {
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  # RFC 9250 Sec. 4.3.3: DOQ_PROTOCOL_ERROR (0x2)
  run python3 test/dotdoh_query.py doqerror 127.0.0.1 853 msgid "$CLIENT" close:2
  assert_output "OK"
  run python3 test/dotdoh_query.py doqerror 127.0.0.1 853 short "$CLIENT" close:2
  assert_output "OK"
  run python3 test/dotdoh_query.py doqerror 127.0.0.1 853 qr "$CLIENT" close:2
  assert_output "OK"
}

@test "dotdoh-server: DoQ delivers the connection close on a connection that just answered queries" {
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  # The close waits for the client to acknowledge the last answer, which was
  # lost once, and then has to be sent rather than freed with the connection
  run python3 test/dotdoh_query.py doqbusyerror 127.0.0.1 853 "$DOMAIN" "$CLIENT" 10
  assert_output "closed 2"
}

@test "dotdoh-server: a DoQ connection keeps serving a pipelining client past 64 queries" {
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  # 70 queries with up to 8 in flight on one connection: all answered, none
  # reset and the connection stays open
  run python3 test/dotdoh_query.py doqpipeline 127.0.0.1 853 "$DOMAIN" "$CLIENT" "$EXPECT_IP" 70 8
  assert_output "answered 70 reset 0 closed None"
}

@test "dotdoh-server: a DoQ connection past its stream budget is closed once it is quiet" {
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  # 1000 queries with up to 8 in flight on one connection, as many as its
  # stream budget (DOQ_MAX_CONN_STREAMS): all are answered, and once nothing is
  # in flight and no stream was taken for DOQ_QUIET_MS the connection is closed
  # with DOQ_NO_ERROR (0x0), within 1 s of the last answer. Update the numbers
  # here when the constant changes.
  run python3 test/dotdoh_query.py doqpipeline 127.0.0.1 853 "$DOMAIN" "$CLIENT" "$EXPECT_IP" 1000 8
  assert_output "answered 1000 reset 0 closed 0"
}

@test "dotdoh-server: a burst across the stream budget of a DoQ connection is answered in full" {
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  # 980 queries and then 100 at once on one connection, and 990 and then 27:
  # the connection is not closed before it is quiet, so every query of the
  # bursts across the 1000th stream (DOQ_MAX_CONN_STREAMS) is answered
  run python3 test/dotdoh_query.py doqbudgetburst 127.0.0.1 853 "$DOMAIN" 127.0.0.38 "$EXPECT_IP" 980 100
  assert_output "answered 100 of 100, reset 0"
  run python3 test/dotdoh_query.py doqbudgetburst 127.0.0.1 853 "$DOMAIN" 127.0.0.38 "$EXPECT_IP" 990 27
  assert_output "answered 27 of 27, reset 0"
}

@test "dotdoh-server: a DoQ connection that is never quiet retires after 1100 streams" {
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  # 1200 queries with up to 8 in flight on one connection, never quiet: the
  # first 1100 (DOQ_MAX_CONN_STREAMS + DOQ_PEER_MAX_STREAMS) are answered, then
  # the up to 8 queued when those are done, and then the connection is closed
  # with DOQ_NO_ERROR (0x0). Update the numbers here when the constants change.
  run python3 test/dotdoh_query.py doqpipeline 127.0.0.1 853 "$DOMAIN" "$CLIENT" "$EXPECT_IP" 1200 8
  assert_output --regexp '^answered 110[0-8] reset 0 closed 0$'
}

@test "dotdoh-server: a retiring DoQ connection answers the queries queued meanwhile" {
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  # 127.0.0.36 asks 1084 queries on one connection, opens 15 streams that never
  # deliver their query and asks one more query, the 1100th stream taken
  # (DOQ_MAX_CONN_STREAMS + DOQ_PEER_MAX_STREAMS), so the connection retires.
  # 8 more queries wait while the 15 streams hold their slots until their read
  # deadline (DOQ_READ_TIMEOUT_S) and are answered after that, before the
  # connection is closed with DOQ_NO_ERROR (0x0). None is answered at once,
  # which a connection that retired one stream too late would do. Update the
  # numbers here when these constants change.
  run python3 test/dotdoh_query.py doqdrain 127.0.0.1 853 "$DOMAIN" 127.0.0.36 "$EXPECT_IP" 1100
  assert_output "last answered True, 8 queued: 0 answered at once, 8 before the close, closed 0"
}

@test "dotdoh-server: a retiring DoQ connection answers the queries queued when it retired" {
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  # 127.0.0.39 asks 1084 queries on one connection and opens 15 streams that
  # never deliver their query, which leaves one stream slot of its address
  # free. Then it asks 30 queries in one datagram: the first is the 1100th
  # stream taken, so the connection retires, and the other 29 were queued
  # before that. They wait for the held streams to reach their read deadline
  # and are answered before the connection is closed with DOQ_NO_ERROR (0x0).
  # Update the numbers here when these constants change.
  run python3 test/dotdoh_query.py doqretirequeued 127.0.0.1 853 "$DOMAIN" 127.0.0.39 "$EXPECT_IP" 1100 30
  assert_output "answered 30 of 30, closed 0"
}

@test "dotdoh-server: a retiring DoQ connection is closed once more queries queue than it takes" {
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  # 127.0.0.37 asks 1084 queries on one connection and opens 16 streams that
  # never deliver their query, the 1100th stream taken, so the connection
  # retires while the 16 hold every slot of its address until their read
  # deadline (DOQ_READ_TIMEOUT_S). Then it asks 17 queries at once, one more
  # than may queue after a retirement (DOQ_MAX_STREAMS_PER_SOURCE), and the
  # connection is closed with DOQ_NO_ERROR (0x0) right away, long before that
  # deadline. Update the numbers here when these constants change.
  run python3 test/dotdoh_query.py doqretireflood 127.0.0.1 853 "$DOMAIN" 127.0.0.37 1100 17
  assert_output "closed 0"
}

@test "dotdoh-server: DoQ resets the stream of a query it cannot attribute" {
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  # RFC 9250 Sec. 4.3.2: DOQ_INTERNAL_ERROR (0x1), not DOQ_NO_ERROR
  run python3 test/dotdoh_query.py doqerror 127.0.0.1 853 unattributable "$CLIENT" reset:1
  assert_output "OK"
}

@test "dotdoh-server: DoQ closes a connection beyond the per-source connection cap" {
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  # 127.0.0.11 opens 16 connections (DOQ_MAX_CONNS_PER_IP), which all stay
  # open, and a 17th, which is refused with DOQ_EXCESSIVE_LOAD (0x4). The
  # refused connection is kept until its handshake is complete, so the close
  # goes out in a 1-RTT packet that carries the DoQ code; an Initial-level close
  # would arrive as APPLICATION_ERROR (0xc) or not be readable at all.
  run python3 test/dotdoh_query.py doqrefused 127.0.0.1 853 127.0.0.11 16
  assert_output "kept 16 open, closed 4"
}

@test "dotdoh-server: DoQ closes a connection beyond the listener's connection cap" {
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  # 127.0.0.25 to 127.0.0.28 open 16 connections each, all 64 of the listener
  # (DOQ_MAX_CONNS), which all stay open, and 127.0.0.29 opens one more, which
  # is refused with DOQ_EXCESSIVE_LOAD (0x4). Update the numbers here when
  # these constants change.
  run python3 test/dotdoh_query.py doqrefused 127.0.0.1 853 \
    127.0.0.25,127.0.0.26,127.0.0.27,127.0.0.28 16 127.0.0.29
  assert_output "kept 64 open, closed 4"
}

@test "dotdoh-server: a DoQ query over IPv6 resolves" {
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  ipv6_loopback_available || skip "IPv6 loopback not available in this environment"
  # A name of its own, not $DOMAIN: the DoT-over-IPv6 test below proves attribution
  # by finding a.ftl under ::1, and querying a.ftl from ::1 here would satisfy that
  # assertion on this test's evidence instead of its own.
  run python3 test/dotdoh_query.py doq ::1 853 allowed.ftl ::1 192.168.1.4
  assert_output "OK"
}

@test "dotdoh-server: a DoT query resolves and returns the expected answer" {
  local ca
  ca="$(pwd)/test/test_ca.crt"
  run python3 test/dotdoh_query.py dot 127.0.0.1 853 "$DOMAIN" "$CLIENT" "$ca" "$EXPECT_IP"
  assert_output "OK"
}

@test "dotdoh-server: a DoT query over IPv6 resolves and is attributed to the v6 client" {
  ipv6_loopback_available || skip "IPv6 loopback not available in this environment"
  local ca out i
  ca="$(pwd)/test/test_ca.crt"
  # Dial the DoT listener over IPv6 (::1). ::1 is the only IPv6 loopback address,
  # so it is both the client source and the target here.
  run python3 test/dotdoh_query.py dot ::1 853 "$DOMAIN" ::1 "$ca" "$EXPECT_IP"
  assert_output "OK"
  # Attribution must record the v6 client (::1). A failed private-EDNS handoff
  # would instead record 127.0.0.1 - the IPv4 loopback source of the internal
  # DNS connection - so seeing a.ftl under ::1 proves the v6 client survived.
  for i in $(seq 1 10); do
    out=$(curl -s "${FTL_URL}/api/queries?client_ip=::1")
    if grep -qF "$DOMAIN" <<< "$out"; then
      break
    fi
    sleep 0.3
  done
  run bash -c 'grep -F "$1" <<< "$2"' _ "$DOMAIN" "$out"
  assert_success
}

@test "dotdoh-server: DoH over plaintext HTTP is refused (426)" {
  # DoH is DNS-over-HTTPS; serving it on the cleartext port would leak the
  # client's "encrypted" queries. The handler rejects a non-TLS request.
  local q; q="${BATS_FILE_TMPDIR}/err_q.bin"
  python3 test/dotdoh_query.py emit "$DOMAIN" "$q"
  run curl -s -o /dev/null -w '%{http_code}' --interface "$CLIENT" \
           -H 'content-type: application/dns-message' --data-binary "@$q" \
           "http://127.0.0.1/dns-query"
  assert_output "426"
}

@test "dotdoh-server: the 426 names the required protocol" {
  run bash -c 'curl -s -D - -o /dev/null "http://127.0.0.1/dns-query" | tr -d "\r"'
  assert_line "Upgrade: TLS/1.3, HTTP/1.1"
  assert_line "Connection: Upgrade"
}

@test "dotdoh-server: every configured TLS port is served" {
  # test/pihole.toml adds 9443s next to the default 443
  run curl -sk -o /dev/null -w '%{http_code}' "https://127.0.0.1:9443/api/info/login"
  assert_output "200"
  # A bare entry is IPv4 only
  if ipv6_loopback_available; then
    run curl -sk -o /dev/null -w '%{http_code}' "https://[::1]:9443/api/info/login"
    assert_output "000"
  fi
}

@test "dotdoh-server: HTTP/3 is served on every configured TLS port" {
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  run python3 test/dotdoh_query.py doh3 127.0.0.1 9443 "$DOMAIN" "$EXPECT_IP"
  assert_output "OK"
}

@test "dotdoh-server: Alt-Svc names every HTTP/3 port in webserver.port order" {
  # 192.0.2.1:9444s could not bind, so it has no QUIC listener to advertise
  run bash -c 'curl -sk --http2 -D - -o /dev/null "https://127.0.0.1:9443/api/info/login" | grep -i "^alt-svc:" | tr -d "\r"'
  assert_output 'alt-svc: h3=":443"; ma=86400, h3=":9443"; ma=86400'
  # 9443s is IPv4 only, so an IPv6 client is not pointed there
  if ipv6_loopback_available; then
    run bash -c 'curl -sk --http2 -D - -o /dev/null "https://[::1]:443/api/info/login" | grep -i "^alt-svc:" | tr -d "\r"'
    assert_output 'alt-svc: h3=":443"; ma=86400'
  fi
}

@test "dotdoh-server: a TLS port that cannot be bound is reported as such" {
  # 192.0.2.1 (TEST-NET-1) is not assigned locally, so 192.0.2.1:9444s cannot bind
  run grep -F "192.0.2.1:9444 (HTTPS, terminator, NOT bound)" /var/log/pihole/FTL.log
  assert_success
  run grep -F "TLS terminator listening on 192.0.2.1#9444" /var/log/pihole/FTL.log
  assert_failure
}

@test "dotdoh-server: a malformed TLS entry is rejected, not read as a port" {
  # test/pihole.toml lists "44s3" and "443xs", which CivetWeb would refuse
  run grep -F "Ignoring malformed TLS entry '44s3' in webserver.port" /var/log/pihole/FTL.log
  assert_success
  run grep -F "Ignoring malformed TLS entry '443xs' in webserver.port" /var/log/pihole/FTL.log
  assert_success
  run grep -E "TLS terminator listening on [^ ]+#44," /var/log/pihole/FTL.log
  assert_failure
}

@test "dotdoh-server: DoH behind a trusted reverse proxy is served" {
  # test/pihole.toml trusts 127.0.0.4, so its PROXY v2 header announcing client
  # 127.0.0.3 and TLS is believed, and the plaintext request is served and
  # attributed to that client
  local proxy_client="127.0.0.3" out i
  run python3 test/dotdoh_query.py dohproxy 127.0.0.1 80 "$DOMAIN" "$proxy_client" \
          127.0.0.4 "$EXPECT_IP"
  assert_output "OK"
  for i in $(seq 1 10); do
    out=$(curl -s "${FTL_URL}/api/queries?client_ip=${proxy_client}")
    grep -qF "$DOMAIN" <<< "$out" && break
    sleep 0.3
  done
  run bash -c 'grep -F "$1" <<< "$2"' _ "$DOMAIN" "$out"
  assert_success
}

@test "dotdoh-server: pi.hole AAAA behind a reverse proxy for a v4 client returns NODATA, not loopback" {
  run python3 test/dotdoh_query.py dohproxynodata 127.0.0.1 80 pi.hole 127.0.0.3 127.0.0.4
  assert_output "OK"
}

@test "dotdoh-server: DoH behind a proxy sending more TLVs than the address block is served" {
  # HAProxy and Envoy may add authority, SSL and unique-id TLVs, here 300 bytes
  run python3 test/dotdoh_query.py dohproxypad 127.0.0.1 80 "$DOMAIN" 127.0.0.3 \
          127.0.0.4 "$EXPECT_IP" 300
  assert_output "OK"
}

@test "dotdoh-server: a PROXY header dripped byte by byte is given up on" {
  # 0.2 s per byte after the fixed 16 bytes never trips a per-read timeout, but
  # the remaining 20 bytes take longer than the 3 s allowed for the whole header
  run python3 test/dotdoh_query.py dohproxydrip 127.0.0.1 80 "$DOMAIN" 127.0.0.3 \
          127.0.0.4 "$EXPECT_IP" 0.2
  refute_output "OK"
}

@test "dotdoh-server: DoH GET behind a reverse proxy is not shared-cacheable" {
  # The answer depends on the client the proxy announced, so it must be private
  run python3 test/dotdoh_query.py dohproxyget 127.0.0.1 80 "$DOMAIN" 127.0.0.3 \
          127.0.0.4 "$EXPECT_IP"
  assert_line --index 0 "OK"
  assert_line --index 1 --regexp '^cache-control: private, max-age=[0-9]+$'
}

@test "dotdoh-server: DoH behind a reverse proxy rejects a non-POST/GET method (405)" {
  local m
  for m in PUT DELETE HEAD OPTIONS; do
    run python3 test/dotdoh_query.py dohproxymethod 127.0.0.1 80 "$m" "$DOMAIN" 127.0.0.3 \
            127.0.0.4
    assert_output "HTTP 405 allow=GET, POST body=0"
  done
}

@test "dotdoh-server: a refused DoH client gets a plain-text error, not an error page" {
  # 203.0.113.7 is not local, so dns.listeningMode = LOCAL refuses it with 403.
  # Stand in for the dashboard's error page, CI does not install the dashboard
  local pages="/var/www/html/admin" created=""
  [[ -d "$pages" ]] || { mkdir -p "$pages"; created=1; }
  echo "dashboard error page" > "$pages/error403.html"
  run python3 test/dotdoh_query.py dohproxyerror 127.0.0.1 80 "$DOMAIN" 203.0.113.7 \
          127.0.0.4
  rm -f "$pages/error403.html"
  [[ -z "$created" ]] || rmdir "$pages"
  assert_output "HTTP 403 type=text/plain; charset=utf-8 body=Error 403: Forbidden"
}

@test "dotdoh-server: DoH behind a trusted proxy is refused (426) if the client did not use TLS" {
  run python3 test/dotdoh_query.py dohproxyplain 127.0.0.1 80 "$DOMAIN" 127.0.0.3 \
          127.0.0.4 "$EXPECT_IP"
  assert_output "HTTP 426"
}

@test "dotdoh-server: a PROXY v2 header from an untrusted peer is ignored (426)" {
  # $CLIENT is not in webserver.trustedProxies, so its request stays plaintext
  run python3 test/dotdoh_query.py dohproxy 127.0.0.1 80 "$DOMAIN" 127.0.0.3 \
          "$CLIENT" "$EXPECT_IP"
  assert_output "HTTP 426"
}

@test "dotdoh-server: an invalid webserver.trustedProxies entry is rejected when set" {
  run ./pihole-FTL --config webserver.trustedProxies '["10.0.0.0/33"]'
  assert_line --index 0 'Invalid value: webserver.trustedProxies[0]: not a valid IPv4 CIDR ("33")'
  assert_failure 3
}

@test "dotdoh-server: a webserver.trustedProxies prefix with trailing characters is rejected when set" {
  run ./pihole-FTL --config webserver.trustedProxies '["127.0.0.1/24x"]'
  assert_line --index 0 'Invalid value: webserver.trustedProxies[0]: not a valid IPv4 CIDR ("24x")'
  assert_failure 3
}

# test/pihole.toml trusts 127.0.0.4 in webserver.trustedProxies
doh_via_trusted_proxy() {
  local q; q="${BATS_FILE_TMPDIR}/tp_q.bin"
  python3 test/dotdoh_query.py emit "$DOMAIN" "$q"
  curl -s -o /dev/null -w '%{http_code}' -H 'content-type: application/dns-message' \
       --data-binary "@$q" "$@" "http://127.0.0.1/dns-query"
}

@test "dotdoh-server: DoH from a trusted proxy is served and attributed to the forwarded client" {
  local out i
  run doh_via_trusted_proxy --interface 127.0.0.4 -H 'X-Forwarded-Proto: https' \
          -H 'X-Forwarded-For: 127.0.0.9, 127.0.0.5'
  assert_output "200"
  # The rightmost untrusted hop counts, 127.0.0.9 may have been forged
  for i in $(seq 1 10); do
    out=$(curl -s "${FTL_URL}/api/queries?client_ip=127.0.0.5")
    grep -qF "$DOMAIN" <<< "$out" && break
    sleep 0.3
  done
  run bash -c 'grep -F "$1" <<< "$2"' _ "$DOMAIN" "$out"
  assert_success
  run bash -c 'curl -s "$1/api/queries?client_ip=127.0.0.9" | grep -F "$2"' _ "$FTL_URL" "$DOMAIN"
  assert_failure
}

@test "dotdoh-server: DoH from a trusted proxy without X-Forwarded-Proto https is refused (426)" {
  run doh_via_trusted_proxy --interface 127.0.0.4 -H 'X-Forwarded-For: 127.0.0.5'
  assert_output "426"
  run doh_via_trusted_proxy --interface 127.0.0.4 -H 'X-Forwarded-Proto: http' \
          -H 'X-Forwarded-For: 127.0.0.5'
  assert_output "426"
}

@test "dotdoh-server: X-Forwarded-Proto lines from a trusted proxy form one list, the last entry counts" {
  run doh_via_trusted_proxy --interface 127.0.0.4 -H 'X-Forwarded-Proto: https' \
          -H 'X-Forwarded-Proto: http' -H 'X-Forwarded-For: 127.0.0.5'
  assert_output "426"
  run doh_via_trusted_proxy --interface 127.0.0.4 -H 'X-Forwarded-Proto: http' \
          -H 'X-Forwarded-Proto: https' -H 'X-Forwarded-For: 127.0.0.5'
  assert_output "200"
}

@test "dotdoh-server: forwarding headers from an untrusted peer are ignored (426)" {
  run doh_via_trusted_proxy --interface "$CLIENT" -H 'X-Forwarded-Proto: https' \
          -H 'X-Forwarded-For: 127.0.0.5'
  assert_output "426"
}

@test "dotdoh-server: a malformed X-Forwarded-For from a trusted proxy is rejected (400)" {
  run doh_via_trusted_proxy --interface 127.0.0.4 -H 'X-Forwarded-Proto: https' \
          -H 'X-Forwarded-For: not-an-address'
  assert_output "400"
}

@test "dotdoh-server: an IPv4-mapped webserver.trustedProxies entry trusts that IPv4 proxy with either header" {
  # test/pihole.toml lists 127.0.0.13 as ::ffff:127.0.0.13 and 127.0.0.14 as ::ffff:7f00:e
  local src
  for src in 127.0.0.13 127.0.0.14; do
    run python3 test/dotdoh_query.py dohproxy 127.0.0.1 80 "$DOMAIN" 127.0.0.3 "$src" "$EXPECT_IP"
    assert_output "OK"
    run doh_via_trusted_proxy --interface "$src" -H 'X-Forwarded-Proto: https' \
            -H 'X-Forwarded-For: 127.0.0.5'
    assert_output "200"
  done
}

@test "dotdoh-server: IPv4-mapped X-Forwarded-For hops of trusted proxies are skipped" {
  local out i
  run doh_via_trusted_proxy --interface 127.0.0.4 -H 'X-Forwarded-Proto: https' \
          -H 'X-Forwarded-For: 127.0.0.12, ::ffff:7f00:4, ::ffff:127.0.0.13'
  assert_output "200"
  for i in $(seq 1 10); do
    out=$(curl -s "${FTL_URL}/api/queries?client_ip=127.0.0.12")
    grep -qF "$DOMAIN" <<< "$out" && break
    sleep 0.3
  done
  run bash -c 'grep -F "$1" <<< "$2"' _ "$DOMAIN" "$out"
  assert_success
}

@test "dotdoh-server: a plaintext DoH request gets 404 while dns.doh is disabled without a restart" {
  # The same as once the restart leaves /dns-query without a handler
  local malformed plain
  curl -s -o /dev/null -X PATCH "${FTL_URL}/api/config?restart=false" -d '{"config":{"dns":{"doh":false}}}'
  malformed=$(doh_via_trusted_proxy --interface 127.0.0.4 -H 'X-Forwarded-Proto: https' \
                  -H 'X-Forwarded-For: not-an-address')
  plain=$(doh_via_trusted_proxy --interface "$CLIENT")
  curl -s -o /dev/null -X PATCH "${FTL_URL}/api/config?restart=false" -d '{"config":{"dns":{"doh":true}}}'
  [[ "$malformed" == "404" ]]
  [[ "$plain" == "404" ]]
}

@test "dotdoh-server: DoH rejects a non-POST/GET method (405)" {
  local ca; ca="$(pwd)/test/test_ca.crt"
  run curl -s -o /dev/null -w '%{http_code}' --cacert "$ca" \
           --resolve "pi.hole:443:127.0.0.1" --interface "$CLIENT" \
           -X PUT "https://pi.hole/dns-query"
  assert_output "405"
}

@test "dotdoh-server: DoH POST rejects a wrong Content-Type (415)" {
  local ca q; ca="$(pwd)/test/test_ca.crt"; q="${BATS_FILE_TMPDIR}/err_q.bin"
  python3 test/dotdoh_query.py emit "$DOMAIN" "$q"
  run curl -s -o /dev/null -w '%{http_code}' --cacert "$ca" \
           --resolve "pi.hole:443:127.0.0.1" --interface "$CLIENT" \
           -H 'content-type: text/plain' --data-binary "@$q" \
           "https://pi.hole/dns-query"
  assert_output "415"
}

@test "dotdoh-server: DoH POST rejects a Content-Type that only starts right (415)" {
  local ca q v ct; ca="$(pwd)/test/test_ca.crt"; q="${BATS_FILE_TMPDIR}/err_q.bin"
  python3 test/dotdoh_query.py emit "$DOMAIN" "$q"
  for v in --http1.1 --http2; do
    for ct in 'application/dns-messagefoobar' 'application/dns-message junk'; do
      run curl -s -o /dev/null -w '%{http_code}' "$v" --cacert "$ca" \
               --resolve "pi.hole:443:127.0.0.1" --interface "$CLIENT" \
               -H "content-type: $ct" --data-binary "@$q" \
               "https://pi.hole/dns-query"
      assert_output "415"
    done
  done
}

@test "dotdoh-server: DoH POST with two Content-Type lines is rejected (400)" {
  local ca q v; ca="$(pwd)/test/test_ca.crt"; q="${BATS_FILE_TMPDIR}/err_q.bin"
  python3 test/dotdoh_query.py emit "$DOMAIN" "$q"
  for v in --http1.1 --http2; do
    run curl -s -o /dev/null -w '%{http_code}' "$v" --cacert "$ca" \
             --resolve "pi.hole:443:127.0.0.1" --interface "$CLIENT" \
             -H 'content-type: application/dns-message' -H 'content-type: text/plain' \
             --data-binary "@$q" "https://pi.hole/dns-query"
    assert_output "400"
  done
}

@test "dotdoh-server: DoH POST over HTTP/1.1 with a body above 65535 octets is refused (413)" {
  local ca big; ca="$(pwd)/test/test_ca.crt"; big="${BATS_FILE_TMPDIR}/big.bin"
  head -c 70000 /dev/zero > "$big"
  run curl -s -o /dev/null -w '%{http_code}' --http1.1 --cacert "$ca" \
           --resolve "pi.hole:443:127.0.0.1" --interface "$CLIENT" \
           -H 'content-type: application/dns-message' --data-binary "@$big" \
           "https://pi.hole/dns-query"
  assert_output "413"
}

@test "dotdoh-server: DoH GET rejects a malformed dns parameter (400)" {
  local ca; ca="$(pwd)/test/test_ca.crt"
  # '.' is not a base64url character, so decoding fails.
  run curl -s -o /dev/null -w '%{http_code}' --cacert "$ca" \
           --resolve "pi.hole:443:127.0.0.1" --interface "$CLIENT" \
           "https://pi.hole/dns-query?dns=...."
  assert_output "400"
}

@test "dotdoh-server: a fresh DoT connection per query keeps being answered" {
  # Regression test for the loopback-socket pool. dnsmasq forks a child per TCP
  # connection, so before the pool a client that opened a DoT connection per
  # query forked one child per query; the child slots ran out after ~45 queries
  # and from then on FTL read queries and never answered them (measured: 83.7%
  # answered, and every unanswered query in the connection-per-query phase).
  # 100 iterations is a bit over twice that threshold, and costs ~5 s - almost
  # all of it the client's TLS handshakes, not FTL.
  local ca i
  ca="$(pwd)/test/test_ca.crt"
  for i in $(seq 1 100); do
    run python3 test/dotdoh_query.py dot 127.0.0.1 853 "$DOMAIN" "$CLIENT" "$ca" "$EXPECT_IP"
    if [ "$output" != "OK" ]; then
      echo "fresh-connection DoT query $i of 100 was not answered: $output" >&2
      false
    fi
  done
}

@test "dotdoh-server: a DoT connection is reused for multiple queries (keep-alive)" {
  # Real DoT clients (RFC 7858) send several queries over one connection.
  local ca
  ca="$(pwd)/test/test_ca.crt"
  run python3 test/dotdoh_query.py dotmulti 127.0.0.1 853 "$DOMAIN" "$CLIENT" "$ca" "$EXPECT_IP" 5
  assert_output "OK"
}

@test "dotdoh-server: a burst of 100 DoT queries on one connection is answered in full" {
  run python3 test/dotdoh_query.py dotpipeline 127.0.0.1 853 "$CLIENT" "$(pwd)/test/test_ca.crt" \
          $(yes "$DOMAIN" | head -n 100)
  assert_output "$(yes 0 | head -n 100 | paste -sd ' ')"
}

@test "dotdoh-server: a DoT query without an answer gets SERVFAIL, the ones behind it are served" {
  # The upstream answers after the 10 s DoT waits for dnsmasq
  local ready i
  ready="${BATS_TEST_TMPDIR}/slow_upstream.ready"
  python3 test/dotdoh_query.py slowdns 5556 30000 "$ready" 60 >/dev/null 2>&1 3>&- &
  for i in $(seq 1 100); do [[ -f "$ready" ]] && break; sleep 0.1; done
  run python3 test/dotdoh_query.py dotpipeline 127.0.0.1 853 "$CLIENT" "$(pwd)/test/test_ca.crt" \
          silent-dot.slow.ftl "$DOMAIN" pi.hole
  kill "$!"
  assert_output "2 0 0"
}

@test "dotdoh-server: the DoT listener survives a malformed (non-DNS) query" {
  # Send garbage framed as a DoT message, then confirm the listener still serves
  # a normal query - i.e. bad input did not crash or wedge the worker/listener.
  local ca
  ca="$(pwd)/test/test_ca.crt"
  run python3 test/dotdoh_query.py dotgarbage 127.0.0.1 853 "$CLIENT" "$ca"
  assert_output "OK"
  run python3 test/dotdoh_query.py dot 127.0.0.1 853 "$DOMAIN" "$CLIENT" "$ca" "$EXPECT_IP"
  assert_output "OK"
}

@test "dotdoh-server: a DoT message with the QR bit set is answered FORMERR" {
  local ca
  ca="$(pwd)/test/test_ca.crt"
  run python3 test/dotdoh_query.py dotqr 127.0.0.1 853 "$DOMAIN" "$CLIENT" "$ca"
  assert_output "RCODE=1"
}

@test "dotdoh-server: DoH POST with an empty body is rejected (400)" {
  local ca
  ca="$(pwd)/test/test_ca.crt"
  run curl -s -o /dev/null -w '%{http_code}' --cacert "$ca" \
           --resolve "pi.hole:443:127.0.0.1" --interface "$CLIENT" \
           -H 'content-type: application/dns-message' --data-binary '' \
           "https://pi.hole/dns-query"
  assert_output "400"
}

@test "dotdoh-server: DoH GET without a dns parameter is rejected (400)" {
  local ca
  ca="$(pwd)/test/test_ca.crt"
  run curl -s -o /dev/null -w '%{http_code}' --cacert "$ca" \
           --resolve "pi.hole:443:127.0.0.1" --interface "$CLIENT" \
           "https://pi.hole/dns-query?foo=bar"
  assert_output "400"
}

@test "dotdoh-server: DoH HEAD is rejected (405)" {
  local ca
  ca="$(pwd)/test/test_ca.crt"
  run curl -s -o /dev/null -w '%{http_code}' --cacert "$ca" \
           --resolve "pi.hole:443:127.0.0.1" --interface "$CLIENT" \
           -I "https://pi.hole/dns-query"
  assert_output "405"
}

@test "dotdoh-server: a DoH message with the QR bit set or no header is rejected at once (400)" {
  # dnsmasq never answers a message with QR set, so it is not handed over and
  # the handler does not wait for an answer that cannot come
  local ca q short http
  ca="$(pwd)/test/test_ca.crt"
  q="${BATS_FILE_TMPDIR}/doh_qr.bin"
  short="${BATS_FILE_TMPDIR}/doh_short.bin"
  python3 test/dotdoh_query.py emitqr "$DOMAIN" "$q"
  head -c 4 "$q" > "$short"
  for http in --http1.1 --http2; do
    run curl -s -o /dev/null -w '%{http_code}' --max-time 3 --cacert "$ca" "$http" \
             --resolve "pi.hole:443:127.0.0.1" --interface "$CLIENT" \
             -H 'content-type: application/dns-message' --data-binary "@$q" \
             "https://pi.hole/dns-query"
    assert_output "400"
    run curl -s -o /dev/null -w '%{http_code}' --max-time 3 --cacert "$ca" "$http" \
             --resolve "pi.hole:443:127.0.0.1" --interface "$CLIENT" \
             -H 'content-type: application/dns-message' --data-binary "@$short" \
             "https://pi.hole/dns-query"
    assert_output "400"
  done
}

@test "dotdoh-server: inbound queries are attributed to the real downstream client" {
  # The DoH and DoT queries above were both sourced from $CLIENT. If the private
  # EDNS client option survives the loopback handoff, the API must list a.ftl for
  # that client. A short retry covers the tiny window before it is queryable.
  local i out
  for i in $(seq 1 10); do
    out=$(curl -s "${FTL_URL}/api/queries?client_ip=${CLIENT}")
    if echo "$out" | grep -q "$DOMAIN"; then
      break
    fi
    sleep 0.3
  done
  # Pass values as positional args so JSON contents cannot break the quoting.
  run bash -c 'grep -F "$1" <<< "$2"' _ "$DOMAIN" "$out"
  assert_success
  run bash -c 'grep -F "$1" <<< "$2"' _ "$CLIENT" "$out"
  assert_success
}

@test "dotdoh-server: a forged client-attribution EDNS option is rejected (HMAC gate)" {
  # A loopback query may carry the Pi-hole-private client option, but FTL trusts it
  # only when its per-run HMAC verifies. Forge it (claim 8.8.8.8, bogus MAC) sent
  # straight to the DNS port from $CLIENT: FTL must reject the forgery and attribute
  # the query to the real source ($CLIENT), never to the spoofed 8.8.8.8. Without
  # the HMAC check the query would instead be logged under 8.8.8.8.
  local d="forged-mac.ftl" i out
  run python3 test/dotdoh_query.py forge 127.0.0.1 53 "$d" "$CLIENT" 8.8.8.8
  assert_output "OK"
  # The real source must be recorded (short retry for the queryable window)...
  for i in $(seq 1 10); do
    out=$(curl -s "${FTL_URL}/api/queries?client_ip=${CLIENT}")
    if echo "$out" | grep -q "$d"; then break; fi
    sleep 0.3
  done
  run bash -c 'grep -F "$1" <<< "$2"' _ "$d" "$out"
  assert_success
  # ...and the spoofed client must NOT be, proving the HMAC gate held.
  out=$(curl -s "${FTL_URL}/api/queries?client_ip=8.8.8.8")
  run bash -c 'grep -F "$1" <<< "$2"' _ "$d" "$out"
  assert_failure
}

# The next two tests verify pi.hole/<hostname> over encrypted DNS answers with the
# address the client actually connected to (conveyed as a MAC-verified private
# EDNS option), not the loopback address of our internal forward. They connect to
# 127.0.0.3 - a DIFFERENT loopback address than the 127.0.0.1 forward - so the
# expected answer (127.0.0.3) can only come from the conveyed destination. Without
# the fix pi.hole would resolve to 127.0.0.1 here and both would fail.

@test "dotdoh-server: pi.hole over DoT resolves to the address the client connected to" {
  local ca; ca="$(pwd)/test/test_ca.crt"
  run python3 test/dotdoh_query.py dot 127.0.0.3 853 pi.hole "$CLIENT" "$ca" 127.0.0.3
  assert_output "OK"
}

@test "dotdoh-server: pi.hole over DoH resolves to the address the client connected to" {
  local ca a; ca="$(pwd)/test/test_ca.crt"; a="${BATS_FILE_TMPDIR}/pihole_doh.bin"
  local q="${BATS_FILE_TMPDIR}/pihole_q.bin"
  python3 test/dotdoh_query.py emit pi.hole "$q"
  # --resolve maps pi.hole:443 to 127.0.0.3, so curl connects there; the terminator
  # conveys 127.0.0.3 as the PROXY v2 destination.
  run curl -s --cacert "$ca" --resolve "pi.hole:443:127.0.0.3" \
           --interface "$CLIENT" -H 'content-type: application/dns-message' \
           --data-binary "@$q" "https://pi.hole/dns-query" --output "$a"
  assert_success
  run python3 test/dotdoh_query.py check "$a" 127.0.0.3
  assert_output "OK"
}

@test "dotdoh-server: pi.hole over DoQ resolves to an address the client can reach" {
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  run python3 test/dotdoh_query.py doq 127.0.0.1 853 pi.hole "$CLIENT" 127.0.0.1
  assert_output "OK"
}

@test "dotdoh-server: pi.hole AAAA over a v4 DoH3 transport returns NODATA, not loopback" {
  # As for DoQ below, the connected address comes from the route to the client
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  run python3 test/dotdoh_query.py doh3nodata 127.0.0.1 443 pi.hole
  assert_output "OK"
}

@test "dotdoh-server: pi.hole AAAA over a v4 DoQ transport returns NODATA, not loopback" {
  # This is what proves the connected-address hint reaches dnsmasq over DoQ.
  # OpenSSL's QUIC API exposes no per-connection local address, so the listener
  # derives the address this client reached it on from the route back to it and
  # conveys it as the private EDNS destination option. With the hint present the
  # family the client did NOT connect over is suppressed (NODATA); without it the
  # AAAA record is filled from the loopback handoff's interface and ::1 leaks to
  # the client. The DoT listener is asserted the same way, further down.
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  run python3 test/dotdoh_query.py doqnodata 127.0.0.1 853 pi.hole "$CLIENT"
  assert_output "OK"
}

# A cross-family query (AAAA over a v4 transport) has no conveyed address of the
# requested family. The internal forward is the loopback, so the only alternative
# would be 127.0.0.1 - which must NOT leak as a AAAA/A answer. We return NODATA
# instead of the wrong loopback address (the wider multi-address pi.hole design is
# a separate topic that also affects plain DNS).

@test "dotdoh-server: pi.hole AAAA over a v4 DoT transport returns NODATA, not loopback" {
  local ca; ca="$(pwd)/test/test_ca.crt"
  run python3 test/dotdoh_query.py dotnodata 127.0.0.3 853 pi.hole "$CLIENT" "$ca"
  assert_output "OK"
}

# A CNAME targeting pi.hole (cnameRecords has "pihole.mydomain.net,pi.hole") must
# localise the same way as a direct query: the synthesised pi.hole A in the chain
# also uses the connected address, not the loopback forward's. It is reached under
# the original, non-pi.hole query name, so it exercises the separate cache-record
# path (FTL_CNAME -> update_pihole_cache_record).

@test "dotdoh-server: a CNAME to pi.hole over DoT localises to the connected address" {
  local ca; ca="$(pwd)/test/test_ca.crt"
  run python3 test/dotdoh_query.py dot 127.0.0.3 853 pihole.mydomain.net "$CLIENT" "$ca" 127.0.0.3
  assert_output "OK"
}

@test "dotdoh-server: a CNAME to pi.hole over DoH localises to the connected address" {
  local ca a q; ca="$(pwd)/test/test_ca.crt"
  a="${BATS_FILE_TMPDIR}/cname_doh.bin"; q="${BATS_FILE_TMPDIR}/cname_q.bin"
  python3 test/dotdoh_query.py emit pihole.mydomain.net "$q"
  run curl -s --cacert "$ca" --resolve "pi.hole:443:127.0.0.3" \
           --interface "$CLIENT" -H 'content-type: application/dns-message' \
           --data-binary "@$q" "https://pi.hole/dns-query" --output "$a"
  assert_success
  run python3 test/dotdoh_query.py check "$a" 127.0.0.3
  assert_output "OK"
}

@test "dotdoh-server: a blocked domain over DoT is answered with the connected address in IP mode" {
  # No interface has 127.0.0.3, the address of the loopback handoff would be 127.0.0.1
  [[ "$(curl -s "${FTL_URL}/api/config/dns/blocking/mode")" == *'"mode":"IP"'* ]] || skip "blocking mode is not IP"
  local ca; ca="$(pwd)/test/test_ca.crt"
  run python3 test/dotdoh_query.py dot 127.0.0.3 853 gravity.ftl "$CLIENT" "$ca" 127.0.0.3
  assert_output "OK"
}

@test "dotdoh-server: a group assigned by interface applies to DoT and DoH clients" {
  # The client connects from the address of a real interface to that address
  local ca iface ip gid q a plain dot doh i
  read -r iface ip <<< "$(ip -o -4 addr | awk '$2 !~ /^lo/ { sub(/@.*/, "", $2); sub(/\/.*/, "", $4); print $2, $4; exit }')"
  [[ -n "$ip" ]] || skip "only the loopback interface is available"
  ca="$(pwd)/test/test_ca.crt"
  q="${BATS_FILE_TMPDIR}/iface_q.bin"; a="${BATS_FILE_TMPDIR}/iface_a.bin"
  python3 test/dotdoh_query.py emit "$DOMAIN" "$q"

  curl -s -X POST "${FTL_URL}/api/groups" -d '{"name":"iface-test"}' >/dev/null
  gid=$(curl -s "${FTL_URL}/api/groups/iface-test" | grep -o '"id":[0-9]*' | cut -d: -f2)
  curl -s -X POST "${FTL_URL}/api/clients" -d "{\"client\":\":${iface}\",\"groups\":[${gid}]}" >/dev/null
  curl -s -X POST "${FTL_URL}/api/domains/deny/exact" -d "{\"domain\":\"${DOMAIN}\",\"groups\":[${gid}]}" >/dev/null
  for i in $(seq 1 50); do
    plain=$(dig +short +tries=1 +time=2 -b "$ip" "$DOMAIN" "@${ip}")
    [[ -n "$plain" && "$plain" != "$EXPECT_IP" ]] && break
    sleep 0.1
  done
  dot=$(python3 test/dotdoh_query.py dot "$ip" 853 "$DOMAIN" "$ip" "$ca" "$plain" 2>&1) || true
  curl -s --cacert "$ca" --resolve "pi.hole:443:${ip}" --interface "$ip" \
       -H 'content-type: application/dns-message' \
       --data-binary "@$q" "https://pi.hole/dns-query" --output "$a" || true
  doh=$(python3 test/dotdoh_query.py check "$a" "$plain" 2>&1) || true

  curl -s -X DELETE "${FTL_URL}/api/domains/deny/exact/${DOMAIN}" >/dev/null
  curl -s -X DELETE "${FTL_URL}/api/clients/:${iface}" >/dev/null
  curl -s -X DELETE "${FTL_URL}/api/groups/iface-test" >/dev/null
  printf "plain: %s, DoT: %s, DoH: %s\n" "$plain" "$dot" "$doh"
  [[ -n "$plain" && "$plain" != "$EXPECT_IP" ]]
  assert_equal "${dot} ${doh}" "OK OK"
}

# Every loopback handoff forks a dnsmasq TCP worker. Each worker has to see EOF
# once FTL closes its end, so sequential one-shot clients must not leave workers
# behind until they fill dnsmasq's MAX_PROCS and stop all TCP, DoT and DoH.

@test "dotdoh-server: sequential one-shot DoT/DoH clients leave no dnsmasq workers behind" {
  local ca q a main before after i
  ca="$(pwd)/test/test_ca.crt"
  q="${BATS_FILE_TMPDIR}/oneshot_q.bin"; a="${BATS_FILE_TMPDIR}/oneshot_a.bin"
  python3 test/dotdoh_query.py emit "$DOMAIN" "$q"
  main=$(cat /run/pihole-FTL.pid)
  before=$(pgrep -P "$main" | wc -l)
  for i in $(seq 1 20); do
    run python3 test/dotdoh_query.py dot 127.0.0.1 853 "$DOMAIN" "$CLIENT" "$ca" "$EXPECT_IP"
    assert_output "OK"
  done
  for i in $(seq 1 10); do
    run curl -s --http1.1 --cacert "$ca" --resolve "pi.hole:443:127.0.0.1" \
             --interface "$CLIENT" -H 'content-type: application/dns-message' \
             --data-binary "@$q" "https://pi.hole/dns-query" --output "$a"
    assert_success
  done
  # The workers exit asynchronously once they read EOF
  for i in $(seq 1 25); do
    after=$(pgrep -P "$main" | wc -l)
    [[ "$after" -le "$((before + 2))" ]] && break
    sleep 0.2
  done
  echo "dnsmasq TCP workers: before=${before} after=${after}"
  [[ "$after" -le "$((before + 2))" ]]
}

@test "dotdoh-server: DoQ binds UDP port 853 again after a certificate change while a TCP worker is alive" {
  # dnsmasq forks a worker for every TCP DNS connection. If the worker keeps a
  # copy of the DoQ sockets, rebinding them after a certificate change fails
  local log_off holder i
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  log_off=$(stat -c%s /var/log/pihole/FTL.log)
  python3 -c 'import socket, struct, time
c = socket.create_connection(("127.0.0.1", 53), timeout=5)
q = struct.pack("!HHHHHH", 1, 0x100, 1, 0, 0, 0) + b"\x02pi\x04hole\x00" + struct.pack("!HH", 1, 1)
c.sendall(struct.pack("!H", len(q)) + q); c.recv(4096); time.sleep(120)' &
  holder=$!
  sleep 1
  touch /etc/pihole/test.pem
  # The DoQ server checks the certificate once a minute
  for i in $(seq 1 75); do
    tail -c +"$((log_off + 1))" /var/log/pihole/FTL.log | grep -q -E "reloaded DoQ certificate|DoQ could not rebind" && break
    sleep 1
  done
  kill "$holder"
  run bash -c "tail -c +$((log_off + 1)) /var/log/pihole/FTL.log | grep -E 'DoQ'"
  printf "%s\n" "${lines[@]}"
  assert_output --partial "reloaded DoQ certificate"
  refute_output --partial "could not rebind"
  run python3 test/dotdoh_query.py doq 127.0.0.1 853 "$DOMAIN" "$CLIENT" "$EXPECT_IP"
  assert_output "OK"
}

# Serve slow.ftl on port 5556, answering after 6 s. Waits for an earlier server on
# the port to go away, exits after 40 s at most
slow_upstream() {
  local ready i
  ready="${BATS_FILE_TMPDIR}/slow_upstream.$$.$RANDOM"
  python3 test/dotdoh_query.py slowdns 5556 6000 "$ready" 40 >/dev/null 2>&1 3>&- &
  for i in $(seq 1 300); do [[ -f "$ready" ]] && break; sleep 0.1; done
}

@test "dotdoh-server: slow DoH3 lookups of several clients do not hold up another" {
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  local slow elapsed
  # 30 lookups wait 6 s for their upstream, the one after them does not
  slow_upstream
  slow=$!
  run python3 test/dotdoh_query.py doh3fair 127.0.0.1 443 fair.slow.ftl 5 6 "$DOMAIN"
  kill "$slow"
  echo "$output"
  [[ "$output" =~ ^last\ client\ 200\ after\ ([0-9]+)\.[0-9]+\ s,\ the\ others\ 30/30 ]]
  elapsed="${BASH_REMATCH[1]}"
  [[ "$elapsed" -lt 3 ]]
}

@test "dotdoh-server: abandoned DoH3 lookups make room for the client's next one" {
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  local slow how
  # A client may have 64 lookups in flight (H3_DOH_MAX_JOBS_PER_IP)
  slow_upstream
  slow=$!
  for how in close reset; do
    run python3 test/dotdoh_query.py doh3abandon 127.0.0.1 443 "${how}.slow.ftl" 64 "$how" "$DOMAIN"
    assert_output "200"
  done
  kill "$slow"
}

@test "dotdoh-server: an HTTP/3 connection has at most 100 requests open" {
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  # The ones beyond (H3_MAX_STREAMS) wait until one has ended
  run python3 test/dotdoh_query.py doh3limit 127.0.0.1 443
  assert_output "answered 0 before and 20 after"
}

@test "dotdoh-server: HTTP/3 responses the client does not accept count as open requests" {
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  # 100 are open and 100 more may wait, until the client takes the responses
  run python3 test/dotdoh_query.py h3unread 127.0.0.1 443
  assert_output "200 allowed"
}

@test "dotdoh-server: HTTP/3 closes a connection beyond the per-source cap" {
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  # TERMINATOR_MAX_CONNS_PER_IP is 64, the 65th gets H3_EXCESSIVE_LOAD (0x107)
  run python3 test/dotdoh_query.py h3refused 127.0.0.1 443 127.0.0.41 64
  assert_output "kept 64 open, closed 263"
}

@test "dotdoh-server: an HTTP/3 connection stays usable after cancelled requests" {
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  run python3 test/dotdoh_query.py doh3cancel 127.0.0.1 443 download
  assert_output "200"
  run python3 test/dotdoh_query.py doh3cancel 127.0.0.1 443 upload
  assert_output "200"
}

@test "dotdoh-server: HTTP/3 rejects the requests of a source beyond the forwarding cap" {
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  # A source may have 128 requests forwarded over HTTP/2 and HTTP/3 together
  # (H2_MAX_STREAMS_PER_IP), the others get H3_REQUEST_REJECTED
  run python3 test/dotdoh_query.py h3streams 127.0.0.1 443 127.0.0.42
  assert_output "rejected 72, then 150 answered"
}

@test "dotdoh-server: an HTTP/3 connection whose only request stalls is closed as idle" {
  python3 -c 'import aioquic' 2>/dev/null || skip "aioquic not installed"
  # After IO_TIMEOUT_SEC (30 s), with H3_NO_ERROR (0x100), although the client
  # keeps the QUIC connection alive
  run python3 test/dotdoh_query.py h3stall 127.0.0.1 443 45
  echo "$output"
  [[ "$output" =~ ^closed\ 256\ after\ ([0-9]+)\ s$ ]]
  [[ "${BASH_REMATCH[1]}" -ge 29 ]]
}
