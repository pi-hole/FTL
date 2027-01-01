#!/usr/bin/env bats

# Load BATS libraries for enhanced testing capabilities
bats_load_library 'bats-support'
bats_load_library 'bats-assert'
bats_load_library 'bats-file'
load 'bats_helper.bash'

# Log the current test description to the FTL log at the start of each test.
# `setup()` is run by bats before every `@test` block.
setup() {
  printf 'Starting test: %s\n' "$BATS_TEST_DESCRIPTION" >> /var/log/pihole/FTL.log
}


@test "Compare template and test TOML config files" {
  # We skip the first 5 lines of the files as they contain the version and
  # timestamp of the file creation/modification
  run bash -c 'diff <(tail -n +6 test/pihole.toml) <(tail -n +6 /etc/pihole/pihole.toml)'
  refute_output
}

@test "Check FTL binary integrity" {
  run bash -c './pihole-FTL verify'
  assert_output --partial "Binary integrity check: OK"
}

@test "Static TLS of the binary stays small" {
  # glibc takes static TLS out of every thread's stack and CivetWeb pins its
  # threads to 1 MiB, so large _Thread_local buffers break thread creation there
  tls="$(readelf -lW ./pihole-FTL | awk '$1 == "TLS" { print $6 }')"
  printf 'PT_TLS MemSiz: %s\n' "${tls:-none}"
  [[ $(( ${tls:-0} )) -lt $(( 128 * 1024 )) ]]
}

@test "A leftover world-readable CLI password file is replaced" {
  # test/run.sh leaves a 0666 cli_pw behind before FTL starts and keeps it open
  holder=$(cat /tmp/cli_pw_holder.pid)
  run cat "/proc/${holder}/fd/0"
  kill "${holder}"
  assert_output "stale"
  run stat -c '%a' /etc/pihole/cli_pw
  assert_output "640"
  run cat /etc/pihole/cli_pw
  refute_output "stale"
}

@test "Running a second instance is detected and prevented" {
  run bash -c 'su pihole -s /bin/sh -c "./pihole-FTL -f"'
   assert_output --partial "CRIT: pihole-FTL is already running"
}

@test "A second instance with other FTLCONF_ values leaves the config files alone" {
  # It is refused before it reads the config, so its environment does not
  # end up in the files the running instance uses and reloads
  files="/etc/pihole/pihole.toml /etc/pihole/dnsmasq.conf /etc/pihole/hosts/custom.list"
  before=$(sha256sum ${files})
  logsize=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c 'su pihole -s /bin/sh -c "FTLCONF_misc_check_load=false FTLCONF_dns_domain_name=second.lan FTLCONF_dns_hosts=\"10.0.200.1 second.ftl\" ./pihole-FTL -f"'
  assert_output --partial "CRIT: pihole-FTL is already running"
  run sha256sum ${files}
  assert_output "${before}"
  # The refusal is in FTL.log, not only on the terminal
  run bash -c "tail -c +$((logsize + 1)) /var/log/pihole/FTL.log | grep -c 'CRIT: pihole-FTL is already running'"
  assert_output "1"
}

@test "dnsmasq options as expected" {
  run bash -c './pihole-FTL -vv | grep "dumpfile"'
  assert_line --index 0 "Features:        IPv6 GNU-getopt no-DBus no-UBus no-i18n IDN2 DHCP DHCPv6 Lua TFTP no-conntrack ipset no-nftset auth DNSSEC loop-detect inotify no-Landlock dumpfile"
  assert_line --index 1 ""
}

@test "libcurl options as expected" {
  run bash -c './pihole-FTL -vv | grep -A3 " libcurl "'
  assert_line --index 1 --regexp '^Version:         [0-9]+\.[0-9]+\.[0-9]+$'
  assert_line --index 2 --regexp '^TLS backend:     OpenSSL/'
  assert_line --index 3 "Features:        libz: Yes, HTTP/2: Yes, HTTP/3: No, IPv6: Yes, Async DNS: Yes"
}

@test "Initial blocking status is enabled" {
  run bash -c 'grep -c "Blocking status is enabled" /var/log/pihole/FTL.log'
  refute_line --index 0 "0"
}

@test "Number of compiled regex filters as expected" {
  run bash -c 'grep "Compiled [0-9]* allow" /var/log/pihole/FTL.log'
  assert_line --partial --index 0 "Compiled 2 allow and 11 deny regex"
  # They are in use before the first query, not only after the history import
  run bash -c "grep -m2 -oE 'Compiled [0-9]+ allow|Imported [0-9]+ queries' /var/log/pihole/FTL.log"
  assert_line --partial --index 0 "Compiled 2 allow"
  assert_line --partial --index 1 "Imported"
}

@test "Denied domain is blocked" {
  # The first, uncached answer carries the EDE too
  run bash -c "dig denied.ftl @127.0.0.1 | grep 'EDE: '"
  assert_line --partial --index 0 "EDE: 15 (Blocked): (denylist)"
  assert_line --index 1 ""

  run bash -c "dig denied.ftl @127.0.0.1 +short"
  assert_line --index 0 "0.0.0.0"
  assert_line --index 1 ""

  # A second, different-type hit on denied.ftl so its blocked count stays
  # ahead of gravity.ftl and PADD top_blocked follows from the data rather
  # than from the order two equal counts happen to be walked in. A blocked
  # exact deny answers a non-address type with NODATA, so the short reply is
  # empty
  run bash -c "dig TXT denied.ftl @127.0.0.1 +short"
  assert_output ""
}

@test "Gravity domain is blocked" {
  # The first, uncached answer carries the EDE too
  run bash -c "dig gravity.ftl @127.0.0.1 | grep 'EDE: '"
  assert_line --partial --index 0 "EDE: 15 (Blocked): (gravity)"
  assert_line --index 1 ""

  run bash -c "dig gravity.ftl @127.0.0.1 +short"
  assert_line --index 0 "0.0.0.0"
  assert_line --index 1 ""
}

@test "Gravity domain is blocked (TCP)" {
  run bash -c "dig gravity.ftl @127.0.0.1 +tcp +short"
  assert_line --index 0 "0.0.0.0"
  assert_line --index 1 ""

  run bash -c "dig gravity.ftl @127.0.0.1 +tcp | grep 'EDE: '"
  assert_line --partial --index 0 "EDE: 15 (Blocked): (gravity)"
  assert_line --index 1 ""
}

@test "Gravity domain + allowed exact match is not blocked" {
  run bash -c "dig allowed.ftl @127.0.0.1 +short"
  assert_line --index 0 "192.168.1.4"
}

@test "Gravity domain + allowed regex match is not blocked" {
  run bash -c "dig gravity-allowed.ftl @127.0.0.1 +short"
  assert_line --index 0 "192.168.1.5"
}

@test "Gravity + antigravity exact matches are not blocked" {
  run bash -c "dig antigravity.ftl @127.0.0.1 +short"
  assert_line --index 0 "192.168.1.6"
}

@test "Regex denied match is blocked" {
  # The first, uncached answer carries the EDE too
  run bash -c "dig regex5.ftl @127.0.0.1 | grep 'EDE: '"
  assert_line --partial --index 0 "EDE: 15 (Blocked): (regex)"
  assert_line --index 1 ""

  run bash -c "dig regex5.ftl @127.0.0.1 +short"
  assert_line --index 0 "0.0.0.0"
  assert_line --index 1 ""
}

@test "Regex denylist mismatch is not blocked" {
  run bash -c "dig regexA.ftl @127.0.0.1 +short"
  assert_line --index 0 "192.168.2.4"
}

@test "Regex denylist match + allowlist exact match is not blocked" {
  run bash -c "dig regex1.ftl @127.0.0.1 +short"
  assert_line --index 0 "192.168.2.1"
}

@test "Regex denylist match + allowlist regex match is not blocked" {
  run bash -c "dig regex2.ftl @127.0.0.1 +short"
  assert_line --index 0 "192.168.2.2"
}

@test "Client 2: Gravity match matching unassociated allowlist is blocked" {
  run bash -c "dig allowed.ftl -b 127.0.0.2 @127.0.0.1 +short"
  assert_line --index 0 "0.0.0.0"
}

@test "Client 2: Regex denylist match matching unassociated allowlist is blocked" {
  run bash -c "dig regex1.ftl -b 127.0.0.2 @127.0.0.1 +short"
  assert_line --index 0 "0.0.0.0"
}

@test "Same domain is not blocked for client 1 ..." {
  run bash -c "dig regex1.ftl @127.0.0.1 +short"
  assert_line --index 0 "192.168.2.1"
}

@test "... or client 3" {
  run bash -c "dig regex1.ftl -b 127.0.0.3  @127.0.0.1 +short"
  assert_line --index 0 "192.168.2.1"
}

@test "Client 2: Unassociated denylist match is not blocked" {
  run bash -c "dig denied.ftl -b 127.0.0.2 @127.0.0.1 +short"
  assert_line --index 0 "192.168.1.3"
}

@test "Client 3: Exact denylist domain is not blocked" {
  run bash -c "dig denied.ftl -b 127.0.0.3 @127.0.0.1 +short"
  assert_line --index 0 "192.168.1.3"
}

@test "Client 3: Regex denylist domain is not blocked" {
  run bash -c "dig regex1.ftl -b 127.0.0.3 @127.0.0.1 +short"
  assert_line --index 0 "192.168.2.1"
}

@test "Client 3: Gravity domain is not blocked" {
  run bash -c "dig a.ftl -b 127.0.0.3 @127.0.0.1 +short"
  assert_line --index 0 "192.168.1.1"
}

@test "Client 4: Client is recognized by MAC address" {
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c "dig TXT CHAOS version.bind -b 127.0.0.4 @127.0.0.1 +short"

  # Wait for lines we want to see in the log file
  run bash -c "./pihole-FTL wait-for '**** got cache reply: version.bind is <TXT>' /var/log/pihole/FTL.log 5 $logsize_before"
  assert_success

  run bash -c "grep -c \"Found database hardware address 127.0.0.4 -> aa:bb:cc:dd:ee:ff\" /var/log/pihole/FTL.log"
  assert_line --index 0 "1"
  run bash -c "grep -c \"Gravity database: Client aa:bb:cc:dd:ee:ff found. Using groups (4)\" /var/log/pihole/FTL.log"
  refute_line --index 0 "0"
  run bash -c "grep -c 'Regex allow ([[:digit:]]*, DB ID [[:digit:]]*) .* NOT ENABLED for client 127.0.0.4' /var/log/pihole/FTL.log"
  assert_line --index 0 "2"
  run bash -c "grep -c 'Regex deny ([[:digit:]]*, DB ID [[:digit:]]*) .* NOT ENABLED for client 127.0.0.4' /var/log/pihole/FTL.log"
  assert_line --index 0 "11"
}

@test "Client 5: Client is recognized by MAC address" {
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c "dig TXT CHAOS version.bind -b 127.0.0.5 @127.0.0.1 +short"

  # Wait for lines we want to see in the log file
  run bash -c "./pihole-FTL wait-for '**** got cache reply: version.bind is <TXT>' /var/log/pihole/FTL.log 5 $logsize_before"
  assert_success

  run bash -c "grep -c \"Found database hardware address 127.0.0.5 -> aa:bb:cc:dd:ee:ff\" /var/log/pihole/FTL.log"
  assert_line --index 0 "1"
  run bash -c "grep -c \"Gravity database: Client aa:bb:cc:dd:ee:ff found. Using groups (4)\" /var/log/pihole/FTL.log"
  refute_line --index 0 "0"
  run bash -c "grep -c 'Regex allow ([[:digit:]]*, DB ID [[:digit:]]*) .* NOT ENABLED for client 127.0.0.5' /var/log/pihole/FTL.log"
  assert_line --index 0 "2"
  run bash -c "grep -c 'Regex deny ([[:digit:]]*, DB ID [[:digit:]]*) .* NOT ENABLED for client 127.0.0.5' /var/log/pihole/FTL.log"
  assert_line --index 0 "11"
}

@test "Client 6: Client is matched by the interface its query arrives on" {
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c "dig TXT CHAOS version.bind -b 127.0.0.6 @127.0.0.1 +short"

  # Wait for lines we want to see in the log file
  run bash -c "./pihole-FTL wait-for '**** got cache reply: version.bind is <TXT>' /var/log/pihole/FTL.log 5 $logsize_before"
  assert_success
  run bash -c "grep -c \"Found database hardware address 127.0.0.6 -> 00:11:22:33:44:55\" /var/log/pihole/FTL.log"
  assert_line --index 0 "1"
  run bash -c "grep -c \"There is no record for 00:11:22:33:44:55 in the client table\" /var/log/pihole/FTL.log"
  assert_line --index 0 "1"
  # The query arrives on lo, which takes precedence over enp0s123 from the
  # network table. There is no client :lo, so the default group applies
  run bash -c "grep -c \"Using in-memory interface :lo of 127.0.0.6\" /var/log/pihole/FTL.log"
  assert_line --index 0 "1"
  run bash -c "grep -c \"Found database interface 127.0.0.6 -> enp0s123\" /var/log/pihole/FTL.log"
  assert_line --index 0 "0"
  run bash -c "grep -c \"Gravity database: Client 00:11:22:33:44:55 not found. Using default group.\" /var/log/pihole/FTL.log"
  assert_line --index 0 "1"
  run bash -c "grep -c 'Regex allow ([[:digit:]]*, DB ID [[:digit:]]*) .* NOT ENABLED for client 127.0.0.6' /var/log/pihole/FTL.log"
  assert_line --index 0 "0"
  run bash -c "grep -c 'Regex deny ([[:digit:]]*, DB ID [[:digit:]]*) .* NOT ENABLED for client 127.0.0.6' /var/log/pihole/FTL.log"
  assert_line --index 0 "0"
}

@test "Normal query (A) is not blocked" {
  run bash -c "dig A a.ftl @127.0.0.1 +short"
  assert_line --index 0 "192.168.1.1"
}

@test "Normal query (AAAA) is not blocked (TCP query)" {
  run bash -c "dig AAAA aaaa.ftl @127.0.0.1 +short +tcp"
  assert_line --index 0 "fe80::1c01"
}

@test "Mozilla canary domain is blocked with NXDOMAIN" {
  logsize_dnsmasq=$(stat -c%s /var/log/pihole/pihole.log)
  run bash -c "dig A use-application-dns.net @127.0.0.1"
  assert_output --partial "status: NXDOMAIN"
  run bash -c "./pihole-FTL wait-for 'Mozilla canary domain use-application-dns.net is NXDOMAIN' /var/log/pihole/pihole.log 5 $logsize_dnsmasq"
  assert_success
  run bash -c 'grep -c "Mozilla canary domain use-application-dns.net is NXDOMAIN" /var/log/pihole/pihole.log'
  assert_line --index 0 "1"
}

@test "Local DNS test: A a.ftl" {
  run bash -c "dig A a.ftl @127.0.0.1 +short"
  assert_line --index 0 "192.168.1.1"
  assert_line --index 1 ""
}

@test "Local DNS test: AAAA aaaa.ftl" {
  run bash -c "dig AAAA aaaa.ftl @127.0.0.1 +short"
  assert_line --index 0 "fe80::1c01"
  assert_line --index 1 ""
}

@test "Local DNS test: ANY any.ftl" {
  run bash -c "dig ANY any.ftl @127.0.0.1 +short"
  assert_line --partial "192.168.3.1"
  assert_line --partial "fe80::3c01"
  # TXT records should not be returned due to filter-rr=ANY
  refute_output --partial "Some example text"
}

@test "Local DNS test: CNAME cname-ok.ftl" {
  run bash -c "dig CNAME cname-ok.ftl @127.0.0.1 +short"
  assert_line --index 0 "a.ftl."
  assert_line --index 1 ""
}

@test "Local DNS test: SRV srv.ftl" {
  run bash -c "dig SRV srv.ftl @127.0.0.1 +short"
  assert_line --index 0 "0 1 80 a.ftl."
  assert_line --index 1 ""
}

@test "Local DNS test: PTR ptr.ftl" {
  run bash -c "dig PTR ptr.ftl @127.0.0.1 +short"
  assert_line --index 0 "ptr.ftl."
  assert_line --index 1 ""
}

@test "Local DNS test: TXT txt.ftl" {
  run bash -c "dig TXT txt.ftl @127.0.0.1 +short"
  assert_line --index 0 "\"Some example text\""
  assert_line --index 1 ""
}

@test "Local DNS test: NAPTR naptr.ftl" {
  run bash -c "dig NAPTR naptr.ftl @127.0.0.1 +short"
  assert_line --partial '10 10 "u" "smtp+E2U" "!.*([^.]+[^.]+)$!mailto:postmaster@$1!i" .'
  assert_line --partial '20 10 "s" "http+N2L+N2C+N2R" "" ftl.'
}

@test "Local DNS test: MX mx.ftl" {
  run bash -c "dig MX mx.ftl @127.0.0.1 +short"
  assert_line --index 0 "50 ns1.ftl."
  assert_line --index 1 ""
}

@test "Local DNS test: SVCB svcb.ftl" {
  run bash -c "dig SVCB svcb.ftl @127.0.0.1 +short"
  assert_line --index 0 '1 port=\"80\".'
  assert_line --index 1 ""
}

@test "Local DNS test: HTTPS https.ftl" {
  run bash -c "dig HTTPS https.ftl @127.0.0.1 +short"
  assert_line --index 0 '1 . alpn="h3,h2"'
  assert_line --index 1 ""
}

@test "CNAME inspection: Shallow CNAME is blocked" {
  # One query checks both the EDE of the first, uncached answer and the address
  run bash -c "dig A cname-1.ftl @127.0.0.1 | grep -e 'EDE: ' -e '^cname-1\.ftl\.'"
  assert_line --partial --index 0 "EDE: 15 (Blocked): (gravity (CNAME))"
  assert_line --regexp --index 1 "^cname-1\.ftl\.[[:space:]].*[[:space:]]A[[:space:]]+0\.0\.0\.0$"
  assert_line --index 2 ""
}

@test "CNAME inspection: Deep CNAME is blocked" {
  run bash -c "dig A cname-7.ftl @127.0.0.1 +short"
  assert_line --index 0 "0.0.0.0"
  assert_line --index 1 ""
}

@test "CNAME inspection: NODATA CNAME targets are blocked" {
  run bash -c "dig A a-cname.ftl @127.0.0.1 +short"
  assert_line --index 0 "0.0.0.0"
  assert_line --index 1 ""
  run bash -c "dig AAAA a-cname.ftl @127.0.0.1 +short"
  assert_line --index 0 "::"
  assert_line --index 1 ""
  run bash -c "dig A aaaa-cname.ftl @127.0.0.1 +short"
  assert_line --index 0 "0.0.0.0"
  assert_line --index 1 ""
  run bash -c "dig AAAA aaaa-cname.ftl @127.0.0.1 +short"
  assert_line --index 0 "::"
  assert_line --index 1 ""
}

@test "CNAME inspection: Only the domain blocking the chain gets a record" {
  # cname-7.ftl leads through cname-6.ftl ... cname-2.ftl, which are only
  # checked, the chain is blocked further down
  run bash -c "grep -c 'New domain: cname-[2-6]\.ftl ' /var/log/pihole/FTL.log"
  assert_output "0"
  # gravity-aaaa.ftl is never queried itself, but blocks aaaa-cname.ftl
  run bash -c "grep -c 'New domain: gravity-aaaa\.ftl ' /var/log/pihole/FTL.log"
  assert_output "1"
}

@test "CNAME inspection: CNAME is blocked (TCP)" {
  run bash -c "dig A cname-tcp.ftl @127.0.0.1 +tcp +short"
  assert_line --index 0 "0.0.0.0"
  assert_line --index 1 ""
  run bash -c "grep -c 'DNS cache: A/127.0.0.1/cname-tcp.ftl -> GRAVITY_CNAME' /var/log/pihole/FTL.log"
  assert_output "1"
}

@test "DNSSEC: SECURE domain is resolved" {
  run bash -c "dig A a.dnssec @127.0.0.1"
  assert_output --partial "status: NOERROR"
}

@test "DNSSEC: BOGUS domain is rejected" {
  run bash -c "dig A a.bogus @127.0.0.1"
  assert_output --partial "status: SERVFAIL"
}

@test "Special domain: NXDOMAIN is returned" {
  run bash -c "dig A mask.icloud.com @127.0.0.1"
  assert_output --partial "status: NXDOMAIN"
}

@test "Special domain: Record is returned when explicitly allowed" {
  run bash -c "dig A mask.icloud.com -b 127.0.0.2 @127.0.0.1"
  assert_output --partial "status: NOERROR"
}

# NXRA + RA unset cannot be tested with PowerDNS as upstream provider

@test "Upstream blocked domain: NULL is recognized" {
  # Get number of lines in the log before the test
  before="$(grep -c ^ /var/log/pihole/FTL.log)"

  # Run test
  run bash -c "dig A null.ftl @127.0.0.1"
  assert_output --partial "status: NOERROR"
  assert_line --regexp "null.ftl.[[:space:]]+2[[:space:]]+IN[[:space:]]+A[[:space:]]+0.0.0.0"
  assert_output --partial "EDE: 15 (Blocked): (upstream NULL)"

  # Get number of lines in the log after the test
  after="$(grep -c ^ /var/log/pihole/FTL.log)"

  # Extract relevant log lines
  log="$(sed -n "${before},${after}p" /var/log/pihole/FTL.log)"
  # Split log into array by newline
  lines=()
  while IFS= read -r line; do
    lines+=("$line")
  done <<< "${log}"
  [[ ${lines[@]} == *"DEBUG_QUERIES: DNS cache: A/127.0.0.1/null.ftl is not blocked (domainlist ID: -1)"* ]]
  [[ ${lines[@]} == *"DEBUG_QUERIES: **** forwarded null.ftl to 127.0.0.1#5555"* ]]
  [[ ${lines[@]} == *"DEBUG_QUERIES: blocked upstream with 0.0.0.0"* ]]
  [[ ${lines[@]} == *"DEBUG_QUERIES:   Adding RR: \"null.ftl A 0.0.0.0\""* ]]
}

@test "Upstream blocked domain: NULL is recognized (cached)" {
  # Get number of lines in the log before the test
  before="$(grep -c ^ /var/log/pihole/FTL.log)"

  # Run test
  run bash -c "dig A null.ftl @127.0.0.1"
  assert_output --partial "status: NOERROR"
  assert_line --regexp "null.ftl.[[:space:]]+2[[:space:]]+IN[[:space:]]+A[[:space:]]+0.0.0.0"

  # Get number of lines in the log after the test
  after="$(grep -c ^ /var/log/pihole/FTL.log)"

  # Extract relevant log lines
  log="$(sed -n "${before},${after}p" /var/log/pihole/FTL.log)"
  # Split log into array by newline
  lines=()
  while IFS= read -r line; do
    lines+=("$line")
  done <<< "${log}"
  [[ ${lines[@]} == *"DEBUG_QUERIES: null.ftl is known as blocked upstream with NULL address (expires in"* ]]
  [[ ${lines[@]} != *"DEBUG_QUERIES: **** forwarded null.ftl to 127.0.0.1#5555"* ]]
  [[ ${lines[@]} == *"DEBUG_QUERIES:   Adding RR: \"null.ftl A 0.0.0.0\""* ]]
}

@test "Upstream blocked domain: NULL is recognized (IPv6)" {
  # Get number of lines in the log before the test
  before="$(grep -c ^ /var/log/pihole/FTL.log)"

  # Run test
  run bash -c "dig AAAA null.ftl @127.0.0.1"
  assert_output --partial "status: NOERROR"
  assert_line --regexp "null.ftl.[[:space:]]+2[[:space:]]+IN[[:space:]]+AAAA[[:space:]]+::"
  assert_output --partial "EDE: 15 (Blocked): (upstream NULL)"


  # Get number of lines in the log after the test
  after="$(grep -c ^ /var/log/pihole/FTL.log)"

  # Extract relevant log lines
  log="$(sed -n "${before},${after}p" /var/log/pihole/FTL.log)"
  # Split log into array by newline
  lines=()
  while IFS= read -r line; do
    lines+=("$line")
  done <<< "${log}"
  [[ ${lines[@]} == *"DEBUG_QUERIES: DNS cache: AAAA/127.0.0.1/null.ftl is not blocked (domainlist ID: -1)"* ]]
  [[ ${lines[@]} == *"DEBUG_QUERIES: **** forwarded null.ftl to 127.0.0.1#5555"* ]]
  [[ ${lines[@]} == *"DEBUG_QUERIES: blocked upstream with ::"* ]]
  [[ ${lines[@]} == *"DEBUG_QUERIES:   Adding RR: \"null.ftl AAAA ::\""* ]]
}

@test "Upstream blocked domain: NULL is recognized (TCP)" {
  run bash -c "dig A null-tcp.ftl @127.0.0.1 +tcp +short"
  assert_line --index 0 "0.0.0.0"
  assert_line --index 1 ""
  run bash -c "grep -c 'DNS cache: A/127.0.0.1/null-tcp.ftl -> EXTERNAL_BLOCKED_NULL' /var/log/pihole/FTL.log"
  assert_output "1"
}

@test "Upstream blocked domain: IP is recognized" {
  # Get number of lines in the log before the test
  before="$(grep -c ^ /var/log/pihole/FTL.log)"

  # Run test
  run bash -c "dig A umbrella.ftl +short @127.0.0.1"
  assert_line --index 0 "146.112.61.104"
  assert_line --index 1 ""

  # Get number of lines in the log after the test
  after="$(grep -c ^ /var/log/pihole/FTL.log)"

  # Extract relevant log lines
  log="$(sed -n "${before},${after}p" /var/log/pihole/FTL.log)"
  # Split log into array by newline
  lines=()
  while IFS= read -r line; do
    lines+=("$line")
  done <<< "${log}"
  [[ ${lines[@]} == *"DEBUG_QUERIES: DNS cache: A/127.0.0.1/umbrella.ftl is not blocked (domainlist ID: -1)"* ]]
  [[ ${lines[@]} == *"DEBUG_QUERIES: **** forwarded umbrella.ftl to 127.0.0.1#5555"* ]]
  [[ ${lines[@]} == *"DEBUG_QUERIES: blocked upstream with known address (IPv4)"* ]]
  [[ ${lines[@]} == *"DEBUG_QUERIES: DNS cache: A/127.0.0.1/umbrella.ftl -> EXTERNAL_BLOCKED_IP"* ]]
}

@test "Upstream blocked domain: IP is recognized (cached)" {
  # Get number of lines in the log before the test
  before="$(grep -c ^ /var/log/pihole/FTL.log)"

  # Run test
  run bash -c "dig A umbrella.ftl +short @127.0.0.1"
  assert_line --index 0 "146.112.61.104"
  assert_line --index 1 ""

  # Get number of lines in the log after the test
  after="$(grep -c ^ /var/log/pihole/FTL.log)"

  # Extract relevant log lines
  log="$(sed -n "${before},${after}p" /var/log/pihole/FTL.log)"
  # Split log into array by newline
  lines=()
  while IFS= read -r line; do
    lines+=("$line")
  done <<< "${log}"
  [[ ${lines[@]} == *"DEBUG_QUERIES: umbrella.ftl is known as blocked upstream with known address (expires in"* ]]
  # Test for NOT forwarded ...
  [[ ${lines[@]} != *"DEBUG_QUERIES: **** forwarded umbrella.ftl to 127.0.0.1#5555"* ]]
  # ... but cached
  [[ ${lines[@]} == *"DEBUG_QUERIES: **** got cache reply: umbrella.ftl is 146.112.61.104"* ]]
}

@test "Upstream blocked domain: IP is recognized (IPv6)" {
  # Get number of lines in the log before the test
  before="$(grep -c ^ /var/log/pihole/FTL.log)"

  # Run test
  run bash -c "dig AAAA umbrella.ftl +short @127.0.0.1"
  assert_line --index 0 "::ffff:146.112.61.104"
  assert_line --index 1 ""

  # Get number of lines in the log after the test
  after="$(grep -c ^ /var/log/pihole/FTL.log)"

  # Extract relevant log lines
  log="$(sed -n "${before},${after}p" /var/log/pihole/FTL.log)"
  # Split log into array by newline
  lines=()
  while IFS= read -r line; do
    lines+=("$line")
  done <<< "${log}"
  [[ ${lines[@]} == *"DEBUG_QUERIES: DNS cache: AAAA/127.0.0.1/umbrella.ftl is not blocked (domainlist ID: -1)"* ]]
  [[ ${lines[@]} == *"DEBUG_QUERIES: **** forwarded umbrella.ftl to 127.0.0.1#5555"* ]]
  [[ ${lines[@]} == *"DEBUG_QUERIES: blocked upstream with known address (IPv6)"* ]]
  [[ ${lines[@]} == *"DEBUG_QUERIES: DNS cache: AAAA/127.0.0.1/umbrella.ftl -> EXTERNAL_BLOCKED_IP"* ]]
}

@test "Upstream blocked domain: IP is recognized (multi)" {
  # Get number of lines in the log before the test
  before="$(grep -c ^ /var/log/pihole/FTL.log)"

  # Run test
  run bash -c "dig A umbrella-multi.ftl +short @127.0.0.1"
  assert_line --partial "146.112.61.104"
  assert_line --partial "8.8.8.8"
  assert_line --partial "1.2.3.4"

  # Get number of lines in the log after the test
  after="$(grep -c ^ /var/log/pihole/FTL.log)"

  # Extract relevant log lines
  log="$(sed -n "${before},${after}p" /var/log/pihole/FTL.log)"
  # Split log into array by newline
  lines=()
  while IFS= read -r line; do
    lines+=("$line")
  done <<< "${log}"
  [[ ${lines[@]} == *"DEBUG_QUERIES: DNS cache: A/127.0.0.1/umbrella-multi.ftl is not blocked (domainlist ID: -1)"* ]]
  [[ ${lines[@]} == *"DEBUG_QUERIES: **** forwarded umbrella-multi.ftl to 127.0.0.1#5555"* ]]
  [[ ${lines[@]} == *"DEBUG_QUERIES: DNS cache: A/127.0.0.1/umbrella-multi.ftl -> EXTERNAL_BLOCKED_IP"* ]]
}

@test "Upstream blocked domain: EDE 15 is recognized" {
  # Get number of lines in the log before the test
  before="$(grep -c ^ /var/log/pihole/FTL.log)"

  # Run test
  run bash -c "dig A nxdomain.ede15.ftl @127.0.0.1"
  assert_output --partial "EDE: 15 (Blocked): (upstream EDE 15)"

  # Get number of lines in the log after the test
  after="$(grep -c ^ /var/log/pihole/FTL.log)"

  # Extract relevant log lines
  log="$(sed -n "${before},${after}p" /var/log/pihole/FTL.log)"
  # Split log into array by newline
  lines=()
  while IFS= read -r line; do
    lines+=("$line")
  done <<< "${log}"
  [[ ${lines[@]} == *"DEBUG_QUERIES: DNS cache: A/127.0.0.1/nxdomain.ede15.ftl is not blocked (domainlist ID: -1)"* ]]
  [[ ${lines[@]} == *"DEBUG_QUERIES: **** forwarded nxdomain.ede15.ftl to 127.0.0.1#5555"* ]]
  [[ ${lines[@]} == *"DEBUG_QUERIES: DNS cache: A/127.0.0.1/nxdomain.ede15.ftl -> EXTERNAL_BLOCKED_EDE15"* ]]
  [[ ${lines[@]} == *"DEBUG_QUERIES:   Adding RR: \"nxdomain.ede15.ftl A 0.0.0.0\""* ]]
}

@test "Upstream blocked domain: EDE 15 is recognized (cached)" {
  # Get number of lines in the log before the test
  before="$(grep -c ^ /var/log/pihole/FTL.log)"

  # Run test
  run bash -c "dig A nxdomain.ede15.ftl @127.0.0.1"
  assert_output --partial "EDE: 15 (Blocked): (upstream EDE 15)"

  # Get number of lines in the log after the test
  after="$(grep -c ^ /var/log/pihole/FTL.log)"

  # Extract relevant log lines
  log="$(sed -n "${before},${after}p" /var/log/pihole/FTL.log)"
  # Split log into array by newline
  lines=()
  while IFS= read -r line; do
    lines+=("$line")
  done <<< "${log}"
  [[ ${lines[@]} == *"DEBUG_QUERIES: nxdomain.ede15.ftl is known as blocked upstream with EDE15 (expires in"* ]]
  [[ ${lines[@]} != *"DEBUG_QUERIES: **** forwarded umbrella.ftl to 127.0.0.1#5555"* ]]
  [[ ${lines[@]} == *"DEBUG_QUERIES:   Adding RR: \"nxdomain.ede15.ftl A 0.0.0.0\""* ]]
}

@test "ABP-style matching working as expected" {
  run bash -c "dig A special.gravity.ftl @127.0.0.1 +short"
  assert_line --index 0 "0.0.0.0"
  assert_line --index 1 ""

  run bash -c "dig A a.b.c.d.special.gravity.ftl @127.0.0.1 +short"
  assert_line --index 0 "0.0.0.0"
  assert_line --index 1 ""
}

@test "pihole-FTL.db schema is as expected" {
  run bash -c './pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db .dump'
  assert_line --partial "CREATE TABLE IF NOT EXISTS \"query_storage\" (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp INTEGER NOT NULL, type INTEGER NOT NULL, status INTEGER NOT NULL, domain INTEGER NOT NULL, client INTEGER NOT NULL, forward INTEGER, additional_info INTEGER, reply_type INTEGER, reply_time REAL, dnssec INTEGER, list_id INTEGER, ede INTEGER);"
  assert_line --partial "CREATE INDEX idx_queries_timestamps ON \"query_storage\" (timestamp);"
  assert_line --partial "CREATE TABLE ftl (id INTEGER PRIMARY KEY NOT NULL, value BLOB NOT NULL, description TEXT);"
  assert_line --partial "CREATE TABLE counters (id INTEGER PRIMARY KEY NOT NULL, value INTEGER NOT NULL);"
  assert_line --partial "CREATE TABLE IF NOT EXISTS \"network\" (id INTEGER PRIMARY KEY NOT NULL, hwaddr TEXT UNIQUE NOT NULL, interface TEXT NOT NULL, firstSeen INTEGER NOT NULL, lastQuery INTEGER NOT NULL, numQueries INTEGER NOT NULL, macVendor TEXT, aliasclient_id INTEGER);"
  assert_line --partial "CREATE TABLE IF NOT EXISTS \"network_addresses\" (network_id INTEGER NOT NULL, ip TEXT UNIQUE NOT NULL, lastSeen INTEGER NOT NULL DEFAULT (cast(strftime('%s', 'now') as int)), name TEXT, nameUpdated INTEGER, FOREIGN KEY(network_id) REFERENCES network(id));"
  assert_line --partial "CREATE TABLE aliasclient (id INTEGER PRIMARY KEY NOT NULL, name TEXT NOT NULL, comment TEXT);"
  assert_line --partial "INSERT INTO ftl VALUES(0,22,'Database version');"
  # vvv This has been added in version 10 vvv
  assert_line --partial "CREATE VIEW queries AS SELECT q.id, q.timestamp, q.type, q.status, COALESCE(d.domain, q.domain) AS domain, COALESCE(c.ip, q.client) AS client, COALESCE(f.forward, q.forward) AS forward, COALESCE(a.content, q.additional_info) AS additional_info, q.reply_type, q.reply_time, q.dnssec, q.list_id, q.ede FROM query_storage q LEFT JOIN domain_by_id d ON q.domain = d.id LEFT JOIN client_by_id c ON q.client = c.id LEFT JOIN forward_by_id f ON q.forward = f.id LEFT JOIN addinfo_by_id a ON q.additional_info = a.id;"
  assert_line --partial "CREATE TABLE domain_by_id (id INTEGER PRIMARY KEY, domain TEXT NOT NULL);"
  assert_line --partial "CREATE TABLE client_by_id (id INTEGER PRIMARY KEY, ip TEXT NOT NULL, name TEXT);"
  assert_line --partial "CREATE TABLE forward_by_id (id INTEGER PRIMARY KEY, forward TEXT NOT NULL);"
  assert_line --partial "CREATE UNIQUE INDEX domain_by_id_domain_idx ON domain_by_id(domain);"
  assert_line --partial "CREATE UNIQUE INDEX client_by_id_client_idx ON client_by_id(ip,name);"
  # vvv This has been added in version 11 vvv
  assert_line --partial "CREATE TABLE addinfo_by_id (id INTEGER PRIMARY KEY, type INTEGER NOT NULL, content NOT NULL);"
  assert_line --partial "CREATE UNIQUE INDEX addinfo_by_id_idx ON addinfo_by_id(type,content);"
  # vvv This has been added in version 15 vvv
  assert_line --partial "CREATE TABLE session (id INTEGER PRIMARY KEY, login_at TIMESTAMP NOT NULL, valid_until TIMESTAMP NOT NULL, remote_addr TEXT NOT NULL, user_agent TEXT, sid TEXT NOT NULL, csrf TEXT NOT NULL, tls_login BOOL, tls_mixed BOOL, app BOOL, cli BOOL, x_forwarded_for TEXT);"
  # vvv This has been added in version 20 vvv
  assert_line --partial "CREATE INDEX network_addresses_network_id_index ON network_addresses (network_id);"
}

@test "Ownership, permissions and type of pihole-FTL.db correct" {
  run bash -c 'ls -l /etc/pihole/pihole-FTL.db'
  # Depending on the shell (x86_64-musl is built on busybox) there can be one or multiple spaces between user and group
  assert_line --regexp --index 0 "pihole[[:space:]]+pihole"
  assert_file_permission 640 /etc/pihole/pihole-FTL.db
  run bash -c 'file /etc/pihole/pihole-FTL.db'
  assert_line --partial --index 0 "/etc/pihole/pihole-FTL.db: SQLite 3.x database"
}

@test "MAC vendor lookup resolves MA-L, MA-M and MA-S blocks (longest prefix)" {
  # The macvendor table stores Wireshark manuf keys verbatim: a plain "XX:XX:XX"
  # for /24 (MA-L) and a masked form for the sub-divided blocks, e.g.
  # "34:E1:D1:80/28" (MA-M) and "00:1B:C5:00:00/36" (MA-S). Seed a small db in
  # that exact format.
  DB=/tmp/macvendor_test.db
  rm -f "${DB}"
  ./pihole-FTL sqlite3 "${DB}" "CREATE TABLE macvendor (mac TEXT NOT NULL, vendor TEXT NOT NULL, PRIMARY KEY (mac));"
  ./pihole-FTL sqlite3 "${DB}" "INSERT INTO macvendor (mac, vendor) VALUES ('98:48:27','Tp-Link'),('34:E1:D1:80/28','Hubitat'),('34:E1:D1:00/28','Tianjin Sublue'),('00:1B:C5:00:00/36','Converging Systems');"

  # Mirrors the longest-prefix query used by getMACVendor(): reconstruct the
  # candidate /24, /28 and /36 keys from the MAC and let the longest match win.
  _macvendor_lookup() {
    ./pihole-FTL sqlite3 "${DB}" "SELECT vendor FROM macvendor WHERE mac IN (substr(upper('${1}'),1,8),substr(upper('${1}'),1,9)||substr(upper('${1}'),10,1)||'0/28',substr(upper('${1}'),1,12)||substr(upper('${1}'),13,1)||'0/36') ORDER BY length(mac) DESC LIMIT 1;"
  }

  # MA-L (/24)
  run _macvendor_lookup "98:48:27:c4:2f:f2"
  printf "%s\n" "${lines[@]}"
  [[ "${lines[0]}" == "Tp-Link" ]]

  # MA-M (/28): the bare 24-bit OUI 34:E1:D1 has no row of its own
  run _macvendor_lookup "34:e1:d1:80:76:de"
  printf "%s\n" "${lines[@]}"
  [[ "${lines[0]}" == "Hubitat" ]]

  # A different MA-M (/28) under the same 24-bit parent resolves independently
  run _macvendor_lookup "34:e1:d1:00:11:22"
  printf "%s\n" "${lines[@]}"
  [[ "${lines[0]}" == "Tianjin Sublue" ]]

  # MA-S (/36)
  run _macvendor_lookup "00:1b:c5:00:00:42"
  printf "%s\n" "${lines[@]}"
  [[ "${lines[0]}" == "Converging Systems" ]]

  # Unknown OUI: no match
  run _macvendor_lookup "de:ad:be:ef:00:01"
  printf "%s\n" "${lines[@]}"
  [[ -z "${lines[0]}" ]]

  rm -f "${DB}"
}

@test "Internal PTR resolver reports a refused connection, not a timeout" {
  # Nothing listens on port 5399, so the kernel answers the query with an
  # ICMP port-unreachable. The resolver socket is connected, so that is
  # delivered as ECONNREFUSED. On an unconnected socket the kernel discards
  # it and the poll() deadline expires instead, which is what the refuted
  # message is, so the two are told apart without timing anything
  # Its own log file, so the deliberate error does not land in FTL.log and
  # weaken the "no unexpected ERROR messages" check in test_final.bats
  run bash -c 'FTLCONF_files_log_ftl=/tmp/ptr_refused.log FTLCONF_dns_port=5399 ./pihole-FTL ptr 127.0.0.1'
  assert_output --partial "Connection refused by upstream DNS server"
  refute_output --partial "Timed out after"
}

@test "Test fail on invalid CLI argument" {
  run bash -c './pihole-FTL abc'
  assert_line --index 0 "pihole-FTL: invalid option -- 'abc'"
  assert_line --index 1 "Command: './pihole-FTL abc'"
  assert_line --index 2 "Try './pihole-FTL --help' for more information"
}

@test "Help CLI argument return help text" {
  run bash -c './pihole-FTL help'
  assert_line --partial --index 0 "The Pi-hole FTL engine - "
}

@test "CLI config output as expected" {
  # Partial match printing
  run bash -c './pihole-FTL --config dns.upstream'
  assert_line --index 0 "dns.upstreams = [ 127.0.0.1#5555 ]"

  # Exact match printing
  run bash -c './pihole-FTL --config dns.upstreams'
  assert_line --index 0 "[ 127.0.0.1#5555 ]"
  run bash -c './pihole-FTL --config dns.piholePTR'
  assert_line --index 0 "PI.HOLE"
  run bash -c './pihole-FTL --config dns.hosts'
  assert_line --index 0 "[ 1.1.1.1 abc-custom.com def-custom.de, 2.2.2.2 äste.com steä.com ]"
  run bash -c './pihole-FTL --config webserver.port'
  assert_line --index 0 "80o,443os,[::]:80o,[::]:443os,8081r,9443s,192.0.2.1:9444s,44s3,443xs"
}

@test "'pihole-FTL backtrace' generates a structured backtrace" {
  run bash -c './pihole-FTL backtrace'
  printf "%s\n" "${lines[@]}"
  # This path generates a backtrace without crashing, so it exits cleanly
  assert_success
  # The header reports a frame count (and, for a real crash, the unwind source)
  assert_line --regexp --index 0 '^Backtrace \([^)]*frames[^)]*\):$'
  # At least the first two frames are collected
  assert_output --partial "#0"
  assert_output --partial "#1"
  # The calling chain is symbolized (addr2line or the dladdr fallback): the
  # 'backtrace' subcommand is reached via parse_args() from main()
  assert_output --partial "parse_args"
  assert_output --partial "main"
  # The closing marker is present
  assert_output --partial "--- end of backtrace"
}

@test "A crashed thread cannot keep FTL from exiting" {
  # The thread crashes holding a stdio lock exit() waits for, the crash
  # watchdog ends the process after 40 seconds without progress
  run bash -c 'timeout -k 5 60 ./pihole-FTL crash-thread'
  printf "%s\n" "${lines[@]}"
  assert_output --partial "FTL crashed"
  assert_output --partial "FTL did not shut down after the crash, exiting now"
  assert_failure 1
}

@test "'pihole-FTL backtrace' resolves source locations when addr2line is present" {
  if ! command -v addr2line >/dev/null 2>&1; then
    skip "addr2line not installed; resolution-dependent assertion skipped"
  fi
  run bash -c './pihole-FTL backtrace'
  printf "%s\n" "${lines[@]}"
  assert_success
  # parse_args() resolves to its project-relative source location
  assert_output --partial "src/args.c"
  # addr2line is available, so the 'not installed' hint must not be printed
  refute_output --partial "addr2line is not installed"
}

@test "'pihole-FTL backtrace' prints resolve guidance when addr2line is unavailable" {
  # Hide addr2line via an empty PATH (the binary itself is launched by an
  # explicit relative path, so it still runs). The directly spawned addr2line
  # child then fails to exec and exits 127, which must be reported as
  # 'not installed' and every unresolved frame must get a copy-pasteable
  # reproducer command.
  run bash -c 'PATH="" ./pihole-FTL backtrace'
  printf "%s\n" "${lines[@]}"
  assert_success
  assert_output --partial "Backtrace ("
  assert_output --partial "addr2line is not installed"
  assert_output --partial "unresolved frame"
  assert_output --partial "addr2line -f -e"
}

@test "pihole-FTL wait-for finds a line written in two parts" {
  # The first part of the line is in the file when wait-for scans it, the rest
  # is appended once wait-for holds its inotify descriptor, i.e. after the scan
  file="$(mktemp)"
  printf 'first line\nsecond li' > "${file}"
  ./pihole-FTL wait-for 'second line' "${file}" 10 0 > /dev/null 3>&- &
  waiter=$!
  for _ in $(seq 1 100); do
    ls -l "/proc/${waiter}/fd" 2> /dev/null | grep -q "anon_inode:inotify" && break
    sleep 0.05
  done
  printf 'ne\n' >> "${file}"
  found=no
  wait "${waiter}" && found=yes
  rm -f "${file}"
  [[ "${found}" == "yes" ]]
}

# NOTE: Log validation (WARNING/ERROR/CRIT/DB checks) moved to the final
# log scan in run.sh, which runs after both BATS and pytest complete.

# Regex tests
@test "Compiled deny regex as expected" {
  run bash -c 'grep -c "Compiling deny regex 0 (DB ID 6): regex\[0-9\].ftl" /var/log/pihole/FTL.log'
  assert_line --index 0 "1"
}

@test "Compiled allow regex as expected" {
  run bash -c 'grep -c "Compiling allow regex 0 (DB ID 3): regex2" /var/log/pihole/FTL.log'
  assert_line --index 0 "1"
  run bash -c 'grep -c "Compiling allow regex 1 (DB ID 4): ^gravity-allowed" /var/log/pihole/FTL.log'
  assert_line --index 0 "1"
}

@test "Regex Test 1: \"regex7.ftl\" vs. [database regex]: MATCH" {
  run bash -c './pihole-FTL regex-test "regex7.ftl"'
  assert_success
}

@test "Regex Test 2: \"a\" vs. \"a\": MATCH" {
  run bash -c './pihole-FTL regex-test "a" "a"'
  assert_success
}

@test "Regex Test 3: \"aa\" vs. \"^[a-z]{1,3}$\": MATCH" {
  run bash -c './pihole-FTL regex-test "aa" "^[a-z]{1,3}$"'
  assert_success
}

@test "Regex Test 4: \"aaaa\" vs. \"^[a-z]{1,3}$\": NO MATCH" {
  run bash -c './pihole-FTL regex-test "aaaa" "^[a-z]{1,3}$"'
  assert_failure 2
}

@test "Regex Test 5: \"aa\" vs. \"^a(?#some comment)a$\": MATCH (comments)" {
  run bash -c './pihole-FTL regex-test "aa" "^a(?#some comment)a$"'
  assert_success
}

@test "Regex Test 6: \"abc.abc\" vs. \"([a-z]*)\.\1\": MATCH" {
  run bash -c './pihole-FTL regex-test "abc.abc" "([a-z]*)\.\1"'
  assert_success
}

@test "Regex Test 7: Complex character set: MATCH" {
  run bash -c './pihole-FTL regex-test "__abc#LMN012$x%yz789*" "[[:digit:]a-z#$%]+"'
  assert_success
}

@test "Regex Test 8: Range expression: MATCH" {
  run bash -c './pihole-FTL regex-test "!ABC-./XYZ~" "[--Z]+"'
  assert_success
}

@test "Regex Test 9: Back reference: \"aabc\" vs. \"(a)\1{1,2}\": MATCH" {
  run bash -c './pihole-FTL regex-test "aabc" "(a)\1{1,2}"'
  assert_success
}

@test "Regex Test 10: Back reference: \"foo\" vs. \"(.)\1$\": MATCH" {
  run bash -c './pihole-FTL regex-test "foo" "(.)\1$"'
  assert_success
}

@test "Regex Test 11: Back reference: \"foox\" vs. \"(.)\1$\": NO MATCH" {
  run bash -c './pihole-FTL regex-test "foox" "(.)\1$"'
  assert_failure 2
}

@test "Regex Test 12: Back reference: \"1234512345\" vs. \"([0-9]{5})\1\": MATCH" {
  run bash -c './pihole-FTL regex-test "1234512345" "([0-9]{5})\1"'
  assert_success
}

@test "Regex Test 13: Back reference: \"12345\" vs. \"([0-9]{5})\1\": NO MATCH" {
  run bash -c './pihole-FTL regex-test "12345" "([0-9]{5})\1"'
  assert_failure 2
}

@test "Regex Test 14: Complex back reference: MATCH" {
  run bash -c './pihole-FTL regex-test "cat.foo.dog---cat%dog!foo" "(cat)\.(foo)\.(dog)---\1%\3!\2"'
  assert_success
}

@test "Regex Test 15: Approximate matching, 0 errors: MATCH" {
  run bash -c './pihole-FTL regex-test "foobarzap" "foo(bar){~1}zap"'
  assert_success
}

@test "Regex Test 16: Approximate matching, 1 error (inside fault-tolerant area): MATCH" {
  run bash -c './pihole-FTL regex-test "foobrzap" "foo(bar){~1}zap"'
  assert_success
}

@test "Regex Test 17: Approximate matching, 1 error (outside fault-tolert area): NO MATCH" {
  run bash -c './pihole-FTL regex-test "foxbrazap" "foo(bar){~1}zap"'
  assert_failure 2
}

@test "Regex Test 18: Approximate matching, 0 global errors: MATCH" {
  run bash -c './pihole-FTL regex-test "foobar" "^(foobar){~1}$"'
  assert_success
}

@test "Regex Test 19: Approximate matching, 1 global error: MATCH" {
  run bash -c './pihole-FTL regex-test "cfoobar" "^(foobar){~1}$"'
  assert_success
}

@test "Regex Test 20: Approximate matching, 2 global errors: NO MATCH" {
  run bash -c './pihole-FTL regex-test "ccfoobar" "^(foobar){~1}$"'
  assert_failure 2
}

@test "Regex Test 21: Approximate matching, insert + substitute: MATCH" {
  run bash -c './pihole-FTL regex-test "oobargoobaploowap" "(foobar){+2#2~2}"'
  assert_success
}

@test "Regex Test 22: Approximate matching, insert + delete: MATCH" {
  run bash -c './pihole-FTL regex-test "3oifaowefbaoraofuiebofasebfaobfaorfeoaro" "(foobar){+1 -2}"'
  assert_success
}

@test "Regex Test 23: Approximate matching, insert + delete (insufficient): NO MATCH" {
  run bash -c './pihole-FTL regex-test "3oifaowefbaoraofuiebofasebfaobfaorfeoaro" "(foobar){+1 -1}"'
  assert_failure 2
}

@test "Regex Test 24: Useful hint for invalid regular expression \"f{x}\": Invalid contents of {}" {
  run bash -c './pihole-FTL regex-test "fbcdn.net" "f{x}"'
  assert_line --index 1 "Invalid regex CLI filter \"f{x}\": Invalid contents of {}"
  assert_failure 1
}

@test "Regex Test 25: Useful hint for invalid regular expression \"a**\": Invalid use of repetition operators" {
  run bash -c './pihole-FTL regex-test "fbcdn.net" "a**"'
  assert_line --index 1 "Invalid regex CLI filter \"a**\": Invalid use of repetition operators"
  assert_failure 1
}

@test "Regex Test 26: Useful hint for invalid regular expression \"x\\\": Trailing backslash" {
  run bash -c './pihole-FTL regex-test "fbcdn.net" "x\\"'
  assert_line --index 1 "Invalid regex CLI filter \"x\\\": Trailing backslash"
  assert_failure 1
}

@test "Regex Test 27: Useful hint for invalid regular expression \"[\": Missing ']'" {
  run bash -c './pihole-FTL regex-test "fbcdn.net" "["'
  assert_line --index 1 "Invalid regex CLI filter \"[\": Missing ']'"
  assert_failure 1
}

@test "Regex Test 28: Useful hint for invalid regular expression \"(\": Missing ')'" {
  run bash -c './pihole-FTL regex-test "fbcdn.net" "("'
  assert_line --index 1 "Invalid regex CLI filter \"(\": Missing ')'"
  assert_failure 1
}

@test "Regex Test 29: Useful hint for invalid regular expression \"{1\": Missing '}'" {
  run bash -c './pihole-FTL regex-test "fbcdn.net" "{1"'
  assert_line --index 1 "Invalid regex CLI filter \"{1\": Missing '}'"
  assert_failure 1
}

@test "Regex Test 30: Useful hint for invalid regular expression \"[[.foo.]]\": Unknown collating element" {
  run bash -c './pihole-FTL regex-test "fbcdn.net" "[[.foo.]]"'
  assert_line --index 1 "Invalid regex CLI filter \"[[.foo.]]\": Unknown collating element"
  assert_failure 1
}

@test "Regex Test 31: Useful hint for invalid regular expression \"[[:foobar:]]\": Unknown character class name" {
  run bash -c './pihole-FTL regex-test "fbcdn.net" "[[:foobar:]]"'
  assert_line --index 1 "Invalid regex CLI filter \"[[:foobar:]]\": Unknown character class name"
  assert_failure 1
}

@test "Regex Test 32: Useful hint for invalid regular expression \"(a)\\2\": Invalid back reference" {
  run bash -c './pihole-FTL regex-test "fbcdn.net" "(a)\\2"'
  assert_line --index 1 "Invalid regex CLI filter \"(a)\\2\": Invalid back reference"
  assert_failure 1
}

@test "Regex Test 33: Useful hint for invalid regular expression \"[g-1]\": Invalid character range" {
  run bash -c './pihole-FTL regex-test "fbcdn.net" "[g-1]"'
  assert_line --index 1 "Invalid regex CLI filter \"[g-1]\": Invalid character range"
  assert_failure 1
}

@test "Regex Test 34: Quiet mode: Match = Return code 0, nothing else" {
  run bash -c './pihole-FTL -q regex-test "fbcdn.net" "f"'
  assert_success
}

@test "Regex Test 35: Quiet mode: Invalid regex = Return code 1, with error message" {
  run bash -c './pihole-FTL -q regex-test "fbcdn.net" "g{x}"'
  assert_line --index 0 "Invalid regex CLI filter \"g{x}\": Invalid contents of {}"
  assert_failure 1
}

@test "Regex Test 36: Quiet mode: No Match = Return code 2, nothing else" {
  run bash -c './pihole-FTL -q regex-test "fbcdn.net" "g"'
  assert_failure 2
}

@test "Regex Test 37: Option \";querytype=A\" working as expected (ONLY matching A queries)" {
  run bash -c 'dig A regex-A @127.0.0.1'
  run bash -c 'dig A regex-A @127.0.0.1 +short'
  assert_line --index 0 "0.0.0.0"
  run bash -c 'dig AAAA regex-A @127.0.0.1'
  run bash -c 'dig AAAA regex-A @127.0.0.1 +short'
  # refute_line --index 0 "::" Would be more exact, but a BATS bug causes this to error (https://github.com/bats-core/bats-assert/issues/91)
  refute_output "::"
}

@test "Regex Test 38: Option \";querytype=!A\" working as expected (NOT matching A queries)" {
  run bash -c 'dig A regex-notA @127.0.0.1'
  run bash -c 'dig A regex-notA @127.0.0.1 +short'
  # refute_line --index 0 "0.0.0.0" Would be more exact, but a BATS bug causes this to error (https://github.com/bats-core/bats-assert/issues/91)
  refute_output "0.0.0.0"
  run bash -c 'dig AAAA regex-notA @127.0.0.1'
  run bash -c 'dig AAAA regex-notA @127.0.0.1 +short'
  assert_line --index 0 "::"
}

@test "Regex Test 39: Option \";invert\" working as expected (match is inverted)" {
  run bash -c './pihole-FTL -q regex-test "f" "g;invert"'
  assert_success
  run bash -c './pihole-FTL -q regex-test "g" "g;invert"'
  assert_failure 2
}

@test "Regex Test 40: Option \";querytype\" sanity checks" {
  run bash -c './pihole-FTL regex-test "f" g\;querytype=!A\;querytype=A'
  assert_line --partial "Overwriting previous querytype setting (multiple \"querytype=...\" found)"
}

@test "Regex Test 41: Option \"^;reply=NXDOMAIN\" working as expected" {
  run bash -c 'dig A regex-NXDOMAIN @127.0.0.1'
  assert_output --partial "status: NXDOMAIN"
}

@test "Regex Test 42: Option \"^;reply=NODATA\" working as expected" {
  run bash -c 'dig A regex-NODATA @127.0.0.1'
  assert_output --partial "status: NOERROR"
}

@test "Regex Test 43: Option \";reply=REFUSED\" working as expected" {
  run bash -c 'dig A regex-REFUSED @127.0.0.1'
  assert_output --partial "status: REFUSED"
}

@test "Regex Test 44: Option \";reply=1.2.3.4\" working as expected" {
  run bash -c 'dig A regex-REPLYv4 @127.0.0.1 +short'
  assert_line --index 0 "1.2.3.4"
  run bash -c 'dig AAAA regex-REPLYv4 @127.0.0.1 +short'
  assert_line --index 0 "::"
}

@test "Regex Test 45: Option \";reply=fe80::1234\" working as expected" {
  run bash -c 'dig A regex-REPLYv6 @127.0.0.1 +short'
  assert_line --index 0 "0.0.0.0"
  run bash -c 'dig AAAA regex-REPLYv6 @127.0.0.1 +short'
  assert_line --index 0 "fe80::1234"
}

@test "Regex Test 46: Option \";reply=1.2.3.4;reply=fe80::1234\" working as expected" {
  run bash -c 'dig A regex-REPLYv46 @127.0.0.1 +short'
  assert_line --index 0 "1.2.3.4"
  run bash -c 'dig AAAA regex-REPLYv46 @127.0.0.1 +short'
  assert_line --index 0 "fe80::1234"
}

@test "Regex Test 47: Option \";querytype=A\" reported on CLI" {
  run bash -c './pihole-FTL regex-test "f" f\;querytype=A'
  assert_success
  assert_line --partial --index 5 "- A"
}

@test "Regex Test 48: Option \";querytype=!TXT\" reported on CLI" {
  run bash -c './pihole-FTL regex-test "f" f\;querytype=!TXT'
  assert_success
  refute_line --partial "- TXT"
}

@test "Regex Test 49: Option \";reply=NXDOMAIN\" reported on CLI" {
  run bash -c './pihole-FTL regex-test "f" f\;reply=NXDOMAIN'
  assert_success
  assert_line --index 4 "    Hint: This regex forces reply type NXDOMAIN"
}

@test "Regex Test 50: Option \";invert\" reported on CLI" {
  run bash -c './pihole-FTL regex-test "f" g\;invert'
  assert_success
  assert_line --index 4 "    Hint: This regex is inverted"
}

@test "Regex Test 51: Option \";querytype=A,HTTPS\" reported on CLI" {
  run bash -c './pihole-FTL regex-test "f" f\;querytype=A,HTTPS'
  assert_success
  assert_line --partial --index 5 "- A"
  assert_line --partial --index 6 "- HTTPS"

  # A list of all types is used to its end
  run bash -c './pihole-FTL regex-test "f" f\;querytype=A,AAAA,ANY,SRV,SOA,PTR,TXT,NAPTR,MX,DS,RRSIG,DNSKEY,NS,OTHER,SVCB,HTTPS'
  assert_success
  assert_line --partial "- SVCB"
  assert_line --partial "- HTTPS"
}

@test "Regex Test 52: Option \";querytype=ANY,HTTPS,SVCB;reply=refused\" working as expected (ONLY matching ANY, HTTPS or SVCB queries)" {
  run bash -c 'dig A regex-multiple.ftl @127.0.0.1'
  assert_output --partial "status: NOERROR"
  run bash -c 'dig AAAA regex-multiple.ftl @127.0.0.1'
  assert_output --partial "status: NOERROR"
  run bash -c 'dig SVCB regex-multiple.ftl @127.0.0.1'
  assert_output --partial "status: REFUSED"
  run bash -c 'dig HTTPS regex-multiple.ftl @127.0.0.1'
  assert_output --partial "status: REFUSED"
  run bash -c 'dig ANY regex-multiple.ftl @127.0.0.1'
  assert_output --partial "status: REFUSED"
}

@test "Regex Test 53: Option \";querytype=!ANY,HTTPS,SVCB;reply=refused\" working as expected (NOT matching ANY, HTTPS or SVCB queries)" {
  run bash -c 'dig A regex-notMultiple.ftl @127.0.0.1'
  assert_output --partial "status: REFUSED"
  run bash -c 'dig AAAA regex-notMultiple.ftl @127.0.0.1'
  assert_output --partial "status: REFUSED"
  run bash -c 'dig SVCB regex-notMultiple.ftl @127.0.0.1'
  assert_output --partial "status: NOERROR"
  run bash -c 'dig HTTPS regex-notMultiple.ftl @127.0.0.1'
  assert_output --partial "status: NOERROR"
  run bash -c 'dig ANY regex-notMultiple.ftl @127.0.0.1'
  assert_output --partial "status: NOERROR"
}

@test "Regex Test 54: Approximate matching, independent sibling scopes: MATCH" {
  run bash -c './pihole-FTL regex-test "abcd" "(a){~1}(b){~1}(c){~1}(d){~1}"'
  assert_success
}

@test "Regex Test 55: Approximate matching, nesting at the supported limit: MATCH" {
  run bash -c './pihole-FTL regex-test "a" "(((a){~1}){~1}){~1}"'
  assert_success
}

@test "Regex Test 56: Approximate matching, nesting beyond the supported limit: Invalid regexp" {
  run bash -c './pihole-FTL regex-test "a" "((((a){~1}){~1}){~1}){~1}"'
  assert_line --index 1 "Invalid regex CLI filter \"((((a){~1}){~1}){~1}){~1}\": Invalid regexp"
  assert_failure 1
}

@test "Regex Test 57: Approximate matching, bounded repetition with parameters: MATCH" {
  run bash -c './pihole-FTL regex-test "bbbb" "((b){2,2,~0}){2,2,~0}"'
  assert_success
}

@test "Regex Test 58: Back-reference inside an unbounded repetition is rejected" {
  run bash -c './pihole-FTL regex-test "aaaa" "((a?)\2)*"'
  assert_line --index 1 "Invalid regex CLI filter \"((a?)\2)*\": Back-reference inside an unbounded repetition is not supported"
  assert_failure 1
}

@test "Regex Test 59: Back-reference outside a repeated group still works: MATCH" {
  run bash -c './pihole-FTL regex-test "ababab" "(ab)+\1"'
  assert_success
}

@test "Regex Test 60: Approximate matching, position with merged parameters: MATCH" {
  run bash -c './pihole-FTL regex-test "a" ".{#1}{+1}"'
  assert_success
}

@test "Regex Test 61: Approximate matching, deletion entering a nested scope: MATCH" {
  run bash -c './pihole-FTL regex-test "a" "^(ab(c){~1}){~1}$"'
  assert_success
}

@test "Regex Test 62: Approximate matching, one error in each adjacent scope: MATCH" {
  run bash -c './pihole-FTL regex-test "gogle-facebok.com" "(google){~1}(-facebook){~1}"'
  assert_success
}

@test "Regex Test 63: Approximate matching, two errors in one adjacent scope: NO MATCH" {
  run bash -c './pihole-FTL regex-test "google-facebk.com" "(google){~1}(-facebook){~1}"'
  assert_failure 2
}

@test "Regex Test 64: Approximate matching, one error in each repetition: MATCH" {
  run bash -c './pihole-FTL regex-test "axax" "^((ab){~1}){2}$"'
  assert_success
}

@test "Regex Test 65: Useful hint for invalid regular expression \"[[:alpha:\": Missing ']'" {
  run bash -c './pihole-FTL regex-test "fbcdn.net" "[[:alpha:"'
  assert_line --index 1 "Invalid regex CLI filter \"[[:alpha:\": Missing ']'"
  assert_failure 1
}

@test "Regex Test 66: Useful hint for invalid regular expression \"[[:digit:x]\": Missing ']'" {
  run bash -c './pihole-FTL regex-test "fbcdn.net" "[[:digit:x]"'
  assert_line --index 1 "Invalid regex CLI filter \"[[:digit:x]\": Missing ']'"
  assert_failure 1
}

@test "Regex Test 67: Back-reference followed by an assertion: MATCH" {
  run bash -c './pihole-FTL regex-test "x-a-a" "(-a)\1\>"'
  assert_success
}

@test "Regex Test 68: Repetitions expanding too much are refused before compiling" {
  for re in '(((){255}){255}){255}' '((a{255}){255}){255}' '(x?{127}){127}' 'x?{5}{5}{5}{5}{5}{5}{5}{5}' '(?#[)(((){255}){255}){255}]' '\Q[\E(((){255}){255}){255}]'; do
    run ./pihole-FTL regex-test "fbcdn.net" "${re}"
    assert_line --index 1 "Invalid regex CLI filter \"${re}\": Repetitions expand too much"
    assert_failure 1
  done
}

@test "Regex Test 69: Long chain of optional atoms is refused before compiling" {
  re="$(printf 'x?%.0s' {1..600})"
  run ./pihole-FTL regex-test "fbcdn.net" "${re}"
  assert_line --index 1 "Invalid regex CLI filter \"${re}\": Regex is too complex"
  assert_failure 1
}

@test "Regex Test 70: Long regex with bounded repetitions: MATCH" {
  run bash -c './pihole-FTL regex-test "abc.d-e.example.com" "^([a-z0-9-]{1,63}\.){1,10}example\.com$"'
  assert_success
}

@test "API addresses reported correctly by CHAOS TXT domain.api.ftl" {
  run bash -c 'dig CHAOS TXT domain.api.ftl +short @127.0.0.1'
  assert_line --index 0 '"http://pi.hole:80/api/" "https://pi.hole:443/api/" "https://pi.hole:9443/api/"'
}

@test "API addresses reported correctly by CHAOS TXT local.api.ftl" {
  run bash -c 'dig CHAOS TXT local.api.ftl +short @127.0.0.1'
  assert_line --index 0 '"http://127.0.0.1:80/api/" "https://127.0.0.1:443/api/" "http://[::1]:80/api/" "https://[::1]:443/api/" "https://127.0.0.1:9443/api/"'
}

@test "API addresses reported by CHAOS TXT api.ftl identical to domain.api.ftl" {
  run bash -c 'dig CHAOS TXT api.ftl +short @127.0.0.1'
  api="${lines[0]}"
  run bash -c 'dig CHAOS TXT domain.api.ftl +short @127.0.0.1'
  domain_api="${lines[0]}"
  assert_equal "${api}" "${domain_api}"
}

# "ldd" prints library dependencies and the used interpreter for a given program
#
# Dependencies on shared libraries are displayed like
#    libm.so.6 => /lib/x86_64-linux-gnu/libm.so.6 (0x00007fa7d28be000)
#
# In this test, we use ldd and check for the dependency arrow "=>" to check if
# our generated binary depends on shared libraries in the way we expect it to

@test "Dependence on shared libraries" {
  run bash -c 'ldd ./pihole-FTL'
  if [ "${STATIC}" != "true" ]; then
    assert_line --partial  "=>"
  else
    refute_line --partial "=>"
  fi
}

# "file" determines the file type of our generated binary
#
# We use its ability to test whether a specific interpreter is
# required by the given executable. What the interpreter is, is not
# really well documented in "man elf(5)", however, one can say that
# the interpreter is a program that finds and loads the shared
# libraries needed by a program, prepares the program to run, and then
# runs it.
#
# In this test, we use "file" to confirm the absence of the dependence
# on an interpreter for the static binary.

@test "Dependence on specific interpreter" {
  run bash -c 'file ./pihole-FTL'
  if [ "${STATIC}" != "true" ]; then
    assert_line --partial  "interpreter"
  else
    refute_line --partial "interpreter"
  fi
}

@test "Compiler version is correctly reported on startup" {
  compiler_version="$(${CC} --version | head -n1)" && export compiler_version
  run bash -c 'grep "Compiled for" /var/log/pihole/FTL.log'
  printf "Output: %s\n\$CC: %s\nVersion: %s\n" "${lines[@]:-not set}" "${CC:-not set}" "${compiler_version:-not set}"
  assert_line --partial --index 0 "using ${compiler_version}"
}

@test "No errors on setting busy handlers for the databases" {
  run bash -c 'grep -c "Cannot set busy handler" /var/log/pihole/FTL.log'
  assert_line --index 0 "0"
}

@test "Blocking status is correctly logged in pihole.log" {
  run bash -c 'grep -c "gravity blocked gravity.ftl is 0.0.0.0" /var/log/pihole/pihole.log'
  assert_line --index 0 "4"
}

@test "pihole.log lines carry the PID of the process that logged them" {
  # gravity.ftl was queried over UDP and over TCP above; the TCP query is
  # logged by a forked child
  run bash -c "grep -E '^[A-Z][a-z]{2} [ 0-9][0-9] [0-9]{2}:[0-9]{2}:[0-9]{2} dnsmasq\[[0-9]+\]: .*query\[A\] gravity\.ftl from ' /var/log/pihole/pihole.log | sed -E 's/^.{15} dnsmasq\[([0-9]+)\]: .*/\1/' | sort -u"
  assert_line "$(cat /run/pihole-FTL.pid)"
  assert [ "${#lines[@]}" -ge 2 ]
}

# NOTE: HTTP 404 tests moved to pytest (test/api/test_api.py)

@test "LUA: Interpreter returns FTL version" {
  run bash -c './pihole-FTL lua -e "print(pihole.ftl_version())"'
  assert_line --partial --index 0 "v"
}

@test "LUA: Interpreter loads and enabled bundled library \"inspect\"" {
  run bash -c './pihole-FTL lua -e "print(inspect(inspect))"'
  assert_line --partial '_DESCRIPTION = "human-readable representations of tables'
  assert_line --partial '_VERSION = "inspect.lua 3.1.0"'
}

@test "LUA: pihole.fileversion() returns the full modification time" {
  # 2100-01-01 does not fit into a 32-bit integer
  touch -d @4102444800 /tmp/fileversion.js
  run bash -c './pihole-FTL lua -e "print(pihole.fileversion(\"/tmp/fileversion.js\"))"'
  rm -f /tmp/fileversion.js
  assert_line --index 0 "/tmp/fileversion.js?v=4102444800"
}

@test "EDNS(0) analysis working as expected" {
  # Get number of lines in the log before the test
  before="$(grep -c ^ /var/log/pihole/FTL.log)"

  # Run test command
  #                                  CLIENT SUBNET          COOKIE                       MAC HEX                     MAC TEXT                                          CPE-ID
  run bash -c 'dig localhost +short +subnet=192.168.1.1/32 +ednsopt=10:1122334455667788 +ednsopt=65001:000102030405 +ednsopt=65073:41413A42423A43433A44443A45453A4646 +ednsopt=65074:414243444546 @127.0.0.1'
  assert_line --index 0 "127.0.0.1"
  assert_success

  # Get number of lines in the log after the test
  after="$(grep -c ^ /var/log/pihole/FTL.log)"

  # Extract relevant log lines
  log="$(sed -n "${before},${after}p" /var/log/pihole/FTL.log)"
  printf "%s\n" "${log}"

  # Start actual test
  run bash -c "grep -c \"EDNS0: CLIENT SUBNET: 192.168.1.1/32\"" <<< "${log}"
  assert_line --index 0 "1"
  run bash -c "grep -c \"EDNS0: COOKIE (client-only): 1122334455667788\"" <<< "${log}"
  assert_line --index 0 "1"
  run bash -c "grep -c \"EDNS0: MAC address (BYTE format): 00:01:02:03:04:05\"" <<< "${log}"
  assert_line --index 0 "1"
  run bash -c "grep -c \"EDNS0: MAC address (TEXT format): AA:BB:CC:DD:EE:FF\"" <<< "${log}"
  assert_line --index 0 "1"
  run bash -c "grep -c \"EDNS0: CPE-ID (payload size 6): \\\"ABCDEF\\\" (0x41 0x42 0x43 0x44 0x45 0x46)\"" <<< "${log}"
  assert_line --index 0 "1"
}

@test "EDNS(0) option longer than its OPT RR in a query is not a warning" {
  before="$(grep -c ^ /var/log/pihole/FTL.log)"

  # COOKIE option claiming 8 bytes in an OPT RR with RDLEN 8 (4 + 4 bytes).
  # Without a question the query is not counted, keeping the pytest totals.
  python3 -c '
import socket, struct
q = struct.pack(">HHHHHH", 0x4242, 0x0100, 0, 0, 0, 1)
opt = b"\x00" + struct.pack(">HHIH", 41, 1232, 0, 8) + b"\x00\x0a\x00\x08" + b"\x01" * 4
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(1)
s.sendto(q + opt, ("127.0.0.1", 53))
try:
    s.recv(4096)
except socket.timeout:
    pass'

  log="$(sed -n "${before},\$p" /var/log/pihole/FTL.log)"
  run bash -c "grep -c \"Found malicious EDNS payload\"" <<< "${log}"
  assert_line --index 0 "1"
  run bash -c "grep -c \"WARNING: Found malicious EDNS payload\"" <<< "${log}"
  assert_line --index 0 "0"
}

@test "EDNS(0) MAC groups ECS addresses in network table" {
  mac="02:00:00:00:00:01"
  ipv4="192.168.47.97"
  ipv6="fe80::b167:af1e:968b:dead"

  seed="INSERT INTO network (hwaddr, interface, firstSeen, lastQuery, numQueries) VALUES ('ip-${ipv4}', 'test', 0, 0, 0); INSERT INTO network_addresses (network_id, ip) SELECT id, '${ipv4}' FROM network WHERE hwaddr = 'ip-${ipv4}';"
  run ./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db "${seed}"
  assert_success

  before="$(grep -c ^ /var/log/pihole/FTL.log)"
  run bash -c "dig localhost +short +subnet=${ipv4}/32 +ednsopt=65001:020000000001 @127.0.0.1"
  assert_line --index 0 "127.0.0.1"
  assert_success
  after="$(grep -c ^ /var/log/pihole/FTL.log)"
  run bash -c "sed -n \"${before},${after}p\" /var/log/pihole/FTL.log"
  assert_line --partial "**** new UDP IPv4 query[A] query \"localhost\" from lo/${ipv4}#53 "

  before="$(grep -c ^ /var/log/pihole/FTL.log)"
  run bash -c "dig localhost +short +subnet=${ipv6}/128 +ednsopt=65001:020000000001 @127.0.0.1"
  assert_line --index 0 "127.0.0.1"
  assert_success
  after="$(grep -c ^ /var/log/pihole/FTL.log)"
  run bash -c "sed -n \"${before},${after}p\" /var/log/pihole/FTL.log"
  assert_line --partial "**** new UDP IPv4 query[A] query \"localhost\" from lo/${ipv6}#53 "

  kill -SIGRTMIN+5 "$(cat /run/pihole-FTL.pid)"

  query="SELECT lower(n.hwaddr) || '|' || a.ip FROM network AS n JOIN network_addresses AS a ON a.network_id = n.id WHERE a.ip IN ('${ipv4}', '${ipv6}') ORDER BY a.ip; SELECT 'mac_rows=' || count(*) FROM network WHERE lower(hwaddr) = '${mac}'; SELECT 'mock_rows=' || count(*) FROM network WHERE lower(hwaddr) IN ('ip-${ipv4}', 'ip-${ipv6}');"
  expected="${mac}|${ipv4}"$'\n'"${mac}|${ipv6}"$'\n'"mac_rows=1"$'\n'"mock_rows=0"
  for _ in $(seq 1 30); do
    result="$(./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db "${query}")"
    [[ "${result}" == "${expected}" ]] && break
    sleep 0.1
  done

  run ./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db "${query}"
  assert_output "${expected}"
}

@test "Missing capabilities are listed in the web interface" {
  # FTL runs with CAP_NET_BIND_SERVICE only, see test/run.sh
  run bash -c "curl -s 127.0.0.1/api/info/messages | jq -r '.messages[] | select(.type == \"CAPABILITY\") | .plain'"
  assert_success
  assert_line "Linux capability CAP_CHOWN is not available, needed for taking ownership of the files FTL creates"
  assert_line "Linux capability CAP_SYS_NICE is not available, needed for raising the process priority set in misc.nice"
  refute_line --partial "CAP_NET_BIND_SERVICE"
}

@test "Message truncation is detected at exactly the buffer size" {
  # "dnsmasq: " + message renders to 1024 (truncated) and 1023 bytes (fits) in plain[1024]
  pad="$(head -c 999 /dev/zero | tr '\0' a)"
  run ./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db "INSERT INTO message (timestamp, type, message) VALUES (strftime('%s','now'), 'DNSMASQ_WARN', 'truncation-test-${pad}'), (strftime('%s','now'), 'DNSMASQ_WARN', 'truncation-test-${pad:1}');"
  assert_success

  before="$(grep -c ^ /var/log/pihole/FTL.log)"
  run bash -c 'curl -s 127.0.0.1/api/info/messages'
  assert_success
  after="$(grep -c ^ /var/log/pihole/FTL.log)"
  run bash -c "sed -n \"${before},${after}p\" /var/log/pihole/FTL.log | grep 'Buffer too small to hold'"
  assert_line --index 0 --partial "format_dnsmasq_warn_message(): Buffer too small to hold plain message"
  assert_equal "${#lines[@]}" 1

  run ./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db "DELETE FROM message WHERE message LIKE 'truncation-test-%';"
  assert_success
}

@test "Local interfaces are added to the network table" {
  # Use the first interface with a hardware address, fall back to lo
  iface="lo"
  for dir in /sys/class/net/*; do
    [[ "$(basename "${dir}")" != "lo" && -s "${dir}/address" ]] || continue
    iface="$(basename "${dir}")"
    break
  done
  mac="$(cat "/sys/class/net/${iface}/address")"
  addr="$(curl -s 127.0.0.1/api/network/interfaces | jq -r ".interfaces[] | select(.name == \"${iface}\") | .addresses[0].address")"
  [[ -n "${mac}" && -n "${addr}" && "${addr}" != "null" ]]

  kill -SIGRTMIN+5 "$(cat /run/pihole-FTL.pid)"

  query="SELECT n.interface || '|' || a.ip FROM network AS n JOIN network_addresses AS a ON a.network_id = n.id WHERE lower(n.hwaddr) = lower('${mac}') AND a.ip = '${addr}';"
  expected="${iface}|${addr}"
  for _ in $(seq 1 30); do
    result="$(./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db "${query}")"
    [[ "${result}" == "${expected}" ]] && break
    sleep 0.1
  done

  run ./pihole-FTL sqlite3 /etc/pihole/pihole-FTL.db "${query}"
  assert_output "${expected}"
}

@test "alias-client is imported and used for configured client" {
  run bash -c 'grep -c "Added alias-client \"some-aliasclient\" (aliasclient-0) with FTL ID 0" /var/log/pihole/FTL.log'
  assert_line --index 0 "1"
  run bash -c 'grep -c "Aliasclient ID 127.0.0.6 -> 0" /var/log/pihole/FTL.log'
  assert_line --index 0 "1"
  run bash -c 'grep -c "Client .* (127.0.0.6) IS  managed by this alias-client, adding counts" /var/log/pihole/FTL.log'
  assert_line --index 0 "1"
}

@test "EDNS(0) ECS skipped for loopback address (IPv4)" {
  # Get number of lines in the log before the test
  before="$(grep -c ^ /var/log/pihole/FTL.log)"

  # Run test command
  run bash -c 'dig localhost +short +subnet=127.0.0.1/32 @127.0.0.1'
  assert_line --index 0 "127.0.0.1"
  assert_success

  # Get number of lines in the log after the test
  after="$(grep -c ^ /var/log/pihole/FTL.log)"

  # Extract relevant log lines
  run bash -c "sed -n \"${before},${after}p\" /var/log/pihole/FTL.log"
  assert_line --partial "EDNS0: CLIENT SUBNET: Skipped 127.0.0.1/32 (IPv4 loopback address)"
}

@test "EDNS(0) ECS skipped for loopback address (IPv6)" {
  # Get number of lines in the log before the test
  before="$(grep -c ^ /var/log/pihole/FTL.log)"

  # Run test command
  run bash -c 'dig localhost +short +subnet=::1/128 @127.0.0.1'
  assert_line --index 0 "127.0.0.1"
  assert_success

  # Get number of lines in the log after the test
  after="$(grep -c ^ /var/log/pihole/FTL.log)"

  # Extract relevant log lines
  run bash -c "sed -n \"${before},${after}p\" /var/log/pihole/FTL.log"
  assert_line --partial "EDNS0: CLIENT SUBNET: Skipped ::1/128 (IPv6 loopback address)"
}

@test "Embedded SQLite3 shell available and functional" {
  run bash -c './pihole-FTL sqlite3 -help'
  assert_line --index 0 "Usage: sqlite3 [OPTIONS] [FILENAME [SQL...]]"
}

@test "Embedded SQLite3 shell is called for .db file" {
  run bash -c './pihole-FTL abc.db ".version"'
  assert_line --partial --index 0 "SQLite 3."
}

@test "Embedded SQLite3 shell prints FTL version in interactive mode" {
  # shell.c contains a call to print_FTL_version
  run bash -c "echo -e '.quit\n' | ./pihole-FTL sqlite3 -interactive"
  assert_line --partial --index 0 "Pi-hole FTL"
}

@test "Embedded SQLite3 shell ignores .sqliterc \"-ni\"" {
  # Install .sqliterc file at current home directory
  cp test/sqliterc ~/.sqliterc
  run bash -c "./pihole-FTL sqlite3 /etc/pihole/gravity.db \"SELECT value FROM info WHERE property = 'abp_domains';\""
  refute_line --index 0 "1"
  run bash -c "./pihole-FTL sqlite3 -ni /etc/pihole/gravity.db \"SELECT value FROM info WHERE property = 'abp_domains';\""
  assert_line --index 0 "1"
  rm ~/.sqliterc
}

@test "Embedded SQLite3 shell reports the disk usage" {
  run bash -c "./pihole-FTL sqlite3 -ni /etc/pihole/gravity.db .diskused"
  assert_line --partial "Database storage utilization report"
}

@test "Embedded LUA engine is called for .lua file" {
  echo 'print("Hello from LUA")' > abc.lua
  run bash -c './pihole-FTL abc.lua'
  assert_line --index 0 "Hello from LUA"
  rm abc.lua
}

@test "Pi-hole PTR generation check" {
  run bash -c "bash test/hostnames.sh | tee ptr.log"
  refute_line --partial "ERROR"
}

@test "No missing config items in pihole.toml" {
  run bash -c 'grep "DEBUG_CONFIG: " /var/log/pihole/FTL.log'
  run bash -c 'grep "DEBUG_CONFIG: " /var/log/pihole/FTL.log | grep -c "DOES NOT EXIST"'
  assert_line --index 0 "0"
}

@test "Check dnsmasq warnings in source code" {
  run bash -c "bash test/dnsmasq_warnings.sh"
  refute_output

}

@test "Pi-hole use interface-dependent replies for pi.hole" {
  run bash -c "dig A pi.hole +short @127.0.0.1"
  assert_line --index 0 "127.0.0.1"

  run bash -c "dig AAAA pi.hole +short @127.0.0.1"
  assert_line --index 0 "::1"
}

@test "Pi-hole uses interface-dependent replies inside CNAME chains" {
  run bash -c "dig A pihole.mydomain.net +short @127.0.0.1"
  assert_line --index 0 "pi.hole."
  assert_line --index 1 "127.0.0.1"

  run bash -c "dig AAAA pihole.mydomain.net +short @127.0.0.1"
  assert_line --index 0 "pi.hole."
  assert_line --index 1 "::1"
}

@test "Pi-hole returns HTTPS RR for pi.hole" {
  # IPv4: advertises both HTTPS ports bound on IPv4 (443 and 9443); 9444 is
  # bound to a non-local test address and must not be advertised
  run bash -c "dig HTTPS pi.hole @127.0.0.1 +short"
  assert_line "1 . alpn=\"h2,h3\" port=443"
  assert_line "1 . alpn=\"h2,h3\" port=9443"
  refute_output --partial "port=9444"

  # Authoritative answer, synthesized (consistent with A/AAAA replies for pi.hole)
  run bash -c "dig HTTPS pi.hole @127.0.0.1"
  assert_output --partial "status: NOERROR"
  assert_output --partial "flags: qr aa rd ra;"
  assert_output --partial "ANSWER: 2,"
  assert_output --partial "EDE: 29"

  # IPv6: 9443 is IPv4-only, so it must not be advertised to IPv6 queries
  run bash -c "dig HTTPS pi.hole @::1 +short"
  assert_line "1 . alpn=\"h2,h3\" port=443"
  refute_output --partial "port=9443"
  refute_output --partial "port=9444"

  # TCP gets the same address-scoped answer
  run bash -c "dig +tcp HTTPS pi.hole @127.0.0.1 +short"
  assert_line "1 . alpn=\"h2,h3\" port=443"
  assert_line "1 . alpn=\"h2,h3\" port=9443"
  refute_output --partial "port=9444"

  # Case-insensitive and trailing-dot forms match
  run bash -c "dig HTTPS PI.HOLE @127.0.0.1 +short"
  assert_line "1 . alpn=\"h2,h3\" port=443"
  assert_line "1 . alpn=\"h2,h3\" port=9443"
  run bash -c "dig HTTPS pi.hole. @127.0.0.1 +short"
  assert_line "1 . alpn=\"h2,h3\" port=443"
  assert_line "1 . alpn=\"h2,h3\" port=9443"

  # Local hostname is also answered
  run bash -c "dig HTTPS $(hostname) @127.0.0.1 +short"
  assert_line "1 . alpn=\"h2,h3\" port=443"
  assert_line "1 . alpn=\"h2,h3\" port=9443"

  # SVCB for pi.hole is not synthesized as an HTTPS answer
  run bash -c "dig SVCB pi.hole @127.0.0.1 +short"
  refute_output --partial "alpn="
  refute_output --partial "port="
}

@test "Pi-hole uses dns.reply.host.IPv4/6 for pi.hole" {
  # Set the reply for pi.hole to custom IPv4 and IPv6 addresses
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c 'curl -s -X PATCH http://127.0.0.1/api/config -d "{\"config\":{\"dns\":{\"reply\":{\"host\":{\"force4\":true,\"IPv4\":\"10.100.0.10\",\"force6\":true,\"IPv6\":\"fe80::10\"}}}}}"'

  # Wait for change to be applied
  run bash -c "./pihole-FTL wait-for 'INFO: Config file written to /etc/pihole/pihole.toml' /var/log/pihole/FTL.log 5 $logsize_before"
  assert_success

  run bash -c "dig A pi.hole +short @127.0.0.1"
  assert_line --index 0 "10.100.0.10"
  run bash -c "dig AAAA pi.hole +short @127.0.0.1"
  assert_line --index 0 "fe80::10"

  run bash -c "dig A pi.hole @127.0.0.1 | grep 'EDE: '"
  assert_line --partial --index 0 "EDE: 29: (synthesized)"
  assert_line --index 1 ""
  run bash -c "dig AAAA pi.hole @127.0.0.1 | grep 'EDE: '"
  assert_line --partial --index 0 "EDE: 29: (synthesized)"
  assert_line --index 1 ""
}

@test "A TCP worker forked during a config write does not keep pihole.toml.lock" {
  # dnsmasq forks a worker per TCP connection. One forked while FTL has the
  # lock file open must not hold the lock after the write is done, else every
  # later config write waits for that worker to exit
  run bash -c "python3 test/toml_lock_fork.py"
  printf "%s\n" "${lines[@]}"
  assert_output "free"
}

@test "Repeated configuration changes without If-Match warn once for the same client" {
  # The reply address and both changes to boxed above came from loopback.
  run grep -cF "API client 127.0.0.1 changed the configuration without If-Match" /var/log/pihole/webserver.log
  assert_output "1"
}

@test "A config backup gets the mode of the original file" {
  # Both PATCHes above went through the running FTL, the restore copied the
  # file written for the first one into config_backups/
  assert_equal "$(stat -c '%a' /etc/pihole/config_backups/pihole.toml.1)" "$(stat -c '%a' /etc/pihole/pihole.toml)"
}

@test "Pi-hole uses dns.reply.host.IPv4/6 replies inside CNAME chains" {
  run bash -c "dig A pihole.mydomain.net +short @127.0.0.1"
  assert_line --index 0 "pi.hole."
  assert_line --index 1 "10.100.0.10"

  run bash -c "dig AAAA pihole.mydomain.net +short @127.0.0.1"
  assert_line --index 0 "pi.hole."
  assert_line --index 1 "fe80::10"
}

@test "Pi-hole uses dns.reply.host.IPv4/6 for hostname" {
  run bash -c "dig A $(hostname) +short @127.0.0.1"
  assert_line --index 0 "10.100.0.10"
  run bash -c "dig AAAA $(hostname) +short @127.0.0.1"
  assert_line --index 0 "fe80::10"

  run bash -c "dig A $(hostname) @127.0.0.1 | grep 'EDE: '"
  assert_line --partial --index 0 "EDE: 29: (synthesized)"
  assert_line --index 1 ""
  run bash -c "dig AAAA $(hostname) @127.0.0.1 | grep 'EDE: '"
  assert_line --partial --index 0 "EDE: 29: (synthesized)"
  assert_line --index 1 ""
}

@test "Pi-hole uses dns.reply.blocking.IPv4/6 for blocked domain" {
  run bash -c 'grep "mode = \"NULL\"" /etc/pihole/pihole.toml'
  assert_line --index 0 '    mode = "NULL"'

  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)

  run bash -c './pihole-FTL --config dns.blocking.mode IP'

  # Wait for change to become effective
  run bash -c "./pihole-FTL wait-for 'DEBUG_CONFIG: pihole.toml unchanged' /var/log/pihole/FTL.log 5 $logsize_before"
  assert_success

  run bash -c "kill -HUP $(cat /run/pihole-FTL.pid)"

  # Wait for change to become effective
  run bash -c "./pihole-FTL wait-for 'INFO: Compiled 2 allow and 11 deny regex for 11 clients' /var/log/pihole/FTL.log 5 $logsize_before"
  assert_success

  run bash -c 'grep "mode = \"IP" /etc/pihole/pihole.toml'
  assert_line --partial --index 0 'mode = "IP" ### CHANGED, default = "NULL"'

  run bash -c "dig A denied.ftl +short @127.0.0.1"
  assert_line --index 0 "10.100.0.11"

  run bash -c "dig AAAA denied.ftl +short @127.0.0.1"
  assert_line --index 0 "fe80::11"
}

@test "Antigravity domain is not blocked" {
  run bash -c "dig A antigravity.ftl +short @127.0.0.1"
  assert_line --index 0 "192.168.1.6"
}

@test "Antigravity ABP-domain is not blocked" {
  run bash -c "dig A x.y.z.abp.antigravity.ftl +short @127.0.0.1"
  assert_line --index 0 "192.168.1.7"
}

@test "Custom DNS records: Multiple domains per line are accepted" {
  run bash -c "dig A abc-custom.com +short @127.0.0.1"
  assert_line --index 0 "1.1.1.1"
  run bash -c "dig A def-custom.de +short @127.0.0.1"
  assert_line --index 0 "1.1.1.1"
}

@test "Zone update (non-query) is rejected with NOTIMP (UDP)" {
  # Get number of lines in the log before the test
  before="$(grep -c ^ /var/log/pihole/FTL.log)"

  # Run test command
  run bash -c "python3 test/zone_update.py udp"
  assert_line --index 0 "UDP response: NOTIMP"
  assert_line --index 1 ""

  # Get number of lines in the log after the test
  after="$(grep -c ^ /var/log/pihole/FTL.log)"

  # Extract relevant log lines
  run bash -c "sed -n \"${before},${after}p\" /var/log/pihole/FTL.log"

  # Check for expected log lines
  assert_line --partial "new UDP IPv4 non-query[type=0] \"opcode\" from lo/127.0.0.1"
  assert_line --partial "**** got cache reply: opcode is (null) "
}

@test "Zone update (non-query) is rejected with NOTIMP (TCP)" {
  # Get number of lines in the log before the test
  before="$(grep -c ^ /var/log/pihole/FTL.log)"

  # Run test command
  run bash -c "python3 test/zone_update.py tcp"
  assert_line --index 0 "TCP response: NOTIMP"
  assert_line --index 1 ""

  # Get number of lines in the log after the test
  after="$(grep -c ^ /var/log/pihole/FTL.log)"

  # Extract relevant log lines
  run bash -c "sed -n \"${before},${after}p\" /var/log/pihole/FTL.log"

  # Check for expected log lines
  assert_line --partial "new TCP IPv4 non-query[type=0] \"opcode\" from lo/127.0.0.1"
  assert_line --partial "**** got cache reply: opcode is (null) "
}

@test "Mixed-case DNS queries are returned in the same case" {
  run bash -c "dig AAAA AaaA.fTL @127.0.0.1"
  assert_line --regexp "AaaA.fTL.[[:space:]]+[[:digit:]]+[[:space:]]+IN[[:space:]]+AAAA[[:space:]]+fe80::1c01"
}

@test "Custom DNS records: International domains are converted to IDN form" {
  # äste.com ---> xn--ste-pla.com
  run bash -c "dig A xn--ste-pla.com +short @127.0.0.1"
  assert_line --index 0 "2.2.2.2"
  # steä.com -> xn--ste-sla.com
  run bash -c "dig A xn--ste-sla.com +short @127.0.0.1"
  assert_line --index 0 "2.2.2.2"
}

@test "Local CNAME records: International domains are converted to IDN form" {
  # brücke.com ---> xn--brcke-lva.com
  run bash -c "dig A xn--brcke-lva.com +short @127.0.0.1"
  # xn--ste-pla.com ---> äste.com
  assert_line --index 0 "xn--ste-pla.com."
  assert_line --index 1 "2.2.2.2"
}

@test "IDN2 CLI interface correctly encodes/decodes domain according to IDNA2008 + TR46" {
  run bash -c './pihole-FTL idn2 äste.com'
  assert_line --index 0 "xn--ste-pla.com"
  run bash -c './pihole-FTL idn2 -d xn--ste-pla.com'
  assert_line --index 0 "äste.com"
  run bash -c './pihole-FTL idn2 ß.de'
  assert_line --index 0 "xn--zca.de"
  run bash -c './pihole-FTL idn2 -d xn--zca.de'
  assert_line --index 0 "ß.de"
}

@test "Environmental variable is favored over config file" {
  # The config file has -10 but we set FTLCONF_misc_nice="-11"
  run bash -c 'grep "nice = -11" /etc/pihole/pihole.toml'
  assert_line --index 0 "  nice = -11 ### CHANGED (env), default = -10"
}

@test "Capitalized Environmental variable is used and favored over config file" {
  # The config file has 90 but we set FTLCONF_MISC_CHECK_SHMEM="91"
  run bash -c 'grep "shmem = 91" /etc/pihole/pihole.toml'
  assert_line --index 0 "    shmem = 91 ### CHANGED (env), default = 90"
}

@test "Correct number of environmental variables is logged" {
  grep "FTLCONF environment variables" /var/log/pihole/FTL.log
  run bash -c 'grep -q "5 FTLCONF environment variables found (2 used, 2 invalid, 1 ignored)" /var/log/pihole/FTL.log'
  assert_success
}

@test "Correct environmental variable is logged" {
  grep "FTLCONF_misc_nice" /var/log/pihole/FTL.log
  run bash -c 'grep -q "FTLCONF_misc_nice is used" /var/log/pihole/FTL.log'
  assert_success
}

@test "Invalid environmental variable is logged (type mismatch)" {
  grep "FTLCONF_debug_api" /var/log/pihole/FTL.log
  run bash -c 'grep -q "FTLCONF_debug_api is not a boolean, using default instead" /var/log/pihole/FTL.log'
  assert_success
}

@test "Invalid environmental variable is logged (validation failed)" {
  grep "FTLCONF_files_pcap" /var/log/pihole/FTL.log
  run bash -c 'grep -q "FTLCONF_files_pcap files.pcap: not a valid file path (invalid character 0x01 at position 0), using default instead" /var/log/pihole/FTL.log'
  assert_success
}

@test "Unknown environmental variable is logged, a useful alternative is suggested" {
  grep "FTLCONF_dns_upstrrr" /var/log/pihole/FTL.log
  run bash -c 'grep -A1 "FTLCONF_dns_upstrrr is unknown" /var/log/pihole/FTL.log'
  assert_line --partial --index 0 "WARNING: [?] FTLCONF_dns_upstrrr is unknown, did you mean any of these?"
  assert_line --partial --index 1 "WARNING:     - FTLCONF_dns_upstreams"
}

@test "Secret environmental variable is used without a warning" {
  # Its own log file and an unused port, as in the PTR resolver test above
  run bash -c 'FTLCONF_files_log_ftl=/tmp/secret_env.log FTLCONF_dns_port=5399 FTLCONF_webserver_api_password=secret ./pihole-FTL ptr 127.0.0.1'
  assert_output --partial "FTLCONF_webserver_api_password is used"
  refute_output --partial "Trying to free NULL pointer"
}

@test "cJSON_GetErrorPtr and cJSON_InitHooks are never used (for thread-safety reasons)" {
  # cJSON_GetErrorPtr() is not thread-safe but can be replaces by cJSON_ParseWithOpts()
  # cJSON_InitHooks() is only thread-safe if used before any other cJSON function in a thread
  # We grep for the two functions recursively and exclude cJSON.{c,h} where they are defined
  run bash -c 'grep -rE "(cJSON_GetErrorPtr)|(cJSON_InitHooks)" src/ | grep -vE "^src/webserver/cJSON/cJSON."'
  refute_output
}

@test "CLI complains about unknown config key and offers a suggestion" {
  run bash -c './pihole-FTL --config dbg.all'
  assert_line --index 0 "Unknown config option dbg.all, did you mean:"
  assert_line --index 1 " - debug.all"
  assert_failure 4
  run bash -c './pihole-FTL --config misc.privacyLLL'
  assert_line --index 0 "Unknown config option misc.privacyLLL, did you mean:"
  assert_line --index 1 " - misc.privacylevel"
  assert_failure 4
  # A substring of a real key is answered with the whole key
  run bash -c './pihole-FTL --config upstreams'
  assert_line --index 0 "Unknown config option upstreams, did you mean:"
  assert_line --index 1 " - dns.upstreams"
  refute_line " - upstreams"
  assert_failure 4
}

@test "Changing a config option set forced by ENVVAR is not possible via the CLI" {
  run bash -c './pihole-FTL --config misc.nice -12'
  assert_line --index 0 "Config option misc.nice is read-only (set via environmental variable)"
  assert_failure 5
}

# NOTE: Envvar-protected config API test moved to pytest (test/api/test_api.py)

# We cannot easily test IPv6 as it may not be available in docker (CI)

# NOTE: API tests (search, history, lists, queries, Lua pages, auth)
# moved to pytest (test/api/test_api.py, test/api/test_z_auth.py)

@test "Config validation working on the CLI (type-based checking)" {
  run bash -c './pihole-FTL --config dns.port true'
  assert_line --index 0 'Config setting dns.port is invalid, allowed options are: unsigned integer (16 bit)'
  assert_failure 2

  run bash -c './pihole-FTL --config dns.revServers "abc"'
  assert_line --index 0 'Config setting dns.revServers is invalid: not valid JSON, error at: abc'
  assert_failure 2

  # Only the TLS versions listed are accepted, there is no TLS 1.1 to fall back to
  run bash -c './pihole-FTL --config webserver.tls.minVersion 1.1'
  assert_line --partial --index 0 'Config setting webserver.tls.minVersion is invalid, allowed options are:'
  assert_failure 2

  run bash -c './pihole-FTL --config -t webserver.tls.minVersion 1.3'
  assert_success
}

@test "CLI UINT16 validation accepts valid decimal values" {
  for key in dns.port webserver.api.max_sessions webserver.api.maxClients; do
    run ./pihole-FTL --config "$key"
    assert_success
    before="$output"

    for value in 0 1 53 65534 65535 00053 +53 ' 53 '; do
      # Nobody could log in without a session
      [[ "$key" == "webserver.api.max_sessions" && "$value" == 0 ]] && continue
      echo "Testing $key with valid value '$value'"
      case "$value" in
        00053|+53|' 53 ') expected=53 ;;
        *) expected="$value" ;;
      esac

      run ./pihole-FTL --config -t "$key" "$value"
      assert_success
      assert_equal "${lines[-1]}" "$expected"
    done

    run ./pihole-FTL --config "$key"
    assert_success
    assert_output "$before"
  done
}

@test "CLI UINT16 setters reject invalid values without changing configuration" {
  for key in webserver.api.maxClients webserver.api.max_sessions dns.port; do
    run ./pihole-FTL --config "$key"
    assert_success
    before="$output"

    for value in 65536 65537 65589 4294967296 18446744073709551616 -1 -0 53abc '53 54' 53.5 0x35 '' true; do
      echo "Testing $key setter with invalid value '$value'"
      run ./pihole-FTL --config "$key" "$value"
      assert_failure 2
      assert_line --index 0 "Config setting $key is invalid, allowed options are: unsigned integer (16 bit)"

      run ./pihole-FTL --config "$key"
      assert_success
      assert_output "$before"
    done
  done
}

@test "CLI and environment do not read other numbers than given" {
  for value in 10k 1e3 -1 99999999999 '1 2' ''; do
    run ./pihole-FTL --config -t dns.cache.size "$value"
    assert_line --index 0 "Config setting dns.cache.size is invalid, allowed options are: unsigned integer"
    assert_failure 2
  done
  for value in 1x 99999999999; do
    run ./pihole-FTL --config -t dns.cache.optimizer "$value"
    assert_line --index 0 "Config setting dns.cache.optimizer is invalid, allowed options are: integer"
    assert_failure 2
  done
  for value in 70C nan 1e999; do
    run ./pihole-FTL --config -t webserver.api.temp.limit "$value"
    assert_line --index 0 "Config setting webserver.api.temp.limit is invalid, allowed options are: double"
    assert_failure 2
  done
  run ./pihole-FTL --config -t dns.cache.optimizer -1
  assert_equal "${lines[-1]}" "-1"
  # A negative number keeps the queries forever
  run ./pihole-FTL --config -t database.maxDBdays -1
  assert_equal "${lines[-1]}" "4294967295"

  # A variable an older version accepted keeps its effect
  run env FTLCONF_database_maxDBdays="365 # one year" ./pihole-FTL --config database.maxDBdays
  assert_equal "${lines[-1]}" "365"
  run env FTLCONF_webserver_session_timeout=-1 ./pihole-FTL --config webserver.session.timeout
  assert_equal "${lines[-1]}" "4294967295"
  run env FTLCONF_dns_port=99999 ./pihole-FTL --config dns.port
  assert_equal "${lines[-1]}" "53"
}

@test "Config validation: values that end DNS or the web interface are rejected" {
  for value in 192.168.0.0/24 +1.2.3 '+127.0.0.0/8, +300.1.1.1' '+[::1' '+10.0.0.0/33'; do
    run ./pihole-FTL --config -t webserver.acl "$value"
    assert_line --index 0 --partial "Invalid value: webserver.acl: "
    assert_failure 3
  done
  for value in '' '+127.0.0.0/8, +10.0.0.0/8' '+[::]/0,-1.2.3.4' '+[::ffff:127.0.0.0]/126'; do
    run ./pihole-FTL --config -t webserver.acl "$value"
    assert_success
  done

  # A malformed TLS entry is only ignored, so it matters if there is no other
  for value in abc '80o,8o80' '127.0.0.1:8o80' 99999 192.168.1.300:80 44s3 ','; do
    run ./pihole-FTL --config -t webserver.port "$value"
    assert_line --index 0 --partial "Invalid value: webserver.port: "
    assert_failure 3
  done
  for value in '' '80o,443os,[::]:80o,[::]:443os' '+80r, 443s' '127.0.0.1:80,8080' '80o,44s3' '[::1]:80'; do
    run ./pihole-FTL --config -t webserver.port "$value"
    assert_success
  done

  # A list in the environment that is not valid is not replaced by the default,
  # which is open to everyone
  run env FTLCONF_webserver_acl=10.0.0.0/8 ./pihole-FTL --config webserver.acl
  assert_equal "${lines[-1]}" "10.0.0.0/8"

  for option in "webserver.session.timeout 0" "webserver.api.max_sessions 0" "dns.tcpLimit 65536"; do
    run ./pihole-FTL --config -t ${option}
    assert_line --index 0 --partial "Invalid value: ${option% *}: "
    assert_failure 3
  done

  # dnsmasq checks the interface only after its own configuration test
  run env FTLCONF_dns_interface=nonexisting0 ./pihole-FTL --config -t dns.listeningMode BIND
  assert_output --partial 'dns.listeningMode is BIND, but interface "nonexisting0" does not exist or has no address'
  assert_failure 3
  for interface in lo 'l*'; do
    run env FTLCONF_dns_interface="${interface}" ./pihole-FTL --config -t dns.listeningMode BIND
    assert_success
  done
}

@test "The password hash cannot be set while the environment has the password" {
  run env FTLCONF_webserver_api_password=secret ./pihole-FTL --config -t webserver.api.pwhash ""
  assert_output --partial "Config option webserver.api.pwhash is read-only (set via environmental variable)"
  assert_failure 5
}

@test "An empty files.database is rejected" {
  run bash -c './pihole-FTL --config files.database ""'
  assert_output --partial 'files.database: must not be empty'
  assert_failure 3
}

# NOTE: API config validation tests moved to pytest (test/api/test_api.py)

@test "Internationalized domain names are accepted, invalid ones are not" {
  # dnsmasq is built with libidn2 and converts these to punycode itself
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run ./pihole-FTL --config dns.hosts '[ "2.2.2.2 äste.com", "3.3.3.3 日本.example", "4.4.4.4 𐍈.example" ]'
  assert_success

  # Wait for change to become effective, otherwise the running FTL can coalesce
  # this change and the restore below into a single reload
  run bash -c "./pihole-FTL wait-for 'HOSTS file written to /etc/pihole/hosts/custom.list' /var/log/pihole/FTL.log 5 $logsize_before"
  assert_success

  # Malformed UTF-8: overlong encoding, UTF-16 surrogate, above U+10FFFF,
  # truncated sequence and stray continuation byte
  for seq in '\xc0\x80' '\xed\xa0\x80' '\xf5\x80\x80\x80' '\xe2\x82' '\xff'; do
    run ./pihole-FTL --config dns.hosts "[ \"2.2.2.2 $(printf '%b' "$seq").com\" ]"
    assert_line --index 0 --partial 'Invalid value: dns.hosts[0]: invalid hostname'
    assert_failure 3
  done

  # Valid UTF-8 that IDNA2008 rejects: a label whose punycode form exceeds 63
  # characters, mixed left-to-right and right-to-left scripts, and an emoji
  for name in '一伀倀儀刀匀吀唀嘀圀堀夀娀嬀尀崀帀开怀愀帀开帀开.example' 'aمثال.example' '😀.example'; do
    run ./pihole-FTL --config dns.hosts "[ \"2.2.2.2 ${name}\" ]"
    assert_line --index 0 --partial 'Invalid value: dns.hosts[0]: invalid hostname'
    assert_failure 3
  done

  # Restore the shipped value for the tests that follow
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run ./pihole-FTL --config dns.hosts '[ "1.1.1.1 abc-custom.com def-custom.de", "2.2.2.2 äste.com steä.com" ]'
  assert_success

  run bash -c "./pihole-FTL wait-for 'HOSTS file written to /etc/pihole/hosts/custom.list' /var/log/pihole/FTL.log 5 $logsize_before"
  assert_success
}

@test "An invalid entry of a list in pihole.toml is removed, the others are kept" {
  # Break one of the two shipped entries in the file itself
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  sed -i 's|"2.2.2.2 äste.com steä.com"|"2.2.2.2 äste!.com steä.com"|' /etc/pihole/pihole.toml
  run bash -c "./pihole-FTL wait-for 'HOSTS file written to /etc/pihole/hosts/custom.list' /var/log/pihole/FTL.log 5 $logsize_before"
  assert_success

  run bash -c "tail -c +$((logsize_before + 1)) /var/log/pihole/FTL.log | grep -c -F -e 'Invalid value: dns.hosts[1]: invalid hostname (\"äste!.com\")' -e '----> dns.hosts[1] has been removed'"
  assert_output "2"
  run bash -c "tail -c +$((logsize_before + 1)) /var/log/pihole/FTL.log | grep -c 'dns.hosts has been reset'"
  assert_output "0"
  run ./pihole-FTL --config dns.hosts
  assert_line --index 0 "[ 1.1.1.1 abc-custom.com def-custom.de ]"

  # Restore the shipped value for the tests that follow
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run ./pihole-FTL --config dns.hosts '[ "1.1.1.1 abc-custom.com def-custom.de", "2.2.2.2 äste.com steä.com" ]'
  assert_success
  run bash -c "./pihole-FTL wait-for 'HOSTS file written to /etc/pihole/hosts/custom.list' /var/log/pihole/FTL.log 5 $logsize_before"
  assert_success
}

@test "Files written by the running FTL are not world-writable" {
  run bash -c 'grep Umask /proc/$(cat /run/pihole-FTL.pid)/status'
  assert_output --regexp '^Umask:[[:space:]]+0022$'
  # custom.list was last written by the running FTL, reloading the restore above
  run stat -c '%a' /etc/pihole/hosts/custom.list
  assert_output "644"
}

@test "Gravity stores internationalized domains as punycode" {
  # A query carries the punycode form of a name, so this is what has to end up
  # in the database - the UTF-8 spelling of the list could never match
  run bash -c 'rm -f /tmp/idn.db && ./pihole-FTL sqlite3 /tmp/idn.db < test/gravity.db.sql && ./pihole-FTL sqlite3 /tmp/idn.db "DELETE FROM gravity;"'
  assert_success

  printf 'äste.com\n||steä.com^\nexample.com\n日本.example\n' > /tmp/idn.list
  run ./pihole-FTL gravity parseList /tmp/idn.list /tmp/idn.db 1
  assert_success

  run bash -c './pihole-FTL sqlite3 /tmp/idn.db "SELECT domain FROM gravity ORDER BY domain;"'
  assert_success
  assert_line --index 0 "example.com"
  assert_line --index 1 "xn--ste-pla.com"
  assert_line --index 2 "xn--wgv71a.example"
  assert_line --index 3 "||xn--ste-sla.com^"
}

@test "Gravity drops the trailing dot of a list entry, a second one makes it invalid" {
  # A query never ends in a dot, so an entry stored with one could never match
  run bash -c 'rm -f /tmp/dots.db && ./pihole-FTL sqlite3 /tmp/dots.db < test/gravity.db.sql && ./pihole-FTL sqlite3 /tmp/dots.db "DELETE FROM gravity;"'
  assert_success

  printf 'fqdn.example.\ndouble.example..\n||abp.example.^\n||abpdouble.example..^\nfoo.invalid!\nfoo.invalid!bar\n' > /tmp/dots.list
  run ./pihole-FTL gravity parseList /tmp/dots.list /tmp/dots.db 1
  assert_success
  # The sample of invalid entries shows each of them, also one that is the
  # beginning of another
  assert_line "        - double.example."
  assert_line "        - ||abpdouble.example..^"
  assert_line "        - foo.invalid!"
  assert_line "        - foo.invalid!bar"

  run bash -c './pihole-FTL sqlite3 /tmp/dots.db "SELECT domain FROM gravity ORDER BY domain;"'
  rm -f /tmp/dots.db /tmp/dots.list
  assert_success
  assert_output "fqdn.example
||abp.example^"
}

@test "Non-printable characters in a rejected config value are escaped" {
  # pihole.toml and the CLI are untrusted input, so a value carrying, e.g., an
  # ANSI escape sequence must not be echoed into FTL.log verbatim: it would
  # garble the terminal of whoever reads the log. Array items arrive as JSON
  # ("\u001b"), string items straight from argv (a real ESC byte).
  esc=$(printf '%b' '\033[2J')

  run ./pihole-FTL --config dns.hosts '["1.2.3.4 \u001b[2J\u001bx.example"]'
  assert_line --index 0 'Invalid value: dns.hosts[0]: invalid hostname ("\x1B[2J\x1Bx.example")'
  assert_failure 3

  run ./pihole-FTL --config dns.cnameRecords '["a\u001b[2J.example,b.example"]'
  assert_line --index 0 'Invalid value: dns.cnameRecords[0]: invalid domain ("a\x1B[2J.example")'
  assert_failure 3

  run ./pihole-FTL --config dns.revServers '["true,1.2.3.4,ns\u001b[2Jexample.com"]'
  assert_line --index 0 'Invalid value: dns.revServers[0]: <server> neither a valid domain nor an IPv4 or IPv6 address ("ns\x1B[2Jexample.com")'
  assert_failure 3

  run ./pihole-FTL --config webserver.api.excludeClients '["\u001b[2J[[["]'
  assert_line --index 0 'Invalid value: webserver.api.excludeClients[0]: not a valid regex ("\x1B[2J[[["): Missing '\'']'\'''
  assert_failure 3

  run ./pihole-FTL --config dns.domain.name "${esc}not-a-domain"
  assert_line --index 0 'Invalid value: dns.domain.name: not a valid domain ("\x1B[2Jnot-a-domain")'
  assert_failure 3

  run ./pihole-FTL --config webserver.domain "${esc}not-a-domain"
  assert_line --index 0 'Invalid value: webserver.domain: not a valid domain ("\x1B[2Jnot-a-domain")'
  assert_failure 3

  run ./pihole-FTL --config webserver.paths.webhome "${esc}no-slashes"
  assert_line --index 0 'Invalid value: webserver.paths.webhome: file path does not start and end with a slash ("\x1B[2Jno-slashes")'
  assert_failure 3

  # Only control characters are escaped, a well-formed UTF-8 sequence is left
  # alone so the domain the user typed stays readable. This one spans the C1
  # byte range (F0 9F 98 80), which escaping naively would break apart.
  run ./pihole-FTL --config dns.hosts '[ "1.2.3.4 😀.example" ]'
  assert_line --index 0 'Invalid value: dns.hosts[0]: invalid hostname ("😀.example")'
  assert_failure 3

  # A byte that is not part of a well-formed sequence is escaped all the same,
  # even though it is not an ASCII control character: 0x9B is CSI on a terminal
  # reading Latin-1.
  c1=$(printf '%b' '\233')
  run ./pihole-FTL --config dns.hosts "[ \"1.2.3.4 ${c1}[2J.example\" ]"
  assert_line --index 0 'Invalid value: dns.hosts[0]: invalid hostname ("\x9B[2J.example")'
  assert_failure 3

  # The same C1 control encoded as a valid UTF-8 sequence (U+009B = C2 9B)
  # must not pass through verbatim either: a terminal that decodes UTF-8 before
  # interpreting controls would still act on it. Both bytes get escaped.
  c1utf8=$(printf '%b' '\302\233')
  run ./pihole-FTL --config dns.hosts "[ \"1.2.3.4 ${c1utf8}[2J.example\" ]"
  assert_line --index 0 'Invalid value: dns.hosts[0]: invalid hostname ("\xC2\x9B[2J.example")'
  assert_failure 3

  # An unknown option name is echoed back as well
  run ./pihole-FTL --config "${esc}not-an-option"
  assert_line --index 0 "Unknown config option \x1B[2Jnot-an-option, did you mean:"
  assert_failure 4

  # JSON parse errors must escape control characters too
  run ./pihole-FTL --config dns.hosts "$(printf 'x\033[2J')"
  assert_line --index 0 'Config setting dns.hosts is invalid: not valid JSON, error at: x\x1B[2J'
  assert_failure 2

  # A backslash is escaped as well and does not swallow the rest of the value
  run ./pihole-FTL --config dns.hosts '["1.2.3.4 a\\b.example"]'
  assert_line --index 0 'Invalid value: dns.hosts[0]: invalid hostname ("a\\b.example")'
  assert_failure 3
}

@test "Config validation working on the CLI (validator-based checking)" {
  # URL paths reject what the webserver would see percent-decoded in some checks only
  run bash -c "./pihole-FTL --config webserver.paths.webhome '/ad%20min/'"
  assert_line --index 0 'Invalid value: webserver.paths.webhome: not a valid URL path (invalid character 0x25 at position 3)'
  assert_failure 3

  run bash -c "./pihole-FTL --config webserver.paths.prefix '/pi+hole'"
  assert_line --index 0 'Invalid value: webserver.paths.prefix: not a valid URL path (invalid character 0x2b at position 3)'
  assert_failure 3

  run bash -c './pihole-FTL --config dns.hosts "[\"111.222.333.444 abc\"]"'
  assert_line --index 0 'Invalid value: dns.hosts[0]: neither a valid IPv4 nor IPv6 address ("111.222.333.444")'
  assert_failure 3

  run bash -c './pihole-FTL --config dns.hosts "[\"1.1.1.1 cf\",\"8.8.8.8 google\",\"1.2.3.4\"]"'
  assert_line --index 0 'Invalid value: dns.hosts[2]: entry does not have at least one hostname ("1.2.3.4")'
  assert_failure 3

  run bash -c './pihole-FTL --config dns.cnameRecords "[\"al!as.example,target.example\"]"'
  assert_line --index 0 'Invalid value: dns.cnameRecords[0]: invalid domain ("al!as.example")'
  assert_failure 3

  run bash -c './pihole-FTL --config dns.cnameRecords "[\"alias.example,target example\"]"'
  assert_line --index 0 'Invalid value: dns.cnameRecords[0]: invalid domain ("target example")'
  assert_failure 3

  run bash -c './pihole-FTL --config dns.cnameRecords "[\"alias.example,target.example,300\",\"alias2.example,ta*rget.example\"]"'
  assert_line --index 0 'Invalid value: dns.cnameRecords[1]: invalid domain ("ta*rget.example")'
  assert_failure 3

  run bash -c './pihole-FTL --config dns.cnameRecords "[\"alias.example,target.example,9999999999999999999999999999999999999\"]"'
  assert_line --index 0 'Invalid value: dns.cnameRecords[0]: invalid TTL ("9999999999999999999999999999999999999")'
  assert_failure 3

  # Spaces around the elements are fine, check with -t to leave the config alone
  run bash -c './pihole-FTL --config -t dns.cnameRecords "[\" alias.example , target.example , 300 \"]"'
  assert_success

  # Tabs and a trailing comment are fine as well, dnsmasq reads them the same way
  run bash -c './pihole-FTL --config -t dns.cnameRecords "[\"tab.example,\\ttarget.example\", \"comment.example,target.example #note\"]"'
  assert_success

  # Whitespace in front of a comma must not end up as a CNAME for the root name
  run bash -c './pihole-FTL --config -t dns.cnameRecords "[\"a.example ,target.example\", \"b.example ,target.example\"]"'
  assert_success

  # No dot follows the last label, but its length is capped just the same
  long_label="$(printf 'a%.0s' {1..64})"
  run bash -c "./pihole-FTL --config dns.hosts '[\"1.2.3.4 test.${long_label}\"]'"
  assert_line --index 0 "Invalid value: dns.hosts[0]: invalid hostname (\"test.${long_label}\")"
  assert_failure 3

  # A name that is one label and nothing else is measured just the same
  run bash -c "./pihole-FTL --config dns.hosts '[\"1.2.3.4 ${long_label}\"]'"
  assert_line --index 0 "Invalid value: dns.hosts[0]: invalid hostname (\"${long_label}\")"
  assert_failure 3

  run bash -c './pihole-FTL --config dns.revServers "[\"abc,def,ghi\"]"'
  assert_line --index 0 'Invalid value: dns.revServers[0]: <enabled> not a boolean ("abc")'
  assert_failure 3

  run bash -c './pihole-FTL --config dns.revServers "[\"true,abc,def,ghi\"]"'
  assert_line --index 0 'Invalid value: dns.revServers[0]: <ip-address> neither a valid IPv4 nor IPv6 address ("abc")'
  assert_failure 3

  run bash -c './pihole-FTL --config dns.revServers "[\"true,1.2.3.4/55,def,ghi\"]"'
  assert_line --index 0 'Invalid value: dns.revServers[0]: <prefix-len> not a valid IPv4 prefix length ("55")'
  assert_failure 3

  run bash -c './pihole-FTL --config dns.revServers "[\"true,::1/255,def,ghi\"]"'
  assert_line --index 0 'Invalid value: dns.revServers[0]: <prefix-len> not a valid IPv6 prefix length ("255")'
  assert_failure 3

  run bash -c './pihole-FTL --config dns.revServers "[\"true,1.1.1.1,def,ghi\"]"'
  assert_line --regexp --index 0 'New dnsmasq configuration is not valid \(.+resolve at line [[:digit:]]+ of /etc/pihole/dnsmasq.conf.temp: "rev-server=1.1.1.1,def"\), config remains unchanged'
  assert_failure 3

  # dns.fastRetry carries FLAG_RESTART_FTL, so check it with -t
  run bash -c './pihole-FTL --config -t dns.fastRetry 10'
  assert_line --index 0 'Invalid value: dns.fastRetry: must be 0 (disabled) or between 50 and 10000'
  assert_failure 3

  run bash -c './pihole-FTL --config -t dns.fastRetry 10001'
  assert_line --index 0 'Invalid value: dns.fastRetry: must be 0 (disabled) or between 50 and 10000'
  assert_failure 3

  run bash -c './pihole-FTL --config webserver.api.excludeClients "[\".*\",\"$$$\",\"[[[\"]"'
  assert_line --index 0 'Invalid value: webserver.api.excludeClients[2]: not a valid regex ("[[["): Missing '\'']'\'''
  assert_failure 3

  run bash -c './pihole-FTL --config webserver.tls.validity 6'
  assert_line --index 0 'Invalid value: webserver.tls.validity: cannot be lower than 7'
  assert_failure 3

  run bash -c './pihole-FTL --config webserver.tls.validity 36501'
  assert_line --index 0 'Invalid value: webserver.tls.validity: cannot be larger than 36500'
  assert_failure 3

  # An NTP sync needs at least one request to the server
  run bash -c './pihole-FTL --config -t ntp.sync.count 0'
  assert_line --index 0 'Invalid value: ntp.sync.count: cannot be lower than 1'
  assert_failure 3

  run bash -c './pihole-FTL --config -t database.DBinterval 0'
  assert_line --index 0 'Invalid value: database.DBinterval: cannot be lower than 1'
  assert_failure 3

  # webserver.api.maxHistory carries FLAG_RESTART_FTL, so check it with -t
  run bash -c './pihole-FTL --config -t webserver.api.maxHistory 86401'
  assert_line --index 0 'Invalid value: webserver.api.maxHistory: cannot be larger than 86400'
  assert_failure 3

  run bash -c './pihole-FTL --config -t webserver.api.maxHistory 3600'
  assert_line --index 0 '3600'
  assert_success

  # dhcp.netmask carries FLAG_RESTART_FTL, so check it with -t: writing one and
  # putting it back lets the config watcher restart FTL mid-suite
  run bash -c './pihole-FTL --config -t dhcp.netmask 255.254.255.0'
  assert_line --index 0 'Invalid value: dhcp.netmask: not a valid netmask ("255.254.255.0"), the one-bits are not contiguous'
  assert_failure 3

  run bash -c './pihole-FTL --config -t dhcp.netmask 255.255.254.0'
  assert_line --index 0 '255.255.254.0'
  assert_success

  # Nothing was applied, so the netmask is still the empty default
  run bash -c './pihole-FTL --config dhcp.netmask'
  assert_output ''
  assert_success

  # An empty netmask is valid, it is then taken from the interface. This equals
  # the current value, so it takes the unchanged branch and no validator runs
  run bash -c './pihole-FTL --config -t dhcp.netmask ""'
  assert_success

  # The TOTP secret has to be something verifyTOTP() can decode
  run bash -c './pihole-FTL --config -t webserver.api.totp_secret 0189'
  assert_line --index 0 'Invalid value: webserver.api.totp_secret: not a base32 string'
  assert_failure 3

  run bash -c './pihole-FTL --config -t webserver.api.totp_secret ABCDEFGHIJKLMNOPQRSTUVWXYZ234567A'
  assert_line --index 0 'Invalid value: webserver.api.totp_secret: longer than 32 characters'
  assert_failure 3

  run bash -c './pihole-FTL --config -t webserver.api.totp_secret ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
  assert_success

  # The certificate is written with its private key, so it stays out of the webroot
  run bash -c './pihole-FTL --config -t webserver.tls.cert /var/www/html/tls.pem'
  assert_line --index 0 'Invalid value: webserver.tls.cert ("/var/www/html/tls.pem") must not be inside webserver.paths.webroot ("/var/www/html")'
  assert_failure 3

  # The group list is checked by OpenSSL when it is set, not when a server starts
  run bash -c './pihole-FTL --config -t webserver.tls.groups "X25519:no-such-group"'
  assert_line --index 0 'Invalid value: webserver.tls.groups: not a list of key exchange groups this OpenSSL supports (separate names with colons, e.g. "X25519MLKEM768:secp384r1")'
  assert_failure 3

  run bash -c './pihole-FTL --config -t webserver.tls.groups "X25519MLKEM768:X448:secp384r1:secp521r1"'
  assert_success

  # Empty means the OpenSSL defaults
  run bash -c './pihole-FTL --config -t webserver.tls.groups ""'
  assert_success
}

@test "files.pcap is only accepted where dnsmasq can record" {
  # The files.pcap writability check must leave no empty file behind, as
  # dnsmasq refuses one without a PCAP header
  rm -rf /tmp/pcap
  mkdir /tmp/pcap
  run bash -c './pihole-FTL --config -t files.pcap /tmp/pcap/new'
  assert_line --index 0 '/tmp/pcap/new'
  assert_success
  run test -e /tmp/pcap/new
  assert_failure

  mkfifo /tmp/pcap/fifo
  run bash -c './pihole-FTL --config -t files.pcap /tmp/pcap/fifo'
  assert_line --index 0 '/tmp/pcap/fifo'
  assert_success
  run test -p /tmp/pcap/fifo
  assert_success

  # dnsmasq refuses an empty file behind a symlink, which is not removed
  touch /tmp/pcap/target
  ln -s /tmp/pcap/target /tmp/pcap/link
  run bash -c './pihole-FTL --config -t files.pcap /tmp/pcap/link'
  assert_output --partial 'Cannot write to /tmp/pcap/link, disabling PCAP recording'
  run test -L /tmp/pcap/link
  assert_success
  run test -f /tmp/pcap/target
  assert_success

  # A symlink to an existing capture is accepted
  python3 -c 'import struct; open("/tmp/pcap/capture", "wb").write(struct.pack("=IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 4296, 101))'
  ln -s /tmp/pcap/capture /tmp/pcap/caplink
  run bash -c './pihole-FTL --config -t files.pcap /tmp/pcap/caplink'
  assert_line --index 0 '/tmp/pcap/caplink'
  assert_success

  # dnsmasq refuses a file that is not a PCAP capture and cannot open a socket
  echo "not a pcap file" > /tmp/pcap/junk
  run bash -c './pihole-FTL --config -t files.pcap /tmp/pcap/junk'
  assert_output --partial 'Cannot write to /tmp/pcap/junk, disabling PCAP recording'
  python3 -c 'import socket; socket.socket(socket.AF_UNIX).bind("/tmp/pcap/sock")'
  run bash -c './pihole-FTL --config -t files.pcap /tmp/pcap/sock'
  assert_output --partial 'Cannot write to /tmp/pcap/sock, disabling PCAP recording'

  # A dangling symlink is not created through
  ln -s /tmp/pcap/missing /tmp/pcap/dangling
  run bash -c './pihole-FTL --config -t files.pcap /tmp/pcap/dangling'
  assert_output --partial 'Cannot write to /tmp/pcap/dangling, disabling PCAP recording'
  run test -L /tmp/pcap/dangling
  assert_success
  run test -e /tmp/pcap/missing
  assert_failure

  # Testing a config does not remove an existing empty file
  touch /tmp/pcap/empty
  run bash -c './pihole-FTL --config -t files.pcap /tmp/pcap/empty'
  assert_line --index 0 '/tmp/pcap/empty'
  assert_success
  run test -f /tmp/pcap/empty
  assert_success
  rm -rf /tmp/pcap
}

@test "Filter regexes refuse back-references and approximate matching" {
  run bash -c './pihole-FTL --config -t webserver.api.excludeDomains "[\"(a|a)*\\\\1\"]"'
  assert_line --index 0 --partial 'back-references are not supported'
  assert_failure 3

  run bash -c './pihole-FTL --config -t webserver.api.excludeClients "[\"ads{~1}\"]"'
  assert_line --index 0 --partial 'approximate matching is not supported'
  assert_failure 3

  # Bracket expressions are literal and a plain repetition is no approximate matching
  run bash -c './pihole-FTL --config -t webserver.api.excludeDomains "[\"^ads[~#]{1,3}\\\\.example\"]"'
  assert_success
}

@test "A root config change does not write through a symlink in /etc/pihole" {
  echo "untouched" > /tmp/link-target
  rm -f /tmp/backup-target

  # An invalid value writes dnsmasq.conf.temp and quotes its offending line
  ln -sf /tmp/link-target /etc/pihole/dnsmasq.conf.temp
  run bash -c './pihole-FTL --config dns.revServers "[\"true,1.1.1.1,def,ghi\"]"'
  assert_line --regexp --index 0 'New dnsmasq configuration is not valid \(.+ at line [[:digit:]]+ of /etc/pihole/dnsmasq.conf.temp: "rev-server=1.1.1.1,def"\), config remains unchanged'
  assert_failure 3
  run cat /tmp/link-target
  assert_output "untouched"

  # A valid one writes the first config backup and leaves the temporary
  # custom.list of another writer alone
  echo "in progress" > /etc/pihole/custom.list.tmp
  ln -sf /tmp/backup-target /etc/pihole/config_backups/pihole.toml.1
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run ./pihole-FTL --config dns.hosts '[ "1.1.1.1 abc-custom.com def-custom.de" ]'
  assert_success
  run bash -c "./pihole-FTL wait-for 'HOSTS file written to /etc/pihole/hosts/custom.list' /var/log/pihole/FTL.log 5 $logsize_before"
  assert_success
  run cat /etc/pihole/custom.list.tmp
  assert_output "in progress"
  run test -e /tmp/backup-target
  assert_failure
  run test -L /etc/pihole/config_backups/pihole.toml.1
  assert_failure

  # Restore the shipped value for the tests that follow
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run ./pihole-FTL --config dns.hosts '[ "1.1.1.1 abc-custom.com def-custom.de", "2.2.2.2 äste.com steä.com" ]'
  assert_success
  run bash -c "./pihole-FTL wait-for 'HOSTS file written to /etc/pihole/hosts/custom.list' /var/log/pihole/FTL.log 5 $logsize_before"
  assert_success
  rm -f /tmp/link-target /tmp/backup-target /etc/pihole/custom.list.tmp
}

@test "A config change that cannot be saved fails on the CLI" {
  # A directory in place of the temporary file cannot be opened for writing
  # The lock waits until FTL has finished writing the restored file
  flock /etc/pihole/pihole.toml.lock mkdir /etc/pihole/pihole.toml.tmp
  run ./pihole-FTL --config ntp.sync.count 42
  rmdir /etc/pihole/pihole.toml.tmp
  assert_failure 1
  refute_line "42"
  run ./pihole-FTL --config ntp.sync.count
  refute_output "42"
}

@test "Config validation: --config -t does not require write permission" {
  # Invalid values are rejected, even as nobody in read-only mode
  run su nobody -s /bin/sh -c \
    'FTLCONF_misc_readOnly=true ./pihole-FTL --config -t ntp.sync.count 0'
  assert_line --partial 'Invalid value: ntp.sync.count: cannot be lower than 1'
  assert_failure 3

  # Valid values can be tested without write permission
  run su nobody -s /bin/sh -c \
    './pihole-FTL --config -t ntp.sync.count 42'
  assert_equal "${lines[-1]}" '42'
  assert_success

  # Applying changes still requires permission
  run su nobody -s /bin/sh -c \
    './pihole-FTL --config ntp.sync.count 42'
  assert_line --partial "Permission error: User nobody is not allowed to edit Pi-hole's config"
  assert_failure

  # Read-only mode prevents changes
  run env FTLCONF_misc_readOnly=true ./pihole-FTL --config ntp.sync.count 42
  assert_line --partial 'Config is in read-only mode, changes are not allowed (misc.readOnly = true)'
  assert_failure

  # No changes were applied
  run ./pihole-FTL --config ntp.sync.count
  assert_line --index 0 '8'
}

@test "Config validation: a document root that resolves to the root is rejected" {
  # Lexically /proc/self/root is a directory of its own, but it is a link
  # the kernel plants to /, so it has to be judged by where it leads
  run bash -c './pihole-FTL --config webserver.paths.webroot /proc/self/root'
  assert_line --index 0 'Invalid value: webserver.paths.webroot: "/proc/self/root" resolves to "/", which must not be "/" or overlap Pi-hole'"'"'s configuration directory ("/etc/pihole")'
  assert_failure 3

  # A link into the configuration directory is caught the same way
  ln -s /etc/pihole /tmp/webroot-link
  run bash -c './pihole-FTL --config webserver.paths.webroot /tmp/webroot-link'
  assert_line --index 0 'Invalid value: webserver.paths.webroot: "/tmp/webroot-link" resolves to "/etc/pihole", which must not be "/" or overlap Pi-hole'"'"'s configuration directory ("/etc/pihole")'
  assert_failure 3
  rm -f /tmp/webroot-link

  # A link to an ordinary directory stays configurable
  ln -s /var/www/html /var/webroot-ok
  run bash -c './pihole-FTL --config -t webserver.paths.webroot /var/webroot-ok'
  assert_success
  rm -f /var/webroot-ok

  run bash -c './pihole-FTL --config webserver.paths.webroot'
  assert_line --index 0 '/var/www/html'
}

@test "Config validation: a path not created yet is judged by where its parent leads" {
  # /proc/self/root leads to /, so the file would be created in the webroot
  run bash -c './pihole-FTL --config -t files.log.ftl /proc/self/root/var/www/html/FTL.lp'
  assert_line --index 0 'Invalid value: files.log.ftl ("/proc/self/root/var/www/html/FTL.lp") must not be inside webserver.paths.webroot ("/var/www/html")'
  assert_failure 3

  # The same with a directory that does not exist yet either
  run bash -c './pihole-FTL --config -t files.pcap /proc/self/root/var/www/html/new/dump.pcap'
  assert_line --index 0 'Invalid value: files.pcap ("/proc/self/root/var/www/html/new/dump.pcap") must not be inside webserver.paths.webroot ("/var/www/html")'
  assert_failure 3

  # Outside the webroot, the same spelling stays configurable
  run bash -c './pihole-FTL --config -t files.log.ftl /proc/self/root/var/log/pihole/FTL-new.log'
  assert_success

  # A new document root is checked against the configuration directory alike
  run bash -c './pihole-FTL --config -t webserver.paths.webroot /proc/self/root/etc/pihole/web'
  assert_line --index 0 'Invalid value: webserver.paths.webroot: "/proc/self/root/etc/pihole/web" resolves to "/etc/pihole/web", which must not be "/" or overlap Pi-hole'"'"'s configuration directory ("/etc/pihole")'
  assert_failure 3
}

@test "Fast retry is off by default and accepted by dnsmasq when enabled" {
  # Disabled by default, so dnsmasq must not see the option at all
  run bash -c 'grep -c "^fast-dns-retry=" /etc/pihole/dnsmasq.conf'
  assert_line --index 0 '0'

  # dns.fastRetry carries FLAG_RESTART_FTL, so check it with -t: writing one and
  # putting it back lets the config watcher restart FTL mid-suite. The generated
  # fast-dns-retry= line is still handed to dnsmasq for testing this way.
  run bash -c './pihole-FTL --config -t dns.fastRetry 250'
  assert_line --index 0 '250'
  assert_success
}

@test "dns.tcpLimit sets dnsmasq's TCP connection limit and rejects zero" {
  # The default is above dnsmasq's own limit of 30. Idle connections get a
  # process each, but do not count as queries
  run python3 -c '
import socket, subprocess, time
pid = open("/run/pihole-FTL.pid").read().strip()
conns = [socket.create_connection(("127.0.0.1", 53)) for _ in range(45)]
for _ in range(50):
    children = len(subprocess.run(["pgrep", "-P", pid], capture_output=True).stdout.split())
    if children >= 45: break
    time.sleep(0.1)
print("OK" if children >= 45 else children)'
  assert_line --index 0 'OK'

  # Checked with -t only, see the fast retry test above
  run bash -c './pihole-FTL --config -t dns.tcpLimit 90'
  assert_line --index 0 '90'
  assert_success
  run bash -c './pihole-FTL --config -t dns.tcpLimit 0'
  assert_failure
}

@test "A manual max-tcp-connections line takes precedence over the default of dns.tcpLimit" {
  run bash -c './pihole-FTL --config -t misc.dnsmasq_lines "[\"max-tcp-connections=80\"]"'
  assert_success

  # Two different limits are refused before they can stop dnsmasq from starting
  run bash -c 'FTLCONF_dns_tcpLimit=90 ./pihole-FTL --config -t misc.dnsmasq_lines "[\"max-tcp-connections=80\"]"'
  assert_failure
  assert_output --partial 'illegal repeated keyword'
}

@test "DNS hosts sanitization: Whitespace is normalized when saving" {
  # Set dns.hosts with various whitespace formatting issues
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c './pihole-FTL --config dns.hosts "[\"  192.168.1.1    host1.local  \", \"   10.0.0.1\\t\\thost2.local   host3.local\", \"127.0.0.1     host4.local\\t\\thost5.local\"]"'
  assert_success

  # Wait for change to become effective
  run bash -c "./pihole-FTL wait-for 'HOSTS file written to /etc/pihole/hosts/custom.list' /var/log/pihole/FTL.log 5 $logsize_before"
  assert_success

  # Check that the sanitized entries are properly formatted
  run bash -c './pihole-FTL --config dns.hosts'
  assert_line --index 0 '[ 192.168.1.1 host1.local, 10.0.0.1 host2.local host3.local, 127.0.0.1 host4.local host5.local ]'
}

@test "DNS hosts sanitization: Comments are handled correctly" {
  # Set dns.hosts with entries containing comments
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c './pihole-FTL --config dns.hosts "[\"192.168.1.1   host1.local   # this is a comment with  double spaces\", \"   10.0.0.1\\thost2.local\\t\\t\\t\"]"'
  assert_success

  # Wait for change to become effective
  run bash -c "./pihole-FTL wait-for 'HOSTS file written to /etc/pihole/hosts/custom.list' /var/log/pihole/FTL.log 5 $logsize_before"
  assert_success

  # Check that the sanitized entries are properly formatted
  run bash -c './pihole-FTL --config dns.hosts'
  assert_line --index 0 '[ 192.168.1.1 host1.local # this is a comment with  double spaces, 10.0.0.1 host2.local ]'
}

# NOTE: API config validation, auth, Lua page tests moved to pytest
# (test/api/test_api.py, test/api/test_z_auth.py)

@test "CLI: Setting and removing password leaves no net change" {
  # Set password via CLI
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c './pihole-FTL --config webserver.api.password ABC'
  assert_success

  # Wait for the running FTL instance to pick up the config file change
  run bash -c "./pihole-FTL wait-for 'pihole.toml unchanged' /var/log/pihole/FTL.log 5 $logsize_before"
  assert_success

  # Verify login is required
  run bash -c 'curl -s 127.0.0.1/api/auth'
  assert_line --partial --index 0 '"valid":false'

  # Verify correct password works
  run bash -c 'curl -s -X POST 127.0.0.1/api/auth -d "{\"password\":\"ABC\"}" | jq .session.valid'
  assert_line --index 0 "true"

  # Remove password via CLI
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c './pihole-FTL --config webserver.api.password ""'
  assert_success

  # Wait for the running FTL instance to pick up the config file change
  run bash -c "./pihole-FTL wait-for 'pihole.toml unchanged' /var/log/pihole/FTL.log 5 $logsize_before"
  assert_success

  # Verify no login is required again
  run bash -c 'curl -s 127.0.0.1/api/auth'
  assert_line --partial --index 0 '"valid":true'
  assert_line --partial --index 0 '"no password set"'
}

@test "CLI: Setting password via stdin (--config <key> -) leaves no net change" {
  # Set password via stdin (value is piped, not in argv)
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c "echo 'STDIN_PW' | ./pihole-FTL --config webserver.api.password -"
  assert_success

  # Wait for the running FTL instance to pick up the config file change
  run bash -c "./pihole-FTL wait-for 'pihole.toml unchanged' /var/log/pihole/FTL.log 5 $logsize_before"
  assert_success

  # Verify login is required
  run bash -c 'curl -s 127.0.0.1/api/auth'
  assert_line --partial --index 0 '"valid":false'

  # Verify the stdin-supplied password works
  run bash -c 'curl -s -X POST 127.0.0.1/api/auth -d "{\"password\":\"STDIN_PW\"}" | jq .session.valid'
  assert_line --index 0 "true"

  # Remove password via stdin (empty value)
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c "echo '' | ./pihole-FTL --config webserver.api.password -"
  assert_success

  # Wait for the running FTL instance to pick up the config file change
  run bash -c "./pihole-FTL wait-for 'pihole.toml unchanged' /var/log/pihole/FTL.log 5 $logsize_before"
  assert_success

  # Verify no login is required again
  run bash -c 'curl -s 127.0.0.1/api/auth'
  assert_line --partial --index 0 '"valid":true'
  assert_line --partial --index 0 '"no password set"'
}

@test "CLI: Password set via stdin is never visible in the process argv" {
  # The value must never enter the process command line: argv is visible to
  # other unprivileged users via /proc/<pid>/cmdline and `ps -eo args=`.
  # Start the CLI with stdin connected to an empty FIFO so it blocks inside
  # fgets() while we inspect its /proc/<pid>/cmdline, holding only the "-"
  # marker. FD 9 keeps the FIFO's writer side open: fgets() blocks instead
  # of seeing EOF. FD 3 belongs to BATS (TAP protocol) and must not be
  # touched here. If the CLI never starts, kill it so the suite is
  # not left with a stuck process.
  tmp="$(mktemp -d)"
  fifo="${tmp}/pw"
  mkfifo "${fifo}"
  ./pihole-FTL --config webserver.api.password - < "${fifo}" > /dev/null 2>&1 &
  cli_pid=$!
  exec 9>"${fifo}"

  # Wait until the real binary is running: before execve, /proc/<pid>/cmdline
  # still holds the fork's argv and would let this test pass vacuously
  ready=0
  for _ in $(seq 1 100); do
    if tr '\0' ' ' < "/proc/${cli_pid}/cmdline" 2>/dev/null | grep -q 'pihole-FTL'; then
      ready=1
      break
    fi
    sleep 0.05
  done
  if [ "${ready}" -ne 1 ]; then
    kill "${cli_pid}" 2>/dev/null
    wait "${cli_pid}" 2>/dev/null
    exec 9>&-
    rm -rf "${tmp}"
    fail "CLI process never started"
  fi

  # argv holds only the "-" marker, never the password itself
  run bash -c "tr '\\0' ' ' < /proc/${cli_pid}/cmdline"
  assert_success
  assert_output --partial "pihole-FTL --config webserver.api.password -"
  refute_output --partial "FIFO_PW"

  # Release the blocked reader and let the CLI finish setting the password
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  echo 'FIFO_PW' >&9
  exec 9>&-
  wait "${cli_pid}"
  run bash -c "./pihole-FTL wait-for 'pihole.toml unchanged' /var/log/pihole/FTL.log 5 $logsize_before"
  assert_success

  rm -rf "${tmp}"

  # Verify the password set this way actually works ...
  run bash -c 'curl -s -X POST 127.0.0.1/api/auth -d "{\"password\":\"FIFO_PW\"}" | jq .session.valid'
  assert_line --index 0 "true"

  # ... and clean up so later tests see no password set
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c "echo '' | ./pihole-FTL --config webserver.api.password -"
  assert_success
  run bash -c "./pihole-FTL wait-for 'pihole.toml unchanged' /var/log/pihole/FTL.log 5 $logsize_before"
  assert_success
  run bash -c 'curl -s 127.0.0.1/api/auth'
  assert_line --partial --index 0 '"valid":true'
  assert_line --partial --index 0 '"no password set"'
}

@test "CLI: Stdin --config rejects values longer than 4095 bytes" {
  # Generate a value that is exactly 4096 bytes (no newline within the
  # 4096-byte buffer means the value did not fit and would be silently
  # truncated). The CLI must refuse this with a non-zero exit code.
  run bash -c "python3 -c 'import sys; sys.stdout.write(\"a\"*4096)' | ./pihole-FTL --config webserver.api.password -"
  assert_failure
  assert_output --partial "too long"
}

@test "CLI: Stdin --config reads only the first line for multi-line input" {
  # For multi-line input, only the first line is consumed. The second
  # line ("SECOND_LINE") is dropped. We verify by piping "MULTI\nSECOND"
  # and confirming only "MULTI" was set.
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c "printf 'MULTI\nSECOND_LINE\n' | ./pihole-FTL --config webserver.api.password -"
  assert_success

  # Wait for the running FTL instance to pick up the config file change
  run bash -c "./pihole-FTL wait-for 'pihole.toml unchanged' /var/log/pihole/FTL.log 5 $logsize_before"
  assert_success

  # Only the first line was used as the password
  run bash -c 'curl -s -X POST 127.0.0.1/api/auth -d "{\"password\":\"MULTI\"}" | jq .session.valid'
  assert_line --index 0 "true"

  # The second line was NOT used
  run bash -c 'curl -s -X POST 127.0.0.1/api/auth -d "{\"password\":\"SECOND_LINE\"}" | jq .session.valid'
  refute_line --index 0 "true"

  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c "./pihole-FTL --config webserver.api.password \"\""
  assert_success
  run bash -c "./pihole-FTL wait-for 'pihole.toml unchanged' /var/log/pihole/FTL.log 5 $logsize_before"
  assert_success
}

@test "CLI: Password change survives an API write before FTL rereads pihole.toml" {
  # The PATCH reaches FTL before the housekeeper notices the CLI's write in
  # (almost) every round, three rounds make missing the window negligible
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c './pihole-FTL --config webserver.api.password RACE_PW0'
  assert_success
  run bash -c "./pihole-FTL wait-for 'pihole.toml unchanged' /var/log/pihole/FTL.log 5 $logsize_before"
  assert_success

  for i in 1 2 3; do
    sid="$(curl -s -X POST 127.0.0.1/api/auth -d "{\"password\":\"RACE_PW$((i-1))\"}" | jq -r .session.sid)"
    [[ -n "${sid}" && "${sid}" != "null" ]] || fail "Login with RACE_PW$((i-1)) failed"

    ./pihole-FTL --config webserver.api.password "RACE_PW${i}" > /dev/null
    boxed=$([[ $((i % 2)) -eq 1 ]] && echo false || echo true)
    patch="{\"config\":{\"webserver\":{\"interface\":{\"boxed\":${boxed}}}}}"
    code="$(curl -s -o /dev/null -w '%{http_code}' -X PATCH 127.0.0.1/api/config -H "X-FTL-SID: ${sid}" -d "${patch}")"
    sleep 2

    # The CLI's password is in effect and the session from before is gone
    new_sid="$(curl -s -X POST 127.0.0.1/api/auth -d "{\"password\":\"RACE_PW${i}\"}" | jq -r .session.sid)"
    [[ -n "${new_sid}" && "${new_sid}" != "null" ]] || fail "Password set via the CLI was lost (round ${i})"
    run bash -c "curl -s -H 'X-FTL-SID: ${sid}' 127.0.0.1/api/auth | jq .session.valid"
    assert_line --index 0 "false"

    # FTL rereading the file first refuses the PATCH, repeat it so every
    # round writes pihole.toml the same number of times
    if [[ "${code}" != "200" ]]; then
      curl -s -o /dev/null -X PATCH 127.0.0.1/api/config -H "X-FTL-SID: ${new_sid}" -d "${patch}"
    fi
  done

  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c "./pihole-FTL --config webserver.api.password \"\""
  assert_success
  run bash -c "./pihole-FTL wait-for 'pihole.toml unchanged' /var/log/pihole/FTL.log 5 $logsize_before"
  assert_success
  run bash -c 'curl -s 127.0.0.1/api/auth'
  assert_line --partial --index 0 '"no password set"'
  run bash -c 'curl -s -X PATCH 127.0.0.1/api/config -d "{\"config\":{\"webserver\":{\"interface\":{\"boxed\":true}}}}" | jq .config.webserver.interface.boxed'
  assert_line --index 0 "true"
}

@test "Test TLS/SSL server using self-signed certificate" {
  # -s: silent
  # -I: HEAD request
  # --http1.1: force HTTP/1.1 (the terminator advertises h2 via ALPN, else curl negotiates HTTP/2)
  # --cacert: use this CA certificate to verify the server certificate
  # --resolve: resolve pi.hole:443 to 127.0.0.1
  #            we need this line because curl is not using FTL as resolver
  #            and would otherwise not be able to resolve pi.hole
  run bash -c 'curl -sI --http1.1 --cacert /etc/pihole/test.crt --resolve pi.hole:443:127.0.0.1 https://pi.hole/'
  assert_line --partial --index 0 "HTTP/1.1 "
  run bash -c 'curl -I --cacert /etc/pihole/test.crt --resolve pi.hole:443:127.0.0.1 https://pi.hole/'
  assert_success
}

@test "TLS HTTP/1.1 requests too large for the DoH parser are answered by the web server" {
  # A request target of 2048+ bytes and a method of 8+ characters are relayed
  # to CivetWeb, so they get the same answer as over plain HTTP
  long="/api/domains/deny/regex/$(head -c 2100 /dev/zero | tr '\0' 'a')"
  tls="curl -s -o /dev/null -w %{http_code} --http1.1 --cacert /etc/pihole/test.crt --resolve pi.hole:443:127.0.0.1"
  plain="curl -s -o /dev/null -w %{http_code}"
  run bash -c "$tls -X DELETE https://pi.hole$long"
  refute_output "400"
  assert_output "$($plain -X DELETE http://127.0.0.1$long)"
  run bash -c "$tls -X PROPFIND https://pi.hole/admin/"
  refute_output "400"
  assert_output "$($plain -X PROPFIND http://127.0.0.1/admin/)"
}

@test "X.509 certificate parser returns expected result" {
  # We are getting the certificate from the config. The verbose output is the
  # OpenSSL X509_print() representation (identical to "openssl x509 -text"). It
  # is compared against a recorded expectation file, ignoring whitespace-only
  # formatting differences between OpenSSL versions (diff -w).
  run bash -c 'diff -w <(./pihole-FTL --read-x509 2>&1) test/x509_read.expected'
  assert_success
}

@test "X.509 certificate parser returns expected result (with private key)" {
  # We are explicitly specifying the certificate file here. Compare the full
  # certificate and private key dump against the recorded expectation file,
  # ignoring whitespace-only formatting differences between OpenSSL versions.
  run bash -c 'diff -w <(./pihole-FTL --read-x509-key /etc/pihole/test.pem 2>&1) test/x509_read_key.expected'
  assert_success
}

@test "X.509 certificate parser can check if domain is included" {
  run bash -c './pihole-FTL --read-x509-key /etc/pihole/test.pem pi.hole'
  assert_line --index 0 "Reading certificate from /etc/pihole/test.pem ..."
  assert_line --index 1 "Certificate matches domain pi.hole"
  assert_line --index 2 ""
  assert_success
  run bash -c './pihole-FTL --read-x509-key /etc/pihole/test.pem pi-hole.net'
  assert_line --index 0 "Reading certificate from /etc/pihole/test.pem ..."
  assert_line --index 1 "Certificate does not match domain pi-hole.net"
  assert_line --index 2 ""
  assert_failure
}

@test "X.509 certificate can be generated for a domain longer than 64 characters" {
  # A CN holds at most 64 characters, the full domain goes into the SAN
  domain="$(printf 'a%.0s' {1..63}).$(printf 'b%.0s' {1..63}).example.com"
  run bash -c "./pihole-FTL --gen-x509 /tmp/long-domain.pem ${domain}"
  assert_success
  run bash -c "./pihole-FTL --read-x509 /tmp/long-domain.pem ${domain}"
  assert_line --index 1 "Certificate matches domain ${domain}"
  assert_success
  rm -f /tmp/long-domain.pem /tmp/long-domain.crt /tmp/long-domain_ca.crt
}

@test "Test embedded GZIP compressor" {
  run bash -c './pihole-FTL gzip test/pihole-FTL.db.sql'
  assert_success
  assert_line --index 0 "Compressed test/pihole-FTL.db.sql (2.0kB) to test/pihole-FTL.db.sql.gz (689.0B), 66.0% size reduction"
  run bash -c './pihole-FTL gzip test/pihole-FTL.db.sql.gz test/pihole-FTL.db.sql.1'
  assert_success
  assert_line --index 0 "Uncompressed test/pihole-FTL.db.sql.gz (677.0B) to test/pihole-FTL.db.sql.1 (2.0kB), 199.3% size increase"
  run bash -c 'gzip -dkc test/pihole-FTL.db.sql.gz > test/pihole-FTL.db.sql.2'
  assert_success
  run bash -c 'rm test/pihole-FTL.db.sql.gz'
  assert_success
  run bash -c 'cmp test/pihole-FTL.db.sql test/pihole-FTL.db.sql.1'
  assert_success
  run bash -c 'cmp test/pihole-FTL.db.sql test/pihole-FTL.db.sql.2'
  assert_success
  run bash -c 'rm test/pihole-FTL.db.sql.[1-2]'
  assert_success

  # An existing output file is only replaced by a valid result
  echo "keep" > /tmp/gzip-keep
  echo "This is not a GZIP archive" > /tmp/gzip-keep.gz
  run ./pihole-FTL gzip /tmp/gzip-keep.gz
  assert_failure
  run cat /tmp/gzip-keep
  assert_output "keep"
  run ./pihole-FTL gzip /tmp/gzip-keep /tmp/gzip-keep
  assert_success
  run bash -c 'gzip -dc < /tmp/gzip-keep'
  assert_output "keep"
  rm -f /tmp/gzip-keep /tmp/gzip-keep.gz
}

@test "Embedded sqlite3_rsync synchronizes two local databases" {
  rm -f /tmp/rsync-origin.db* "/tmp/rsync replica.db"*
  run ./pihole-FTL sqlite3 /tmp/rsync-origin.db "PRAGMA journal_mode=WAL; CREATE TABLE t(x); INSERT INTO t VALUES(42);"
  assert_success
  run ./pihole-FTL sqlite3_rsync /tmp/rsync-origin.db "/tmp/rsync replica.db"
  assert_success
  run ./pihole-FTL sqlite3 "/tmp/rsync replica.db" "SELECT x FROM t;"
  assert_output "42"
  rm -f /tmp/rsync-origin.db* "/tmp/rsync replica.db"*
}

@test "TAR parser regression harness" {
  run ./tar_regression
  assert_success
}

@test "GZIP parser regression harness" {
  run ./gzip_regression
  assert_success
}

@test "DoT/DoH parser regression harness" {
  run ./dotdoh_regression
  assert_success
}

@test "PTR stale-response regression harness" {
  run ./ptr_response_regression
  assert_success
  assert_output --partial "HOSTNAME_WARNING_POSITION=PASS"
  assert_output --partial "PTR_RESPONSE_REGRESSION=PASS"
}

@test "TXT stat buffer regression harness" {
  run ./txt_stat_regression
  assert_success
  assert_output --partial "TXT_STAT_SERVERS_REGRESSION=PASS"
}

@test "SHA256 checksum working" {
  run bash -c './pihole-FTL sha256sum test/test.pem'
  assert_line --index 0 "ce4c01340ef46bf3bc26831f7c53763d57c863528826aa795f1da5e16d6e7b2d  test/test.pem"
}

@test "Internal IP -> name resolution works (UDP IPv4)" {
  run bash -c "./pihole-FTL ptr 127.0.0.1 | tail -n1"
  assert_line --index 0 "localhost"
}

@test "Internal IP -> name resolution works (UDP IPv6)" {
  run bash -c "./pihole-FTL ptr ::1 | tail -n1"
  assert_line --index 0 "localhost"
}

@test "Internal IP -> name resolution works (TCP IPv4)" {
  run bash -c "./pihole-FTL ptr 127.0.0.1 tcp | tail -n1"
  assert_line --index 0 "localhost"
}

@test "Internal IP -> name resolution works (TCP IPv6)" {
  run bash -c "./pihole-FTL ptr ::1 tcp | tail -n1"
  assert_line --index 0 "localhost"
}

@test "Resolving something that is not an IP address fails" {
  for address in nonsense 1:2:zz; do
    run ./pihole-FTL ptr "${address}"
    assert_failure
    assert_output "Error: Invalid IP address \"${address}\""
  done
}

count_list_reloads() {
  grep -c 'Compiled [0-9]* allow and' /var/log/pihole/FTL.log
}

# Wait until there are more list reloads than the given number
wait_for_list_reload() {
  for _ in {1..120}; do
    [[ "$(count_list_reloads)" -gt "$1" ]] && return 0
    sleep 0.25
  done
  return 1
}

@test "Teleporter export and import work with a quote in files.gravity" {
  cp /etc/pihole/gravity.db "/tmp/grav'ity.db"
  run bash -c "FTLCONF_files_gravity=\"/tmp/grav'ity.db\" ./pihole-FTL --teleporter"
  assert_success
  filename="${lines[-1]}"
  # Import only the database, pihole.toml would be written with the override
  python3 - "${filename}" <<'EOF'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as zin, zipfile.ZipFile(sys.argv[1] + ".db.zip", "w") as zout:
    for item in zin.infolist():
        # Up to v6.9, the database was stored under the path in files.gravity
        name = "tmp/grav'ity.db" if item.filename == "etc/pihole/gravity.db" else item.filename
        if item.filename != "etc/pihole/pihole.toml":
            zout.writestr(name, zin.read(item))
EOF
  before="$(count_list_reloads)"
  run bash -c "FTLCONF_files_gravity=\"/tmp/grav'ity.db\" ./pihole-FTL --teleporter ${filename}.db.zip"
  assert_output --partial "Replaced table group in /tmp/grav'ity.db"
  assert_output --partial "Replaced table client_by_group in /tmp/grav'ity.db"
  assert_line --index -7 "Imported tmp/grav'ity.db->group"
  assert_line --index -1 "Imported tmp/grav'ity.db->client_by_group"
  refute_output --partial "Imported etc/pihole/pihole.toml"
  assert_success
  run bash -c "rm ${filename} ${filename}.db.zip \"/tmp/grav'ity.db\""
  # The next test writes to the database FTL reloads the lists from
  wait_for_list_reload "${before}"
}

@test "Create, verify and re-import Teleporter file via CLI" {
  # Without --password-stdin, a script exports unencrypted and stdin is not read
  run bash -c './pihole-FTL --teleporter < /dev/null'
  assert_success
  # Get filename from last line printed by FTL
  filename="${lines[-1]}"
  run stat -c %a "${filename}"
  assert_output "600"
#  run bash -c 'zipinfo ${filename}'
#  printf "%s\n" "${lines[@]}"
#  assert_success
  before="$(count_list_reloads)"
  run bash -c "./pihole-FTL --teleporter ${filename}"
  assert_line --index -9 "Imported etc/pihole/pihole.toml"
  assert_line --index -8 "Imported etc/pihole/dhcp.leases"
  assert_line --index -7 "Imported etc/pihole/gravity.db->group"
  assert_line --index -6 "Imported etc/pihole/gravity.db->adlist"
  assert_line --index -5 "Imported etc/pihole/gravity.db->adlist_by_group"
  assert_line --index -4 "Imported etc/pihole/gravity.db->domainlist"
  assert_line --index -3 "Imported etc/pihole/gravity.db->domainlist_by_group"
  assert_line --index -2 "Imported etc/pihole/gravity.db->client"
  assert_line --index -1 "Imported etc/pihole/gravity.db->client_by_group"
  assert_success
  run bash -c "rm ${filename}"

  # The running FTL reloads the lists
  wait_for_list_reload "${before}"
}

@test "Create and re-import password-protected Teleporter file via CLI" {
  run bash -c 'echo "secret pw" | ./pihole-FTL --teleporter --password-stdin'
  assert_success
  filename="${lines[-1]}"
  [[ "${filename}" == *.zip.enc ]]
  run stat -c %a "${filename}"
  assert_output "600"
  run bash -c "head -c 8 ${filename}"
  assert_output "PIHOLETP"
  run bash -c "echo wrong | ./pihole-FTL --teleporter --password-stdin ${filename}"
  assert_failure
  assert_line --index -1 --partial "Wrong password or corrupted archive"
  run bash -c "./pihole-FTL --teleporter ${filename} < /dev/null"
  assert_failure
  assert_output --partial "pass the password with --password-stdin"
  run bash -c "echo 'secret pw' | ./pihole-FTL --teleporter --password-stdin ${filename}"
  assert_success
  assert_line --index -1 "Imported etc/pihole/gravity.db->client_by_group"
  run bash -c "rm ${filename}"
}

@test "Teleporter CLI waits for a slow password on stdin and refuses a missing one" {
  run bash -c '(sleep 4; echo "secret pw") | ./pihole-FTL --teleporter --password-stdin'
  assert_success
  filename="${lines[-1]}"
  [[ "${filename}" == *.zip.enc ]]
  run bash -c "rm ${filename}"
  run bash -c './pihole-FTL --teleporter --password-stdin < /dev/null'
  assert_failure
  assert_output --partial "Error: Empty password on stdin"
}

@test "Teleporter CLI warns when it ignores a password on stdin" {
  run bash -c "echo 'secret pw' | ./pihole-FTL --teleporter"
  assert_success
  assert_output --partial "Warning: Ignoring stdin without --password-stdin, the archive is not encrypted"
  filename="${lines[-1]}"
  [[ "${filename}" == *.zip ]]
  run bash -c "rm ${filename}"
  echo 'secret pw' > /tmp/teleporter_pw
  run bash -c './pihole-FTL --teleporter < /tmp/teleporter_pw'
  rm /tmp/teleporter_pw
  assert_success
  assert_output --partial "Warning: Ignoring stdin"
  run bash -c "rm ${lines[-1]}"
  run bash -c './pihole-FTL --teleporter < /dev/null'
  assert_success
  refute_output --partial "Warning: Ignoring stdin"
  run bash -c "rm ${lines[-1]}"
}

@test "Teleporter CLI refuses an unencrypted archive when given a password" {
  run bash -c './pihole-FTL --teleporter < /dev/null'
  assert_success
  filename="${lines[-1]}"
  run bash -c "echo 'secret pw' | ./pihole-FTL --teleporter --password-stdin ${filename}"
  assert_failure
  assert_line --index -1 --partial "This Teleporter archive is not password-protected"
  run bash -c "rm ${filename}"
}

@test "Teleporter import via CLI is refused in read-only mode" {
  # Exporting changes nothing and keeps working
  run env FTLCONF_misc_readOnly=true ./pihole-FTL --teleporter
  assert_success
  filename="${lines[-1]}"
  run env FTLCONF_misc_readOnly=true ./pihole-FTL --teleporter "${filename}"
  assert_line --partial 'Config is in read-only mode, changes are not allowed (misc.readOnly = true)'
  refute_output --partial "Imported etc/pihole/pihole.toml"
  assert_failure
  run rm "${filename}"
}

# NOTE: Config file rotation count test moved to test_final.bats

@test "Suggest expected completions" {
  run bash -c './pihole-FTL --complete pihole-FTL versio'
  assert_line --index 0 "version"
  assert_line --index 1 ""
  run bash -c './pihole-FTL --complete pihole-FTL --config debug.ne'
  assert_line --index 0 "debug.networking"
  assert_line --index 1 "debug.netlink"
  assert_line --index 2 ""
  run bash -c './pihole-FTL --complete pihole-FTL --config debug.networking t'
  assert_line --index 0 "true"
  assert_line --index 1 ""
  # adding -t (test a value) yields the same completions
  run bash -c './pihole-FTL --complete pihole-FTL --config -t debug.ne'
  assert_line --index 0 "debug.networking"
  assert_line --index 1 "debug.netlink"
  assert_line --index 2 ""
  run bash -c './pihole-FTL --complete pihole-FTL --config -t debug.networking t'
  assert_line --index 0 "true"
  assert_line --index 1 ""
  # adding -q (quiet query) yields the same key completions
  run bash -c './pihole-FTL --complete pihole-FTL --config -q debug.ne'
  assert_line --index 0 "debug.networking"
  assert_line --index 1 "debug.netlink"
  assert_line --index 2 ""
  # -q is only for querying a value, so no value is suggested
  run bash -c './pihole-FTL --complete pihole-FTL --config -q debug.networking t'
  assert_output ""
}


@test "Webserver options are logged as expected" {
  run bash -c 'grep -F "Webserver option 0/17: document_root=/var/www/html" /var/log/pihole/webserver.log'
  assert_success
  run bash -c 'grep -F "Webserver option 1/17: error_pages=/var/www/html/admin/" /var/log/pihole/webserver.log'
  assert_success
  # The terminator owns the secure ports; CivetWeb gets the plaintext ports plus its loopback backend.
  run bash -c 'grep -F "Webserver option 2/17: listening_ports=80o,[::]:80o,8081,127.0.0.1:0" /var/log/pihole/webserver.log'
  assert_success
  run bash -c 'grep -F "Webserver option 3/17: decode_url=yes" /var/log/pihole/webserver.log'
  assert_success
  run bash -c 'grep -F "Webserver option 4/17: enable_directory_listing=no" /var/log/pihole/webserver.log'
  assert_success
  run bash -c 'grep -F "Webserver option 5/17: num_threads=50" /var/log/pihole/webserver.log'
  assert_success
  run bash -c 'grep -F "Webserver option 6/17: authentication_domain=pi.hole" /var/log/pihole/webserver.log'
  assert_success
  run bash -c 'grep -F "Webserver option 7/17: additional_header=X-DNS-Prefetch-Control: off\r\nContent-Security-Policy: default-src '"'none'"'; connect-src '"'self'"'; font-src '"'self'"'; frame-ancestors '"'none'"'; img-src '"'self'"' data:; manifest-src '"'self'"'; script-src '"'self'"'; style-src '"'self'"' '"'unsafe-inline'"'; form-action '"'self'"'\r\nX-Frame-Options: DENY\r\nX-XSS-Protection: 0\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: strict-origin-when-cross-origin\r\n" /var/log/pihole/webserver.log'
  assert_success
  run bash -c 'grep -F "Webserver option 8/17: index_files=index.html,index.htm,index.lp" /var/log/pihole/webserver.log'
  assert_success
  run bash -c 'grep -F "Webserver option 9/17: enable_keep_alive=yes" /var/log/pihole/webserver.log'
  assert_success
  run bash -c 'grep -F "Webserver option 10/17: keep_alive_timeout_ms=5000" /var/log/pihole/webserver.log'
  assert_success
  # Nagle disabled so small TLS responses are not delayed on the client's ACK.
  run bash -c 'grep -F "Webserver option 11/17: tcp_nodelay=1" /var/log/pihole/webserver.log'
  assert_success
  run bash -c 'grep -F "Webserver option 12/17: lua_server_page_pattern=**.lp$" /var/log/pihole/webserver.log'
  assert_success
  run bash -c 'grep -F "Webserver option 13/17: lua_script_pattern=" /var/log/pihole/webserver.log'
  assert_success
  run bash -c 'grep -F "Webserver option 14/17: ssi_pattern=" /var/log/pihole/webserver.log'
  assert_success
  # The terminator's per-boot backend-auth secret; its value is redacted in the log.
  run bash -c 'grep -F "Webserver option 15/17: proxy_protocol_secret=<per-boot secret>" /var/log/pihole/webserver.log'
  assert_success
  # webserver.trustedProxies, IPv4 entries also IPv4-mapped
  run bash -c 'grep -F "Webserver option 16/17: proxy_protocol_trusted_peers=+127.0.0.4,+[::ffff:127.0.0.4]/128" /var/log/pihole/webserver.log'
  assert_success
  # No ssl_certificate: CivetWeb runs plaintext behind the terminator, which owns the cert.
  run bash -c 'grep -F "Webserver option 17/17: <END OF OPTIONS>" /var/log/pihole/webserver.log'
  assert_success
}

@test "Redirect port answers 308 to the TLS port" {
  run bash -c 'curl -s -o /dev/null -w "%{http_code} %{redirect_url}" "http://127.0.0.1:8081/admin/x%20y?a=1"'
  assert_output "308 https://pi.hole/admin/x%20y?a=1"
}

@test "An HTTP/2 client that leaves right after the handshake is no warning" {
  # Gone before the first poll, as a client with a wrong certificate pin is
  before=$(grep -c "terminator_h2_serve" /var/log/pihole/FTL.log || true)
  run python3 -c 'import socket, ssl
c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
c.check_hostname = False
c.verify_mode = ssl.CERT_NONE
c.set_alpn_protocols(["h2"])
s = c.wrap_socket(socket.create_connection(("127.0.0.1", 443)))
print(s.selected_alpn_protocol())
s.close()'
  assert_output "h2"
  sleep 1
  run bash -c 'grep -c "terminator_h2_serve" /var/log/pihole/FTL.log'
  assert_output "${before}"
}

@test "Gravity: API write waits for a concurrent reader instead of failing" {
  # gravity_updated() reads gravity.db from its own connection once per second
  # and a write meeting such a reader has to wait for it. Hold a read
  # transaction here, write through the API while it is held, and release the
  # reader once the busy handler of the write was seen waiting (debug.database
  # is enabled in the test configuration)
  rm -f /tmp/gravity_reader_ready /tmp/gravity_reader_release /tmp/gravity_put_result
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  cat > /tmp/gravity_reader.sql << 'SQL'
BEGIN;
SELECT count(*) FROM domainlist;
.shell touch /tmp/gravity_reader_ready
.shell i=0; while [ ! -f /tmp/gravity_reader_release ] && [ $i -lt 200 ]; do sleep 0.05; i=$((i+1)); done
COMMIT;
SQL
  ./pihole-FTL sqlite3 -interactive /etc/pihole/gravity.db < /tmp/gravity_reader.sql > /dev/null 2>&1 3>&- &
  reader=$!

  # Do not guess how long the reader needs to take its lock
  for _ in $(seq 1 100); do
    [ -f /tmp/gravity_reader_ready ] && break
    sleep 0.05
  done
  reader_ready=no
  [ -f /tmp/gravity_reader_ready ] && reader_ready=yes

  # Release the reader as soon as the write is waiting for it. This is well
  # within the busy timeout, however long the request took to get there.
  # The watch starts before the write and reads only what was logged since
  # this test started
  ./pihole-FTL wait-for "Database busy - waiting" /var/log/pihole/FTL.log 5 "$logsize_before" > /dev/null 3>&- &
  waiter=$!

  # Write while the reader holds its lock
  curl -s -o /dev/null -w "%{http_code}" -X PUT http://127.0.0.1/api/domains/deny/exact/lockrace.ftl -d '{"comment":"busy handler regression","groups":[0],"enabled":true}' > /tmp/gravity_put_result 2> /dev/null 3>&- &
  put=$!

  write_waited=no
  wait "${waiter}" && write_waited=yes
  touch /tmp/gravity_reader_release

  wait "${put}" || true
  wait "${reader}" || true
  put_code="$(cat /tmp/gravity_put_result)"

  # Clean up before asserting so a failure does not leak into later tests
  rm -f /tmp/gravity_reader_ready /tmp/gravity_reader_release /tmp/gravity_put_result /tmp/gravity_reader.sql
  delete_code="$(curl -s -o /dev/null -w "%{http_code}" -X DELETE http://127.0.0.1/api/domains/deny/exact/lockrace.ftl)"

  printf "reader ready: %s, write waited: %s, PUT: %s, DELETE: %s\n" "${reader_ready}" "${write_waited}" "${put_code}" "${delete_code}"
  [[ "${reader_ready}" == "yes" ]]
  [[ "${write_waited}" == "yes" ]]
  [[ "${put_code}" == "200" || "${put_code}" == "201" ]]
  [[ "${delete_code}" == "204" ]]
}

# NOTE: FTL termination test moved to run.sh (runs after both BATS and pytest)

@test "NTP client counts the replies of a server advertising a coarse precision" {
  # The server advertises 2^-9 s (about 2 ms), coarser than a loopback round
  # trip. FTL's own NTP server listens on 127.0.0.1 only (test/pihole.toml)
  python3 test/fakentp.py 127.0.0.5 -9 > "${BATS_TEST_TMPDIR}/fakentp.out" 2>&1 &
  local pid=$!
  for i in $(seq 1 50); do
    grep -q ready "${BATS_TEST_TMPDIR}/fakentp.out" && break
    sleep 0.1
  done
  local got
  got=$(./pihole-FTL ntp 127.0.0.5 2>&1 | grep -o "Received [0-9]*/[0-9]* valid NTP replies")
  kill "$pid"
  printf "%s\n" "${got}"
  # Every reply counts, none is discarded for being more precise than the server
  [[ "${got}" =~ Received\ ([0-9]+)/([0-9]+) ]]
  [[ ${BASH_REMATCH[1]} -gt 0 && ${BASH_REMATCH[1]} == "${BASH_REMATCH[2]}" ]]
}

@test "Designated resolver: SYNTHESIZE, BLOCK, FORWARD modes" {
  # SYNTHESIZE: serves _dns.resolver.arpa with DoH, DoT, and DoQ SVCB records
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c './pihole-FTL --config dns.specialDomains.designatedResolver SYNTHESIZE'
  run bash -c "./pihole-FTL wait-for 'pihole.toml unchanged' /var/log/pihole/FTL.log 5 $logsize_before || true"
  run bash -c "dig SVCB _dns.resolver.arpa @127.0.0.1"
  assert_output --partial "status: NOERROR"
  assert_output --partial "EDE: 29"
  assert_output --partial $'_dns.resolver.arpa.\t0\tIN\tSVCB\t3 pi.hole. alpn="h2,h3" port=443 key7="/dns-query{?dns}"'
  assert_output --partial $'_dns.resolver.arpa.\t0\tIN\tSVCB\t3 pi.hole. alpn="h2,h3" port=9443 key7="/dns-query{?dns}"'
  assert_output --partial $'_dns.resolver.arpa.\t0\tIN\tSVCB\t2 pi.hole. alpn="dot" port=853'
  assert_output --partial $'_dns.resolver.arpa.\t0\tIN\tSVCB\t1 pi.hole. alpn="doq" port=853'
  refute_output --partial "port=9444"

  # IPv4-only HTTPS port is not advertised to IPv6 queries
  run bash -c "dig -6 SVCB _dns.resolver.arpa @::1"
  assert_output --partial "status: NOERROR"
  refute_output --partial "port=9443"

  # TCP Do53 must also get address-scoped ports (local destination captured from confd)
  run bash -c "dig +tcp SVCB _dns.resolver.arpa @127.0.0.1"
  assert_output --partial "status: NOERROR"
  assert_output --partial "EDE: 29"
  assert_output --partial $'_dns.resolver.arpa.\t0\tIN\tSVCB\t3 pi.hole. alpn="h2,h3" port=443 key7="/dns-query{?dns}"'
  assert_output --partial $'_dns.resolver.arpa.\t0\tIN\tSVCB\t3 pi.hole. alpn="h2,h3" port=9443 key7="/dns-query{?dns}"'
  refute_output --partial "port=9444"

  # +noedns must not produce a malformed reply, and truncation must keep
  # ANCOUNT in sync with the records actually carried.
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c './pihole-FTL --config webserver.domain long-name-for-truncation-test-purpose-xxxxxxxxxxxxxxx.long-name-for-truncation-test-purpose-yyyyyyyyyyyyyyy.pi.hole'
  run bash -c "./pihole-FTL wait-for 'pihole.toml unchanged' /var/log/pihole/FTL.log 5 $logsize_before || true"
  run bash -c "for i in \$(seq 1 50); do ss -ltn '( sport = :443 )' | grep -q LISTEN && break; sleep 0.2; done"
  run bash -c "dig +noedns +ignore SVCB _dns.resolver.arpa @127.0.0.1"
  dig_output="$output"
  # Restore domain before assertions so a failure does not leave the long name behind
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c './pihole-FTL --config webserver.domain pi.hole'
  run bash -c "./pihole-FTL wait-for 'pihole.toml unchanged' /var/log/pihole/FTL.log 5 $logsize_before || true"
  run bash -c "for i in \$(seq 1 50); do ss -ltn '( sport = :443 )' | grep -q LISTEN && break; sleep 0.2; done"
  output="$dig_output"
  assert_output --partial "status: NOERROR"
  assert_output --regexp "[; ]tc[; ]"
  records=$(echo "$output" | grep -cE "^[^;].*[[:space:]]IN[[:space:]]+SVCB[[:space:]]" || true)
  [ "$records" -lt 4 ]
  [ "$records" -gt 0 ]
  assert_output --partial "ANSWER: ${records}"

  # Case-insensitive DDR name and trailing dot match the same synthesized answer
  run bash -c "dig SVCB _DNS.RESOLVER.ARPA @127.0.0.1"
  assert_output --partial "status: NOERROR"
  assert_output --partial "EDE: 29"
  assert_output --partial 'alpn="h2,h3" port=443 key7="/dns-query{?dns}"'
  assert_output --partial 'alpn="h2,h3" port=9443 key7="/dns-query{?dns}"'
  assert_output --partial 'alpn="dot" port=853'
  assert_output --partial 'alpn="doq" port=853'
  run bash -c "dig SVCB _dns.resolver.arpa. @127.0.0.1"
  assert_output --partial "status: NOERROR"
  assert_output --partial "EDE: 29"
  assert_output --partial $'_dns.resolver.arpa.\t0\tIN\tSVCB\t3 pi.hole. alpn="h2,h3" port=443 key7="/dns-query{?dns}"'
  assert_output --partial $'_dns.resolver.arpa.\t0\tIN\tSVCB\t3 pi.hole. alpn="h2,h3" port=9443 key7="/dns-query{?dns}"'

  # SYNTHESIZE owns the entire resolver.arpa zone
  run bash -c "dig A resolver.arpa @127.0.0.1"
  assert_output --partial "status: NOERROR"
  assert_output --partial "EDE: 29"

  # _dns.resolver.arpa exists only as synthesized SVCB; other types are NODATA
  run bash -c "dig A _dns.resolver.arpa @127.0.0.1"
  assert_output --partial "status: NOERROR"
  assert_output --partial "EDE: 29"
  assert_output --partial "ANSWER: 0"
  run bash -c "dig AAAA _dns.resolver.arpa @127.0.0.1"
  assert_output --partial "status: NOERROR"
  assert_output --partial "EDE: 29"
  assert_output --partial "ANSWER: 0"
  run bash -c "dig TXT _dns.resolver.arpa @127.0.0.1"
  assert_output --partial "status: NOERROR"
  assert_output --partial "EDE: 29"
  assert_output --partial "ANSWER: 0"

  # Zone apex and arbitrary subdomains are owned, but no SVCB records are synthesized for them
  run bash -c "dig SVCB resolver.arpa @127.0.0.1"
  assert_output --partial "status: NOERROR"
  assert_output --partial "EDE: 29"
  assert_output --partial "ANSWER: 0"
  run bash -c "dig SVCB foo.resolver.arpa @127.0.0.1"
  assert_output --partial "status: NOERROR"
  assert_output --partial "EDE: 29"
  assert_output --partial "ANSWER: 0"
  run bash -c "dig A foo._dns.resolver.arpa @127.0.0.1"
  assert_output --partial "status: NOERROR"
  assert_output --partial "EDE: 29"
  assert_output --partial "ANSWER: 0"

  # BLOCK: NODATA with EDE 15 for the whole resolver.arpa zone
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c './pihole-FTL --config dns.specialDomains.designatedResolver BLOCK'
  run bash -c "./pihole-FTL wait-for 'pihole.toml unchanged' /var/log/pihole/FTL.log 5 $logsize_before"
  run bash -c "dig SVCB _dns.resolver.arpa @127.0.0.1"
  assert_output --partial "status: NOERROR"
  assert_output --partial "EDE: 15"
  assert_output --partial "ANSWER: 0"
  run bash -c "dig A resolver.arpa @127.0.0.1"
  assert_output --partial "status: NOERROR"
  assert_output --partial "EDE: 15"
  assert_output --partial "ANSWER: 0"
  run bash -c "dig AAAA foo.resolver.arpa @127.0.0.1"
  assert_output --partial "status: NOERROR"
  assert_output --partial "EDE: 15"
  assert_output --partial "ANSWER: 0"

  # Allowlisted resolver.arpa name must not be intercepted, even after it is cached
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c 'curl -s -o /tmp/allow_resolver.json -w "%{http_code}" -X PUT "http://127.0.0.1/api/domains/allow/exact/allowed.resolver.arpa" -H "Content-Type: application/json" -d "{\"comment\":\"test\",\"groups\":[0],\"enabled\":true}"'
  [[ "${output}" == "200" || "${output}" == "201" ]]
  run bash -c "./pihole-FTL wait-for 'Resetting per-client DNS cache' /var/log/pihole/FTL.log 5 $logsize_before"
  run bash -c "dig A allowed.resolver.arpa @127.0.0.1"
  refute_output --partial "EDE: 15"
  refute_output --partial "EDE: 29"
  # Second query hits the cache path
  run bash -c "dig A allowed.resolver.arpa @127.0.0.1"
  refute_output --partial "EDE: 15"
  refute_output --partial "EDE: 29"
  run bash -c 'curl -s -o /dev/null -w "%{http_code}" -X DELETE "http://127.0.0.1/api/domains/allow/exact/allowed.resolver.arpa"'
  [[ "${output}" == "200" || "${output}" == "204" ]]
  rm -f /tmp/allow_resolver.json

  # Label boundary prevents unrelated names from matching
  run bash -c "dig A notresolver.arpa @127.0.0.1"
  refute_output --partial "EDE: 15"
  refute_output --partial "EDE: 29"

  # FORWARD: not intercepted by Pi-hole
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c './pihole-FTL --config dns.specialDomains.designatedResolver FORWARD'
  run bash -c "./pihole-FTL wait-for 'pihole.toml unchanged' /var/log/pihole/FTL.log 5 $logsize_before"
  run bash -c "dig SVCB _dns.resolver.arpa @127.0.0.1"
  refute_output --partial "EDE: 15"
  refute_output --partial "EDE: 29"
  run bash -c "grep '_dns.resolver.arpa' /var/log/pihole/pihole.log | grep 'forwarded'"
  assert_output --partial "forwarded"

  # Label boundary also holds in SYNTHESIZE mode
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c './pihole-FTL --config dns.specialDomains.designatedResolver SYNTHESIZE'
  run bash -c "./pihole-FTL wait-for 'pihole.toml unchanged' /var/log/pihole/FTL.log 5 $logsize_before"
  run bash -c "dig A notresolver.arpa @127.0.0.1"
  refute_output --partial "EDE: 15"
  refute_output --partial "EDE: 29"

  # Boolean in pihole.toml is accepted without warning and migrated on reload
  logsize_before=$(stat -c%s /var/log/pihole/FTL.log)
  run bash -c 'sed -i "s/^    designatedResolver = .*/    designatedResolver = true/" /etc/pihole/pihole.toml'
  run bash -c "./pihole-FTL wait-for 'Reloading config due to pihole.toml change' /var/log/pihole/FTL.log 10 $logsize_before"
  assert_success
  run bash -c './pihole-FTL --config dns.specialDomains.designatedResolver'
  assert_output --partial "BLOCK"
  run bash -c "tail -c +$((logsize_before + 1)) /var/log/pihole/FTL.log | grep 'Ignoring dns.specialDomains.designatedResolver in pihole.toml: not a valid string' || true"
  refute_output --partial "Ignoring dns.specialDomains.designatedResolver in pihole.toml: not a valid string"

  # CLI accepts boolean values with the same mapping
  run bash -c './pihole-FTL --config dns.specialDomains.designatedResolver true'
  run bash -c './pihole-FTL --config dns.specialDomains.designatedResolver'
  assert_output --partial "BLOCK"
  run bash -c './pihole-FTL --config dns.specialDomains.designatedResolver false'
  run bash -c './pihole-FTL --config dns.specialDomains.designatedResolver'
  assert_output --partial "FORWARD"

  # Environment variable is accepted with the same mapping
  run bash -c 'FTLCONF_dns_specialDomains_designatedResolver=true ./pihole-FTL --config dns.specialDomains.designatedResolver'
  assert_output --partial "BLOCK"
  run bash -c 'FTLCONF_dns_specialDomains_designatedResolver=false ./pihole-FTL --config dns.specialDomains.designatedResolver'
  assert_output --partial "FORWARD"

  # Reset to default
  run bash -c './pihole-FTL --config dns.specialDomains.designatedResolver BLOCK'
  run bash -c './pihole-FTL --config dns.specialDomains.designatedResolver'
  assert_output --partial "BLOCK"
}
