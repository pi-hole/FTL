/* Pi-hole: A black hole for Internet advertisements
*  (c) 2017 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  DNS Client Implementation
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */

#include "FTL.h"
#include "resolve.h"
#include "shmem.h"
// struct config
#include "config/config.h"
// sleepms()
#include "timers.h"
// logging routines
#include "log.h"
// global variable killed
#include "signals.h"
// struct _res
#include <resolv.h>
// resolveNetworkTableNames()
#include "database/network-table.h"
// resolver_ready
#include "daemon.h"
// log_hostname_warning()
#include "database/message-table.h"
// Eventqueue routines
#include "events.h"
// resolve_regex_cnames()
#include "regex_r.h"
#include <poll.h>
#include <time.h>
// TCP_MAX_QUERIES
#include "dnsmasq/config.h"
// get_secure_randomness()
#include "config/password.h"
// dotdoh_fd_track(), dotdoh_fd_close()
#include "dotdoh/server.h"
// rename_client()
#include "name-history.h"

// Wall-clock budget for a single PTR lookup, used both as the socket-level
// receive timeout and as the deadline bounding the receive loops below
#define RESOLVER_TIMEOUT_MS 2000

// Source port of the UDP lookup in progress, zero if there is none
_Atomic in_port_t resolver_port = 0;

// Function Prototypes
static size_t nameToDNS(unsigned char *dns, const size_t dnslen, const char *host, const size_t hostlen) __attribute__((nonnull(1,3)));
static unsigned char *nameFromDNS(unsigned char *reader, unsigned char *buffer, const unsigned char *end, uint16_t *count) __attribute__((malloc)) __attribute__((nonnull(1,2,3,4)));

// Avoid "error: packed attribute causes inefficient alignment for ..." on ARM32
// builds due to the use of __attribute__((packed)) in the following structs
// Their correct size is enforced for each by the _Static_assert below
_Pragma("GCC diagnostic push")
_Pragma("GCC diagnostic ignored \"-Wattributes\"")

// DNS header structure
struct DNS_HEADER
{
	uint16_t id; // identification number

#if !defined(__BYTE_ORDER__)
#error "Unknown byte order, cannot lay out the DNS header flags"
#elif __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
	// On big-endian targets, bit-fields are allocated starting at the most
	// significant bit, so the flags have to be listed in wire order
	bool qr :1; // query/response flag
	uint8_t opcode :4; // purpose of message
	bool aa :1; // authoritative answer
	bool tc :1; // truncated message
	bool rd :1; // recursion desired

	bool ra :1; // recursion available
	bool z :1; // its z! reserved
	bool ad :1; // authenticated data
	bool cd :1; // checking disabled
	uint8_t rcode :4; // response code
#else
	bool rd :1; // recursion desired
	bool tc :1; // truncated message
	bool aa :1; // authoritative answer
	uint8_t opcode :4; // purpose of message
	bool qr :1; // query/response flag

	uint8_t rcode :4; // response code
	bool cd :1; // checking disabled
	bool ad :1; // authenticated data
	bool z :1; // its z! reserved
	bool ra :1; // recursion available
#endif

	uint16_t q_count; // number of question entries
	uint16_t ans_count; // number of answer entries
	uint16_t auth_count; // number of authority entries
	uint16_t add_count; // number of resource entries
} __attribute__((packed));

// Constant sized fields of query structure
struct QUESTION
{
	uint16_t qtype;
	uint16_t qclass;
};

// Constant sized fields of the resource record structure
struct R_DATA
{
	uint16_t type;
	uint16_t class;
	uint32_t ttl; // RFC 1035 defines the TTL field as "positive values of a signed 32bit number"
	uint16_t data_len;
} __attribute__((packed));
_Pragma("GCC diagnostic pop")

// Wire-format sizes, checked at compile time as assert() is gone with NDEBUG
_Static_assert(sizeof(struct DNS_HEADER) == 12, "DNS_HEADER must be 12 bytes");
_Static_assert(sizeof(struct QUESTION) == 4, "QUESTION must be 4 bytes");
_Static_assert(sizeof(struct R_DATA) == 10, "R_DATA must be 10 bytes");

// Pointers to resource record contents
struct RES_RECORD
{
	unsigned char *name;
	struct R_DATA *resource;
	uint8_t *rdata;
};

/**
 * @brief Converts a socket error number to a human-readable string.
 *
 * This function takes an error number (errno) and returns a string
 * describing the error. It provides specific messages for common
 * socket errors such as EAGAIN and ECONNREFUSED, and falls back to
 * the standard strerror function for other error numbers.
 *
 * @param errno The error number to convert.
 * @return A string describing the error.
 */
static const char *strsockerr(const int err)
{
	if(err == EAGAIN)
		return "Timeout - no response from upstream DNS server";
	else if(err == ECONNREFUSED)
		return "Connection refused by upstream DNS server";
	else
		return strerror(err);
}

// see https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml
static const char *getDNScode(int code)
{
	switch(code)
	{
		case 0:
			return "NoError";
		case 1:
			return "FormErr (Format Error)";
		case 2:
			return "ServFail (Server Failure)";
		case 3:
			return "NXDomain (Non-Existent Domain)";
		case 4:
			return "NotImp (Not Implemented)";
		case 5:
			return "Refused (Query Refused)";
		case 6:
			return "YXDomain (Name Exists when it should not)";
		case 7:
			return "YXRRSet (RR Set Exists when it should not)";
		case 8:
			return "NXRRSet (RR Set that should exist does not)";
		case 9:
			return "NotAuth (Server Not Authoritative for zone)";
		case 10:
			return "NotZone (Name not contained in zone)";
		case 11:
			return "DSOTYPENI (DSO-TYPE Not Implemented)";
		case 16:
			return "BADVERS (Bad OPT Version) -or- BADSIG (TSIG Signature Failure)";
		case 17:
			return "BADKEY (Key not recognized)";
		case 18:
			return "BADTIME (Signature out of time window)";
		case 19:
			return "BADMODE (Bad TKEY Mode)";
		case 20:
			return "BADNAME (Duplicate key name)";
		case 21:
			return "BADALG (Algorithm not supported)";
		case 22:
			return "BADTRUNC (Bad Truncation)";
		case 23:
			return "BADCOOKIE (Bad/missing Server Cookie)";
		default:
			;
	}

	if((code >= 24 && code <= 3840) || (code >= 4096 && code <= 65535))
		return "Unassigned";
	else if(code >= 3841 && code <= 4095)
		return "Reserved for Private Use";

	// else:
	return "Unknown";
}

// Validate given hostname, on failure badpos is the offset of the first
// invalid character
static bool valid_hostname(char *name, const char *clientip, unsigned int *badpos)
{
	*badpos = 0;

	// Check for validity of input
	if(name == NULL)
		return false;

	// Check for maximum length of hostname
	// Truncate if too long (MAXHOSTNAMELEN defaults to 64, see asm-generic/param.h)
	if(strlen(name) > MAXHOSTNAMELEN)
	{
		log_warn("Hostname of client %s too long, truncating to %d chars!",
		         clientip, MAXHOSTNAMELEN);
		// We can modify the string in-place as the target is
		// shorter than the source
		name[MAXHOSTNAMELEN] = '\0';
	}

	// Iterate over characters in hostname
	// to check for legal char: A-Z a-z 0-9 - _ .
	unsigned int len = strlen(name);
	for (unsigned int i = 0; i < len; i++)
	{
		const char c = name[i];
		if ((c >= 'A' && c <= 'Z') ||
		    (c >= 'a' && c <= 'z') ||
		    (c >= '0' && c <= '9') ||
			 c == '-' ||
			 c == '_' ||
			 c == '.' )
			continue;

		// Invalid character found => return hostname being invalid
		*badpos = i;
		return false;
	}

	// No invalid characters found
	return true;
}

// Return if we want to resolve address to names at all
// (may be disabled due to config settings)
bool __attribute__((pure)) resolve_names(void)
{
	if(!config.resolver.resolveIPv4.v.b && !config.resolver.resolveIPv6.v.b)
		return false;
	return true;
}

// Return if we want to resolve this type of address to a name
bool __attribute__((pure)) resolve_this_name(const char *ipaddr)
{
	const bool is_ipv6 = strstr(ipaddr, ":") != NULL;
	if(!config.resolver.resolveIPv4.v.b && !is_ipv6)
		return false;
	if(!config.resolver.resolveIPv6.v.b && is_ipv6)
		return false;
	return true;
}

int create_socket(bool tcp)
{
	// Create a UDP (datagram) or TCP (stream) socket
	const int sock = socket(AF_INET, tcp ? SOCK_STREAM : SOCK_DGRAM, tcp ? IPPROTO_TCP : IPPROTO_UDP);
	if(sock < 0)
	{
		log_err("Unable to create DNS resolver socket: %s", strerror(errno));
		return -1;
	}
	// A TCP connection forks a dnsmasq worker, which must not keep this end open
	if(tcp)
		dotdoh_fd_track(sock);

	// Set timeout for socket
	struct timeval tv;
	tv.tv_sec = RESOLVER_TIMEOUT_MS / 1000;
	tv.tv_usec = (RESOLVER_TIMEOUT_MS % 1000) * 1000;
	if(setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0)
	{
		log_err("Unable to set DNS resolver socket timeout: %s", strerror(errno));
		if(tcp)
			dotdoh_fd_close(sock);
		else
			close(sock);
		return -1;
	}

	// The DNS server we talk to is always the local dnsmasq
	struct sockaddr_in dest = { 0 };
	dest.sin_family = AF_INET; // IPv4
	dest.sin_addr.s_addr = htonl(INADDR_LOOPBACK); // 127.0.0.1
	dest.sin_port = htons(config.dns.port.v.u16); // Configured DNS port

	// Connect to the DNS server. This is done for UDP as well: connecting
	// fixes the peer, so the kernel drops datagrams from foreign sources
	// for us and, more importantly, reports ICMP errors on this socket. A
	// dnsmasq that is not listening then fails with ECONNREFUSED right
	// away instead of making us wait out the receive timeout
	if(connect(sock, (struct sockaddr*)&dest, sizeof(dest)) < 0)
	{
		log_err("Unable to connect to DNS resolver: %s", strerror(errno));
		if(tcp)
			dotdoh_fd_close(sock);
		else
			close(sock);
		return -1;
	}

	return sock;
}

// Helper macro to reduce code duplication
#define log_resolve_info(host, port, tcp) { log_info("Tried to resolve PTR \"%s\" on 127.0.0.1#%u (%s)", host, port, tcp ? "TCP" : "UDP"); }

static int64_t resolver_monotonic_msec(void)
{
	struct timespec now = { 0 };
	if(clock_gettime(CLOCK_MONOTONIC, &now) != 0)
		return -1;

	return (int64_t)now.tv_sec * 1000LL + now.tv_nsec / 1000000LL;
}

// Wait for a DNS reply. A shutdown ends the wait early, as dnsmasq is gone by
// then and nobody answers. poll() ignores the fd of -1 in the CLI
static int wait_for_reply(const int sock, const int timeout)
{
	struct pollfd fds[] = {
		{ .fd = sock, .events = POLLIN },
		{ .fd = shutdown_event_fd, .events = POLLIN },
	};
	return poll(fds, ArraySize(fds), timeout);
}

// Receive exactly len bytes from a stream socket. recv() may return fewer
// bytes than requested, so keep reading until the full amount has arrived,
// bounded by one absolute deadline for the entire lookup.
static bool recv_all(const int sock, void *target, const size_t len,
                     const int64_t deadline, const char *what)
{
	size_t received = 0;
	while(received < len)
	{
		const int64_t now = resolver_monotonic_msec();
		if(now < 0)
		{
			log_err("Cannot read resolver monotonic clock: %s", strerror(errno));
			return false;
		}

		const int64_t remaining = deadline - now;
		if(remaining <= 0)
		{
			log_err("Cannot receive TCP DNS reply (%s): Timed out after %d ms",
			        what, RESOLVER_TIMEOUT_MS);
			return false;
		}

		const int ready = wait_for_reply(sock, (int)remaining);
		if(killed)
			return false;
		if(ready < 0)
		{
			if(errno == EINTR)
				continue;

			log_err("Cannot wait for TCP DNS reply (%s): %s", what, strsockerr(errno));
			return false;
		}
		if(ready == 0)
		{
			log_err("Cannot receive TCP DNS reply (%s): Timed out after %d ms",
			        what, RESOLVER_TIMEOUT_MS);
			return false;
		}

		// recv_nowarn() as the error is logged below with the name of
		// the part we were reading
		const ssize_t bytes = recv_nowarn(sock, (uint8_t *)target + received,
		                                  len - received, 0);
		if(bytes < 0)
		{
			log_err("Cannot receive TCP DNS reply (%s): %s", what, strsockerr(errno));
			return false;
		}
		if(bytes == 0)
		{
			log_err("Cannot receive TCP DNS reply (%s): connection closed after "
			        "%zu of %zu bytes", what, received, len);
			return false;
		}

		received += (size_t)bytes;
	}

	return true;
}

static bool validate_udp_ptr_response(uint8_t *buf, const size_t response_len,
                                      const uint16_t request_id, const char *host,
                                      struct DNS_HEADER *dns, uint8_t **answer)
{
	if(response_len < sizeof(struct DNS_HEADER))
	{
		log_debug(DEBUG_RESOLVER,
		          "Discarding short UDP DNS reply while resolving PTR \"%s\" (%zu bytes)",
		          host, response_len);
		return false;
	}

	struct DNS_HEADER response = { 0 };
	memcpy(&response, buf, sizeof(response));

	if(response.id != request_id || response.qr != 1 || response.opcode != 0 ||
	   ntohs(response.q_count) != 1)
	{
		log_debug(DEBUG_RESOLVER,
		          "Discarding unrelated UDP DNS reply while resolving PTR \"%s\" "
		          "(id %u, expected %u, qr %u, opcode %u, questions %u)",
		          host, (unsigned int)ntohs(response.id),
		          (unsigned int)ntohs(request_id), (unsigned int)response.qr,
		          (unsigned int)response.opcode,
		          (unsigned int)ntohs(response.q_count));
		return false;
	}

	const unsigned char *bufend = buf + response_len;
	uint8_t *reader = buf + sizeof(struct DNS_HEADER);
	uint16_t consumed = 0;
	unsigned char *question_name = nameFromDNS(reader, buf, bufend, &consumed);
	if(question_name == NULL)
	{
		log_debug(DEBUG_RESOLVER,
		          "Discarding malformed UDP DNS question while resolving PTR \"%s\"",
		          host);
		return false;
	}

	if(consumed > (size_t)(bufend - reader) ||
	   sizeof(struct QUESTION) > (size_t)(bufend - reader - consumed))
	{
		free(question_name);
		log_debug(DEBUG_RESOLVER,
		          "Discarding truncated UDP DNS question while resolving PTR \"%s\"",
		          host);
		return false;
	}

	reader += consumed;
	struct QUESTION question = { 0 };
	memcpy(&question, reader, sizeof(question));

	const bool matches =
	    strcasecmp((const char *)question_name, host) == 0 &&
	    ntohs(question.qtype) == T_PTR &&
	    ntohs(question.qclass) == 1;

	if(!matches)
	{
		log_debug(DEBUG_RESOLVER,
		          "Discarding UDP DNS reply with mismatched question while resolving "
		          "PTR \"%s\" (received \"%s\", type %u, class %u)",
		          host, (const char *)question_name,
		          (unsigned int)ntohs(question.qtype),
		          (unsigned int)ntohs(question.qclass));
		free(question_name);
		return false;
	}

	free(question_name);
	*dns = response;
	*answer = reader + sizeof(struct QUESTION);
	return true;
}

// Set when a reply came from an expired record in dnsmasq's cache, cleared by
// the caller. Only used by the resolver thread
static bool stale_reply = false;
// A negative answer is different from a timeout, SERVFAIL or a referral
static bool negative_reply = false;

// Perform a name lookup by sending a packet to ourselves
static bool ngethostbyname(const int sock, const bool tcp,
                           char hostn[MAXDOMAINLEN], const char *host, const char *ipaddr, bool *truncated)
{
	// Initialize request DNS header
	struct DNS_HEADER dns = { 0 };
	// Random query ID. This has to be unpredictable, as an off-path
	// attacker who can guess it may forge a reply
	uint16_t query_id = 0;
	if(!get_secure_randomness((uint8_t *)&query_id, sizeof(query_id)))
	{
		log_err("Unable to generate a random DNS query ID");
		return false;
	}
	dns.id = htons(query_id);
	const uint16_t request_id = dns.id;
	dns.qr = 0; // This is a query
	dns.opcode = 0; // This is a standard query
	dns.aa = 0; // Not Authoritative
	dns.tc = 0; // This message is not truncated
	dns.rd = 1; // Recursion Desired
	dns.ra = 0; // Recursion not available!
	dns.z = 0; // Reserved
	dns.ad = 0; // This is not an authenticated answer
	dns.cd = 0; // Checking Disabled
	dns.rcode = 0; // Response code
	dns.q_count = htons(1); // 1 question
	dns.ans_count = 0; // No answers
	dns.auth_count = 0; // No authority
	dns.add_count = 0; // No additional

	// Make a copy of the hostname with two extra bytes for the length and
	// the final dot (e.g., "www.google.com" -> "www.google.com.")
	const size_t hnamelen = strlen(host) + 2;
	char *hname = calloc(hnamelen, sizeof(char));
	if(hname == NULL)
	{
		log_err("Unable to allocate memory for hname");
		return false;
	}
	strncpy(hname, host, hnamelen);
	strncat(hname, ".", hnamelen - strlen(hname));
	hname[hnamelen - 1] = '\0';

	// Convert hostname to DNS format (e.g., 3www6google3com)
	unsigned char dnsname[MAXDOMAINLEN] = { 0 };
	const size_t dnslen = nameToDNS(dnsname, sizeof(dnsname), hname, hnamelen);
	free(hname);

	// Initialize query structure
	struct QUESTION qinfo = { 0 };
	qinfo.qtype = htons(T_PTR); // Type of the query, A, MX, CNAME, NS etc
	qinfo.qclass = htons(1); // IN

	// Build the DNS query packet for the given hostname
	// Note: buf is later reused for receiving the response
	uint8_t buf[4096] = { 0 };
	memcpy(buf, &dns, sizeof(struct DNS_HEADER));
	memcpy(buf + sizeof(struct DNS_HEADER), dnsname, dnslen);
	memcpy(buf + sizeof(struct DNS_HEADER) + dnslen, &qinfo, sizeof(struct QUESTION));
	const size_t len = sizeof(struct DNS_HEADER) + dnslen + sizeof(struct QUESTION);

	// Log query in debug mode
	log_debug(DEBUG_RESOLVER, "Resolving PTR \"%s\" on 127.0.0.1#%u (%s)",
	          host, config.dns.port.v.u16, tcp ? "TCP" : "UDP");

	ssize_t response_len = 0;
	uint8_t *reader = NULL;
	uint16_t prefix = 0;

	// Send the query and receive the answer
	if(!tcp)
	{
		// **** UDP ****
		// Send the query. The socket is connected, so the destination
		// is implicit. _nowarn: the error is logged right below, with
		// the context the generic wrapper does not have
		if(sendto_nowarn(sock, buf, len, 0, NULL, 0) < 0)
		{
			log_err("Cannot send UDP DNS query: %s", strsockerr(errno));
			log_resolve_info(host, config.dns.port.v.u16, tcp);
			return false;
		}

		const int64_t start = resolver_monotonic_msec();
		if(start < 0)
		{
			log_err("Cannot read resolver monotonic clock: %s", strerror(errno));
			log_resolve_info(host, config.dns.port.v.u16, tcp);
			return false;
		}
		const int64_t deadline = start + RESOLVER_TIMEOUT_MS;

		while(true)
		{
			const int64_t now = resolver_monotonic_msec();
			if(now < 0)
			{
				log_err("Cannot read resolver monotonic clock: %s", strerror(errno));
				log_resolve_info(host, config.dns.port.v.u16, tcp);
				return false;
			}

			const int64_t remaining = deadline - now;
			if(remaining <= 0)
			{
				log_err("Cannot receive UDP DNS reply: Timed out after %d ms",
				        RESOLVER_TIMEOUT_MS);
				log_resolve_info(host, config.dns.port.v.u16, tcp);
				return false;
			}

			const int ready = wait_for_reply(sock, (int)remaining);
			if(killed)
				return false;
			if(ready < 0)
			{
				if(errno == EINTR)
					continue;

				log_err("Cannot wait for UDP DNS reply: %s", strsockerr(errno));
				log_resolve_info(host, config.dns.port.v.u16, tcp);
				return false;
			}
			if(ready == 0)
			{
				log_err("Cannot receive UDP DNS reply: Timed out after %d ms",
				        RESOLVER_TIMEOUT_MS);
				log_resolve_info(host, config.dns.port.v.u16, tcp);
				return false;
			}

			response_len = recv_nowarn(sock, buf, sizeof(buf), MSG_DONTWAIT);
			if(response_len < 0)
			{
				if(errno == EAGAIN)
					continue;

				log_err("Cannot receive UDP DNS reply: %s", strsockerr(errno));
				log_resolve_info(host, config.dns.port.v.u16, tcp);
				return false;
			}

			if(!validate_udp_ptr_response(buf, (size_t)response_len,
			                              request_id, host, &dns, &reader))
				continue;

			// Unrelated datagrams may keep the loop active until this request's
			// deadline, but they cannot extend the original two-second wait.
			break;
		}
	}
	else
	{
		// **** TCP ****
		// Send the query
		// For TCP streams, we first have to send the length of the data
		// we are sending. The reason for this is that with TCP, we are
		// not sending messages (datagrams) but a continuous stream of
		// bytes. We therefore need a way to tell the receiver about
		// this length of the message.
		prefix = htons(len & 0xffffu);
		if(send(sock, &prefix, sizeof(prefix), 0) < 0 ||
		   send(sock, buf, len, 0) < 0)
		{
			log_err("Cannot send TCP DNS query: %s", strsockerr(errno));
			log_resolve_info(host, config.dns.port.v.u16, tcp);
			return false;
		}

		const int64_t start = resolver_monotonic_msec();
		if(start < 0)
		{
			log_err("Cannot read resolver monotonic clock: %s", strerror(errno));
			log_resolve_info(host, config.dns.port.v.u16, tcp);
			return false;
		}
		const int64_t deadline = start + RESOLVER_TIMEOUT_MS;

		// Receive the answer, first the length of the message ...
		prefix = 0;
		if(!recv_all(sock, &prefix, sizeof(prefix), deadline, "length prefix"))
		{
			log_resolve_info(host, config.dns.port.v.u16, tcp);
			return false;
		}
		prefix = ntohs(prefix);

		// A reply shorter than the DNS header cannot be parsed, and the
		// header copy below would otherwise take bytes that never arrived
		if(prefix < sizeof(struct DNS_HEADER))
		{
			log_err("Received TCP DNS reply is too short (%u bytes)", prefix);
			log_resolve_info(host, config.dns.port.v.u16, tcp);
			return false;
		}

		// Sanity check the length of the message. Reject prefix == sizeof(buf)
		// as well, otherwise the bzero(buf, prefix + 1) below writes one byte
		// past the end of the buffer.
		if(prefix >= sizeof(buf))
		{
			log_err("Received TCP DNS reply is too long (%u bytes)", prefix);
			log_resolve_info(host, config.dns.port.v.u16, tcp);
			return false;
		}
		bzero(buf, prefix + 1);

		// ... then the message itself
		if(!recv_all(sock, buf, prefix, deadline, "message"))
		{
			log_resolve_info(host, config.dns.port.v.u16, tcp);
			return false;
		}
		response_len = prefix;

		memcpy(&dns, buf, sizeof(struct DNS_HEADER));
		reader = &buf[len];
	}

	// Log the status of the query
	log_debug(DEBUG_RESOLVER, "DNS query for PTR \"%s\" returned status %s (%i)",
	          host, getDNScode(dns.rcode), dns.rcode);

	// Abort if the query was not successful
	if(dns.tc != 0)
	{
		log_debug(DEBUG_RESOLVER, " --> DNS response truncated");
		if(truncated != NULL)
			*truncated = true;
		return false;
	}

	negative_reply = dns.rcode == ns_r_nxdomain ||
	                 (dns.rcode == ns_r_noerror && dns.ans_count == 0 && dns.auth_count == 0);

	// Start reading answers
	uint16_t stop = 0;
	bool have_name = false;
	struct RES_RECORD answers[20] = { 0 };
	const unsigned char *bufend = buf + (size_t)response_len;
	// Negative replies only have an SOA record, in the authority section
	const unsigned int records = ntohs(dns.ans_count) + ntohs(dns.auth_count);
	for(uint16_t i = 0; i < min(records, ArraySize(answers)); i++)
	{
		// Ensure the read pointer still points within the receive
		// buffer before parsing the next answer's name
		if(reader < buf || reader >= bufend)
			break;

		answers[i].name = nameFromDNS(reader, buf, bufend, &stop);
		if(answers[i].name == NULL)
			break;
		reader = reader + stop;

		// The fixed-size resource record header must fit entirely
		// within the receive buffer before we cast and dereference it
		if(reader < buf || reader + sizeof(struct R_DATA) > bufend)
		{
			free(answers[i].name);
			break;
		}

		answers[i].resource = (struct R_DATA*)(reader);
		reader = reader + sizeof(struct R_DATA);

		// RDLENGTH says where this record ends, whatever its type. The
		// record data has to fit into the message
		const uint16_t rdlen = ntohs(answers[i].resource->data_len);
		if((size_t)(bufend - reader) < rdlen)
		{
			free(answers[i].name);
			break;
		}
		unsigned char *rdata = reader;
		reader = reader + rdlen;

		// Expired records are served with a TTL of zero and, unlike
		// local ones, not as authoritative. Leave out addresses with
		// several names, their order may change with every lookup.
		// The SOA of a removed name may follow its expired record
		if(i == 0)
			stale_reply = !dns.aa && ntohs(dns.ans_count) <= 1 && answers[i].resource->ttl == 0;

		// We only care about PTR answers and ignore all others
		const uint16_t rtype = ntohs(answers[i].resource->type);
		if(rtype == T_SOA && dns.ans_count == 0 && dns.rcode == ns_r_noerror)
			negative_reply = true;
		if(rtype != T_PTR)
		{
			log_debug(DEBUG_RESOLVER, "Answer %u is not of type PTR but %u (skipping)",
			          i, rtype);

			// Skip this answer
			free(answers[i].name);
			continue;
		}

		// Read the answer and convert from network to host
		// representation. The name may point to earlier parts of the
		// message, but what it takes up here has to be exactly the
		// record data
		answers[i].rdata = nameFromDNS(rdata, buf, bufend, &stop);
		if(answers[i].rdata == NULL || stop != rdlen)
		{
			log_warn("Resolved PTR \"%s\" on 127.0.0.1#%u (%s) with status %s (%i): answer %u is malformed",
			         host, config.dns.port.v.u16, tcp ? "TCP" : "UDP",
			         getDNScode(dns.rcode), dns.rcode, i);
			free(answers[i].name);
			free(answers[i].rdata);
			continue;
		}

		strncpy(hostn, (const char*)answers[i].rdata, MAXDOMAINLEN - 1);
		log_debug(DEBUG_RESOLVER, "Answer %u is PTR \"%s\" => \"%s\"",
		          i, answers[i].name, answers[i].rdata);

		// We break out of the loop if this is a valid hostname
		unsigned int badpos = 0;
		if(strlen(hostn) > 0 && valid_hostname(hostn, ipaddr, &badpos))
		{
			free(answers[i].name);
			free(answers[i].rdata);
			have_name = true;
			break;
		}
		else
		{
			char *escaped_name = escape_string((char*)answers[i].rdata);
			log_warn("Resolved PTR \"%s\" on 127.0.0.1#%u (%s) with status %s (%i): answer %u (PTR \"%s\" => \"%s\") is invalid",
			         host, config.dns.port.v.u16, tcp ? "TCP" : "UDP",
			         getDNScode(dns.rcode), dns.rcode, i, answers[i].name, escaped_name);
			// Valid characters are never escaped, so badpos is the
			// same in escaped_name (where a non-printable invalid
			// byte starts its \xNN escape). An empty name has no
			// invalid character to report
			if(strlen(hostn) > 0)
				log_hostname_warning(ipaddr, escaped_name, badpos);

			// Discard this answer: free memory and set name to NULL
			free(answers[i].name);
			free(answers[i].rdata);
			if(escaped_name != NULL)
				free(escaped_name);

			// Set name to NULL so we can return an empty string later
			hostn[0] = '\0';
		}
	}

	return have_name;
}

// Convert hostname from network to host representation
// This routine supports DNS compression pointers
// 3www6google3com -> www.google.com
//
// reader points to the name, buffer to the start of the DNS message and end
// just past its last byte. *count is set to the number of bytes the name
// takes up at reader, which is less than its decoded length if it is
// compressed. Returns NULL for a malformed name
static u_char * __attribute__((malloc)) __attribute__((nonnull(1,2,3,4))) nameFromDNS(unsigned char *reader, unsigned char *buffer, const unsigned char *end, uint16_t *count)
{
	// RFC 1035, Section 3.1: A name is at most 255 bytes on the wire,
	// which leaves at most 253 characters in its text form
	const size_t MAXNAMELEN = 256;
	unsigned char *name = calloc(MAXNAMELEN, sizeof(char));
	if(name == NULL)
	{
		log_err("Unable to allocate memory in nameFromDNS");
		return NULL;
	}

	const unsigned char *pos = reader;
	size_t p = 0, wirelen = 0;
	bool jumped = false;
	*count = 0;

	// Parse DNS label string encoding (e.g, 3www6google3com)
	//
	// In its text format, a domain name is a sequence of dot-separated
	// "labels". The dot separators are not used in binary DNS messages.
	// Instead, each label is preceded by a byte containing its length, and
	// the name is terminated by a zero-length label representing the root
	// zone. Only these length bytes are looked at; the bytes of a label
	// are data and may take any value
	while(true)
	{
		if(pos < buffer || pos >= end)
			goto malformed;

		const unsigned char len = *pos;
		if(len == 0)
		{
			// End of name
			if(!jumped)
				*count = (uint16_t)(pos + 1 - reader);
			break;
		}

		if((len & 0xC0) == 0xC0)
		{
			// A compression pointer is two bytes; the second byte
			// must also lie within the buffer before we dereference it
			if(pos + 1 >= end)
				goto malformed;
			// RFC 1035, Section 4.1.4: Message compression
			//
			// If the length byte is 0xC0 or greater, the length
			// byte and the next byte form a "compression pointer".
			// A DNS name compression pointer allows DNS messages to
			// reuse parent domains. The lower 14 bits are an offset
			// into the DNS message where the remaining suffix of the
			// name previously occurred.
			//
			//  +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
			//  | 1  1|                OFFSET                   |
			//  +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
			//
			// The offset is into the whole message. As the suffix
			// "previously occurred", a pointer has to point before
			// itself, which keeps it inside the message. A loop
			// through labels and back to this pointer is ended by
			// the 255-byte limit below
			const unsigned int offset = ((len & 0x3Fu) << 8) | *(pos + 1);
			if(offset >= (size_t)(pos - buffer))
			{
				log_err("DNS compression pointer out of bounds: %u", offset);
				goto malformed;
			}
			if(!jumped)
				*count = (uint16_t)(pos + 2 - reader);
			jumped = true;
			pos = buffer + offset;
			continue;
		}

		// 0x40 and 0x80 mark extended (RFC 6891) and reserved label
		// types, neither of which can appear in a host name
		if(len > 63)
			goto malformed;

		// The label must fit both into the message and, with its
		// length byte and the final zero byte, into 255 bytes
		if((size_t)(end - pos) <= len || wirelen + len + 2 > MAXNAMELEN - 1)
			goto malformed;
		// Reject a NUL byte, the text form of the name would end there
		if(memchr(pos + 1, '\0', len) != NULL)
			goto malformed;
		wirelen += len + 1;

		// Copy the label, separated by a dot from the one before
		if(p > 0)
			name[p++] = '.';
		memcpy(name + p, pos + 1, len);
		p += len;
		pos += len + 1;
	}

	// Terminate string
	name[p] = '\0';
	return name;

malformed:
	log_debug(DEBUG_RESOLVER, "Discarding malformed DNS name at offset %td",
	          reader - buffer);
	free(name);
	return NULL;
}

// Convert hostname from host to network representation
// www.google.com -> 3www6google3com
// We do not use DNS compression pointers here as we do not know if the DNS
// server we are talking to supports them
static size_t __attribute__((nonnull(1,3))) nameToDNS(unsigned char *dns, const size_t dnslen, const char *host, const size_t hostlen)
{
	unsigned int lock = 0;
	const unsigned char *dns_start = dns;

	// Iterate over hostname characters and convert to DNS format
	// Also check for buffer overflow of the DNS buffer
	for(unsigned int i = 0; i < hostlen && (const size_t)(dns - dns_start) < dnslen; i++)
	{
		// If we encounter a dot, write the number of characters since the last dot
		// and then write the characters themselves
		if(host[i] == '.')
		{
			*dns++ = i - lock;
			for(;lock < i && (const size_t)(dns - dns_start) < dnslen; lock++)
				*dns++ = host[lock];
			lock++;
		}
	}

	// Terminate the string at the end
	*dns++ = '\0';

	return dns - dns_start;
}

bool resolveHostname(const int sock, const bool tcp,
                     char hostn[MAXDOMAINLEN], const char *addr, const bool force, bool *truncated)
{
	// Check if we want to resolve host names
	if(!force && !resolve_this_name(addr))
	{
		// Return an empty host name
		log_debug(DEBUG_RESOLVER, "Configured to not resolve host name for %s", addr);
		hostn[0] = '\0';
		return true;
	}

	log_debug(DEBUG_RESOLVER, "Trying to resolve %s", addr);

	// Check if this is a hidden client
	// if so, return "hidden" as hostname
	if(strcmp(addr, "0.0.0.0") == 0)
	{
		strncpy(hostn, "hidden", MAXDOMAINLEN);
		log_debug(DEBUG_RESOLVER, "---> \"%s\" (privacy settings)", hostn);
		return true;
	}

	// Check if this is the internal client
	// if so, return "pi.hole" as hostname
	if(strcmp(addr, "::") == 0)
	{
		strncpy(hostn, "pi.hole", MAXDOMAINLEN);
		log_debug(DEBUG_RESOLVER, "---> \"%s\" (special)", hostn);
		return true;
	}

	// Test if we want to resolve an IPv6 address
	bool IPv6 = false;
	if(strstr(addr,":") != NULL)
		IPv6 = true;

	// Convert address into binary form
	struct sockaddr_storage ss = { 0 };
	// This needs to hold the name to be resolved:
	// - Needs extra space for ".ip6.arpa" suffix
	// - The 1.2.3.4... string is 63 + terminating \0 = 64 bytes long
	// - This is anyway long enough to keep the much shorter IPv4 variant of
	//   this (like 78.56.34.12.in-addr.arpa)
	char inaddr[64 + 10] = { 0 };
	if(IPv6)
	{
		// Get binary form of IPv6 address
		ss.ss_family = AF_INET6;
		if(!inet_pton(ss.ss_family, addr, &(((struct sockaddr_in6 *)&ss)->sin6_addr)))
		{
			log_warn("Invalid IPv6 address when trying to resolve hostname: %s", addr);
			// Return empty hostname
			hostn[0] = '\0';
			return true;
		}

		// Convert IPv6 address to reverse lookup format
		//                       b a 9 8 7 6 5   4       |<--       ::      -->| 0       1 2 3 4
		// 4321:0::4:567:89ab -> b.a.9.8.7.6.5.0.4.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.1.2.3.4
		for(int i = 0; i < 32; i++)
		{
			// Get current nibble
			uint8_t nibble = ((uint8_t *)&(((struct sockaddr_in6 *)&ss)->sin6_addr))[i/2];

			// Get lower nibble for even i, upper nibble for odd i
			if(i % 2 == 0)
				nibble = nibble >> 4;

			// Mask out upper nibble
			nibble = nibble & 0x0F;

			// Convert to ASCII
			char c = '0' + nibble;
			if(c > '9')
				c = 'a' + nibble - 10;

			// Prepend to string
			inaddr[62-2*i] = c;

			// Add dot after (actually: before) every nibble except
			// the last one
			if(i != 31)
				inaddr[62-2*i-1] = '.';
		}

		// Add suffix
		strncat(inaddr, ".ip6.arpa", sizeof(inaddr) - strlen(inaddr) - 1);
	}
	else
	{
		// Get binary form of IPv4 address
		ss.ss_family = AF_INET;
		if(!inet_pton(ss.ss_family, addr, &(((struct sockaddr_in *)&ss)->sin_addr)))
		{
			log_warn("Invalid IPv4 address when trying to resolve hostname: %s", addr);
			hostn[0] = '\0';
			return true;
		}

		// Convert IPv4 address to reverse lookup format
		// 12.34.56.78 -> 78.56.34.12.in-addr.arpa
		snprintf(inaddr, sizeof(inaddr), "%d.%d.%d.%d.in-addr.arpa",
		        (int)((uint8_t *)&(((struct sockaddr_in *)&ss)->sin_addr))[3],
		        (int)((uint8_t *)&(((struct sockaddr_in *)&ss)->sin_addr))[2],
		        (int)((uint8_t *)&(((struct sockaddr_in *)&ss)->sin_addr))[1],
		        (int)((uint8_t *)&(((struct sockaddr_in *)&ss)->sin_addr))[0]);
	}

	// Get host name by making a reverse lookup to ourselves (server at 127.0.0.1 with port 53)
	// We implement a minimalistic resolver here as we cannot rely on the system resolver using whatever
	// nameserver we configured in /etc/resolv.conf
	return ngethostbyname(sock, tcp, hostn, inaddr, addr, truncated);
}

// Outcome of a single host name lookup
enum resolve_result
{
	// A name was obtained, or resolution is switched off for this address,
	// which is not a failure. *newnamepos is what to store
	RESOLVE_OK,
	// Nothing resolved. The caller keeps the old name and retries later
	RESOLVE_NO_NAME,
	// The network table still returns a mirror we could not remove
	RESOLVE_RETRY_REMOVAL,
	// No socket. Nothing will resolve until that changes, so the caller
	// gives up on the rest of the sweep rather than repeating the failure
	RESOLVE_NO_SOCKET,
};

// Resolve upstream destination host names
static enum resolve_result resolveAndAddHostname(size_t ippos, size_t oldnamepos,
                                                 size_t *newnamepos, bool *from_database,
                                                 const unsigned int strgen, const bool local_name_removed)
{
	if(from_database != NULL)
		*from_database = false;

	// Get IP and host name strings. They are cloned in case shared memory is
	// resized before the next lock
	lock_shm();
	if(get_strings_generation() != strgen)
	{
		// The caller discards the result and retries with the new offsets
		unlock_shm();
		return RESOLVE_NO_NAME;
	}
	char ipaddr[INET6_ADDRSTRLEN];
	strncpy(ipaddr, getstr(ippos), sizeof(ipaddr));
	ipaddr[sizeof(ipaddr) - 1] = '\0';
	char oldname[MAXDOMAINLEN];
	strncpy(oldname, getstr(oldnamepos), sizeof(oldname));
	oldname[sizeof(oldname) - 1] = '\0';
	unlock_shm();

	// Test if we want to resolve host names, otherwise all calls to resolveHostname()
	// and getNameFromIP() can be skipped as they will all return empty names (= no records)
	if(!resolve_this_name(ipaddr))
	{
		log_debug(DEBUG_RESOLVER, " ---> \"\" (configured to not resolve host name)");

		// Not resolving names is intentional, not a failure. Fixed
		// position of the empty string
		*newnamepos = 0;
		return RESOLVE_OK;
	}

	// Important: Don't hold a lock while resolving as the main thread
	// (dnsmasq) needs to be operable during the call to resolveHostname()
	bool truncated = false;
	char newname[MAXDOMAINLEN] = { 0 };
	bool resolved = false;

	// One socket per lookup. A connected UDP socket queues ICMP errors on
	// itself and delivers them on the next call, so a socket shared by the
	// whole sweep could report one client's port-unreachable on the next
	// client's lookup. A fresh socket also means a fresh source port, so a
	// late reply to the previous query is dropped by the kernel rather than
	// having to be recognized as stale
	const int udp_sock = create_socket(false);
	if(udp_sock < 0)
	{
		// create_socket() has already logged the reason. Return before the
		// database fallback below, so nothing is added to shared memory for
		// a name the caller is about to discard
		*newnamepos = oldnamepos;
		return RESOLVE_NO_SOCKET;
	}

	struct sockaddr_in local = { 0 };
	socklen_t local_len = sizeof(local);
	if(getsockname(udp_sock, (struct sockaddr *)&local, &local_len) == 0)
		resolver_port = ntohs(local.sin_port);

	resolved = resolveHostname(udp_sock, false, newname, ipaddr, false, &truncated);
	resolver_port = 0;
	close(udp_sock);

	// An aborted lookup says nothing about the name
	if(!resolved && killed)
	{
		*newnamepos = oldnamepos;
		return RESOLVE_NO_NAME;
	}

	if(!resolved && truncated)
	{
		// Retry with TCP if UDP failed due to truncation (RFC 7766)
		const int tcp_sock = create_socket(true);
		if(tcp_sock >= 0)
		{
			// Only attempt to resolve the hostname if we have a
			// valid socket
			resolved = resolveHostname(tcp_sock, true, newname, ipaddr, false, NULL);
			dotdoh_fd_close(tcp_sock);
		}
		else
			log_warn("Unable to create TCP socket for DNS resolution");
	}

	// A pending removal belongs to the old name. Replacing it with an
	// expired PTR or an inherited name on timeout would make a later
	// negative reply delete the wrong network table entry.
	if(local_name_removed && (stale_reply || (!resolved && !negative_reply)))
	{
		*newnamepos = oldnamepos;
		return RESOLVE_NO_NAME;
	}

	// A network table update may have saved the old local name.
	bool mirror_removed = true;
	if(local_name_removed && !resolved && negative_reply && oldname[0] != '\0')
		mirror_removed = forget_local_name(ipaddr, oldname);

	// If no hostname was found, try to obtain hostname from the network table
	// This may be disabled due to a user setting
	if(!resolved && config.resolver.networkNames.v.b)
	{
		if(getNameFromIP(NULL, newname, ipaddr))
		{
			// A failed write does not prevent a read. Keep the edit
			// pending if we just read back the obsolete name.
			if(!mirror_removed && strcasecmp(newname, oldname) == 0)
			{
				*newnamepos = oldnamepos;
				return RESOLVE_RETRY_REMOVAL;
			}
			log_debug(DEBUG_RESOLVER, " ---> \"%s\" (provided by database)", newname);

			if(from_database != NULL)
				*from_database = true;
		}
	}

	// Nothing resolved: the caller keeps the old name and retries later
	if(newname[0] == '\0')
	{
		*newnamepos = oldnamepos;
		return RESOLVE_NO_NAME;
	}

	// Only store the new name if it differs from oldname. We do not need to
	// check for oldname == NULL as names are always initialized with an
	// empty string at position 0
	if(strcmp(oldname, newname) != 0)
	{
		lock_shm();
		*newnamepos = addstr(newname);
		unlock_shm();
		return RESOLVE_OK;
	}

	// Debugging output
	log_debug(DEBUG_SHMEM, "Not adding \"%s\" to buffer (unchanged)", oldname);

	// Not changed, keep the old namepos
	*newnamepos = oldnamepos;
	return RESOLVE_OK;
}

// A local DNS record answers the PTR, the network table fallback is not
// needed. Do not wait for a config writer, the lookup is merely postponed
static bool has_local_ipv6_record(const char *ip)
{
	struct in6_addr client;
	if(inet_pton(AF_INET6, ip, &client) != 1 || !trylock_config())
		return false;

	bool found = false;
	const cJSON *entry;
	cJSON_ArrayForEach(entry, config.dns.hosts.v.json)
	{
		const char *line = cJSON_GetStringValue(entry);
		char addr[INET6_ADDRSTRLEN];
		struct in6_addr host;
		if(line != NULL && sscanf(line, "%45s", addr) == 1 &&
		   inet_pton(AF_INET6, addr, &host) == 1 && IN6_ARE_ADDR_EQUAL(&client, &host))
		{
			found = true;
			break;
		}
	}
	unlock_config();
	return found;
}

// Seconds until a client is looked up again, slow routers need some of them
#define RETRY_LOOKUP 5
// Seconds until new clients are tried again when no socket could be created
#define RETRY_NO_SOCKET 60

// Postponed lookups: remember when the first one is due
static void retry_at(double *retry, const double due)
{
	if(*retry <= 0.0 || due < *retry)
		*retry = due;
}

// The refreshNames setting covers both clients and upstream servers.
static const char *refresh_skip_reason(const bool ipv6, const size_t namepos)
{
	const enum refresh_hostnames mode = config.resolver.refreshNames.v.refresh_hostnames;
	if(mode == REFRESH_NONE)
		return "Not refreshing any hostnames";
	if(mode == REFRESH_IPV4_ONLY && ipv6)
		return "Only refreshing IPv4 names";
	if(mode == REFRESH_UNKNOWN && namepos != 0)
		return "Looking only for unknown hostnames";
	return NULL;
}

// Resolve client host names. *retry is when the resolver thread has to look at
// the new clients again without waiting for another one (0 if not needed)
static void resolveClients(const enum events event, double *retry)
{
	const bool onlynew = event == RESOLVE_NEW_HOSTNAMES;
	const bool force_refreshing = event == RERESOLVE_HOSTNAMES_FORCE;
	// A local DNS edit is not a periodic refresh, apply it to every flagged client
	const bool local_edit = event == RESOLVE_LOCAL_HOSTNAMES;
	const double now = double_time();
	// When clients flagged for another lookup are due
	static double names_due = 0.0;
	// This pass visits every new client and finds their due times anew
	if(onlynew)
		*retry = 0.0;
	// Lock counter access here, we use a copy in the following loop
	lock_shm();
	const unsigned int clientscount = counters->clients;
	unlock_shm();

	unsigned int skipped = 0;
	for(unsigned int clientID = 0; !killed && clientID < clientscount; clientID++)
	{
		// Wait for a running config change to install its hosts file,
		// so this pass cannot consume the flags of that later edit
		if(local_edit && !trylock_config())
		{
			set_event(RESOLVE_LOCAL_HOSTNAMES);
			break;
		}
		// Memory access needs to get locked
		lock_shm();
		if(local_edit)
			unlock_config();

		// Get client pointer for the first time (reading data)
		clientsData *client = getClient(clientID, true);
		if(client == NULL)
		{
			// Client has been recycled, skip it
			unlock_shm();
			skipped++;
			continue;
		}

		// Skip alias-clients
		if(client->flags.aliasclient)
		{
			unlock_shm();
			skipped++;
			continue;
		}

		// Clear the flag under the lock, an edit during the lookup flags
		// the client again for the next pass
		if(local_edit)
		{
			const bool changed = client->flags.local_name_changed;
			client->flags.local_name_changed = false;
			if(!changed)
			{
				unlock_shm();
				skipped++;
				continue;
			}
		}

		// Another new client woke the resolver, give the router its time
		if(onlynew && client->flags.retry_name && names_due > now)
		{
			retry_at(retry, names_due);
			unlock_shm();
			skipped++;
			continue;
		}

		const bool newflag = client->flags.new;
		const bool local_name_removed = client->flags.local_name_removed;
		const bool unnamed_ipv6 = client->flags.unnamed_ipv6;
		size_t ippos = client->ippos;
		size_t oldnamepos = client->namepos;
		const unsigned int strgen = get_strings_generation();

		// Copy, do not keep pointing. Everything below runs with the
		// lock released, and a concurrent mremap(MREMAP_MAYMOVE) of the
		// strings region or of the clients array leaves both the shm
		// string pointer and the clientsData pointer aimed at memory
		// that is no longer mapped. resolveAndAddHostname() copies for
		// the same reason
		char ipaddr_copy[INET6_ADDRSTRLEN + 1] = { 0 };
		strncpy(ipaddr_copy, getstr(ippos), sizeof(ipaddr_copy) - 1);
		const bool inherited = client->flags.nameFromDB;
		// An emptied network table knows as little about an old client
		// as about a new one
		const double flushed = network_flushed_at();
		const double knownSince = flushed > client->firstSeen ? flushed : client->firstSeen;

		// Only try to resolve host names of clients which were recently active if we are re-resolving
		// Limit for a "recently active" client is two hours ago
		if(!force_refreshing && !onlynew && !local_edit && client->lastQuery < now - 2*60*60)
		{
			log_debug(DEBUG_RESOLVER, "Skipping client %s -> \"%s\" because it was inactive for %i seconds",
			          getstr(ippos), getstr(oldnamepos), (int)(now - client->lastQuery));

			unlock_shm();
			skipped++;
			continue;
		}

		// If onlynew flag is set, we will only resolve new clients
		// If not, we will try to re-resolve all known clients
		if(onlynew && !newflag)
		{
			log_debug(DEBUG_RESOLVER, "Skipping client %s -> \"%s\" because it is not new",
			          getstr(ippos), getstr(oldnamepos));

			unlock_shm();
			skipped++;
			continue;
		}

		// A move or flush while the lookup runs sets this again
		client->flags.name_invalidated = false;

		// Get IP address of client, from the copy taken under the lock
		const char *ipaddr = ipaddr_copy;
		unlock_shm();

		// Check if we want to resolve an IPv6 address
		bool IPv6 = false;
		if(strstr(ipaddr, ":") != NULL)
			IPv6 = true;

		// If onlynew flag is set, we will only resolve new clients.
		// However, if this is a IPv6 client, we postpone the resolution
		// slightly to ensure the network table has had time to possibly
		// correlate the IPv6 address via a related other address (e.g.,
		// IPv4 address) though an identical MAC address.
		// There is nothing to wait for without this fallback or with a local DNS record
		if((onlynew || (inherited && !local_edit)) && newflag && IPv6 &&
		   knownSince + DELAY_V6_RESOLUTION > now &&
		   config.resolver.networkNames.v.b && !has_local_ipv6_record(ipaddr))
		{
			log_debug(DEBUG_RESOLVER, "Postponing resolution of new client %s (IPv6) for at least %.0f more seconds",
			          ipaddr, knownSince + DELAY_V6_RESOLUTION - now);
			retry_at(retry, knownSince + DELAY_V6_RESOLUTION);

			skipped++;
			continue;
		}

		// If we're in refreshing mode (onlynew == false), we skip clients if
		// 1. We should not refresh any hostnames
		// 2. We should only refresh IPv4 client, but this client is IPv6
		// 3. We should only refresh unknown hostnames, but leave
		//    existing ones as they are
		//
		// We do not skip here clients which are
		// - still new,
		// - IPv6, and
		// - need to be resolved
		//   or had no name when they were
		const bool new_ipv6_needs_resolve = IPv6 &&
		   ((unnamed_ipv6 && config.resolver.refreshNames.v.refresh_hostnames != REFRESH_NONE) ||
		    (newflag && knownSince + DELAY_V6_RESOLUTION <= now));

		// Nor clients still carrying the name of a deleted local DNS record
		const char *reason = !onlynew && !local_edit && !local_name_removed && !new_ipv6_needs_resolve
		                     ? refresh_skip_reason(IPv6, oldnamepos) : NULL;
		if(reason != NULL)
		{
			if(config.debug.resolver.v.b)
			{
				lock_shm();
				if(get_strings_generation() == strgen)
					log_debug(DEBUG_RESOLVER, "Skipping client %s -> \"%s\" because it should not be refreshed: %s",
					          ipaddr, getstr(oldnamepos), reason);
				unlock_shm();
			}
			skipped++;
			continue;
		}

		// Obtain/update hostname of this client
		size_t newnamepos = 0;
		bool from_database = false;
		stale_reply = false;
		negative_reply = false;
		const enum resolve_result res = resolveAndAddHostname(ippos, oldnamepos,
		                                                      &newnamepos, &from_database,
		                                                      strgen, local_name_removed);
		if(res == RESOLVE_NO_SOCKET)
		{
			log_err("Unable to create DNS resolver socket, client host name resolution failed");
			// Come back for the clients not visited. An edit only
			// concerns a few clients, mark all of them for this below
			retry_at(retry, double_time() + RETRY_NO_SOCKET);
			if(!local_edit)
				return;
		}

		lock_shm();
		// Get client pointer for the second time (writing data)
		// We cannot use the same pointer again as we released
		// the lock in between so we cannot know if something
		// happened to the shared memory object (resize event)
		client = getClient(clientID, true);
		if(client == NULL)
		{
			// Recycled while the lock was released
			log_debug(DEBUG_RESOLVER, "Client ID %u was recycled while resolving %s, skipping", clientID, ipaddr);
			skipped++;
			unlock_shm();
			continue;
		}

		// The slot may have been recycled and handed to another client
		// while the lock was released, the name belongs to ipaddr only.
		// A compacted string pool moved all positions, try again later
		if(client->ippos != ippos || get_strings_generation() != strgen)
		{
			log_debug(DEBUG_RESOLVER, "Client ID %u no longer is %s, skipping the result", clientID, ipaddr);
			if(strcmp(getstr(client->ippos), ipaddr) == 0)
			{
				client->flags.new = true;
				retry_at(retry, double_time() + RETRY_LOOKUP);
			}
			skipped++;
			unlock_shm();
			continue;
		}

		// Do not install an answer from before a network or local DNS
		// change. An edit during the first lookup could otherwise leave
		// a removed name that mark_host_client() had never seen.
		if(client->flags.name_invalidated || client->flags.local_name_changed)
		{
			const bool pending_edit = client->flags.local_name_changed;
			unlock_shm();
			if(pending_edit)
				set_event(RESOLVE_LOCAL_HOSTNAMES);
			skipped++;
			continue;
		}

		// Mark entry as not new. Look once more if the reply was expired, as
		// dnsmasq is updating it right now, or if an edit gave no other name,
		// as it may be the old one from the network table after a timeout or
		// that of another address whose record was deleted along with it
		const bool unchanged = res != RESOLVE_OK || newnamepos == oldnamepos;
		// The recheck after a move or flush also gets a second lookup
		// if the first one was not answered in time
		const bool repeat_recheck = newflag && client->flags.nameFromDB && !client->flags.retry_name &&
		                            (stale_reply || (res == RESOLVE_NO_NAME && !negative_reply));
		client->flags.new = repeat_recheck ||
		                    (!onlynew && (stale_reply || (local_edit && (unchanged || from_database))));
		client->flags.retry_name = client->flags.new;
		if(client->flags.new)
		{
			names_due = double_time() + RETRY_LOOKUP;
			retry_at(retry, names_due);
		}

		// The name may still arrive through another address of the device
		client->flags.unnamed_ipv6 = onlynew && IPv6 && res != RESOLVE_OK;

		// A confirmed negative retires the removed local mapping. A
		// transient failure must leave the name available for the retry.
		const bool removed = local_name_removed && negative_reply && !stale_reply &&
		                     res != RESOLVE_RETRY_REMOVAL;
		const bool confirmed = res == RESOLVE_OK && !stale_reply && !from_database &&
		                       (!local_edit || !unchanged);
		if(removed || confirmed)
			client->flags.local_name_removed = false;
		if(res == RESOLVE_NO_NAME && !repeat_recheck &&
		   (removed || (client->flags.nameFromDB && !local_name_removed)))
			newnamepos = 0;
		else if(res != RESOLVE_OK)
		{
			// We could not resolve the hostname, so we keep the old
			// one - it will be retried later
			log_debug(DEBUG_RESOLVER, "Client %s -> \"%s\" could not be resolved, retrying later",
			          getstr(ippos), getstr(oldnamepos));

			unlock_shm();
			continue;
		}

		// else:
		// Store obtained host name (may be unchanged)
		if(client->namepos != newnamepos)
		{
			// Its queries so far keep the name they were made with
			rename_client(client, clientID, newnamepos, counters->next_query_id);
			// Reset in_database flag and cached row ID so the new
			// (ip, name) pair gets inserted as a new record into
			// client_by_id on the next batch insertion of queries
			client->flags.in_database = false;
			client->db_id = 0;
			// The host name is one of the identities a client can be
			// matched on for group assignment. Now that it changed,
			// clear found_group so the client's next query re-resolves
			// its groups against the new name (lazy re-resolution via
			// get_client_groupids()).
			client->flags.found_group = false;
		}
		// Record where the name came from, also when the name itself did
		// not change: a name we only read back from network_addresses
		// must not be mirrored into that table again. An expired reply does
		// not confirm it either
		client->flags.nameFromDB = from_database || (stale_reply && client->flags.nameFromDB);

		log_debug(DEBUG_RESOLVER, "Client %s -> \"%s\" is new", getstr(ippos), getstr(newnamepos));

		unlock_shm();
	}

	log_debug(DEBUG_RESOLVER, "%u / %u client host names resolved",
	          clientscount - skipped, clientscount);
}

// Resolve upstream destination host names
static void resolveUpstreams(const bool onlynew)
{
	const time_t now = time(NULL);
	// Lock counter access here, we use a copy in the following loop
	lock_shm();
	const int upstreams = counters->upstreams;
	unlock_shm();

	int skipped = 0;
	for(int upstreamID = 0; !killed && upstreamID < upstreams; upstreamID++)
	{
		// Memory access needs to get locked
		lock_shm();
		// Get upstream pointer for the first time (reading data)
		upstreamsData *upstream = getUpstream(upstreamID, true);
		if(upstream == NULL)
		{
			// This is not a fatal error, as the upstream may have been recycled
			skipped++;
			unlock_shm();
			continue;
		}

		bool newflag = upstream->flags.new;
		size_t ippos = upstream->ippos;
		size_t oldnamepos = upstream->namepos;
		const unsigned int strgen = get_strings_generation();

		// Encrypted (DoT/DoH) upstreams are recorded by their scheme URL, e.g.
		// "https://dns.quad9.net@9.9.9.9/dns-query", not a bare IP. They have no
		// PTR to look up, so skip them: resolveHostname() would otherwise read the
		// "://" as an IPv6 address and warn about it on every refresh.
		if(strstr(getstr(ippos), "://") != NULL)
		{
			upstream->flags.new = false;
			unlock_shm();
			continue;
		}

		// Only try to resolve host names of upstream servers which were recently active
		// Limit for a "recently active" upstream server is two hours ago
		if(upstream->lastQuery < now - 2*60*60)
		{
			log_debug(DEBUG_RESOLVER, "Skipping upstream %s -> \"%s\" because it was inactive for %i seconds",
			          getstr(ippos), getstr(oldnamepos), (int)(now - upstream->lastQuery));

			unlock_shm();
			continue;
		}

		// The first lookup is independent of the periodic refresh mode. An
		// IPv6 server without a name is looked up as often as an IPv4 one
		const bool named_ipv6 = oldnamepos != 0 && strchr(getstr(ippos), ':') != NULL;
		if(!newflag && (onlynew || refresh_skip_reason(named_ipv6, oldnamepos) != NULL))
		{
			log_debug(DEBUG_RESOLVER, "Skipping refresh of upstream %s -> \"%s\"", getstr(ippos), getstr(oldnamepos));
			unlock_shm();
			skipped++;
			continue;
		}
		unlock_shm();

		// Obtain/update hostname of this client
		size_t newnamepos = 0;
		const enum resolve_result res = resolveAndAddHostname(ippos, oldnamepos, &newnamepos, NULL, strgen, false);
		if(res == RESOLVE_NO_SOCKET)
		{
			log_err("Unable to create DNS resolver socket, upstream host name resolution failed");
			return;
		}

		lock_shm();
		// Get upstream pointer for the second time (writing data)
		// We cannot use the same pointer again as we released
		// the lock in between so we cannot know if something
		// happened to the shared memory object (resize event)
		upstream = getUpstream(upstreamID, true);
		if(upstream == NULL)
		{
			log_warn("Unable to get upstream pointer (2) with ID %i in resolveUpstreams(), skipping...", upstreamID);
			skipped++;
			unlock_shm();
			continue;
		}

		// A compacted string pool moved all positions, try again later
		if(get_strings_generation() != strgen)
		{
			skipped++;
			unlock_shm();
			continue;
		}

		if(res != RESOLVE_OK)
		{
			// We could not resolve the hostname, so we keep the old one
			// and mark the entry as not new - it will be retried later
			upstream->flags.new = false;

			log_debug(DEBUG_RESOLVER, "Upstream %s -> \"%s\" could not be resolved, retrying later",
			          getstr(ippos), getstr(oldnamepos));

			unlock_shm();
			continue;
		}

		// Store obtained host name (may be unchanged)
		upstream->namepos = newnamepos;
		// Mark entry as not new
		upstream->flags.new = false;

		log_debug(DEBUG_RESOLVER, "Upstream %s -> \"%s\" is new", getstr(ippos), getstr(newnamepos));

		unlock_shm();
	}

	log_debug(DEBUG_RESOLVER, "%i / %i upstream server host names resolved",
	          upstreams-skipped, upstreams);
}

void *DNSclient_thread(void *val)
{
	// Set thread name
	prctl(PR_SET_NAME, thread_names[DNSclient], 0, 0, 0);

	// Initial delay until we first try to resolve anything
	thread_sleepms(DNSclient, 2000);
	double retry = 0.0;
	unsigned int known_hosts = 0u;

	// Host names only if the resolver is enabled at start, the CNAME targets
	// of regex are always needed for their replies
	const bool hostnames = resolve_names();

	// Run as long as this thread is not canceled
	while(!killed)
	{
		// TCP workers add clients and upstream servers to the shared
		// memory, but their events do not leave their own process
		lock_shm();
		const unsigned int hosts = counters->clients_total + counters->upstreams;
		unlock_shm();

		// Run whenever necessary to resolve only new clients and
		// upstream servers
		const bool new_hosts = resolver_ready &&
		                       (get_and_clear_event(RESOLVE_NEW_HOSTNAMES) || hosts != known_hosts);
		if(new_hosts)
			known_hosts = hosts;
		if(new_hosts || (retry > 0.0 && double_time() >= retry))
		{
			// Try to resolve new client host names
			// (onlynew=true)
			// We're not forcing refreshing here
			if(hostnames)
				resolveClients(RESOLVE_NEW_HOSTNAMES, &retry);
			if(new_hosts)
			{
				// Try to resolve new upstream destination host names
				// (onlynew=true)
				if(hostnames)
					resolveUpstreams(true);

				// Try to resolve regex CNAMEs (if any)
				resolve_regex_cnames();
			}
		}

		// Intermediate cancellation-point
		if(killed)
			break;

		// Local DNS edits only concern clients
		if(resolver_ready && get_and_clear_event(RESOLVE_LOCAL_HOSTNAMES) && hostnames)
			resolveClients(RESOLVE_LOCAL_HOSTNAMES, &retry);

		// Run every hour to update possibly changed client host names
		if(resolver_ready && (time(NULL) % RERESOLVE_INTERVAL == 0))
		{
			set_event(RERESOLVE_HOSTNAMES);      // done below
		}

		bool force_refreshing = false;
		if(get_and_clear_event(RERESOLVE_HOSTNAMES_FORCE))
		{
			set_event(RERESOLVE_HOSTNAMES);      // done below
			force_refreshing = true;
		}

		// Process resolver related event queue elements
		if(get_and_clear_event(RERESOLVE_HOSTNAMES) && hostnames)
		{
			// Try to resolve all client host names
			// (onlynew=false)
			resolveClients(force_refreshing ? RERESOLVE_HOSTNAMES_FORCE : RERESOLVE_HOSTNAMES, &retry);

			// Intermediate cancellation-point
			if(killed)
				break;

			// Try to resolve all upstream destination host names
			// (onlynew=false)
			resolveUpstreams(false);
		}

		// Idle for 1 sec
		thread_sleepms(DNSclient, 1000);
	}

	log_info("Terminating resolver thread");
	return NULL;
}
