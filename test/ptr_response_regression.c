#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include "config/config.h"
#include "log.h"
#include "syscalls/syscalls.h"

#define TEST_MAXDOMAINLEN 256
#define DNS_HEADER_LEN 12
#define DNS_TYPE_PTR 12
#define DNS_CLASS_IN 1

bool resolveHostname(const int sock, const bool tcp,
                     char hostn[TEST_MAXDOMAINLEN], const char *addr,
                     const bool force, bool *truncated);

struct config config = { 0 };
bool debug_flags[DEBUG_MAX] = { false };
bool only_testing = true;
volatile sig_atomic_t killed = 0;
int shutdown_event_fd = -1;

bool get_secure_randomness(uint8_t *buffer, const size_t length)
{
	// The production resolver obtains cryptographically secure query IDs.
	// This standalone regression harness only needs distinct, reproducible
	// IDs so stale replies can be correlated deterministically.
	static uint8_t next = 1;

	if(buffer == NULL)
		return false;

	for(size_t i = 0; i < length; i++)
		buffer[i] = next++;

	return true;
}


// Collect the errors and warnings of one lookup so the wire-format tests
// below can check what the resolver reported
static char last_log[1024] = { 0 };

void _FTL_log(const int priority, const enum debug_flag flag, const char *format, ...)
{
	(void)flag;
	if(priority != LOG_ERR && priority != LOG_WARNING)
		return;
	const size_t used = strlen(last_log);
	if(used > 0 && used + 3 < sizeof(last_log))
		strcat(last_log, " | ");
	const size_t start = strlen(last_log);
	va_list args;
	va_start(args, format);
	vsnprintf(last_log + start, sizeof(last_log) - start, format, args);
	va_end(args);
}

char *escape_string(const char *input)
{
	if(input == NULL)
		return NULL;
	const size_t len = strlen(input) + 1;
	char *copy = malloc(len);
	if(copy != NULL)
		memcpy(copy, input, len);
	return copy;
}

static unsigned int hostname_warnings = 0;
static char last_warning_name[TEST_MAXDOMAINLEN] = { 0 };
static unsigned int last_warning_pos = 0;

void log_hostname_warning(const char *ip, const char *name, const unsigned int pos)
{
	(void)ip;
	hostname_warnings++;
	snprintf(last_warning_name, sizeof(last_warning_name), "%s", name);
	last_warning_pos = pos;
}

void *FTLcalloc(size_t n, size_t size, const char *file, const char *func, const int line)
{
	(void)file;
	(void)func;
	(void)line;
	return calloc(n, size);
}

bool FTLfree(void *ptr, const char *file, const char *func, const int line)
{
	(void)file;
	(void)func;
	(void)line;
	free(ptr);
	return true;
}

size_t FTLstrlen(const char *s, const char *file, const char *func, const int line)
{
	(void)file;
	(void)func;
	(void)line;
	return strlen(s);
}

char *FTLstrncpy(char *dest, const char *src, const size_t n, const char *file, const char *func, const int line)
{
	(void)file;
	(void)func;
	(void)line;
	return strncpy(dest, src, n);
}

char *FTLstrncat(char *dest, const char *src, const size_t n, const char *file, const char *func, const int line)
{
	(void)file;
	(void)func;
	(void)line;
	return strncat(dest, src, n);
}

void *FTLmemcpy(void *dest, const void *src, const size_t n, const char *file, const char *func, const int line)
{
	(void)file;
	(void)func;
	(void)line;
	return memcpy(dest, src, n);
}

void *FTLmemset(void *s, const int c, const size_t n, const char *file, const char *func, const int line)
{
	(void)file;
	(void)func;
	(void)line;
	return memset(s, c, n);
}

char *FTLstrstr(const char *haystack, const char *needle, const char *file, const char *func, const int line)
{
	(void)file;
	(void)func;
	(void)line;
	return strstr(haystack, needle);
}

int FTLstrcmp(const char *s1, const char *s2, const char *file, const char *func, const int line)
{
	(void)file;
	(void)func;
	(void)line;
	return strcmp(s1, s2);
}

int FTLstrcasecmp(const char *s1, const char *s2, const char *file, const char *func, const int line)
{
	(void)file;
	(void)func;
	(void)line;
	return strcasecmp(s1, s2);
}

int FTLsnprintf(const char *file, const char *func, const int line,
                char *buffer, const size_t maxlen, const char *format, ...)
{
	(void)file;
	(void)func;
	(void)line;
	va_list args;
	va_start(args, format);
	const int result = vsnprintf(buffer, maxlen, format, args);
	va_end(args);
	return result;
}

ssize_t FTLsendto(int sockfd, void *buf, size_t len, int flags,
                  const struct sockaddr *dest_addr, socklen_t addrlen, const bool warn,
                  const char *file, const char *func, const int line)
{
	(void)warn;
	(void)file;
	(void)func;
	(void)line;
	return sendto(sockfd, buf, len, flags, dest_addr, addrlen);
}

ssize_t FTLrecvfrom(int sockfd, void *buf, size_t len, int flags,
                    struct sockaddr *src_addr, socklen_t *addrlen,
                    const char *file, const char *func, const int line)
{
	(void)file;
	(void)func;
	(void)line;
	return recvfrom(sockfd, buf, len, flags, src_addr, addrlen);
}

ssize_t FTLrecv(int sockfd, void *buf, size_t len, int flags, const bool warn,
                const char *file, const char *func, const int line)
{
	(void)warn;
	(void)file;
	(void)func;
	(void)line;
	return recv(sockfd, buf, len, flags);
}

struct server_context {
	int sock;
	pthread_mutex_t mutex;
	pthread_cond_t condition;
	bool release_delayed_a;
	bool success;
};

static bool dns_question_end(const uint8_t *query, const size_t query_len, size_t *end)
{
	if(query_len < DNS_HEADER_LEN + 1)
		return false;

	size_t pos = DNS_HEADER_LEN;
	while(pos < query_len)
	{
		const uint8_t label_len = query[pos++];
		if(label_len == 0)
			break;
		if(label_len > 63 || pos + label_len > query_len)
			return false;
		pos += label_len;
	}

	if(pos + 4 > query_len)
		return false;

	*end = pos + 4;
	return true;
}

static bool encode_dns_name(uint8_t *out, const size_t out_len, const char *name, size_t *encoded_len)
{
	size_t used = 0;
	const char *label = name;
	while(*label != '\0')
	{
		const char *dot = strchr(label, '.');
		const size_t len = dot == NULL ? strlen(label) : (size_t)(dot - label);
		if(len == 0 || len > 63 || used + 1 + len >= out_len)
			return false;
		out[used++] = (uint8_t)len;
		memcpy(out + used, label, len);
		used += len;
		if(dot == NULL)
			break;
		label = dot + 1;
	}
	if(used >= out_len)
		return false;
	out[used++] = 0;
	*encoded_len = used;
	return true;
}

static bool build_ptr_response(const uint8_t *query, const size_t query_len,
                               const char *target, uint8_t *response,
                               const size_t response_size, size_t *response_len)
{
	size_t question_end = 0;
	if(!dns_question_end(query, query_len, &question_end) || question_end + 12 >= response_size)
		return false;

	// FTL's queries carry RD as their only flag. Anything else means that
	// struct DNS_HEADER does not match the wire format on this host (e.g.
	// QR set instead of RD when the bit-field order is wrong), or that
	// ngethostbyname() now sets other flags and this check needs updating
	if(query[2] != 0x01 || query[3] != 0x00)
	{
		fprintf(stderr, "Unexpected query flags 0x%02x 0x%02x, expected 0x01 0x00\n",
		        query[2], query[3]);
		return false;
	}

	memset(response, 0, response_size);
	memcpy(response, query, question_end);
	response[2] = 0x81;
	response[3] = 0x80;
	response[4] = 0x00;
	response[5] = 0x01;
	response[6] = 0x00;
	response[7] = 0x01;
	response[8] = 0x00;
	response[9] = 0x00;
	response[10] = 0x00;
	response[11] = 0x00;

	size_t pos = question_end;
	response[pos++] = 0xc0;
	response[pos++] = 0x0c;
	response[pos++] = 0x00;
	response[pos++] = DNS_TYPE_PTR;
	response[pos++] = 0x00;
	response[pos++] = DNS_CLASS_IN;
	response[pos++] = 0x00;
	response[pos++] = 0x00;
	response[pos++] = 0x00;
	response[pos++] = 0x00;

	uint8_t encoded[256] = { 0 };
	size_t encoded_len = 0;
	if(!encode_dns_name(encoded, sizeof(encoded), target, &encoded_len) ||
	   encoded_len > UINT16_MAX || pos + 2 + encoded_len > response_size)
		return false;

	response[pos++] = (uint8_t)(encoded_len >> 8);
	response[pos++] = (uint8_t)(encoded_len & 0xffu);
	memcpy(response + pos, encoded, encoded_len);
	pos += encoded_len;
	*response_len = pos;
	return true;
}

static void *server_main(void *arg)
{
	struct server_context *ctx = arg;
	uint8_t query_a[512] = { 0 };
	uint8_t query_b[512] = { 0 };
	uint8_t response[512] = { 0 };
	struct sockaddr_in client = { 0 };
	socklen_t client_len = sizeof(client);

	const ssize_t a_len = recvfrom(ctx->sock, query_a, sizeof(query_a), 0,
	                               (struct sockaddr *)&client, &client_len);
	if(a_len <= 0)
		return NULL;

	pthread_mutex_lock(&ctx->mutex);
	while(!ctx->release_delayed_a)
		pthread_cond_wait(&ctx->condition, &ctx->mutex);
	pthread_mutex_unlock(&ctx->mutex);

	size_t response_len = 0;
	if(!build_ptr_response(query_a, (size_t)a_len, "late-a.example",
	                       response, sizeof(response), &response_len))
		return NULL;
	if(sendto(ctx->sock, response, response_len, 0,
	          (const struct sockaddr *)&client, client_len) != (ssize_t)response_len)
		return NULL;

	client_len = sizeof(client);
	const ssize_t b_len = recvfrom(ctx->sock, query_b, sizeof(query_b), 0,
	                               (struct sockaddr *)&client, &client_len);
	if(b_len <= 0)
		return NULL;

	if(!build_ptr_response(query_b, (size_t)b_len, "answer-b.example",
	                       response, sizeof(response), &response_len))
		return NULL;
	if(sendto(ctx->sock, response, response_len, 0,
	          (const struct sockaddr *)&client, client_len) != (ssize_t)response_len)
		return NULL;

	ctx->success = true;
	return NULL;
}

struct single_answer_context {
	int sock;
	const char *target;
};

static void *serve_single_answer(void *arg)
{
	const struct single_answer_context *ctx = arg;
	uint8_t query[512] = { 0 };
	uint8_t response[512] = { 0 };
	struct sockaddr_in client = { 0 };
	socklen_t client_len = sizeof(client);

	const ssize_t len = recvfrom(ctx->sock, query, sizeof(query), 0,
	                             (struct sockaddr *)&client, &client_len);
	if(len <= 0)
		return NULL;

	size_t response_len = 0;
	if(build_ptr_response(query, (size_t)len, ctx->target,
	                      response, sizeof(response), &response_len))
		sendto(ctx->sock, response, response_len, 0,
		       (const struct sockaddr *)&client, client_len);

	return NULL;
}

// Resolve addr against a single PTR answer and check the HOSTNAME warning:
// expect_pos < 0 means no warning is expected
static bool check_invalid_answer(const int client_sock, const int server_sock,
                                 const char *addr, const char *target,
                                 const int expect_pos)
{
	struct single_answer_context ctx = { .sock = server_sock, .target = target };
	pthread_t thread;
	if(pthread_create(&thread, NULL, serve_single_answer, &ctx) != 0)
		return false;

	const unsigned int warnings_before = hostname_warnings;
	char host[TEST_MAXDOMAINLEN] = { 0 };
	bool truncated = false;
	resolveHostname(client_sock, false, host, addr, true, &truncated);
	pthread_join(thread, NULL);

	const bool warned = hostname_warnings == warnings_before + 1;
	printf("INVALID_ANSWER \"%s\": name=\"%s\" warned=%s pos=%u\n", target,
	       warned ? last_warning_name : "", warned ? "yes" : "no",
	       warned ? last_warning_pos : 0);

	if(expect_pos < 0)
		return hostname_warnings == warnings_before && host[0] == '\0';

	return warned && host[0] == '\0' &&
	       strcmp(last_warning_name, target) == 0 &&
	       last_warning_pos == (unsigned int)expect_pos;
}

struct raw_answer_context {
	int sock;
	const uint8_t *answers; // Answer section, appended to the echoed question
	size_t answers_len;
	uint16_t ancount;
};

// Reply with a hand-built answer section, so the tests can send any wire
// format a server might, including compression pointers and label bytes a
// well-behaved encoder would never produce
static void *serve_raw_answer(void *arg)
{
	const struct raw_answer_context *ctx = arg;
	uint8_t query[512] = { 0 };
	uint8_t response[1024] = { 0 };
	struct sockaddr_in client = { 0 };
	socklen_t client_len = sizeof(client);

	const ssize_t len = recvfrom(ctx->sock, query, sizeof(query), 0,
	                             (struct sockaddr *)&client, &client_len);
	size_t question_end = 0;
	if(len <= 0 || !dns_question_end(query, (size_t)len, &question_end) ||
	   question_end + ctx->answers_len > sizeof(response))
		return NULL;

	memcpy(response, query, question_end);
	response[2] = 0x81;
	response[3] = 0x80;
	response[6] = (uint8_t)(ctx->ancount >> 8);
	response[7] = (uint8_t)(ctx->ancount & 0xffu);
	memcpy(response + question_end, ctx->answers, ctx->answers_len);
	sendto(ctx->sock, response, question_end + ctx->answers_len, 0,
	       (const struct sockaddr *)&client, client_len);

	return NULL;
}

// Append a resource record to an answer section. The owner name is a
// pointer to the question name, which always starts at offset 12
static size_t add_rr(uint8_t *out, size_t pos, const uint16_t type,
                     const uint8_t *rdata, const uint16_t rdlen)
{
	const uint8_t rr[12] = { 0xc0, 0x0c, (uint8_t)(type >> 8), (uint8_t)type,
	                         0x00, DNS_CLASS_IN, 0x00, 0x00, 0x00, 0x00,
	                         (uint8_t)(rdlen >> 8), (uint8_t)rdlen };
	memcpy(out + pos, rr, sizeof(rr));
	memcpy(out + pos + sizeof(rr), rdata, rdlen);
	return pos + sizeof(rr) + rdlen;
}

// Resolve addr against a hand-built answer section and compare the outcome:
// expect_host is the name the resolver must return ("" for none) and
// expect_log, if not NULL, a substring the last error or warning must contain
static bool check_raw_answer(const int client_sock, const int server_sock,
                             const char *label, const char *addr,
                             const uint8_t *answers, const size_t answers_len,
                             const uint16_t ancount, const char *expect_host,
                             const char *expect_log)
{
	struct raw_answer_context ctx = { .sock = server_sock, .answers = answers,
	                                  .answers_len = answers_len, .ancount = ancount };
	pthread_t thread;
	if(pthread_create(&thread, NULL, serve_raw_answer, &ctx) != 0)
		return false;

	last_log[0] = '\0';
	char host[TEST_MAXDOMAINLEN] = { 0 };
	bool truncated = false;
	resolveHostname(client_sock, false, host, addr, true, &truncated);
	pthread_join(thread, NULL);

	const bool host_ok = strcmp(host, expect_host) == 0;
	const bool log_ok = expect_log == NULL || strstr(last_log, expect_log) != NULL;
	printf("WIRE_FORMAT %s: host=\"%s\" log=\"%s\" %s\n", label, host, last_log,
	       host_ok && log_ok ? "PASS" : "FAIL");
	return host_ok && log_ok;
}

// Wire-format cases for nameFromDNS(). Each one is a reply a server may
// legitimately send, or a malformed one that must be rejected rather than
// turned into a host name
static bool check_wire_format(const int client_sock, const int server_sock)
{
	bool ok = true;
	uint8_t an[1024] = { 0 };
	size_t len = 0;

	// A label byte of 0xC0 or more is data, not a compression pointer.
	// "j\xC3\xB6rg.example" (UTF-8 from a router's DHCP name) must be
	// decoded in full and then rejected by the host name check, not end
	// in "DNS compression pointer out of bounds: 950"
	static const uint8_t utf8[] = { 5, 'j', 0xc3, 0xb6, 'r', 'g', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0 };
	len = add_rr(an, 0, DNS_TYPE_PTR, utf8, sizeof(utf8));
	ok &= check_raw_answer(client_sock, server_sock, "label byte >= 0xC0", "192.0.2.20",
	                       an, len, 1, "", "j\xC3\xB6rg.example\") is invalid");

	// A compression pointer may refer to any earlier offset of the message,
	// including those past byte 255. The first answer is not a valid host
	// name, so the resolver moves on to the second, whose name continues
	// at a suffix of the first one at offset 300 or so
	static const uint8_t pad[] = { 'x', '!', 'x' };
	uint8_t first[256] = { 0 };
	size_t f = 0;
	for(unsigned int l = 0; l < 4; l++)
	{
		first[f++] = 60;
		for(unsigned int c = 0; c < 60; c++)
			first[f++] = pad[c % sizeof(pad)];
	}
	const size_t suffix_in_rdata = f;
	static const uint8_t example[] = { 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0 };
	memcpy(first + f, example, sizeof(example));
	f += sizeof(example);
	len = add_rr(an, 0, DNS_TYPE_PTR, first, (uint16_t)f);
	// 12-byte header plus the question "21.2.0.192.in-addr.arpa" (25 bytes
	// plus 4 for type and class) plus the 12-byte record header
	const size_t suffix_offset = 12 + 25 + 4 + 12 + suffix_in_rdata;
	const uint8_t second[] = { 6, 'h', 'o', 's', 't', '-', 'b',
	                           (uint8_t)(0xc0 | (suffix_offset >> 8)), (uint8_t)(suffix_offset & 0xffu) };
	len = add_rr(an, len, DNS_TYPE_PTR, second, sizeof(second));
	ok &= check_raw_answer(client_sock, server_sock, "pointer past byte 255", "192.0.2.21",
	                       an, len, 2, "host-b.example", NULL);

	// RDLENGTH, not the decoded name, says where a record ends. A TXT
	// record ahead of the PTR must be skipped as a whole
	static const uint8_t txt[] = { 3, 'a', 'b', 'c', 3, 'd', 'e', 'f' };
	static const uint8_t ptr[] = { 6, 'h', 'o', 's', 't', '-', 'c', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0 };
	len = add_rr(an, 0, 16, txt, sizeof(txt));
	len = add_rr(an, len, DNS_TYPE_PTR, ptr, sizeof(ptr));
	ok &= check_raw_answer(client_sock, server_sock, "RDLENGTH skips non-PTR", "192.0.2.22",
	                       an, len, 2, "host-c.example", NULL);

	// A label length that runs past RDLENGTH (32 here, for 8 bytes of
	// RDATA) must be rejected, not decoded from the bytes behind it
	static const uint8_t raw_ptr[] = { 0x20, 0xb6, 0x5d, 0x16, 0xa6, 0x55, 0x00, 0x00 };
	len = add_rr(an, 0, DNS_TYPE_PTR, raw_ptr, sizeof(raw_ptr));
	ok &= check_raw_answer(client_sock, server_sock, "label past RDLENGTH", "192.0.2.23",
	                       an, len, 1, "", "malformed");

	// The same with a first byte of 0xC6: a pointer to offset 1588, past
	// the end of this short message
	static const uint8_t raw_ptr2[] = { 0xc6, 0x34, 0x16, 0x16, 0xa6, 0x55, 0x00, 0x00 };
	len = add_rr(an, 0, DNS_TYPE_PTR, raw_ptr2, sizeof(raw_ptr2));
	ok &= check_raw_answer(client_sock, server_sock, "pointer past message end", "192.0.2.24",
	                       an, len, 1, "", "out of bounds: 1588");

	// A pointer to itself must not loop
	const size_t self_offset = 12 + 25 + 4 + 12;
	const uint8_t self[] = { (uint8_t)(0xc0 | (self_offset >> 8)), (uint8_t)(self_offset & 0xffu) };
	len = add_rr(an, 0, DNS_TYPE_PTR, self, sizeof(self));
	ok &= check_raw_answer(client_sock, server_sock, "self pointer", "192.0.2.25",
	                       an, len, 1, "", "out of bounds");

	// Labels that lead back to a pointer before them end at 255 bytes
	const uint8_t loop[] = { 1, 'a', (uint8_t)(0xc0 | (self_offset >> 8)), (uint8_t)(self_offset & 0xffu) };
	len = add_rr(an, 0, DNS_TYPE_PTR, loop, sizeof(loop));
	ok &= check_raw_answer(client_sock, server_sock, "label loop", "192.0.2.26",
	                       an, len, 1, "", "malformed");

	// A NUL byte inside a label must not cut the name short
	static const uint8_t nul[] = { 5, 'h', 0, 'x', 'y', 'z', 0 };
	len = add_rr(an, 0, DNS_TYPE_PTR, nul, sizeof(nul));
	ok &= check_raw_answer(client_sock, server_sock, "NUL in label", "192.0.2.27",
	                       an, len, 1, "", "malformed");

	// The name has to fill RDLENGTH exactly, without bytes left over
	// and without running on past the end of the record
	static const uint8_t trailing[] = { 6, 'h', 'o', 's', 't', '-', 'd', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0, 0xff };
	len = add_rr(an, 0, DNS_TYPE_PTR, trailing, sizeof(trailing));
	ok &= check_raw_answer(client_sock, server_sock, "RDLENGTH past name", "192.0.2.28",
	                       an, len, 1, "", "malformed");

	len = add_rr(an, 0, DNS_TYPE_PTR, ptr, 7);
	memcpy(an + len, ptr + 7, sizeof(ptr) - 7);
	len += sizeof(ptr) - 7;
	ok &= check_raw_answer(client_sock, server_sock, "name past RDLENGTH", "192.0.2.29",
	                       an, len, 1, "", "malformed");

	return ok;
}

int main(void)
{
	int server_sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	if(server_sock < 0)
	{
		perror("server socket");
		return EXIT_FAILURE;
	}

	struct sockaddr_in server = {
		.sin_family = AF_INET,
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK),
		.sin_port = 0,
	};
	if(bind(server_sock, (const struct sockaddr *)&server, sizeof(server)) != 0)
	{
		perror("server bind");
		close(server_sock);
		return EXIT_FAILURE;
	}

	socklen_t server_len = sizeof(server);
	if(getsockname(server_sock, (struct sockaddr *)&server, &server_len) != 0)
	{
		perror("getsockname");
		close(server_sock);
		return EXIT_FAILURE;
	}

	int client_sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	if(client_sock < 0)
	{
		perror("client socket");
		close(server_sock);
		return EXIT_FAILURE;
	}

	const struct timeval timeout = { .tv_sec = 2, .tv_usec = 0 };
	if(setsockopt(client_sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0)
	{
		perror("setsockopt");
		close(client_sock);
		close(server_sock);
		return EXIT_FAILURE;
	}

	// FTL connects its resolver sockets, see create_socket(). That is what
	// makes the kernel filter foreign sources and deliver ICMP errors, so
	// the harness has to do the same to exercise the code path FTL uses.
	//
	// Note this one socket is deliberately reused for both lookups below,
	// which the resolver itself no longer does - it creates one per lookup.
	// Reuse is what puts the delayed reply to the first query in the way of
	// the second, so it is the shape this test needs. Do not "align" it with
	// production: a fresh source port per lookup would have the kernel drop
	// the stale reply and the correlation under test would never be reached
	if(connect(client_sock, (const struct sockaddr *)&server, sizeof(server)) != 0)
	{
		perror("client connect");
		close(client_sock);
		close(server_sock);
		return EXIT_FAILURE;
	}

	config.dns.port.v.u16 = ntohs(server.sin_port);
	struct server_context ctx = {
		.sock = server_sock,
		.mutex = PTHREAD_MUTEX_INITIALIZER,
		.condition = PTHREAD_COND_INITIALIZER,
		.release_delayed_a = false,
		.success = false,
	};
	pthread_t thread;
	if(pthread_create(&thread, NULL, server_main, &ctx) != 0)
	{
		perror("pthread_create");
		close(client_sock);
		close(server_sock);
		return EXIT_FAILURE;
	}

	char host_a[TEST_MAXDOMAINLEN] = { 0 };
	char host_b[TEST_MAXDOMAINLEN] = { 0 };
	bool truncated = false;
	const bool first_ok = resolveHostname(client_sock, false, host_a,
	                                      "192.0.2.10", true, &truncated);
	pthread_mutex_lock(&ctx.mutex);
	ctx.release_delayed_a = true;
	pthread_cond_signal(&ctx.condition);
	pthread_mutex_unlock(&ctx.mutex);
	const bool second_ok = resolveHostname(client_sock, false, host_b,
	                                       "192.0.2.11", true, &truncated);

	pthread_join(thread, NULL);
	pthread_cond_destroy(&ctx.condition);
	pthread_mutex_destroy(&ctx.mutex);

	// The HOSTNAME warning has to name the offset of the invalid character,
	// an empty answer has no invalid character to report
	bool invalid_ok = true;
	if(!check_invalid_answer(client_sock, server_sock, "192.0.2.12", "abc!def.example", 3))
		invalid_ok = false;
	if(!check_invalid_answer(client_sock, server_sock, "192.0.2.13", "my host.example", 2))
		invalid_ok = false;
	if(!check_invalid_answer(client_sock, server_sock, "192.0.2.14", "", -1))
		invalid_ok = false;
	printf("HOSTNAME_WARNING_POSITION=%s\n", invalid_ok ? "PASS" : "FAIL");

	const bool wire_ok = check_wire_format(client_sock, server_sock);
	printf("WIRE_FORMAT=%s\n", wire_ok ? "PASS" : "FAIL");

	close(client_sock);
	close(server_sock);

	printf("FIRST_LOOKUP_TIMEOUT=%s\n", !first_ok ? "PASS" : "FAIL");
	printf("SECOND_LOOKUP_RESULT=%s\n", second_ok ? host_b : "<failed>");
	printf("SERVER_SEQUENCE=%s\n", ctx.success ? "PASS" : "FAIL");

	if(first_ok || !second_ok || !ctx.success || strcmp(host_b, "answer-b.example") != 0 || !invalid_ok || !wire_ok)
	{
		printf("PTR_RESPONSE_REGRESSION=FAIL\n");
		return EXIT_FAILURE;
	}

	printf("PTR_RESPONSE_REGRESSION=PASS\n");
	return EXIT_SUCCESS;
}
