/* Pi-hole: A black hole for Internet advertisements
*  (c) 2019 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  HTTP server routines
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */

#include "FTL.h"
#include "webserver/webserver.h"
// api_handler()
#include "api/api.h"
// send_http()
#include "http-common.h"
// struct config
#include "config/config.h"
// log_web()
#include "log.h"
// get_nprocs()
#include <sys/sysinfo.h>
// stat()
#include <sys/stat.h>
// file_readable()
#include "files.h"
// generate_certificate()
#include "webserver/x509.h"
// terminator_start(), terminator_stop()
#include "webserver/terminator.h"
// dotdoh_server_resolve(), base64url_decode(), doh_answer_min_ttl(),
// dotdoh_source_allowed(), dotdoh_doh_enabled()
#include "dotdoh/server.h"
// DNS_MSG_MAX
#include "dotdoh/framing.h"

// allocate_lua(), free_lua(), init_lua(), request_handler()
#include "webserver/lua_web.h"
// log_certificate_domain_mismatch()
#include "database/message-table.h"
// create_cli_password()
#include "config/password.h"
// thread_names
#include "signals.h"
// lock_shm(), guarding the live config
#include "shmem.h"
// inet_pton()
#include <arpa/inet.h>
// getaddrinfo()
#include <netdb.h>
// opendir(), readdir(), dirfd()
#include <dirent.h>
// isxdigit()
#include <ctype.h>
// lock_shm(), unlock_shm()
#include "shmem.h"

#ifdef HAVE_TLS
#include <openssl/ssl.h>
#include <openssl/opensslv.h>
#endif /* HAVE_TLS */

// Server context handle
static struct mg_context *ctx = NULL;
static char *error_pages = NULL;
static char *prefix_webhome = NULL;
static char *api_uri = NULL;
static char *admin_api_uri = NULL;
static char *login_uri = NULL;

// Private prototypes
static char *append_to_path(char *path, const char *append);

/**
 * @brief Constructs various web paths used by the webserver.
 *
 * @return true if all paths are successfully constructed and allocated, false otherwise.
 */
static bool build_webpaths(void)
{
	// Construct error_pages path
	error_pages = append_to_path(config.webserver.paths.webroot.v.s, config.webserver.paths.webhome.v.s);
	log_web_debug(DEBUG_API, "Error pages path: %s", error_pages);
	if(error_pages == NULL)
	{
		log_err("Failed to allocate memory for error_pages path!");
		return false;
	}

	// Construct prefix_webhome path
	prefix_webhome = append_to_path(config.webserver.paths.prefix.v.s, config.webserver.paths.webhome.v.s);
	log_web_debug(DEBUG_API, "Prefix webhome path: %s", prefix_webhome);
	if(prefix_webhome == NULL)
	{
		log_err("Failed to allocate memory for prefix_webhome path!");
		return false;
	}

	// Construct api_url path
	api_uri = append_to_path(config.webserver.paths.prefix.v.s, "/api");
	log_web_debug(DEBUG_API, "API URI path: %s", api_uri);
	if(api_uri == NULL)
	{
		log_err("Failed to allocate memory for api_uri path!");
		return false;
	}

	// Construct admin_api_uri path, compared against request paths, which
	// never carry the prefix (the reverse proxy strips it)
	admin_api_uri = append_to_path(config.webserver.paths.webhome.v.s, "api");
	log_web_debug(DEBUG_API, "Admin API URI path: %s", admin_api_uri);
	if(admin_api_uri == NULL)
	{
		log_err("Failed to allocate memory for admin_api_uri path!");
		return false;
	}

	// Construct login_uri path
	login_uri = append_to_path(config.webserver.paths.webhome.v.s, "login");
	log_web_debug(DEBUG_API, "Login URI path: %s", login_uri);
	if(login_uri == NULL)
	{
		log_err("Failed to allocate memory for login_uri path!");
		return false;
	}

	return true;
}

char * __attribute__((pure)) get_prefix_webhome(void)
{
	return prefix_webhome;
}

char * __attribute__((pure)) get_api_uri(void)
{
	return api_uri;
}

bool __attribute__((const)) webserver_have_http2(void)
{
#ifdef HAVE_HTTP2
	return true;
#else
	return false;
#endif
}

bool __attribute__((const)) webserver_have_http3(void)
{
#ifdef HAVE_HTTP3
	return true;
#else
	return false;
#endif
}

static int redirect_root_handler(struct mg_connection *conn, void *input)
{
	// Get requested host
	const char *host = mg_get_header(conn, "Host");
	size_t host_len = 0;
	if (host != NULL)
	{
		// If the "Host" is an IPv6 address, like [::1], parse until ] is found.
		if (*host == '[')
		{
			const char *pos = strchr(host, ']');
			if (!pos)
			{
				// Malformed hostname starts with '[', but no ']' found. Any
				// client can send this, so it is logged at debug level only.
				log_web_debug(DEBUG_API, "Host name format error: Found '[' without ']'");
				return request_handler(conn, input);
			}
			/* terminate after ']' */
			host_len = (size_t)(pos + 1 - host);
		}
		else
		{
			const char *pos = strchr(host, ':');
			if (pos != NULL)
			{
				// A ':' separates hostname and port number
				host_len = (size_t)(pos - host);
			}
			else
			{
				// Host header only contains the host name itself
				host_len = strlen(host);
			}
		}
	}

	// Get requested URI
	const struct mg_request_info *request = mg_get_request_info(conn);
	const char *uri = request->local_uri_raw;

	// API debug logging
	if(config.debug.api.v.b)
	{
		log_web_debug(DEBUG_API, "Host header: \"%s\", extracted host: \"%.*s\"", host, (int)host_len, host);
		log_web_debug(DEBUG_API, "URI: %s", uri);
	}

	// Check if the requested host is the configured domain (defaulting to pi.hole).
	// Do not redirect if the host is anything else, e.g. a blocked domain in
	// IP blocking mode where the browser connects using the blocked hostname.
	// Use an exact-length comparison to prevent a prefix-match false positive
	// (e.g. host "pi" incorrectly matching domain "pi.hole").
	char *domain = copy_config_string(&config.webserver.domain);
	const bool is_domain = host != NULL && domain != NULL && host_len == strlen(domain) &&
	                       strncasecmp(host, domain, host_len) == 0;
	free(domain);
	if(is_domain)
	{
		// 308 Permanent Redirect from http://pi.hole -> http://pi.hole/admin/
		if(strcmp(uri, "/") == 0 || strcmp(uri, config.webserver.paths.prefix.v.s) == 0)
		{
			log_web_debug(DEBUG_API, "Redirecting / --308--> %s",
			          prefix_webhome);
			mg_send_http_redirect(conn, prefix_webhome, 308);
			return 1;
		}
	}

	// Host did not match webserver.domain — not redirecting. When deployed
	// behind a reverse proxy, ensure webserver.domain matches the Host header
	// the proxy forwards (configure via WEBSERVER_DOMAIN in pihole.toml).
	log_web_debug(DEBUG_API, "Not redirecting %s (Host \"%.*s\" is not webserver.domain)",
	          uri, (int)host_len, host ? host : "");

	// Serve "/" under the same rules as every other path (webserver.serve_all)
	return request_handler(conn, input);
}

static int redirect_admin_handler(struct mg_connection *conn, void *input)
{
	if(config.debug.api.v.b)
	{
		// Get requested URI
		const struct mg_request_info *request = mg_get_request_info(conn);
		const char *uri = request->local_uri_raw;

		log_web_debug(DEBUG_API, "Redirecting %s --308--> %s",
		          uri, prefix_webhome);
	}

	// 308 Permanent Redirect from [prefix]<webhome without trailing slash> -> [prefix]<webhome>
	mg_send_http_redirect(conn, prefix_webhome, 308);
	return 1;
}

// TLS terminator bookkeeping: the public TLS port it owns and the ephemeral
// loopback backend port CivetWeb serves it on. Both 0 when TLS is off.
static int terminator_port = 0;
static int backend_port = 0;

// Plaintext entries of webserver.port in terminator mode. CivetWeb has no TLS
// listener a redirect ("...r") entry could point to, so these entries reach it
// without the 'r' and begin_request_handler() redirects them to the terminator.
#define MAX_PLAIN_PORTS 16
static struct plain_port
{
	int port;
	int af; // AF_INET, AF_INET6 or 0 for a dual-stack "+port" entry
	unsigned char addr[sizeof(struct in6_addr)]; // all zero for any address
	bool redirect;
} plain_ports[MAX_PLAIN_PORTS];
static unsigned int n_plain_ports = 0;

#ifdef HAVE_TLS
// Port and flags of a webserver.port entry of length len: what follows the last
// colon, as the address or host name before it may contain an 's' or 'r', too
static const char *entry_port(const char *ent, const size_t len)
{
	const char *colon = memrchr(ent, ':', len);
	return colon != NULL ? colon + 1 : ent;
}

// Whether any entry of the comma-separated list carries the 's' flag
static bool __attribute__((pure)) has_tls_entry(const char *list)
{
	for(const char *p = list; *p != '\0'; )
	{
		const size_t len = strcspn(p, ",");
		const char *port = entry_port(p, len);
		if(memchr(port, 's', len - (size_t)(port - p)) != NULL)
			return true;
		p += len + (p[len] == ',' ? 1 : 0);
	}
	return false;
}

// Resolve the host name of a webserver.port entry like CivetWeb does: the last
// IPv4 address, or IPv6 if there is none. Digits and dots are no host name.
static bool resolve_port_host(const char *host, const size_t len, char out[INET6_ADDRSTRLEN])
{
	char name[256];
	if(len >= sizeof(name) || strspn(host, "0123456789.") >= len)
		return false;
	memcpy(name, host, len);
	name[len] = '\0';

	static const int families[2] = { AF_INET, AF_INET6 };
	for(unsigned int i = 0; i < 2; i++)
	{
		const struct addrinfo hints = { .ai_family = families[i], .ai_socktype = SOCK_STREAM };
		struct addrinfo *res = NULL;
		if(getaddrinfo(name, NULL, &hints, &res) != 0)
			continue;
		const struct addrinfo *ai = res;
		while(ai->ai_next != NULL)
			ai = ai->ai_next;
		struct sockaddr_storage ss = { 0 };
		memcpy(&ss, ai->ai_addr, ai->ai_addrlen);
		freeaddrinfo(res);
		const void *addr = families[i] == AF_INET ?
			(const void *)&((const struct sockaddr_in *)&ss)->sin_addr :
			(const void *)&((const struct sockaddr_in6 *)&ss)->sin6_addr;
		const bool ok = inet_ntop(families[i], addr, out, INET6_ADDRSTRLEN) != NULL;
		if(ok)
			return true;
	}
	return false;
}

// Parse a plaintext entry ("80", "+80", "1.2.3.4:80", "host:80", "[::1]:80", plus flags)
// the way CivetWeb binds it
static bool parse_plain_port(const char *ent, struct plain_port *pp)
{
	memset(pp, 0, sizeof(*pp));
	char a[INET6_ADDRSTRLEN] = "";
	const char *p = ent;
	pp->af = AF_INET;
	if(*p == '+')
	{
		pp->af = 0;
		p++;
	}
	else if(*p == '[')
	{
		const char *end = strstr(p, "]:");
		if(end == NULL || (size_t)(end - p - 1) >= sizeof(a))
			return false;
		memcpy(a, p + 1, (size_t)(end - p - 1));
		pp->af = AF_INET6;
		p = end + 2;
	}
	else if(strchr(p, ':') != NULL)
	{
		const char *end = strchr(p, ':');
		const size_t alen = (size_t)(end - p);
		if(resolve_port_host(p, alen, a))
			pp->af = strchr(a, ':') != NULL ? AF_INET6 : AF_INET;
		else if(alen < sizeof(a))
			memcpy(a, p, alen);
		else
			return false;
		p = end + 1;
	}
	if(a[0] != '\0' && inet_pton(pp->af, a, pp->addr) != 1)
		return false;
	pp->port = atoi(p);
	pp->redirect = strchr(p, 'r') != NULL;
	return pp->port > 0;
}
#endif /* HAVE_TLS */

// Whether a plaintext request on the given local address and port arrived on a
// redirect entry. An entry for that exact address wins over an any-address
// entry, as it does when the kernel picks the listening socket. An address that
// cannot be parsed redirects if any entry for that port does.
static bool on_redirect_port(const char *server_addr, const int server_port)
{
	// Drop the scope of a link-local IPv6 address ("fe80::1%eth0")
	char a[INET6_ADDRSTRLEN] = "";
	strncpy(a, server_addr, sizeof(a) - 1);
	char *scope = strchr(a, '%');
	if(scope != NULL)
		*scope = '\0';

	unsigned char addr[sizeof(struct in6_addr)] = { 0 };
	int af = AF_INET;
	if(inet_pton(AF_INET, a, addr) != 1)
	{
		af = AF_INET6;
		if(inet_pton(AF_INET6, a, addr) != 1)
		{
			for(unsigned int i = 0; i < n_plain_ports; i++)
				if(plain_ports[i].port == server_port && plain_ports[i].redirect)
					return true;
			return false;
		}
	}
	const size_t alen = af == AF_INET ? sizeof(struct in_addr) : sizeof(struct in6_addr);
	static const unsigned char any[sizeof(struct in6_addr)] = { 0 };

	int wildcard = -1;
	for(unsigned int i = 0; i < n_plain_ports; i++)
	{
		const struct plain_port *pp = &plain_ports[i];
		if(pp->port != server_port)
			continue;
		if(pp->af == af && memcmp(pp->addr, addr, alen) == 0)
			return pp->redirect;
		if(memcmp(pp->addr, any, sizeof(any)) == 0 && (pp->af == 0 || pp->af == af))
			wildcard = (int)i;
	}
	return wildcard >= 0 && plain_ports[wildcard].redirect;
}

// 308 to the same path on the terminator's TLS port, built like CivetWeb's
// redirect_to_https_port(): https://<webserver.domain>[:port]<uri>[?query]
static int redirect_to_terminator(struct mg_connection *conn, const struct mg_request_info *ri)
{
	const in_port_t port = get_https_port();
	if(port == 0)
	{
		mg_send_http_error(conn, 503, "%s", "TLS is not available");
		return 503;
	}

	const char *uri = ri->local_uri_raw != NULL ? ri->local_uri_raw : "/";
	const size_t enc_len = 3 * strlen(uri) + 1;
	char *enc = calloc(enc_len, sizeof(char));
	if(enc == NULL)
	{
		mg_send_http_error(conn, 500, "Internal Server Error");
		return 500;
	}
	mg_url_encode(uri, enc, enc_len);

	// Keep the path separators
	char *w = enc;
	for(const char *r = enc; *r != '\0'; )
	{
		if(strncmp(r, "%2f", 3) == 0)
		{
			*w++ = '/';
			r += 3;
		}
		else
			*w++ = *r++;
	}
	*w = '\0';

	char portstr[8] = "";
	if(port != 443)
		snprintf(portstr, sizeof(portstr), ":%u", (unsigned int)port);

	const char *query = ri->query_string;
	char *domain = copy_config_string(&config.webserver.domain);
	const int code = ftl_http_redirect(conn, 308, "https://%s%s%s%s%s",
	                                   domain != NULL ? domain : "pi.hole", portstr, enc,
	                                   query != NULL ? "?" : "",
	                                   query != NULL ? query : "");
	free(domain);
	free(enc);
	return code > 0 ? code : 500;
}

// webserver.acl as of the last http_init(), read by the TLS terminator's
// accept paths and begin_request_handler()
static bool acl_configured = false;
static char *web_acl = NULL;
// Set when CivetWeb checks webserver.acl only against the TCP peer while a
// trusted PROXY v2 header can announce another client, so
// begin_request_handler() must apply webserver.acl itself
static bool acl_per_request = false;

// Match one ACL entry (ptr/len, without its +/- flag) against sa. Returns 1 on
// a match, 0 on none and -1 if the entry is malformed. Parses exactly like
// CivetWeb's parse_match_net() so both decide the same way.
static int acl_match_net(const char *ptr, const size_t len, const struct sockaddr_storage *sa)
{
	int n = 0;
	unsigned int a = 0, b = 0, c = 0, d = 0, slash = 0;

	// A dual-stack socket or a PROXY header reports IPv4 clients as
	// ::ffff:a.b.c.d, match them as the IPv4 clients they are
	struct sockaddr_storage v4;
	const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)sa;
	if(sa->ss_family == AF_INET6 && IN6_IS_ADDR_V4MAPPED(&s6->sin6_addr))
	{
		struct sockaddr_in *s4 = (struct sockaddr_in *)&v4;
		memset(&v4, 0, sizeof(v4));
		s4->sin_family = AF_INET;
		s4->sin_port = s6->sin6_port;
		memcpy(&s4->sin_addr, s6->sin6_addr.s6_addr + 12, 4);
		sa = &v4;
	}

	// Like CivetWeb, sscanf() may read past len, up to the end of the list
	if(sscanf(ptr, "%u.%u.%u.%u/%u%n", &a, &b, &c, &d, &slash, &n) != 5)
	{
		slash = 32;
		if(sscanf(ptr, "%u.%u.%u.%u%n", &a, &b, &c, &d, &n) != 4)
			n = 0;
	}

	if(n > 0 && (size_t)n == len)
	{
		if(a < 256 && b < 256 && c < 256 && d < 256 && slash < 33)
		{
			if(sa->ss_family != AF_INET)
				return 0;
			const uint32_t ip = ntohl(((const struct sockaddr_in *)sa)->sin_addr.s_addr);
			const uint32_t net = (a << 24) | (b << 16) | (c << 8) | d;
			const uint32_t mask = slash ? (0xFFFFFFFFu << (32 - slash)) : 0;
			return (ip & mask) == net;
		}
	}
	else
	{
		char ad[50];
		if(sscanf(ptr, "[%49[^]]]/%u%n", ad, &slash, &n) != 2)
		{
			slash = 128;
			if(sscanf(ptr, "[%49[^]]]%n", ad, &n) != 1)
				n = 0;
		}

		// Without square brackets: "addr/x" or a bare address
		if(n <= 0)
		{
			const char *p = strchr(ptr, '/');
			if(p != NULL && p < ptr + len)
			{
				if((size_t)(p - ptr) < sizeof(ad) && sscanf(p, "/%u%n", &slash, &n) == 1)
				{
					n += (int)(p - ptr);
					memcpy(ad, ptr, (size_t)(p - ptr));
					ad[p - ptr] = '\0';
				}
				else
					n = 0;
			}
			else if(len < sizeof(ad))
			{
				n = (int)len;
				slash = 128;
				memcpy(ad, ptr, len);
				ad[len] = '\0';
			}
		}

		if(n > 0 && (size_t)n == len && slash < 129)
		{
			// Zone indexes are unsupported, at least two colons are needed
			const char *p = ad;
			unsigned int colons = 0;
			while(isxdigit((unsigned char)*p) || *p == '.' || *p == ':')
				if(*(p++) == ':')
					colons++;
			struct in6_addr net6;
			if(*p == '\0' && colons >= 2)
			{
				const bool valid = inet_pton(AF_INET6, ad, &net6) == 1;

				// ::ffff:a.b.c.d/96 and longer prefixes are IPv4 entries
				if(valid && IN6_IS_ADDR_V4MAPPED(&net6) && slash >= 96)
				{
					if(sa->ss_family != AF_INET)
						return 0;
					const uint32_t ip = ntohl(((const struct sockaddr_in *)sa)->sin_addr.s_addr);
					const uint8_t *v4net = net6.s6_addr + 12;
					const uint32_t net = ((uint32_t)v4net[0] << 24) | ((uint32_t)v4net[1] << 16) |
					                     ((uint32_t)v4net[2] << 8) | (uint32_t)v4net[3];
					const uint32_t mask = slash > 96 ? (0xFFFFFFFFu << (128 - slash)) : 0;
					return (ip & mask) == net;
				}

				if(sa->ss_family != AF_INET6)
					return 0;
				if(valid)
				{
					const uint8_t *ip6 = ((const struct sockaddr_in6 *)sa)->sin6_addr.s6_addr;
					for(unsigned int i = 0; i < 16; i++)
					{
						uint8_t mask = 0;
						if(8 * i + 8 < slash)
							mask = 0xFFu;
						else if(8 * i < slash)
							mask = (uint8_t)(0xFFu << (8 * i + 8 - slash));
						if((ip6[i] & mask) != net6.s6_addr[i])
							return 0;
					}
					return 1;
				}
			}
		}
	}

	// Malformed
	return -1;
}

// Evaluate an access control list for sa the way CivetWeb's check_acl() does:
// deny by default and the last matching entry wins. Returns 1 if sa is allowed,
// 0 if not and -1 if an entry is malformed
static int check_acl(const char *list, const struct sockaddr_storage *sa)
{
	int allowed = '-';
	while(*list != '\0')
	{
		// Split off the next comma-separated entry, trimming spaces and tabs
		while(*list == ' ' || *list == '\t')
			list++;
		const char *ptr = list;
		const char *comma = strchr(ptr, ',');
		size_t len = comma != NULL ? (size_t)(comma - ptr) : strlen(ptr);
		list = comma != NULL ? comma + 1 : ptr + len;
		while(len > 0 && (ptr[len - 1] == ' ' || ptr[len - 1] == '\t'))
			len--;
		if(len == 0)
			continue;

		const int flag = ptr[0];
		if(flag != '+' && flag != '-')
			return -1;
		const int matched = acl_match_net(ptr + 1, len - 1, sa);
		if(matched < 0)
			return -1;
		if(matched)
			allowed = flag;
	}

	return allowed == '+' ? 1 : 0;
}

bool webserver_acl_allows(const struct sockaddr_storage *sa)
{
	if(!acl_configured)
		return true;

	return web_acl != NULL && check_acl(web_acl, sa) == 1;
}

// Whether CivetWeb starts with this access control list
bool webserver_acl_valid(const char *acl)
{
	const struct sockaddr_storage any = { .ss_family = AF_INET6 };
	return check_acl(acl, &any) >= 0;
}

// Parse the numeric address remote_addr into ss for acl_match_net(). ss stays
// AF_UNSPEC, which no entry matches, if the address does not parse
static void parse_client_addr(const char *remote_addr, struct sockaddr_storage *ss)
{
	memset(ss, 0, sizeof(*ss));

	// Drop a zone index ("fe80::1%eth0"), the ACL never matches on it
	char addr[INET6_ADDRSTRLEN];
	const size_t alen = strcspn(remote_addr, "%");
	if(alen >= sizeof(addr))
		return;
	memcpy(addr, remote_addr, alen);
	addr[alen] = '\0';

	struct sockaddr_in *sin = (struct sockaddr_in *)ss;
	struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)ss;
	if(inet_pton(AF_INET, addr, &sin->sin_addr) == 1)
		sin->sin_family = AF_INET;
	else if(inet_pton(AF_INET6, addr, &sin6->sin6_addr) == 1)
		sin6->sin6_family = AF_INET6;
}

// Apply webserver.acl to the client CivetWeb reports for this request (the
// address from a trusted PROXY header, else the transport peer)
static bool request_acl_allows(const char *remote_addr)
{
	struct sockaddr_storage ss;
	parse_client_addr(remote_addr, &ss);
	return webserver_acl_allows(&ss);
}

static int begin_request_handler(struct mg_connection *conn)
{
	// CivetWeb only checked the TCP peer: the terminator's loopback source, or a
	// reverse proxy announcing another client. Refuse what webserver.acl does not allow
	const struct mg_request_info *request = mg_get_request_info(conn);
	if(acl_per_request && !request_acl_allows(request->remote_addr))
	{
		log_web_debug(DEBUG_WEBSERVER, "Rejecting request from %s (webserver.acl)", request->remote_addr);
		mg_send_http_error(conn, 403, "Forbidden");
		return 403;
	}

	// Reject any request whose (URL-decoded) path contains control
	// characters. CivetWeb decodes local_uri_raw in place, so an encoded
	// CR/LF (%0d%0a) arrives here as a literal newline. Several handlers
	// reflect this path into response headers (e.g. the Location header
	// built by redirect_lp_handler), where embedded CR/LF would allow HTTP
	// response header injection / response splitting. Rejecting such requests
	// centrally - before authentication and before any handler runs - closes
	// the whole class of URI-into-header injection. This runs for every
	// request before authentication, so the rejection is logged only at
	// debug level and never echoes the URI: an unauthenticated client can
	// trivially flood such requests, and logging each one at warning level
	// (or logging the URI verbatim) would itself be a log-flooding /
	// log-injection vector.
	for(const char *p = request->local_uri_raw; p != NULL && *p != '\0'; p++)
	{
		if((unsigned char)*p < 0x20 || (unsigned char)*p == 0x7f)
		{
			log_web_debug(DEBUG_WEBSERVER, "Rejecting request with control character in URI");
			mg_send_http_error(conn, 400, "Bad Request");
			return 400;
		}
	}

	// Redirect entries are served here when the terminator owns TLS
	if(!request->is_ssl && n_plain_ports > 0 &&
	   on_redirect_port(request->server_addr, request->server_port))
		return redirect_to_terminator(conn, request);

	// Let CivetWeb process the request normally
	return 0;
}

// Serve one DoH request (RFC 8484) forwarded by a trusted reverse proxy on
// behalf of client, the address the proxy announced rather than the proxy itself
static int dns_query_plain(struct mg_connection *conn, const struct mg_request_info *ri,
                           const char *client)
{
	// Per-thread heap buffers: a CivetWeb worker stack cannot carry two 64 KiB
	// buffers, and as static TLS they would be taken from every thread's stack
	static _Thread_local uint8_t *bufs = NULL;
	ssize_t qlen = -1;

	// Only GET and POST are DoH methods; anything else gets the same 405 and
	// Allow header as the terminator's native path (RFC 9110 15.5.6)
	const bool is_post = ri->request_method != NULL && strcmp(ri->request_method, "POST") == 0;
	const bool is_get = ri->request_method != NULL && strcmp(ri->request_method, "GET") == 0;
	if(!is_get && !is_post)
	{
		mg_response_header_start(conn, 405);
		mg_response_header_add(conn, "Allow", "GET, POST", -1);
		mg_response_header_add(conn, "Content-Length", "0", -1);
		mg_response_header_send(conn);
		return 405;
	}

	if(!dotdoh_source_allowed(client))
	{
		mg_send_http_error(conn, 403, "%s", "source not allowed");
		return 403;
	}

	uint8_t *query = dotdoh_thread_buf(&bufs, 2 * DNS_MSG_MAX);
	if(query == NULL)
	{
		mg_send_http_error(conn, 503, "%s", "out of memory");
		return 503;
	}
	uint8_t *answer = query + DNS_MSG_MAX;

	if(is_post)
	{
		// mg_get_header() returns only the first Content-Type, so count them
		unsigned ctype_count = 0;
		for(int i = 0; i < ri->num_headers; i++)
			if(strcasecmp(ri->http_headers[i].name, "Content-Type") == 0)
				ctype_count++;
		// Reject an oversized or unknown-length body outright rather than
		// truncating it: a partial read would leave bytes in the stream and
		// desync the next request on a keep-alive connection.
		const long long clen = ri->content_length;
		const int st = doh_post_check(mg_get_header(conn, "Content-Type"), ctype_count, clen);
		if(st != 0)
		{
			mg_send_http_error(conn, st, "%s", "malformed DoH request");
			return st;
		}
		// mg_read() may return short; loop until the whole body is in.
		size_t got = 0;
		while(got < (size_t)clen)
		{
			const int rd = mg_read(conn, query + got, (size_t)clen - got);
			if(rd <= 0)
				break;
			got += (size_t)rd;
		}
		if(got == (size_t)clen)
			qlen = (ssize_t)got;
	}
	else if(ri->query_string != NULL)
	{
		// RFC 8484: query base64url-encoded in the "dns" parameter.
		char b64[DOH_GET_B64_MAX];
		const int vlen = mg_get_var(ri->query_string, strlen(ri->query_string),
		                            "dns", b64, sizeof(b64));
		if(vlen > 0)
			qlen = base64url_decode(b64, (size_t)vlen, query, DNS_MSG_MAX);
	}

	if(qlen <= 0)
	{
		mg_send_http_error(conn, 400, "%s", "malformed DoH request");
		return 400;
	}

	// The client only connected to the proxy, so pi.hole is answered with the
	// address it reaches this machine on
	char dest[INET6_ADDRSTRLEN];
	dotdoh_local_ip(client, dest, sizeof(dest));

	const ssize_t alen = dotdoh_server_resolve(client, dest[0] != '\0' ? dest : NULL, query,
	                                           (size_t)qlen, answer, DNS_MSG_MAX);
	if(alen <= 0)
	{
		mg_send_http_error(conn, 500, "%s", "resolver failed");
		return 500;
	}

	// private: the answer depends on the client's groups, so a shared cache
	// must not hand it to anyone else
	mg_printf(conn,
	          "HTTP/1.1 200 OK\r\n"
	          "Content-Type: application/dns-message\r\n"
	          "Content-Length: %zd\r\n"
	          "Cache-Control: private, max-age=%u\r\n"
	          "X-Content-Type-Options: nosniff\r\n"
	          "\r\n",
	          alen, doh_answer_min_ttl(answer, (size_t)alen));
	mg_write(conn, answer, (size_t)alen);
	return 200;
}

// Whether ip is in webserver.trustedProxies, matched like CivetWeb matches a
// PROXY v2 peer against them. The caller holds lock_shm().
static bool trusted_proxy(const char *ip)
{
	struct sockaddr_storage ss;
	parse_client_addr(ip, &ss);
	const cJSON *list = config.webserver.trustedProxies.v.json;
	for(const cJSON *e = list != NULL ? list->child : NULL; e != NULL; e = e->next)
		if(cJSON_IsString(e) && acl_match_net(e->valuestring, strlen(e->valuestring), &ss) == 1)
			return true;
	return false;
}

// Client of a trusted proxy: the rightmost untrusted X-Forwarded-For hop, as
// anything left of it may be forged. Returns 0, 400 (malformed header) or 426
// (untrusted peer, or no HTTPS). The caller holds lock_shm().
static int forwarded_client(const struct mg_request_info *ri, char client[INET6_ADDRSTRLEN])
{
	if(!trusted_proxy(ri->remote_addr))
		return 426;

	// The last hop appends to the list, so its entry is the one that counts
	const char *proto = NULL;
	for(int i = 0; i < ri->num_headers; i++)
		if(strcasecmp(ri->http_headers[i].name, "X-Forwarded-Proto") == 0)
			proto = ri->http_headers[i].value;
	if(proto == NULL)
		return 426;
	const char *last = strrchr(proto, ',');
	last = last != NULL ? last + 1 : proto;
	while(*last == ' ' || *last == '\t')
		last++;
	if(strncasecmp(last, "https", 5) != 0 || strspn(last + 5, " \t") != strlen(last + 5))
		return 426;

	// Several header lines form one list, in order (RFC 9110 5.3)
	char chain[1024] = "";
	size_t len = 0;
	for(int i = 0; i < ri->num_headers; i++)
	{
		if(strcasecmp(ri->http_headers[i].name, "X-Forwarded-For") != 0)
			continue;
		const int n = snprintf(chain + len, sizeof(chain) - len, "%s%s",
		                       len > 0 ? "," : "", ri->http_headers[i].value);
		if(n < 0 || (size_t)n >= sizeof(chain) - len)
			return 400;
		len += (size_t)n;
	}

	const size_t rlen = strcspn(ri->remote_addr, "%");
	if(rlen >= INET6_ADDRSTRLEN)
		return 400;
	memcpy(client, ri->remote_addr, rlen);
	client[rlen] = '\0';
	for(char *end = chain + len; end > chain; )
	{
		char *start = end;
		while(start > chain && start[-1] != ',')
			start--;
		char *tok = start;
		while(tok < end && (*tok == ' ' || *tok == '\t'))
			tok++;
		char *tend = end;
		while(tend > tok && (tend[-1] == ' ' || tend[-1] == '\t'))
			tend--;
		const size_t tl = (size_t)(tend - tok);
		unsigned char tmp[16];
		if(tl == 0 || tl >= INET6_ADDRSTRLEN)
			return 400;
		memcpy(client, tok, tl);
		client[tl] = '\0';
		if(inet_pton(AF_INET, client, tmp) != 1 && inet_pton(AF_INET6, client, tmp) != 1)
			return 400;
		if(!trusted_proxy(client))
			break;
		end = start > chain ? start - 1 : chain;
	}
	return 0;
}

// Guard on the CivetWeb /dns-query path. Inbound DoH is normally served natively
// by the front terminator over TLS (HTTP/1.1, HTTP/2, HTTP/3), so a /dns-query
// reaching CivetWeb arrived over a plaintext hop. The exception is an HTTP/1.1
// connection the terminator handed over for an earlier request that was not DoH:
// it comes in on the loopback backend with `is_ssl` set.
//
// With dns.dohReverseProxy, a proxy in webserver.trustedProxies is believed that
// the client used TLS if its PROXY v2 header says so (civetweb then sets `is_ssl`
// and the announced client), or if it says so in X-Forwarded-Proto.
//
// Anything else is a genuinely cleartext request: refuse it with 426, or the
// client's "encrypted" queries would leak on the wire.
static int dns_query_guard(struct mg_connection *conn, void *cbdata)
{
	(void)cbdata;
	// Registered only with dns.doh enabled, so answer a disabled dns.doh like the
	// missing handler after the restart, whatever the request
	if(!dotdoh_doh_enabled())
	{
		mg_send_http_error(conn, 404, "%s", "DoH is disabled");
		return 404;
	}

	const struct mg_request_info *ri = mg_get_request_info(conn);
	char client[INET6_ADDRSTRLEN] = "";
	int st = 426;
	const bool terminated = ri != NULL && ri->is_ssl && backend_port > 0 &&
	                        ri->server_port == backend_port;
	if(terminated || (ri != NULL && config.dns.dohReverseProxy.v.b))
	{
		if(ri->is_ssl)
		{
			strncpy(client, ri->remote_addr, sizeof(client) - 1);
			st = 0;
		}
		else
		{
			lock_shm();
			st = forwarded_client(ri, client);
			unlock_shm();
		}
	}
	if(st == 426)
	{
		// A 426 must name the required protocol (RFC 9110 15.5.22, RFC 2817 4.2)
		static const char msg[] = "DoH requires HTTPS\n";
		mg_response_header_start(conn, 426);
		mg_response_header_add(conn, "Upgrade", "TLS/1.3, HTTP/1.1", -1);
		mg_response_header_add(conn, "Connection", "Upgrade", -1);
		mg_response_header_add(conn, "Content-Type", "text/plain", -1);
		char len[8];
		snprintf(len, sizeof(len), "%zu", sizeof(msg) - 1);
		mg_response_header_add(conn, "Content-Length", len, -1);
		mg_response_header_send(conn);
		mg_write(conn, msg, sizeof(msg) - 1);
		return 426;
	}
	// The ACL needs the client the header names
	if(st != 0)
	{
		mg_send_http_error(conn, st, "%s", "malformed X-Forwarded-For");
		return st;
	}
	if(!ri->is_ssl && acl_per_request && !request_acl_allows(client))
	{
		log_web_debug(DEBUG_WEBSERVER, "Rejecting request from %s (webserver.acl)", client);
		mg_send_http_error(conn, 403, "Forbidden");
		return 403;
	}
	return dns_query_plain(conn, ri, client);
}

static int redirect_lp_handler(struct mg_connection *conn, void *input)
{
	// Use the normalized URI: the raw one may start with "//" or a slash and a
	// backslash, which browsers resolve to another host in a Location header
	const struct mg_request_info *request = mg_get_request_info(conn);
	const char *uri = request->local_uri;
	const size_t uri_len = strlen(uri);

	// Check if we are allowed to serve this directory by checking the
	// configuration setting webserver.serve_all and the requested URI to
	// start with something else than config.webserver.paths.webhome. If so,
	// send error 404
	if(!config.webserver.serve_all.v.b &&
	   strncmp(uri, config.webserver.paths.webhome.v.s, strlen(config.webserver.paths.webhome.v.s)) != 0)
	{
		log_web_debug(DEBUG_WEBSERVER, "Not serving %s, returning 404", uri);
		mg_send_http_error(conn, 404, "Not Found");
		return 404;
	}

	// Get query string
	const char *query_string = request->query_string;
	const size_t query_len = query_string != NULL ? strlen(query_string) : 0;

	// The redirect target carries the configured prefix like every other
	// redirect we send
	const char *prefix = config.webserver.paths.prefix.v.s;
	const size_t prefix_len = strlen(prefix);

	// We allocate prefix_len + uri_len + query_len - 1 bytes, which is enough
	// for the new URI. The calculation is as follows:
	// 1. We are adding prefix_len bytes for the prefix
	// 2. We are saving three bytes by skipping ".lp" at the end of the URI
	// 3. We are adding one byte for the trailing '\0'
	// 4. We are adding query_len bytes for the query string (if present)
	// 5. We are adding one byte for the '?' between URI and query string
	//    (if present)
	// Total bytes required: prefix_len + uri_len - 3 + query_len + 1 + 1
	char *new_uri = calloc(prefix_len + uri_len + query_len - 1, sizeof(char));
	if(new_uri == NULL)
	{
		mg_send_http_error(conn, 500, "Internal Server Error");
		return 500;
	}

	// Copy the prefix and everything from before the ".lp" to the new URI to
	// effectively remove it
	strcat(new_uri, prefix);
	strncat(new_uri, uri, uri_len - 3);

	// Logged without the query string, it may carry a session ID
	log_web_debug(DEBUG_API, "Redirecting %s ==301==> %s", uri, new_uri);

	// Append query string to the new URI if present
	if(query_len > 0)
	{
		strcat(new_uri, "?");
		strcat(new_uri, query_string);
	}

	// Send a 301 redirect to the new URI
	mg_send_http_redirect(conn, new_uri, 301);
	free(new_uri);

	return 1;
}

// The dashboard's error pages are for browsers. Called again from here,
// mg_send_http_error() skips them and sends CivetWeb's plain-text error
static int http_error_handler(struct mg_connection *conn, int status, const char *errmsg)
{
	const struct mg_request_info *ri = mg_get_request_info(conn);
	const char *uri = ri != NULL ? ri->local_uri : NULL;
	if(uri == NULL || strncmp(uri, "/dns-query", 10) != 0 || (uri[10] != '\0' && uri[10] != '/'))
		return 1;

	mg_send_http_error(conn, status, "%s", errmsg);
	return 0;
}

static int log_http_message(const struct mg_connection *conn, const char *message)
{
	// CivetWeb calls this callback through its mg_cry() error channel, so the
	// messages are errors, not informational lines. The severity is what the
	// web interface colors by.
	log_web(LOG_ERR, "%s", message);
	return 1;
}

static int log_http_access(const struct mg_connection *conn, const char *message)
{
	// Only log when in API debugging mode
	if(!config.debug.api.v.b)
		return 1;

	// Never write the access log into the web server's document root. The
	// log line contains attacker-controlled request data (e.g. the
	// User-Agent header) and, if the log file lives inside the webroot, it
	// could be served - and, for a path matching the Lua server-page
	// pattern, executed - by the web server itself. This is a runtime
	// backstop for the config validator (validate_webserver_logfile) that
	// also catches a single config change setting both paths at once.
	const char *logfile = config.files.log.webserver.v.s;
	const char *webroot = config.webserver.paths.webroot.v.s;
	if(logfile != NULL && webroot != NULL && webroot[0] != '\0' &&
	   strncmp(logfile, webroot, strlen(webroot)) == 0)
		return 1;

	// Escape the line before writing it: it contains attacker-controlled
	// data, so logging it verbatim would allow log injection (forged log
	// lines via CR/LF and other control characters). A session ID in the
	// query string is masked, any session may read this log
	char *masked = mask_sid(message);
	char *escaped = escape_string(masked);
	if(masked != NULL)
		free(masked);
	if(escaped != NULL)
	{
		log_web(LOG_INFO, "ACCESS: %s", escaped);
		free(escaped);
	}

	return 1;
}

/**
 * @brief Redirects an HTTP request to a specified URL with a given status code.
 *
 * This function formats a URL string using a format specifier and redirects
 * the HTTP connection to the specified URL with the provided HTTP status code.
 *
 * @param conn Pointer to the `mg_connection` structure representing the HTTP connection.
 *             Must not be NULL.
 * @param code HTTP status code to use for the redirection (e.g., 301, 302).
 * @param format Format string for the URL to redirect to. Must not be NULL.
 *               Supports standard printf-style formatting.
 * @param ... Additional arguments for the format string.
 *
 * @return The HTTP status code used for the redirection on success, or 0 on failure.
 */
int __attribute__((format(printf, 3, 4), nonnull(1,3)))
ftl_http_redirect(struct mg_connection *conn, const int code, const char *format, ...)
{
	// Determine the size of the formatted string
	va_list args;
	va_start(args, format);
	int size = vsnprintf(NULL, 0, format, args);
	va_end(args);

	char *buffer = calloc(size + 1, sizeof(char));
	if (buffer == NULL) {
		log_err("Memory allocation failed for redirect format!");
		return 0;
	}

	// Format the string
	va_start(args, format);
	vsnprintf(buffer, size + 1, format, args);
	va_end(args);
	// Ensure null termination
	buffer[size] = '\0';

	log_web_debug(DEBUG_API, "Redirecting to %s", buffer);
	mg_send_http_redirect(conn, buffer, code);
	free(buffer);

	return code;
}

#define MAXPORTS 8
static struct serverports
{
	bool is_secure :1;
	bool is_redirect :1;
	bool is_optional :1;
	bool is_bound :1;
	char addr[INET6_ADDRSTRLEN + 2]; // +2 for square brackets around IPv6 address
	int port;
	int protocol; // 1 = IPv4, 3 = IPv6
} server_ports[MAXPORTS] = { 0 };
static in_port_t https_port = 0;
// The bind address the operator scoped the secure port to ("" = all interfaces),
// so the terminator honours it instead of always binding every interface.
static char terminator_addr[64] = "";
#ifdef HAVE_TLS
// Every public TLS listener parsed out of webserver.port. terminator_port and
// terminator_addr mirror the first one, which is the port the plaintext-port
// mirroring below uses.
static struct terminator_listener tls_listeners[TERMINATOR_MAX_LISTENERS];
static char tls_listener_addrs[TERMINATOR_MAX_LISTENERS][64];
static unsigned n_tls_listeners = 0;
// Index into tls_listeners of the port terminator_port names
static unsigned tls_primary = 0;
#endif
// Whether the terminator actually serves terminator_port. Settled once
// terminator_start() has returned.
static bool terminator_bound = false;

// Ports of CivetWeb's listening sockets, including the loopback backend, kept
// from mg_start2() until the next start for http_close_inherited_listeners()
static int civetweb_ports[MAXPORTS] = { 0 };

// Read back the ephemeral loopback port CivetWeb bound for the terminator
// backend. Returns false if CivetWeb reports no ports at all.
static bool find_backend_port(void)
{
	if(ctx == NULL)
		return false;

	struct mg_server_port mgports[MAXPORTS] = { 0 };
	const int ports = mg_get_server_ports(ctx, MAXPORTS, mgports);
	for(int i = 0; i < MAXPORTS; i++)
		civetweb_ports[i] = i < ports ? mgports[i].port : 0;
	if(ports < 1)
	{
		log_web(LOG_WARNING, "No web server ports configured!");
		return false;
	}

	for(int i = 0; i < ports && terminator_port > 0; i++)
		if(mgports[i].protocol == 1 && !mgports[i].is_ssl &&
		   mgports[i].addr.sa4.sin_addr.s_addr == htonl(INADDR_LOOPBACK))
			backend_port = mgports[i].port;

	return true;
}

static int sockaddr_port(const struct sockaddr_storage *sa)
{
	if(sa->ss_family == AF_INET)
		return ntohs(((const struct sockaddr_in *)sa)->sin_port);
	if(sa->ss_family == AF_INET6)
		return ntohs(((const struct sockaddr_in6 *)sa)->sin6_port);
	return -1;
}

// Close inherited listening TCP sockets on CivetWeb's ports in a forked
// dnsmasq TCP worker. The worker is single-threaded, so no fd is closed or
// reused meanwhile
void http_close_inherited_listeners(void)
{
	DIR *dir = opendir("/proc/self/fd");
	if(dir == NULL)
		return;
	const struct dirent *de;
	while((de = readdir(dir)) != NULL)
	{
		char *end = NULL;
		const long fd = strtol(de->d_name, &end, 10);
		if(end == de->d_name || *end != '\0' || fd == dirfd(dir))
			continue;

		int val = 0;
		socklen_t len = sizeof(val);
		if(getsockopt((int)fd, SOL_SOCKET, SO_ACCEPTCONN, &val, &len) != 0 || val == 0)
			continue;
		len = sizeof(val);
		if(getsockopt((int)fd, SOL_SOCKET, SO_TYPE, &val, &len) != 0 || val != SOCK_STREAM)
			continue;
		struct sockaddr_storage sa = { 0 };
		len = sizeof(sa);
		if(getsockname((int)fd, (struct sockaddr *)&sa, &len) != 0)
			continue;
		const int port = sockaddr_port(&sa);
		if(port <= 0)
			continue;
		for(unsigned int i = 0; i < MAXPORTS; i++)
		{
			if(civetweb_ports[i] == port)
			{
				close((int)fd);
				break;
			}
		}
	}
	closedir(dir);
}

// Whether a terminator listener on bind address a also answers on address b
// (both without brackets): "" ("+port", one dual-stack socket) on every
// address, "0.0.0.0" on every IPv4 and "::" on every IPv6 address
static bool tls_addr_covers(const char *a, const char *b)
{
	if(a[0] == '\0' || strcmp(a, b) == 0)
		return true;
	const int af = strchr(a, ':') != NULL ? AF_INET6 : AF_INET;
	if(b[0] == '\0' || (strchr(b, ':') != NULL ? AF_INET6 : AF_INET) != af)
		return false;
	static const unsigned char any[sizeof(struct in6_addr)] = { 0 };
	unsigned char x[sizeof(struct in6_addr)], y[sizeof(struct in6_addr)];
	const size_t len = af == AF_INET6 ? sizeof(struct in6_addr) : sizeof(struct in_addr);
	return inet_pton(af, a, x) == 1 && inet_pton(af, b, y) == 1 &&
	       (memcmp(x, any, len) == 0 || memcmp(x, y, len) == 0);
}

// Fill a port table row for a terminator listener on address a (never "")
static void tls_port_row(struct serverports *row, const char *a, const int port,
                         const bool bound, const bool optional)
{
	// An IPv6 literal needs brackets, or "::1" + ":443" reads as "::1:443"
	const bool v6 = strchr(a, ':') != NULL;
	char canon[INET6_ADDRSTRLEN] = { 0 };
	unsigned char raw[sizeof(struct in6_addr)];
	const int af = v6 ? AF_INET6 : AF_INET;
	const char *addr = inet_pton(af, a, raw) == 1 &&
	                   inet_ntop(af, raw, canon, sizeof(canon)) != NULL ? canon : a;
	memset(row, 0, sizeof(*row));
	if(v6)
		snprintf(row->addr, sizeof(row->addr), "[%s]", addr);
	else
		strncpy(row->addr, addr, sizeof(row->addr) - 1);
	row->port = port;
	row->is_secure = true;
	row->is_bound = bound;
	row->is_optional = optional;
	row->protocol = v6 ? 3 : 1;
}

// Add a port table row per family a terminator listener serves, from its own
// bind address ("" = "+port", both families). Returns the new number of rows.
static unsigned int tls_port_rows(unsigned int n, const char *a, const int port,
                                  const bool bound, const bool optional,
                                  const bool want_v4, const bool want_v6)
{
	const char *rows[2] = { NULL, NULL };
	if(a[0] == '\0')
	{
		rows[0] = want_v4 ? "0.0.0.0" : NULL;
		rows[1] = want_v6 ? "::" : NULL;
	}
	else if(strchr(a, ':') != NULL ? want_v6 : want_v4)
		rows[0] = a;

	for(unsigned int r = 0; r < 2; r++)
	{
		if(rows[r] == NULL)
			continue;
		if(n >= MAXPORTS)
		{
			log_warn("Cannot list TLS port %d on %s, at most %d ports are supported",
			         port, rows[r], MAXPORTS);
			continue;
		}
		tls_port_row(&server_ports[n], rows[r], port, bound, optional);
		log_info("  - %s:%d (HTTPS%s, terminator, %s)",
		         server_ports[n].addr, server_ports[n].port,
		         optional ? ", optional" : "",
		         bound ? "OK" : "NOT bound");
		n++;
	}
	return n;
}

// Whether terminator_port comes from an optional ('o') entry
static bool terminator_optional(void)
{
#ifdef HAVE_TLS
	return n_tls_listeners > 0 && tls_listeners[tls_primary].optional;
#else
	return false;
#endif
}

static bool terminator_matches_row(const char *row_addr)
{
	char a[INET6_ADDRSTRLEN] = { 0 };
	const size_t rl = strlen(row_addr);
	if(row_addr[0] == '[' && rl > 2 && rl - 2 < sizeof(a))
		memcpy(a, row_addr + 1, rl - 2);
	else
		strncpy(a, row_addr, sizeof(a) - 1);

	if(terminator_addr[0] == '\0')
		return strcmp(a, "0.0.0.0") == 0 || strcmp(a, "::") == 0;
	return tls_addr_covers(terminator_addr, a) && tls_addr_covers(a, terminator_addr);
}

/**
 * @brief Retrieves and logs the server ports configuration.
 *
 * This function checks if the server context is initialized and then retrieves
 * the configured server ports. It logs the port information and stores the
 * details in the `server_ports` array. It also identifies and stores the first
 * HTTPS port if available.
 *
 * @note If no ports are configured, a warning is logged and the function returns.
 *
 * @param void This function does not take any parameters.
 * @return bool Returns whether the server ports were successfully retrieved
 */
static bool get_server_ports(void)
{
	if(ctx == NULL)
		return false;

	// Loop over all listening ports
	struct mg_server_port mgports[MAXPORTS] = { 0 };
	const int ports = mg_get_server_ports(ctx, MAXPORTS, mgports);

	// Stop if no ports are configured
	if(ports < 1)
	{
		log_web(LOG_WARNING, "No web server ports configured!");
		return false;
	}

	// Rebuild the table from scratch (http_init may run again on a restart).
	// https_port is only ever assigned below when still 0, so clear it here too;
	// otherwise a stale value from a previous run survives the rebuild.
	memset(server_ports, 0, sizeof(server_ports));
	https_port = 0;

	// Loop over all ports CivetWeb reports. In terminator mode CivetWeb binds the
	// public plaintext port(s) plus an internal loopback backend; the public TLS
	// port lives on the terminator. Hide the backend and mirror each public
	// plaintext port with the terminator's TLS port on the same address.
	log_info("Web server ports:");
	unsigned int n = 0;
	bool mirrored_v4 = false, mirrored_v6 = false;
	for(unsigned int i = 0; i < (unsigned int)ports && n < MAXPORTS; i++)
	{
		// Stop if no more ports are configured
		if(mgports[i].protocol == 0)
			break;

		// Convert listening address to string
		// 1 = IPv4, 3 = IPv6 (can also be a combo-socket serving both),
		// the documentation in civetweb.h is wrong
		char addr[INET6_ADDRSTRLEN + 2] = { 0 };
		char tmp[INET6_ADDRSTRLEN] = { 0 };
		if(mgports[i].protocol == 1)
		{
			inet_ntop(AF_INET, &mgports[i].addr.sa4.sin_addr, tmp, INET_ADDRSTRLEN);
			strcpy(addr, tmp);
		}
		else if(mgports[i].protocol == 3)
		{
			inet_ntop(AF_INET6, &mgports[i].addr.sa6.sin6_addr, tmp, INET6_ADDRSTRLEN);
			// Enclose IPv6 address in square brackets
			snprintf(addr, sizeof(addr), "[%s]", tmp);
		}
		else
		{
			log_web(LOG_WARNING, "Unsupported protocol for port %d", mgports[i].port);
			continue;
		}

		// The loopback plaintext backend the terminator forwards to is internal,
		// do not advertise it
		if(backend_port > 0 && mgports[i].port == backend_port &&
		   strcmp(addr, "127.0.0.1") == 0)
			continue;

		// A redirect entry reaches CivetWeb without its 'r' in terminator mode
		const bool is_redirect = mgports[i].is_redirect ||
			(!mgports[i].is_ssl && on_redirect_port(tmp, mgports[i].port));

		// Store the public port
		strncpy(server_ports[n].addr, addr, sizeof(server_ports[n].addr) - 1);
		server_ports[n].port = mgports[i].port;
		server_ports[n].is_secure = mgports[i].is_ssl;
		server_ports[n].is_redirect = is_redirect;
		server_ports[n].is_optional = mgports[i].is_optional;
		server_ports[n].is_bound = mgports[i].is_bound;
		server_ports[n].protocol = mgports[i].protocol;
		if(mgports[i].is_ssl && https_port == 0)
			https_port = mgports[i].port;
		log_info("  - %s:%d (HTTP%s, IPv%s%s%s, %s)",
		         server_ports[n].addr, server_ports[n].port,
		         server_ports[n].is_secure ? "S" : "",
		         server_ports[n].protocol == 1 ? "4" : "6",
		         server_ports[n].is_redirect ? ", redirecting" : "",
		         server_ports[n].is_optional ? ", optional" : "",
		         server_ports[n].is_bound ? "OK" : "NOT bound");
		n++;

		const bool already_mirrored = server_ports[n - 1].protocol == 1 ? mirrored_v4 : mirrored_v6;
		if(terminator_port > 0 && !mgports[i].is_ssl &&
		   !is_redirect && !already_mirrored && n < MAXPORTS &&
		   terminator_matches_row(server_ports[n - 1].addr))
		{
			server_ports[n] = server_ports[n - 1];
			server_ports[n].port = terminator_port;
			server_ports[n].is_secure = true;
			server_ports[n].is_bound = terminator_bound;
			server_ports[n].is_optional = terminator_optional();
			if(https_port == 0 && terminator_bound)
				https_port = (in_port_t)terminator_port;
			log_info("  - %s:%d (HTTPS, IPv%s%s, terminator, %s)",
			         server_ports[n].addr, server_ports[n].port,
			         server_ports[n].protocol == 1 ? "4" : "6",
			         server_ports[n].is_optional ? ", optional" : "",
			         terminator_bound ? "OK" : "NOT bound");
			if(server_ports[n].protocol == 1)
				mirrored_v4 = true;
			else
				mirrored_v6 = true;
			n++;
		}
	}

	// The terminator serves the public TLS port outside CivetWeb, so it is
	// normally registered by mirroring a public plaintext port above. If there is
	// no plaintext port to mirror - a TLS-only "443s" config, or only a redirect
	// plaintext port ("80r,443s") - register it explicitly here. Otherwise
	// get_server_ports() would report failure (aborting the whole web interface)
	// or leave https_port at 0, which mis-reports the port in /info.
	if(terminator_port > 0)
	{
		// A "+port" entry also gets a row for the family no mirrored row lists
		const unsigned int before = n;
		n = tls_port_rows(n, terminator_addr, terminator_port, terminator_bound,
		                  terminator_optional(), !mirrored_v4, !mirrored_v6);
		if(n > before && terminator_bound)
			https_port = (in_port_t)terminator_port;
	}

#ifdef HAVE_TLS
	// The mirroring above only ever advertises the primary TLS port. Register
	// the remaining ones so /info and the web interface report every port the
	// terminator was asked to serve, and whether it could.
	for(unsigned t = 0; t < n_tls_listeners; t++)
		if(t != tls_primary)
			n = tls_port_rows(n, tls_listeners[t].addr, tls_listeners[t].port,
			                  tls_listeners[t].bound, tls_listeners[t].optional, true, true);
#endif

	return n > 0;
}

in_port_t __attribute__((pure)) get_https_port(void)
{
	return https_port;
}

// The first encrypted port that is actually listening. https_port is the
// configured one, which an optional port that failed to bind is still part of -
// telling somebody else to connect there would send them nowhere
in_port_t __attribute__((pure)) get_bound_https_port(void)
{
	for(unsigned int i = 0; i < MAXPORTS; i++)
		if(server_ports[i].port != 0 && server_ports[i].is_secure &&
		   server_ports[i].is_bound && !server_ports[i].is_redirect)
			return server_ports[i].port;

	return 0;
}

unsigned int get_https_ports(in_port_t *ports, const unsigned int max_ports,
                             const struct in_addr *local_addr_v4,
                             const struct in6_addr *local_addr_v6,
                             sa_family_t query_family)
{
	// Determine the query's destination address family
	sa_family_t family = AF_UNSPEC;
	if(local_addr_v4 != NULL)
		family = AF_INET;
	else if(local_addr_v6 != NULL)
		family = AF_INET6;
	else
		family = query_family;

	unsigned int count = 0;
	for(unsigned int i = 0; i < MAXPORTS && count < max_ports; i++)
	{
		if(server_ports[i].port == 0 || server_ports[i].is_redirect ||
		   !server_ports[i].is_secure || !server_ports[i].is_bound)
			continue;

		// Advertise ports bound on a wildcard address for the query's
		// family, or on the specific address the query came in on.
		bool advertise = false;
		const bool is_v6 = server_ports[i].protocol == 3;
		const char *addr = server_ports[i].addr;

		if(!is_v6)
		{
			if(family != AF_INET)
				continue;
			if(strcmp(addr, "0.0.0.0") == 0 || addr[0] == '\0')
				advertise = true;
			else if(local_addr_v4 != NULL)
			{
				struct in_addr bound = { 0 };
				if(inet_pton(AF_INET, addr, &bound) == 1 &&
				   memcmp(&bound, local_addr_v4, sizeof(bound)) == 0)
					advertise = true;
			}
		}
		else
		{
			if(family != AF_INET6)
				continue;
			if(strcmp(addr, "::") == 0 || strcmp(addr, "[::]") == 0 || addr[0] == '\0')
				advertise = true;
			else if(local_addr_v6 != NULL)
			{
				struct in6_addr bound = { 0 };
				const char *a = addr;
				char tmp[INET6_ADDRSTRLEN + 1] = "";
				if(a[0] == '[')
				{
					strncpy(tmp, a + 1, sizeof(tmp) - 1);
					char *end = strchr(tmp, ']');
					if(end != NULL)
						*end = '\0';
					a = tmp;
				}
				if(inet_pton(AF_INET6, a, &bound) == 1 &&
				   memcmp(&bound, local_addr_v6, sizeof(bound)) == 0)
					advertise = true;
			}
		}

		if(!advertise)
			continue;

		// Avoid advertising the same port more than once (e.g. IPv4/IPv6)
		bool duplicate = false;
		for(unsigned int j = 0; j < count; j++)
		{
			if(ports[j] == (in_port_t)server_ports[i].port)
			{
				duplicate = true;
				break;
			}
		}
		if(!duplicate)
			ports[count++] = (in_port_t)server_ports[i].port;
	}
	return count;
}

#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wsuggest-attribute=pure"
#pragma GCC diagnostic ignored "-Wsuggest-attribute=const"
#endif
bool webserver_http2_active(void)
{
#ifdef HAVE_HTTP2
	return terminator_bound;
#else
	return false;
#endif
}
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic pop
#endif

bool webserver_http3_active(void)
{
	return terminator_h3_running();
}

bool webserver_http3_active_on_port(const in_port_t port)
{
	return terminator_h3_running_on_port(port);
}

#define MAX_URL_LEN 255
unsigned short get_api_string(char **buf, int *bufflen, const bool domain)
{
	// Initialize buffer to empty string
	size_t len = 0;
	// First byte has the length of the first string
	**buf = 0;

	// TXT record format:
	//
	// 0                 length of first string (unsigned char n)
	// 1 to (n+1)        first string
	// (n+2)             length of second string (unsigned char m)
	// (n+3) to (n+m+3)  second string
	// ...
	// This is repeated for every port, so the total length is
	// (n+1) + (n+m+3) + (n+m+3) + ...
	//
	// This is implemented in the loop below

	// Loop over all ports
	for(unsigned int i = 0; i < MAXPORTS; i++)
	{
		// Skip ports that are not configured, redirected or not served
		if(server_ports[i].port == 0 || server_ports[i].is_redirect ||
		   !server_ports[i].is_bound)
			continue;

		// Grow only: cache_make_stat() sizes later writes from *bufflen
		const size_t bufsz = (i + 1) * MAX_URL_LEN;
		if((size_t)*bufflen < bufsz)
		{
			char *tmp = realloc(*buf, bufsz);
			if(tmp == NULL)
			{
				log_err("Failed to reallocate API URL buffer!");
				return 0;
			}
			*buf = tmp;
			*bufflen = (int)bufsz;
		}

		// Use appropriate domain
		const char *addr = domain ? config.webserver.domain.v.s : server_ports[i].addr;

		// If we bound to the wildcard address, substitute it with
		// 127.0.0.1
		if(strcmp(addr, "0.0.0.0") == 0)
			addr = "127.0.0.1";
		else if(strcasecmp(addr, "[::]") == 0)
			addr = "[::1]";

		// Append API URL to buffer
		// We add this at buffer + 1 because the first byte is the
		// length of the string, which we don't know yet
		char *api_str = calloc(MAX_URL_LEN, sizeof(char));
		const ssize_t this_len = snprintf(api_str, MAX_URL_LEN, "http%s://%s:%d%s/api/",
		                                  server_ports[i].is_secure ? "s" : "",
		                                  addr, server_ports[i].port,
		                                  config.webserver.paths.prefix.v.s);
		// Check if snprintf() failed
		if(this_len < 0)
		{
			log_err("Failed to append API URL to buffer: %s", strerror(errno));
			free(api_str);
			return 0;
		}

		// Reject the URL if snprintf() truncated it to fit api_str (this_len is
		// the would-be length) or if it does not fit the destination buffer.
		if((size_t)this_len >= MAX_URL_LEN || (size_t)this_len >= (size_t)*bufflen - len - 1)
		{
			log_err("API URL buffer too small!");
			free(api_str);
			return 0;
		}

		// Check if this string is already present in the buffer
		if(memmem(*buf, len, api_str, this_len) != NULL)
		{
			// This string is already present, so skip it
			log_web_debug(DEBUG_API, "Skipping duplicate API URL: %s", api_str);
			free(api_str);
			continue;
		}

		// Append string to buffer (one byte after the current end of
		// the buffer to leave space for the length byte)
		strcpy(*buf + len + 1, api_str);
		free(api_str);

		// Set first byte to the length of the string (see breakdown
		// above)
		(*buf)[len] = (unsigned char)this_len;

		// Increase total length
		len += this_len + 1;
	}

	// Return total length
	return (unsigned short)len;
}

// Whether the embedded web server knows this option in this build. Passing one
// it does not know makes mg_start() fail, which would leave the web interface
// unavailable until the config is corrected on disk. Which options are
// acceptable is not decided here - webserver.advancedOpts cannot be set through
// the API at all, so reaching this code already required access to the host.
static bool webserver_option_known(const char *key)
{
	// Compared the same way CivetWeb compares them, see get_option_index()
	for(const struct mg_option *opt = mg_get_valid_options(); opt->name != NULL; opt++)
		if(strcmp(key, opt->name) == 0)
			return true;

	return false;
}

/**
 * @brief Prints webserver options with optional debug logging.
 *
 * Iterates over the provided array of static webserver options, escapes both keys and values,
 * and logs each option. If debug is enabled, logs with debug level; otherwise, logs as an error.
 *
 * @param debug           If true, use debug logging; otherwise, use error logging.
 * @param idx             The number of option pairs in the static_options array.
 * @param static_options  Array of key-value string pairs (size: idx * 2).
 */
static void print_webserver_opts(const bool debug, const size_t idx, const char **static_options)
{
	for(size_t i = 0; i <= idx; i++)
	{
		const char *key = static_options[i * 2];
		const char *value = static_options[i * 2 + 1];
		// Never log the value of the per-boot backend-auth secret.
		if(key != NULL && strcmp(key, "proxy_protocol_secret") == 0)
			value = "<per-boot secret>";
		char *escaped_key = escape_string(key);
		char *escaped_value = escape_string(value);
		if(debug)
		{
			if(i == idx)
			{
				log_web_debug(DEBUG_WEBSERVER, "Webserver option %zu/%zu: <END OF OPTIONS>", i, idx);
				break;
			}
			log_web_debug(DEBUG_WEBSERVER, "Webserver option %zu/%zu: %s=%s",
			          i, idx, escaped_key, escaped_value);
		}
		else
		{
			if(i == idx)
			{
				log_err("Webserver option %zu/%zu: <END OF OPTIONS>", i, idx);
				break;
			}
			log_err("Webserver option %zu/%zu: %s=%s",
			        i, idx, escaped_key, escaped_value);
		}
		if(escaped_key != NULL)
			free(escaped_key);
		if(escaped_value != NULL)
			free(escaped_value);
	}
}

#ifdef HAVE_TLS
// Append src to dst (buffer size dstsz), keeping dst NUL-terminated. A no-op once
// dst is full, so the length handed to strncat() can never underflow.
static void str_append(char *dst, size_t dstsz, const char *src)
{
	const size_t used = strlen(dst);
	if(used + 1 >= dstsz)
		return;
	strncat(dst, src, dstsz - used - 1);
}

// Parse one secure webserver.port entry with CivetWeb's syntax, as these never
// reach CivetWeb's own check: "[ipv6]:", "ipv4:", "host:" or "+" (none of them
// for a bare port), a port 1-65535, then only the flags 'o', 'r' and 's', each at
// most once, 's' required and 'r' not with it. addr receives the address
// without brackets, "0.0.0.0" for a bare port (IPv4 only, as CivetWeb binds
// it) or "" for "+port" (one dual-stack socket), optional the 'o' flag.
static bool parse_tls_entry(const char *ent, char addr[64], int *port, bool *optional)
{
	const char *p = ent;
	addr[0] = '\0';
	if(*p == '[' || (*p != '+' && strchr(p, ':') != NULL))
	{
		const bool v6 = *p == '[';
		const char *end = v6 ? strstr(p, "]:") : strchr(p, ':');
		if(end == NULL)
			return false;
		const char *astart = v6 ? p + 1 : p;
		const size_t alen = (size_t)(end - astart);
		if(v6 || !resolve_port_host(astart, alen, addr))
		{
			if(alen == 0 || alen >= 64)
				return false;
			memcpy(addr, astart, alen);
			addr[alen] = '\0';
			unsigned char tmp[sizeof(struct in6_addr)];
			if(inet_pton(v6 ? AF_INET6 : AF_INET, addr, tmp) != 1)
				return false;
		}
		p = end + (v6 ? 2 : 1);
	}
	else if(*p == '+')
		p++;
	else
		strcpy(addr, "0.0.0.0");

	if(!isdigit((unsigned char)*p))
		return false;
	long val = 0;
	for(; isdigit((unsigned char)*p); p++)
		if((val = val * 10 + (*p - '0')) > 65535)
			return false;
	if(val < 1)
		return false;

	bool o = false, r = false, sec = false;
	for(; *p != '\0'; p++)
	{
		bool *flag = *p == 'o' ? &o : *p == 'r' ? &r : *p == 's' ? &sec : NULL;
		if(flag == NULL || *flag)
			return false;
		*flag = true;
	}
	*port = (int)val;
	*optional = o;
	return sec && !r;
}

// Split the webserver port list for TLS-terminator mode. Secure ("...s") entries
// name public TLS ports the terminator owns, so they are dropped from CivetWeb's
// list, and a loopback plaintext backend (ephemeral port, read back after start)
// is appended if any of them is usable. Every usable secure entry is collected
// into tls (capacity tls_cap, backed by the caller's tls_addrs storage); returns
// how many were stored, or 0 if none.
static unsigned split_terminator_ports(const char *cfg, char *backend, size_t backend_len,
                                       struct terminator_listener *tls,
                                       char tls_addrs[][64], unsigned tls_cap)
{
	backend[0] = '\0';
	unsigned n_tls = 0;

	char *copy = strdup(cfg);
	if(copy == NULL)
		return 0;

	char *save = NULL;
	for(char *tok = strtok_r(copy, ",", &save); tok != NULL; tok = strtok_r(NULL, ",", &save))
	{
		// Trim surrounding whitespace, as CivetWeb's option list parser does
		const char *ent = tok;
		while(*ent == ' ' || *ent == '\t')
			ent++;
		for(char *e = tok + strlen(tok); e > ent && (e[-1] == ' ' || e[-1] == '\t'); )
			*--e = '\0';
		if(*ent == '\0')
			continue;

		// A secure entry (carries the 's' flag) is owned by the terminator
		const char *flags = entry_port(ent, strlen(ent));
		if(strchr(flags, 's') != NULL)
		{
			// Secure entries never reach CivetWeb, so a malformed one ("44s3",
			// "443xs") must be rejected here rather than read as a port
			char addr[64];
			int port = 0;
			bool optional = false;
			if(!parse_tls_entry(ent, addr, &port, &optional))
			{
				log_warn("Ignoring malformed TLS entry '%s' in webserver.port", ent);
				continue;
			}

			// Collapse entries on one port that a wider entry already serves,
			// binding both would be EADDRINUSE: "+443s" covers every address,
			// "443s" every IPv4 and "[::]:443s" every IPv6 one, before or after
			// it. The first one is widened in place, the others are removed.
			// The socket stays mandatory if any entry it serves is.
			bool dup = false;
			unsigned k = 0, kept = 0;
			for(unsigned j = 0; j < n_tls; j++)
			{
				if(tls[j].port == port)
				{
					if(tls_addr_covers(tls[j].addr, addr))
					{
						tls[j].optional = tls[j].optional && optional;
						dup = true;
						kept = k;
					}
					else if(tls_addr_covers(addr, tls[j].addr))
					{
						if(dup)
						{
							// removed, the widened entry serves it
							tls[kept].optional = tls[kept].optional && tls[j].optional;
							continue;
						}
						strcpy(tls_addrs[j], addr);
						tls[j].optional = tls[j].optional && optional;
						dup = true;
						kept = k;
					}
				}
				if(k != j)
				{
					tls[k] = tls[j];
					strcpy(tls_addrs[k], tls_addrs[j]);
					tls[k].addr = tls_addrs[k];
				}
				k++;
			}
			n_tls = k;
			if(dup)
				continue; // drop from the list handed to CivetWeb

			if(n_tls >= tls_cap)
			{
				log_warn("Cannot serve TLS on '%s': at most %u TLS ports are supported",
				         ent, tls_cap);
				continue; // still drop it, CivetWeb cannot serve it either
			}
			strcpy(tls_addrs[n_tls], addr);
			tls[n_tls].addr = tls_addrs[n_tls];
			tls[n_tls].port = port;
			tls[n_tls].optional = optional;
			n_tls++;
			continue; // drop from the list handed to CivetWeb
		}

		// Keep plaintext entries, a redirect entry without its 'r' (see
		// plain_ports). One that cannot be recorded is kept verbatim.
		char plain[128];
		struct plain_port pp;
		if(n_plain_ports < MAX_PLAIN_PORTS && strlen(ent) < sizeof(plain) &&
		   parse_plain_port(ent, &pp))
		{
			plain_ports[n_plain_ports++] = pp;
			size_t j = 0;
			for(const char *c = ent; *c != '\0'; c++)
				if(c < flags || *c != 'r')
					plain[j++] = *c;
			plain[j] = '\0';
			ent = plain;
		}
		if(backend[0] != '\0')
			str_append(backend, backend_len, ",");
		str_append(backend, backend_len, ent);
	}
	free(copy);

	// Append the loopback plaintext backend CivetWeb serves the terminator on.
	// Port 0 lets the kernel pick a free port; it is read back after mg_start2().
	if(n_tls > 0)
	{
		if(backend[0] != '\0')
			str_append(backend, backend_len, ",");
		str_append(backend, backend_len, "127.0.0.1:0");
	}

	return n_tls;
}

// Private copy of webserver.tls.cert (or NULL if unset), to be freed by the
// caller. replace_config() frees the config strings under the SHM lock
static char *tls_cert_path(void)
{
	lock_shm();
	const char *path = config.webserver.tls.cert.v.s;
	char *cert = path != NULL && path[0] != '\0' ? strdup(path) : NULL;
	unlock_shm();
	return cert;
}
#endif /* HAVE_TLS */

// webserver.trustedProxies in the syntax of CivetWeb's access_control_list, or
// NULL if empty. IPv4 entries are added IPv4-mapped as well, the form an IPv4
// peer takes on a dual-stack socket
static char *trusted_proxies_acl(void)
{
	const cJSON *list = config.webserver.trustedProxies.v.json;
	const cJSON *e = NULL;
	size_t len = 1;
	cJSON_ArrayForEach(e, list)
		if(cJSON_IsString(e))
			len += 2 * strlen(e->valuestring) + 24;
	if(len == 1)
		return NULL;

	char *acl = calloc(len, sizeof(char));
	if(acl == NULL)
		return NULL;
	size_t used = 0;
	cJSON_ArrayForEach(e, list)
	{
		if(!cJSON_IsString(e))
			continue;
		const char *v = e->valuestring;
		const char *slash = strchr(v, '/');
		const int alen = slash != NULL ? (int)(slash - v) : (int)strlen(v);
		const char *sep = used > 0 ? "," : "";
		if(strchr(v, ':') != NULL)
			used += (size_t)snprintf(acl + used, len - used, "%s+[%.*s]%s",
			                         sep, alen, v, slash != NULL ? slash : "");
		else
			used += (size_t)snprintf(acl + used, len - used, "%s+%s,+[::ffff:%.*s]/%d",
			                         sep, v, alen, v, 96 + (slash != NULL ? atoi(slash + 1) : 32));
	}
	return acl;
}

void http_init(void)
{
	// Don't start web server if port is not set
	if(strlen(config.webserver.port.v.s) == 0)
	{
		log_warn("Not starting web server as webserver.port is empty. API will not be available!");
		return;
	}

	// Get maximum number of threads for webserver
	char num_threads[16] = { 0 };
	unsigned int threads = config.webserver.threads.v.ui;
	if(threads == 0)
	{
		// For compatibility with older versions, set the number of
		// threads to the default value (50) if it was 0. Before Pi-hole
		// FTL v6.0.4, the number of threads was computed in dependence
		// of the number of CPUs available. This is no longer the case.
		threads = 50;
	}

	snprintf(num_threads, sizeof(num_threads), "%u", threads);

	// Ensure null termination for safety
	num_threads[sizeof(num_threads) - 1] = '\0';

	/* Initialize the library */
	log_web(LOG_INFO, "Initializing HTTP server on ports \"%s\"", config.webserver.port.v.s);
	// No MG_FEATURES_TLS: civetweb is built without TLS (NO_SSL) and only serves
	// plain HTTP/1.1 on the loopback backend; the front terminator does TLS.
	unsigned int features = MG_FEATURES_FILES |
	                        MG_FEATURES_IPV6 |
	                        MG_FEATURES_CACHE;

	if(mg_init_library(features) == 0)
	{
		log_err("Initializing HTTP library failed!");
		return;
	}

	if(!build_webpaths())
	{
		log_err("Failed to build web paths, web interface will not be available!");
		return;
	}

	// Construct additional headers
	char *webheaders = strdup("");
	if (webheaders == NULL) {
		log_err("Failed to allocate memory for webheaders!");
		return;
	}
	cJSON *header;
	cJSON_ArrayForEach(header, config.webserver.headers.v.json)
	{
		if(!cJSON_IsString(header))
		{
			log_err("Invalid header in webserver.headers!");
			continue;
		}

		// Get header value
		const char *h = cJSON_GetStringValue(header);

		// Allocate memory for the new header
		char *new_webheaders = realloc(webheaders, strlen(webheaders) + strlen(h) + 3);
		if (new_webheaders == NULL) {
			log_err("Failed to (re)allocate memory for webheaders!");
			free(webheaders);
			return;
		}
		webheaders = new_webheaders;
		strcat(webheaders, h);
		strcat(webheaders, "\r\n");
	}

	// TLS is terminated by the in-process front terminator, not CivetWeb: when the
	// port list has a secure port, hand CivetWeb a plaintext loopback backend instead.
	const char *listening_ports = config.webserver.port.v.s;
#ifdef HAVE_TLS
	const bool tls_used = config.webserver.port.v.s != NULL &&
	                      has_tls_entry(config.webserver.port.v.s);
	char backend_ports[256];
	terminator_port = 0;
	backend_port = 0;
	terminator_addr[0] = '\0';
	tls_primary = 0;
	terminator_bound = false;
	n_tls_listeners = 0;
	n_plain_ports = 0;
	if(tls_used)
	{
		n_tls_listeners = split_terminator_ports(config.webserver.port.v.s,
		                                         backend_ports, sizeof(backend_ports),
		                                         tls_listeners, tls_listener_addrs,
		                                         TERMINATOR_MAX_LISTENERS);
		if(n_tls_listeners > 0)
		{
			terminator_port = tls_listeners[0].port;
			strncpy(terminator_addr, tls_listeners[0].addr, sizeof(terminator_addr) - 1);
			terminator_addr[sizeof(terminator_addr) - 1] = '\0';
		}
		// CivetWeb never sees a secure entry, not even when none of them is
		// usable. Redirect entries then answer 503, there is no TLS port
		listening_ports = backend_ports;
		if(terminator_port == 0)
			log_err("Could not extract a TLS port from '%s'; the web server will not offer TLS",
			        config.webserver.port.v.s);
	}
#endif

	// Prepare options for HTTP server (NULL-terminated list)
	const char *static_options[] = {
		"document_root", config.webserver.paths.webroot.v.s,
		"error_pages", error_pages,
		"listening_ports", listening_ports,
		"decode_url", "yes",
		"enable_directory_listing", "no",
		"num_threads", num_threads,
		"authentication_domain", config.webserver.domain.v.s,
		"additional_header", webheaders,
		"index_files", "index.html,index.htm,index.lp",
		"enable_keep_alive", "yes",
		"keep_alive_timeout_ms", "5000",
		// Disable Nagle: without it a small TLS response is split across segments
		// and stalls ~40 ms on the client's delayed ACK, which dominates DoH
		// (and UI/API) latency. Responses are normally sent in full, so Nagle
		// buys nothing here.
		"tcp_nodelay", "1",
		// Pi-hole's web interface is built from Lua *pages* (".lp"), which are
		// the only files the embedded web server may evaluate. CivetWeb would
		// otherwise also run standalone ".lua" scripts and expand server-side
		// includes in ".shtml" files, both through patterns that default to
		// being enabled. Pin all three: an empty pattern matches nothing (see
		// match_prefix_strlen(), whose callers all test for a match > 0) and
		// therefore never selects a handler.
		"lua_server_page_pattern", "**.lp$",
		"lua_script_pattern", "",
		"ssi_pattern", "",
		NULL, NULL, // Optional slots for TLS configuration
		NULL, NULL, // Optional slots for access control list (ACL)
		NULL, NULL  // Termination of the array
	};
	const size_t opt_size = (ArraySize(static_options) / 2) + cJSON_GetArraySize(config.webserver.advancedOpts.v.json) + 2; // +2: proxy_protocol_secret, proxy_protocol_trusted_peers
	// We allocate two additional slots for ACL and TLS configuration
	// which are added later if configured
	// The last NULL is for the NULL-termination of the array
	char **conf_opts = calloc(opt_size * 2 + 1, sizeof(char*));
	if (conf_opts == NULL) {
		log_err("Failed to allocate memory (%zu slots) for advanced webserver options!", opt_size * 2 + 1);
		free(webheaders);
		return;
	}
	size_t idx = 0;
	while(idx < (ArraySize(static_options) / 2 - 3)) // -3 for the 6 NULL slots above
	{
		conf_opts[idx * 2] = strdup(static_options[idx * 2]);
		conf_opts[idx * 2 + 1] = strdup(static_options[idx * 2 + 1]);
		idx++;
	}

#ifdef HAVE_TLS
	// Ensure the TLS certificate exists and matches the configured domain. The
	// terminator (not CivetWeb) uses it; no ssl_certificate option is passed.
	char *cert = tls_used ? tls_cert_path() : NULL;
	if(cert != NULL)
	{
		// Try to generate certificate if not present
		if(!file_readable(cert))
		{
			if(generate_certificate(cert, false, config.webserver.domain.v.s, config.webserver.tls.validity.v.ui))
			{
				log_web(LOG_INFO, "Created SSL/TLS certificate for %s at %s",
				         config.webserver.domain.v.s, cert);
			}
			else
			{
				log_err("Generation of SSL/TLS certificate %s failed!", cert);
			}
		}

		// Check if the certificate is readable (we may have just created it)
		if(file_readable(cert))
		{
			if(read_certificate(cert, config.webserver.domain.v.s, false) != CERT_DOMAIN_MATCH)
			{
				log_certificate_domain_mismatch(cert, config.webserver.domain.v.s);
			}
		}
		else
		{
			log_err("Webserver SSL/TLS certificate %s not found or not readable!", cert);
		}
		free(cert);
	}

	// When the front terminator is active it reaches this loopback backend behind
	// a PROXY v2 header; hand the backend the shared secret (the per-boot token,
	// hex-encoded) so it authenticates the header and adopts the real client
	// address. Generated here so it exists before mg_start2(); terminator_start()
	// reuses the same token.
	if(terminator_port > 0)
	{
		char secret_hex[33]; // 2 * 16-byte token + NUL
		if(terminator_proxy_token_hex(secret_hex, sizeof(secret_hex)))
		{
			conf_opts[idx * 2] = strdup("proxy_protocol_secret");
			conf_opts[idx * 2 + 1] = strdup(secret_hex);
			idx++;
		}
		else
			log_err("Terminator: could not derive proxy_protocol_secret; requests will log the loopback address");
	}
#endif

	// An external reverse proxy is believed by its address instead. Such a
	// deployment may have no local TLS port at all, so this does not depend on
	// the terminator
	char *trusted_peers = trusted_proxies_acl();
	const bool trusted_proxies_set = trusted_peers != NULL;
	if(trusted_proxies_set)
	{
		conf_opts[idx * 2] = strdup("proxy_protocol_trusted_peers");
		conf_opts[idx * 2 + 1] = trusted_peers;
		idx++;
	}

	// Add access control list if configured (last two options)
	if(web_acl != NULL)
		free(web_acl);
	web_acl = NULL;
	acl_per_request = false;
	acl_configured = strlen(config.webserver.acl.v.s) > 0;
	if(acl_configured)
	{
		// Private copy for the terminator and begin_request_handler(), which
		// must not read the config string while a config change replaces it
		web_acl = strdup(config.webserver.acl.v.s);
		conf_opts[idx * 2] = strdup("access_control_list");
		if(terminator_port > 0)
		{
			// The terminator reaches the backend from 127.0.0.1 and checks
			// the real client itself, so CivetWeb must admit 127.0.0.1;
			// begin_request_handler() then applies webserver.acl per request.
			// Without the private copy webserver_acl_allows() refuses everyone
			const size_t acl_len = strlen(config.webserver.acl.v.s) + sizeof(",+127.0.0.1");
			conf_opts[idx * 2 + 1] = calloc(acl_len, sizeof(char));
			if(conf_opts[idx * 2 + 1] != NULL)
				snprintf(conf_opts[idx * 2 + 1], acl_len, "%s,+127.0.0.1", config.webserver.acl.v.s);
			acl_per_request = true;
		}
		else
		{
			// Note: The string is duplicated by CivetWeb, so it doesn't matter if
			//       the original string is freed (config changes) after mg_start()
			//       returns below.
			conf_opts[idx * 2 + 1] = strdup(config.webserver.acl.v.s);
			// CivetWeb checks the reverse proxy, the client it announces has
			// to pass as well
			acl_per_request = trusted_proxies_set;
		}
		idx++;
	}

	cJSON *option = NULL;
	cJSON_ArrayForEach(option, config.webserver.advancedOpts.v.json)
	{
		if(!cJSON_IsString(option))
		{
			log_web(LOG_ERR, "Invalid option in webserver.advancedOpts!");
			continue;
		}

		// Get option value
		const char *opt = cJSON_GetStringValue(option);

		// Split option into key and value at the first '='
		const char *equal_sign = strchr(opt, '=');
		if(equal_sign == NULL)
		{
			log_web(LOG_ERR, "Invalid option in webserver.advancedOpts: %s (missing '=')", opt);
			continue;
		}

		// Allocate memory for key and value
		size_t key_len = (size_t)(equal_sign - opt);
		char *key = calloc(key_len + 1, sizeof(char));
		if (key == NULL) {
			log_err("Failed to allocate memory for advanced webserver option key!");
			continue;
		}
		strncpy(key, opt, key_len);
		key[key_len] = '\0';

		// Skip an option this build does not know rather than letting
		// mg_start() fail over it
		if(!webserver_option_known(key))
		{
			log_web(LOG_WARNING, "Ignoring unknown webserver.advancedOpts option \"%s\"", key);
			free(key);
			continue;
		}

		// CivetWeb still lists its TLS options, but the terminator owns TLS
		if(strncmp(key, "ssl_", 4) == 0)
		{
			log_web(LOG_WARNING, "Ignoring webserver.advancedOpts option \"%s\", see webserver.tls for the supported TLS settings", key);
			free(key);
			continue;
		}

		char *value = strdup(equal_sign + 1);
		if (value == NULL) {
			log_err("Failed to allocate memory for advanced webserver option value!");
			free(key);
			continue;
		}

		// Store key and value in options array (already allocated
		// above)
		conf_opts[idx * 2] = key;
		conf_opts[idx * 2 + 1] = value;
		idx++;
	}

	// Configure logging handlers
	struct mg_callbacks callbacks;
	memset(&callbacks, 0, sizeof(callbacks));
	callbacks.begin_request = begin_request_handler;
	callbacks.http_error = http_error_handler;
	callbacks.log_message = log_http_message;
	callbacks.log_access  = log_http_access;
	callbacks.init_lua    = init_lua;

	// Prepare error handler
	struct mg_error_data error = { 0 };
	char error_buffer[1024] = { 0 };
	error.text_buffer_size = sizeof(error_buffer);
	error.text = error_buffer;

	// Prepare initialization data
	struct mg_init_data init = { 0 };
	init.callbacks = &callbacks;
	init.user_data = NULL;
	init.configuration_options = (const char**)conf_opts;

	/* Start the server */
	if((ctx = mg_start2(&init, &error)) == NULL || !find_backend_port())
	{
		log_err("Start of webserver failed! Web interface will not be available!");
		print_webserver_opts(false, idx, (const char **)conf_opts);
		log_err("       Error: %s (error code %u.%u)", error.text, error.code, error.code_sub);
		log_err("       Hint: Check the webserver log at %s", config.files.log.webserver.v.s);
		return;
	}

	// Success: Print used options only if in debug mode
	if(config.debug.webserver.v.b)
		print_webserver_opts(true, idx, (const char **)conf_opts);

	// All configuration options have been copied by CivetWeb, so we
	// can free them here
	for(size_t i = 0; i < idx * 2; i++)
	{
		if(conf_opts[i] != NULL)
			free(conf_opts[i]);
	}
	free(conf_opts);
	free(webheaders);
	webheaders = NULL;

	// Register API handler, use "/api" even when a prefix is defined as the
	// prefix should be stripped away by the reverse proxy
	mg_set_request_handler(ctx, "/api", api_handler, NULL);

	// Inbound DoH (RFC 8484) is served natively by the front terminator on
	// /dns-query for HTTP/1.1, HTTP/2 and HTTP/3 (see terminator.c). The only
	// CivetWeb registration is a guard that refuses a plaintext /dns-query (426).
	if(config.dns.doh.v.b)
		mg_set_request_handler(ctx, "/dns-query", dns_query_guard, NULL);

	if(strcmp(prefix_webhome, "/") == 0)
	{
		log_web_debug(DEBUG_API, "Not redirecting root since webhome is '%s'",
			  prefix_webhome);
	} else {
		// Redirect requests to / to the webhome path.
		mg_set_request_handler(ctx, "/$", redirect_root_handler, NULL);
	}

	if(strcmp(config.webserver.paths.webhome.v.s, "/") == 0 &&
	   config.dns.blocking.mode.v.blocking_mode == MODE_IP)
	{
		log_web(LOG_WARNING, "Webhome is set to root (/) and IP blocking is enabled. This may result in the Pi-hole web interface to display in places where otherwise ads would show up");
	}

	// Register <webhome without trailing slash> -> [<prefix>]<webhome> redirect
	// handler. The matcher has no prefix as the reverse proxy strips it.
	if(strlen(config.webserver.paths.webhome.v.s) > 1 && config.webserver.paths.webhome.v.s[strlen(config.webserver.paths.webhome.v.s)-1] == '/')
	{
		// Replace trailing slash with end-of-string marker for matcher
		char *webhome_matcher = strdup(config.webserver.paths.webhome.v.s);
		webhome_matcher[strlen(webhome_matcher)-1] = '$';

		log_web_debug(DEBUG_API, "Redirecting %s --308--> %s",
		          webhome_matcher, prefix_webhome);
		mg_set_request_handler(ctx, webhome_matcher, redirect_admin_handler, NULL);
		// webhome_matcher is internally duplicated during
		// request configuration so it can be freed here
		free(webhome_matcher);
	}

	// Register **.lp -> ** redirect handler
	mg_set_request_handler(ctx, "**.lp$", redirect_lp_handler, NULL);

	// Register handler for the rest
	mg_set_request_handler(ctx, "**", request_handler, NULL);

	// Prepare prerequisites for Lua
	allocate_lua(login_uri, admin_api_uri, prefix_webhome);

	// Create CLI password (if enabled)
	create_cli_password();

#ifdef HAVE_TLS
	// Start the TLS terminator in front of the (now plaintext) CivetWeb backend
	// on the loopback port find_backend_port() read back.
	if(tls_used && terminator_port > 0)
	{
		if(backend_port <= 0)
			log_err("Could not determine the CivetWeb loopback backend port; TLS will not be available");
		else
		{
			cert = tls_cert_path();
			if(cert == NULL || !terminator_start(tls_listeners, n_tls_listeners, backend_port, cert))
			{
				bool mandatory = false;
				for(unsigned i = 0; i < n_tls_listeners; i++)
					mandatory |= !tls_listeners[i].optional;
				if(mandatory)
					log_err("Failed to start the TLS terminator on port %d", terminator_port);
				else
					log_info("None of the optional TLS ports could be bound, TLS is not available");
			}
			free(cert);
		}

		// Advertise the first TLS port that actually came up
		for(unsigned i = 0; i < n_tls_listeners; i++)
		{
			if(!tls_listeners[i].bound)
				continue;
			tls_primary = i;
			terminator_port = tls_listeners[i].port;
			strncpy(terminator_addr, tls_listeners[i].addr, sizeof(terminator_addr) - 1);
			terminator_addr[sizeof(terminator_addr) - 1] = '\0';
			terminator_bound = true;
			break;
		}
	}
#endif

	// Only now does the port table reflect what the terminator really serves
	get_server_ports();
}

static char *append_to_path(char *path, const char *append)
{
	const size_t path_len = strlen(path);
	const size_t append_len = strlen(append);
	const size_t total_len = path_len + append_len + 1;
	char *new_path = calloc(total_len, sizeof(char));
	if(new_path == NULL)
	{
		log_err("Failed to allocate memory for path!");
		return NULL;
	}
	strncpy(new_path, path, total_len);
	strncat(new_path, append, total_len);
	return new_path;
}

void FTL_rewrite_pattern(char *filename, unsigned long filename_buf_len)
{
	log_web_debug(DEBUG_API, "Rewriting filename: %s", filename);
	const bool trailing_slash = filename[strlen(filename) - 1] == '/';
	char *filename_lp = NULL;

	// Try index pages first
	if(trailing_slash)
		// If there is a trailing slash, append "index.lp"
		filename_lp = append_to_path(filename, "index.lp");
	else
		// If there is no trailing slash, append "/index.lp"
		filename_lp = append_to_path(filename, "/index.lp");

	// Check if the file exists. If so, rewrite the filename and return
	if(filename_lp != NULL && file_readable(filename_lp))
	{
		log_web_debug(DEBUG_API, "Rewriting index page: %s ==> %s", filename, filename_lp);
		strncpy(filename, filename_lp, filename_buf_len);
		free(filename_lp);
		return;
	}
	free(filename_lp);

	// If there is a trailing slash, we are done
	if(trailing_slash)
		return;

	// Try full path with ".lp" appended
	filename_lp = append_to_path(filename, ".lp");
	if(filename_lp == NULL)
	{
		// Failed to allocate memory for filename
		return;
	}

	// Check if the file exists. If so, rewrite the filename and return
	if(file_readable(filename_lp))
	{
		log_web_debug(DEBUG_API, "Rewriting Lua page: %s ==> %s", filename, filename_lp);
		strncpy(filename, filename_lp, filename_buf_len);
		free(filename_lp);
		return;
	}

	// Change last occurrence of "/" to "-" (if any), but only if it lies
	// beyond the webroot so the rewritten path stays inside of it
	char *last_slash = strrchr(filename_lp, '/');
	if(last_slash != NULL && (size_t)(last_slash - filename_lp) > strlen(config.webserver.paths.webroot.v.s))
	{
		*last_slash = '-';
		if(file_readable(filename_lp))
		{
			log_web_debug(DEBUG_API, "Rewriting Lua page (settings page): %s ==> %s", filename, filename_lp);
			strncpy(filename, filename_lp, filename_buf_len);
			free(filename_lp);
			return;
		}
	}
	free(filename_lp);
}

void http_terminate(void)
{
	// The server may have never been started
	if(!ctx)
		return;

#ifdef HAVE_TLS
	// Stop the TLS terminator before the backend it forwards to
	terminator_stop();
#endif

	/* Stop the server */
	// When none of the (all optional) ports could be bound, CivetWeb's master
	// thread ends at once and mg_stop() would wait for it forever. Such a
	// context serves nothing, so it is left behind instead
	struct mg_server_port mgports[MAXPORTS] = { 0 };
	if(mg_get_server_ports(ctx, MAXPORTS, mgports) > 0)
		mg_stop(ctx);
	else
		log_web(LOG_INFO, "Not stopping the web server, it has no listening port");

	/* Un-initialize the library */
	mg_exit_library();

	// Nothing reads the ACL copy once the terminator and CivetWeb are stopped
	if(web_acl != NULL)
		free(web_acl);
	web_acl = NULL;
	acl_configured = false;
	acl_per_request = false;

	// Remove CLI password
	remove_cli_password();

	// Free error_pages path
	if(error_pages != NULL)
		free(error_pages);

	// Free webhome_matcher path
	if(prefix_webhome != NULL)
		free(prefix_webhome);

	// Free api_uri path
	if(api_uri != NULL)
		free(api_uri);

	// Free admin_api_uri path
	if(admin_api_uri != NULL)
		free(admin_api_uri);

	// Free login_uri path
	if(login_uri != NULL)
		free(login_uri);
}

/**
 * @brief Prints all supported TLS cipher suites by OpenSSL.
 *
 * This function retrieves the list of TLS cipher suites enabled by default in
 * OpenSSL and prints their names, protocol versions, and key lengths to the
 * standard output.
 *
 * The output format for each cipher suite is:
 *   - <suite_name> (Protocol: <version>, Key length: <bitlen> bits)
 *
 * No parameters are required and no value is returned.
 */
void get_all_supported_ciphersuites(void)
{
#ifdef HAVE_TLS
	SSL_CTX *ssl_ctx = SSL_CTX_new(TLS_method());
	if(ssl_ctx == NULL)
	{
		printf("Unable to create SSL context\n");
		return;
	}

	STACK_OF(SSL_CIPHER) *ciphers = SSL_CTX_get_ciphers(ssl_ctx);
	printf("Supported TLS cipher suites:\n");
	for(int i = 0; i < sk_SSL_CIPHER_num(ciphers); i++)
	{
		// Get cipher suite details
		const SSL_CIPHER *cipher = sk_SSL_CIPHER_value(ciphers, i);
		int bitlen = 0;
		SSL_CIPHER_get_bits(cipher, &bitlen);
		printf("- %s (Protocol: %s, Key length: %d bits)\n",
		       SSL_CIPHER_get_name(cipher), SSL_CIPHER_get_version(cipher), bitlen);
	}

	SSL_CTX_free(ssl_ctx);
#endif /* HAVE_TLS */
}

#ifdef HAVE_TLS
// Whether FTL serves the certificate at cert (webserver.tls.cert): on the TLS
// ports of webserver.port, also while none of them could be bound, or for DoT
// and DoQ, which load it independently of the web server
static bool tls_cert_in_use(const char *cert)
{
	if(cert == NULL || cert[0] == '\0')
		return false;

	// http_init() creates a missing certificate for the TLS ports only, DoT
	// and DoQ use the file if it is there
	return terminator_port > 0 ||
	       ((config.dns.dot.v.b || config.dns.doq.v.b) && file_readable(cert));
}

static void cert_remember(struct stat *base, bool *known, const struct stat *st)
{
	*base = *st;
	*known = true;
}

void *webserver_thread(void *val)
{
	(void)val;
	// Set thread name
	prctl(PR_SET_NAME, thread_names[WEBSERVER], 0, 0, 0);

	// Initialize FTL HTTP server
	http_init();

	struct stat cert_base = { 0 };
	bool cert_base_known = false;
	char *cert_init = tls_cert_path();
	if(cert_init != NULL)
	{
		struct stat cert_st = { 0 };
		if(stat(cert_init, &cert_st) == 0)
			cert_remember(&cert_base, &cert_base_known, &cert_st);
		free(cert_init);
	}

	// Initial delay until we check the certificate for the first time
	thread_sleepms(WEBSERVER, 2000);

	// Count loop iterations (minutes) so the daily expiry check is not
	// disturbed by wall-clock jumps.
	unsigned int minutes_since_expiry_check = 24 * 60;
	while(!killed)
	{
		// Check if the certificate changed on disk (e.g. renewed by certbot).
		// DoT and DoQ watch the file themselves; the web terminator needs a
		// reload to pick up the new certificate.
		char *cert = tls_cert_path();
		struct stat cert_st = { 0 };
		const bool cert_exists = cert != NULL && stat(cert, &cert_st) == 0;
		bool replaced = false;
		bool stamp_changed = false;
		if(cert_exists && !cert_base_known)
			cert_remember(&cert_base, &cert_base_known, &cert_st);
		else if(cert_exists)
		{
			replaced = cert_st.st_dev != cert_base.st_dev || cert_st.st_ino != cert_base.st_ino;
			stamp_changed = cert_st.st_size != cert_base.st_size ||
			                cert_st.st_mtim.tv_sec != cert_base.st_mtim.tv_sec ||
			                cert_st.st_mtim.tv_nsec != cert_base.st_mtim.tv_nsec ||
			                cert_st.st_ctim.tv_sec != cert_base.st_ctim.tv_sec ||
			                cert_st.st_ctim.tv_nsec != cert_base.st_ctim.tv_nsec;
		}
		const bool cert_changed = cert_exists && cert_base_known && (replaced || stamp_changed);

		if(cert_changed && terminator_port > 0)
		{
			if(terminator_is_running())
			{
				log_web(LOG_INFO, "TLS certificate %s changed on disk, reloading TLS terminator",
				         cert);
				if(terminator_reload_cert(cert))
					log_web(LOG_INFO, "Reloaded TLS certificate");
				else
					log_err("Failed to reload TLS certificate %s, keeping the existing one",
					        cert);
			}
			// Remember the stamp even on failure so we retry only when the
			// file changes again.
			cert_remember(&cert_base, &cert_base_known, &cert_st);
		}

		// Expiry check is expensive/noisy (reads and parses the cert), so run
		// it on the daily schedule only. File change detection above runs every
		// minute.
		if(minutes_since_expiry_check >= 24 * 60)
		{
			minutes_since_expiry_check = 0;
			const enum cert_check status = !tls_cert_in_use(cert) ?
				CERT_NOT_IN_USE :
				cert_currently_valid(cert, 2);

			if(status == CERT_EXPIRES_SOON &&
			   config.webserver.tls.validity.v.ui > 0)
			{
				if(is_pihole_certificate(cert))
				{
					log_web(LOG_INFO, "TLS certificate at %s is about to expire soon, generating new one",
					         cert);
					char *domain = copy_config_string(&config.webserver.domain);
					const bool renewed = domain != NULL &&
					                     generate_certificate(cert, false, domain,
					                                          config.webserver.tls.validity.v.ui);
					free(domain);
					if(renewed)
					{
						// Only the terminator needs a reload to serve the new
						// certificate, DoT and DoQ reload the file on their own
						if(terminator_port > 0 && terminator_is_running())
						{
							log_web(LOG_INFO, "Reloading TLS certificate");
							if(!terminator_reload_cert(cert))
								log_err("Failed to reload renewed TLS certificate %s, keeping the existing one",
								        cert);
						}

						log_web(LOG_INFO, "Done. The new certificate is valid for %u days",
						         config.webserver.tls.validity.v.ui);

						// Remember the generated file so change detection does
						// not reload it again on the next iteration.
						struct stat cert_st_after = { 0 };
						if(stat(cert, &cert_st_after) == 0)
							cert_remember(&cert_base, &cert_base_known, &cert_st_after);
					}
					else
					{
						// Certificate generation failed. Thanks to the atomic
						// write in write_to_file() the existing certificate file
						// is untouched, so keep serving with it instead of
						// restarting into a broken/missing certificate.
						log_err("Failed to renew TLS certificate at %s, keeping the existing one",
						        cert);
					}
				}
				else
				{
					log_err("TLS certificate at %s is about to expire soon, but it is not a Pi-hole certificate. Please renew it manually!",
					        cert);
				}
			}
		}

		if(cert != NULL)
			free(cert);

		// Sleep one minute before checking again so externally renewed
		// certificates are picked up promptly. The short interval also
		// avoids the thread being permanently marked as idle (#2818).
		thread_sleepms(WEBSERVER, 60000);
		minutes_since_expiry_check++;
	}

	log_web(LOG_INFO, "Terminating webserver thread");
	return NULL;
}
#endif /* HAVE_TLS */
