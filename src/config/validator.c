/* Pi-hole: A black hole for Internet advertisements
*  (c) 2023 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  Config validation routines
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */

#include "validator.h"
#include <errno.h>
#include <limits.h>
// CLUSTER_SECRET_FILE
#include "config/password.h"
// CLUSTER_MAX_PEERS, CLUSTER_URLLEN
#include "cluster/cluster.h"
#include "log.h"
// valid_domain()
#include "tools/gravity-parseList.h"
// regex
#include "regex_r.h"
// parse_upstream_uri()
#include "dotdoh/upstream_uri.h"
// webserver_acl_valid()
#include "webserver/webserver.h"
// PATH_MAX
#include <limits.h>
// valid_sha256_hex()
#include "config/password.h"

// Stub validator for config types that need to dedicated validation as they can
// be tested by their type only (e.g., integers, strings, booleans, enums, etc.)
bool __attribute__((const)) validate_stub(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN])
{
	return true;
}

// Returns true when a JSON string array exceeds the hard size limit enforced by
// the vendored tomlc17 parser (ARRAY_MAX). Such arrays can be built in memory
// but cannot be parsed back from pihole.toml, so they must be rejected before
// they are applied.
bool config_array_too_large(const struct conf_item *item, char err[VALIDATOR_ERRBUF_LEN])
{
	if(item->t != CONF_JSON_STRING_ARRAY || item->v.json == NULL)
		return false;

	if(cJSON_GetArraySize(item->v.json) <= CONF_ARRAY_MAX)
		return false;

	snprintf(err, VALIDATOR_ERRBUF_LEN, "%s: array too large", item->k);
	return true;
}

static void set_error(char err[VALIDATOR_ERRBUF_LEN], const char *key, const int i,
                      const char *reason, const char *value, const char *detail)
{
	char *escaped = escape_control_chars(value);

	if(i >= 0)
		snprintf(err, VALIDATOR_ERRBUF_LEN, "%s[%d]: %s (\"%s\")%s%s", key, i,
		         reason, escaped != NULL ? escaped : "(unable to display)",
		         detail != NULL ? ": " : "", detail != NULL ? detail : "");
	else
		snprintf(err, VALIDATOR_ERRBUF_LEN, "%s: %s (\"%s\")%s%s", key, reason,
		         escaped != NULL ? escaped : "(unable to display)",
		         detail != NULL ? ": " : "", detail != NULL ? detail : "");

	free(escaped);
}

// Validate the dns.hosts array
// Each entry needs to be a string in form "IP HOSTNAME"
bool validate_dns_hosts(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN])
{
	if(!cJSON_IsArray(val->json))
	{
		snprintf(err, VALIDATOR_ERRBUF_LEN, "%s: not an array", key);
		return false;
	}

	// Walk the linked list directly: cJSON_GetArrayItem() is O(index) and
	// cJSON_GetArraySize() in the loop condition re-walks the whole list
	// every iteration, which made this loop O(n^2). item->next is O(1).
	int i = 0;
	for(cJSON *item = val->json != NULL ? val->json->child : NULL; item != NULL; item = item->next, i++)
	{

		// Check if it's a string
		if(!cJSON_IsString(item))
		{
			snprintf(err, VALIDATOR_ERRBUF_LEN, "%s[%d]: not a string",
			         key, i);
			return false;
		}

		// Check if the string contains newline characters
		// Unlike the tokenizer below (which stops at the first '#'
		// comment), this scans the entire entry so an embedded newline
		// cannot be smuggled into the generated hosts file
		const unsigned int len = strlen(item->valuestring);
		for(unsigned int k = 0; k < len; k++)
		{
			if(item->valuestring[k] == '\n' || item->valuestring[k] == '\r')
			{
				snprintf(err, VALIDATOR_ERRBUF_LEN, "%s[%d]: contains newline characters",
				         key, i);
				return false;
			}
		}

		// Check if it's in the form "IP[ \t]HOSTNAME"
		char *str = strdup(item->valuestring);
		char *tmp = str;

		// Strip leading spaces/tabs
		while(isspace((unsigned char)*tmp))
			tmp++;

		char *ip = strsep(&tmp, " \t");

		// Skip any extra whitespace/tabs after the IP
		while(tmp && isspace((unsigned char)*tmp))
			tmp++;

		if(!ip || !*ip)
		{
			set_error(err, key, i, "found no first element", item->valuestring, NULL);
			free(str);
			return false;
		}

		// Check if IP is valid
		struct in_addr addr;
		struct in6_addr addr6;
		if(inet_pton(AF_INET, ip, &addr) != 1 && inet_pton(AF_INET6, ip, &addr6) != 1)
		{
			set_error(err, key, i, "neither a valid IPv4 nor IPv6 address", ip, NULL);
			free(str);
			return false;
		}

		// Check if all hostnames are valid
		// The HOSTS format allows any number of space-separated
		// hostnames to come after the IP address
		unsigned int hosts = 0;
		char *host = NULL;
		while((host = strsep(&tmp, " \t")) != NULL)
		{
			// Skip extra whitespace/tabs
			while(isspace((unsigned char)*host))
				host++;

			// Skip this entry if it's empty after trimming
			// the whitespaces/tabs (due to multiple consecutive spaces)
			if(strlen(host) == 0)
				continue;

			// If this hostname is actually the start of a comment
			// (first letter is '#'), skip parsing the rest of the
			// entire line
			if(host[0] == '#')
				break;

			if(!valid_domain(host, strlen(host), false))
			{
				set_error(err, key, i, "invalid hostname", host, NULL);
				free(str);
				return false;
			}
			hosts++;
		}

		// Check if there is at least one hostname in this record
		if(hosts < 1)
		{
			set_error(err, key, i, "entry does not have at least one hostname", item->valuestring, NULL);
			free(str);
			return false;
		}

		free(str);
	}

	return true;
}

// dnsmasq ends a line at a # that starts it or follows whitespace
static void cut_comment(char *s)
{
	for(char *c = s; *c != '\0'; c++)
	{
		if(*c == '#' && (c == s || isspace((unsigned char)c[-1])))
		{
			*c = '\0';
			return;
		}
	}
}

// Reduce a dns.cnameRecords entry in place to what dnsmasq needs to see: no
// comment and no whitespace around the commas. dnsmasq turns whitespace in front
// of a comma into an additional CNAME for the root name.
void normalize_cname(char *s)
{
	cut_comment(s);

	size_t w = 0;
	for(char *p = s; ; )
	{
		char *comma = strchr(p, ',');
		size_t len = comma != NULL ? (size_t)(comma - p) : strlen(p);
		while(len > 0 && isspace((unsigned char)*p))
		{
			p++;
			len--;
		}
		while(len > 0 && isspace((unsigned char)p[len - 1]))
			len--;

		if(w > 0)
			s[w++] = ',';
		memmove(s + w, p, len);
		w += len;

		if(comma == NULL)
			break;
		p = comma + 1;
	}
	s[w] = '\0';
}

// Validate the dns.cnames array
// Each entry needs to be a string in form "<cname>,[<cname>,]<target>[,<TTL>]"
// Newline characters are not allowed in any of the entries
bool validate_dns_cnames(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN])
{
	if(!cJSON_IsArray(val->json))
	{
		snprintf(err, VALIDATOR_ERRBUF_LEN, "%s: not an array", key);
		return false;
	}

	// Walk the linked list directly: cJSON_GetArrayItem() is O(index) and
	// cJSON_GetArraySize() in the loop condition re-walks the whole list
	// every iteration, which made this loop O(n^2). item->next is O(1).
	int i = 0;
	for(cJSON *item = val->json != NULL ? val->json->child : NULL; item != NULL; item = item->next, i++)
	{

		// Check if it's a string
		if(!cJSON_IsString(item))
		{
			snprintf(err, VALIDATOR_ERRBUF_LEN, "%s[%d]: not a string", key, i);
			return false;
		}

		// Check if it's in the form "<cname>,[<cnameX>,]<target>[,<TTL>]"
		// <cnameX> is optional and may be repeated
		char *str = strdup(item->valuestring);
		if(str == NULL)
		{
			snprintf(err, VALIDATOR_ERRBUF_LEN, "%s[%d]: out of memory", key, i);
			return false;
		}
		cut_comment(str);
		char *tmp = str, *s = NULL;
		unsigned int j = 0;

		while((s = strsep(&tmp, ",")) != NULL)
		{
			// Check if it's a valid cname
			if(strlen(s) == 0)
			{
				// Contains an empty string
				snprintf(err, VALIDATOR_ERRBUF_LEN, "%s[%d]: contains an empty string at position %u", key, i, j);
				free(str);
				return false;
			}

			j++;
		}
		free(str);

		// Check if there are at least one cname and a target
		if(j < 2)
		{
			snprintf(err, VALIDATOR_ERRBUF_LEN, "%s[%d]: not a valid CNAME definition (too few elements)", key, i);
			return false;
		}

		// Check if the string contains newline characters
		const unsigned int len = strlen(item->valuestring);
		for(unsigned int k = 0; k < len; k++)
		{
			if(item->valuestring[k] == '\n' || item->valuestring[k] == '\r')
			{
				snprintf(err, VALIDATOR_ERRBUF_LEN, "%s[%d]: contains newline characters",
				         key, i);
				return false;
			}
		}

		// Every alias and the target have to be valid domains. As in dnsmasq,
		// spaces around the commas are ignored, and the last of at least
		// three elements is the TTL if it is a number
		str = strdup(item->valuestring);
		if(str == NULL)
		{
			snprintf(err, VALIDATOR_ERRBUF_LEN, "%s[%d]: out of memory", key, i);
			return false;
		}
		cut_comment(str);
		tmp = str;
		for(unsigned int k = 0; (s = strsep(&tmp, ",")) != NULL; k++)
		{
			while(isspace((unsigned char)*s))
				s++;
			size_t slen = strlen(s);
			while(slen > 0 && isspace((unsigned char)s[slen - 1]))
				s[--slen] = '\0';

			if(k == j - 1 && j > 2 && slen > 0 && strspn(s, "0123456789") == slen)
			{
				// The TTL has to fit into an int
				errno = 0;
				const unsigned long ttl = strtoul(s, NULL, 10);
				if(errno != 0 || ttl > INT_MAX)
				{
					set_error(err, key, i, "invalid TTL", s, NULL);
					free(str);
					return false;
				}
				break;
			}

			if(!valid_domain(s, slen, false))
			{
				set_error(err, key, i, "invalid domain", s, NULL);
				free(str);
				return false;
			}
		}
		free(str);
	}

	return true;
}

// Validate dns.domain string
// Accepts an empty string or a valid domain
bool validate_dns_domain(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN])
{
	// Check if domain is valid
	if(strlen(val->s)!=0 && !valid_domain(val->s, strlen(val->s), false))
	{
		set_error(err, key, -1, "not a valid domain", val->s, NULL);
		return false;
	}

	return true;
}

// Validate IPs in CIDR notation
bool validate_cidr(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN])
{
	// Check if it's a valid CIDR
	char *str = strdup(val->s);
	char *tmp = str;
	char *ip = strsep(&tmp, "/");
	char *cidr = strsep(&tmp, "/");
	char *tail = strsep(&tmp, "/");

	// Check if there is an IP and no tail
	if(!ip || !*ip || tail)
	{
		set_error(err, key, -1, "not a valid IP in CIDR notation", val->s, NULL);
		free(str);
		return false;
	}

	// Check if IP is valid
	struct in_addr addr;
	struct in6_addr addr6;
	int ip4 = 0, ip6 = 0;
	if(((ip4 = inet_pton(AF_INET, ip, &addr)) != 1) && ((ip6 = inet_pton(AF_INET6, ip, &addr6)) != 1))
	{
		set_error(err, key, -1, "not a valid IPv4 nor IPv6 address", ip, NULL);
		free(str);
		return false;
	}

	// Check if CIDR is valid
	if(cidr)
	{
		if(strlen(cidr) == 0)
		{
			snprintf(err, VALIDATOR_ERRBUF_LEN, "%s: empty CIDR value", key);
			free(str);
			return false;
		}
		// Digits only, anything else is rejected by the range checks below
		const size_t cidr_len = strlen(cidr);
		const int cidr_int = (cidr_len <= 3 && strspn(cidr, "0123456789") == cidr_len) ? atoi(cidr) : -1;
		if(ip4 && (cidr_int < 0 || cidr_int > 32))
		{
			set_error(err, key, -1, "not a valid IPv4 CIDR", cidr, NULL);
			free(str);
			return false;
		}
		else if(ip6 && (cidr_int < 0 || cidr_int > 128))
		{
			set_error(err, key, -1, "not a valid IPv6 CIDR", cidr, NULL);
			free(str);
			return false;
		}
	}

	free(str);
	return true;
}

bool validate_cidr_array(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN])
{
	if(!cJSON_IsArray(val->json))
	{
		snprintf(err, VALIDATOR_ERRBUF_LEN, "%s: not an array", key);
		return false;
	}

	int i = 0;
	for(cJSON *item = val->json->child; item != NULL; item = item->next, i++)
	{
		char ikey[128];
		snprintf(ikey, sizeof(ikey), "%s[%d]", key, i);
		if(!cJSON_IsString(item) || item->valuestring == NULL)
		{
			snprintf(err, VALIDATOR_ERRBUF_LEN, "%s: not a string", ikey);
			return false;
		}
		union conf_value v = { .s = item->valuestring };
		if(!validate_cidr(&v, ikey, err))
			return false;
	}

	return true;
}

// Validate a netmask
// The one-bits have to be contiguous and leading, anything else describes no
// subnet and has neither a network nor a broadcast address. 0.0.0.0 is allowed
// and means the netmask is determined from the interface
bool validate_netmask(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN])
{
	const uint32_t hostmask = ~ntohl(val->in_addr.s_addr);
	if((hostmask & (hostmask + 1)) != 0)
	{
		char addr[INET_ADDRSTRLEN] = { 0 };
		inet_ntop(AF_INET, &val->in_addr, addr, sizeof(addr));
		snprintf(err, VALIDATOR_ERRBUF_LEN, "%s: not a valid netmask (\"%s\"), the one-bits are not contiguous", key, addr);
		return false;
	}

	return true;
}

// Validate domain
bool validate_domain(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN])
{
	// Check if domain is valid
	if(!valid_domain(val->s, strlen(val->s), false))
	{
		set_error(err, key, -1, "not a valid domain", val->s, NULL);
		return false;
	}

	return true;
}

// Validate file path (empty rejected)
bool validate_filepath(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN])
{
	// An empty path does not name a file. SQLite would even open it as a
	// private temporary database and lose everything written to it
	if(strlen(val->s) == 0)
	{
		snprintf(err, VALIDATOR_ERRBUF_LEN, "%s: must not be empty", key);
		return false;
	}

	// Accept every printable ASCII character. The range is not widened beyond
	// it because these paths are handed out as JSON, which has to be UTF-8, and
	// are written into the generated dnsmasq config, where a control character
	// would start a second directive. The comparison is explicit rather than
	// isprint(), which follows the locale FTL picks up from the environment
	for(unsigned int i = 0; i < strlen(val->s); i++)
	{
		const unsigned char c = val->s[i];
		if(c < 0x20 || c > 0x7E)
		{
			// The byte is reported as hex rather than echoed, which
			// would break the very line reporting it
			snprintf(err, VALIDATOR_ERRBUF_LEN, "%s: not a valid file path (invalid character 0x%02x at position %u)", key, c, i);
			return false;
		}
	}

	return true;
}

// A URL path the webserver matches requests against. Some checks see the raw
// and some the percent-decoded request URI, so allow only characters that read
// the same in both
static bool validate_urlpath(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN])
{
	for(unsigned int i = 0; i < strlen(val->s); i++)
	{
		const unsigned char c = val->s[i];
		if(!(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9') &&
		   c != '/' && c != '.' && c != '-' && c != '_' && c != ' ')
		{
			snprintf(err, VALIDATOR_ERRBUF_LEN, "%s: not a valid URL path (invalid character 0x%02x at position %u)", key, c, i);
			return false;
		}
	}

	return true;
}

// Validate a URL path that needs to have both a slash at the beginning and at
// the end
bool validate_urlpath_two_slash(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN])
{
	// Check if the path starts and ends with a slash
	if(strlen(val->s) < 1 || val->s[0] != '/' || val->s[strlen(val->s) - 1] != '/')
	{
		set_error(err, key, -1, "file path does not start and end with a slash", val->s, NULL);
		return false;
	}

	// Check if the path contains only valid characters
	return validate_urlpath(val, key, err);
}

// Validate URL path (empty allowed)
bool validate_urlpath_empty(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN])
{
	if(strlen(val->s) == 0)
		return true;

	return validate_urlpath(val, key, err);
}

// Validate file path (empty allowed)
bool validate_filepath_empty(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN])
{
	// Empty paths are allowed, e.g., to disable a feature like PCAP
	if(strlen(val->s) == 0)
		return true;

	// else:
	return validate_filepath(val, key, err);
}

// Never accept a raw bearer token in the hash setting.
bool validate_mcp_hash(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN])
{
	if(val->s && (!*val->s || (strlen(val->s) == 64 && strspn(val->s, "0123456789abcdef") == 64)))
		return true;
	snprintf(err, VALIDATOR_ERRBUF_LEN, "%s requires an empty string or 64 lowercase hexadecimal digits", key);
	return false;
}

// Validate the TOTP secret: empty (2FA off) or a base32 string of at most 32
// characters (the 20 byte secret), which is what verifyTOTP() can decode
bool validate_totp_secret(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN])
{
	if(val->s == NULL)
	{
		snprintf(err, VALIDATOR_ERRBUF_LEN, "%s: null string", key);
		return false;
	}

	const size_t len = strlen(val->s);
	if(len > 32)
	{
		snprintf(err, VALIDATOR_ERRBUF_LEN, "%s: longer than 32 characters", key);
		return false;
	}

	for(size_t i = 0; i < len; i++)
	{
		if(strchr("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", toupper((unsigned char)val->s[i])) == NULL)
		{
			snprintf(err, VALIDATOR_ERRBUF_LEN, "%s: not a base32 string", key);
			return false;
		}
	}

	return true;
}

// Whether two absolute paths are the same or one contains the other. Comparing
// at component boundaries keeps a sibling sharing a prefix ("/etc-backup")
// apart from a real parent ("/etc").
static bool paths_overlap(const char *a, const size_t alen, const char *b)
{
	const size_t blen = strlen(b);
	const size_t shorter = alen < blen ? alen : blen;

	if(strncmp(a, b, shorter) != 0)
		return false;

	return alen == blen ||
	       (alen > blen && a[blen] == '/') ||
	       (blen > alen && b[alen] == '/');
}

// Rewrite an absolute path into the one spelling of it we compare against:
// repeated slashes collapsed, "." segments dropped and ".." resolved, clamping
// at the root. Without this the comparisons below are defeated by writing the
// same directory differently - "/." and "//etc/pihole" name the root and the
// configuration directory just as well as "/" and "/etc/pihole" do.
//
// Resolution is lexical, so a symbolic link still points where it points: a
// directory has to be configurable before it exists. Where it does exist,
// resolve_path() below follows the links as well.
//
// Returns the length written, or 0 if the path is not absolute or does not fit,
// which callers treat as "reject" rather than "skip the check".
#define NORMALIZED_PATH_LEN 4096
static size_t normalize_path(const char *path, char *out, const size_t outlen)
{
	if(path == NULL || path[0] != '/' || outlen < 2)
		return 0;

	size_t o = 0;
	out[o++] = '/';

	for(const char *p = path; *p != '\0';)
	{
		// Skip over the separator(s) before this segment
		while(*p == '/')
			p++;
		if(*p == '\0')
			break;

		const char *seg = p;
		while(*p != '\0' && *p != '/')
			p++;
		const size_t seglen = (size_t)(p - seg);

		// "." is the directory we are already in
		if(seglen == 1 && seg[0] == '.')
			continue;

		// ".." drops the segment before it, and does nothing at the root
		if(seglen == 2 && seg[0] == '.' && seg[1] == '.')
		{
			while(o > 1 && out[o - 1] != '/')
				o--;
			if(o > 1)
				o--;
			continue;
		}

		// Separator, unless we are still at the leading slash
		if(o > 1)
		{
			if(o + 1 >= outlen)
				return 0;
			out[o++] = '/';
		}

		if(o + seglen >= outlen)
			return 0;
		memcpy(out + o, seg, seglen);
		o += seglen;
	}

	out[o] = '\0';

	return o;
}

// Follow the symbolic links of a path and return the target in the same
// normalized spelling, so a comparison can be repeated on what the name
// actually leads to. Not every link needs access to the host to plant it: the
// kernel provides /proc/self/root, which leads to "/" for any process.
//
// Components that do not exist yet are appended to where the existing part
// leads, as that is where a file created later ends up.
//
// Returns 0 if the path is not absolute or the target does not fit.
static size_t resolve_path(const char *path, char *out, const size_t outlen)
{
	char head[PATH_MAX], resolved[PATH_MAX];
	const size_t len = strlen(path);
	if(path[0] != '/' || len >= sizeof(head))
		return 0;
	memcpy(head, path, len + 1);

	// Cut components off the end until the rest resolves, "/" always does
	size_t keep = len;
	while(realpath(head, resolved) == NULL)
	{
		if(keep <= 1)
			return 0;
		const char *slash = strrchr(head, '/');
		keep = slash > head ? (size_t)(slash - head) : 1;
		head[keep] = '\0';
	}

	// normalize_path() collapses the extra slash
	if((size_t)snprintf(head, sizeof(head), "%s/%s", resolved, path + keep) >= sizeof(head))
		return 0;

	return normalize_path(head, out, outlen);
}

// Whether the document root stays clear of "/" and of Pi-hole's configuration
// directory, both as written and where its links lead. On success, norm and
// real hold the two spellings (rlen is 0 if the path cannot be resolved) for
// the caller's further checks.
static bool webroot_confined(const char *key, const char *webroot,
                             char norm[NORMALIZED_PATH_LEN], size_t *nlen,
                             char real[NORMALIZED_PATH_LEN], size_t *rlen,
                             char err[VALIDATOR_ERRBUF_LEN])
{
	*nlen = normalize_path(webroot, norm, NORMALIZED_PATH_LEN);
	if(*nlen == 0 || *nlen == 1 || paths_overlap(norm, *nlen, CONFIG_DIR))
	{
		snprintf(err, VALIDATOR_ERRBUF_LEN,
		         "%s: must not be \"/\" or overlap Pi-hole's configuration directory (\"%s\")",
		         key, CONFIG_DIR);
		return false;
	}

	// The configuration directory may be reached through a link as well
	char confdir[NORMALIZED_PATH_LEN];
	if(resolve_path(CONFIG_DIR, confdir, sizeof(confdir)) == 0)
		strcpy(confdir, CONFIG_DIR);

	*rlen = resolve_path(webroot, real, NORMALIZED_PATH_LEN);
	if(*rlen == 1 || (*rlen > 0 && paths_overlap(real, *rlen, confdir)))
	{
		snprintf(err, VALIDATOR_ERRBUF_LEN,
		         "%s: \"%s\" resolves to \"%s\", which must not be \"/\" or overlap Pi-hole's configuration directory (\"%s\")",
		         key, webroot, real, CONFIG_DIR);
		return false;
	}

	return true;
}

// The files Pi-hole writes and therefore must keep out of the document root.
// Their content follows from what clients send - logged requests, resolved
// names, imported settings - so serving them hands that straight back out, and a
// name matching the Lua server-page pattern makes the web server evaluate them
// rather than serve them. The TLS certificate is generated with its private key
// in the same file.
#define WRITTEN_FILES(conf) { \
	&(conf).files.log.ftl, &(conf).files.log.dnsmasq, &(conf).files.log.webserver, \
	&(conf).files.database, &(conf).files.gravity, \
	&(conf).files.gravity_tmp, &(conf).files.pcap, &(conf).webserver.tls.cert }

// Check the path relationships of a complete configuration.
//
// The per-item validators can only compare a new value against the values
// currently in effect, which is not enough when several of them change together:
// a request moving the document root and a log file below it in one go passes
// both individual checks. Config also reaches FTL through the Teleporter, which
// parses a whole file at once and never ran the per-item validators at all. This
// runs over the resulting configuration instead and is the authoritative check -
// call it before putting a new configuration in place.
bool validate_config_paths(struct config *conf, char err[VALIDATOR_ERRBUF_LEN],
                           struct conf_item **offender)
{
	if(offender != NULL)
		*offender = &conf->webserver.paths.webroot;

	const char *webroot = conf->webserver.paths.webroot.v.s;
	if(webroot == NULL || webroot[0] != '/')
	{
		snprintf(err, VALIDATOR_ERRBUF_LEN, "%s: must be an absolute path",
		         conf->webserver.paths.webroot.k);
		return false;
	}

	char wnorm[NORMALIZED_PATH_LEN], wreal[NORMALIZED_PATH_LEN];
	size_t wlen, wrlen;
	if(!webroot_confined(conf->webserver.paths.webroot.k, webroot,
	                     wnorm, &wlen, wreal, &wrlen, err))
		return false;

	// Compare where the names lead once they exist, not only how they are
	// written: a document root linked to the log directory spans the log
	const char *weff = wrlen > 0 ? wreal : wnorm;

	struct conf_item *written[] = WRITTEN_FILES(*conf);
	for(size_t i = 0; i < ArraySize(written); i++)
	{
		const char *path = written[i]->v.s;
		if(path == NULL || path[0] == '\0')
			continue;

		// A relative path is resolved from the working directory and cannot
		// be compared with the document root
		if(path[0] != '/')
		{
			snprintf(err, VALIDATOR_ERRBUF_LEN, "%s (\"%s\") must be an absolute path",
			         written[i]->k, path);
			if(offender != NULL)
				*offender = written[i];
			return false;
		}

		char pnorm[NORMALIZED_PATH_LEN], preal[NORMALIZED_PATH_LEN];
		const size_t plen = normalize_path(path, pnorm, sizeof(pnorm));
		const size_t prlen = resolve_path(path, preal, sizeof(preal));
		if(plen == 0 || prlen == 0 ||
		   paths_overlap(wnorm, wlen, pnorm) ||
		   paths_overlap(weff, strlen(weff), preal))
		{
			snprintf(err, VALIDATOR_ERRBUF_LEN,
			         "%s (\"%s\") must not be inside %s (\"%s\")",
			         written[i]->k, path, conf->webserver.paths.webroot.k, webroot);
			if(offender != NULL)
				*offender = written[i];
			return false;
		}
	}

	return true;
}


// Validate the web server's document root.
//
// Every file below this directory can be requested over the network once
// webserver.serve_all is enabled, and files outside the web home are served
// without authentication. A document root spanning Pi-hole's own configuration
// would therefore hand out the API password hash, the TLS private key and the
// databases; "/" would hand out everything the pihole user can open.
//
// Whether it comes to span a file Pi-hole writes depends on a second item, so
// that half is checked in validate_config_paths() on the assembled config.
bool validate_webroot(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN])
{
	// Regular file-path validation first
	if(!validate_filepath(val, key, err))
		return false;

	if(val->s[0] != '/')
	{
		snprintf(err, VALIDATOR_ERRBUF_LEN, "%s: must be an absolute path (\"%s\")", key, val->s);
		return false;
	}

	char norm[NORMALIZED_PATH_LEN], real[NORMALIZED_PATH_LEN];
	size_t nlen, rlen;
	return webroot_confined(key, val->s, norm, &nlen, real, &rlen, err);
}

// Back-references and TRE's approximate matching let a crafted pattern make the
// matcher work exponentially long, and filters are matched under the SHM lock.
// Filters need neither. TRE reports both from the compiled pattern, whatever
// syntax they were written in
const char *filter_regex_unsupported(const regex_t *preg)
{
	if(tre_have_backrefs(preg))
		return "back-references are not supported";
	if(tre_have_approx(preg))
		return "approximate matching is not supported";

	return NULL;
}

// Validate a single regular expression
static bool validate_regex(const char *regex, char err[VALIDATOR_ERRBUF_LEN])
{
	const char *too_complex = regex_too_complex(regex);
	if(too_complex != NULL)
	{
		snprintf(err, VALIDATOR_ERRBUF_LEN, "%s", too_complex);
		return false;
	}

	// Compile regex with the flags the filters are used with, tracking
	// submatches would only take more memory
	regex_t preg = { 0 };
	const int ret = regcomp(&preg, regex, REG_EXTENDED | REG_ICASE | REG_NOSUB);
	if(ret != 0)
	{
		regerror(ret, &preg, err, VALIDATOR_ERRBUF_LEN);
		regfree(&preg);
		return false;
	}

	const char *unsupported = filter_regex_unsupported(&preg);
	if(unsupported != NULL)
		snprintf(err, VALIDATOR_ERRBUF_LEN, "%s", unsupported);

	// Free regex
	regfree(&preg);

	return unsupported == NULL;
}

// Validate array of regexes
bool validate_regex_array(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN])
{
	if(val == NULL || !cJSON_IsArray(val->json))
	{
		snprintf(err, VALIDATOR_ERRBUF_LEN, "%s: not an array", key);
		return false;
	}

	// Walk the linked list directly: cJSON_GetArrayItem() is O(index) and
	// cJSON_GetArraySize() in the loop condition re-walks the whole list
	// every iteration, which made this loop O(n^2). item->next is O(1).
	int i = 0;
	for(cJSON *item = val->json != NULL ? val->json->child : NULL; item != NULL; item = item->next, i++)
	{

		// Check if it's a string
		if(!cJSON_IsString(item))
		{
			snprintf(err, VALIDATOR_ERRBUF_LEN, "%s[%d]: not a string",
			         key, i);
			return false;
		}

		// Check if it's a valid regex
		char errbuf[VALIDATOR_ERRBUF_LEN] = { 0 };
		if(!validate_regex(item->valuestring, errbuf))
		{
			char *escaped_errbuf = escape_control_chars(errbuf);
			set_error(err, key, i, "not a valid regex", item->valuestring,
			          escaped_errbuf != NULL ? escaped_errbuf : errbuf);
			free(escaped_errbuf);
			return false;
		}
	}

	return true;
}

// Validate dns.revServers array
// Each entry has to be of form "<enabled>,<ip-address>[/<prefix-len>],<server>[#<port>][,<domain>"]
bool validate_dns_revServers(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN])
{
	// Check if it's an array
	if(!cJSON_IsArray(val->json))
	{
		snprintf(err, VALIDATOR_ERRBUF_LEN, "%s: not an array", key);
		return false;
	}

	// Iterate over all array items
	// Walk the linked list directly: cJSON_GetArrayItem() is O(index) and
	// cJSON_GetArraySize() in the loop condition re-walks the whole list
	// every iteration, which made this loop O(n^2). item->next is O(1).
	int i = 0;
	for(cJSON *item = val->json != NULL ? val->json->child : NULL; item != NULL; item = item->next, i++)
	{

		// Check if it's a string
		if(!cJSON_IsString(item))
		{
			snprintf(err, VALIDATOR_ERRBUF_LEN, "%s[%d]: not a string", key, i);
			return false;
		}

		// Check if it's in the form "<enabled>,<ip-address>[/<prefix-len>],<server>[#<port>][,<domain>]"
		// Mandatory elements are: <enabled>, <ip-address>, and <server>
		// Optional elements are: [/<prefix-len>] and [#<port>], and [,<domain>]
		char *str = strdup(item->valuestring);
		char *tmp = str, *s = NULL;
		unsigned int e = 0;

		while((s = strsep(&tmp, ",")) != NULL)
		{
			// Check if it's a valid element
			if(strlen(s) == 0)
			{
				// Contains an empty string
				snprintf(err, VALIDATOR_ERRBUF_LEN, "%s[%d]: contains two commas following each other immediately", key, i);
				free(str);
				return false;
			}
			// Check if the zeroth element is a boolean
			if(e == 0)
			{
				if(strcmp(s, "true") != 0 && strcmp(s, "false") != 0)
				{
					set_error(err, key, i, "<enabled> not a boolean", s, NULL);
					free(str);
					return false;
				}
			}
			// Check if the first element is an IP address
			else if(e == 1)
			{
				// Extract IP and prefix length (if present)
				char *ip = strsep(&s, "/");
				char *prefix = strsep(&s, "/");
				if(strlen(ip) == 0)
				{
					snprintf(err, VALIDATOR_ERRBUF_LEN, "%s[%d]: <ip-address> empty", key, i);
					free(str);
					return false;
				}

				// Check if IP is valid
				struct in_addr addr = { 0 };
				struct in6_addr addr6 = { 0 };
				const bool ipv4 = inet_pton(AF_INET, ip, &addr) == 1;
				const bool ipv6 = inet_pton(AF_INET6, ip, &addr6) == 1;
				if(!ipv4 && !ipv6)
				{
					set_error(err, key, i, "<ip-address> neither a valid IPv4 nor IPv6 address", ip, NULL);
					free(str);
					return false;
				}

				// Check if prefix length is valid (if present)
				if(prefix != NULL)
				{
					if(strlen(prefix) == 0)
					{
						snprintf(err, VALIDATOR_ERRBUF_LEN, "%s[%d]: <prefix-len> empty", key, i);
						free(str);
						return false;
					}
					const int prefix_int = atoi(prefix);
					if(prefix_int < 0 || (ipv4 && prefix_int > 32) || (ipv6 && prefix_int > 128))
					{
						char reason[64] = { 0 };
						snprintf(reason, sizeof(reason),
						         "<prefix-len> not a valid %sprefix length",
						         ipv4 ? "IPv4 " : ipv6 ? "IPv6 " : "");
						set_error(err, key, i, reason, prefix, NULL);
						free(str);
						return false;
					}
				}
			}
			// Check if the second element is a valid server (either an IP address or a domain, optionally with a port)
			else if(e == 2)
			{
				// Extract server and port (if present)
				char *server = strsep(&s, "#");
				char *port = strsep(&s, "#");
				if(strlen(server) == 0)
				{
					snprintf(err, VALIDATOR_ERRBUF_LEN, "%s[%d]: <server> empty", key, i);
					free(str);
					return false;
				}

				struct in_addr addr = { 0 };
				struct in6_addr addr6 = { 0 };
				const bool server_ipv4 = inet_pton(AF_INET, server, &addr) == 1;
				const bool server_ipv6 = inet_pton(AF_INET6, server, &addr6) == 1;
				const bool server_domain = valid_domain(server, strlen(server), false);

				// Check if server is valid
				if(!server_ipv4 && !server_ipv6 && !server_domain)
				{
					set_error(err, key, i, "<server> neither a valid domain nor an IPv4 or IPv6 address", server, NULL);
					free(str);
					return false;
				}

				// Check if port is valid (if present)
				if(port != NULL)
				{
					if(strlen(port) == 0)
					{
						snprintf(err, VALIDATOR_ERRBUF_LEN, "%s[%d]: specified server <port> empty", key, i);
						free(str);
						return false;
					}
					const int port_int = atoi(port);
					if(port_int < 0 || port_int > 65535)
					{
						set_error(err, key, i, "server <port> not a valid port", port, NULL);
						free(str);
						return false;
					}
				}
			}
			// Check if the third element is a valid domain
			else if(e == 3)
			{
				if(!valid_domain(s, strlen(s), false))
				{
					set_error(err, key, i, "specified <domain> not a valid domain", s, NULL);
					free(str);
					return false;
				}
			}
			// Check if there are too many elements
			else
			{
				snprintf(err, VALIDATOR_ERRBUF_LEN, "%s[%d]: too many elements", key, i);
				free(str);
				return false;
			}

			// Increment element counter
			e++;
		}

		// Check if there are all required elements
		if(e < 3)
		{
			snprintf(err, VALIDATOR_ERRBUF_LEN, "%s[%d]: entry does not have all required elements (<enabled>,<ip-address>[/<prefix-len>],<server>[#<port>][,<domain>])", key, i);
			free(str);
			return false;
		}

		// Ensure there are no newline characters in the entry
		const unsigned int len = strlen(item->valuestring);
		for(unsigned int k = 0; k < len; k++)
		{
			if(item->valuestring[k] == '\n' || item->valuestring[k] == '\r')
			{
				snprintf(err, VALIDATOR_ERRBUF_LEN, "%s[%d]: contains newline characters",
				         key, i);
				free(str);
				return false;
			}
		}
	}

	// Return success
	return true;
}

bool validate_ui_min_1(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN])
{
	if(val->ui < 1)
	{
		snprintf(err, VALIDATOR_ERRBUF_LEN, "%s: cannot be lower than 1", key);
		return false;
	}

	return true;
}

bool validate_max_sessions(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN])
{
	if(val->u16 < 1)
	{
		snprintf(err, VALIDATOR_ERRBUF_LEN, "%s: cannot be lower than 1", key);
		return false;
	}

	return true;
}

bool validate_tcp_limit(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN])
{
	// dnsmasq allocates its tables for this number at start
	if(val->ui < 1 || val->ui > 65535)
	{
		snprintf(err, VALIDATOR_ERRBUF_LEN, "%s: must be between 1 and 65535", key);
		return false;
	}

	return true;
}

bool validate_webserver_acl(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN])
{
	if(webserver_acl_valid(val->s))
		return true;

	set_error(err, key, -1, "not a comma-separated list of [+|-]<ip-address>[/<prefix-len>]", val->s, NULL);
	return false;
}

// Check one entry of webserver.port the way the web server reads it: an
// optional address, the port and each of the flags o, r and s at most once
static bool valid_port_entry(const char *entry)
{
	const char *port = entry;
	int base = 10, ipv4_len = 0;
	unsigned int a, b, c, d;
	if(sscanf(entry, "%u.%u.%u.%u:%n", &a, &b, &c, &d, &ipv4_len) == 4 && ipv4_len > 0)
	{
		if(a > 255 || b > 255 || c > 255 || d > 255)
			return false;
		port += ipv4_len;
	}
	else if(entry[0] == '[')
	{
		// A link-local address may have a zone index
		char addr[INET6_ADDRSTRLEN] = { 0 };
		struct in6_addr addr6;
		const size_t len = strcspn(entry + 1, "%]");
		const char *end = strstr(entry, "]:");
		if(end == NULL || len >= sizeof(addr))
			return false;
		memcpy(addr, entry + 1, len);
		if(inet_pton(AF_INET6, addr, &addr6) != 1)
			return false;
		port = end + 2;
	}
	else if(entry[0] == '+')
		port++;
	else if(strchr(entry, ':') != NULL)
	{
		// A host name
		port = strchr(entry, ':') + 1;
		if(port == entry + 1)
			return false;
	}
	else
		base = 0;

	char *flags = NULL;
	if(strtoul(port, &flags, base) > UINT16_MAX || flags == port)
		return false;

	const size_t len = strlen(flags);
	const char *r = strchr(flags, 'r'), *s = strchr(flags, 's');
	return strspn(flags, "ors") == len && !(r != NULL && s != NULL) &&
	       len == (size_t)((strchr(flags, 'o') != NULL) + (r != NULL) + (s != NULL));
}

bool validate_webserver_port(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN])
{
	// The web server is off with an empty list
	if(strlen(val->s) == 0)
		return true;

	char *copy = strdup(val->s);
	if(copy == NULL)
		return true;

	bool usable = false, okay = true;
	char *saveptr = NULL;
	for(char *tok = strtok_r(copy, ",", &saveptr); tok != NULL && okay; tok = strtok_r(NULL, ",", &saveptr))
	{
		const char *entry = tok + strspn(tok, " \t");
		for(char *end = tok + strlen(tok); end > entry && (end[-1] == ' ' || end[-1] == '\t'); )
			*--end = '\0';
		if(*entry == '\0')
			continue;

		// The web server ignores malformed TLS entries, but does not start
		// with any other malformed one
		if(valid_port_entry(entry))
			usable = true;
		else if(strchr(entry, 's') == NULL)
		{
			set_error(err, key, -1, "not a valid port", entry, "expected [<ip-address>:]<port>, optionally followed by o, r or s");
			okay = false;
		}
	}
	free(copy);

	if(okay && !usable)
	{
		set_error(err, key, -1, "no valid port", val->s, NULL);
		okay = false;
	}
	return okay;
}

bool validate_dns_fastRetry(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN])
{
	// dnsmasq rejects intervals below 50 ms outright, and an interval
	// beyond the forwarding timeout would never fire a retransmission
	if(val->ui != 0 && (val->ui < 50 || val->ui > 10000))
	{
		snprintf(err, VALIDATOR_ERRBUF_LEN, "%s: must be 0 (disabled) or between 50 and 10000", key);
		return false;
	}

	return true;
}

bool validate_ui_min_7_or_0(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN])
{
	if(val->ui < 7 && val->ui != 0)
	{
		snprintf(err, VALIDATOR_ERRBUF_LEN, "%s: cannot be lower than 7", key);
		return false;
	}

	// The value is a day count handed to OpenSSL as an int
	if(val->ui > MAX_CERT_VALIDITY)
	{
		snprintf(err, VALIDATOR_ERRBUF_LEN, "%s: cannot be larger than %u", key, MAX_CERT_VALIDITY);
		return false;
	}

	return true;
}

bool validate_max_history(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN])
{
	// The overTime array spans MAXLOGAGE hours, the garbage collector
	// cannot move it forward when asked to keep a longer history
	if(val->ui > MAXLOGAGE*3600)
	{
		snprintf(err, VALIDATOR_ERRBUF_LEN, "%s: cannot be larger than %u", key, MAXLOGAGE*3600);
		return false;
	}

	return true;
}

bool validate_restart_delay(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN])
{
	if(val->ui > 60)
	{
		snprintf(err, VALIDATOR_ERRBUF_LEN, "%s: cannot be larger than 60", key);
		return false;
	}

	return true;
}

// Sanitize the dns.hosts array
// This function normalizes whitespace formatting in the dns.hosts entries
// to ensure consistent formatting when saving to pihole.toml
void sanitize_dns_hosts(union conf_value *val)
{
	if(!cJSON_IsArray(val->json))
		return;

	// Walk the linked list directly: cJSON_GetArrayItem() is O(index) and
	// cJSON_GetArraySize() in the loop condition re-walks the whole list
	// every iteration, which made this loop O(n^2). item->next is O(1).
	for(cJSON *item = val->json != NULL ? val->json->child : NULL; item != NULL; item = item->next)
	{

		// Check if it's a string
		if(!cJSON_IsString(item))
			continue;

		// Parse and sanitize the entry
		char *str = strdup(item->valuestring);
		char *tmp = str;

		// Strip leading spaces/tabs
		while(isspace((unsigned char)*tmp))
			tmp++;

		// If the string is empty or starts with a comment, skip it
		if(strlen(tmp) == 0 || tmp[0] == '#')
		{
			free(str);
			continue;
		}

		char *ip = strsep(&tmp, " \t");

		// Skip any extra whitespace/tabs after the IP
		while(tmp && isspace((unsigned char)*tmp))
			tmp++;

		// If no IP found or IP is empty, skip this entry
		if(!ip || !*ip)
		{
			free(str);
			continue;
		}

		// Build the sanitized string (allocate based on original string size)
		const size_t original_len = strlen(item->valuestring);
		char *sanitized = calloc(original_len + 1, sizeof(char));
		if(sanitized == NULL)
		{
			free(str);
			continue;
		}
		strcpy(sanitized, ip);
		size_t current_len = strlen(ip);

		// Process hostnames
		char *host = NULL;
		while(tmp && (host = strsep(&tmp, " \t")) != NULL)
		{
			// Skip extra whitespace/tabs
			while(isspace((unsigned char)*host))
				host++;

			// Skip empty entries
			if(strlen(host) == 0)
				continue;

			// If this hostname starts with a comment, add it and the rest to the sanitized string, then stop processing
			if(host[0] == '#')
			{
				// Add the comment part with single space separator
				if(current_len < original_len)
				{
					sanitized[current_len++] = ' ';
				}
				size_t host_len = strlen(host);
				if(current_len + host_len <= original_len)
				{
					strcpy(sanitized + current_len, host);
					current_len += host_len;
				}

				// Add any remaining content after this comment token
				if(tmp && strlen(tmp) > 0)
				{
					size_t tmp_len = strlen(tmp);
					if(current_len < original_len)
					{
						sanitized[current_len++] = ' ';
					}
					if(current_len + tmp_len <= original_len)
					{
						strcpy(sanitized + current_len, tmp);
						current_len += tmp_len;
					}
				}
				break;
			}

			// Add hostname to sanitized string with single space separator
			if(current_len < original_len)
			{
				sanitized[current_len++] = ' ';
			}
			size_t host_len = strlen(host);
			if(current_len + host_len <= original_len)
			{
				strcpy(sanitized + current_len, host);
				current_len += host_len;
			}
		}

		// Update the JSON item with the sanitized string
		cJSON_SetValuestring(item, sanitized);

		free(sanitized);
		free(str);
	}
}

// Validate a single domain or IP address
bool validate_dns_domain_or_ip(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN])
{
	// Check if it's a valid domain
	if(valid_domain(val->s, strlen(val->s), false))
	{
		return true;
	}

	// Check if IP is valid
	struct in_addr addr;
	struct in6_addr addr6;
	int ip4 = 0, ip6 = 0;
	if((ip4 = inet_pton(AF_INET, val->s, &addr) == 1) || (ip6 = inet_pton(AF_INET6, val->s, &addr6)) == 1)
	{
		return true;
	}

	// If neither, return an error
	snprintf(err, VALIDATOR_ERRBUF_LEN, "%s: neither a valid domain nor IP address", key);
	return false;
}

bool validate_str_no_newline(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN])
{
	if(val->s == NULL)
	{
		snprintf(err, VALIDATOR_ERRBUF_LEN, "%s: null string", key);
		return false;
	}

	// Check if the string contains newline characters
	const unsigned int len = strlen(val->s);
	for(unsigned int i = 0; i < len; i++)
	{
		if(val->s[i] == '\n' || val->s[i] == '\r')
		{
			snprintf(err, VALIDATOR_ERRBUF_LEN, "%s: contains newline characters", key);
			return false;
		}
	}

	return true;
}

// Validator for dns.upstreams. Enforces the same array/string/newline rules as
// validate_array_no_newline() and, in addition, requires every encrypted entry
// (tls://, https://, h3://, doq:// or quic://) to parse as a valid encrypted-
// upstream URI. Plaintext entries are left untouched - dnsmasq validates those
// itself.
bool validate_upstreams(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN])
{
	if(!validate_array_no_newline(val, key, err))
		return false;

	int i = 0;
	for(cJSON *item = val->json != NULL ? val->json->child : NULL; item != NULL; item = item->next, i++)
	{
		const char *s = item->valuestring;
		if(s == NULL)
			continue;

		// Anything carrying a URI scheme ("://") must be a supported encrypted
		// upstream (tls://, https://, h3://, doq:// or quic://) that parses
		// cleanly. A plaintext server specification handled downstream by
		// dnsmasq never contains "://", so an entry that does but is not a valid
		// encrypted URI (e.g. http://, ftp:// or a malformed tls://) is rejected
		// here rather than being written into dnsmasq.conf and breaking DNS
		// startup.
		if(strstr(s, "://") != NULL)
		{
			struct upstream_uri u;
			if(!parse_upstream_uri(s, &u) || u.type == UST_PLAIN)
			{
				snprintf(err, VALIDATOR_ERRBUF_LEN,
				         "%s[%d]: invalid encrypted upstream URI", key, i);
				return false;
			}
		}
	}

	return true;
}

bool validate_array_no_newline(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN])
{
	if(!cJSON_IsArray(val->json))
	{
		snprintf(err, VALIDATOR_ERRBUF_LEN, "%s: not an array", key);
		return false;
	}

	// Walk the linked list directly: cJSON_GetArrayItem() is O(index) and
	// cJSON_GetArraySize() in the loop condition re-walks the whole list
	// every iteration, which made this loop O(n^2). item->next is O(1).
	int i = 0;
	for(cJSON *item = val->json != NULL ? val->json->child : NULL; item != NULL; item = item->next, i++)
	{

		// Check if it's a string
		if(!cJSON_IsString(item))
		{
			snprintf(err, VALIDATOR_ERRBUF_LEN, "%s[%d]: not a string",
			         key, i);
			return false;
		}

		if(item->valuestring == NULL)
		{
			snprintf(err, VALIDATOR_ERRBUF_LEN, "%s[%d]: null string",
			         key, i);
			return false;
		}

		// Check if the string contains newline characters
		const unsigned int len = strlen(item->valuestring);
		for(unsigned int j = 0; j < len; j++)
		{
			if(item->valuestring[j] == '\n' || item->valuestring[j] == '\r')
			{
				snprintf(err, VALIDATOR_ERRBUF_LEN, "%s[%d]: contains newline characters",
				         key, i);
				return false;
			}
		}
	}

	return true;
}

// Reset offending items until the path rules hold.
//
// Resetting one item can expose a conflict with another, so a single pass is
// not enough. Each pass returns the item the check names to its default, and
// the defaults do not conflict, so every item is reset at most once.
void resolve_config_paths(struct config *conf)
{
	struct conf_item *written[] = WRITTEN_FILES(*conf);
	for(size_t pass = 0; pass <= ArraySize(written); pass++)
	{
		struct conf_item *offender = NULL;
		char err[VALIDATOR_ERRBUF_LEN] = { 0 };
		if(validate_config_paths(conf, err, &offender))
			return;

		log_err("Inconsistent configuration: %s", err);

		// Resetting a file that is at its default already changes
		// nothing, the document root has to give way then
		if(compare_config_item(offender->t, &offender->v, &offender->d))
			offender = &conf->webserver.paths.webroot;

		log_err("----> %s has been reset to its default value", offender->k);
		reset_config_default(offender);
	}
}

bool validate_prometheus_token_hash(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN])
{
	if(val->s == NULL)
	{
		snprintf(err, VALIDATOR_ERRBUF_LEN, "%s: null string", key);
		return false;
	}

	// Empty string explicitly disables /api/metrics.
	if(val->s[0] == '\0')
		return true;

	// Otherwise it must be a lowercase SHA-256 hex digest (as produced by
	// sha256_hex()). The check is shared with the request-time fail-closed
	// check in the Prometheus endpoint.
	if(!valid_sha256_hex(val->s))
	{
		snprintf(err, VALIDATOR_ERRBUF_LEN,
		         "%s: must be either empty or a 64-character lowercase SHA-256 hex digest",
		         key);
		return false;
	}

	return true;
}

bool validate_prometheus_topn(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN])
{
	if(val->ui > PROMETHEUS_TOPN_MAX)
	{
		snprintf(err, VALIDATOR_ERRBUF_LEN,
		         "%s: cannot be larger than %u",
		         key, PROMETHEUS_TOPN_MAX);
		return false;
	}

	return true;
}

// A round scheduled further ahead than this is a clock that moved rather than
// an interval somebody chose, and the thread treats it as one - so a number
// above it would have the cluster deciding it had travelled in time every tick
bool validate_cluster_interval(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN])
{
	if(val->ui >= 1 && val->ui <= CLUSTER_MAX_INTERVAL)
		return true;

	snprintf(err, VALIDATOR_ERRBUF_LEN, "%s: not between 1 and %u seconds",
	         key, (unsigned int)CLUSTER_MAX_INTERVAL);

	return false;
}

bool validate_cluster_members(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN])
{
	// Check if it's an array
	if(!cJSON_IsArray(val->json))
	{
		snprintf(err, VALIDATOR_ERRBUF_LEN, "%s: not an array", key);
		return false;
	}

	int i = 0;
	for(cJSON *item = val->json != NULL ? val->json->child : NULL; item != NULL; item = item->next, i++)
	{
		// Check if it's a string
		if(!cJSON_IsString(item))
		{
			snprintf(err, VALIDATOR_ERRBUF_LEN, "%s[%d]: not a string", key, i);
			return false;
		}

		// The URL is everything up to the first comma, the (optional)
		// app password is everything behind it. Splitting on the first
		// comma only allows passwords containing commas themselves.
		const char *url = item->valuestring;
		const char *comma = strchr(url, ',');
		const size_t urllen = comma != NULL ? (size_t)(comma - url) : strlen(url);

		size_t hostoffset = 0;
		if(urllen > 7 && strncmp(url, "http://", 7) == 0)
			hostoffset = 7;
		else if(urllen > 8 && strncmp(url, "https://", 8) == 0)
			hostoffset = 8;
		else
		{
			snprintf(err, VALIDATOR_ERRBUF_LEN, "%s[%d]: <url> does not start with http:// or https://", key, i);
			return false;
		}

		// A URL without a host is never reachable
		if(urllen == hostoffset || url[hostoffset] == '/')
		{
			snprintf(err, VALIDATOR_ERRBUF_LEN, "%s[%d]: <url> has no host part", key, i);
			return false;
		}

		// The peers used to carry their credentials here, which they no
		// longer do - say so instead of letting curl fail on the comma
		if(strchr(url, ',') != NULL)
		{
			snprintf(err, VALIDATOR_ERRBUF_LEN,
			         "%s[%d]: only the URL belongs here, the nodes authenticate with the shared secret in %s",
			         key, i, CLUSTER_SECRET_FILE);
			return false;
		}

		// Whitespace in a URL is always a typo and curl would reject it anyway
		for(size_t j = 0; j < urllen; j++)
		{
			if(isspace((unsigned char)url[j]))
			{
				snprintf(err, VALIDATOR_ERRBUF_LEN, "%s[%d]: <url> contains whitespace", key, i);
				return false;
			}
		}

		// The endpoint paths are appended to this as it stands, so a
		// trailing slash asks the peer for //api/cluster/status, which
		// no route matches - and a browser address bar produces one
		if(url[urllen - 1] == '/')
		{
			snprintf(err, VALIDATOR_ERRBUF_LEN, "%s[%d]: <url> ends in a slash", key, i);
			return false;
		}

		// A longer entry would be cut down to a different host
		if(urllen >= CLUSTER_URLLEN)
		{
			snprintf(err, VALIDATOR_ERRBUF_LEN, "%s[%d]: <url> is longer than %d characters",
			         key, i, CLUSTER_URLLEN - 1);
			return false;
		}
	}

	// Beyond this the last entries would be dropped - the same ones on every
	// node, which takes that node out of the cluster in both directions
	if(i > CLUSTER_MAX_PEERS)
	{
		snprintf(err, VALIDATOR_ERRBUF_LEN, "%s: a cluster holds at most %d nodes",
		         key, CLUSTER_MAX_PEERS);
		return false;
	}

	return true;
}

// Is the address the host part of a member URL? Only literal addresses can be
// compared here, names are checked again before the address is claimed
static bool member_literal(const cJSON *members, const int family, const void *addr)
{
	for(const cJSON *item = cJSON_IsArray(members) ? members->child : NULL; item != NULL; item = item->next)
	{
		char buf[INET6_ADDRSTRLEN] = "";
		unsigned char member[sizeof(struct in6_addr)] = { 0 };
		if(cJSON_IsString(item) &&
		   cluster_peer_address(item->valuestring, family, buf, sizeof(buf)) &&
		   inet_pton(family, buf, member) == 1 &&
		   memcmp(member, addr, family == AF_INET ? sizeof(struct in_addr) : sizeof(struct in6_addr)) == 0)
			return true;
	}

	return false;
}

// Is the address one of this machine's own? A host address (/32, /128) is
// what FTL places for the virtual IP itself, so only a subnet address counts
static bool own_subnet_address(const int family, const void *addr)
{
	struct ifaddrs *ifap = NULL;
	if(getifaddrs(&ifap) != 0)
		return false;

	bool found = false;
	for(struct ifaddrs *ifa = ifap; ifa != NULL && !found; ifa = ifa->ifa_next)
	{
		if(ifa->ifa_addr == NULL || ifa->ifa_netmask == NULL || ifa->ifa_addr->sa_family != family)
			continue;

		const unsigned char *a = NULL, *m = NULL;
		size_t len = 0;
		if(family == AF_INET)
		{
			a = (const unsigned char *)&((const struct sockaddr_in *)(void *)ifa->ifa_addr)->sin_addr;
			m = (const unsigned char *)&((const struct sockaddr_in *)(void *)ifa->ifa_netmask)->sin_addr;
			len = sizeof(struct in_addr);
		}
		else
		{
			a = (const unsigned char *)&((const struct sockaddr_in6 *)(void *)ifa->ifa_addr)->sin6_addr;
			m = (const unsigned char *)&((const struct sockaddr_in6 *)(void *)ifa->ifa_netmask)->sin6_addr;
			len = sizeof(struct in6_addr);
		}

		bool host_mask = true;
		for(size_t i = 0; i < len; i++)
			host_mask &= m[i] == 0xff;

		found = !host_mask && memcmp(a, addr, len) == 0;
	}

	freeifaddrs(ifap);

	return found;
}

// Is the address the network or broadcast address of one of this machine's
// subnets? Neither is a host, and the broadcast address reaches all of them
static bool own_subnet_reserved(const int family, const void *addr)
{
	struct ifaddrs *ifap = NULL;
	if(getifaddrs(&ifap) != 0)
		return false;

	bool found = false;
	for(struct ifaddrs *ifa = ifap; ifa != NULL && !found; ifa = ifa->ifa_next)
	{
		if(ifa->ifa_addr == NULL || ifa->ifa_netmask == NULL || ifa->ifa_addr->sa_family != family)
			continue;

		const unsigned char *a = NULL, *m = NULL;
		size_t len = 0;
		if(family == AF_INET)
		{
			a = (const unsigned char *)&((const struct sockaddr_in *)(void *)ifa->ifa_addr)->sin_addr;
			m = (const unsigned char *)&((const struct sockaddr_in *)(void *)ifa->ifa_netmask)->sin_addr;
			len = sizeof(struct in_addr);
		}
		else
		{
			a = (const unsigned char *)&((const struct sockaddr_in6 *)(void *)ifa->ifa_addr)->sin6_addr;
			m = (const unsigned char *)&((const struct sockaddr_in6 *)(void *)ifa->ifa_netmask)->sin6_addr;
			len = sizeof(struct in6_addr);
		}

		// Only where there is a host part of at least two bits: a /31 or
		// /127 has no network address, a /32 or /128 has no subnet at all
		unsigned int hostbits = 0;
		for(size_t i = 0; i < len; i++)
			for(unsigned int b = 0; b < 8; b++)
				if(!(m[i] & (1u << b)))
					hostbits++;
		if(hostbits < 2)
			continue;

		bool same_net = true, zeros = true, ones = true;
		const unsigned char *v = addr;
		for(size_t i = 0; i < len; i++)
		{
			same_net &= (v[i] & m[i]) == (a[i] & m[i]);
			zeros &= (v[i] & ~m[i] & 0xff) == 0;
			ones &= (v[i] | m[i]) == 0xff;
		}

		// IPv6 has no broadcast, its all-zero host part is the subnet-router
		// anycast address
		found = same_net && (zeros || (family == AF_INET && ones));
	}

	freeifaddrs(ifap);

	return found;
}

bool validate_cluster_vip(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN])
{
	// An empty string disables the virtual IP address
	if(val->s == NULL || strlen(val->s) == 0)
		return true;

	int family = AF_INET;
	struct in_addr addr4 = { 0 };
	struct in6_addr addr6 = { 0 };
	if(inet_pton(AF_INET, val->s, &addr4) != 1)
	{
		family = AF_INET6;
		if(inet_pton(AF_INET6, val->s, &addr6) != 1)
		{
			snprintf(err, VALIDATOR_ERRBUF_LEN, "%s: not a valid IPv4 or IPv6 address (\"%s\")", key, val->s);
			return false;
		}
	}

	// Every DHCP client is told to use this address, and the elected node adds
	// it to its interface, so it has to be one address of the local network
	bool unusable = false;
	if(family == AF_INET)
	{
		const uint32_t a = ntohl(addr4.s_addr);
		unusable = a == INADDR_ANY || a == INADDR_BROADCAST ||
		           (a >> 24) == 127 || IN_MULTICAST(a) || (a >> 16) == 0xa9fe;
	}
	else
		unusable = IN6_IS_ADDR_UNSPECIFIED(&addr6) || IN6_IS_ADDR_LOOPBACK(&addr6) ||
		           IN6_IS_ADDR_MULTICAST(&addr6) || IN6_IS_ADDR_LINKLOCAL(&addr6) ||
		           IN6_IS_ADDR_V4MAPPED(&addr6);
	if(unusable)
	{
		snprintf(err, VALIDATOR_ERRBUF_LEN,
		         "%s: \"%s\" is not a unicast address a network can share (unspecified, loopback, multicast, broadcast and link-local addresses are not)",
		         key, val->s);
		return false;
	}

	const void *addr = family == AF_INET ? (const void *)&addr4 : (const void *)&addr6;
	if(own_subnet_reserved(family, addr))
	{
		snprintf(err, VALIDATOR_ERRBUF_LEN,
		         "%s: \"%s\" is the network or broadcast address of this node's subnet, the virtual IP has to be a host address",
		         key, val->s);
		return false;
	}

	// A member's own address would be taken away from that member as soon as
	// another one is elected
	if(own_subnet_address(family, addr) || member_literal(config.cluster.members.v.json, family, addr))
	{
		snprintf(err, VALIDATOR_ERRBUF_LEN,
		         "%s: \"%s\" is the address of a cluster member, the virtual IP has to be an unused one",
		         key, val->s);
		return false;
	}

	return true;
}

// The virtual IP against the member list set along with it. The validator above
// only knows the list in effect
bool validate_cluster_config(const struct config *conf, char err[VALIDATOR_ERRBUF_LEN])
{
	const char *vip = conf->cluster.vip.address.v.s;
	unsigned char addr[sizeof(struct in6_addr)] = { 0 };
	const int family = vip != NULL && strchr(vip, ':') != NULL ? AF_INET6 : AF_INET;
	if(vip == NULL || inet_pton(family, vip, addr) != 1 ||
	   !member_literal(conf->cluster.members.v.json, family, addr))
		return true;

	snprintf(err, VALIDATOR_ERRBUF_LEN,
	         "%s: \"%s\" is the address of a cluster member, the virtual IP has to be an unused one",
	         conf->cluster.vip.address.k, vip);
	return false;
}
