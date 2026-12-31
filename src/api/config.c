/* Pi-hole: A black hole for Internet advertisements
*  (c) 2019 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  API Implementation /api/ftl
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */

#include "FTL.h"
#include "webserver/http-common.h"
#include "webserver/json_macros.h"
#include "api/api.h"
// config struct
#include "config/config.h"
// validate_config_paths()
#include "config/validator.h"
// struct clientsData
#include "datastructure.h"
// INT_MIN, INT_MAX, ...
#include <limits.h>
// save_config()
#include "config/toml_writer.h"
// write_dnsmasq_config()
#include "config/dnsmasq_config.h"
// lock_shm()
#include "shmem.h"
// body_sha256_hex()
#include "config/password.h"
// main_pid()
#include "signals.h"
// CLUSTER_MAX_CLOCK_OFFSET
#include "cluster/cluster.h"
// cluster_sync_lock()
#include "cluster/sync.h"
// CLUSTER_HDR_FROM
#include "cluster/auth.h"
#include <math.h>
#include <nettle/sha2.h>

static struct {
	const char *name;
	const char *title;
	const char *description;
} config_topics[] =
{
	{ "dns", "DNS", "DNS server settings" },
	{ "dhcp", "DHCP", "DHCP server settings" },
	{ "ntp", "NTP", "Network Time Sync settings" },
	{ "resolver", "Resolver", "Resolver settings" },
	{ "database", "Database", "Database settings" },
	{ "webserver", "HTTP/API", "Webserver and API settings" },
	{ "files", "Files", "File locations" },
	{ "misc", "Misc", "Miscellaneous settings" },
	{ "cluster", "Cluster", "Cluster settings" },
	{ "debug", "Debug", "Debug settings" }
};

static struct {
	const char *name;
	struct {
		const char *addr1;
		const char *addr2;
	} v4;
	struct {
		const char *addr1;
		const char *addr2;
	} v6;
	// DoT/DoH URIs pinned to the primary v4 and v6 address, so no untrusted
	// lookup of the resolver hostname is needed before switching to it.
	struct {
		const char *v4;
		const char *v6;
	} dot;
	struct {
		const char *v4;
		const char *v6;
	} doh;
} dns_server[] =
{
	{
		.name = "Google (ECS, DNSSEC)",
		.v4 = { "8.8.8.8", "8.8.4.4" },
		.v6 = {	"2001:4860:4860:0:0:0:0:8888", "2001:4860:4860:0:0:0:0:8844" },
		.dot = { "tls://dns.google@8.8.8.8", "tls://dns.google@[2001:4860:4860:0:0:0:0:8888]" },
		.doh = { "https://dns.google@8.8.8.8/dns-query", "https://dns.google@[2001:4860:4860:0:0:0:0:8888]/dns-query" }
	},
	{
		.name = "OpenDNS (ECS, DNSSEC)",
		.v4 = { "208.67.222.222", "208.67.220.220" },
		.v6 = {	"2620:119:35::35", "2620:119:53::53" },
		.dot = { "tls://dns.opendns.com@208.67.222.222", "tls://dns.opendns.com@[2620:119:35::35]" },
		.doh = { "https://doh.opendns.com@208.67.222.222/dns-query", "https://doh.opendns.com@[2620:119:35::35]/dns-query" }
	},
	{
		.name = "Level3",
		.v4 = { "4.2.2.1", "4.2.2.2" },
		.v6 = {	NULL, NULL },
		.dot = { NULL, NULL },
		.doh = { NULL, NULL }
	},
	{
		.name = "Comodo",
		.v4 = { "8.26.56.26", "8.20.247.20" },
		.v6 = {	NULL, NULL },
		.dot = { NULL, NULL },
		.doh = { NULL, NULL }
	},
	{
		.name = "Quad9 (filtered, DNSSEC)",
		.v4 = { "9.9.9.9", "149.112.112.112" },
		.v6 = {	"2620:fe::fe", "2620:fe::9" },
		.dot = { "tls://dns.quad9.net@9.9.9.9", "tls://dns.quad9.net@[2620:fe::fe]" },
		.doh = { "https://dns.quad9.net@9.9.9.9/dns-query", "https://dns.quad9.net@[2620:fe::fe]/dns-query" }
	},
	{
		.name = "Quad9 (unfiltered, DNSSEC)",
		.v4 = { "9.9.9.10", "149.112.112.10" },
		.v6 = {	"2620:fe::10", "2620:fe::fe:10" },
		.dot = { "tls://dns10.quad9.net@9.9.9.10", "tls://dns10.quad9.net@[2620:fe::10]" },
		.doh = { "https://dns10.quad9.net@9.9.9.10/dns-query", "https://dns10.quad9.net@[2620:fe::10]/dns-query" }
	},
	{
		.name = "Quad9 (filtered, ECS, DNSSEC)",
		.v4 = { "9.9.9.11", "149.112.112.11" },
		.v6 = {	"2620:fe::11", "2620:fe::fe:11" },
		.dot = { "tls://dns11.quad9.net@9.9.9.11", "tls://dns11.quad9.net@[2620:fe::11]" },
		.doh = { "https://dns11.quad9.net@9.9.9.11/dns-query", "https://dns11.quad9.net@[2620:fe::11]/dns-query" }
	},
	{
		.name = "Cloudflare (DNSSEC)",
		.v4 = { "1.1.1.1", "1.0.0.1" },
		.v6 = {	"2606:4700:4700::1111", "2606:4700:4700::1001" },
		.dot = { "tls://one.one.one.one@1.1.1.1", "tls://one.one.one.one@[2606:4700:4700::1111]" },
		.doh = { "https://cloudflare-dns.com@1.1.1.1/dns-query", "https://cloudflare-dns.com@[2606:4700:4700::1111]/dns-query" }
	}

};

// The following functions are used to create the JSON output
// of the /api/config endpoint.

// This function is used to build the object architecture. It is called
// recursively to build the tree of objects.
static cJSON *get_or_create_object(cJSON *parent, const char *path_element)
{
	// Check if this object already exists
	cJSON *object = cJSON_GetObjectItem(parent, path_element);

	// If not, create and append it to the parent
	if(object == NULL)
	{
		object = JSON_NEW_OBJECT();
		JSON_ADD_ITEM_TO_OBJECT(parent, path_element, object);
	}

	// Return the object
	return object;
}

// This function is used to add a property to the JSON output using the
// appropriate type of the config item to add.
cJSON *addJSONConfValue(const enum conf_type conf_type, union conf_value *val)
{
	switch(conf_type)
	{
		case CONF_BOOL:
		case CONF_ALL_DEBUG_BOOL:
			return cJSON_CreateBool(val->b);
		case CONF_INT:
			return cJSON_CreateNumber(val->i);
		case CONF_UINT:
		case CONF_ENUM_PRIVACY_LEVEL:
			return cJSON_CreateNumber(val->ui);
		case CONF_UINT16:
			return cJSON_CreateNumber(val->u16);
		case CONF_LONG:
			return cJSON_CreateNumber(val->l);
		case CONF_DOUBLE:
			return cJSON_CreateNumber(val->d);
		case CONF_STRING:
		case CONF_STRING_ALLOCATED:
			return val->s ? cJSON_CreateString(val->s) : cJSON_CreateNull();
		case CONF_ENUM_PTR_TYPE:
			return cJSON_CreateStringReference(get_ptr_type_str(val->ptr_type));
		case CONF_ENUM_BUSY_TYPE:
			return cJSON_CreateStringReference(get_busy_reply_str(val->busy_reply));
		case CONF_ENUM_BLOCKING_MODE:
			return cJSON_CreateStringReference(get_blocking_mode_str(val->blocking_mode));
		case CONF_ENUM_REFRESH_HOSTNAMES:
			return cJSON_CreateStringReference(get_refresh_hostnames_str(val->refresh_hostnames));
		case CONF_ENUM_LISTENING_MODE:
			return cJSON_CreateStringReference(get_listeningMode_str(val->listeningMode));
		case CONF_ENUM_WEB_THEME:
			return cJSON_CreateStringReference(get_web_theme_str(val->web_theme));
		case CONF_ENUM_TEMP_UNIT:
			return cJSON_CreateStringReference(get_temp_unit_str(val->temp_unit));
		case CONF_ENUM_TLS_VERSION:
			return cJSON_CreateStringReference(get_tls_version_str(val->tls_version));
		case CONF_ENUM_DESIGNATED_RESOLVER:
			return cJSON_CreateStringReference(get_designated_resolver_mode_str(val->designated_resolver_mode));
		case CONF_ENUM_BLOCKING_EDNS_MODE:
			return cJSON_CreateStringReference(get_edns_mode_str(val->edns_mode));
		case CONF_STRUCT_IN_ADDR:
		{
			// Special case 0.0.0.0 -> return empty string
			if(val->in_addr.s_addr == INADDR_ANY)
				return cJSON_CreateStringReference("");

			// else: normal address
			char addr4[INET_ADDRSTRLEN] = { 0 };
			inet_ntop(AF_INET, &val->in_addr, addr4, INET_ADDRSTRLEN);
			return cJSON_CreateString(addr4); // Performs a copy
		}
		case CONF_STRUCT_IN6_ADDR:
		{
			// Special case :: -> return empty string
			if(memcmp(&val->in6_addr, &in6addr_any, sizeof(in6addr_any)) == 0)
				return cJSON_CreateStringReference("");

			// else: normal address
			char addr6[INET6_ADDRSTRLEN] = { 0 };
			inet_ntop(AF_INET6, &val->in6_addr, addr6, INET6_ADDRSTRLEN);
			return cJSON_CreateString(addr6); // Performs a copy
		}
		case CONF_JSON_STRING_ARRAY:
		{
			// Return a duplicate to ensure our instance isn't getting freed
			// after returning the reply
			return cJSON_Duplicate(val->json, true);
		}
		case CONF_PASSWORD:
		{
			// This is a pseudo-element
			return cJSON_CreateStringReference(PASSWORD_VALUE);
		}
		default:
			return NULL;
	}
}


// Assembles /config. With cluster set, this is what one node hands to another:
// the same document, minus the items that never leave a node - the ones flagged
// as such, and the ones this node could not change even if a peer asked it to
int get_json_config(struct ftl_conn *api, cJSON *json, const bool detailed, const bool cluster,
                    const bool encrypted)
{
	// App sessions without app_sudo may not change the configuration, so they
	// do not get the password hashes either. The cluster thread builds its
	// document without a connection
	const bool read_only = api != NULL && api->session.used && api->session.app && !config.webserver.api.app_sudo.v.b;

	// Create root config object
	cJSON *config_j = JSON_NEW_OBJECT();

	// Does the user request only a subset of /config?
	char **requested_path = NULL;
	unsigned int min_level = 0;
	if(api != NULL && api->item != NULL && strlen(api->item) > 0)
	{
		requested_path = gen_config_path(api->item, '/');
		min_level = config_path_depth(requested_path);
	}

	// Iterate over all known config elements and create appropriate JSON
	// objects + items for each of them
	for(unsigned int i = 0; i < CONFIG_ELEMENTS; i++)
	{
		// Get pointer to memory location of this conf_item
		struct conf_item *conf_item = get_conf_item(&config, i);

		if(cluster && !cluster_syncable(conf_item))
			continue;

		// A credential is only worth as much as the connection it
		// travels over. The nodes sign what they send, so nobody can
		// change it - but on a plain connection anybody on the path can
		// read it, and a password hash read once is a password hash for
		// good
		if(cluster && !encrypted && conf_item->f & FLAG_CREDENTIAL)
			continue;

		// Return only the MCP allowlist, keyed like the configuration tool.
		// Never build a response containing credentials for an assistant.
		if(api != NULL && api->capture != NULL)
		{
			if(mcp_setting_allowed(conf_item))
				cJSON_AddItemToObject(config_j, conf_item->k, addJSONConfValue(conf_item->t, &conf_item->v));
			continue;
		}

		// Get path depth
		unsigned int level = config_path_depth(conf_item->p);

		// Subset checking (if requested)
		if(min_level > 0)
		{
			// Skip entry if level is too deep (don't skip arrays here)
			if(min_level > level && conf_item->t != CONF_JSON_STRING_ARRAY)
				continue;
			// Skip entry if level if too deep (add one level for the array itself)
			if(min_level > level+1 && conf_item->t == CONF_JSON_STRING_ARRAY)
				continue;
			// Check equality of paths up to the requested level (if any)
			// Examples:
			//  requested was /config/dns -> skip all entries that do not start in dns
			//  requested was /config/dns/dhcp -> skip all entries that do not start in dhcp
			//  etc.
			if(!check_paths_equal(conf_item->p, requested_path, min_level - 1))
				continue;
		}

		cJSON *parent = config_j;
		// Parse tree of properties and create JSON objects for each
		// path element if they do not exist yet. We do not create the
		// leaf object itself here (level - 1) as we want to add the
		// actual value of the config item to it.
		for(unsigned int j = 0; j < level - 1; j++)
			parent = get_or_create_object(parent, conf_item->p[j]);

		// Create the config item leaf object
		if(detailed)
		{
			// Create the config item leaf object
			cJSON *leaf = JSON_NEW_OBJECT();

			// Add description
			JSON_REF_STR_IN_OBJECT(leaf, "description", conf_item->h);

			// Add allowed properties (if applicable)
			if(conf_item->a != NULL)
			{
				// We have to duplicate the array here as it is
				// otherwise freed when the config item has been returned
				cJSON *allowed = cJSON_Duplicate(conf_item->a, true);
				JSON_ADD_ITEM_TO_OBJECT(leaf, "allowed", allowed);
			}
			else
				JSON_ADD_NULL_TO_OBJECT(leaf, "allowed");

			// Add config item type
			const char *typestr = get_conf_type_str(conf_item->t);
			JSON_REF_STR_IN_OBJECT(leaf, "type", typestr);

			// Special case: write-only values, and secrets for sessions
			// that may not change the configuration
			if((conf_item->f & FLAG_WRITE_ONLY) || (read_only && is_secret_conf_item(conf_item)))
				JSON_REF_STR_IN_OBJECT(leaf, "value", PASSWORD_VALUE);
			else
			{
				// Add current value
				cJSON *val = addJSONConfValue(conf_item->t, &conf_item->v);
				if(val == NULL)
				{
					log_web(LOG_WARNING, "Cannot format config item type %s of type %i",
						conf_item->k, conf_item->t);
					continue;
				}
				JSON_ADD_ITEM_TO_OBJECT(leaf, "value", val);
			}

			// Add default value
			cJSON *dval = addJSONConfValue(conf_item->t, &conf_item->d);
			if(dval == NULL)
			{
				log_web(LOG_WARNING, "Cannot format config item type %s of type %i",
					conf_item->k, conf_item->t);
				continue;
			}
			JSON_ADD_ITEM_TO_OBJECT(leaf, "default", dval);
			const bool modified = !compare_config_item(conf_item->t, &conf_item->v, &conf_item->d);
			JSON_ADD_BOOL_TO_OBJECT(leaf, "modified", modified);

			// Add config item flags
			cJSON *flags = JSON_NEW_OBJECT();
			JSON_ADD_BOOL_TO_OBJECT(flags, "restart_dnsmasq", conf_item->f & FLAG_RESTART_FTL);
			JSON_ADD_BOOL_TO_OBJECT(flags, "session_reset", conf_item->f & FLAG_INVALIDATE_SESSIONS);
			JSON_ADD_BOOL_TO_OBJECT(flags, "env_var", conf_item->f & FLAG_ENV_VAR);
			// Passwords are write-only by type, not by flag
			JSON_ADD_BOOL_TO_OBJECT(flags, "write_only", (conf_item->f & FLAG_WRITE_ONLY) || conf_item->t == CONF_PASSWORD);
			JSON_ADD_ITEM_TO_OBJECT(leaf, "flags", flags);

			// Attach leave object to tree of objects
			JSON_ADD_ITEM_TO_OBJECT(parent, conf_item->p[level - 1], leaf);
		}
		else
		{
			// Special case: write-only values, and secrets for sessions
			// that may not change the configuration. A peer that is meant
			// to end up with the same credential needs the value
			if(((conf_item->f & FLAG_WRITE_ONLY) && !(cluster && encrypted)) ||
			   (read_only && is_secret_conf_item(conf_item)))
				JSON_REF_STR_IN_OBJECT(parent, conf_item->p[level - 1], PASSWORD_VALUE);
			else
			{
				// Create the config item leaf object
				cJSON *leaf = addJSONConfValue(conf_item->t, &conf_item->v);
				if(leaf == NULL)
				{
					log_web(LOG_WARNING, "Cannot format config item type %s of type %i",
						conf_item->k, conf_item->t);
					continue;
				}
				JSON_ADD_ITEM_TO_OBJECT(parent, conf_item->p[level - 1], leaf);
			}
		}
	}

	// Release allocated memory
	free_config_path(requested_path);

	// Add topics and DNS server suggestions if in detailed mode
	if(detailed)
	{
		cJSON *topics = JSON_NEW_ARRAY();
		for(unsigned int i = 0; i < ArraySize(config_topics); i++)
		{
			cJSON *topic = JSON_NEW_OBJECT();
			JSON_REF_STR_IN_OBJECT(topic, "name", config_topics[i].name);
			JSON_REF_STR_IN_OBJECT(topic, "title", config_topics[i].title);
			JSON_REF_STR_IN_OBJECT(topic, "description", config_topics[i].description);
			JSON_ADD_ITEM_TO_ARRAY(topics, topic);
		}
		JSON_ADD_ITEM_TO_OBJECT(json, "topics", topics);

		cJSON *servers = JSON_NEW_ARRAY();
		for(unsigned int i = 0; i < ArraySize(dns_server); i++)
		{
			cJSON *server = JSON_NEW_OBJECT();
			JSON_REF_STR_IN_OBJECT(server, "name", dns_server[i].name);

			cJSON *v4 = JSON_NEW_ARRAY();
			if(dns_server[i].v4.addr1 != NULL)
				JSON_REF_STR_IN_ARRAY(v4, dns_server[i].v4.addr1);
			if(dns_server[i].v4.addr2 != NULL)
				JSON_REF_STR_IN_ARRAY(v4, dns_server[i].v4.addr2);
			JSON_ADD_ITEM_TO_OBJECT(server, "v4", v4);

			cJSON *v6 = JSON_NEW_ARRAY();
			if(dns_server[i].v6.addr1 != NULL)
				JSON_REF_STR_IN_ARRAY(v6, dns_server[i].v6.addr1);
			if(dns_server[i].v6.addr2 != NULL)
				JSON_REF_STR_IN_ARRAY(v6, dns_server[i].v6.addr2);
			JSON_ADD_ITEM_TO_OBJECT(server, "v6", v6);

			// DoT/DoH endpoints pinned to the v4/v6 address. The object is
			// always present; the v4/v6 keys appear only for the families the
			// resolver actually offers, so it is empty for resolvers without
			// any encrypted endpoint.
			cJSON *dot = JSON_NEW_OBJECT();
			if(dns_server[i].dot.v4 != NULL)
				JSON_REF_STR_IN_OBJECT(dot, "v4", dns_server[i].dot.v4);
			if(dns_server[i].dot.v6 != NULL)
				JSON_REF_STR_IN_OBJECT(dot, "v6", dns_server[i].dot.v6);
			JSON_ADD_ITEM_TO_OBJECT(server, "dot", dot);

			cJSON *doh = JSON_NEW_OBJECT();
			if(dns_server[i].doh.v4 != NULL)
				JSON_REF_STR_IN_OBJECT(doh, "v4", dns_server[i].doh.v4);
			if(dns_server[i].doh.v6 != NULL)
				JSON_REF_STR_IN_OBJECT(doh, "v6", dns_server[i].doh.v6);
			JSON_ADD_ITEM_TO_OBJECT(server, "doh", doh);

			JSON_ADD_ITEM_TO_ARRAY(servers, server);
		}
		JSON_ADD_ITEM_TO_OBJECT(json, "dns_servers", servers);
	}

	// Build and return JSON response
	JSON_ADD_ITEM_TO_OBJECT(json, "config", config_j);

	return 0;
}

#define CONFIG_ETAG_SIZE (2 * SHA256_DIGEST_SIZE + 3)

// Tag of the configuration alone. Fields describing the request, e.g., "took",
// are added to the answer afterwards.
static bool config_etag(const cJSON *json, char tag[CONFIG_ETAG_SIZE])
{
	char *body = cJSON_PrintUnformatted(json);
	if(body == NULL)
		return false;

	tag[0] = '"';
	body_sha256_hex(body, strlen(body), tag + 1);
	tag[CONFIG_ETAG_SIZE - 2] = '"';
	tag[CONFIG_ETAG_SIZE - 1] = '\0';
	cJSON_free(body);
	return true;
}

// Compressing proxies turn the tag into W/"<digest>" or "<digest>-gzip". The
// digest alone identifies the configuration, so only this part is compared.
static bool matches_tag(const char *match, const char *tag)
{
	char digest[2 * SHA256_DIGEST_SIZE + 1];
	snprintf(digest, sizeof(digest), "%s", tag + 1);
	return match[strspn(match, " \t")] == '*' || strstr(match, digest) != NULL;
}

// A conditional PATCH must stay within the subtree that the client read.
// The request body still includes the ancestors, e.g. {"dns":{"blockTTL":2}}.
static bool within_scope(const char *path, const cJSON *conf)
{
	while(*path != '\0')
	{
		const size_t len = strcspn(path, "/");
		if(!cJSON_IsObject(conf) || conf->child == NULL || conf->child->next != NULL ||
		   strlen(conf->child->string) != len || strncmp(conf->child->string, path, len) != 0)
			return false;
		conf = conf->child;
		path += len;
		if(*path == '/')
			path++;
	}
	return true;
}

static int api_config_get(struct ftl_conn *api, const bool refused)
{
	// Parse query string parameters
	bool detailed = false;
	if(api->request->query_string != NULL)
	{
		// Check if we should return detailed config information
		get_bool_var(api->request->query_string, "detailed", &detailed);
	}

	// A peer is answered without the document: nobody reads it, it would carry
	// this node's password hashes, and it grows with dns.hosts beyond what
	// the peer reads an answer up to
	const bool from_cluster = api->session.used && api->session.cluster;
	cJSON *json = JSON_NEW_OBJECT();
	if(!from_cluster)
	{
		// A concurrent change frees the strings of the config it replaces. The
		// JSON holds copies, so only building it needs the lock, not sending it
		lock_config();
		const int ret = get_json_config(api, json, detailed, false, false);
		unlock_config();
		if(ret != 0)
		{
			JSON_DELETE(json);
			return ret;
		}

		char tag[CONFIG_ETAG_SIZE];
		if(!config_etag(json, tag))
		{
			JSON_DELETE(json);
			return send_http_internal_error(api);
		}
		snprintf(pi_hole_extra_headers, sizeof(pi_hole_extra_headers),
		         "ETag: %s\r\nAccess-Control-Expose-Headers: ETag", tag);
	}

	// ...and whether the push was taken, so the peer does not believe it
	// caught up a node holding a newer configuration
	if(from_cluster && api->method == HTTP_PATCH)
		JSON_ADD_BOOL_TO_OBJECT(json, "taken", !refused);

	// The web interface only needs to wait if FTL restarts. Writing the config
	// file requests a restart itself when it takes in an edit that needs one
	if(api->method == HTTP_PATCH)
		JSON_ADD_BOOL_TO_OBJECT(json, "restart", api->ftl.restart || restart_pending());

	// Build and return JSON response
	JSON_SEND_OBJECT(json);
}

// A configuration handed to us by a peer, and what came of it
struct cluster_push {
	bool encrypted;
	cJSON *conf;
	// When the peer says each item was changed, zero for one it did not date
	double changed[CONFIG_ELEMENTS];
	// ...and the same for the items this node took, zero for the others
	double taken[CONFIG_ELEMENTS];
	// ...and the ones it kept its own value of, and why
	char refused[512];
	unsigned int num_refused;
};

// Whether the peer sent another value than the one this node holds
static bool push_differs(const struct cluster_push *push, const unsigned int i)
{
	struct conf_item *item = get_conf_item(&config, i);
	cJSON *elem = push->conf;
	const unsigned int level = config_path_depth(item->p);
	for(unsigned int j = 0; j < level && elem != NULL; j++)
		elem = cJSON_GetObjectItem(elem, item->p[j]);
	if(elem == NULL)
		return false;

	cJSON *ours = addJSONConfValue(item->t, &item->v);
	const bool same = cJSON_Compare(ours, elem, true);
	cJSON_Delete(ours);

	return !same;
}

// Collected as "key (why), ...", cut short with an ellipsis rather than mid-word
static void note_refused(struct cluster_push *push, const struct conf_item *item, const char *why)
{
	push->num_refused++;

	const size_t used = strlen(push->refused);
	char entry[sizeof(push->refused)] = "";
	snprintf(entry, sizeof(entry), "%s%s (%s)", used > 0 ? ", " : "", item->k, why);

	// Six bytes are always kept back, so the ellipsis always fits
	if(used + strlen(entry) + 6 > sizeof(push->refused))
	{
		if(used < 3 || strcmp(push->refused + used - 3, "...") != 0)
			strcat(push->refused, used > 0 ? ", ..." : "...");
		return;
	}
	strcat(push->refused, entry);
}

// Which items a configuration handed to us by a peer may touch
static bool syncable_item(const struct conf_item *item, void *ctx)
{
	struct cluster_push *push = ctx;
	const unsigned int i = (unsigned int)(item - get_conf_item(&config, 0));

	// Refused here as well as left out there: a credential that arrived over
	// a plain connection has already been read by whoever was listening, and
	// taking it would spread it to the rest of the cluster
	if(item->f & FLAG_CREDENTIAL && !push->encrypted)
		return false;

	if(!cluster_syncable(item))
	{
		if(config_env_pinned(item) && push_differs(push, i))
			note_refused(push, item, "set through an environment variable");
		return false;
	}

	// No member hands out an empty list, not even one that is leaving
	if(item == &config.cluster.members && push_differs(push, i) &&
	   cJSON_GetArraySize(cJSON_GetObjectItem(cJSON_GetObjectItem(push->conf, "cluster"), "members")) == 0)
	{
		note_refused(push, item, "empty");
		return false;
	}

	// ...and only one this node holds an older version of. The same stamp is
	// the version this node holds already, unless both are starting points
	const double theirs = push->changed[i], ours = cluster_item_changed(i);
	if(!(theirs > ours) && !(theirs > 0.0 && !(theirs < ours) && theirs <= CLUSTER_BASELINE_STAMP))
	{
		if(push_differs(push, i))
			note_refused(push, item, theirs > 0.0 ? "not newer than this node's" : "not dated");
		return false;
	}

	push->taken[i] = theirs;
	return true;
}

static void refused_item(const struct conf_item *item, const char *why, void *ctx)
{
	struct cluster_push *push = ctx;
	push->taken[item - get_conf_item(&config, 0)] = 0.0;
	note_refused(push, item, why);
}

// Who handed us a push, by name where a member answers to its identity
static void push_sender(struct ftl_conn *api, char *out, const size_t outlen)
{
	const char *from = mg_get_header(api->conn, CLUSTER_HDR_FROM);
	snprintf(out, outlen, "%s", from != NULL ? from : "a peer");

	cluster_lock();
	const struct cluster_state *state = cluster_state();
	for(unsigned int i = 0; from != NULL && i < state->num_peers; i++)
		if(strcmp(state->peers[i].id, from) == 0 && strlen(state->peers[i].name) > 0)
			snprintf(out, outlen, "%s", state->peers[i].name);
	cluster_unlock();
}

// Said once per push, and kept for the status until the next one
static void report_refused(struct ftl_conn *api, const struct cluster_push *push)
{
	if(push->num_refused > 0)
	{
		char sender[CLUSTER_STRLEN] = "";
		push_sender(api, sender, sizeof(sender));
		log_info("cluster: kept this node's value of %u item%s %s pushed: %s",
		         push->num_refused, push->num_refused == 1 ? "" : "s", sender, push->refused);
	}
	cluster_note_refused(push->refused);
}

// When the peer says each item was changed. False when one of them is not a
// time any comparison could use: not a number, before the epoch, or from the
// future would sit above every real change forever
static bool push_stamps(const cJSON *stamps, double changed[CONFIG_ELEMENTS])
{
	if(stamps != NULL && !cJSON_IsObject(stamps))
		return false;

	const double latest = double_time() + CLUSTER_MAX_CLOCK_OFFSET;
	for(const cJSON *stamp = stamps != NULL ? stamps->child : NULL; stamp != NULL; stamp = stamp->next)
	{
		if(!cJSON_IsNumber(stamp) || !isfinite(stamp->valuedouble) ||
		   stamp->valuedouble < 0.0 || stamp->valuedouble > latest)
			return false;

		const int i = stamp->string != NULL ? cluster_item_index(stamp->string) : -1;
		if(i >= 0)
			changed[i] = stamp->valuedouble;
	}

	return true;
}

// Answer a change config_install() did not take, the config is as before
static int send_install_error(struct ftl_conn *api, const bool written, const char *errbuf)
{
	if(!written)
		return send_json_error(api, 500, "write_error", "Failed to save configuration", errbuf);
	return send_json_error(api, 400, "bad_request", "Invalid configuration", errbuf);
}

// A legacy tool can open a fresh session on every run. Warn once per
// source address, remembering the last eight without growing a client list.
// The caller holds the config lock.
static void warn_missing_if_match(const struct ftl_conn *api)
{
	static char warned[8][sizeof(api->request->remote_addr)] = { 0 };
	static size_t next = 0;
	const char *addr = api->request->remote_addr;
	for(size_t i = 0; i < ArraySize(warned); i++)
		if(strcmp(warned[i], addr) == 0)
			return;

	snprintf(warned[next], sizeof(warned[next]), "%s", addr);
	next = (next + 1) % ArraySize(warned);
	log_web(LOG_WARNING, "API client %s changed the configuration without If-Match. "
	        "Send the ETag from the original GET to avoid overwriting concurrent changes.", addr);
}

// Sets *send_config when the caller is to answer with the full config, which it
// does after releasing the config lock, and *refused for a peer's older push
static int api_config_patch(struct ftl_conn *api, bool *send_config, bool *refused)
{
	// Is there a payload with valid JSON data?
	const int ret = check_json_payload(api);
	if(ret != 0)
		return ret;

	// Is there a "config" object at the root of the received JSON payload?
	cJSON *conf = cJSON_GetObjectItem(api->payload.json, "config");
	if (!cJSON_IsObject(conf))
	{
		return send_json_error(api, 400,
		                       "body_error",
		                       "No \"config\" object in body data",
		                       NULL);
	}

	// Return early if the user tries to change some settings but the config
	// is in read-only mode
	if(config.misc.readOnly.v.b)
	{
		return send_json_error(api, 403,
		                       "forbidden",
		                       "The config is currently in read-only mode",
		                       NULL);
	}
	// Users may specify ?restart=false to avoid a restart of dnsmasq
	// even if the changed config item would require it
	bool restart = true;
	if(api->request->query_string != NULL)
	{
		get_bool_var(api->request->query_string, "restart", &restart);
	}

	// A push from another node of the cluster carries every item of that
	// node's configuration this node lacks, each with the time it was
	// changed at, rather than the one item a user changed. Two things
	// follow. The items that never travel are dropped here as well as at
	// the sender, so a peer that sends them anyway - which no FTL does -
	// gets nowhere. And a single item this node refuses, one pinned through
	// its environment or rejected by a validator, must not throw away the
	// rest of the document, so the push is not applied strictly
	const bool from_cluster = api->session.used && api->session.cluster;

	// A peer says when each item it is handing us was changed, and on which
	// node that happened is beside the point - this node holds those items
	// afterwards and passes the same answer on
	struct cluster_push push = { .encrypted = api->request->is_ssl, .conf = conf };
	if(from_cluster && !push_stamps(cJSON_GetObjectItem(api->payload.json, "changed"), push.changed))
	{
		return send_json_error(api, 400,
		                       "bad_request",
		                       "Cluster push carries an unusable timestamp",
		                       NULL);
	}

	// api_config holds the config lock through both the comparison and install.
	const char *match = mg_get_header(api->conn, "If-Match");
	if(!from_cluster && match != NULL)
	{
		if(!within_scope(api->item, conf))
			return send_json_error(api, 400, "bad_request",
			                       "Conditional update outside the requested configuration path", NULL);

		bool detailed = false;
		get_bool_var(api->request->query_string, "detailed", &detailed);
		cJSON *snapshot = JSON_NEW_OBJECT();
		if(snapshot == NULL)
			return send_http_internal_error(api);
		const int status = get_json_config(api, snapshot, detailed, false, false);
		char tag[CONFIG_ETAG_SIZE];
		const bool tagged = status == 0 && config_etag(snapshot, tag);
		JSON_DELETE(snapshot);
		if(status != 0)
			return status;
		if(!tagged)
			return send_http_internal_error(api);
		if(!matches_tag(match, tag))
			return send_json_error(api, 412, "precondition_failed",
			                       "If-Match does not match the current configuration", NULL);
	}

	// One writer at a time from here to the install below, so two saves
	// arriving together cannot each take a copy of the configuration before
	// the other and install it over the top. The stamps are judged inside
	// it: the writer we just waited for may have installed something newer
	// than this push while we queued
	cluster_sync_lock();

	struct config newconf;
	duplicate_config(&newconf, &config);

	struct config_apply applied = { 0 };
	if(!config_apply_json(&newconf, conf, from_cluster ? syncable_item : NULL,
	                      from_cluster ? refused_item : NULL, &push, !from_cluster, &applied))
	{
		free_config(&newconf, false);
		cluster_sync_unlock();

		if(applied.failure == CONFIG_APPLY_READ_ONLY)
			return send_json_error_free(api, 400,
			                            "bad_request",
			                            "This config option can only be set in pihole.toml, not via the API",
			                            strdup(applied.failed_key), true, true);

		if(applied.failure == CONFIG_APPLY_API_READ_ONLY)
			return send_json_error_free(api, 400,
			                            "bad_request",
			                            "This config option can only be set in pihole.toml, through an environment variable or using pihole-FTL --config, not via the API",
			                            strdup(applied.failed_key), true, true);

		if(applied.failure == CONFIG_APPLY_ENV_VAR)
			return send_json_error_free(api, 400,
			                            "bad_request",
			                            "Config items set via environment variables cannot be changed via the API",
			                            strdup(applied.failed_key), true, true);

		if(applied.failure == CONFIG_APPLY_VALIDATION)
			return send_json_error(api, 400,
			                       "bad_request",
			                       "Config item validation failed",
			                       applied.error);

		char *hint = calloc(strlen(applied.failed_key) + strlen(applied.error) + 3, sizeof(char));
		if(hint == NULL)
			return send_json_error(api, 500,
			                       "internal_error",
			                       "Failed to allocate memory for hint",
			                       NULL);
		strcpy(hint, applied.failed_key);
		strcat(hint, ": ");
		strcat(hint, applied.error);

		return send_json_error_free(api, 400,
		                            "bad_request",
		                            "Config item is invalid",
		                            hint, true, true);
	}

	char errbuf[ERRBUF_SIZE] = { 0 };
	bool written = true;
	const bool installed = config_install(&newconf, &applied, from_cluster,
	                                      from_cluster ? push.taken : NULL, errbuf, &written);
	cluster_sync_unlock();

	if(!installed)
	{
		// The whole push, as the configuration it makes is not usable here
		if(from_cluster)
		{
			snprintf(push.refused, sizeof(push.refused), "everything (%s)", errbuf);
			push.num_refused = 1;
			report_refused(api, &push);
		}
		return send_install_error(api, written, errbuf);
	}

	if(applied.changed)
	{
		// An MCP tool call has no headers to send the tag in
		if(!from_cluster && api->capture == NULL && match == NULL)
			warn_missing_if_match(api);

		// A change of a peer's does not restart this node right away: the
		// same document reaches every node within the same moment, and
		// restarting all of them together leaves the network without a
		// resolver. The cluster thread spaces them out instead
		if(from_cluster && (applied.dnsmasq_changed || applied.privacy_decreased))
			cluster_restart_later("cluster: config synchronized");
		else if(applied.dnsmasq_changed)
		{
			api->ftl.restart_reason = "dnsmasq config changed";
			api->ftl.restart = restart;
		}

		// Needed even with ?restart=false, the hidden queries are read back in
		if(!from_cluster && applied.privacy_decreased)
		{
			api->ftl.restart_reason = "Privacy level decreased";
			api->ftl.restart = true;
		}
	}
	else
		log_web(LOG_INFO, "No config changes detected");

	// A peer is told when this node held newer versions of everything it
	// dated, so it does not believe it caught this node up
	if(from_cluster)
	{
		bool dated = false, taken = false;
		for(unsigned int i = 0; i < CONFIG_ELEMENTS; i++)
		{
			dated |= push.changed[i] > 0.0;
			taken |= push.taken[i] > 0.0;
		}
		*refused = dated && !taken;
		report_refused(api, &push);
	}

	// The full config is returned by the caller
	*send_config = true;
	return 0;
}

// Inspired by https://stackoverflow.com/a/32496721
//static void replace_char(char* str, char find, char replace)
//{
//	for (char *current_pos = strchr(str, find); (current_pos = strchr(str+1, find)) != NULL; *current_pos = replace);
//}

// Upper bound for a value rebuilt out of the request path. No config string
// array holds anything remotely this long, and a request that exceeds it is
// answered rather than silently truncated
#define MAX_CONFIG_VALUE_LEN 1024

static int api_config_put_delete(struct ftl_conn *api)
{
	if(api->item == NULL || strlen(api->item) == 0)
		return 0;

	// Return early if the config is in read-only mode, as api_config_patch()
	// already does. Without this, PUT and DELETE changed the live config,
	// 01-pihole.conf and the HOSTS file and restarted FTL, while
	// writeFTLtoml() deliberately wrote none of it to disk
	if(config.misc.readOnly.v.b)
	{
		return send_json_error(api, 403,
		                       "forbidden",
		                       "The config is currently in read-only mode",
		                       NULL);
	}

	// Users may specify ?restart=false to avoid a restart of dnsmasq
	// even if the changed config item would require it
	bool restart = true;
	if(api->request->query_string != NULL)
	{
		get_bool_var(api->request->query_string, "restart", &restart);
	}

	char **requested_path = gen_config_path(api->item, '/');
	const unsigned int min_level = config_path_depth(requested_path);

	const char *hint = NULL, *message = NULL;
	if(api->method == HTTP_PUT)
		hint = "Use, e.g., PUT /api/config/dns/upstreams/127.0.0.1 to add \"127.0.0.1\" to config.dns.upstreams";
	else
		hint = "Use, e.g., DELETE /api/config/dns/upstreams/127.0.0.1 to remove \"127.0.0.1\" from config.dns.upstreams";

	if(min_level < 2)
	{
		// Release allocated memory
		free_config_path(requested_path);

		return send_json_error(api, 400,
		                       "bad_request",
		                       "Invalid path depth",
		                       hint);
	}

	// Filled in from the requested path once the matching item is known.
	// The buffer lives out here rather than in the loop below: the pointer
	// would otherwise outlive the block it points into if this is ever read
	// after the loop, which is what the value it replaced allowed
	char value_buf[MAX_CONFIG_VALUE_LEN] = { 0 };
	const char *new_item_str = NULL;

	// Read all known config items
	bool dnsmasq_changed = false;
	bool rewrite_hosts = false;
	bool found = false;
	struct config newconf;
	// One writer at a time, as in the PATCH above: a cluster push and a
	// list edit arriving together would otherwise each install a copy
	// taken before the other
	cluster_sync_lock();
	duplicate_config(&newconf, &config);
	for(unsigned int i = 0; i < CONFIG_ELEMENTS; i++)
	{
		// Get pointer to memory location of this conf_item
		struct conf_item *new_item = get_conf_item(&newconf, i);

		// We support PUT only for adding to string arrays
		if(new_item->t != CONF_JSON_STRING_ARRAY)
			continue;

		// Get path depth
		const unsigned int level = config_path_depth(new_item->p);

		// Check equality of paths up to the requested level (if any)
		// Examples:
		//  requested was /config/dnsmasq -> skip all entries that do not start in dnsmasq.
		//  requested was /config/dnsmasq/dhcp -> skip all entries that do not start in dhcp
		//  etc.
		// Compare exactly this item's own path depth. For a value with no
		// slash in it this is what max(min_level - 2, level - 1) already
		// worked out to
		if(!check_paths_equal(new_item->p, requested_path, level - 1))
			continue;

		// The requested path has to reach at least one component past
		// this item, and everything past it is the value. Taking only
		// the last component would drop every value containing a slash,
		// which a string array is free to hold - civetweb has already
		// decoded %2F by the time we see the path
		if(min_level < level + 1)
			continue;

		// Take the value from the request itself, gen_config_path()
		// stops splitting at MAX_CONFIG_PATH_DEPTH components
		const char *value = api->item;
		for(unsigned int c = 0; c < level && value != NULL; c++)
		{
			value = strchr(value, '/');
			if(value != NULL)
				value++;
		}
		if(value == NULL)
			continue;

		const size_t value_len = strlen(value);
		if(value_len == 0)
			continue;
		if(value_len >= sizeof(value_buf))
		{
			free_config(&newconf, false);
			free_config_path(requested_path);
			cluster_sync_unlock();
			return send_json_error(api, 400,
			                       "bad_request",
			                       "Item too long",
			                       NULL);
		}
		memcpy(value_buf, value, value_len);
		value_buf[value_len] = '\0';
		new_item_str = value_buf;

		// Error when this config item is read-only due to an
		// environment variable forcing its value
		if(new_item->f & FLAG_ENV_VAR)
		{
			char *key = strdup(new_item->k);
			free_config(&newconf, false);
			free_config_path(requested_path);
			cluster_sync_unlock();
			return send_json_error_free(api, 400,
			                            "bad_request",
			                            "Config items set via environment variables cannot be changed via the API",
			                            key, true, true);
		}

		// Options that hand code to something Pi-hole then runs are not
		// settable from a web session, see FLAG_API_READ_ONLY
		if(new_item->f & FLAG_API_READ_ONLY)
		{
			char *key = strdup(new_item->k);
			free_config(&newconf, false);
			free_config_path(requested_path);
			cluster_sync_unlock();
			return send_json_error_free(api, 400,
			                            "bad_request",
			                            "This config option can only be set in pihole.toml, through an environment variable or using pihole-FTL --config, not via the API",
			                            key, true, true);
		}

		// Check if this entry exists in the array. The value is taken as it
		// is, a trailing slash can be part of it ("Location: /"). Only a
		// DELETE that finds nothing tries again without one, the URI may
		// simply end in a slash
		int idx = 0;
		for(unsigned int attempt = 0; attempt < 2 && !found; attempt++)
		{
			if(attempt == 1)
			{
				if(api->method != HTTP_DELETE || value_len < 2 || value_buf[value_len - 1] != '/')
					break;
				value_buf[value_len - 1] = '\0';
			}

			idx = 0;
			for(const cJSON *elem = new_item->v.json != NULL ? new_item->v.json->child : NULL;
			    elem != NULL; elem = elem->next, idx++)
			{
				if(elem->valuestring != NULL &&
				   strcmp(elem->valuestring, new_item_str) == 0)
				{
					found = true;
					break;
				}
			}
		}

		if(api->method == HTTP_PUT)
		{
			if(found)
			{
				// Item already present
				message = "Item already present";
				hint = "Uniqueness of items is enforced";
				break;
			}
			else
			{
				// Add new item to array. Built here rather than
				// through JSON_COPY_STR_TO_ARRAY, which returns
				// from inside the macro when the allocation
				// fails - past the unlock this handler owes
				cJSON *entry = cJSON_CreateString(new_item_str);
				if(entry == NULL || !cJSON_AddItemToArray(new_item->v.json, entry))
				{
					cJSON_Delete(entry);
					free_config(&newconf, false);
					free_config_path(requested_path);
					cluster_sync_unlock();
					return send_json_error(api, 500,
					                       "internal_error",
					                       "Failed to add item to array",
					                       NULL);
				}
				found = true;
			}
		}
		else
		{
			if(found)
			{
				// Remove item from array
				found = true;
				cJSON_DeleteItemFromArray(new_item->v.json, idx);
			}
			else
			{
				// Item not found
				break;
			}
		}

		// If we reach this point, a valid setting was found and changed

		// Validate new value on PUT (if validation function is defined)
		if(api->method == HTTP_PUT)
		{
			char errbuf[VALIDATOR_ERRBUF_LEN] = { 0 };
			if(config_array_too_large(new_item, errbuf))
			{
				free_config(&newconf, false);
				free_config_path(requested_path);
				cluster_sync_unlock();
				return send_json_error(api, 400,
				                       "bad_request",
				                       "Invalid value",
				                       errbuf);
			}
			if(!new_item->c(&new_item->v, new_item->k, errbuf))
			{
				free_config(&newconf, false);
				free_config_path(requested_path);
				cluster_sync_unlock();
				return send_json_error(api, 400,
				                       "bad_request",
				                       "Invalid value",
				                       errbuf);
			}
		}

		// Check if this item requires a config-rewrite + restart of dnsmasq
		if(new_item->f & FLAG_RESTART_FTL)
			dnsmasq_changed = true;

		// Check if this item requires rewriting the HOSTS file
		if(new_item == &newconf.dns.hosts)
			rewrite_hosts = true;

		break;
	}

	// Release allocated memory
	free_config_path(requested_path);

	// Error 404 if config element not found
	if(!found)
	{
		free_config(&newconf, false);
		cluster_sync_unlock();
		cJSON *json = JSON_NEW_OBJECT();
		JSON_SEND_OBJECT_CODE(json, 404);
	}

	// Error 400 if unique item already present
	if(message != NULL)
	{
		free_config(&newconf, false);
		cluster_sync_unlock();
		return send_json_error(api, 400,
		                       "bad_request",
		                       message,
		                       hint);
	}

	// Test, save and install the new configuration
	const struct config_apply applied = {
		.changed = true,
		.dnsmasq_changed = dnsmasq_changed,
		.rewrite_hosts = rewrite_hosts,
	};
	char errbuf[ERRBUF_SIZE] = { 0 };
	bool written = true;
	const bool installed = config_install(&newconf, &applied, false, NULL, errbuf, &written);
	cluster_sync_unlock();
	if(!installed)
		return send_install_error(api, written, errbuf);

	if(dnsmasq_changed)
	{
		api->ftl.restart_reason = "dnsmasq config changed";
		// Only restart if the user didn't request otherwise
		api->ftl.restart = restart;
	}

	// Send empty reply with matching HTTP status code
	// 201 - Created or 204 - No content
	if(api->method == HTTP_PUT)
	{
		cJSON *json = JSON_NEW_OBJECT();
		JSON_SEND_OBJECT_CODE(json, 201);
	}
	else
	{
		// 204 - No content
		send_http_code(api, NULL, 204, "");
		return 204;
	}
}

// Endpoint /api/config router
int api_config(struct ftl_conn *api)
{
	if(api->method == HTTP_GET)
		return api_config_get(api, false);

	// Check if this is an app session and reject the request if app sudo
	// mode is disabled
	if(api->session.used && api->session.app && !config.webserver.api.app_sudo.v.b)
	{
		return send_json_error(api, 403,
		                       "forbidden",
		                       "Unable to change configuration (read-only)",
		                       "The current app session is not allowed to modify Pi-hole config settings (webserver.api.app_sudo is false)");
	}

	// Check if this is a CLI session and reject the request
	if(api->session.used && api->session.cli)
	{
		return send_json_error(api, 403,
		                       "forbidden",
		                       "Unable to change configuration (read-only)",
		                       "The current CLI session is not allowed to modify Pi-hole config settings");
	}

	// POST: Create a new config (not supported)
	// PATCH: Replace parts of the the config with the provided one
	// PUT: Replaces the entire config with the provided one (not supported
	// but PATCH with a full config is the same)
	else if(api->method == HTTP_PATCH)
	{
		// Serializing and sending the full config can be slow with a slow
		// client, so it happens after the lock is released
		bool send_config = false, refused = false;
		hold_reply(api);
		lock_config();
		const int ret = api_config_patch(api, &send_config, &refused);
		unlock_config();
		send_held_reply(api);
		if(send_config && api->capture != NULL)
			return send_json_success(api);
		return send_config ? api_config_get(api, refused) : ret;
	}
	else if(api->method == HTTP_PUT || api->method == HTTP_DELETE)
	{
		hold_reply(api);
		lock_config();
		const int ret = api_config_put_delete(api);
		unlock_config();
		send_held_reply(api);
		return ret;
	}

	return 0;
}

int api_config_properties(struct ftl_conn *api)
{
	cJSON *read_only = JSON_NEW_ARRAY();

	// Iterate over all known config elements
	for(unsigned int i = 0; i < CONFIG_ELEMENTS; i++)
	{
		// Get pointer to memory location of this conf_item
		struct conf_item *conf_item = get_conf_item(&config, i);

		const char *reason = NULL;
		const char *description = NULL;
		if(conf_item->f & FLAG_ENV_VAR)
		{
			reason = "env_var";
			description = "Set via environment variable";
		}
		else if(config.misc.readOnly.v.b)
		{
			reason = "read_only";
			description = "Config is in read-only mode";
		}
		else if(conf_item->f & FLAG_API_CLI_READ_ONLY)
		{
			reason = "read_only";
			description = "Variable can only be set in pihole.toml, not via API";
		}
		else if(conf_item->f & FLAG_API_READ_ONLY)
		{
			reason = "read_only";
			description = "Variable can only be set in pihole.toml, through an environment variable or using pihole-FTL --config, not via API";
		}
		else
			continue;

		cJSON *obj = JSON_NEW_OBJECT();
		JSON_REF_STR_IN_OBJECT(obj, "key", conf_item->k);
		JSON_REF_STR_IN_OBJECT(obj, "reason", reason);
		JSON_REF_STR_IN_OBJECT(obj, "description", description);
		JSON_ADD_ITEM_TO_ARRAY(read_only, obj);
	}

	// Build and return JSON response
	cJSON *configj = JSON_NEW_OBJECT();
	JSON_ADD_ITEM_TO_OBJECT(configj, "read_only", read_only);
	cJSON *json = JSON_NEW_OBJECT();
	JSON_ADD_ITEM_TO_OBJECT(json, "config", configj);
	JSON_SEND_OBJECT(json);
	return 0;
}
