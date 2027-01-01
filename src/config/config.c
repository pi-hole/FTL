/* Pi-hole: A black hole for Internet advertisements
*  (c) 2017 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  Config routines
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */

#include "FTL.h"
#include "config/config.h"
// cluster_stamp_items()
#include "cluster/sync.h"
// cluster_dhcp_startup()
#include "cluster/dhcp.h"
// set_and_check_password()
#include "config/password.h"
#include "config/toml_reader.h"
#include "config/toml_writer.h"
#include "config/setupVars.h"
#include "log.h"
#include "log.h"
// readFTLlegacy()
#include "legacy_reader.h"
// file_exists()
#include "files.h"
// write_dnsmasq_config()
#include "config/dnsmasq_config.h"
// INT_MIN, INT_MAX, UINT_MAX, LONG_MIN, LONG_MAX
#include <limits.h>
// lock_shm(), unlock_shm()
#include "shmem.h"
// dnsmasq_failed
#include "daemon.h"
// delete_all_sessions()
#include "api/api.h"
// exit_code
#include "signals.h"
// refresh_blocking()
#include "timers.h"
// validation functions
#include "config/validator.h"
// getEnvVars()
#include "config/env.h"
// set_event()
#include "events.h"
// sha256sum()
#include "files.h"
// restart_ftl()
#include "signals.h"
// cli_mode
#include "args.h"
// DOT_PORT
#include "dotdoh/server.h"
// _Atomic
#include <stdatomic.h>
// nextafter(), isfinite()
#include <math.h>
// isspace()
#include <ctype.h>

// Global variables
struct config config = { 0 };
static bool config_initialized = false;
uint8_t last_checksum[SHA256_DIGEST_SIZE] = { 0 };

// Private prototypes
static bool port_in_use(const in_port_t port, const int type);

// Set debug flags from config struct to global debug_flags array
// This is called whenever the config is reloaded and debug flags may have
// changed
void set_debug_flags(struct config *conf)
{
	// Reset debug flags
	memset(debug_flags, false, sizeof(debug_flags));

	// Loop over all debug options and check if at least one is enabled
	unsigned int elements_set = 0u;
	for(unsigned int i = 0; i < DEBUG_ELEMENTS-1; i++)
	{
		struct conf_item *debug_item = get_debug_item(conf, i);
		if(debug_item->v.b)
		{
			// Add offset of 1 as the first element is "ANY"
			debug_flags[i + 1] = true;
			debug_flags[DEBUG_ANY] = true;
			elements_set++;
		}
	}

	// If all debug flags are set, we set the "ALL" flag. We subtract 1 from
	// DEBUG_ELEMENTS as the last element is "ALL" itself
	conf->debug.all.v.b = elements_set == DEBUG_ELEMENTS-1;
}

bool __attribute__ ((pure)) all_debug_enabled(struct config *conf)
{
	// The last element is the aggregate itself.
	for(unsigned int i = 0; i < DEBUG_ELEMENTS-1; i++)
		if(!get_debug_item(conf, i)->v.b)
			return false;

	return true;
}

static void apply_all_debug(struct config *conf, const bool status, const bool explicit_clear)
{
	// Preserve individual flags in a snapshot with ALL=false unless the
	// user explicitly switched off debugging or all flags were enabled.
	if(!status && !explicit_clear && !all_debug_enabled(conf))
		return;

	// Loop over all debug options and set them to the desired status
	// We do not set the last element as this is "ALL" itself
	for(unsigned int i = 0; i < DEBUG_ELEMENTS-1; i++)
	{
		// Get pointer to memory location of this conf_item
		struct conf_item *debug_item = get_debug_item(conf, i);

		// A flag set through the environment is not affected by ALL
		if(!has_env_value(debug_item))
			debug_item->v.b = status;
	}
}

void set_all_debug(struct config *conf, const bool status)
{
	apply_all_debug(conf, status, false);
}

// Extract and store key from full path
char **gen_config_path(const char *pathin, const char delim)
{
	char *path = (char*)pathin;
	char *saveptr = path;

	// Allocate memory for the path elements
	char **paths = calloc(MAX_CONFIG_PATH_DEPTH, sizeof(char*));

	// Sanity check
	if(!pathin)
	{
		log_err("Config path is empty");
		return paths;
	}

	size_t pathlen = 0;
	// Extract all path elements
	while(*path != '\0')
	{
		// Advance to either the next delimiter
		// But only until the end of the string
		while(*path != delim && *path != '\0')
			path++;

		// Get length of the extracted string
		size_t len = path - saveptr;
		// Create a private copy of this element in the chain of elements
		paths[pathlen] = calloc(len + 1, sizeof(char));
		// No need to NULL-terminate, strncpy does this for us
		strncpy(paths[pathlen], saveptr, len);

		// Did we reach the end of the string?
		if(*path == '\0')
			break;

		// Advance to next character
		saveptr = ++path;
		// Advance to next path element
		pathlen++;

		// Safety measure: Exit if this path is too deep
		if(pathlen > MAX_CONFIG_PATH_DEPTH-1)
			break;
	}

	return paths;
}

void free_config_path(char **paths)
{
	if(paths == NULL)
		return;

	for(unsigned int i = 0; i < MAX_CONFIG_PATH_DEPTH; i++)
		if(paths[i] != NULL)
		{
			free(paths[i]);
			paths[i] = NULL;
		}
	free(paths);
}

bool __attribute__ ((pure)) check_paths_equal(char **paths1, char **paths2, unsigned int max_level)
{
	if(paths1 == NULL || paths2 == NULL)
		return false;

	for(unsigned int i = 0; i < MAX_CONFIG_PATH_DEPTH; i++)
	{
		if(i > 0 && paths1[i] == NULL && paths2[i] == NULL)
		{
			// Exact match so far and we reached the end, e.g.
			// config.dns.upstreams.(null) <-> config.dns.upstreams.(null)
			return true;
		}

		if(i > max_level)
		{
			// Reached end of maximum to inspect level (to get children)
			return true;
		}

		if(paths1[i] == NULL || paths2[i] == NULL || strcmp(paths1[i],paths2[i]) != 0)
		{
			// One of the paths is shorter than the other or one of the elements
			// doesn't match
			return false;
		}
	}
	return true;
}
// Passwords, write-only items and the password hashes are never logged, and
// only sessions allowed to change the configuration may read the hashes
bool is_secret_conf_item(const struct conf_item *conf_item)
{
	return conf_item->t == CONF_PASSWORD ||
	       (conf_item->f & FLAG_WRITE_ONLY) ||
	       strcmp(conf_item->k, "webserver.api.pwhash") == 0 ||
	       strcmp(conf_item->k, "webserver.api.app_pwhash") == 0;
}

struct conf_item *get_conf_item(struct config *conf, const unsigned int n)
{
	// Sanity check
	if(n > CONFIG_ELEMENTS-1)
	{
		log_err("Config item with index %u requested but we have only %u elements", n, (unsigned int)CONFIG_ELEMENTS-1);
		return NULL;
	}

	// Return n-th config element
	return (struct conf_item *)conf + n;
}

struct conf_item *get_debug_item(struct config *conf, const enum debug_flag debug)
{
	// Sanity check
	if(debug > DEBUG_MAX-1)
	{
		log_err("Debug config item with index %u requested but we have only %i debug elements", debug, DEBUG_MAX-1);
		return NULL;
	}

	// Return n-th config element
	return (struct conf_item *)&conf->debug + debug;
}

unsigned int __attribute__ ((pure)) config_path_depth(char **paths)
{
	// Determine depth of this config path
	for(unsigned int i = 0; i < MAX_CONFIG_PATH_DEPTH; i++)
		if(paths[i] == NULL)
			return i;

	// This should never happen as we have a maximum depth of
	// MAX_CONFIG_PATH_DEPTH
	return MAX_CONFIG_PATH_DEPTH;

}

// Serializes every read-modify-write of the live config: whoever takes a copy
// with duplicate_config() and installs it with replace_config() holds this
// from before the copy until the result is written to disk, so a concurrent
// change cannot be overwritten by an outdated copy. Taken before lock_shm().
// The resolver and housekeeper threads only try it and retry later.
// Recursive, as the cluster takes it around code that takes it again (a
// Teleporter restore, a peer's PATCH)
static pthread_mutex_t config_write_lock;
static pthread_once_t config_write_lock_once = PTHREAD_ONCE_INIT;

static void config_write_lock_init(void)
{
	pthread_mutexattr_t attr;
	pthread_mutexattr_init(&attr);
	pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
	pthread_mutex_init(&config_write_lock, &attr);
	pthread_mutexattr_destroy(&attr);
}

void lock_config(void)
{
	pthread_once(&config_write_lock_once, config_write_lock_init);
	pthread_mutex_lock(&config_write_lock);
}

bool trylock_config(void)
{
	pthread_once(&config_write_lock_once, config_write_lock_init);
	return pthread_mutex_trylock(&config_write_lock) == 0;
}

void unlock_config(void)
{
	pthread_mutex_unlock(&config_write_lock);
}

void duplicate_config(struct config *dst, struct config *src)
{
	// Lock shared memory while we read the (possibly shared) source
	// config. replace_config() frees the previous config under the same
	// lock, so holding it here prevents a use-after-free when another
	// thread swaps the config out while we are still copying its strings.
	lock_shm();

	// Post-processing:
	// Initialize and verify config data
	for(unsigned int i = 0; i < CONFIG_ELEMENTS; i++)
	{
		// Get pointer to memory location of this conf_item (original)
		struct conf_item *conf_item = get_conf_item(src, i);

		// Get pointer to memory location of this conf_item (copy)
		struct conf_item *copy_item = get_conf_item(dst, i);

		// Copy constant/static fields
		memcpy(copy_item, conf_item, sizeof(*conf_item));

		// Duplicate allowed values (if defined)
		// Note: This is no necessary as we simply leave the allowed values
		// object living forever and merely copy the pointer to its heap living
		// space around (it is never freed)
		// if(conf_item->a != NULL) copy_item->a = cJSON_Duplicate(conf_item->a, true);

		// Make a type-dependent copy of the value
		switch(conf_item->t)
		{
			case CONF_BOOL:
			case CONF_INT:
			case CONF_UINT:
			case CONF_UINT16:
			case CONF_LONG:
			case CONF_DOUBLE:
			case CONF_STRING:
			case CONF_PASSWORD: // This is a pseudo-type, it is read-only and cannot be read
			case CONF_ENUM_PTR_TYPE:
			case CONF_ENUM_BUSY_TYPE:
			case CONF_ENUM_BLOCKING_MODE:
			case CONF_ENUM_REFRESH_HOSTNAMES:
			case CONF_ENUM_PRIVACY_LEVEL:
			case CONF_ENUM_LISTENING_MODE:
			case CONF_ENUM_WEB_THEME:
			case CONF_ENUM_TEMP_UNIT:
			case CONF_ENUM_TLS_VERSION:
			case CONF_ENUM_BLOCKING_EDNS_MODE:
			case CONF_ENUM_DESIGNATED_RESOLVER:
			case CONF_STRUCT_IN_ADDR:
			case CONF_STRUCT_IN6_ADDR:
			case CONF_ALL_DEBUG_BOOL:
				// Nothing to do, the memcpy above has already covered this
				break;
			case CONF_STRING_ALLOCATED:
				copy_item->v.s = strdup(conf_item->v.s);
				break;
			case CONF_JSON_STRING_ARRAY:
				copy_item->v.json = cJSON_Duplicate(conf_item->v.json, true);
				break;
		}
	}

	unlock_shm();
}

// True = Identical, False = Different
// Whether this item takes part in cluster synchronization at all. Flagged items
// never do, and neither does one this node could not change if a peer asked it
// to: publishing a value we do not hold would have us take our own value back
// from whoever we told
// Credentials leave a node over an encrypted connection only, so a cluster that
// is not entirely https:// cannot keep them in step at all. Decided from the
// member list rather than per peer: every node then leaves the same items out of
// the fingerprint it publishes, and the nodes can still tell agreement from
// disagreement
// Answered from a flag rather than by walking the member list every time it is
// asked: the list is a cJSON tree another thread replaces and frees, and this
// question is asked once per configuration item on paths that hold no lock
static volatile bool members_all_encrypted = false;

// Recomputed wherever the configuration becomes the live one, under whatever
// lock that path already holds
void config_update_derived(struct config *conf)
{
	const cJSON *members = conf->cluster.members.v.json;
	bool all = cJSON_IsArray(members) && cJSON_GetArraySize(members) > 0;
	const char *plain = NULL;

	for(const cJSON *item = all ? members->child : NULL; item != NULL; item = item->next)
		if(!cJSON_IsString(item) || strncmp(item->valuestring, "https://", 8) != 0)
		{
			all = false;
			if(plain == NULL && cJSON_IsString(item))
				plain = item->valuestring;
		}

	// Asked for and not happening. A password would cross an unencrypted
	// connection to reach that member, so it stays where it is - and saying
	// nothing leaves an administrator believing the nodes share a login
	static bool told = false;
	if(conf->cluster.sync.credentials.v.b && !all && plain != NULL && !told)
	{
		log_warn("cluster: not synchronizing credentials, %s is not https - every member has to be before a password travels",
		         plain);
		told = true;
	}
	else if(all)
		told = false;

	members_all_encrypted = all;
}

static bool encrypted_everywhere(void)
{
	return members_all_encrypted;
}

bool cluster_credentials_syncable(void)
{
	return config.cluster.sync.credentials.v.b && encrypted_everywhere();
}

// The same question with the transport left out of it. What may travel depends
// on the member list, which is itself a setting somebody can change - so a
// fingerprint meant to be compared with an earlier one has to be taken over a
// set that does not move under it
// What the fingerprints cover. FLAG_ENV_VAR is deliberately not part of this:
// whether an item is pinned through the environment is a property of one node,
// so counting it would have two nodes hash different sets of items and never
// agree, however identical their configuration is
// ...and the same for the two halves this node keeps for itself, which are
// compared against this node's own past rather than against a peer - so a
// member list that changes scheme must not move them
bool cluster_hashable_ignoring_transport(const struct conf_item *item)
{
	if(item->f & FLAG_CREDENTIAL)
		// ...and not of it here either. These two fingerprints are what
		// this node compares against its own past to notice that somebody
		// changed something, so a policy switch that moves no value must
		// not move them: it would read as a configuration change and stamp
		// this node as the most recently configured in the cluster
		return !(item->f & (FLAG_API_CLI_READ_ONLY | FLAG_PSEUDO_ITEM));

	return !(item->f & (FLAG_NO_CLUSTER | FLAG_API_CLI_READ_ONLY | FLAG_WRITE_ONLY |
	                    FLAG_PSEUDO_ITEM));
}

// The items this node holds that the cluster hashes but can never move: pinned
// through the environment, so no push in either direction changes them. Two
// nodes differing only here disagree forever, and without naming them the
// administrator is left with a fingerprint mismatch and nothing to act on.
//
// Asked for one fingerprint at a time. The settings and the credentials are
// hashed separately and compared separately, and an item named beside the wrong
// one of them is an explanation for a difference it has no part in
//
// Written as "a.b, c.d", truncated with an ellipsis rather than cut short: this
// travels to the peers and ends up on their screens
void cluster_pinned_items(const bool credentials, char *out, const size_t outlen)
{
	size_t used = 0;
	out[0] = '\0';

	for(unsigned int i = 0; i < CONFIG_ELEMENTS; i++)
	{
		struct conf_item *item = get_conf_item(&config, i);
		if(!config_env_pinned(item) || !cluster_hashable_ignoring_transport(item))
			continue;

		// The two fingerprints are taken over disjoint sets, so an item
		// belongs to whichever of them it is actually in. Naming a
		// credential next to a settings difference explains it with
		// something that is not part of it
		if(!(item->f & FLAG_CREDENTIAL) != !credentials)
			continue;

		// Six bytes are always kept back, so the ellipsis below always
		// has somewhere to go
		const size_t need = strlen(item->k) + (used > 0 ? 2 : 0);
		if(used + need + 6 > outlen)
		{
			strcpy(out + used, used > 0 ? ", ..." : "...");
			return;
		}

		if(used > 0)
		{
			memcpy(out + used, ", ", 2);
			used += 2;
		}
		memcpy(out + used, item->k, strlen(item->k));
		used += strlen(item->k);
		out[used] = '\0';
	}
}

// Is this item forced from outside, so that nothing here or anywhere else can
// move it?
//
// Almost always that is the item's own FLAG_ENV_VAR. The exception is
// `webserver.api.pwhash`, which has no environment variable of its own: it is
// derived from `webserver.api.password` and re-derived at every start, so it is
// as forced as the password is. It must not carry FLAG_ENV_VAR itself - the
// reload path resets any item marked that way whose variable it cannot find,
// which would leave the node with no password at all - so the question is asked
// of the password instead
bool config_env_pinned(const struct conf_item *item)
{
	if(item == &config.webserver.api.pwhash)
		// ...or of the hash, where somebody named it directly. FTL never
		// marks this item itself, but `readEnvValue()` marks whatever the
		// environment names - so `FTLCONF_webserver_api_pwhash` does carry
		// the flag, and asking only about the password read a pinned hash as
		// free to travel: a peer's password replaced it, and it went out to
		// the peers in return
		return (config.webserver.api.password.f & FLAG_ENV_VAR) ||
		       (config.webserver.api.pwhash.f & FLAG_ENV_VAR);

	return item->f & FLAG_ENV_VAR;
}

bool cluster_syncable(const struct conf_item *item)
{
	// The credentials are the one group the administrator decides about. With
	// them synchronized the nodes are interchangeable down to the password;
	// with them local, the shared cluster secret cannot be turned into a
	// login on every node
	if(item->f & FLAG_CREDENTIAL)
	{
		// Write-only is not a reason to leave one out here: the second
		// factor is write-only, and a cluster that synchronizes the
		// password but not the second factor is a cluster where the
		// second factor is skipped by opening the other node instead
		return cluster_credentials_syncable() && !config_env_pinned(item) &&
		       !(item->f & (FLAG_API_CLI_READ_ONLY | FLAG_PSEUDO_ITEM));
	}

	return !config_env_pinned(item) &&
	       !(item->f & (FLAG_NO_CLUSTER | FLAG_API_CLI_READ_ONLY |
	                    FLAG_WRITE_ONLY | FLAG_PSEUDO_ITEM));
}

bool compare_config_item(const enum conf_type t, const union conf_value *val1, const union conf_value *val2)
{
	// Make a type-dependent copy of the value
	switch(t)
	{
		case CONF_BOOL:
		case CONF_INT:
		case CONF_UINT:
		case CONF_UINT16:
		case CONF_LONG:
		case CONF_DOUBLE:
		case CONF_ENUM_PTR_TYPE:
		case CONF_ENUM_BUSY_TYPE:
		case CONF_ENUM_BLOCKING_MODE:
		case CONF_ENUM_REFRESH_HOSTNAMES:
		case CONF_ENUM_PRIVACY_LEVEL:
		case CONF_ENUM_LISTENING_MODE:
		case CONF_ENUM_WEB_THEME:
		case CONF_ENUM_TEMP_UNIT:
		case CONF_ENUM_TLS_VERSION:
		case CONF_ENUM_BLOCKING_EDNS_MODE:
		case CONF_ENUM_DESIGNATED_RESOLVER:
		case CONF_STRUCT_IN_ADDR:
		case CONF_STRUCT_IN6_ADDR:
		case CONF_ALL_DEBUG_BOOL:
			// Compare entire union
			return memcmp(val1, val2, sizeof(*val1)) == 0;
		case CONF_STRING:
		case CONF_STRING_ALLOCATED:
			// Compare strings
			return strcmp(val1->s, val2->s) == 0;
		case CONF_JSON_STRING_ARRAY:
			// Compare JSON object/array
			return cJSON_Compare(val1->json, val2->json, true);
		case CONF_PASSWORD:
			// This is a pseudo item, we assume it has always been changed when
			// it is specified
			return strcmp(val2->s, PASSWORD_VALUE) != 0;
	}
	return false;
}


// Private copy of a string of the running config, to be freed by the caller.
// replace_config() frees the strings under the SHM lock, which this takes
char *copy_config_string(const struct conf_item *item)
{
	lock_shm();
	char *copy = strdup(item->v.s != NULL ? item->v.s : "");
	unlock_shm();
	return copy;
}

void free_config(struct config *conf, const bool terminating)
{
	// Post-processing:
	// Initialize and verify config data
	for(unsigned int i = 0; i < CONFIG_ELEMENTS; i++)
	{
		// Get pointer to memory location of this conf_item
		struct conf_item *conf_item = get_conf_item(conf, i);

		// Free allowed values (if defined)
		// Note: This is no necessary as we simply leave the allowed values
		// object living forever and merely copy the pointer to its heap living
		// space around (it is never freed)
		// if(conf->a != NULL) cJSON_Delete(conf->a);

		// Make a type-dependent copy of the value
		switch(conf_item->t)
		{
			case CONF_BOOL:
			case CONF_INT:
			case CONF_UINT:
			case CONF_UINT16:
			case CONF_LONG:
			case CONF_DOUBLE:
			case CONF_STRING:
			case CONF_PASSWORD: // This is a pseudo item, it cannot be freed
			case CONF_ENUM_PTR_TYPE:
			case CONF_ENUM_BUSY_TYPE:
			case CONF_ENUM_BLOCKING_MODE:
			case CONF_ENUM_REFRESH_HOSTNAMES:
			case CONF_ENUM_PRIVACY_LEVEL:
			case CONF_ENUM_LISTENING_MODE:
			case CONF_ENUM_WEB_THEME:
			case CONF_ENUM_TEMP_UNIT:
			case CONF_ENUM_TLS_VERSION:
			case CONF_ENUM_BLOCKING_EDNS_MODE:
			case CONF_ENUM_DESIGNATED_RESOLVER:
			case CONF_STRUCT_IN_ADDR:
			case CONF_STRUCT_IN6_ADDR:
			case CONF_ALL_DEBUG_BOOL:
				// Nothing to do
				break;
			case CONF_STRING_ALLOCATED:
				free(conf_item->v.s);
				conf_item->v.s = NULL;
				conf_item->t = CONF_STRING; // not allocated anymore
				break;
			case CONF_JSON_STRING_ARRAY:
				// Delete default JSON only when terminating.
				// During config replacements, it is simply
				// handed over from the old to the new config
				// structure to avoid unnecessary memory
				// duplications
				if(terminating)
					cJSON_Delete(conf_item->d.json);
				cJSON_Delete(conf_item->v.json);
				break;
		}
	}
}

void initConfig(struct config *conf)
{
	if(config_initialized)
		return;
	config_initialized = true;

	// struct dns
	conf->dns.upstreams.k = "dns.upstreams";
	conf->dns.upstreams.h = "Upstream DNS Servers to be used by Pi-hole. If this is not set, Pi-hole will not resolve any non-local queries.\n\n Example: [ \"8.8.8.8\", \"127.0.0.1#5335\", \"docker-resolver\" ]";
	conf->dns.upstreams.a = cJSON_CreateStringReference("Array of IP addresses and/or hostnames, optionally with a port (#...)");
	conf->dns.upstreams.t = CONF_JSON_STRING_ARRAY;
	conf->dns.upstreams.d.json = cJSON_CreateArray();
	conf->dns.upstreams.f = FLAG_RESTART_FTL;
	conf->dns.upstreams.c = validate_upstreams;

	conf->dns.fastRetry.k = "dns.fastRetry";
	conf->dns.fastRetry.h = "Retransmission interval (in milliseconds) for unanswered upstream queries. This is disabled by default (0).\n\n Pi-hole forwards a query and then waits for the reply. If either the query or the reply is lost on the way, nothing happens until the client gives up and asks again. Repetitions of a query that is still in flight are attached to the running query instead of being forwarded again, so a client cannot recover such a loss on its own either - only Pi-hole can, by asking upstream once more.\n\n When enabled, the first retransmission is sent after the configured number of milliseconds, the interval doubles for every further attempt, and retransmissions stop as soon as the query is answered or has timed out. Note that DNSSEC validation enables retransmission independently of this setting because an unanswered query would otherwise stall the whole validation chain.";
	conf->dns.fastRetry.a = cJSON_CreateStringReference("0 to disable retransmission, or an integer value between 50 and 10000 (milliseconds)");
	conf->dns.fastRetry.t = CONF_UINT;
	conf->dns.fastRetry.f = FLAG_RESTART_FTL;
	conf->dns.fastRetry.d.ui = 0u;
	conf->dns.fastRetry.c = validate_dns_fastRetry;

	conf->dns.CNAMEdeepInspect.k = "dns.CNAMEdeepInspect";
	conf->dns.CNAMEdeepInspect.h = "Use this option to control deep CNAME inspection. Disabling it might be beneficial for very low-end devices";
	conf->dns.CNAMEdeepInspect.t = CONF_BOOL;
	conf->dns.CNAMEdeepInspect.d.b = true;
	conf->dns.CNAMEdeepInspect.c = validate_stub; // Only type-based checking

	conf->dns.EDNS0ECS.k = "dns.EDNS0ECS";
	conf->dns.EDNS0ECS.h = "Should we overwrite the query source when client information is provided through EDNS0 client subnet (ECS) information? This allows Pi-hole to obtain client IPs even if they are hidden behind the NAT of a router. This feature has been requested and discussed on Discourse where further information how to use it can be found: https://discourse.pi-hole.net/t/support-for-add-subnet-option-from-dnsmasq-ecs-edns0-client-subnet/35940";
	conf->dns.EDNS0ECS.t = CONF_BOOL;
	conf->dns.EDNS0ECS.d.b = true;
	conf->dns.EDNS0ECS.c = validate_stub; // Only type-based checking

	conf->dns.ignoreLocalhost.k = "dns.ignoreLocalhost";
	conf->dns.ignoreLocalhost.h = "Should FTL hide queries made by localhost?";
	conf->dns.ignoreLocalhost.t = CONF_BOOL;
	conf->dns.ignoreLocalhost.d.b = false;
	conf->dns.ignoreLocalhost.c = validate_stub; // Only type-based checking

	conf->dns.showDNSSEC.k = "dns.showDNSSEC";
	conf->dns.showDNSSEC.h = "Should FTL analyze and show internally generated DNSSEC queries?";
	conf->dns.showDNSSEC.t = CONF_BOOL;
	conf->dns.showDNSSEC.d.b = true;
	conf->dns.showDNSSEC.c = validate_stub; // Only type-based checking

	conf->dns.analyzeOnlyAandAAAA.k = "dns.analyzeOnlyAandAAAA";
	conf->dns.analyzeOnlyAandAAAA.h = "Should FTL analyze *only* A and AAAA queries?\n\n Queries of any other type are neither shown nor filtered then. They are answered for blocked domains, too.";
	conf->dns.analyzeOnlyAandAAAA.t = CONF_BOOL;
	conf->dns.analyzeOnlyAandAAAA.d.b = false;
	conf->dns.analyzeOnlyAandAAAA.c = validate_stub; // Only type-based checking

	conf->dns.piholePTR.k = "dns.piholePTR";
	conf->dns.piholePTR.h = "Controls whether and how FTL will reply with for address for which a local interface exists. Changing this setting causes FTL to restart.";
	{
		struct enum_options piholePTR[] =
		{
			{ get_ptr_type_str(PTR_NONE), "Pi-hole will not respond automatically on PTR requests to local interface addresses. Ensure pi.hole and/or hostname records exist elsewhere." },
			{ get_ptr_type_str(PTR_HOSTNAME), "Serve the machine's hostname. The hostname is queried from the kernel through uname(2)->nodename. If the machine has multiple network interfaces, it can also have multiple nodenames. In this case, it is unspecified and up to the kernel which one will be returned. On Linux, the returned string is what has been set using sethostname(2) which is typically what has been set in /etc/hostname." },
			{ get_ptr_type_str(PTR_HOSTNAMEFQDN), "Serve the machine's hostname (see limitations above) as fully qualified domain by adding the local domain. If no local domain has been defined (config option dns.domain.name), FTL tries to query the domain name from the kernel using getdomainname(2). If this fails, FTL appends \".no_fqdn_available\" to the hostname." },
			{ get_ptr_type_str(PTR_PIHOLE), "Respond with \"pi.hole\"." }
		};
		CONFIG_ADD_ENUM_OPTIONS(conf->dns.piholePTR.a, piholePTR);
	}
	conf->dns.piholePTR.t = CONF_ENUM_PTR_TYPE;
	conf->dns.piholePTR.d.ptr_type = PTR_PIHOLE;
	conf->dns.piholePTR.f = FLAG_RESTART_FTL;
	conf->dns.piholePTR.c = validate_stub; // Only type-based checking

	conf->dns.replyWhenBusy.k = "dns.replyWhenBusy";
	conf->dns.replyWhenBusy.h = "How should FTL handle queries when the gravity database is not available?";
	{
		struct enum_options replyWhenBusy[] =
		{
			{ get_busy_reply_str(BUSY_BLOCK), "Block all queries when the database is busy." },
			{ get_busy_reply_str(BUSY_ALLOW), "Allow all queries when the database is busy." },
			{ get_busy_reply_str(BUSY_REFUSE), "Refuse all queries which arrive while the database is busy." },
			{ get_busy_reply_str(BUSY_DROP), "Just drop the queries, i.e., never reply to them at all. Despite \"REFUSE\" sounding similar to \"DROP\", it turned out that many clients will just immediately retry, causing up to several thousands of queries per second. This does not happen in \"DROP\" mode." }
		};
		CONFIG_ADD_ENUM_OPTIONS(conf->dns.replyWhenBusy.a, replyWhenBusy);
	}
	conf->dns.replyWhenBusy.t = CONF_ENUM_BUSY_TYPE;
	conf->dns.replyWhenBusy.d.busy_reply = BUSY_ALLOW;
	conf->dns.replyWhenBusy.c = validate_stub; // Only type-based checking

	conf->dns.blockTTL.k = "dns.blockTTL";
	conf->dns.blockTTL.h = "FTL's internal TTL to be handed out for blocked queries in seconds. This settings allows users to select a value different from the dnsmasq config option local-ttl. This is useful in context of locally used hostnames that are known to stay constant over long times (printers, etc.).\n\n Note that large values may render whitelisting ineffective due to client-side caching of blocked queries.";
	conf->dns.blockTTL.a = cJSON_CreateStringReference("A positive integer value in seconds");
	conf->dns.blockTTL.t = CONF_UINT;
	conf->dns.blockTTL.d.ui = 2;
	conf->dns.blockTTL.c = validate_stub; // Only type-based checking

	conf->dns.hosts.k = "dns.hosts";
	conf->dns.hosts.h = "Array of custom DNS records\n\n Example: [ \"127.0.0.1 mylocal\", \"192.168.0.1 therouter\" ]";
	conf->dns.hosts.a = cJSON_CreateStringReference("Array of custom DNS records each one in HOSTS form: \"IP HOSTNAME [HOSTNAME ...]\"");
	conf->dns.hosts.t = CONF_JSON_STRING_ARRAY;
	conf->dns.hosts.d.json = cJSON_CreateArray();
	conf->dns.hosts.c = validate_dns_hosts;

	conf->dns.domainNeeded.k = "dns.domainNeeded";
	conf->dns.domainNeeded.h = "If set, queries for plain names, without dots or domain parts, are never forwarded to upstream nameservers";
	conf->dns.domainNeeded.t = CONF_BOOL;
	conf->dns.domainNeeded.f = FLAG_RESTART_FTL;
	conf->dns.domainNeeded.d.b = false;
	conf->dns.domainNeeded.c = validate_stub; // Only type-based checking

	conf->dns.expandHosts.k = "dns.expandHosts";
	conf->dns.expandHosts.h = "If set, the domain is added to simple names (without a period) in /etc/hosts in the same way as for DHCP-derived names";
	conf->dns.expandHosts.t = CONF_BOOL;
	conf->dns.expandHosts.f = FLAG_RESTART_FTL;
	conf->dns.expandHosts.d.b = false;
	conf->dns.expandHosts.c = validate_stub; // Only type-based checking

	conf->dns.bogusPriv.k = "dns.bogusPriv";
	conf->dns.bogusPriv.h = "Should all reverse lookups for private IP ranges (i.e., 192.168.x.y, etc) which are not found in /etc/hosts or the DHCP leases file be answered with \"no such domain\" rather than being forwarded upstream?";
	conf->dns.bogusPriv.t = CONF_BOOL;
	conf->dns.bogusPriv.f = FLAG_RESTART_FTL;
	conf->dns.bogusPriv.d.b = true;
	conf->dns.bogusPriv.c = validate_stub; // Only type-based checking

	conf->dns.dnssec.k = "dns.dnssec";
	conf->dns.dnssec.h = "Validate DNS replies using DNSSEC?";
	conf->dns.dnssec.t = CONF_BOOL;
	conf->dns.dnssec.f = FLAG_RESTART_FTL;
	conf->dns.dnssec.c = validate_stub; // Only type-based checking
	conf->dns.dnssec.d.b = false;

	conf->dns.interface.k = "dns.interface";
	conf->dns.interface.h = "Interface to use for DNS (see also dns.listeningMode) and DHCP (if enabled). Leave empty for auto-detection.";
	conf->dns.interface.a = cJSON_CreateStringReference("a valid interface name");
	conf->dns.interface.t = CONF_STRING;
	conf->dns.interface.f = FLAG_RESTART_FTL | FLAG_NO_CLUSTER;
	conf->dns.interface.d.s = (char*)"";
	conf->dns.interface.c = validate_str_no_newline;

	conf->dns.hostRecord.k = "dns.hostRecord";
	conf->dns.hostRecord.h = "Add an A, AAAA and PTR record to the DNS. This adds a singular name to the DNS with associated IPv4 (A) and IPv6 (AAAA) records\n\n Example: \"laptop,laptop.lan,192.168.0.1,1234::100\"";
	conf->dns.hostRecord.a = cJSON_CreateStringReference("A string in the format \"<name>[,<name>....],[<IPv4-address>],[<IPv6-address>][,<TTL>]\"");
	conf->dns.hostRecord.t = CONF_STRING;
	conf->dns.hostRecord.f = FLAG_RESTART_FTL;
	conf->dns.hostRecord.d.s = (char*)"";
	conf->dns.hostRecord.c = validate_str_no_newline;

	conf->dns.listeningMode.k = "dns.listeningMode";
	conf->dns.listeningMode.h = "Pi-hole interface listening modes";
	{
		struct enum_options listeningMode[] =
		{
			{ get_listeningMode_str(LISTEN_LOCAL), "Allow only local requests. This setting accepts DNS queries only from hosts whose address is on a local subnet, i.e., a subnet for which an interface exists on the server. It is intended to be set as a default on installation, to allow unconfigured installations to be useful but also safe from being used for DNS amplification attacks if (accidentally) running public." },
			{ get_listeningMode_str(LISTEN_SINGLE), "Permit all origins, accept only on the specified interface. Respond only to queries arriving on the specified interface. The loopback (lo) interface is automatically added to the list of interfaces to use when this option is used. Make sure your Pi-hole is properly firewalled!" },
			{ get_listeningMode_str(LISTEN_BIND), "By default, FTL binds the wildcard address. If this is not what you want, you can use this option as it forces FTL to really bind only the interfaces it is listening on. Note that this may result in issues when the interface may go down (cable unplugged, etc.). About the only time when this is useful is when running another nameserver on the same port on the same machine. This may also happen if you run a virtualization API such as libvirt. When this option is used, IP alias interface labels (e.g. enp2s0:0) are checked rather than interface names." },
			{ get_listeningMode_str(LISTEN_ALL), "Permit all origins, accept on all interfaces. Make sure your Pi-hole is properly firewalled! This truly allows any traffic to be replied to and is a dangerous thing to do as your Pi-hole could become an open resolver. You should always ask yourself if the first option doesn't work for you as well." },
			{ get_listeningMode_str(LISTEN_NONE), "Do not add any configuration concerning the listening mode to the dnsmasq configuration file. This is useful if you want to manually configure the listening mode in auxiliary configuration files. This option is really meant for advanced users only, support for this option may be limited." }
		};
		CONFIG_ADD_ENUM_OPTIONS(conf->dns.listeningMode.a, listeningMode);
	}
	conf->dns.listeningMode.t = CONF_ENUM_LISTENING_MODE;
	conf->dns.listeningMode.f = FLAG_RESTART_FTL | FLAG_NO_CLUSTER;
	conf->dns.listeningMode.d.listeningMode = LISTEN_LOCAL;
	conf->dns.listeningMode.c = validate_stub; // Only type-based checking

	conf->dns.queryLogging.k = "dns.queryLogging";
	conf->dns.queryLogging.h = "Log DNS queries and replies to pihole.log, or to syslog if files.log.dnsmasq is empty";
	conf->dns.queryLogging.t = CONF_BOOL;
	conf->dns.queryLogging.f = FLAG_RESTART_FTL;
	conf->dns.queryLogging.d.b = true;
	conf->dns.queryLogging.c = validate_stub; // Only type-based checking

	conf->dns.cnameRecords.k = "dns.cnameRecords";
	conf->dns.cnameRecords.h = "List of CNAME records which indicate that <cname> is really <target>. If the <TTL> is given, it overwrites the value of local-ttl";
	conf->dns.cnameRecords.a = cJSON_CreateStringReference("Array of CNAMEs, each one in the following form: \"<cname>,<target>[,<TTL>]\"");
	conf->dns.cnameRecords.t = CONF_JSON_STRING_ARRAY;
	conf->dns.cnameRecords.f = FLAG_RESTART_FTL;
	conf->dns.cnameRecords.d.json = cJSON_CreateArray();
	conf->dns.cnameRecords.c = validate_dns_cnames;

	conf->dns.port.k = "dns.port";
	conf->dns.port.h = "Port used by the DNS server";
	conf->dns.port.a = cJSON_CreateStringReference("Any available valid (1 - 65535) port number");
	conf->dns.port.t = CONF_UINT16;
	conf->dns.port.f = FLAG_RESTART_FTL | FLAG_NO_CLUSTER;
	conf->dns.port.d.u16 = 53u;
	conf->dns.port.c = validate_stub; // Only type-based checking

	conf->dns.localise.k = "dns.localise";
	conf->dns.localise.h = "Enable/Disable the localise-queries option of dnsmasq. When this setting is disabled dnsmasq will return all possible values for local DNS Records. Enabled by default";
	conf->dns.localise.t = CONF_BOOL;
	conf->dns.localise.f = FLAG_RESTART_FTL;
	conf->dns.localise.d.b = true;
	conf->dns.localise.c = validate_stub; // Only type-based checking

	conf->dns.revServers.k = "dns.revServers";
	conf->dns.revServers.h = "Reverse server (formerly called \"conditional forwarding\")\n\n If not configured as your DHCP server, Pi-hole typically won't be able to determine the names of devices on your local network. As a result, tables such as Top Clients will only show IP addresses.\n\n One solution for this is to configure Pi-hole to forward these requests to your DHCP server (most likely your router), but only for devices on your home network. To configure this we will need to know the IP address of your DHCP server and which addresses belong to your local network.\n\n Example: [ \"true,192.168.0.0/24,192.168.0.1,fritz.box\" ]";
	conf->dns.revServers.a = cJSON_CreateStringReference("Array of reverse servers each one in the following form:\n\n \"<enabled>,<ip-address>[/<prefix-len>],<server>[#<port>][,<domain>]\"\n\nExplanation of individual components:\n\n - \"<enabled>\": either \"true\" or \"false\"\n\n - \"<ip-address>[/<prefix-len>]\": Address range for the reverse server feature in CIDR notation. If the prefix length is omitted, either 32 (IPv4) or 128 (IPv6) are substituted (exact address match). This is almost certainly not what you want here.\n Example: \"192.168.0.0/24\" for the range 192.168.0.1 - 192.168.0.255\n\n - \"<server>[#<port>]\": Target server to be used for the reverse server feature\n Example: \"192.168.0.1#53\"\n\n - \"<domain>\": Domain used for the reverse server feature (e.g., \"fritz.box\")\n Example: \"fritz.box\"");
	conf->dns.revServers.t = CONF_JSON_STRING_ARRAY;
	conf->dns.revServers.d.json = cJSON_CreateArray();
	conf->dns.revServers.c = validate_dns_revServers;
	conf->dns.revServers.f = FLAG_RESTART_FTL;

	conf->dns.upstreamCA.k = "dns.upstreamCA";
	conf->dns.upstreamCA.h = "Path to a CA certificate bundle used to verify encrypted upstream servers (DoT/DoH). If left empty, the system default trust store is used. Only relevant when at least one dns.upstreams entry uses an encrypted scheme (tls://, https://, h3://, doq:// or quic://).";
	conf->dns.upstreamCA.a = cJSON_CreateStringReference("A path to a PEM CA bundle, or empty for the system default trust store");
	conf->dns.upstreamCA.t = CONF_STRING;
	conf->dns.upstreamCA.d.s = (char*)"";
	conf->dns.upstreamCA.f = FLAG_RESTART_FTL | FLAG_NO_CLUSTER;
	conf->dns.upstreamCA.c = validate_filepath_empty;

	conf->dns.doh.k = "dns.doh";
	conf->dns.doh.h = "Enable the inbound DNS-over-HTTPS (DoH) server. When enabled, FTL answers DoH queries (RFC 8484: an HTTP POST with an application/dns-message body, or a GET with a base64url-encoded ?dns= parameter, to /dns-query) on the Pi-hole HTTPS webserver, letting downstream clients use this Pi-hole directly as their encrypted resolver. This requires a TLS-enabled webserver.port (e.g. \"443s\") with a valid certificate, see config option webserver.port.";
	conf->dns.doh.t = CONF_BOOL;
	conf->dns.doh.d.b = true;
	conf->dns.doh.f = FLAG_RESTART_FTL;
	conf->dns.doh.c = validate_stub;

	conf->dns.dohReverseProxy.k = "dns.dohReverseProxy";
	conf->dns.dohReverseProxy.h = "Serve DoH to a trusted reverse proxy that terminates TLS in front of Pi-hole. The client-facing connection stays HTTPS; the proxy handles the encryption and forwards plain HTTP to Pi-hole. This requires the proxy to be listed in webserver.trustedProxies and to announce the client's TLS, in a PROXY protocol v2 header (e.g., HAProxy with send-proxy-v2-ssl) or with X-Forwarded-Proto (e.g., nginx, Traefik or Caddy): only such a proxy is believed, and the client address it announces is used to attribute the query. Any other plain HTTP request is still refused, so enabling this alone never exposes DNS queries in cleartext.\n\n The proxy has to connect to a webserver.port entry without the redirect flag (r), as a redirect port answers a request that announces its TLS in X-Forwarded-Proto with a redirect.";
	conf->dns.dohReverseProxy.t = CONF_BOOL;
	conf->dns.dohReverseProxy.d.b = false;
	conf->dns.dohReverseProxy.f = FLAG_RESTART_FTL;
	conf->dns.dohReverseProxy.c = validate_stub;

	conf->dns.dot.k = "dns.dot";
	conf->dns.dot.h = "Enable the inbound DNS-over-TLS (DoT) server on port 853. When enabled, FTL terminates DoT connections directly (RFC 7858) so downstream clients can use this Pi-hole as their encrypted resolver. Requires a valid TLS certificate (the same one configured for the webserver).";
	conf->dns.dot.t = CONF_BOOL;
	conf->dns.dot.d.b = true;
	conf->dns.dot.f = FLAG_RESTART_FTL;
	conf->dns.dot.c = validate_stub;

	conf->dns.doq.k = "dns.doq";
	conf->dns.doq.h = "Enable the inbound DNS-over-QUIC (DoQ) server on UDP port 853. When enabled, FTL terminates DoQ connections directly (RFC 9250) so downstream clients can use this Pi-hole as their encrypted resolver. DoQ carries DNS on QUIC streams and shares port number 853 with DoT without colliding (UDP vs. TCP). Requires a valid TLS certificate (the same one configured for the webserver) and an FTL built with QUIC support.";
	conf->dns.doq.t = CONF_BOOL;
	conf->dns.doq.d.b = true;
	conf->dns.doq.f = FLAG_RESTART_FTL;
	conf->dns.doq.c = validate_stub;

	conf->dns.tcpLimit.k = "dns.tcpLimit";
	conf->dns.tcpLimit.h = "How many TCP connections can be served at the same time? This also limits concurrent DNS-over-TLS and DNS-over-HTTPS queries.";
	conf->dns.tcpLimit.a = cJSON_CreateStringReference("A positive integer value up to 65535");
	conf->dns.tcpLimit.t = CONF_UINT;
	conf->dns.tcpLimit.f = FLAG_RESTART_FTL;
	conf->dns.tcpLimit.d.ui = 60;
	conf->dns.tcpLimit.c = validate_tcp_limit;

	// sub-struct dns.cache
	conf->dns.domain.name.k = "dns.domain.name";
	conf->dns.domain.name.h = "The DNS domain used by your Pi-hole.\n\n This DNS domain is purely local. FTL may answer queries from its local cache and configuration but *never* forwards any requests upstream *unless* you have configured a dns.revServer exactly for this domain. In the latter case, all queries for this domain are sent exclusively to this server (including reverse lookups).\n\n For DHCP, this has two effects; firstly it causes the DHCP server to return the domain to any hosts which request it, and secondly it sets the domain which it is legal for DHCP-configured hosts to claim. The intention is to constrain hostnames so that an untrusted host on the LAN cannot advertise its name via DHCP as e.g. \"google.com\" and capture traffic not meant for it. If no domain suffix is specified, then any DHCP hostname with a domain part (ie with a period) will be disallowed and logged. If a domain is specified, then hostnames with a domain part are allowed, provided the domain part matches the suffix. In addition, when a suffix is set then hostnames without a domain part have the suffix added as an optional domain part. For instance, we can set domain=mylab.com and have a machine whose DHCP hostname is \"laptop\". The IP address for that machine is available both as \"laptop\" and \"laptop.mylab.com\".\n\n You can disable setting a domain by setting this option to an empty string.";
	conf->dns.domain.name.a = cJSON_CreateStringReference("Any valid domain");
	conf->dns.domain.name.t = CONF_STRING;
	conf->dns.domain.name.f = FLAG_RESTART_FTL;
	conf->dns.domain.name.d.s = (char*)"lan";
	conf->dns.domain.name.c = validate_dns_domain;

	conf->dns.domain.local.k = "dns.domain.local";
	conf->dns.domain.local.h = "If set, the domain configured by dns.domain.name is considered local and queries for this domain are never forwarded upstream unless a dns.revServer is configured for this domain.\n\n If unset, queries for this domain are forwarded upstream to (possibly public) server which is probably not what you want *unless* you have added extra configuration for this domain *or* your upstream servers are able to handle local domains (e.g., router).";
	conf->dns.domain.local.t = CONF_BOOL;
	conf->dns.domain.local.f = FLAG_RESTART_FTL;
	conf->dns.domain.local.d.b = true;
	conf->dns.domain.local.c = validate_stub; // Only type-based checking

	// sub-struct dns.cache
	conf->dns.cache.size.k = "dns.cache.size";
	conf->dns.cache.size.h = "Cache size of the DNS server. Note that expiring cache entries naturally make room for new insertions over time.\n\nSetting this number too high will have an adverse effect as not only more space is needed, but also lookup speed gets degraded in the 10,000+ range. dnsmasq may issue a warning when you go beyond 10,000+ cache entries. With dns.dnssec enabled, the cache has at least 150 entries.";
	conf->dns.cache.size.a = cJSON_CreateStringReference("A positive integer value");
	conf->dns.cache.size.t = CONF_UINT;
	conf->dns.cache.size.f = FLAG_RESTART_FTL | FLAG_NO_CLUSTER;
	conf->dns.cache.size.d.ui = 10000u;
	conf->dns.cache.size.c = validate_stub; // Only type-based checking

	conf->dns.cache.optimizer.k = "dns.cache.optimizer";
	conf->dns.cache.optimizer.h = "Query cache optimizer: If a DNS name exists in the cache, but its time-to-live has expired only recently, the data will be used anyway (a refreshing from upstream is triggered). This can improve DNS query delays especially over unreliable Internet connections. This feature comes at the expense of possibly sometimes returning out-of-date data and less efficient cache utilization, since old data cannot be flushed when its TTL expires, so the cache becomes mostly least-recently-used. To mitigate issues caused by massively outdated DNS replies, the maximum overaging of cached records is limited. We strongly recommend staying below 86400 (1 day) with this option.\n\n Setting the TTL excess time to zero will serve stale cache data regardless how long it has expired. This is not recommended as it may lead to stale data being served for a long time. Setting this option to any negative value will disable this feature altogether.";
	conf->dns.cache.optimizer.a = cJSON_CreateStringReference("A positive integer value in seconds, or any negative to disable this feature");
	conf->dns.cache.optimizer.t = CONF_INT;
	conf->dns.cache.optimizer.f = FLAG_RESTART_FTL;
	conf->dns.cache.optimizer.d.i = 3600u;
	conf->dns.cache.optimizer.c = validate_stub; // Only type-based checking

	conf->dns.cache.upstreamBlockedTTL.k = "dns.cache.upstreamBlockedTTL";
	conf->dns.cache.upstreamBlockedTTL.h = "This setting allows you to specify the TTL used for queries blocked upstream. Once the TTL expires, the query will be forwarded to the upstream server again to check if the block is still valid. Defaults to caching for one day (86400 seconds). Setting this value to zero disables caching of queries blocked upstream.";
	conf->dns.cache.upstreamBlockedTTL.a = cJSON_CreateStringReference("A positive integer value in seconds, or zero to disable caching of upstream blocked queries");
	conf->dns.cache.upstreamBlockedTTL.t = CONF_UINT;
	conf->dns.cache.upstreamBlockedTTL.d.ui = 86400;
	conf->dns.cache.upstreamBlockedTTL.c = validate_stub; // Only type-based checking

	conf->dns.cache.rrtype.k = "dns.cache.rrtype";
	conf->dns.cache.rrtype.h = "This is dnsmasq's --cache-rr option, which allows you to define which DNS record types should be cached by PiHole. This option can take a comma-separated list of RR-types as input. The default value ANY caches all record types.";
	conf->dns.cache.rrtype.a = cJSON_CreateStringReference("Valid DNS record types in the following form: <rrtype>[,<rrtype>...]");
	conf->dns.cache.rrtype.t = CONF_STRING;
	conf->dns.cache.rrtype.f = FLAG_RESTART_FTL;
	conf->dns.cache.rrtype.d.s = (char*)"ANY";
	conf->dns.cache.rrtype.c = validate_str_no_newline;

	// sub-struct dns.blocking
	conf->dns.blocking.active.k = "dns.blocking.active";
	conf->dns.blocking.active.h = "Should FTL block queries?\n\n A temporary status set with a timer is kept in memory only and ends when FTL restarts. If the requested mode is the one this setting already holds, the setting is changed to the opposite mode, which applies once the timer has elapsed.\n\n The status of individual clients and groups is kept in memory as well. It has no effect while blocking is disabled without a timer.";
	conf->dns.blocking.active.t = CONF_BOOL;
	// Each node's own, as a timed status lives in this node's memory only:
	// "Disable blocking" has to reach the same nodes with a timer and without
	conf->dns.blocking.active.f = FLAG_NO_CLUSTER;
	conf->dns.blocking.active.d.b = true;
	conf->dns.blocking.active.c = validate_stub; // Only type-based checking

	conf->dns.blocking.mode.k = "dns.blocking.mode";
	conf->dns.blocking.mode.h = "How should FTL reply to blocked queries?";
	{
		struct enum_options blockingmode[] =
		{
			{ get_blocking_mode_str(MODE_NULL), "In NULL mode, which is both the default and recommended mode for Pi-hole FTLDNS, blocked queries will be answered with the \"unspecified address\" (0.0.0.0 or ::). The \"unspecified address\" is a reserved IP address specified by RFC 4291 - IP Version 6 Addressing Architecture, section 2.5.2." },
			{ get_blocking_mode_str(MODE_IP_NODATA_AAAA), "In IP-NODATA-AAAA mode, blocked queries will be answered with the local IPv4 addresses of your Pi-hole. Blocked AAAA queries will be answered with NODATA-IPV6 and clients will only try to reach your Pi-hole over its static IPv4 address." },
			{ get_blocking_mode_str(MODE_IP), "In IP mode, blocked queries will be answered with the local IP addresses of your Pi-hole." },
			{ get_blocking_mode_str(MODE_NX), "In NXDOMAIN mode, blocked queries will be answered with an empty response (i.e., there won't be an answer section) and status NXDOMAIN. A NXDOMAIN response should indicate that there is no such domain to the client making the query." },
			{ get_blocking_mode_str(MODE_NODATA), "In NODATA mode, blocked queries will be answered with an empty response (no answer section) and status NODATA. A NODATA response indicates that the domain exists, but there is no record for the requested query type." }
		};
		CONFIG_ADD_ENUM_OPTIONS(conf->dns.blocking.mode.a, blockingmode);
	}
	conf->dns.blocking.mode.t = CONF_ENUM_BLOCKING_MODE;
	conf->dns.blocking.mode.d.blocking_mode = MODE_NULL;
	conf->dns.blocking.mode.c = validate_stub; // Only type-based checking

	conf->dns.blocking.edns.k = "dns.blocking.edns";
	conf->dns.blocking.edns.h = "Should FTL enrich blocked replies with EDNS0 information?";
	{
		struct enum_options blocking_edns[] =
		{
			{ get_edns_mode_str(EDNS_MODE_NONE), "In NONE mode, no additional EDNS information is added to blocked queries" },
			{ get_edns_mode_str(EDNS_MODE_CODE), "In CODE mode, blocked queries will be enriched with EDNS info-code BLOCKED (15)" },
			{ get_edns_mode_str(EDNS_MODE_TEXT), "In TEXT mode, blocked queries will be enriched with EDNS info-code BLOCKED (15) and a text message describing the reason for the block" }
		};
		CONFIG_ADD_ENUM_OPTIONS(conf->dns.blocking.edns.a, blocking_edns);
	}
	conf->dns.blocking.edns.t = CONF_ENUM_BLOCKING_EDNS_MODE;
	conf->dns.blocking.edns.d.edns_mode = EDNS_MODE_TEXT;
	conf->dns.blocking.edns.c = validate_stub; // Only type-based checking

	// sub-struct dns.special_domains
	conf->dns.specialDomains.mozillaCanary.k = "dns.specialDomains.mozillaCanary";
	conf->dns.specialDomains.mozillaCanary.h = "Should Pi-hole always reply with NXDOMAIN to A and AAAA queries of use-application-dns.net to disable Firefox automatic DNS-over-HTTP?\n\n This follows the recommendation on https://support.mozilla.org/en-US/kb/configuring-networks-disable-dns-over-https";
	conf->dns.specialDomains.mozillaCanary.t = CONF_BOOL;
	conf->dns.specialDomains.mozillaCanary.d.b = true;
	conf->dns.specialDomains.mozillaCanary.c = validate_stub; // Only type-based checking

	conf->dns.specialDomains.iCloudPrivateRelay.k = "dns.specialDomains.iCloudPrivateRelay";
	conf->dns.specialDomains.iCloudPrivateRelay.h = "Should Pi-hole always reply with NXDOMAIN to A and AAAA queries of mask.icloud.com and mask-h2.icloud.com to disable Apple's iCloud Private Relay to prevent Apple devices from bypassing Pi-hole?\n\n This follows the recommendation on https://developer.apple.com/support/prepare-your-network-for-icloud-private-relay";
	conf->dns.specialDomains.iCloudPrivateRelay.t = CONF_BOOL;
	conf->dns.specialDomains.iCloudPrivateRelay.d.b = true;
	conf->dns.specialDomains.iCloudPrivateRelay.c = validate_stub; // Only type-based checking

	conf->dns.specialDomains.designatedResolver.k = "dns.specialDomains.designatedResolver";
	conf->dns.specialDomains.designatedResolver.h = "How to answer the resolver.arpa zone, which devices use to find encrypted DNS servers (RFC 9462).";
	{
		struct enum_options designatedResolver[] =
		{
			{ get_designated_resolver_mode_str(DESIGNATED_RESOLVER_FORWARD), "Forward to upstream servers (devices may bypass Pi-hole)" },
			{ get_designated_resolver_mode_str(DESIGNATED_RESOLVER_BLOCK), "Reply with an empty answer" },
			{ get_designated_resolver_mode_str(DESIGNATED_RESOLVER_SYNTHESIZE), "Advertise Pi-hole's own encrypted DNS. Most devices ignore it, as Pi-hole's certificate has no IP address" }
		};
		CONFIG_ADD_ENUM_OPTIONS(conf->dns.specialDomains.designatedResolver.a, designatedResolver);
	}
	conf->dns.specialDomains.designatedResolver.t = CONF_ENUM_DESIGNATED_RESOLVER;
	conf->dns.specialDomains.designatedResolver.d.designated_resolver_mode = DESIGNATED_RESOLVER_BLOCK;
	conf->dns.specialDomains.designatedResolver.c = validate_stub; // Only type-based checking

	// sub-struct dns.reply_addr
	conf->dns.reply.host.force4.k = "dns.reply.host.force4";
	conf->dns.reply.host.force4.h = "Use a specific IPv4 address for the Pi-hole host? By default, FTL determines the address of the interface a query arrived on and uses this address for replying to A queries with the most suitable address for the requesting client.\n\n This setting can be used to use a fixed, rather than the dynamically obtained, address when Pi-hole responds to the following names:\n - \"pi.hole\"\n - \"<the device's hostname>\"\n - \"pi.hole.<local domain>\"\n - \"<the device's hostname>.<local domain>\"";
	conf->dns.reply.host.force4.t = CONF_BOOL;
	conf->dns.reply.host.force4.f = FLAG_NO_CLUSTER;
	conf->dns.reply.host.force4.d.b = false;
	conf->dns.reply.host.force4.c = validate_stub; // Only type-based checking

	conf->dns.reply.host.v4.k = "dns.reply.host.IPv4";
	conf->dns.reply.host.v4.h = "Custom IPv4 address for the Pi-hole host";
	conf->dns.reply.host.v4.a = cJSON_CreateStringReference("A valid IPv4 address or empty string (\"\")");
	conf->dns.reply.host.v4.t = CONF_STRUCT_IN_ADDR;
	conf->dns.reply.host.v4.f = FLAG_NO_CLUSTER;
	memset(&conf->dns.reply.host.v4.d.in_addr, 0, sizeof(struct in_addr));
	conf->dns.reply.host.v4.c = validate_stub; // Only type-based checking

	conf->dns.reply.host.force6.k = "dns.reply.host.force6";
	conf->dns.reply.host.force6.h = "Use a specific IPv6 address for the Pi-hole host? See description for the IPv4 variant above for further details.";
	conf->dns.reply.host.force6.t = CONF_BOOL;
	conf->dns.reply.host.force6.f = FLAG_NO_CLUSTER;
	conf->dns.reply.host.force6.d.b = false;
	conf->dns.reply.host.force6.c = validate_stub; // Only type-based checking

	conf->dns.reply.host.v6.k = "dns.reply.host.IPv6";
	conf->dns.reply.host.v6.h = "Custom IPv6 address for the Pi-hole host";
	conf->dns.reply.host.v6.a = cJSON_CreateStringReference("A valid IPv6 address or empty string (\"\")");
	conf->dns.reply.host.v6.t = CONF_STRUCT_IN6_ADDR;
	conf->dns.reply.host.v6.f = FLAG_NO_CLUSTER;
	memset(&conf->dns.reply.host.v6.d.in6_addr, 0, sizeof(struct in6_addr));
	conf->dns.reply.host.v6.c = validate_stub; // Only type-based checking

	// sub-struct dns.reply.blocking
	conf->dns.reply.blocking.force4.k = "dns.reply.blocking.force4";
	conf->dns.reply.blocking.force4.h = "Use a specific IPv4 address in IP blocking mode? By default, FTL determines the address of the interface a query arrived on and uses this address for replying to A queries with the most suitable address for the requesting client.\n\n This setting can be used to use a fixed, rather than the dynamically obtained, address when Pi-hole responds in the following cases:\n - IP blocking mode is used and this query is to be blocked\n - regular expressions with the ;reply=IP regex extension.";
	conf->dns.reply.blocking.force4.t = CONF_BOOL;
	conf->dns.reply.blocking.force4.f = FLAG_NO_CLUSTER;
	conf->dns.reply.blocking.force4.d.b = false;
	conf->dns.reply.blocking.force4.c = validate_stub; // Only type-based checking

	conf->dns.reply.blocking.v4.k = "dns.reply.blocking.IPv4";
	conf->dns.reply.blocking.v4.h = "Custom IPv4 address for IP blocking mode";
	conf->dns.reply.blocking.v4.a = cJSON_CreateStringReference("A valid IPv4 address or empty string (\"\")");
	conf->dns.reply.blocking.v4.t = CONF_STRUCT_IN_ADDR;
	conf->dns.reply.blocking.v4.f = FLAG_NO_CLUSTER;
	memset(&conf->dns.reply.blocking.v4.d.in_addr, 0, sizeof(struct in_addr));
	conf->dns.reply.blocking.v4.c = validate_stub; // Only type-based checking

	conf->dns.reply.blocking.force6.k = "dns.reply.blocking.force6";
	conf->dns.reply.blocking.force6.h = "Use a specific IPv6 address in IP blocking mode? See description for the IPv4 variant above for further details.";
	conf->dns.reply.blocking.force6.t = CONF_BOOL;
	conf->dns.reply.blocking.force6.f = FLAG_NO_CLUSTER;
	conf->dns.reply.blocking.force6.d.b = false;
	conf->dns.reply.blocking.force6.c = validate_stub; // Only type-based checking

	conf->dns.reply.blocking.v6.k = "dns.reply.blocking.IPv6";
	conf->dns.reply.blocking.v6.h = "Custom IPv6 address for IP blocking mode";
	conf->dns.reply.blocking.v6.a = cJSON_CreateStringReference("A valid IPv6 address or empty string (\"\")");
	conf->dns.reply.blocking.v6.t = CONF_STRUCT_IN6_ADDR;
	conf->dns.reply.blocking.v6.f = FLAG_NO_CLUSTER;
	memset(&conf->dns.reply.blocking.v6.d.in6_addr, 0, sizeof(struct in6_addr));
	conf->dns.reply.blocking.v6.c = validate_stub; // Only type-based checking

	// sub-struct dns.rate_limit
	conf->dns.rateLimit.count.k = "dns.rateLimit.count";
	conf->dns.rateLimit.count.h = "Rate-limited queries are answered with a REFUSED reply and not further processed by FTL.\n\n The default settings for FTL's rate-limiting are to permit no more than 1000 queries in 60 seconds. Both numbers can be customized independently. It is important to note that rate-limiting is happening on a per-client basis. Other clients can continue to use FTL while rate-limited clients are short-circuited at the same time.\n\n For this setting, both numbers, the maximum number of queries within a given time, and the length of the time interval (seconds) have to be specified. For instance, if you want to set a rate limit of 1 query per hour, the option should look like dns.rateLimit.count=1 and dns.rateLimit.interval=3600. The time interval is relative to when FTL has finished starting (start of the daemon + possible delay by DELAY_STARTUP) then it will advance in steps of the rate-limiting interval. If a client reaches the maximum number of queries it will be blocked until the end of the current interval. This will be logged to /var/log/pihole/FTL.log, e.g. Rate-limiting 10.0.1.39 for at least 44 seconds. If the client continues to send queries while being blocked already and this number of queries during the blocking exceeds the limit the client will continue to be blocked until the end of the next interval (FTL.log will contain lines like Still rate-limiting 10.0.1.39 as it made additional 5007 queries). As soon as the client requests less than the set limit, it will be unblocked (Ending rate-limitation of 10.0.1.39).\n\n Rate-limiting may be disabled altogether by setting both values to zero (this results in the same behavior as before FTL v5.7).\n\n How many queries are permitted...";
	conf->dns.rateLimit.count.a = cJSON_CreateStringReference("A positive integer value");
	conf->dns.rateLimit.count.t = CONF_UINT;
	conf->dns.rateLimit.count.d.ui = 1000;
	conf->dns.rateLimit.count.c = validate_stub; // Only type-based checking

	conf->dns.rateLimit.interval.k = "dns.rateLimit.interval";
	conf->dns.rateLimit.interval.h = "... in the set interval before rate-limiting?";
	conf->dns.rateLimit.interval.a = cJSON_CreateStringReference("A positive integer value in seconds");
	conf->dns.rateLimit.interval.t = CONF_UINT;
	conf->dns.rateLimit.interval.d.ui = 60;
	conf->dns.rateLimit.interval.c = validate_stub; // Only type-based checking

	// sub-struct dhcp
	conf->dhcp.active.k = "dhcp.active";
	conf->dhcp.active.h = "Is the embedded DHCP server enabled?";
	conf->dhcp.active.t = CONF_BOOL;
	// The DHCP settings describe what this machine does on its network, and
	// stay with it: a node that never had a lease range would otherwise hand
	// its empty one to the node that is serving, which then has no valid
	// dnsmasq configuration to write and refuses the whole document - every
	// round, for good. With failover, set the same range on every node
	conf->dhcp.active.f = FLAG_RESTART_FTL | FLAG_NO_CLUSTER;
	conf->dhcp.active.d.b = false;
	conf->dhcp.active.c = validate_stub; // Only type-based checking

	conf->dhcp.start.k = "dhcp.start";
	conf->dhcp.start.h = "Start address of the DHCP address pool\n\n Example: \"192.168.0.10\"";
	conf->dhcp.start.a = cJSON_CreateStringReference("A valid IPv4 address, or empty string (\"\")");
	conf->dhcp.start.t = CONF_STRUCT_IN_ADDR;
	conf->dhcp.start.f = FLAG_RESTART_FTL | FLAG_NO_CLUSTER;
	memset(&conf->dhcp.start.d.in_addr, 0, sizeof(struct in_addr));
	conf->dhcp.start.c = validate_stub; // Only type-based checking

	conf->dhcp.end.k = "dhcp.end";
	conf->dhcp.end.h = "End address of the DHCP address pool\n\n Example: \"192.168.0.250\"";
	conf->dhcp.end.a = cJSON_CreateStringReference("A valid IPv4 address, or empty string (\"\")");
	conf->dhcp.end.t = CONF_STRUCT_IN_ADDR;
	conf->dhcp.end.f = FLAG_RESTART_FTL | FLAG_NO_CLUSTER;
	memset(&conf->dhcp.end.d.in_addr, 0, sizeof(struct in_addr));
	conf->dhcp.end.c = validate_stub; // Only type-based checking

	conf->dhcp.router.k = "dhcp.router";
	conf->dhcp.router.h = "Address of the gateway to be used (typically the address of your router in a home installation)\n\n Example: \"192.168.0.1\"";
	conf->dhcp.router.a = cJSON_CreateStringReference("A valid IPv4 address, or empty string (\"\")");
	conf->dhcp.router.t = CONF_STRUCT_IN_ADDR;
	conf->dhcp.router.f = FLAG_RESTART_FTL | FLAG_NO_CLUSTER;
	memset(&conf->dhcp.router.d.in_addr, 0, sizeof(struct in_addr));
	conf->dhcp.router.c = validate_stub; // Only type-based checking

	conf->dhcp.netmask.k = "dhcp.netmask";
	conf->dhcp.netmask.h = "The netmask used by your Pi-hole. For directly connected networks (i.e., networks on which the machine running Pi-hole has an interface) the netmask is optional and may be set to an empty string (\"\"): it will then be determined from the interface configuration itself.\n\n For networks which receive DHCP service via a relay agent, we cannot determine the netmask itself, so it should explicitly be specified, otherwise Pi-hole guesses based on the class (A, B or C) of the network address.\n\n Example: \"255.255.255.0\"";
	conf->dhcp.netmask.a = cJSON_CreateStringReference("Any valid netmask, or an empty string (\"\") for auto-discovery");
	conf->dhcp.netmask.t = CONF_STRUCT_IN_ADDR;
	conf->dhcp.netmask.f = FLAG_RESTART_FTL | FLAG_NO_CLUSTER;
	memset(&conf->dhcp.netmask.d.in_addr, 0, sizeof(struct in_addr));
	conf->dhcp.netmask.c = validate_netmask;

	conf->dhcp.leaseTime.k = "dhcp.leaseTime";
	conf->dhcp.leaseTime.h = "If the lease time is given, then leases will be given for that length of time. If not given, the default lease time is one hour for IPv4 and one day for IPv6.";
	conf->dhcp.leaseTime.a = cJSON_CreateStringReference("The lease time can be in seconds, or minutes (e.g., \"45m\") or hours (e.g., \"1h\") or days (like \"2d\") or even weeks (\"1w\"). You may also use \"infinite\" as string but be aware of the drawbacks");
	conf->dhcp.leaseTime.t = CONF_STRING;
	conf->dhcp.leaseTime.f = FLAG_RESTART_FTL | FLAG_NO_CLUSTER;
	conf->dhcp.leaseTime.d.s = (char*)"";
	conf->dhcp.leaseTime.c = validate_str_no_newline;

	conf->dhcp.ipv6.k = "dhcp.ipv6";
	conf->dhcp.ipv6.h = "Should Pi-hole make an attempt to also satisfy IPv6 address requests (be aware that IPv6 works a whole lot different than IPv4)";
	conf->dhcp.ipv6.t = CONF_BOOL;
	conf->dhcp.ipv6.f = FLAG_RESTART_FTL | FLAG_NO_CLUSTER;
	conf->dhcp.ipv6.d.b = false;
	conf->dhcp.ipv6.c = validate_stub; // Only type-based checking

	conf->dhcp.multiDNS.k = "dhcp.multiDNS";
	conf->dhcp.multiDNS.h = "Advertise DNS server multiple times to clients. Some devices will add their own proprietary DNS servers to the list of DNS servers, which can cause issues with Pi-hole. This option will advertise the Pi-hole DNS server multiple times to clients, which should prevent this from happening.";
	conf->dhcp.multiDNS.t = CONF_BOOL;
	conf->dhcp.multiDNS.f = FLAG_RESTART_FTL | FLAG_NO_CLUSTER;
	conf->dhcp.multiDNS.d.b = false;
	conf->dhcp.multiDNS.c = validate_stub; // Only type-based checking

	conf->dhcp.rapidCommit.k = "dhcp.rapidCommit";
	conf->dhcp.rapidCommit.h = "Enable DHCPv4 Rapid Commit Option specified in RFC 4039. Should only be enabled if either the server is the only server for the subnet to avoid conflicts";
	conf->dhcp.rapidCommit.t = CONF_BOOL;
	conf->dhcp.rapidCommit.f = FLAG_RESTART_FTL | FLAG_NO_CLUSTER;
	conf->dhcp.rapidCommit.d.b = false;
	conf->dhcp.rapidCommit.c = validate_stub; // Only type-based checking

	conf->dhcp.logging.k = "dhcp.logging";
	conf->dhcp.logging.h = "Enable logging for DHCP. This will log all relevant DHCP-related activity, including, e.g., all the options sent to DHCP clients and the tags used to determine them (if any). This can be useful for debugging DHCP issues. The generated output is saved to the file specified by files.log.dnsmasq below, or sent to syslog if it is empty.";
	conf->dhcp.logging.t = CONF_BOOL;
	conf->dhcp.logging.f = FLAG_RESTART_FTL | FLAG_NO_CLUSTER;
	conf->dhcp.logging.d.b = false;
	conf->dhcp.logging.c = validate_stub; // Only type-based checking

	conf->dhcp.ignoreUnknownClients.k = "dhcp.ignoreUnknownClients";
	conf->dhcp.ignoreUnknownClients.h = "Ignore unknown DHCP clients.\n If this option is set, Pi-hole ignores all clients which are not explicitly configured through dhcp.hosts. This can be useful to prevent unauthorized clients from getting an IP address from the DHCP server.\n\n It should be noted that this option is not a security feature, as clients can still assign themselves an IP address and use the network. It is merely a convenience feature to prevent unknown clients from getting a valid IP configuration assigned automatically.\n\n Note that you will need to configure new clients manually in dhcp.hosts before they can use the network when this feature is enabled.";
	conf->dhcp.ignoreUnknownClients.t = CONF_BOOL;
	conf->dhcp.ignoreUnknownClients.f = FLAG_RESTART_FTL | FLAG_NO_CLUSTER;
	conf->dhcp.ignoreUnknownClients.d.b = false;
	conf->dhcp.ignoreUnknownClients.c = validate_stub; // Only type-based checking

	conf->dhcp.hosts.k = "dhcp.hosts";
	conf->dhcp.hosts.h = "Per host parameters for the DHCP server. This allows a machine with a particular hardware address to be always allocated the same hostname, IP address and lease time or to specify static DHCP leases\n\n Example: [ \"00:20:e0:3b:13:af,192.168.0.123,laptop,24h\", \"00:20:e0:ab:cd:ef,192.168.0.124,desktop,24h\"]";
	conf->dhcp.hosts.a = cJSON_CreateStringReference("Array of static leases each one in the following form: \"[<hwaddr>][,id:<client_id>|*][,set:<tag>][,tag:<tag>][,<ipaddr>][,<hostname>][,<lease_time>][,ignore]\"");
	conf->dhcp.hosts.t = CONF_JSON_STRING_ARRAY;
	// Unlike the range, static leases belong to the clients rather than to the
	// node, and the node taking DHCP over needs them. FTL writes them only
	// while DHCP is active, so they do nothing on a node that does not serve
	conf->dhcp.hosts.f = FLAG_RESTART_FTL;
	conf->dhcp.hosts.d.json = cJSON_CreateArray();
	conf->dhcp.hosts.c = validate_array_no_newline;


	// struct ntp
	conf->ntp.ipv4.active.k = "ntp.ipv4.active";
	conf->ntp.ipv4.active.h = "Should FTL act as network time protocol (NTP) server (IPv4)?";
	conf->ntp.ipv4.active.t = CONF_BOOL;
	conf->ntp.ipv4.active.f = FLAG_RESTART_FTL | FLAG_NO_CLUSTER;
	conf->ntp.ipv4.active.d.b = true;
	conf->ntp.ipv4.active.c = validate_stub; // Only type-based checking

	conf->ntp.ipv4.address.k = "ntp.ipv4.address";
	conf->ntp.ipv4.address.h = "IPv4 address to listen on for NTP requests";
	conf->ntp.ipv4.address.a = cJSON_CreateStringReference("A valid IPv4 address, or empty string (\"\"). For wildcard (0.0.0.0)");
	conf->ntp.ipv4.address.t = CONF_STRUCT_IN_ADDR;
	conf->ntp.ipv4.address.f = FLAG_RESTART_FTL | FLAG_NO_CLUSTER;
	memset(&conf->ntp.ipv4.address.d.in_addr, 0, sizeof(struct in_addr));
	conf->ntp.ipv4.address.c = validate_stub; // Only type-based checking

	conf->ntp.ipv6.active.k = "ntp.ipv6.active";
	conf->ntp.ipv6.active.h = "Should FTL act as network time protocol (NTP) server (IPv6)?";
	conf->ntp.ipv6.active.t = CONF_BOOL;
	conf->ntp.ipv6.active.f = FLAG_RESTART_FTL | FLAG_NO_CLUSTER;
	conf->ntp.ipv6.active.d.b = true;
	conf->ntp.ipv6.active.c = validate_stub; // Only type-based checking

	conf->ntp.ipv6.address.k = "ntp.ipv6.address";
	conf->ntp.ipv6.address.h = "IPv6 address to listen on for NTP requests";
	conf->ntp.ipv6.address.a = cJSON_CreateStringReference("A valid IPv6 address, or empty string (\"\"). For wildcard (::)");
	conf->ntp.ipv6.address.t = CONF_STRUCT_IN6_ADDR;
	conf->ntp.ipv6.address.f = FLAG_RESTART_FTL | FLAG_NO_CLUSTER;
	memset(&conf->ntp.ipv6.address.d.in6_addr, 0, sizeof(struct in6_addr));
	conf->ntp.ipv6.address.c = validate_stub; // Only type-based checking

	conf->ntp.sync.active.k = "ntp.sync.active";
	conf->ntp.sync.active.h = "Should FTL try to synchronize the system time with an upstream NTP server?";
	conf->ntp.sync.active.t = CONF_BOOL;
	conf->ntp.sync.active.f = FLAG_RESTART_FTL | FLAG_NO_CLUSTER;
	conf->ntp.sync.active.d.b = true;
	conf->ntp.sync.active.c = validate_stub; // Only type-based checking

	conf->ntp.sync.server.k = "ntp.sync.server";
	conf->ntp.sync.server.h = "NTP upstream server to sync with, e.g., \"pool.ntp.org\". Note that the NTP server should be located as close as possible to you in order to minimize the time offset possibly introduced by different routing paths.";
	conf->ntp.sync.server.a = cJSON_CreateStringReference("A valid NTP upstream server");
	conf->ntp.sync.server.t = CONF_STRING;
	conf->ntp.sync.server.f = FLAG_NO_CLUSTER;
	conf->ntp.sync.server.d.s = (char*)"pool.ntp.org";
	conf->ntp.sync.server.c = validate_dns_domain_or_ip;

	conf->ntp.sync.interval.k = "ntp.sync.interval";
	conf->ntp.sync.interval.h = "Interval in seconds between successive synchronization attempts with the NTP server";
	conf->ntp.sync.interval.a = cJSON_CreateStringReference("A positive integer value in seconds");
	conf->ntp.sync.interval.t = CONF_UINT;
	conf->ntp.sync.interval.f = FLAG_RESTART_FTL | FLAG_NO_CLUSTER;
	conf->ntp.sync.interval.d.ui = 3600;
	conf->ntp.sync.interval.c = validate_stub; // Only type-based checking

	conf->ntp.sync.count.k = "ntp.sync.count";
	conf->ntp.sync.count.h = "Number of NTP syncs to perform and average before updating the system time";
	conf->ntp.sync.count.a = cJSON_CreateStringReference("A positive integer value");
	conf->ntp.sync.count.t = CONF_UINT;
	conf->ntp.sync.count.f = FLAG_NO_CLUSTER;
	conf->ntp.sync.count.d.ui = 8;
	conf->ntp.sync.count.c = validate_ui_min_1;

	conf->ntp.sync.rtc.set.k = "ntp.sync.rtc.set";
	conf->ntp.sync.rtc.set.h = "Should FTL update a real-time clock (RTC) if available?";
	conf->ntp.sync.rtc.set.t = CONF_BOOL;
	conf->ntp.sync.rtc.set.f = FLAG_NO_CLUSTER;
	conf->ntp.sync.rtc.set.d.b = true;
	conf->ntp.sync.rtc.set.c = validate_stub; // Only type-based checking

	conf->ntp.sync.rtc.device.k = "ntp.sync.rtc.device";
	conf->ntp.sync.rtc.device.h = "Path to the RTC device to update.\n\n Example: \"/dev/rtc0\"";
	conf->ntp.sync.rtc.device.a = cJSON_CreateStringReference("A valid RTC device path, or empty string (\"\") for auto-discovery");
	conf->ntp.sync.rtc.device.t = CONF_STRING;
	conf->ntp.sync.rtc.device.f = FLAG_NO_CLUSTER;
	conf->ntp.sync.rtc.device.d.s = (char*)"";
	conf->ntp.sync.rtc.device.c = validate_stub; // Only type-based checking

	conf->ntp.sync.rtc.utc.k = "ntp.sync.rtc.utc";
	conf->ntp.sync.rtc.utc.h = "Should the RTC be set to UTC?";
	conf->ntp.sync.rtc.utc.t = CONF_BOOL;
	conf->ntp.sync.rtc.utc.f = FLAG_NO_CLUSTER;
	conf->ntp.sync.rtc.utc.d.b = true;
	conf->ntp.sync.rtc.utc.c = validate_stub; // Only type-based checking


	// struct cluster
	conf->cluster.enabled.k = "cluster.enabled";
	conf->cluster.enabled.h = "Should this Pi-hole be part of a cluster? The nodes listed in cluster.members then keep each other's configuration and lists in step, and each of them knows which of the others are reachable. The two features that change what this machine does on the network - DHCP failover and the virtual IP address - are switched on separately below.\n\n Lists travel as a whole and the most recently edited set wins, so edit them through the web interface or the API: a change made to gravity.db directly, with sqlite3 or by copying a database in, is replaced by the cluster's lists.";
	conf->cluster.enabled.t = CONF_BOOL;
	conf->cluster.enabled.f = FLAG_RESTART_FTL | FLAG_NO_CLUSTER;
	conf->cluster.enabled.d.b = false;
	conf->cluster.enabled.c = validate_stub; // Only type-based checking

	conf->cluster.name.k = "cluster.name";
	conf->cluster.name.h = "Name of this node inside the cluster. If left empty, the system's hostname is used. It is what the logs and /api/cluster/status call this node, and nothing else: election ties are settled by node identity, which is unique even where names collide - two Pi-holes imaged from the same card are both \"raspberrypi\".";
	conf->cluster.name.a = cJSON_CreateStringReference("A name for this node, or an empty string to use the hostname");
	conf->cluster.name.t = CONF_STRING;
	conf->cluster.name.f = FLAG_NO_CLUSTER;
	conf->cluster.name.d.s = (char*)"";
	conf->cluster.name.c = validate_str_no_newline;

	conf->cluster.members.k = "cluster.members";
	conf->cluster.members.h = "The Pi-holes forming this cluster, as the URLs of their web interfaces - all of them, including this one. FTL recognizes its own entry and skips it, so the same list can be used on every node, and it is synchronized like any other setting: a node added on one of them is known to all of them shortly afterwards.\n\n At most eight nodes: every node polls every other one, so what a round costs the network grows with the square of the size.\n\n The nodes authenticate to each other with a shared secret rather than with individual passwords: FTL creates one in /etc/pihole/cluster_secret when clustering is enabled, and that file is copied to every other node once. A node that is already clustering reads it when FTL starts, so restart it after the copy.\n\n Write every node the same way and leave a default port off: \"https://192.168.0.5\" and \"https://192.168.0.5:443\" are polled as two nodes. A node written as an IPv6 address has to listen on IPv6 as well, which the default webserver.port does and a plain \"80\" does not.\n\n The nodes have to be able to reach each other: webserver.acl on every node has to admit the others, and a node with misc.readOnly set takes no configuration from them. Upstream servers are synchronized too, so a resolver on the node itself, such as 127.0.0.1#5335, has to exist on every node. Pausing blocking stays on the node it was paused on.\n\n Example: [ \"https://192.168.0.5\", \"https://192.168.0.6\" ]";
	conf->cluster.members.a = cJSON_CreateStringReference("Array of http:// or https:// URLs, one per node of the cluster, e.g. \"https://192.168.0.5\"");
	conf->cluster.members.t = CONF_JSON_STRING_ARRAY;
	// The cluster thread rebuilds its peer list from this before every
	// round, so the list itself needs no restart - but the addresses reach
	// dnsmasq as the DNS servers handed to DHCP clients, and that file is
	// only rewritten for an item that says it must be
	conf->cluster.members.f = FLAG_RESTART_FTL;
	conf->cluster.members.d.json = cJSON_CreateArray();
	conf->cluster.members.c = validate_cluster_members;

	// Only the preference belongs to this machine. All members need the same
	// rules for displacing a holder and for placing the VIP independently.
	conf->cluster.priority.k = "cluster.priority";
	conf->cluster.priority.h = "Local preference for the virtual IP and DHCP failover (0 to 65535). Higher values win vacancies. The lowest node ID breaks ties. Upgrade all nodes before using priorities.";
	conf->cluster.priority.t = CONF_UINT16;
	conf->cluster.priority.f = FLAG_NO_CLUSTER;
	conf->cluster.priority.d.u16 = 100;
	conf->cluster.priority.c = validate_stub;

	conf->cluster.preempt.k = "cluster.preempt";
	conf->cluster.preempt.h = "Allow a higher-priority node to reclaim the virtual IP and DHCP after several healthy polls. Moving DHCP restarts both servers. This setting is synchronized.";
	conf->cluster.preempt.t = CONF_BOOL;
	conf->cluster.preempt.d.b = false;
	conf->cluster.preempt.c = validate_stub;

	conf->cluster.loadAware.k = "cluster.loadAware";
	conf->cluster.loadAware.h = "Elect the virtual IP independently of DHCP. A minute of sustained host pressure and slow local DNS answers lowers the node's DNS priority until five minutes of recovery. Only yield to a healthy peer. Allow ten minutes between voluntary moves. This setting is synchronized.";
	conf->cluster.loadAware.t = CONF_BOOL;
	conf->cluster.loadAware.d.b = false;
	conf->cluster.loadAware.c = validate_stub;

	conf->cluster.avoidGravity.k = "cluster.avoidGravity";
	conf->cluster.avoidGravity.h = "Move the virtual IP away from a node running gravity when another healthy node can answer. DHCP and DNS on individual node addresses stay available. This setting is synchronized.";
	conf->cluster.avoidGravity.t = CONF_BOOL;
	conf->cluster.avoidGravity.d.b = false;
	conf->cluster.avoidGravity.c = validate_stub;

	conf->cluster.interval.k = "cluster.interval";
	conf->cluster.interval.h = "How often should the peers be contacted [seconds]? This is also the granularity of DHCP failover decisions.";
	conf->cluster.interval.a = cJSON_CreateStringReference("A number of seconds between 1 and 3600");
	conf->cluster.interval.t = CONF_UINT;
	conf->cluster.interval.f = FLAG_NO_CLUSTER;
	conf->cluster.interval.d.ui = 10;
	conf->cluster.interval.c = validate_cluster_interval;

	conf->cluster.tls.ca.k = "cluster.tls.ca";
	conf->cluster.tls.ca.h = "Path to a certificate bundle the peers' TLS certificates are verified against. This is only needed when the nodes use certificates of your own: with Pi-hole's self-signed ones, which name a machine rather than the address a peer reaches it at, a chain says nothing. What identifies a peer instead is the hash of its public key, which it publishes in an answer signed with the shared secret - so there is nothing to collect and nothing to copy between the nodes.\n\n Joining is the one exception: the joining node holds no secret yet, so without a bundle here a join needs the fingerprint (pin) of the node being joined, which that node shows under Settings > Cluster.";
	conf->cluster.tls.ca.a = cJSON_CreateStringReference("A path to a PEM certificate bundle, or empty to identify the peers by their public keys");
	conf->cluster.tls.ca.t = CONF_STRING;
	conf->cluster.tls.ca.f = FLAG_NO_CLUSTER;
	conf->cluster.tls.ca.d.s = (char*)"";
	conf->cluster.tls.ca.c = validate_filepath_empty;

	conf->cluster.sync.credentials.k = "cluster.sync.credentials";
	conf->cluster.sync.credentials.h = "Should the web interface password travel with the rest of the configuration? With this enabled the nodes are interchangeable down to the password, which is what most people want from a cluster - a node that takes over is the same Pi-hole with the same login.\n\n It is worth knowing what it costs. The nodes authenticate to each other with the shared secret in /etc/pihole/cluster_secret, and with the password synchronized that file becomes as good as the password on every node: whoever holds it can set a password they know everywhere. With this disabled the secret can still change what the cluster keeps in step, but it cannot log in anywhere.\n\n The two-factor secret travels with it. A cluster that synchronized the password but not the second factor would be one where the second factor is skipped by opening a different node instead. A node that accepts a two-factor code tells the others right away, so the same code is refused on them a moment later, and within one cluster.interval on a node it could not reach at the time. The application passwords and the Prometheus token travel as well, and webserver.api.app_sudo stays on each node, so an application password can change the configuration of every node as soon as one of them allows it.\n\n Credentials only travel while every member is an https:// one, whatever this is set to: a signature keeps a peer from changing them, not from reading them. This setting is not synchronized - each node decides for itself what it accepts.";
	conf->cluster.sync.credentials.t = CONF_BOOL;
	conf->cluster.sync.credentials.f = FLAG_NO_CLUSTER;
	conf->cluster.sync.credentials.d.b = true;
	conf->cluster.sync.credentials.c = validate_stub; // Only type-based checking

	conf->cluster.dhcp.failover.k = "cluster.dhcp.failover";
	conf->cluster.dhcp.failover.h = "Hand DHCP over to another node when this one fails? One node serves DHCP and the others keep their DHCP server switched off until they are needed. By default the current server keeps serving. See cluster.priority and cluster.preempt for choosing a preferred server. Only enable this when Pi-hole is your DHCP server on all cluster nodes.\n\n With three or more members, a node only serves DHCP while it reaches a majority of them, so a node cut off from the others does not start a second DHCP server. A cluster of three needs two of them running. A node that served DHCP when it stopped asks the other nodes before it serves again, so a plain restart of that node costs about one cluster.interval without DHCP and a second restart.\n\n The static leases in dhcp.hosts are synchronized. The other dhcp.* settings are not, as they describe the network of each node, so the range, router and lease time have to be the same on every node by hand. Serving DHCP needs the CAP_NET_ADMIN capability, which a container only has when it is granted.";
	conf->cluster.dhcp.failover.t = CONF_BOOL;
	conf->cluster.dhcp.failover.f = FLAG_RESTART_FTL | FLAG_NO_CLUSTER;
	conf->cluster.dhcp.failover.d.b = false;
	conf->cluster.dhcp.failover.c = validate_stub; // Only type-based checking

	conf->cluster.vip.address.k = "cluster.vip.address";
	conf->cluster.vip.address.h = "Virtual IP address floating between the cluster nodes. Whichever node is currently in charge adds this address to its interface and answers on it, so clients only ever need to know this one address. It is the same address on every node by definition, so it is synchronized like any other setting - set it once, anywhere. An IPv4 address here is also what the DHCP server advertises as the DNS server, in place of the individual nodes, while cluster.dhcp.failover is on. An empty string disables the virtual IP.\n\n It has to be an address nothing else uses, and in particular not the address of one of the nodes: the node elected to hold it would take it away from the one it belongs to. A node that finds another machine answering for the address does not claim it, and with three or more members only a node that reaches a majority of them holds it.\n\n Placing the address needs the CAP_NET_ADMIN capability, and dns.listeningMode must not be BIND, as a node bound to its own addresses would not answer on the virtual one.";
	conf->cluster.vip.address.a = cJSON_CreateStringReference("An unused unicast IPv4 or IPv6 address in your local network that is not the address of a cluster node (no loopback, multicast, broadcast or IPv6 link-local address), or an empty string to disable");
	conf->cluster.vip.address.t = CONF_STRING;
	conf->cluster.vip.address.f = FLAG_RESTART_FTL;
	conf->cluster.vip.address.d.s = (char*)"";
	conf->cluster.vip.address.c = validate_cluster_vip;

	conf->cluster.vip.interface.k = "cluster.vip.interface";
	conf->cluster.vip.interface.h = "Interface the virtual IP address is added to. If left empty, the interface holding the route to the default gateway is used, which is the right answer on almost every machine. Unlike the address, this stays local: the same interface is called something else on the next node.";
	conf->cluster.vip.interface.a = cJSON_CreateStringReference("An interface name, or an empty string to use the interface of the default route");
	conf->cluster.vip.interface.t = CONF_STRING;
	conf->cluster.vip.interface.f = FLAG_NO_CLUSTER;
	conf->cluster.vip.interface.d.s = (char*)"";
	conf->cluster.vip.interface.c = validate_str_no_newline;



	// struct resolver
	conf->resolver.resolveIPv6.k = "resolver.resolveIPv6";
	conf->resolver.resolveIPv6.h = "Should FTL try to resolve IPv6 addresses to hostnames?";
	conf->resolver.resolveIPv6.t = CONF_BOOL;
	conf->resolver.resolveIPv6.d.b = true;
	conf->resolver.resolveIPv6.c = validate_stub; // Only type-based checking

	conf->resolver.macNames.k = "resolver.macNames";
	conf->resolver.macNames.h = "Control whether FTL should attempt to obtain client names from the network table by MAC address.\n\nThis can provide hostnames for devices that do not have a hostname or have multiple IP addresses (e.g. IPv4 and IPv6).\nHowever, MAC-derived names can be ambiguous (e.g., when a MAC appears for multiple IPs due to a router/NAT or MAC reuse), which may lead to incorrect hostnames being shown. Disabling this option can prevent such issues but may lead to more clients without hostnames.";
	conf->resolver.macNames.t = CONF_BOOL;
	conf->resolver.macNames.d.b = true;
	conf->resolver.macNames.c = validate_stub; // Only type-based checking

	conf->resolver.resolveIPv4.k = "resolver.resolveIPv4";
	conf->resolver.resolveIPv4.h = "Should FTL try to resolve IPv4 addresses to hostnames?";
	conf->resolver.resolveIPv4.t = CONF_BOOL;
	conf->resolver.resolveIPv4.d.b = true;
	conf->resolver.resolveIPv4.c = validate_stub; // Only type-based checking

	conf->resolver.networkNames.k = "resolver.networkNames";
	conf->resolver.networkNames.h = "Control whether FTL should use the fallback option to try to obtain client names from checking the network table. This behavior can be disabled with this option.\n\n Assume an IPv6 client without a host names. However, the network table knows - though the client's MAC address - that this is the same device where we have a host name for another IP address (e.g., a DHCP server managed IPv4 address). In this case, we use the host name associated to the other address as this is the same device.";
	conf->resolver.networkNames.t = CONF_BOOL;
	conf->resolver.networkNames.d.b = true;
	conf->resolver.networkNames.c = validate_stub; // Only type-based checking

	conf->resolver.refreshNames.k = "resolver.refreshNames";
	conf->resolver.refreshNames.h = "With this option, you can change how (and if) hourly PTR requests are made to check for changes in client and upstream server hostnames.";
	{
		struct enum_options refreshNames[] =
		{
			{ get_refresh_hostnames_str(REFRESH_IPV4_ONLY), "Do hourly PTR lookups only for IPv4 addresses. This is the new default since Pi-hole FTL v5.3.2. It should resolve issues with more and more very short-lived PE IPv6 addresses coming up in a lot of networks." },
			{ get_refresh_hostnames_str(REFRESH_ALL), "Do hourly PTR lookups for all addresses. This was the default until FTL v5.3(.1). It has been replaced as it can create a lot of PTR queries for those with many IPv6 addresses in their networks." },
			{ get_refresh_hostnames_str(REFRESH_UNKNOWN), "Only resolve unknown hostnames. Already existing hostnames are never refreshed, i.e., there will be no PTR queries made for clients where hostnames are known. This also means that known hostnames will not be updated once known." },
			{ get_refresh_hostnames_str(REFRESH_NONE), "Don't do any hourly PTR lookups. This means we look host names up exactly once (when we first see a client) and never again. You may miss future changes of host names." }
		};
		CONFIG_ADD_ENUM_OPTIONS(conf->resolver.refreshNames.a, refreshNames);
	}
	conf->resolver.refreshNames.t = CONF_ENUM_REFRESH_HOSTNAMES;
	conf->resolver.refreshNames.d.refresh_hostnames = REFRESH_IPV4_ONLY;
	conf->resolver.refreshNames.c = validate_stub; // Only type-based checking


	// struct database
	conf->database.DBimport.k = "database.DBimport";
	conf->database.DBimport.h = "Should FTL load information from the database on startup to be aware of the most recent history?";
	conf->database.DBimport.t = CONF_BOOL;
	conf->database.DBimport.d.b = true;
	conf->database.DBimport.c = validate_stub; // Only type-based checking

	conf->database.maxDBdays.k = "database.maxDBdays";
	conf->database.maxDBdays.h = "How long should queries be stored in the database [days]?";
	conf->database.maxDBdays.a = cJSON_CreateStringReference("A positive integer value in days, or 0 to disable the database");
	// Unsigned: every reader takes .v.ui - database-thread.c, query-table.c
	// and common.c - and the help text above promises a positive value. As
	// CONF_INT the two disagreed, and a -1 stored through .v.i came back out
	// of .v.ui as 4294967295
	conf->database.maxDBdays.t = CONF_UINT;
	conf->database.maxDBdays.d.ui = (365/4);
	conf->database.maxDBdays.c = validate_stub; // Only type-based checking

	conf->database.DBinterval.k = "database.DBinterval";
	conf->database.DBinterval.h = "How often do we store queries in FTL's database [seconds]?";
	conf->database.DBinterval.a = cJSON_CreateStringReference("A positive integer value in seconds");
	conf->database.DBinterval.t = CONF_UINT;
	conf->database.DBinterval.d.ui = 60;
	// Used as a divisor by the database thread
	conf->database.DBinterval.c = validate_ui_min_1;

	conf->database.useWAL.k = "database.useWAL";
	conf->database.useWAL.h = "Should FTL enable Write-Ahead Log (WAL) mode for the on-disk query database (configured via files.database)?\n\n It is recommended to leave this setting enabled for performance reasons. About the only reason to disable WAL mode is if you are experiencing specific issues with it, e.g., when using a database that is accessed from multiple hosts via a network share. When this setting is disabled, FTL will use SQLite3's default journal mode (rollback journal in DELETE mode).";
	conf->database.useWAL.t = CONF_BOOL;
	// Note: We would not necessarily need to restart FTL when this setting
	// is changed, but we do it anyway as this ensures the database is
	// properly re-initialized and the new journal mode is used. As this is
	// a setting that will be changed very rarely, this seems the better
	// compromise than adding special code that can transform the database
	// while being active.
	// The gravity database is not affected as it is only written to on an
	// individual basis (explicit API calls) and not continuously (like the
	// query database).
	conf->database.useWAL.f = FLAG_RESTART_FTL | FLAG_NO_CLUSTER;
	conf->database.useWAL.d.b = true;
	conf->database.useWAL.c = validate_stub; // Only type-based checking

	// sub-struct database.network
	conf->database.network.parseARPcache.k = "database.network.parseARPcache";
	conf->database.network.parseARPcache.h = "Should FTL analyze the local ARP cache? When disabled, client identification and the network table will stop working reliably.";
	conf->database.network.parseARPcache.t = CONF_BOOL;
	conf->database.network.parseARPcache.d.b = true;
	conf->database.network.parseARPcache.c = validate_stub; // Only type-based checking

	conf->database.network.expire.k = "database.network.expire";
	conf->database.network.expire.h = "How long should IP addresses be kept in the network_addresses table [days]? IP addresses (and associated host names) older than the specified number of days are removed to avoid dead entries in the network overview table.";
	conf->database.network.expire.a = cJSON_CreateStringReference("A positive integer value in days");
	conf->database.network.expire.t = CONF_UINT;
	conf->database.network.expire.d.ui = conf->database.maxDBdays.d.ui;
	conf->database.network.expire.c = validate_stub; // Only type-based checking


	// struct webserver
	conf->webserver.domain.k = "webserver.domain";
	conf->webserver.domain.h = "On which domain is the web interface served?";
	conf->webserver.domain.a = cJSON_CreateStringReference("A valid domain");
	conf->webserver.domain.t = CONF_STRING;
	conf->webserver.domain.f = FLAG_RESTART_FTL | FLAG_NO_CLUSTER;
	conf->webserver.domain.d.s = (char*)"pi.hole";
	conf->webserver.domain.c = validate_domain;

	conf->webserver.trustedProxies.k = "webserver.trustedProxies";
	conf->webserver.trustedProxies.h = "Reverse proxies trusted to name the client. Over a connection from one of these addresses, a PROXY protocol v2 header (e.g., HAProxy with send-proxy-v2-ssl) names the client of all its requests and whether that client used TLS. With dns.dohReverseProxy enabled, a DoH request from such a proxy without that header is served if X-Forwarded-Proto is \"https\" (e.g., nginx, Traefik or Caddy), and it is attributed to the client X-Forwarded-For names. The headers of any other peer are ignored. A proxy on the same host connects from 127.0.0.1 or ::1, and trusting those lets every local process choose the client its requests are attributed to.\n\n Example: [ \"192.168.1.10\", \"10.0.0.0/24\" ]";
	conf->webserver.trustedProxies.a = cJSON_CreateStringReference("Array of IP addresses and/or subnets in CIDR notation");
	conf->webserver.trustedProxies.t = CONF_JSON_STRING_ARRAY;
	conf->webserver.trustedProxies.f = FLAG_RESTART_FTL;
	conf->webserver.trustedProxies.d.json = cJSON_CreateArray();
	conf->webserver.trustedProxies.c = validate_cidr_array;

	conf->webserver.acl.k = "webserver.acl";
	conf->webserver.acl.h = "Webserver access control list (ACL) allowing for restrictions to be put on the list of IP addresses which have access to the web server. The ACL is a comma separated list of IP subnets, where each subnet is prepended by either a - or a + sign. A plus sign means allow, where a minus sign means deny.\n\n If a subnet mask is omitted, such as -1.2.3.4, this means to deny only that single IP address. If this value is not set (empty string), all accesses are allowed. Otherwise, the default setting is to deny all accesses. On each request the full list is traversed, and the last (!) match wins. IPv6 addresses may be specified in CIDR-form [a:b::c]/64. IPv4 clients are matched as IPv4 also on a dual-stack port (\"+80\"), and [::ffff:a.b.c.d] is the same entry as a.b.c.d.\n\n DNS-over-HTTPS on the webserver's HTTPS port follows dns.listeningMode instead, like DNS-over-TLS on port 853. A client the ACL refuses can still send DNS-over-HTTPS queries if dns.doh is enabled and dns.listeningMode allows it, all its other requests are refused. Behind a reverse proxy listed in webserver.trustedProxies, the ACL applies to the client the proxy announces, and DNS-over-HTTPS queries of a refused client are refused as well.\n\n Example 1: \"+127.0.0.1,+[::1]\" ---> deny all access, except from 127.0.0.1 and ::1\n\n Example 2: \"+192.168.0.0/16\" ---> deny all accesses, except from the 192.168.0.0/16 subnet\n\n Example 3: \"+[::]/0\" ---> allow only IPv6 access.";
	conf->webserver.acl.a = cJSON_CreateStringReference("A valid ACL");
	conf->webserver.acl.f = FLAG_RESTART_FTL | FLAG_NO_CLUSTER;
	conf->webserver.acl.t = CONF_STRING;
	conf->webserver.acl.d.s = (char*)"";
	conf->webserver.acl.c = validate_webserver_acl;

	conf->webserver.port.k = "webserver.port";
	conf->webserver.port.h = "Ports to be used by the webserver.\n\n Comma-separated list of ports to listen on. It is possible to specify an IP address to bind to. In this case, an IP address and a colon must be prepended to the port number. For example, to bind to the loopback interface on port 80 (IPv4) and to all interfaces port 8080 (IPv4), use \"127.0.0.1:80,8080\". \"[::]:80\" can be used to listen to IPv6 connections to port 80. IPv6 addresses of network interfaces can be specified as well, e.g. \"[::1]:80\" for the IPv6 loopback interface. \"[::]:80\" will bind to port 80 IPv6 only.\n\n In order to use port 80 for all interfaces, both IPv4 and IPv6, use either the configuration \"80,[::]:80\" (create one socket for IPv4 and one for IPv6 only), or \"+80\" (create one socket for both, IPv4 and IPv6). The '+' notation to use IPv4 and IPv6 will only work if no network interface is specified. Depending on your operating system version and IPv6 network environment, some configurations might not work as expected, so you have to test to find the configuration most suitable for your needs. In case \"+80\" does not work for your environment, you need to use \"80,[::]:80\".\n\n If the port is TLS/SSL, a letter 's' (secure) must be appended, for example, \"80,443s\" will open port 80 and port 443, and connections on port 443 will be encrypted. For non-encrypted ports, it is allowed to append letter 'r' (as in redirect). Redirected ports will redirect all their traffic to the first SSL port that could be bound. For example, if webserver.port is \"80r,443s\", then all HTTP traffic coming at port 80 will be redirected to HTTPS port 443.\n\n When specifying 'o' (optional) behind a port, inability to use this port is not considered an error. For instance, specifying \"80o,8080o\" will allow the webserver to listen on either 80, 8080, both or even none of the two ports. This flag may be combined with 'r' and 's' like \"80or,443os,8080,4443s\" (80 redirecting to SSL if available, 443 encrypted if available, 8080 mandatory and unencrypted, 4443 mandatory and encrypted).\n\n If this value is not set (empty string), the web server will not be started and, hence, the API will not be available.";
	conf->webserver.port.a = cJSON_CreateStringReference("A comma-separated list of <[ip_address:]port>");
	conf->webserver.port.f = FLAG_RESTART_FTL | FLAG_NO_CLUSTER;
	conf->webserver.port.t = CONF_STRING;
	conf->webserver.port.d.s = (char*)"80o,443os,[::]:80o,[::]:443os";
	conf->webserver.port.c = validate_webserver_port;

	conf->webserver.threads.k = "webserver.threads";
	conf->webserver.threads.h = "Maximum number of worker threads allowed.\n\n The Pi-hole web server handles each incoming connection in a separate thread. Therefore, the value of this option is effectively the number of concurrent HTTP connections that can be handled. Any other connections are queued until they can be processed by a unoccupied thread.\n\n The total number of threads you see may be lower than the configured value as threads are only created when needed due to incoming connections.\n\n The value 0 means the number of threads is 50 (as per default settings of CivetWeb) for backwards-compatible behavior.";
	conf->webserver.threads.a = cJSON_CreateStringReference("A positive integer value, or 0 for default (50)");
	conf->webserver.threads.t = CONF_UINT;
	conf->webserver.threads.f = FLAG_RESTART_FTL | FLAG_NO_CLUSTER;
	conf->webserver.threads.d.ui = 50;
	conf->webserver.threads.c = validate_stub; // Only type-based checking

	conf->webserver.headers.k = "webserver.headers";
	conf->webserver.headers.h = "Additional HTTP headers added to the web server responses.\n\n The headers are added to all responses, including those for the API.\n Note about the default additional headers:\n - X-DNS-Prefetch-Control: off: Usually browsers proactively perform domain name resolution on links that the user may choose to follow. We disable DNS prefetching here.\n - Content-Security-Policy: [...] 'unsafe-inline' is both required by Chart.js styling some elements directly, and index.html containing some inlined Javascript code.\n - X-Frame-Options: DENY: The page can not be displayed in a frame, regardless of the site attempting to do so.\n - X-Xss-Protection: 0: Disables XSS filtering in browsers that support it. This header is usually enabled by default in browsers, and is not recommended as it can hurt the security of the site. (https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-XSS-Protection).\n - X-Content-Type-Options: nosniff: Marker used by the server to indicate that the MIME types advertised in the  Content-Type headers should not be changed and be followed. This allows to opt-out of MIME type sniffing, or, in other words, it is a way to say that the webmasters knew what they were doing. Site security testers usually expect this header to be set.\n - Referrer-Policy: strict-origin-when-cross-origin: A referrer will be sent for same-site origins, but cross-origin requests will send no referrer information.\n The latter four headers are set as expected by https://securityheaders.io";
	conf->webserver.headers.a = cJSON_CreateStringReference("An array of HTTP headers");
	conf->webserver.headers.t = CONF_JSON_STRING_ARRAY;
	conf->webserver.headers.f = FLAG_RESTART_FTL | FLAG_NO_CLUSTER;
	conf->webserver.headers.d.json = cJSON_CreateArray();
	cJSON_AddItemToArray(conf->webserver.headers.d.json, cJSON_CreateStringReference("X-DNS-Prefetch-Control: off"));
	cJSON_AddItemToArray(conf->webserver.headers.d.json, cJSON_CreateStringReference("Content-Security-Policy: default-src 'none'; connect-src 'self'; font-src 'self'; frame-ancestors 'none'; img-src 'self' data:; manifest-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; form-action 'self'"));
	cJSON_AddItemToArray(conf->webserver.headers.d.json, cJSON_CreateStringReference("X-Frame-Options: DENY"));
	cJSON_AddItemToArray(conf->webserver.headers.d.json, cJSON_CreateStringReference("X-XSS-Protection: 0"));
	cJSON_AddItemToArray(conf->webserver.headers.d.json, cJSON_CreateStringReference("X-Content-Type-Options: nosniff"));
	cJSON_AddItemToArray(conf->webserver.headers.d.json, cJSON_CreateStringReference("Referrer-Policy: strict-origin-when-cross-origin"));
	conf->webserver.headers.c = validate_stub; // Only type-based checking

	conf->webserver.serve_all.k = "webserver.serve_all";
	conf->webserver.serve_all.h = "Should the web server serve all files in webserver.paths.webroot directory?\n\n If disabled, only files within the path defined through webserver.paths.webhome and /api will be served.";
	conf->webserver.serve_all.t = CONF_BOOL;
	conf->webserver.serve_all.f = FLAG_NO_CLUSTER;
	conf->webserver.serve_all.d.b = false;
	conf->webserver.serve_all.c = validate_stub;

	conf->webserver.advancedOpts.k = "webserver.advancedOpts";
	conf->webserver.advancedOpts.h = "Additional options passed directly to the web server.\n\n This can be used to set any option supported by the underlying web server (CivetWeb). The options are passed as an array of strings, where each string is an option in the form \"<option>=<value>\". The config options specified here are added to the end of the passed options. This makes it possible to overwrite settings set by Pi-hole (only the last value is used when a config option is specified multiple times). Use with caution: setting options here may break the web server if they conflict with other settings applied based on other settings in this file.\n\n Options given here reach the web server unchecked, and some of them decide which files it serves or executes, so this option cannot be set through the API. Set it in "GLOBALTOMLPATH", through an environment variable, or with \"pihole-FTL --config\" - all of which require access to the host.\n\n Example: [ \"num_threads=8\", \"max_request_size=32768\" ]";
	conf->webserver.advancedOpts.a = cJSON_CreateStringReference("An array of permitted CivetWeb options");
	conf->webserver.advancedOpts.t = CONF_JSON_STRING_ARRAY;
	conf->webserver.advancedOpts.f = FLAG_RESTART_FTL | FLAG_API_READ_ONLY | FLAG_NO_CLUSTER;
	conf->webserver.advancedOpts.d.json = cJSON_CreateArray();
	conf->webserver.advancedOpts.c = validate_stub; // Only type-based checking

	conf->webserver.tls.validity.k = "webserver.tls.validity";
	conf->webserver.tls.validity.h = "Number of days the automatically generated self-signed TLS/SSL certificate will be valid for.\n\n Defaults to 47 days. A minimum of 7 days and a maximum of 36500 days (100 years) are enforced.\n Some devices may enforce shorter validity ranges. Note that defining a lower validity range may require you to accept the self-signed certificate more often in your browser.\n Pi-hole will regenerate certificates it created itself two days prior to expiration. If you are using your own certificate, you need to regenerate it yourself. In this case, it is advised to set the validity range to 0 days, so that Pi-hole does not try to regenerate your certificate. If you set the validity range to 0 days and still try to generate a certificate, Pi-hole will set a fixed validity range of roughly 30 years for the certificate.";
	conf->webserver.tls.validity.t = CONF_UINT;
	conf->webserver.tls.validity.f = FLAG_NO_CLUSTER;
	conf->webserver.tls.validity.d.ui = 47; // 47 days
	conf->webserver.tls.validity.c = validate_ui_min_7_or_0;

	// sub-struct webserver.session
	conf->webserver.session.timeout.k = "webserver.session.timeout";
	conf->webserver.session.timeout.h = "Session timeout in seconds.\n\n If a session is inactive for more than this time, it will be terminated. Sessions are continuously refreshed by the web interface, preventing sessions from timing out while the web interface is open.\n\n This option may also be used to make logins persistent for long times, e.g. 86400 seconds (24 hours), 604800 seconds (7 days) or 2592000 seconds (30 days). Note that the total number of concurrent sessions is limited so setting this value too high may result in users being rejected and unable to log in if there are already too many sessions active.";
	conf->webserver.session.timeout.a = cJSON_CreateStringReference("A positive integer value in seconds");
	conf->webserver.session.timeout.t = CONF_UINT;
	conf->webserver.session.timeout.d.ui = 1800u;
	conf->webserver.session.timeout.c = validate_ui_min_1;

	conf->webserver.session.restore.k = "webserver.session.restore";
	conf->webserver.session.restore.h = "Should Pi-hole backup and restore sessions from the database?\n\n This is useful if you want to keep your sessions after a restart of the web interface.";
	conf->webserver.session.restore.t = CONF_BOOL;
	conf->webserver.session.restore.d.b = true;
	conf->webserver.session.restore.c = validate_stub; // Only type-based checking

	conf->webserver.tls.cert.k = "webserver.tls.cert";
	conf->webserver.tls.cert.h = "Path to the TLS (SSL) certificate file.\n\n All directories along the path must be readable and accessible by the user running FTL (typically 'pihole'). This option is only required when at least one of webserver.port is TLS. The file must be in PEM format, and it must have both, private key and certificate (the *.pem file created must contain a 'CERTIFICATE' section as well as a 'PRIVATE KEY' section).\n\n The *.pem file can be created using `cp server.crt server.pem && cat server.key >> server.pem` if you have these files instead\n\n The file is reloaded automatically when it changes.";
	conf->webserver.tls.cert.a = cJSON_CreateStringReference("A valid TLS certificate file (*.pem)");
	conf->webserver.tls.cert.f = FLAG_RESTART_FTL | FLAG_NO_CLUSTER;
	conf->webserver.tls.cert.t = CONF_STRING;
	conf->webserver.tls.cert.d.s = (char*)(PIHOLE_INSTALL_DIR "/tls.pem");
	conf->webserver.tls.cert.c = validate_filepath_empty;

	conf->webserver.tls.minVersion.k = "webserver.tls.minVersion";
	conf->webserver.tls.minVersion.h = "Lowest TLS version accepted for HTTPS and DNS-over-TLS.\n\n HTTP/3 and DNS-over-QUIC always use TLS 1.3.";
	{
		struct enum_options tls_version[] =
		{
			{ "1.2", "Accept TLS 1.2 and TLS 1.3." },
			{ "1.3", "Accept TLS 1.3 only, older clients cannot connect." },
		};
		CONFIG_ADD_ENUM_OPTIONS(conf->webserver.tls.minVersion.a, tls_version);
	}
	conf->webserver.tls.minVersion.f = FLAG_RESTART_FTL;
	conf->webserver.tls.minVersion.t = CONF_ENUM_TLS_VERSION;
	conf->webserver.tls.minVersion.d.tls_version = TLS_VERSION_1_2;
	conf->webserver.tls.minVersion.c = validate_stub; // Only type-based checking

	conf->webserver.tls.groups.k = "webserver.tls.groups";
	conf->webserver.tls.groups.h = "Key exchange groups offered for HTTPS, HTTP/3, DNS-over-TLS and DNS-over-QUIC.\n\n Separate names with colons, e.g., \"X25519MLKEM768:secp384r1\". Post-quantum groups such as X25519MLKEM768 work with TLS 1.3 clients only.";
	conf->webserver.tls.groups.a = cJSON_CreateStringReference("An OpenSSL group list, or empty for the OpenSSL defaults");
	conf->webserver.tls.groups.f = FLAG_RESTART_FTL;
	conf->webserver.tls.groups.t = CONF_STRING;
	conf->webserver.tls.groups.d.s = (char*)"";
	conf->webserver.tls.groups.c = validate_tls_groups;

	// sub-struct paths
	conf->webserver.paths.webroot.k = "webserver.paths.webroot";
	conf->webserver.paths.webroot.h = "Server root on the host.\n\n Every file below this directory can be requested over the network once webserver.serve_all is enabled, so it cannot be \"/\" or any other directory containing \""CONFIG_DIR"\".\n\n Relocating the document root decides which files the web server serves, so it cannot be set through the API. Set it in "GLOBALTOMLPATH", through an environment variable, or with \"pihole-FTL --config\" - all of which require access to the host.";
	conf->webserver.paths.webroot.a = cJSON_CreateStringReference("A valid absolute path not containing \""CONFIG_DIR"\"");
	conf->webserver.paths.webroot.t = CONF_STRING;
	conf->webserver.paths.webroot.f = FLAG_RESTART_FTL | FLAG_API_READ_ONLY | FLAG_NO_CLUSTER;
	conf->webserver.paths.webroot.d.s = (char*)"/var/www/html";
	conf->webserver.paths.webroot.c = validate_webroot;

	conf->webserver.paths.webhome.k = "webserver.paths.webhome";
	conf->webserver.paths.webhome.h = "Sub-directory of the root containing the web interface\n\n This decides where the web server serves the interface from, so it cannot be set through the API. Set it in "GLOBALTOMLPATH", through an environment variable, or with \"pihole-FTL --config\" - all of which require access to the host.";
	conf->webserver.paths.webhome.a = cJSON_CreateStringReference("A valid subpath, both slashes are needed!");
	conf->webserver.paths.webhome.t = CONF_STRING;
	conf->webserver.paths.webhome.f = FLAG_RESTART_FTL | FLAG_API_READ_ONLY | FLAG_NO_CLUSTER;
	conf->webserver.paths.webhome.d.s = (char*)"/admin/";
	conf->webserver.paths.webhome.c = validate_urlpath_two_slash;

	conf->webserver.paths.prefix.k = "webserver.paths.prefix";
	conf->webserver.paths.prefix.h = "Prefix where the web interface is served\n\n This is useful when you are using a reverse proxy serving the web interface, e.g., at http://<ip>/pihole/admin/ instead of http://<ip>/admin/. In this example, the prefix would be \"/pihole\". Note that the prefix has to be stripped away by the reverse proxy, e.g., for traefik:\n - traefik.http.routers.pihole.rule=PathPrefix(`/pihole`)\n - traefik.http.middlewares.piholehttp.stripprefix.prefixes=/pihole\n The prefix should start with a slash. If you don't use a prefix, leave this field empty. Setting this field to an incorrect value may result in the web interface not being accessible.\n Don't use this setting if you are not using a reverse proxy!\n\n This decides where the web server serves the interface from, so it cannot be set through the API. Set it in "GLOBALTOMLPATH", through an environment variable, or with \"pihole-FTL --config\" - all of which require access to the host.";
	conf->webserver.paths.prefix.a = cJSON_CreateStringReference("A valid URL prefix or empty");
	conf->webserver.paths.prefix.t = CONF_STRING;
	conf->webserver.paths.prefix.f = FLAG_RESTART_FTL | FLAG_API_READ_ONLY | FLAG_NO_CLUSTER;
	conf->webserver.paths.prefix.d.s = (char*)"";
	conf->webserver.paths.prefix.c = validate_urlpath_empty;

	// sub-struct interface
	conf->webserver.interface.boxed.k = "webserver.interface.boxed";
	conf->webserver.interface.boxed.h = "Should the web interface use the boxed layout?";
	conf->webserver.interface.boxed.t = CONF_BOOL;
	conf->webserver.interface.boxed.d.b = true;
	conf->webserver.interface.boxed.c = validate_stub; // Only type-based checking

	conf->webserver.interface.theme.k = "webserver.interface.theme";
	conf->webserver.interface.theme.h = "Theme used by the Pi-hole web interface";
	{
		struct enum_options themes[THEME_MAX];
		for(unsigned int i = 0; i < THEME_MAX; i++)
		{
			themes[i].item = webthemes[i].name;
			themes[i].description = webthemes[i].description;
		}
		CONFIG_ADD_ENUM_OPTIONS(conf->webserver.interface.theme.a, themes);
	}
	conf->webserver.interface.theme.t = CONF_ENUM_WEB_THEME;
	conf->webserver.interface.theme.d.web_theme = THEME_DEFAULT_AUTO;
	conf->webserver.interface.theme.c = validate_stub; // Only type-based checking

	// sub-struct api
	conf->webserver.api.max_sessions.k = "webserver.api.max_sessions";
	conf->webserver.api.max_sessions.h = "Number of concurrent sessions allowed for the API. If the number of sessions exceeds this value, no new sessions will be allowed until the number of sessions drops due to session expiration or logout.\n\n Note that the number of concurrent sessions is irrelevant if authentication is disabled as no sessions are used in this case.";
	conf->webserver.api.max_sessions.a = cJSON_CreateStringReference("A positive integer value");
	conf->webserver.api.max_sessions.t = CONF_UINT16;
	conf->webserver.api.max_sessions.d.u16 = 16;
	conf->webserver.api.max_sessions.f = FLAG_RESTART_FTL;
	conf->webserver.api.max_sessions.c = validate_max_sessions;

	conf->webserver.api.prettyJSON.k = "webserver.api.prettyJSON";
	conf->webserver.api.prettyJSON.h = "Should FTL prettify the API output (add extra spaces, newlines and indentation)?";
	conf->webserver.api.prettyJSON.t = CONF_BOOL;
	conf->webserver.api.prettyJSON.d.b = false;
	conf->webserver.api.prettyJSON.c = validate_stub; // Only type-based checking

	conf->webserver.api.pwhash.k = "webserver.api.pwhash";
	conf->webserver.api.pwhash.h = "API password hash";
	conf->webserver.api.pwhash.a = cJSON_CreateStringReference("A valid Pi-hole password hash");
	conf->webserver.api.pwhash.t = CONF_STRING;
	conf->webserver.api.pwhash.f = FLAG_INVALIDATE_SESSIONS | FLAG_CREDENTIAL;
	conf->webserver.api.pwhash.d.s = (char*)"";
	conf->webserver.api.pwhash.c = validate_stub; // Only type-based checking

	conf->webserver.api.password.k = "webserver.api.password";
	conf->webserver.api.password.h = "Pi-hole web interface and API password. When set to something different than \""PASSWORD_VALUE"\", this property will compute the corresponding password hash to set webserver.api.pwhash";
	conf->webserver.api.password.a = cJSON_CreateStringReference("A valid Pi-hole password");
	conf->webserver.api.password.t = CONF_PASSWORD;
	conf->webserver.api.password.f = FLAG_PSEUDO_ITEM | FLAG_INVALIDATE_SESSIONS | FLAG_NO_CLUSTER;
	conf->webserver.api.password.d.s = (char*)"";
	conf->webserver.api.password.c = validate_stub; // Only type-based checking

	conf->webserver.api.totp_secret.k = "webserver.api.totp_secret";
	conf->webserver.api.totp_secret.h = "Pi-hole 2FA TOTP secret. When set to something different than an empty string, 2FA authentication will be enforced for the API and the web interface. This setting is write-only, the secret itself cannot be read back, but the CLI will show \"" PASSWORD_VALUE "\" to indicate that 2FA is configured.";
	conf->webserver.api.totp_secret.a = cJSON_CreateStringReference("A valid TOTP secret (20 Bytes in Base32 encoding)");
	conf->webserver.api.totp_secret.t = CONF_STRING;
	conf->webserver.api.totp_secret.f = FLAG_WRITE_ONLY | FLAG_INVALIDATE_SESSIONS | FLAG_CREDENTIAL;
	conf->webserver.api.totp_secret.d.s = (char*)"";
	conf->webserver.api.totp_secret.c = validate_totp_secret;

	conf->webserver.api.app_pwhash.k = "webserver.api.app_pwhash";
	conf->webserver.api.app_pwhash.h = "Pi-hole application password.\n\n After you turn on two-factor (2FA) verification and set up an Authenticator app, you may run into issues if you use apps or other services that don't support two-step verification. In this case, you can create and use an app password to sign in.\n\n An app password is a long, randomly generated password that can be used instead of your regular password + TOTP token when signing in to the API. The app password can be generated through the API and will be shown only once.\n\n You can revoke the app password at any time. If you revoke the app password, be sure to generate a new one and update your app with the new password.";
	conf->webserver.api.app_pwhash.a = cJSON_CreateStringReference("A valid Pi-hole password hash");
	conf->webserver.api.app_pwhash.t = CONF_STRING;
	conf->webserver.api.app_pwhash.f = FLAG_INVALIDATE_SESSIONS | FLAG_CREDENTIAL;
	conf->webserver.api.app_pwhash.d.s = (char*)"";
	conf->webserver.api.app_pwhash.c = validate_stub; // Only type-based checking

	conf->webserver.api.app_sudo.k = "webserver.api.app_sudo";
	conf->webserver.api.app_sudo.h = "Should application password API sessions be allowed to modify config settings?\n\n Setting this to true allows third-party applications using the application password to modify settings, e.g., the upstream DNS servers, DHCP server settings, or changing passwords. This setting should only be enabled if really needed and only if you trust the applications using the application password.";
	conf->webserver.api.app_sudo.t = CONF_BOOL;
	conf->webserver.api.app_sudo.f = FLAG_NO_CLUSTER;
	conf->webserver.api.app_sudo.d.b = false;
	conf->webserver.api.app_sudo.c = validate_stub; // Only type-based checking

	conf->webserver.api.cli_pw.k = "webserver.api.cli_pw";
	conf->webserver.api.cli_pw.h = "Should FTL create a temporary CLI password?\n\n This password is stored in clear in "PIHOLE_INSTALL_DIR" and can be used by the CLI (pihole ...  commands) to authenticate against the API. Note that the password is only valid for the current session and regenerated on each FTL restart. Sessions initiated with this password cannot modify the Pi-hole configuration (change passwords, etc.) for security reasons but can still use the API to query data and manage lists.";
	conf->webserver.api.cli_pw.t = CONF_BOOL;
	conf->webserver.api.cli_pw.f = FLAG_RESTART_FTL | FLAG_NO_CLUSTER;
	conf->webserver.api.cli_pw.d.b = true;
	conf->webserver.api.cli_pw.c = validate_stub; // Only type-based checking

	conf->webserver.api.excludeClients.k = "webserver.api.excludeClients";
	conf->webserver.api.excludeClients.h = "Array of clients to be excluded from certain API responses (regex):\n - Query Log (/api/queries)\n - Top Clients (/api/stats/top_clients)\n - Client activity (/api/history/clients)\n This setting accepts both IP addresses (IPv4 and IPv6) as well as hostnames.\n Note that backslashes \"\\\" need to be escaped, i.e. \"\\\\\" in this setting\n\n Example: [ \"^192\\\\.168\\\\.2\\\\.56$\", \"^fe80::341:[0-9a-f]*$\", \"^localhost$\" ]";
	conf->webserver.api.excludeClients.a = cJSON_CreateStringReference("An array of regular expressions describing clients");
	conf->webserver.api.excludeClients.t = CONF_JSON_STRING_ARRAY;
	conf->webserver.api.excludeClients.d.json = cJSON_CreateArray();
	conf->webserver.api.excludeClients.c = validate_regex_array;

	conf->webserver.api.excludeDomains.k = "webserver.api.excludeDomains";
	conf->webserver.api.excludeDomains.h = "Array of domains to be excluded from certain API responses (regex):\n - Query Log (/api/queries)\n - Top Clients (/api/stats/top_domains)\n Note that backslashes \"\\\" need to be escaped, i.e. \"\\\\\" in this setting\n\n Example: [ \"(^|\\\\.)\\\\.google\\\\.de$\", \"\\\\.pi-hole\\\\.net$\" ]";
	conf->webserver.api.excludeDomains.a = cJSON_CreateStringReference("An array of regular expressions describing domains");
	conf->webserver.api.excludeDomains.t = CONF_JSON_STRING_ARRAY;
	conf->webserver.api.excludeDomains.d.json = cJSON_CreateArray();
	conf->webserver.api.excludeDomains.c = validate_regex_array;

	conf->webserver.api.maxHistory.k = "webserver.api.maxHistory";
	conf->webserver.api.maxHistory.h = "How much history should be imported from the database and returned by the API [seconds]? (max 24hrs = 86400)";
	conf->webserver.api.maxHistory.a = cJSON_CreateStringReference("A positive integer value in seconds up to 86400");
	conf->webserver.api.maxHistory.t = CONF_UINT;
	conf->webserver.api.maxHistory.f = FLAG_RESTART_FTL; // Restart FTL to import more data in case of enlarging of this value
	conf->webserver.api.maxHistory.d.ui = MAXLOGAGE*3600;
	conf->webserver.api.maxHistory.c = validate_max_history;

	conf->webserver.api.maxClients.k = "webserver.api.maxClients";
	conf->webserver.api.maxClients.h = "Up to how many clients should be returned in the activity graph endpoint (/api/history/clients)?\n\n This setting can be overwritten at run-time using the parameter N. Setting this to 0 will always send all clients. Be aware that this may be challenging for the GUI if you have many (think > 1.000 clients) in your network";
	conf->webserver.api.maxClients.a = cJSON_CreateStringReference("A positive integer value");
	conf->webserver.api.maxClients.t = CONF_UINT16;
	conf->webserver.api.maxClients.d.u16 = 10;
	conf->webserver.api.maxClients.c = validate_stub; // Only type-based checking

	conf->webserver.api.client_history_global_max.k = "webserver.api.client_history_global_max";
	conf->webserver.api.client_history_global_max.h = "How should the API compute the most active clients? If set to true, the API will return the clients with the most queries globally (within 24 hours). If set to false, the API will return the clients with the most queries per time slot individually.";
	conf->webserver.api.client_history_global_max.t = CONF_BOOL;
	conf->webserver.api.client_history_global_max.d.b = true;
	conf->webserver.api.client_history_global_max.c = validate_stub; // Only type-based checking

	conf->webserver.api.allow_destructive.k = "webserver.api.allow_destructive";
	conf->webserver.api.allow_destructive.h = "Allow destructive API calls (e.g. restart DNS server, flush logs, ...)";
	conf->webserver.api.allow_destructive.t = CONF_BOOL;
	conf->webserver.api.allow_destructive.f = FLAG_NO_CLUSTER;
	conf->webserver.api.allow_destructive.d.b = true;
	conf->webserver.api.allow_destructive.c = validate_stub; // Only type-based checking

	// sub-struct webserver.api.temp
	conf->webserver.api.temp.limit.k = "webserver.api.temp.limit";
	conf->webserver.api.temp.limit.h = "Which upper temperature limit should be used by Pi-hole? Temperatures above this limit will be shown as \"hot\". The number specified here is in the unit defined below";
	conf->webserver.api.temp.limit.a = cJSON_CreateStringReference("A positive floating point value in the unit defined below");
	conf->webserver.api.temp.limit.t = CONF_DOUBLE;
	conf->webserver.api.temp.limit.f = FLAG_NO_CLUSTER;
	conf->webserver.api.temp.limit.d.d = 60.0; // °C
	conf->webserver.api.temp.limit.c = validate_stub; // Only type-based checking

	conf->webserver.api.temp.unit.k = "webserver.api.temp.unit";
	conf->webserver.api.temp.unit.h = "Which temperature unit should be used for temperatures processed by FTL?";
	{
		struct enum_options temp_unit[] =
		{
			{ "C", "Celsius" },
			{ "F", "Fahrenheit" },
			{ "K", "Kelvin" },
		};
		CONFIG_ADD_ENUM_OPTIONS(conf->webserver.api.temp.unit.a, temp_unit);
	}
	conf->webserver.api.temp.unit.t = CONF_ENUM_TEMP_UNIT;
	conf->webserver.api.temp.unit.f = FLAG_NO_CLUSTER; // temp.limit is given in this unit
	conf->webserver.api.temp.unit.d.temp_unit = TEMP_UNIT_C;
	conf->webserver.api.temp.unit.c = validate_stub; // Only type-based checking

	// sub-struct webserver.api.mcp
	conf->webserver.api.mcp.tokenHash.k = "webserver.api.mcp.tokenHash";
	conf->webserver.api.mcp.tokenHash.h = "SHA-256 hash of the MCP bearer token. Empty disables MCP.";
	conf->webserver.api.mcp.tokenHash.a = cJSON_CreateStringReference("An empty string or a SHA-256 digest in hexadecimal");
	conf->webserver.api.mcp.tokenHash.t = CONF_STRING;
	conf->webserver.api.mcp.tokenHash.f = FLAG_WRITE_ONLY | FLAG_API_READ_ONLY;
	conf->webserver.api.mcp.tokenHash.d.s = (char*)"";
	conf->webserver.api.mcp.tokenHash.c = validate_mcp_hash;

	// The token stays on this node, so its permissions do as well
	conf->webserver.api.mcp.blocking.k = "webserver.api.mcp.blocking";
	conf->webserver.api.mcp.blocking.h = "Allow MCP to change blocking permanently or for a specified time.";
	conf->webserver.api.mcp.blocking.t = CONF_BOOL;
	conf->webserver.api.mcp.blocking.f = FLAG_NO_CLUSTER;
	conf->webserver.api.mcp.blocking.d.b = false;
	conf->webserver.api.mcp.blocking.c = validate_stub;

	conf->webserver.api.mcp.management.k = "webserver.api.mcp.management";
	conf->webserver.api.mcp.management.h = "Allow MCP to edit domains, subscriptions, clients and groups. This can also bypass blocking, e.g., via allow rules or disabled groups.";
	conf->webserver.api.mcp.management.t = CONF_BOOL;
	conf->webserver.api.mcp.management.f = FLAG_NO_CLUSTER;
	conf->webserver.api.mcp.management.d.b = false;
	conf->webserver.api.mcp.management.c = validate_stub;

	conf->webserver.api.mcp.config.k = "webserver.api.mcp.config";
	conf->webserver.api.mcp.config.h = "Allow MCP to change selected DNS, DHCP and resolver settings.";
	conf->webserver.api.mcp.config.t = CONF_BOOL;
	conf->webserver.api.mcp.config.f = FLAG_NO_CLUSTER;
	conf->webserver.api.mcp.config.d.b = false;
	conf->webserver.api.mcp.config.c = validate_stub;

	conf->webserver.api.mcp.maintenance.k = "webserver.api.mcp.maintenance";
	conf->webserver.api.mcp.maintenance.h = "Allow MCP to update gravity and request maintenance actions.";
	conf->webserver.api.mcp.maintenance.t = CONF_BOOL;
	conf->webserver.api.mcp.maintenance.f = FLAG_NO_CLUSTER;
	conf->webserver.api.mcp.maintenance.d.b = false;
	conf->webserver.api.mcp.maintenance.c = validate_stub;

	// sub-struct webserver.api.prometheus
	conf->webserver.api.prometheus.token.k = "webserver.api.prometheus.token";
	conf->webserver.api.prometheus.token.h = "SHA-256 hash of the token required to scrape the Prometheus endpoint at /api/metrics.\n\n This endpoint is disabled and returns HTTP 404 while this value is empty (the default). Generate a token through the API (POST /api/auth/prometheus): FTL creates a random token, stores its hash here automatically (invalidating any previous token) and returns the raw token exactly once. The scraper must then send that raw token in an \"Authorization: Bearer <token>\" header. To disable the endpoint again, set this value back to an empty string. The token is intentionally separate from the login/session password so a long-running scraper does not consume login sessions, and it stays required even on installs without a UI password.\n\n This setting is write-only, the hash itself cannot be read back, but the CLI and the API will show \"" PASSWORD_VALUE "\" to indicate that a token is configured.";
	conf->webserver.api.prometheus.token.a = cJSON_CreateStringReference("A 64-character lowercase SHA-256 hex digest, or an empty string to disable the endpoint");
	conf->webserver.api.prometheus.token.t = CONF_STRING;
	conf->webserver.api.prometheus.token.d.s = (char*)"";
	// Masked on API/CLI reads like the TOTP secret. It stays in pihole.toml, so
	// teleporter backups keep working, and travels with the other credentials,
	// so one scraper token works on every node of a cluster
	conf->webserver.api.prometheus.token.f = FLAG_WRITE_ONLY | FLAG_CREDENTIAL;
	conf->webserver.api.prometheus.token.c = validate_prometheus_token_hash;

	conf->webserver.api.prometheus.perEntityMetrics.k = "webserver.api.prometheus.perEntityMetrics";
	conf->webserver.api.prometheus.perEntityMetrics.h = "Should the Prometheus endpoint expose per-domain and per-client time series (top domains/clients as labeled metrics)?\n\n These series reveal browsing behavior and the list of active clients, so they are disabled by default and only aggregate metrics are exported. When enabled, the misc.privacylevel setting and the webserver.api.excludeDomains/excludeClients filters are still honored, and the number of series is capped by webserver.api.prometheus.topN.";
	conf->webserver.api.prometheus.perEntityMetrics.t = CONF_BOOL;
	conf->webserver.api.prometheus.perEntityMetrics.d.b = false;
	conf->webserver.api.prometheus.perEntityMetrics.c = validate_stub; // Only type-based checking

	conf->webserver.api.prometheus.topN.k = "webserver.api.prometheus.topN";
	conf->webserver.api.prometheus.topN.h = "When webserver.api.prometheus.perEntityMetrics is enabled, up to how many top domains and top clients should be exported? This bounds the number of time series (and hence the label cardinality) the endpoint produces. Setting this to 0 disables the per-entity series entirely.";
	conf->webserver.api.prometheus.topN.a = cJSON_CreateStringReference("A non-negative integer (0 - 1000)");
	conf->webserver.api.prometheus.topN.t = CONF_UINT;
	conf->webserver.api.prometheus.topN.d.ui = 100;
	conf->webserver.api.prometheus.topN.c = validate_prometheus_topn;

	// struct files
	// Note: files.pid is hardcoded as FTL_PID_FILE — see GHSA-6w8x-p785-6pm4
	conf->files.database.k = "files.database";
	conf->files.database.h = "The location of FTL's long-term database";
	conf->files.database.a = cJSON_CreateStringReference("Any FTL database");
	conf->files.database.t = CONF_STRING;
	conf->files.database.f = FLAG_RESTART_FTL | FLAG_NO_CLUSTER;
	conf->files.database.d.s = (char*)(PIHOLE_INSTALL_DIR "/pihole-FTL.db");
	conf->files.database.c = validate_filepath;

	conf->files.gravity.k = "files.gravity";
	conf->files.gravity.h = "The location of Pi-hole's gravity database";
	conf->files.gravity.a = cJSON_CreateStringReference("Any Pi-hole gravity database");
	conf->files.gravity.t = CONF_STRING;
	conf->files.gravity.f = FLAG_RESTART_FTL | FLAG_NO_CLUSTER;
	conf->files.gravity.d.s = (char*)(PIHOLE_INSTALL_DIR "/gravity.db");
	conf->files.gravity.c = validate_filepath;

	conf->files.gravity_tmp.k = "files.gravity_tmp";
	conf->files.gravity_tmp.h = "A temporary directory where Pi-hole can store files during gravity updates. This directory must be writable by the user running gravity (typically pihole).";
	conf->files.gravity_tmp.a = cJSON_CreateStringReference("Any existing world-writable writable directory");
	conf->files.gravity_tmp.t = CONF_STRING;
	conf->files.gravity_tmp.f = FLAG_RESTART_FTL | FLAG_NO_CLUSTER;
	conf->files.gravity_tmp.d.s = (char*)"/tmp";
	conf->files.gravity_tmp.c = validate_filepath;

	conf->files.macvendor.k = "files.macvendor";
	conf->files.macvendor.h = "The database containing MAC -> Vendor information for the network table";
	conf->files.macvendor.a = cJSON_CreateStringReference("Any Pi-hole macvendor database");
	conf->files.macvendor.t = CONF_STRING;
	conf->files.macvendor.f = FLAG_NO_CLUSTER;
	conf->files.macvendor.d.s = (char*)(PIHOLE_INSTALL_DIR "/macvendor.db");
	conf->files.macvendor.c = validate_filepath;

	conf->files.pcap.k = "files.pcap";
	conf->files.pcap.h = "An optional file containing a pcap capture of the network traffic. This file is used for debugging purposes only. If you don't know what this is, you don't need it.\n\n Setting this to an empty string disables pcap recording. The file must be writable by the user running FTL (typically pihole). Failure to write to this file will prevent the DNS resolver from starting. The file is appended to if it already exists.";
	conf->files.pcap.a = cJSON_CreateStringReference("Any writable pcap file");
	conf->files.pcap.t = CONF_STRING;
	conf->files.pcap.f = FLAG_RESTART_FTL | FLAG_NO_CLUSTER;
	conf->files.pcap.d.s = (char*)"";
	conf->files.pcap.c = validate_filepath_empty;

	// sub-struct files.log
	// conf->files.log.ftl is set in a separate function (getLogFilePath)

	conf->files.log.dnsmasq.k = "files.log.dnsmasq";
	conf->files.log.dnsmasq.h = "The log file used by the embedded dnsmasq DNS server\n\n Setting this to an empty string disables pihole.log. Everything dnsmasq logs, including queries and DHCP activity, then goes to syslog.";
	conf->files.log.dnsmasq.a = cJSON_CreateStringReference("Any writable file");
	conf->files.log.dnsmasq.t = CONF_STRING;
	conf->files.log.dnsmasq.f = FLAG_RESTART_FTL | FLAG_NO_CLUSTER;
	conf->files.log.dnsmasq.d.s = (char*)"/var/log/pihole/pihole.log";
	conf->files.log.dnsmasq.c = validate_filepath_empty;

	conf->files.log.webserver.k = "files.log.webserver";
	conf->files.log.webserver.h = "The log file used by the webserver";
	conf->files.log.webserver.a = cJSON_CreateStringReference("Any writable file");
	conf->files.log.webserver.t = CONF_STRING;
	conf->files.log.webserver.f = FLAG_RESTART_FTL | FLAG_NO_CLUSTER;
	conf->files.log.webserver.d.s = (char*)"/var/log/pihole/webserver.log";
	conf->files.log.webserver.c = validate_filepath;

	// struct misc
	conf->misc.privacylevel.k = "misc.privacylevel";
	conf->misc.privacylevel.h = "Using privacy levels you can specify which level of detail you want to see in your Pi-hole statistics. Changing this setting will trigger a restart of FTL";
	{
		struct enum_options privacylevel[] =
		{
			{ "0", "Don't hide anything, all statistics are available." },
			{ "1", "Hide domains. This setting disables Top Domains and Top Ads" },
			{ "2", "Hide domains and clients. This setting disables Top Domains, Top Ads, Top Clients and Clients over time." },
			{ "3", "Anonymize everything. This setting disables almost any statistics and query analysis. There will be no long-term database logging and no Query Log. You will also lose most regex features." }
		};
		CONFIG_ADD_ENUM_OPTIONS(conf->misc.privacylevel.a, privacylevel);
	}
	conf->misc.privacylevel.t = CONF_ENUM_PRIVACY_LEVEL;
	conf->misc.privacylevel.d.privacy_level = PRIVACY_SHOW_ALL;
	conf->misc.privacylevel.c = validate_stub; // Only type-based checking

	conf->misc.delay_startup.k = "misc.delay_startup";
	conf->misc.delay_startup.h = "During startup, in some configurations, network interfaces appear only late during system startup and are not ready when FTL tries to bind to them. Therefore, you may want FTL to wait a given amount of time before trying to start the DNS resolver.\n\n This setting takes any integer value between 0 and 300 seconds. To prevent delayed startup while the system is already running and FTL is restarted, the delay only takes place within the first 180 seconds (hard-coded) after booting.";
	conf->misc.delay_startup.a = cJSON_CreateStringReference("A positive integer value between 0 and 300");
	conf->misc.delay_startup.t = CONF_UINT;
	conf->misc.delay_startup.f = FLAG_NO_CLUSTER;
	conf->misc.delay_startup.d.ui = 0;
	conf->misc.delay_startup.c = validate_stub; // Only type-based checking

	conf->misc.restart_delay.k = "misc.restart_delay";
	conf->misc.restart_delay.h = "Some configuration changes can only be applied by restarting the DNS resolver. When a client changes many settings one after another, restarting on each of them takes the resolver down repeatedly. With this setting, FTL waits the given number of seconds and applies everything arriving in the meantime in a single restart.\n\n This setting takes any integer value between 0 and 60 seconds, where 0 restarts immediately. Each further change extends the wait, but a restart is postponed by no more than five times this value (hard-coded). The wait is checked once a second, so the actual delay is rounded up accordingly. Deliberate one-off actions such as a Teleporter import or an explicit restart request are never delayed. The web interface does not wait for a delayed restart and may show a change as applied before FTL has restarted.";
	conf->misc.restart_delay.a = cJSON_CreateStringReference("A positive integer value between 0 and 60");
	conf->misc.restart_delay.t = CONF_UINT;
	conf->misc.restart_delay.d.ui = 0;
	conf->misc.restart_delay.c = validate_restart_delay;

	conf->misc.nice.k = "misc.nice";
	conf->misc.nice.h = "Set niceness of pihole-FTL. Defaults to -10 and can be disabled altogether by setting a value of -999. The nice value is an attribute that can be used to influence the CPU scheduler to favor or disfavor a process in scheduling decisions.\n\n The range of the nice value varies across UNIX systems. On modern Linux, the range is -20 (high priority = not very nice to other processes) to +19 (low priority).";
	conf->misc.nice.a = cJSON_CreateStringReference("A signed integer value between -20 and 19, or -999 to disable niceness");
	conf->misc.nice.t = CONF_INT;
	conf->misc.nice.f = FLAG_RESTART_FTL | FLAG_NO_CLUSTER;
	conf->misc.nice.d.i = -10;
	conf->misc.nice.c = validate_stub; // Only type-based checking

	conf->misc.addr2line.k = "misc.addr2line";
	conf->misc.addr2line.h = "Should FTL translate its own stack addresses into code lines during the bug backtrace? This improves the analysis of crashed significantly. It is recommended to leave the option enabled.\n\n This option should only be disabled when addr2line is known to not be working correctly on the machine because, in this case, the malfunctioning addr2line can prevent from generating any backtrace at all.";
	conf->misc.addr2line.t = CONF_BOOL;
	conf->misc.addr2line.d.b = true;
	conf->misc.addr2line.c = validate_stub; // Only type-based checking

	conf->misc.etc_dnsmasq_d.k = "misc.etc_dnsmasq_d";
	conf->misc.etc_dnsmasq_d.h = "Should FTL load additional dnsmasq configuration files from /etc/dnsmasq.d/?\n\n Warning: This is an advanced setting and should only be used with care.\n Incorrectly formatted or config files specifying options which can only be defined once can result in conflicts with the automatic configuration of Pi-hole (see "DNSMASQ_PH_CONFIG") and may stop DNS resolution from working.";
	conf->misc.etc_dnsmasq_d.t = CONF_BOOL;
	conf->misc.etc_dnsmasq_d.f = FLAG_RESTART_FTL | FLAG_NO_CLUSTER;
	conf->misc.etc_dnsmasq_d.d.b = false;
	conf->misc.etc_dnsmasq_d.c = validate_stub; // Only type-based checking

	conf->misc.dnsmasq_lines.k = "misc.dnsmasq_lines";
	conf->misc.dnsmasq_lines.h = "Additional lines to inject into the generated dnsmasq configuration.\n Warning: This is an advanced setting and should only be used with care. Incorrectly formatted or duplicated lines as well as lines conflicting with the automatic configuration of Pi-hole can break the embedded dnsmasq and will stop DNS resolution from working.\n\n Use this option with extra care.\n\n dnsmasq directives such as \"dhcp-script\" and \"conf-script\" name programs that dnsmasq then executes, so this option cannot be set through the API. Set it in "GLOBALTOMLPATH", through an environment variable, or with \"pihole-FTL --config\" - all of which require access to the host, which anyone placing such a script has anyway.\n\n Example: [ \"address=/example.com/192.168.0.1\", \"address=/example.org/192.168.0.2\", \"address=/example.net/192.168.0.3\" ]";
	conf->misc.dnsmasq_lines.a = cJSON_CreateStringReference("Array of valid dnsmasq config line options");
	conf->misc.dnsmasq_lines.t = CONF_JSON_STRING_ARRAY;
	conf->misc.dnsmasq_lines.f = FLAG_RESTART_FTL | FLAG_API_READ_ONLY | FLAG_NO_CLUSTER;
	conf->misc.dnsmasq_lines.d.json = cJSON_CreateArray();
	conf->misc.dnsmasq_lines.c = validate_array_no_newline;

	conf->misc.extraLogging.k = "misc.extraLogging";
	conf->misc.extraLogging.h = "Log additional information about queries and replies to pihole.log\n\n When this setting is enabled, the log has extra information at the start of each line. This consists of a serial number which ties together the log lines associated with an individual query, and the IP address of the requestor. This setting is only effective if dns.queryLogging is enabled, too. This option is only useful for debugging and is not recommended for normal use.";
	conf->misc.extraLogging.t = CONF_BOOL;
	conf->misc.extraLogging.f = FLAG_RESTART_FTL;
	conf->misc.extraLogging.d.b = false;
	conf->misc.extraLogging.c = validate_stub; // Only type-based checking

	conf->misc.readOnly.k = "misc.readOnly";
	conf->misc.readOnly.h = "Put configuration into read-only mode. This will prevent any changes to the configuration file via the API or CLI. This setting useful when a configuration is to be forced/modified by some third-party application (like infrastructure-as-code providers) and should not be changed by any means.";
	conf->misc.readOnly.t = CONF_BOOL;
	conf->misc.readOnly.f = FLAG_API_CLI_READ_ONLY;
	conf->misc.readOnly.d.b = false;
	conf->misc.readOnly.c = validate_stub; // Only type-based checking

	conf->misc.normalizeCPU.k = "misc.normalizeCPU";
	conf->misc.normalizeCPU.h = "Should FTL normalize reported CPU usage?\n\n On multi-core systems, a high workload can lead to CPU usage numbers exceeding 100% (e.g., 200% on a quad-core system if two out of four cores are fully utilized). This may look alarming at first glance even though the system is not actually overloaded. Enabling this setting will divide the CPU usage by the number of cores, leading to more intuitive numbers (e.g., 50% for the same load on a quad-core system).\n Note that this setting only affects how CPU usage is *reported*, it does not change the actual CPU usage.";
	conf->misc.normalizeCPU.t = CONF_BOOL;
	conf->misc.normalizeCPU.d.b = true;
	conf->misc.normalizeCPU.c = validate_stub; // Only type-based checking

	conf->misc.hide_dnsmasq_warn.k = "misc.hide_dnsmasq_warn";
	conf->misc.hide_dnsmasq_warn.h = "Should FTL hide warnings coming from dnsmasq?\n\n By default, FTL reports warnings coming from the embedded dnsmasq DNS server to the FTL log file. These warnings can be useful to identify misconfigurations or problems with the DNS server. However, some warnings may be harmless and can be ignored in certain setups. Enabling this setting hides them in the FTL log file, the dnsmasq log is left untouched.";
	conf->misc.hide_dnsmasq_warn.t = CONF_BOOL;
	conf->misc.hide_dnsmasq_warn.d.b = false;
	conf->misc.hide_dnsmasq_warn.c = validate_stub; // Only type-based checking

	conf->misc.hide_connection_error.k = "misc.hide_connection_error";
	conf->misc.hide_connection_error.h = "Should FTL hide network connection errors?\n\n By default, FTL reports network connection errors (e.g., Connection prematurely closed by remote server) to the FTL log file. These warnings can be useful to identify intermittent network problems or general problem with upstream servers. However, in some setups, these warnings may be expected (e.g. due to low-quality Internet connectivity) and cannot be fixed. Enabling this setting hides them in the FTL log file, the dnsmasq log is left untouched.";
	conf->misc.hide_connection_error.t = CONF_BOOL;
	conf->misc.hide_connection_error.d.b = false;
	conf->misc.hide_connection_error.c = validate_stub; // Only type-based checking

	// sub-struct misc.check
	conf->misc.check.load.k = "misc.check.load";
	conf->misc.check.load.h = "Pi-hole is very lightweight on resources. Nevertheless, this does not mean that you should run Pi-hole on a server that is otherwise extremely busy as queuing on the system can lead to unnecessary delays in DNS operation as the system becomes less and less usable as the system load increases because all resources are permanently in use. To account for this, FTL regularly checks the system load. To bring this to your attention, FTL warns about excessive load when the 15 minute system load average exceeds the number of cores.\n\n This check can be disabled with this setting.";
	conf->misc.check.load.t = CONF_BOOL;
	conf->misc.check.load.d.b = true;
	conf->misc.check.load.c = validate_stub; // Only type-based checking

	conf->misc.check.disk.k = "misc.check.disk";
	conf->misc.check.disk.h = "FTL stores its long-term history in a database file on disk. Furthermore, FTL stores log files. By default, FTL warns if usage of the disk holding any crucial file exceeds 90%. You can set any integer limit between 0 to 100 (interpreted as percentages) where 0 means that checking of disk usage is disabled.";
	conf->misc.check.disk.a = cJSON_CreateStringReference("A positive integer value between 0 and 100");
	conf->misc.check.disk.t = CONF_UINT;
	conf->misc.check.disk.d.ui = 90;
	conf->misc.check.disk.c = validate_stub; // Only type-based checking

	conf->misc.check.shmem.k = "misc.check.shmem";
	conf->misc.check.shmem.h = "FTL stores history in shared memory to allow inter-process communication with forked dedicated TCP workers. If FTL runs out of memory, it cannot continue to work as queries cannot be analyzed any further. Hence, FTL checks if enough shared memory is available on your system and warns you if this is not the case.\n By default, FTL warns if the shared-memory usage exceeds 90%. You can set any integer limit between 0 to 100 (interpreted as percentages) where 0 means that checking of shared-memory usage is disabled.";
	conf->misc.check.shmem.a = cJSON_CreateStringReference("A positive integer value between 0 and 100");
	conf->misc.check.shmem.t = CONF_UINT;
	conf->misc.check.shmem.d.ui = 90;
	conf->misc.check.shmem.c = validate_stub; // Only type-based checking


	// struct debug
	conf->debug.database.k = "debug.database";
	conf->debug.database.h = "Print debugging information about database actions. This prints performed SQL statements as well as some general information such as the time it took to store the queries and how many have been saved to the database.";
	conf->debug.database.t = CONF_BOOL;
	conf->debug.database.f = FLAG_NO_CLUSTER;
	conf->debug.database.d.b = false;
	conf->debug.database.c = validate_stub; // Only type-based checking

	conf->debug.networking.k = "debug.networking";
	conf->debug.networking.h = "Prints a list of the detected interfaces on the startup of pihole-FTL. Also, prints whether these interfaces are IPv4 or IPv6 interfaces.";
	conf->debug.networking.t = CONF_BOOL;
	conf->debug.networking.f = FLAG_NO_CLUSTER;
	conf->debug.networking.d.b = false;
	conf->debug.networking.c = validate_stub; // Only type-based checking

	conf->debug.locks.k = "debug.locks";
	conf->debug.locks.h = "Print information about shared memory locks. Messages will be generated when waiting, obtaining, and releasing a lock.";
	conf->debug.locks.t = CONF_BOOL;
	conf->debug.locks.f = FLAG_NO_CLUSTER;
	conf->debug.locks.d.b = false;
	conf->debug.locks.c = validate_stub; // Only type-based checking

	conf->debug.queries.k = "debug.queries";
	conf->debug.queries.h = "Print extensive query information (domains, types, replies, etc.). This has always been part of the legacy debug mode of pihole-FTL.";
	conf->debug.queries.t = CONF_BOOL;
	conf->debug.queries.f = FLAG_NO_CLUSTER;
	conf->debug.queries.d.b = false;
	conf->debug.queries.c = validate_stub; // Only type-based checking

	conf->debug.flags.k = "debug.flags";
	conf->debug.flags.h = "Print flags of queries received by the DNS hooks. Only effective when DEBUG_QUERIES is enabled as well.";
	conf->debug.flags.t = CONF_BOOL;
	conf->debug.flags.f = FLAG_NO_CLUSTER;
	conf->debug.flags.d.b = false;
	conf->debug.flags.c = validate_stub; // Only type-based checking

	conf->debug.shmem.k = "debug.shmem";
	conf->debug.shmem.h = "Print information about shared memory buffers. Messages are either about creating or enlarging shmem objects or string injections.";
	conf->debug.shmem.t = CONF_BOOL;
	conf->debug.shmem.f = FLAG_NO_CLUSTER;
	conf->debug.shmem.d.b = false;
	conf->debug.shmem.c = validate_stub; // Only type-based checking

	conf->debug.gc.k = "debug.gc";
	conf->debug.gc.h = "Print information about garbage collection (GC): What is to be removed, how many have been removed and how long did GC take.";
	conf->debug.gc.t = CONF_BOOL;
	conf->debug.gc.f = FLAG_NO_CLUSTER;
	conf->debug.gc.d.b = false;
	conf->debug.gc.c = validate_stub; // Only type-based checking

	conf->debug.arp.k = "debug.arp";
	conf->debug.arp.h = "Print information about ARP table processing: How long did parsing take, whether read MAC addresses are valid, and if the macvendor.db file exists.";
	conf->debug.arp.t = CONF_BOOL;
	conf->debug.arp.f = FLAG_NO_CLUSTER;
	conf->debug.arp.d.b = false;
	conf->debug.arp.c = validate_stub; // Only type-based checking

	conf->debug.regex.k = "debug.regex";
	conf->debug.regex.h = "Controls if FTLDNS should print extended details about regex matching into FTL.log.";
	conf->debug.regex.t = CONF_BOOL;
	conf->debug.regex.f = FLAG_NO_CLUSTER;
	conf->debug.regex.d.b = false;
	conf->debug.regex.c = validate_stub; // Only type-based checking

	conf->debug.api.k = "debug.api";
	conf->debug.api.h = "Print extra debugging information concerning API calls. This includes the request, the request parameters, and the internal details about how the algorithms decide which data to present and in what form. This very verbose output should only be used when debugging specific API issues and can be helpful, e.g., when a client cannot connect due to an obscure API error. Furthermore, this setting enables logging of all API requests (auth log) and details about user authentication attempts.";
	conf->debug.api.t = CONF_BOOL;
	conf->debug.api.f = FLAG_NO_CLUSTER;
	conf->debug.api.d.b = false;
	conf->debug.api.c = validate_stub; // Only type-based checking

	conf->debug.tls.k = "debug.tls";
	conf->debug.tls.h = "Print extra debugging information about TLS connections. This includes the TLS version, the cipher suite, the certificate chain and much more. This very verbose output should only be used when debugging specific TLS issues and can be helpful, e.g., when a client cannot connect due to an obscure TLS error as modern browsers do not provide much information about the underlying TLS connection and most often give only very generic error messages without much/any underlying technical information.";
	conf->debug.tls.t = CONF_BOOL;
	conf->debug.tls.f = FLAG_NO_CLUSTER;
	conf->debug.tls.d.b = false;
	conf->debug.tls.c = validate_stub; // Only type-based checking

	conf->debug.overtime.k = "debug.overtime";
	conf->debug.overtime.h = "Print information about overTime memory operations, such as initializing or moving overTime slots.";
	conf->debug.overtime.t = CONF_BOOL;
	conf->debug.overtime.f = FLAG_NO_CLUSTER;
	conf->debug.overtime.d.b = false;
	conf->debug.overtime.c = validate_stub; // Only type-based checking

	conf->debug.status.k = "debug.status";
	conf->debug.status.h = "Print information about status changes for individual queries. This can be useful to identify unexpected unknown queries.";
	conf->debug.status.t = CONF_BOOL;
	conf->debug.status.f = FLAG_NO_CLUSTER;
	conf->debug.status.d.b = false;
	conf->debug.status.c = validate_stub; // Only type-based checking

	conf->debug.caps.k = "debug.caps";
	conf->debug.caps.h = "Print information about capabilities granted to the pihole-FTL process. The current capabilities are printed on receipt of SIGHUP, i.e., the current set of capabilities can be queried without restarting pihole-FTL (by setting DEBUG_CAPS=true and thereafter sending killall -HUP pihole-FTL).";
	conf->debug.caps.t = CONF_BOOL;
	conf->debug.caps.f = FLAG_NO_CLUSTER;
	conf->debug.caps.d.b = false;
	conf->debug.caps.c = validate_stub; // Only type-based checking

	conf->debug.dnssec.k = "debug.dnssec";
	conf->debug.dnssec.h = "Print information about DNSSEC activity";
	conf->debug.dnssec.t = CONF_BOOL;
	conf->debug.dnssec.f = FLAG_NO_CLUSTER;
	conf->debug.dnssec.d.b = false;
	conf->debug.dnssec.c = validate_stub; // Only type-based checking

	conf->debug.vectors.k = "debug.vectors";
	conf->debug.vectors.h = "FTL uses dynamically allocated vectors for various tasks. This config option enables extensive debugging information such as information about allocation, referencing, deletion, and appending.";
	conf->debug.vectors.t = CONF_BOOL;
	conf->debug.vectors.f = FLAG_NO_CLUSTER;
	conf->debug.vectors.d.b = false;
	conf->debug.vectors.c = validate_stub; // Only type-based checking

	conf->debug.resolver.k = "debug.resolver";
	conf->debug.resolver.h = "Extensive information about hostname resolution like which DNS servers are used in the first and second hostname resolving tries (only affecting internally generated PTR queries).";
	conf->debug.resolver.t = CONF_BOOL;
	conf->debug.resolver.f = FLAG_NO_CLUSTER;
	conf->debug.resolver.d.b = false;
	conf->debug.resolver.c = validate_stub; // Only type-based checking

	conf->debug.edns0.k = "debug.edns0";
	conf->debug.edns0.h = "Print debugging information about received EDNS(0) data.";
	conf->debug.edns0.t = CONF_BOOL;
	conf->debug.edns0.f = FLAG_NO_CLUSTER;
	conf->debug.edns0.d.b = false;
	conf->debug.edns0.c = validate_stub; // Only type-based checking

	conf->debug.clients.k = "debug.clients";
	conf->debug.clients.h = "Log various important client events such as change of interface (e.g., client switching from WiFi to wired or VPN connection), as well as extensive reporting about how clients were assigned to its groups.";
	conf->debug.clients.t = CONF_BOOL;
	conf->debug.clients.f = FLAG_NO_CLUSTER;
	conf->debug.clients.d.b = false;
	conf->debug.clients.c = validate_stub; // Only type-based checking

	conf->debug.aliasclients.k = "debug.aliasclients";
	conf->debug.aliasclients.h = "Log information related to alias-client processing.";
	conf->debug.aliasclients.t = CONF_BOOL;
	conf->debug.aliasclients.f = FLAG_NO_CLUSTER;
	conf->debug.aliasclients.d.b = false;
	conf->debug.aliasclients.c = validate_stub; // Only type-based checking

	conf->debug.events.k = "debug.events";
	conf->debug.events.h = "Log information regarding FTL's embedded event handling queue.";
	conf->debug.events.t = CONF_BOOL;
	conf->debug.events.f = FLAG_NO_CLUSTER;
	conf->debug.events.d.b = false;
	conf->debug.events.c = validate_stub; // Only type-based checking

	conf->debug.helper.k = "debug.helper";
	conf->debug.helper.h = "Log information about script helpers, e.g., due to dhcp-script.";
	conf->debug.helper.t = CONF_BOOL;
	conf->debug.helper.f = FLAG_NO_CLUSTER;
	conf->debug.helper.d.b = false;
	conf->debug.helper.c = validate_stub; // Only type-based checking

	conf->debug.config.k = "debug.config";
	conf->debug.config.h = "Print config parsing details";
	conf->debug.config.t = CONF_BOOL;
	conf->debug.config.f = FLAG_NO_CLUSTER;
	conf->debug.config.d.b = false;
	conf->debug.config.c = validate_stub; // Only type-based checking

	conf->debug.inotify.k = "debug.inotify";
	conf->debug.inotify.h = "Debug monitoring of "PIHOLE_INSTALL_DIR" filesystem events";
	conf->debug.inotify.t = CONF_BOOL;
	conf->debug.inotify.f = FLAG_NO_CLUSTER;
	conf->debug.inotify.d.b = false;
	conf->debug.inotify.c = validate_stub; // Only type-based checking

	conf->debug.webserver.k = "debug.webserver";
	conf->debug.webserver.h = "Debug monitoring of the webserver (CivetWeb) events";
	conf->debug.webserver.t = CONF_BOOL;
	conf->debug.webserver.f = FLAG_NO_CLUSTER;
	conf->debug.webserver.d.b = false;
	conf->debug.webserver.c = validate_stub; // Only type-based checking

	conf->debug.extra.k = "debug.extra";
	conf->debug.extra.h = "Temporary flag that may print additional information. This debug flag is meant to be used whenever needed for temporary investigations. The logged content may change without further notice at any time. Enabling this flag also raises the resolution of all log timestamps from milliseconds to microseconds.";
	conf->debug.extra.t = CONF_BOOL;
	conf->debug.extra.f = FLAG_NO_CLUSTER;
	conf->debug.extra.d.b = false;
	conf->debug.extra.c = validate_stub; // Only type-based checking

	conf->debug.reserved.k = "debug.reserved";
	conf->debug.reserved.h = "Reserved debug flag";
	conf->debug.reserved.t = CONF_BOOL;
	conf->debug.reserved.f = FLAG_NO_CLUSTER;
	conf->debug.reserved.d.b = false;
	conf->debug.reserved.c = validate_stub; // Only type-based checking

	conf->debug.ntp.k = "debug.ntp";
	conf->debug.ntp.h = "Print information about NTP synchronization";
	conf->debug.ntp.t = CONF_BOOL;
	conf->debug.ntp.f = FLAG_NO_CLUSTER;
	conf->debug.ntp.d.b = false;
	conf->debug.ntp.c = validate_stub; // Only type-based checking

	conf->debug.netlink.k = "debug.netlink";
	conf->debug.netlink.h = "Print information about netlink communication and parsing";
	conf->debug.netlink.t = CONF_BOOL;
	conf->debug.netlink.f = FLAG_NO_CLUSTER;
	conf->debug.netlink.d.b = false;
	conf->debug.netlink.c = validate_stub; // Only type-based checking

	conf->debug.timing.k = "debug.timing";
	conf->debug.timing.h = "Print timing information from various parts of FTL";
	conf->debug.timing.t = CONF_BOOL;
	conf->debug.timing.f = FLAG_NO_CLUSTER;
	conf->debug.timing.d.b = false;
	conf->debug.timing.c = validate_stub; // Only type-based checking

	conf->debug.performance.k = "debug.performance";
	conf->debug.performance.h = "Log gravity lookup and FTL DNS cache performance statistics every 5 minutes. For each operation type (gravity, antigravity, denylist, allowlist), reports the call count, average and maximum latency, and percentage of slow queries (>1 ms). Also reports the FTL cache hit/miss ratio, indicating how often gravity.db is queried at all.";
	conf->debug.performance.t = CONF_BOOL;
	conf->debug.performance.f = FLAG_NO_CLUSTER;
	conf->debug.performance.d.b = false;
	conf->debug.performance.c = validate_stub; // Only type-based checking

	conf->debug.dotdoh.k = "debug.dotdoh";
	conf->debug.dotdoh.h = "Print periodic per-upstream statistics for the encrypted-upstream (DoT/DoH) proxy: query throughput, connection reuse depth, TLS session resumption and how often a full handshake was needed. Useful for assessing keep-alive effectiveness against real upstream resolvers.";
	conf->debug.dotdoh.t = CONF_BOOL;
	conf->debug.dotdoh.f = FLAG_NO_CLUSTER;
	conf->debug.dotdoh.d.b = false;
	conf->debug.dotdoh.c = validate_stub; // Only type-based checking

	conf->debug.cluster.k = "debug.cluster";
	conf->debug.cluster.h = "Print debugging information about the cluster: every request sent to a peer, the answer it gave, and how the DHCP election and configuration synchronization decided.";
	conf->debug.cluster.t = CONF_BOOL;
	conf->debug.cluster.f = FLAG_NO_CLUSTER;
	conf->debug.cluster.d.b = false;
	conf->debug.cluster.c = validate_stub; // Only type-based checking

	conf->debug.all.k = "debug.all";
	conf->debug.all.h = "Set all debug flags at once. This is a convenience option to enable all debug flags at once. Note that this option is not persistent, setting it to true will enable all *remaining* debug flags but unsetting it will disable *all* debug flags.";
	conf->debug.all.t = CONF_ALL_DEBUG_BOOL;
	conf->debug.all.f = FLAG_NO_CLUSTER;
	conf->debug.all.d.b = false;
	conf->debug.all.c = validate_stub; // Only type-based checking

	// Post-processing:
	// Initialize and verify config data
	for(unsigned int i = 0; i < CONFIG_ELEMENTS; i++)
	{
		// Get pointer to memory location of this conf_item
		struct conf_item *conf_item = get_conf_item(conf, i);

		// Initialize config value with default one for all *except* the log file path
		if(conf_item != &conf->files.log.ftl)
			reset_config_default(conf_item);

		// Parse and split paths
		conf_item->p = gen_config_path(conf_item->k, '.');

		// Initialize environment variable name
		// Allocate memory for config key + prefix (sizeof includes the trailing '\0')
		const size_t envkey_size = strlen(conf_item->k) + sizeof(FTLCONF_PREFIX);
		conf_item->e = calloc(envkey_size, sizeof(char));

		// Build env key to look for
		strcpy(conf_item->e, FTLCONF_PREFIX);
		strcat(conf_item->e, conf_item->k);

		// Replace all "." by "_" as this is the convention used in v5.x and earlier
		for(unsigned int j = 0; j < envkey_size - 1; j++)
			if(conf_item->e[j] == '.')
				conf_item->e[j] = '_';

		// Verify all config options are defined above
		if(!conf_item->p || !conf_item->k || !conf_item->h || !conf_item->e || conf_item->t == 0)
		{
			log_err("Config option %u/%u (%s) is not fully configured!",
			        i, (unsigned int)CONFIG_ELEMENTS, conf_item->k ? conf_item->k : "N/A");
			continue;
		}

		// Verify config options with non-trivial type have allowed values
		if(conf_item->t != CONF_BOOL &&
		   conf_item->t != CONF_UINT &&
		   conf_item->t != CONF_UINT16 &&
		   conf_item->t != CONF_DOUBLE &&
		   conf_item->t != CONF_INT &&
		   conf_item->t != CONF_ALL_DEBUG_BOOL)
		{
			if(conf_item->a == NULL)
			{
				// At this point we know that conf_item->k is not NULL
				log_err("Config option %s (type %u) has no allowed values!", conf_item->k, conf_item->t);
				continue;
			}
		}

		// Verify we have no default string pointers to NULL
		if((conf_item->t == CONF_STRING || conf_item->t == CONF_STRING_ALLOCATED) && conf_item->d.s == NULL)
		{
			log_err("Config option %s has NULL default string!", conf_item->k);
			continue;
		}

		// Verify we have no default JSON pointers to NULL
		if(conf_item->t == CONF_JSON_STRING_ARRAY && conf_item->d.json == NULL)
		{
			log_err("Config option %s has NULL default JSON array!", conf_item->k);
			continue;
		}

		// Verify that all config options have a validator function
		if(conf_item->c == NULL)
		{
			log_err("Config option %s has no validator function!", conf_item->k);
			continue;
		}

		// If this is a boolean config option, and it has no allowed values - create a default
		if(conf_item->t == CONF_BOOL && conf_item->a == NULL)
		{
			conf_item->a = cJSON_CreateStringReference("true or false");
		}
	}
}

void reset_config_default(struct conf_item *conf_item)
{
	if(conf_item->t == CONF_JSON_STRING_ARRAY)
	{
		// Free allocated memory (if any)
		if(conf_item->v.json != NULL)
			cJSON_Delete(conf_item->v.json);

		// JSON objects really need to be duplicated as the config
		// structure stores only a pointer to memory somewhere else
		conf_item->v.json = cJSON_Duplicate(conf_item->d.json, true);
	}
	else if(conf_item->t == CONF_STRING_ALLOCATED)
	{
		// Free allocated memory (if any)
		if(conf_item->v.s != NULL)
			free(conf_item->v.s);

		// Allocated string: Make our own copy
		conf_item->v.s = strdup(conf_item->d.s);
	}
	else
	{
		// Ordinary value: Simply copy the union over
		memcpy(&conf_item->v, &conf_item->d, sizeof(conf_item->d));
	}
}

// A new web password revokes the MCP token, unless the environment pins it
void revoke_mcp_token(struct config *conf)
{
	struct conf_item *item = &conf->webserver.api.mcp.tokenHash;
	if(!(item->f & FLAG_ENV_VAR))
		reset_config_default(item);
}

// For a config about to replace the running one. A token changed together with
// the password belongs to the new one and stays
void revoke_mcp_token_on_new_password(struct config *conf)
{
	if(strcmp(conf->webserver.api.pwhash.v.s, config.webserver.api.pwhash.v.s) != 0 &&
	   strcmp(conf->webserver.api.mcp.tokenHash.v.s, config.webserver.api.mcp.tokenHash.v.s) == 0)
		revoke_mcp_token(conf);
}


// Remove the entries of a list that its validator rejects on their own and
// return whether what remains passes, leaving the rejection in valerr otherwise
static bool drop_invalid_entries(struct conf_item *conf_item, char valerr[VALIDATOR_ERRBUF_LEN])
{
	cJSON *array = conf_item->v.json;
	if(!cJSON_IsArray(array))
		return false;

	// The validator sees a one-element list, so its message names index 0
	char prefix[128];
	snprintf(prefix, sizeof(prefix), "%s[0]: ", conf_item->k);
	const size_t prefix_len = strlen(prefix);

	unsigned int idx = 0;
	for(cJSON *item = array->child, *next = NULL; item != NULL; item = next, idx++)
	{
		next = item->next;

		cJSON *single = cJSON_CreateArray();
		cJSON_AddItemToArray(single, cJSON_Duplicate(item, true));
		union conf_value value = { .json = single };
		char itemerr[VALIDATOR_ERRBUF_LEN] = { 0 };
		const bool valid = conf_item->c(&value, conf_item->k, itemerr);
		cJSON_Delete(single);
		if(valid)
			continue;

		const char *reason = strncmp(itemerr, prefix, prefix_len) == 0 ? itemerr + prefix_len : itemerr;
		log_err("Invalid value: %s[%u]: %s", conf_item->k, idx, reason);
		log_err("----> %s[%u] has been removed", conf_item->k, idx);
		cJSON_Delete(cJSON_DetachItemViaPointer(array, item));
	}

	// Rules spanning several entries only show on the list as a whole
	valerr[0] = '\0';
	return conf_item->c(&conf_item->v, conf_item->k, valerr);
}

// Set an item of one of the number types from text, which may be surrounded by
// white space. Used for the command line and the environment
enum number_result parse_conf_number(struct conf_item *item, const char *text)
{
	while(isspace((unsigned char)*text))
		text++;

	char *end = NULL;
	bool in_range = true;
	errno = 0;
	if(item->t == CONF_DOUBLE)
	{
		const double num = strtod(text, &end);
		if(end == text || !isfinite(num))
			return NUMBER_INVALID;
		item->v.d = num;
	}
	else if(item->t == CONF_INT || item->t == CONF_LONG)
	{
		long min = LONG_MIN, max = LONG_MAX;
		if(item->t == CONF_INT)
		{
			min = INT_MIN;
			max = INT_MAX;
		}
		const long num = strtol(text, &end, 0);
		if(end == text)
			return NUMBER_INVALID;
		in_range = errno == 0 && num >= min && num <= max;
		const long val = num < min ? min : num > max ? max : num;
		if(item->t == CONF_INT)
			item->v.i = (int)val;
		else
			item->v.l = val;
	}
	else
	{
		const unsigned long max = item->t == CONF_UINT16 ? UINT16_MAX : UINT_MAX;
		unsigned long num = strtoul(text, &end, 10);
		if(end == text)
			return NUMBER_INVALID;
		const bool negative = *text == '-';
		// A negative number keeps the queries forever, see readTOMLvalue()
		in_range = negative ? strcmp(item->k, "database.maxDBdays") == 0 : errno == 0 && num <= max;
		if(errno != 0 || num > max || (negative && num != 0))
			num = max;
		if(item->t == CONF_UINT16)
			item->v.u16 = (uint16_t)num;
		else
			item->v.ui = (unsigned int)num;
	}

	while(isspace((unsigned char)*end))
		end++;

	return !in_range ? NUMBER_OUT_OF_RANGE : *end != '\0' ? NUMBER_PARTIAL : NUMBER_OKAY;
}

// The web server stays off with an invalid list. The defaults of these items
// would make it reachable for clients they are meant to keep out
bool keep_invalid_value(const struct conf_item *conf_item)
{
	return conf_item->c == validate_webserver_acl || conf_item->c == validate_webserver_port;
}

/**
 * @brief Hold a configuration to the same rules every way of setting it obeys.
 *
 * Runs the validator each config item declares, then the rules spanning several
 * items, which a validator seeing one value at a time cannot express.
 *
 * @param conf Configuration to check
 * @param reset If true, an offending item is reset to its default (a list only
 *              loses its offending entries) and the check continues; if false,
 *              the first rejection ends it
 * @param err Buffer receiving the rejection, may be NULL when \p reset is true
 * @return Whether the configuration is acceptable
 */
bool validate_config(struct config *conf, const bool reset, char err[VALIDATOR_ERRBUF_LEN])
{
	for(unsigned int i = 0; i < CONFIG_ELEMENTS; i++)
	{
		struct conf_item *conf_item = get_conf_item(conf, i);

		char valerr[VALIDATOR_ERRBUF_LEN] = { 0 };

		// Enforce the vendored tomlc17 parser's hard array size limit before
		// validating the contents. Oversized arrays cannot be parsed back from
		// pihole.toml and would break the next config reload.
		if(config_array_too_large(conf_item, valerr))
		{
			if(!reset)
			{
				if(err != NULL)
					snprintf(err, VALIDATOR_ERRBUF_LEN, "%s", valerr);
				return false;
			}

			const int total = cJSON_GetArraySize(conf_item->v.json);
			cJSON *item = cJSON_GetArrayItem(conf_item->v.json, CONF_ARRAY_MAX);
			unsigned int dropped = 0u;
			while(item != NULL)
			{
				cJSON *next = item->next;
				cJSON_Delete(cJSON_DetachItemViaPointer(conf_item->v.json, item));
				item = next;
				dropped++;
			}
			log_err("Invalid value: %s: array too large (%d entries, limit %d)",
			        conf_item->k, total, CONF_ARRAY_MAX);
			log_err("----> %s has been truncated to the first %d entries (dropped %u)",
			        conf_item->k, CONF_ARRAY_MAX, dropped);

			// Fall through to validate the remaining entries below
			valerr[0] = '\0';
		}

		if(conf_item->c == NULL)
			continue;

		if(conf_item->c(&conf_item->v, conf_item->k, valerr))
			continue;

		if(!reset)
		{
			if(err != NULL)
				snprintf(err, VALIDATOR_ERRBUF_LEN, "%s", valerr);
			return false;
		}

		// Not reset to the default, which is open to everyone
		if(keep_invalid_value(conf_item))
		{
			log_err("Invalid value: %s", valerr);
			log_err("----> The web server cannot start before %s is corrected", conf_item->k);
			continue;
		}

		// A list loses only the entries that fail, not every entry it holds
		if(conf_item->t == CONF_JSON_STRING_ARRAY && drop_invalid_entries(conf_item, valerr))
			continue;

		// The validator's message opens with the key, so it is not repeated
		log_err("Invalid value: %s", valerr);
		log_err("----> %s has been reset to its default value", conf_item->k);
		reset_config_default(conf_item);
	}

	if(!reset)
	{
		char patherr[VALIDATOR_ERRBUF_LEN] = { 0 };
		if(!validate_config_paths(conf, patherr, NULL))
		{
			if(err != NULL)
				snprintf(err, VALIDATOR_ERRBUF_LEN, "%s", patherr);
			return false;
		}
	}
	else
		resolve_config_paths(conf);

	return true;
}


/**
 * @brief Determine and set default webserver ports if neither imported from
 * setupVars.conf nor set by an environment variable.
 *
 * @param conf Pointer to the configuration structure.
 */
static void get_web_port(struct config *conf)
{
	// Determine default webserver ports if not imported from setupVars.conf
	if(conf->webserver.port.f & FLAG_CONF_IMPORTED)
	{
		log_info("Webserver ports already imported from legacy config files, skipping default port detection");
		return;
	}
	if(conf->webserver.port.f & FLAG_ENV_VAR)
	{
		log_info("Webserver ports set by environment variable, skipping default port detection");
		return;
	}

	// else:
	// Check if ports 80/TCP and 443/TCP are already in use
	const in_port_t http_port = port_in_use(80, SOCK_STREAM) ? 8080 : 80;
	const in_port_t https_port = port_in_use(443, SOCK_STREAM) ? 8443 : 443;

	// Create a string with the default ports
	// Allocate memory for the string
	const size_t portstrlen = 64;
	char *ports = calloc(portstrlen, sizeof(char));
	if(ports == NULL)
	{
		log_err("Unable to allocate memory for default ports string");
		return;
	}
	// Create the string
	snprintf(ports, portstrlen, "%do,%dos", http_port, https_port);

	// Append IPv6 ports if IPv6 is enabled
	const bool have_ipv6 = ipv6_enabled();
	if(have_ipv6)
		snprintf(ports + strlen(ports), portstrlen - strlen(ports),
			",[::]:%do,[::]:%dos", http_port, https_port);

	// Set default values for webserver ports
	if(conf->webserver.port.t == CONF_STRING_ALLOCATED)
		free(conf->webserver.port.v.s);
	conf->webserver.port.v.s = ports;
	conf->webserver.port.t = CONF_STRING_ALLOCATED;

	log_info("Config initialized with webserver ports %d (HTTP) and %d (HTTPS), IPv6 support is %s",
	         http_port, https_port, have_ipv6 ? "enabled" : "disabled");
}

// Disable the inbound DoT or DoQ server if it is not configured yet and another
// program, e.g., a DoT frontend, uses port 853 (TCP or UDP). FTL would take the
// port from it when it starts first at the next boot.
void yield_used_port(struct config *conf, struct conf_item *item)
{
	const bool doq = item == &conf->dns.doq;
	if((!doq && item != &conf->dns.dot) || item->f & FLAG_ENV_VAR ||
	   !port_in_use(DOT_PORT, doq ? SOCK_DGRAM : SOCK_STREAM))
		return;

	item->v.b = false;
	log_warn("Another program uses %s port %d, setting %s to false",
	         doq ? "UDP" : "TCP", DOT_PORT, item->k);
}

bool migrate_config_v6(struct config *conf)
{
	// Check if MIGRATION_TARGET_V6 exists and is a directory
	// Ideally, this directory should be created by the installer but users
	// may have deleted it manually and it is necessary for restoring
	// Teleporter files
	create_migration_target_v6();

	// If the migration target does not exist, we need to migrate the config
	log_info("Migrating config to Pi-hole v6.0 format");

	// Initialize config with default values
	initConfig(conf);

	// If no previous config file could be read, we are likely either running
	// for the first time or we are upgrading from a version prior to v6.0
	// In this case, we try to read the legacy config files
	const char *path = "";
	if((path = readFTLlegacy(conf)) != NULL)
	{
		const char *target = MIGRATION_TARGET_V6"/pihole-FTL.conf";
		log_info("Moving %s to %s", path, target);
		if(rename(path, target) != 0)
			log_warn("Unable to move %s to %s: %s", path, target, strerror(errno));
	}
	else
		log_info("No legacy config file found, using defaults");

	// Import bits and pieces from legacy config files
	// setupVars.conf
	importsetupVarsConf(conf);
	// 04-pihole-static-dhcp.conf
	read_legacy_dhcp_static_config(conf);
	// 05-pihole-custom-cname.conf
	read_legacy_cnames_config(conf);
	// custom.list
	read_legacy_custom_hosts_config(conf);

	// Determine and set default webserver ports if not imported from
	// setupVars.conf
	get_web_port(conf);

	// Hold the migrated values to the same rules every other way of setting
	// them obeys. The legacy file is not necessarily one we wrote: it can be
	// uploaded as a Teleporter archive, which makes this a way into the
	// configuration that would otherwise run no validator at all. Migrating
	// must not fail outright, though - it also runs for genuine upgrades - so
	// an offending value is reset to its default and the reason is logged.
	validate_config(conf, true, NULL);

	// A Teleporter import migrates a copy while the API and resolver threads
	// keep reading the running config. The finished copy replaces it here the
	// same way every other config change does
	if(conf != &config)
	{
		revoke_mcp_token_on_new_password(conf);
		replace_config(conf);
	}

	// Initialize the TOML config file
	writeFTLtoml(true, NULL);
	char errbuf[ERRBUF_SIZE] = { 0 };
	write_dnsmasq_config(&config, DNSMASQ_INSTALL, errbuf);
	write_custom_list();

	return true;
}

// Set when FTL did not start from pihole.toml but from a backup or the defaults
static bool fallback_config = false;

bool config_from_fallback(void)
{
	return fallback_config;
}

bool readFTLconf(struct config *conf, const bool rewrite)
{
	// Initialize config with default values
	initConfig(conf);

	// First, read the environment
	getEnvVars();

	// Taken before reading so a change made meanwhile is not mistaken for
	// what we read
	uint8_t checksum[SHA256_DIGEST_SIZE] = { 0 };
	if(file_exists(GLOBALTOMLPATH))
		sha256sum(GLOBALTOMLPATH, checksum, false);

	// Try to read TOML config file
	// If we cannot parse /etc/pihole.toml (due to missing or invalid syntax),
	// we try to read the rotated files in /etc/pihole/config_backup starting at
	// the most recent one and going back in time until we find a valid config
	for(unsigned int i = 0; i < MAX_ROTATIONS; i++)
	{
		toml_datum_t toml = { 0 };
		if(readFTLtoml(NULL, conf, toml, rewrite, NULL, i, false, NULL))
		{
			// What is derived from the configuration rather than
			// read out of it on every call
			config_update_derived(conf);

			// What a later write compares pihole.toml against
			memcpy(last_checksum, checksum, SHA256_DIGEST_SIZE);
			remember_config(conf);
			fallback_config = i > 0;

			// If successful, we write the config file back to disk
			// to ensure that all options are present and comments
			// about options deviating from the default are present
			if(rewrite)
			{
				// Open webserver.log and pihole.log now that paths are
				// known from the config.  CLI invocations (rewrite == false)
				// never reach here, so log files are not created on
				// pihole-FTL --config etc.
				open_log_fds(false);
				// Before dnsmasq's configuration is written from it
				cluster_dhcp_startup(conf);
				writeFTLtoml(true, NULL);
				char errbuf[ERRBUF_SIZE] = { 0 };
				if(!write_dnsmasq_config(conf, DNSMASQ_INSTALL, errbuf))
					adopt_installed_upstreams(conf);
				write_custom_list();
			}
			return true;
		}
	}

	log_info("No config file nor backup available, using defaults");
	fallback_config = true;

	// If we reach this point, we could not read the TOML config file When
	// this functions is invoked to run without rewriting, we are likely
	// running interactively and do not want to migrate settings (yet):
	// using defaults is fine in this case
	if(!rewrite)
	{
		// Another --config may create the first file before we take the
		// install lock. Keep the defaults as our comparison point so
		// merge_config_file() can take in that first edit too.
		memcpy(last_checksum, checksum, SHA256_DIGEST_SIZE);
		remember_config(conf);
		return false;
	}

	// When we reach this point but the FTL TOML config file exists, it may
	// contain errors such as syntax errors, etc. We move it into a
	// ".broken" location so it can be revisited later
	if(file_exists(GLOBALTOMLPATH))
	{
		const char new_name[] = GLOBALTOMLPATH ".broken";
		log_warn("%s could not be read or parsed, moving it to %s", GLOBALTOMLPATH, new_name);
		rotate_files(new_name, NULL);
		rename(GLOBALTOMLPATH, new_name);
	}

	// Environment variables override the defaults as they override the
	// values of a config file
	applyEnvVars(conf);

	// Determine and set default webserver ports if neither imported from
	// setupVars.conf nor set by an environment variable
	get_web_port(&config);
	yield_used_port(conf, &conf->dns.dot);
	yield_used_port(conf, &conf->dns.doq);

	// Hold the result to the rules of a config file
	validate_config(conf, true, NULL);

	// Open webserver.log and pihole.log now that their paths are known
	open_log_fds(false);
	// Initialize the TOML config file
	writeFTLtoml(true, NULL);
	char errbuf[ERRBUF_SIZE] = { 0 };
	if(!write_dnsmasq_config(conf, DNSMASQ_INSTALL, errbuf))
		adopt_installed_upstreams(conf);
	write_custom_list();

	return false;
}

static bool getLogFilePathENV(void)
{
	const char *val = getenv(FTLCONF_PREFIX "files_log_ftl");
	if(val == NULL)
		return false;

	// Validate the path the same way the regular config load does. The
	// rejection is not reported here: logging is not available yet at this
	// early stage, but the regular env parse reports the same issue later on.
	union conf_value tmp = { .s = (char *)val };
	char err[VALIDATOR_ERRBUF_LEN] = { 0 };
	if(!validate_filepath(&tmp, config.files.log.ftl.k, err))
		return false;

	char *copy = strdup(val);
	if(copy == NULL)
		return false;

	config.files.log.ftl.v.s = copy;
	config.files.log.ftl.t = CONF_STRING_ALLOCATED;
	return true;
}

bool getLogFilePath(bool try_read)
{
	// Initialize memory
	memset(&config, 0, sizeof(config));

	// Initialize the config file path
	config.files.log.ftl.k = "files.log.ftl";
	config.files.log.ftl.h = "The location of FTL's log file";
	config.files.log.ftl.a = cJSON_CreateStringReference("any writable file");
	config.files.log.ftl.t = CONF_STRING;
	config.files.log.ftl.d.s = (char*)"/var/log/pihole/FTL.log";
	config.files.log.ftl.v.s = config.files.log.ftl.d.s;
	config.files.log.ftl.c = validate_filepath;
	config.files.log.ftl.f = FLAG_RESTART_FTL | FLAG_NO_CLUSTER;

	// Try sources in priority order: ENV > TOML > legacy
	if(try_read && !getLogFilePathENV() && !getLogFilePathTOML())
		return getLogFilePathLegacy(&config, NULL);

	return true;
}

enum blocking_status get_blockingstatus(void)
{
	if(dnsmasq_failed)
		return DNS_FAILED;

	return blocking_exempts(NULL) ? BLOCKING_DISABLED : BLOCKING_ENABLED;
}

// Copy the settings of the special domains into shared memory, where forked TCP
// workers see a change, too. The caller holds the SHM lock
void share_blocking_settings(void)
{
	if(counters == NULL)
		return;

	counters->blocking.mozillaCanary = config.dns.specialDomains.mozillaCanary.v.b;
	counters->blocking.iCloudPrivateRelay = config.dns.specialDomains.iCloudPrivateRelay.v.b;
	counters->blocking.designatedResolver = config.dns.specialDomains.designatedResolver.v.designated_resolver_mode;
}

// Change the global status, permanently if delay is zero.
// The caller holds lock_config(), writing may reacquire the SHM lock
void set_blockingstatus(const bool enabled, const double delay)
{
	// Once a timer expires, the configured status applies again, so that has
	// to be the opposite of the requested one
	const bool active = delay > 0 ? !enabled : enabled;
	const enum blocking_status timed = enabled ? BLOCKING_ENABLED : BLOCKING_DISABLED;

	lock_shm();
	const bool changed = config.dns.blocking.active.v.b != active;
	config.dns.blocking.active.v.b = active;
	set_blocking_override(BLOCKING_GLOBAL, 0, -1, 0, delay > 0 ? timed : BLOCKING_UNKNOWN, delay);
	unlock_shm();
	if(changed)
		writeFTLtoml(true, NULL);
}

const char * __attribute__ ((const)) get_conf_type_str(const enum conf_type type)
{
	switch(type)
	{
		case CONF_BOOL:
		case CONF_ALL_DEBUG_BOOL:
			return "boolean";
		case CONF_INT:
			return "integer";
		case CONF_UINT: // fall through
			return "unsigned integer";
		case CONF_UINT16:
			return "unsigned integer (16 bit)";
		case CONF_LONG:
			return "long integer";
		case CONF_DOUBLE:
			return "double";
		case CONF_STRING: // fall through
		case CONF_STRING_ALLOCATED:
			return "string";
		case CONF_ENUM_PTR_TYPE:
		case CONF_ENUM_BUSY_TYPE:
		case CONF_ENUM_BLOCKING_MODE:
		case CONF_ENUM_REFRESH_HOSTNAMES:
		case CONF_ENUM_LISTENING_MODE:
		case CONF_ENUM_WEB_THEME:
		case CONF_ENUM_TEMP_UNIT:
		case CONF_ENUM_TLS_VERSION:
		case CONF_ENUM_BLOCKING_EDNS_MODE:
		case CONF_ENUM_DESIGNATED_RESOLVER:
			return "enum (string)";
		case CONF_ENUM_PRIVACY_LEVEL:
			return "enum (unsigned integer)";
		case CONF_STRUCT_IN_ADDR:
			return "IPv4 address";
		case CONF_STRUCT_IN6_ADDR:
			return "IPv6 address";
		case CONF_JSON_STRING_ARRAY:
			return "string array";
		case CONF_PASSWORD:
			return "password (write-only string)";
		default:
			return "unknown";
	}
}

// Counts how often the configuration was replaced. A cluster node looks at this
// to find out whether anything changed since it last told its peers, which is
// cheaper by far than comparing every item on a timer
volatile unsigned long config_generation = 0;
// ...and the generation the last change made on this node produced. A change
// taken from a peer moves the first and not this one
volatile unsigned long config_local_generation = 0;

// Date the items in which, all with the same time
static void stamp(const bool which[CONFIG_ELEMENTS], const double when)
{
	double stamps[CONFIG_ELEMENTS];
	for(unsigned int i = 0; i < CONFIG_ELEMENTS; i++)
		stamps[i] = when;

	cluster_stamp_items(which, stamps);
}

// This node's configuration, as of now, whether or not anybody has changed it.
//
// Nodes compare configurations by when they were last changed, and a cluster
// where nobody has changed anything since it was built has every node at zero -
// so no node is ever newer than another and no configuration travels, in either
// direction, for good. That is what a cluster assembled from the command line
// looks like: none of the settings that recipe touches moves the timestamp.
// One node saying "mine, as of now" is what gets them talking
void config_stamp_baseline(const bool which[CONFIG_ELEMENTS])
{
	if(!cluster_state_known())
		return;

	// Deliberately not now - see CLUSTER_BASELINE_STAMP. A member holding a
	// real configuration can be out of touch for a single round while the
	// others decide that nobody has one, and a declaration stamped now would
	// outrank the thing it exists to defer to
	stamp(which, CLUSTER_BASELINE_STAMP);
}

// Writing the running configuration out, and saying so when it does not land.
//
// Every writer that has already replaced the live configuration is in the same
// position when the file refuses it: the node keeps running on something no disk
// records, and the next start reads the old file, computes a fingerprint that
// matches neither, calls the difference a change made while it was down - dating
// this node newer than the edit it has just lost - and hands the stale document
// to every peer. Nothing here can put that right, so it is said as loudly as it
// can be said, in one place rather than four
bool config_write(void)
{
	if(writeFTLtoml(true, NULL))
		return true;

	log_err("The configuration was applied but could not be written to %s - this node will lose it when it restarts, and may hand the older one to the rest of the cluster",
	        GLOBALTOMLPATH);
	return false;
}

void config_stamp_local_change(void)
{
	// Before the cluster has read its state this node does not know who it
	// is yet, and what FTL writes while starting up is not a change anybody
	// made. Only the items that moved are dated: a change to one setting is
	// not a newer version of all the others
	bool moved[CONFIG_ELEMENTS] = { false };
	if(!cluster_state_known() || !cluster_config_moved(moved))
		return;

	stamp(moved, double_time());
	config_local_generation = config_generation;
}

// A value rewritten without anybody changing what it means, such as a password
// hash upgraded at login. Dated just above the version it replaces rather than
// now, so it reaches the nodes holding that version but never outranks a change
// made elsewhere in the meantime
void config_stamp_rewrite(void)
{
	bool moved[CONFIG_ELEMENTS] = { false };
	if(!cluster_state_known() || !cluster_config_moved(moved))
		return;

	double stamps[CONFIG_ELEMENTS];
	for(unsigned int i = 0; i < CONFIG_ELEMENTS; i++)
		stamps[i] = nextafter(cluster_item_changed(i), INFINITY);

	cluster_stamp_items(moved, stamps);
	config_local_generation = config_generation;
}

// Items taken from a peer were changed when that peer says they were, not now:
// this node holds them from now on, and says so to the rest of the cluster.
// Stamping them with the present would make every node that took a change look
// newer than the node that made it. changed is zero for every item not taken
void config_stamp_cluster_change(const double changed[CONFIG_ELEMENTS])
{
	if(!cluster_state_known())
		return;

	// Recorded as held, so the next change here is not read as touching them
	bool moved[CONFIG_ELEMENTS] = { false };
	cluster_config_moved(moved);

	bool taken[CONFIG_ELEMENTS] = { false };
	for(unsigned int i = 0; i < CONFIG_ELEMENTS; i++)
		taken[i] = changed[i] > 0.0;

	cluster_stamp_items(taken, changed);
}

static const char *getJSONvalue(struct conf_item *conf_item, cJSON *elem)
{
	if(conf_item == NULL || elem == NULL)
	{
		log_debug(DEBUG_CONFIG, "getJSONvalue(%p, %p) called with invalid arguments, skipping",
		          conf_item, elem);
		return "invalid arguments";
	}
	switch(conf_item->t)
	{
		case CONF_BOOL:
		{
			// Check type
			if(!cJSON_IsBool(elem))
				return "not of type bool";
			// Set item
			conf_item->v.b = elem->valueint;
			log_debug(DEBUG_CONFIG, "%s = %s", conf_item->k, conf_item->v.b ? "true" : "false");
			break;
		}
		case CONF_ALL_DEBUG_BOOL:
		{
			// Check type
			if(!cJSON_IsBool(elem))
				return "not of type bool";
			// Set item
			conf_item->v.b = elem->valueint;
			log_debug(DEBUG_CONFIG, "%s = %s (this affects all debug items)", conf_item->k, conf_item->v.b ? "true" : "false");
			break;
		}
		case CONF_INT:
		{
			// 1. Check it is a number
			// 2. Check the number is within the allowed range for the given data type
			if(!cJSON_IsNumber(elem) ||
			   elem->valuedouble < INT_MIN || elem->valuedouble > INT_MAX)
				return "not of type integer";
			// Set item
			conf_item->v.i = elem->valueint;
			log_debug(DEBUG_CONFIG, "%s = %i", conf_item->k, conf_item->v.i);
			break;
		}
		case CONF_UINT:
		{
			// 1. Check it is a number
			// 2. Check the number is within the allowed range for the given data type
			if(!cJSON_IsNumber(elem) ||
			   elem->valuedouble < 0 || elem->valuedouble > UINT_MAX)
				return "not of type unsigned integer";
			// Set item
			conf_item->v.ui = elem->valuedouble;
			log_debug(DEBUG_CONFIG, "%s = %u", conf_item->k, conf_item->v.ui);
			break;
		}
		case CONF_UINT16:
		{
			// 1. Check it is a number
			// 2. Check the number is within the allowed range for the given data type
			if(!cJSON_IsNumber(elem) ||
			   elem->valuedouble < 0 || elem->valuedouble > UINT16_MAX)
				return "not of type unsigned integer (16bit)";
			// Set item
			conf_item->v.u16 = elem->valuedouble;
			log_debug(DEBUG_CONFIG, "%s = %u", conf_item->k, conf_item->v.u16);
			break;
		}
		case CONF_LONG:
		{
			// 1. Check it is a number
			// 2. Check the number is within the allowed range for the given data type
			if(!cJSON_IsNumber(elem) ||
			   elem->valuedouble < (double)LONG_MIN || elem->valuedouble > (double)LONG_MAX)
				return "not of type long";
			// Set item
			conf_item->v.l = elem->valuedouble;
			log_debug(DEBUG_CONFIG, "%s = %li", conf_item->k, conf_item->v.l);
			break;
		}
		case CONF_DOUBLE:
		{
			// Check it is a number
			if(!cJSON_IsNumber(elem))
				return "not a number";
			// Set item
			conf_item->v.d = elem->valuedouble;
			log_debug(DEBUG_CONFIG, "%s = %f", conf_item->k, conf_item->v.d);
			break;
		}
		case CONF_STRING:
		case CONF_STRING_ALLOCATED:
		{
			// Check type
			if(!cJSON_IsString(elem))
				return "not of type string";
			// Free previously allocated memory (if applicable)
			if(conf_item->t == CONF_STRING_ALLOCATED)
				free(conf_item->v.s);
			// Set item
			conf_item->v.s = strdup(elem->valuestring);
			conf_item->t = CONF_STRING_ALLOCATED; // allocated now
			log_debug(DEBUG_CONFIG, "%s = \"%s\"", conf_item->k,
			          is_secret_conf_item(conf_item) ? "(hidden)" : conf_item->v.s);
			break;
		}
		case CONF_PASSWORD:
		{
			// Check type
			if(!cJSON_IsString(elem))
				return "not of type string";
			if(strcmp(elem->valuestring, PASSWORD_VALUE) == 0)
			{
				// Check if password is unchanged (default value set by PASSWORD_VALUE)
				log_debug(DEBUG_CONFIG, "Not setting %s (password unchanged)", conf_item->k);
				break;
			}

			if(!set_and_check_password(conf_item, elem->valuestring))
				return "password hash verification failed";

			break;
		}
		case CONF_ENUM_PTR_TYPE:
		{
			// Check type
			if(!cJSON_IsString(elem))
				return "not of type string";
			const int ptr_type = get_ptr_type_val(elem->valuestring);
			if(ptr_type == -1)
				return "invalid option";
			// Set item
			conf_item->v.ptr_type = ptr_type;
			log_debug(DEBUG_CONFIG, "%s = %d", conf_item->k, conf_item->v.ptr_type);
			break;
		}
		case CONF_ENUM_BUSY_TYPE:
		{
			// Check type
			if(!cJSON_IsString(elem))
				return "not of type string";
			const int busy_reply = get_busy_reply_val(elem->valuestring);
			if(busy_reply == -1)
				return "invalid option";
			// Set item
			conf_item->v.busy_reply = busy_reply;
			log_debug(DEBUG_CONFIG, "%s = %d", conf_item->k, conf_item->v.busy_reply);
			break;
		}
		case CONF_ENUM_BLOCKING_MODE:
		{
			// Check type
			if(!cJSON_IsString(elem))
				return "not of type string";
			const int blocking_mode = get_blocking_mode_val(elem->valuestring);
			if(blocking_mode == -1)
				return "invalid option";
			// Set item
			conf_item->v.blocking_mode = blocking_mode;
			log_debug(DEBUG_CONFIG, "%s = %d", conf_item->k, conf_item->v.blocking_mode);
			break;
		}
		case CONF_ENUM_DESIGNATED_RESOLVER:
		{
			// Check type
			if(!cJSON_IsString(elem))
				return "not of type string";
			const int mode = get_designated_resolver_mode_val(elem->valuestring);
			if(mode == -1)
				return "invalid option";
			// Set item
			conf_item->v.designated_resolver_mode = mode;
			log_debug(DEBUG_CONFIG, "%s = %d", conf_item->k, conf_item->v.designated_resolver_mode);
			break;
		}
		case CONF_ENUM_REFRESH_HOSTNAMES:
		{
			// Check type
			if(!cJSON_IsString(elem))
				return "not of type string";
			const int refresh_hostnames = get_refresh_hostnames_val(elem->valuestring);
			if(refresh_hostnames == -1)
				return "invalid option";
			// Set item
			conf_item->v.refresh_hostnames = refresh_hostnames;
			log_debug(DEBUG_CONFIG, "%s = %d", conf_item->k, conf_item->v.refresh_hostnames );
			break;
		}
		case CONF_ENUM_LISTENING_MODE:
		{
			// Check type
			if(!cJSON_IsString(elem))
				return "not of type string";
			const int listeningMode = get_listeningMode_val(elem->valuestring);
			if(listeningMode == -1)
				return "invalid option";
			// Set item
			conf_item->v.listeningMode = listeningMode;
			log_debug(DEBUG_CONFIG, "%s = %d", conf_item->k, conf_item->v.listeningMode);
			break;
		}
		case CONF_ENUM_WEB_THEME:
		{
			// Check type
			if(!cJSON_IsString(elem))
				return "not of type string";
			const int web_theme = get_web_theme_val(elem->valuestring);
			if(web_theme == -1)
				return "invalid option";
			// Set item
			conf_item->v.web_theme = web_theme;
			log_debug(DEBUG_CONFIG, "%s = %d", conf_item->k, conf_item->v.web_theme);
			break;
		}
		case CONF_ENUM_TEMP_UNIT:
		{
			// Check type
			if(!cJSON_IsString(elem))
				return "not of type string";
			const int temp_unit = get_temp_unit_val(elem->valuestring);
			if(temp_unit == -1)
				return "invalid option";
			// Set item
			conf_item->v.temp_unit = temp_unit;
			log_debug(DEBUG_CONFIG, "%s = %d", conf_item->k, conf_item->v.temp_unit);
			break;
		}
		case CONF_ENUM_TLS_VERSION:
		{
			// Check type
			if(!cJSON_IsString(elem))
				return "not of type string";
			const int tls_version = get_tls_version_val(elem->valuestring);
			if(tls_version == -1)
				return "invalid option";
			// Set item
			conf_item->v.tls_version = tls_version;
			log_debug(DEBUG_CONFIG, "%s = %d", conf_item->k, conf_item->v.tls_version);
			break;
		}
		case CONF_ENUM_BLOCKING_EDNS_MODE:
		{
			// Check type
			if(!cJSON_IsString(elem))
				return "not of type string";
			const int edns_mode = get_edns_mode_val(elem->valuestring);
			if(edns_mode == -1)
				return "invalid option";
			// Set item
			conf_item->v.edns_mode = edns_mode;
			log_debug(DEBUG_CONFIG, "%s = %d", conf_item->k, conf_item->v.edns_mode);
			break;
		}
		case CONF_ENUM_PRIVACY_LEVEL:
		{
			// Check type
			int value = 0;
			if(cJSON_IsNumber(elem))
				value = elem->valueint;
			else if(cJSON_IsString(elem) && sscanf(elem->valuestring, "%i", &value) == 1)
				; // value imported into variable
			else
				return "not of type integer";
			// Check allowed interval
			if(value < PRIVACY_SHOW_ALL || value > PRIVACY_MAXIMUM)
				return "not within valid range";
			// Set item
			conf_item->v.i = value;
			log_debug(DEBUG_CONFIG, "%s = %d", conf_item->k, conf_item->v.i);
			break;
		}
		case CONF_STRUCT_IN_ADDR:
		{
			struct in_addr addr4 = { 0 };
			if(!cJSON_IsString(elem))
				return "not of type string";
			if(strlen(elem->valuestring) == 0)
			{
				// Special case: empty string -> 0.0.0.0
				conf_item->v.in_addr.s_addr = INADDR_ANY;
			}
			else if(inet_pton(AF_INET, elem->valuestring, &addr4))
			{
				// Set item
				memcpy(&conf_item->v.in_addr, &addr4, sizeof(addr4));
			}
			else
				return "not a valid IPv4 address";
			log_debug(DEBUG_CONFIG, "%s = \"%s\"", conf_item->k, elem->valuestring);
			break;
		}
		case CONF_STRUCT_IN6_ADDR:
		{
			struct in6_addr addr6 = { 0 };
			if(!cJSON_IsString(elem))
				return "not of type string";
			if(strlen(elem->valuestring) == 0)
			{
				// Special case: empty string -> ::
				memcpy(&conf_item->v.in6_addr, &in6addr_any, sizeof(in6addr_any));
			}
			else if(!inet_pton(AF_INET6, elem->valuestring, &addr6))
				return "not a valid IPv6 address";
			// Set item
			memcpy(&conf_item->v.in6_addr, &addr6, sizeof(addr6));
			log_debug(DEBUG_CONFIG, "%s = \"%s\"", conf_item->k, elem->valuestring);
			break;
		}
		case CONF_JSON_STRING_ARRAY:
		{
			if(!cJSON_IsArray(elem))
				return "not of type array";
			unsigned int i = 0;
			for(const cJSON *item = elem != NULL ? elem->child : NULL; item != NULL; item = item->next, i++)
			{
				if(!cJSON_IsString(item))
					return "array has invalid elements";
				log_debug(DEBUG_CONFIG, "%s[%u] = \"%s\"", conf_item->k, i, item->valuestring);
			}
			// If we reach this point, all elements are valid. Free the
			// previous array (duplicated by duplicate_config into newconf)
			// before overwriting it, otherwise it leaks.
			if(conf_item->v.json != NULL)
				cJSON_Delete(conf_item->v.json);
			conf_item->v.json = cJSON_Duplicate(elem, true);
		}
	}
	return NULL;
}

// Called under the SHM lock. Only flag known clients, the resolver asks
// dnsmasq for the new name so other hosts sources keep their precedence
static void mark_host_client(const cJSON *entry, const bool old_record)
{
	const char *line = cJSON_GetStringValue(entry);
	char ip[INET6_ADDRSTRLEN];
	if(line == NULL || sscanf(line, "%45s", ip) != 1)
		return;

	// Use the spelling of the client table for IPv6
	struct in6_addr addr;
	if(inet_pton(AF_INET6, ip, &addr) == 1 && inet_ntop(AF_INET6, &addr, ip, sizeof(ip)) == NULL)
		return;

	const int id = findClientID(ip, false, false, 0);
	clientsData *client = id < 0 ? NULL : getClient(id, true);
	if(client == NULL)
		return;

	client->flags.local_name_changed = true;
	// A deleted record may leave no PTR answer. Only retire a name that
	// came from that line, dns.expandHosts may have added the domain
	char name[MAXDOMAINLEN];
	if(!old_record || sscanf(line, "%*s %255s", name) != 1)
		return;
	const char *known = getstr(client->namepos);
	const size_t len = strlen(name);
	if(strncasecmp(name, known, len) == 0 && (known[len] == '\0' || known[len] == '.'))
		client->flags.local_name_removed = true;
}

void replace_config(struct config *newconf)
{
	// Lock shared memory
	lock_shm();

	config_generation++;

	const bool was_active = config.dns.blocking.active.v.b;

	// Flag the addresses of changed and removed records, the resolver
	// is notified once the new hosts file is written
	if(!cli_mode && counters != NULL && counters->clients > 0)
	{
		const cJSON *old = cJSON_GetArrayItem(config.dns.hosts.v.json, 0);
		const cJSON *new = cJSON_GetArrayItem(newconf->dns.hosts.v.json, 0);
		while(old != NULL || new != NULL)
		{
			if(!cJSON_Compare(old, new, true))
			{
				mark_host_client(old, true);
				mark_host_client(new, false);
			}
			old = old == NULL ? NULL : old->next;
			new = new == NULL ? NULL : new->next;
		}
	}

	// A new password, app password or 2FA secret ends all sessions, whichever
	// way the configuration arrives (API, Teleporter archive or pihole.toml)
	bool invalidate_sessions = false;
	for(unsigned int i = 0; i < CONFIG_ELEMENTS; i++)
	{
		const struct conf_item *new_item = get_conf_item(newconf, i);
		if(new_item->f & FLAG_INVALIDATE_SESSIONS && !(new_item->f & FLAG_PSEUDO_ITEM) &&
		   !compare_config_item(new_item->t, &new_item->v, &get_conf_item(&config, i)->v))
			invalidate_sessions = true;
	}

	// Verdicts of special domains are cached like all others
	const bool special_domains_changed =
		config.dns.specialDomains.mozillaCanary.v.b != newconf->dns.specialDomains.mozillaCanary.v.b ||
		config.dns.specialDomains.iCloudPrivateRelay.v.b != newconf->dns.specialDomains.iCloudPrivateRelay.v.b ||
		config.dns.specialDomains.designatedResolver.v.designated_resolver_mode !=
		newconf->dns.specialDomains.designatedResolver.v.designated_resolver_mode;

	// Backup old config struct (so we can free it)
	struct config old_conf;
	memcpy(&old_conf, &config, sizeof(struct config));

	// Replace old config struct by changed one atomically
	memcpy(&config, newconf, sizeof(struct config));

	// Anything derived from the new configuration is derived here, while the
	// lock is held and the tree it is read from is the live one
	config_update_derived(&config);
	share_blocking_settings();

	// A CLI config write has no shared memory. The daemon picks it up
	// here on reload and updates the TCP workers along with its own clients.
	if(blocking_rules != NULL && was_active != config.dns.blocking.active.v.b)
		refresh_blocking();

	// Free old backup struct
	free_config(&old_conf, false);

	// Unlock shared memory
	unlock_shm();

	// The CLI only writes pihole.toml, FTL rereads it and ends the sessions
	if(invalidate_sessions && !cli_mode)
		delete_all_sessions();

	// Reloading the lists drops the cached verdicts
	if(special_domains_changed && !cli_mode && counters != NULL)
		set_event(RELOAD_GRAVITY);
}

// The configuration pihole.toml held when FTL last read or wrote it
static struct config last_seen = { 0 };
static bool have_last_seen = false;

void remember_config(struct config *conf)
{
	if(have_last_seen)
		free_config(&last_seen, false);
	duplicate_config(&last_seen, conf);
	have_last_seen = true;
}

// custom.list could not be written, protected by lock_config(). The housekeeper
// polls retry_at and tries again
static bool hosts_pending = false;
// Only a short delay is needed. Keep the atomic 32 bits wide on 32-bit hosts.
#define CONFIG_RETRY_SECONDS 30u
static _Atomic uint32_t retry_at = 0;

static void retry_config_update(void)
{
	// Try again on the next tick, then space out persistent I/O errors.
	const uint32_t due = (uint32_t)time(NULL) + (retry_at == 0 ? 0u : CONFIG_RETRY_SECONDS);
	retry_at = due == 0 ? 1u : due;
}

static void install_local_hosts(void)
{
	hosts_pending = !write_custom_list();
	if(hosts_pending)
		retry_config_update();
	else
		// A Teleporter import on the command line has installed the same
		// file already, but only we can wake our resolver
		set_event(RESOLVE_LOCAL_HOSTNAMES);
}

// Take in whatever changed in pihole.toml since it was last read or written,
// keeping the running config's values for the items the file left alone.
// Outside read-only mode the caller holds the install lock, so no other writer
// can get in between. An item changed on both sides keeps the value the CLI
// set: the file's in the daemon, our own in the CLI. Returns true if FTL needs
// to restart. A candidate about to replace the running config takes in the same
// changes
bool merge_config_file(struct config *candidate)
{
	// Without a snapshot (pihole-FTL migrate v6) the config written is the
	// one meant to replace the file
	if(!have_last_seen)
		return false;

	uint8_t checksum[SHA256_DIGEST_SIZE];
	if(!file_exists(GLOBALTOMLPATH) ||
	   !sha256sum(GLOBALTOMLPATH, checksum, false))
		return false;
	if(memcmp(checksum, last_checksum, SHA256_DIGEST_SIZE) == 0)
	{
		if(!cli_mode && hosts_pending)
			install_local_hosts();
		return false;
	}
	memcpy(last_checksum, checksum, SHA256_DIGEST_SIZE);

	if(cli_mode)
	{
		log_debug(DEBUG_CONFIG, "pihole.toml changed since it was read, merging");
	}
	else
		log_info("Reloading config due to pihole.toml change");

	struct config fileconf;
	duplicate_config(&fileconf, &config);
	bool restart = false;
	toml_datum_t toml = { 0 };
	if(readFTLtoml(NULL, &fileconf, toml, !cli_mode, &restart, 0, false, NULL))
	{
		// A running node may hold DHCP back for its cluster
		cluster_dhcp_reread(&fileconf.dhcp.active.v.b);

		struct config merged, ours;
		duplicate_config(&merged, &fileconf);
		duplicate_config(&ours, &config);
		struct config *base = &last_seen;
		bool rewrite_hosts = false;
		for(unsigned int i = 0; i < CONFIG_ELEMENTS; i++)
		{
			struct conf_item *file_item = get_conf_item(&fileconf, i);
			struct conf_item *base_item = get_conf_item(base, i);
			struct conf_item *our_item = get_conf_item(&ours, i);
			struct conf_item *new_item = get_conf_item(&merged, i);
			if(file_item->f & FLAG_PSEUDO_ITEM ||
			   compare_config_item(file_item->t, &file_item->v, &base_item->v) ||
			   (cli_mode && !compare_config_item(our_item->t, &our_item->v, &base_item->v)))
			{
				// Keep our value, the file's is freed with ours below
				const struct conf_item tmp = *new_item;
				*new_item = *our_item;
				*our_item = tmp;
				continue;
			}

			struct conf_item *cur_item = get_conf_item(&config, i);
			if(compare_config_item(new_item->t, &new_item->v, &cur_item->v))
				continue;

			log_debug(DEBUG_CONFIG, "%s CHANGED", new_item->k);
			if(!cli_mode && (new_item->f & FLAG_RESTART_FTL))
			{
				log_info("Restarting FTL due to change of %s", new_item->k);
				restart = true;
			}
			if(new_item == &merged.dns.hosts)
				rewrite_hosts = true;
		}
		free_config(&ours, false);

		if(candidate != NULL)
		{
			struct config taken;
			duplicate_config(&taken, &fileconf);
			for(unsigned int i = 0; i < CONFIG_ELEMENTS; i++)
			{
				struct conf_item *file_item = get_conf_item(&taken, i);
				struct conf_item *base_item = get_conf_item(base, i);
				if(file_item->f & FLAG_PSEUDO_ITEM ||
				   compare_config_item(file_item->t, &file_item->v, &base_item->v))
					continue;

				// The candidate's value is freed with taken below
				struct conf_item *new_item = get_conf_item(candidate, i);
				const struct conf_item tmp = *new_item;
				*new_item = *file_item;
				*file_item = tmp;
			}
			free_config(&taken, false);
			revoke_mcp_token_on_new_password(candidate);
		}
		revoke_mcp_token_on_new_password(&merged);

		if(!cli_mode && merged.misc.privacylevel.v.privacy_level < config.misc.privacylevel.v.privacy_level)
		{
			log_info("Privacy level was reduced, restarting FTL");
			restart = true;
		}

		// The file as read is what the next change is compared against
		if(have_last_seen)
			free_config(&last_seen, false);
		memcpy(&last_seen, &fileconf, sizeof(last_seen));
		have_last_seen = true;

		replace_config(&merged);
		if(!cli_mode && (rewrite_hosts || hosts_pending))
			install_local_hosts();
	}
	else
	{
		log_debug(DEBUG_CONFIG, "Modified config file is invalid, discarding and overwriting with current configuration");
		free_config(&fileconf, false);
		restart = false;
	}

	// readFTLtoml() set the debug flags from the file alone
	if(cli_mode)
		clear_debug_flags();
	else
		set_debug_flags(&config);

	return restart && !cli_mode;
}

// Set when reread_config() found a config change in progress and left the
// reread to the housekeeper thread
static _Atomic bool reread_deferred = false;

bool reread_config_deferred(void)
{
	if(reread_deferred)
		return true;
	const uint32_t due = retry_at;
	if(due == 0)
		return false;

	// A passed deadline wraps the unsigned difference. Treat a backward
	// clock correction larger than the retry interval as due as well.
	const uint32_t wait = due - (uint32_t)time(NULL);
	return wait == 0 || wait > CONFIG_RETRY_SECONDS;
}

void reread_config(void)
{
	// Never wait for the config lock here: this also runs in the resolver's
	// main thread. The housekeeper thread retries until it gets the lock
	if(!trylock_config())
	{
		reread_deferred = true;
		return;
	}
	reread_deferred = false;

	// Create checksum of config file
	uint8_t checksum[SHA256_DIGEST_SIZE];
	if(!sha256sum(GLOBALTOMLPATH, checksum, false))
	{
		log_err("Unable to create checksum of %s, not re-reading config file", GLOBALTOMLPATH);
		if(hosts_pending)
			retry_config_update();
		unlock_config();
		return;
	}

	const bool changed = memcmp(checksum, last_checksum, SHA256_DIGEST_SIZE) != 0;
	if(!changed && !hosts_pending)
	{
		retry_at = 0;
		log_debug(DEBUG_CONFIG, "Checksum of %s has not changed, not re-reading config file", GLOBALTOMLPATH);
		unlock_config();
		return;
	}

	// Held across the whole read-modify-write, the way every other writer
	// holds it: a peer's push landing between the copy the merge below takes
	// and its install would be overwritten by values read before it arrived,
	// and the stamp that follows would then hand that revert to the cluster
	cluster_sync_lock();

	// writeFTLtoml() takes the change in before writing the file back to
	// ensure that all options and comments about options deviating from the
	// default are present. The merge also installs changed local hosts
	if(changed)
	{
		writeFTLtoml(true, NULL);
		config_stamp_local_change();
	}
	else
		install_local_hosts();
	if(!hosts_pending)
		retry_at = 0;

	// We do not write the dnsmasq config file here as this is done on every
	// restart and changes would have no effect here

	cluster_sync_unlock();
	unlock_config();
}

// Very simple test of a port's availability by trying to bind a TCP or UDP
// socket to it at 0.0.0.0 (this tests only IPv4 availability)
static bool port_in_use(const in_port_t port, const int type)
{
	// Create a socket
	const int sock = socket(AF_INET, type, 0);
	if(sock < 0)
	{
		log_err("Unable to create port testing socket: %s", strerror(errno));
		return false;
	}

	// Closed TCP connections in TIME_WAIT do not count, only a listener does
	const int one = 1;
	if(type == SOCK_STREAM)
		setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

	// Bind the socket to the desired port
	struct sockaddr_in addr = { 0 };
	addr.sin_family = AF_INET;
	addr.sin_port = htons(port);
	addr.sin_addr.s_addr = htonl(INADDR_ANY);

	// Try to bind the socket
	if(bind(sock, (struct sockaddr*)&addr, sizeof(addr)) < 0 && errno == EADDRINUSE)
	{
		// If we cannot bind the socket, the port is in use
		close(sock);
		return true;
	}

	// If we can bind the socket, the port is not in use
	close(sock);
	return false;
}

/**
 * @brief Create a migration target directory for version 6.
 *
 * This function creates a directory for migration target version 6. If the directory
 * already exists, it does nothing. The function also changes the ownership of the
 * directory to the user running the FTL program.
 *
 * @return true if the directory creation and ownership change were successful, false otherwise.
 */
bool create_migration_target_v6(void)
{
	if(mkdir(MIGRATION_TARGET_V6, 0755) != 0 && errno != EEXIST)
	{
		log_err("Unable to create directory %s: %s", MIGRATION_TARGET_V6, strerror(errno));
		return false;
	}
	else
	{
		// Change ownership of the directory to the user running FTL
		if(chown(MIGRATION_TARGET_V6, getuid(), getgid()) != 0)
		{
			log_err("Unable to change ownership of %s: %s", MIGRATION_TARGET_V6, strerror(errno));
			return false;
		}
	}

	return true;
}

/**
 * @brief Creates a default configuration file.
 *
 * This function initializes a configuration structure with default values,
 * then writes it to the specified file in TOML format. If the file cannot
 * be opened or written to, the function logs an error and returns false.
 *
 * @param filename The path to the configuration file to create.
 * @return true if the default configuration was successfully written, false otherwise.
 */
bool create_default_config(const char *filename)
{
	// Initialize the config with default values
	getLogFilePath(false);
	initConfig(&config);

	// Try to open config file
	FILE *fp = fopen(filename, "w");

	if(fp == NULL)
		return false;

	// Write the config to the file
	if(!writeFTLtoml(true, fp))
	{
		log_err("Unable to write default configuration to %s", filename);
		fclose(fp);
		return false;
	}

	fclose(fp);
	log_info("Default configuration written to %s", filename);
	return true;
}

// Walk down a JSON configuration document to the element one item lives in
static cJSON *json_item(cJSON *conf, struct conf_item *item)
{
	cJSON *elem = conf;
	const unsigned int level = config_path_depth(item->p);
	for(unsigned int j = 0; j < level && elem != NULL; j++)
		elem = cJSON_GetObjectItem(elem, item->p[j]);

	return elem;
}

bool config_apply_json(struct config *newconf, cJSON *conf, config_accept_fn wanted,
                       config_refuse_fn refused, void *ctx, const bool strict,
                       struct config_apply *result)
{
	memset(result, 0, sizeof(*result));

	// Judged on a copy first: getJSONvalue() writes a value in before it can
	// be judged, so an item that turns out to be unusable has to be
	// discarded with the copy it landed in rather than left behind in the
	// configuration we are about to install
	struct config trial;
	duplicate_config(&trial, &config);

	bool usable[CONFIG_ELEMENTS] = { false };
	bool clear_debug = false;
	for(unsigned int i = 0; i < CONFIG_ELEMENTS; i++)
	{
		struct conf_item *item = get_conf_item(&config, i);
		struct conf_item *trial_item = get_conf_item(&trial, i);

		if(wanted != NULL && !wanted(item, ctx))
			continue;

		cJSON *elem = json_item(conf, trial_item);
		if(elem == NULL)
			continue; // not in the document, which is allowed

		// Whoever names dhcp.active decides it, also where the cluster held
		// it back, and pihole.toml is written with what they named
		if(item == &config.dhcp.active && cluster_dhcp_held_back())
			result->changed = result->dhcp_decided = true;

		// An item that can only be set in pihole.toml, and one that is
		// never handed out, are not taken from a document
		if(item->f & FLAG_API_CLI_READ_ONLY)
		{
			if(!cJSON_IsBool(elem) || elem->valueint != 1)
				continue;

			result->failed_key = item->k;
			result->failure = CONFIG_APPLY_READ_ONLY;
			if(strict)
			{
				free_config(&trial, false);
				return false;
			}
			continue;
		}
		if(item->f & FLAG_WRITE_ONLY && cJSON_IsString(elem) &&
		   strcmp(elem->valuestring, PASSWORD_VALUE) == 0)
			continue; // the placeholder means "leave it alone"

		// Judging a password means hashing it, and the hash is meant to
		// be expensive - a tenth of a second on the hardware this runs
		// on. Nothing can be learned here that the two checks above have
		// not already settled, so it is hashed once, in the pass whose
		// result is kept
		if(item->t == CONF_PASSWORD)
		{
			// What a human is shown in place of a password. Applying
			// it changes nothing but would still count as a change -
			// and this item invalidates every session when it does
			if(cJSON_IsString(elem) && strcmp(elem->valuestring, PASSWORD_VALUE) == 0)
				continue;

			if(!cJSON_IsString(elem))
			{
				result->failed_key = item->k;
				result->failure = CONFIG_APPLY_INVALID;
				snprintf(result->error, sizeof(result->error), "not a string");
				if(strict)
				{
					free_config(&trial, false);
					return false;
				}
				continue;
			}

			if(config_env_pinned(item))
			{
				result->failed_key = item->k;
				result->failure = CONFIG_APPLY_ENV_VAR;
				if(strict)
				{
					free_config(&trial, false);
					return false;
				}
				continue;
			}

			usable[i] = true;
			continue;
		}

		const char *response = getJSONvalue(trial_item, elem);
		if(response != NULL)
		{
			result->failed_key = item->k;
			result->failure = CONFIG_APPLY_INVALID;
			snprintf(result->error, sizeof(result->error), "%s", response);
			if(strict)
			{
				free_config(&trial, false);
				return false;
			}
			if(refused != NULL)
				refused(item, response, ctx);
			continue;
		}

		// Unchanged items are not "applied", and comparing here keeps
		// the validator from running over values that were never touched
		if((item->t != CONF_PASSWORD && compare_config_item(item->t, &trial_item->v, &item->v)) ||
		   (item->t == CONF_PASSWORD && cJSON_IsString(elem) &&
		    strcmp(elem->valuestring, PASSWORD_VALUE) == 0))
		{
			// A lone debug.all=false is an explicit switch, like --config.
			// In a snapshot with individual flags, false only describes them.
			if(item->t != CONF_ALL_DEBUG_BOOL || item->v.b ||
			   cJSON_GetArraySize(cJSON_GetObjectItem(conf, "debug")) != 1)
				continue;

			for(unsigned int j = 0; j < DEBUG_ELEMENTS-1; j++)
			{
				const struct conf_item *flag = get_debug_item(&config, j);
				if(flag->v.b && !has_env_value(flag))
				{
					clear_debug = true;
					break;
				}
			}
			if(!clear_debug)
				continue;
		}

		// An item that can only be set on the host is not taken from a
		// document either, see FLAG_API_READ_ONLY. Only an actual change
		// gets here, a document naming the current value is fine
		if(item->f & FLAG_API_READ_ONLY)
		{
			result->failed_key = item->k;
			result->failure = CONFIG_APPLY_API_READ_ONLY;
			if(strict)
			{
				free_config(&trial, false);
				return false;
			}
			if(refused != NULL)
				refused(item, "can only be set on the host", ctx);
			continue;
		}

		// An item pinned through the environment cannot be changed - asked
		// of config_env_pinned() rather than of the flag, because the
		// password hash is pinned by the password rather than by a
		// variable of its own
		if(config_env_pinned(item))
		{
			result->failed_key = item->k;
			result->failure = CONFIG_APPLY_ENV_VAR;
			if(strict)
			{
				free_config(&trial, false);
				return false;
			}
			if(refused != NULL)
				refused(item, "set through an environment variable", ctx);
			continue;
		}

		char errbuf[VALIDATOR_ERRBUF_LEN] = { 0 };
		if(config_array_too_large(trial_item, errbuf) ||
		   !item->c(&trial_item->v, item->k, errbuf))
		{
			result->failed_key = item->k;
			result->failure = CONFIG_APPLY_VALIDATION;
			snprintf(result->error, sizeof(result->error), "%s", errbuf);
			if(strict)
			{
				free_config(&trial, false);
				return false;
			}
			if(refused != NULL)
				refused(item, errbuf, ctx);
			continue;
		}

		usable[i] = true;
	}

	// Individual flags must not contradict a pinned debug.all. Only strict
	// documents can change debug flags, they are not synced in a cluster
	if(strict && (config.debug.all.f & FLAG_ENV_VAR) &&
	   config.debug.all.v.b != all_debug_enabled(&trial))
	{
		result->failed_key = config.debug.all.k;
		result->failure = CONFIG_APPLY_ENV_VAR;
		free_config(&trial, false);
		return false;
	}
	free_config(&trial, false);

	// Second pass, on the configuration the caller will install: only the
	// items that came through the first one
	for(unsigned int i = 0; i < CONFIG_ELEMENTS; i++)
	{
		if(!usable[i])
			continue;

		struct conf_item *item = get_conf_item(&config, i);
		struct conf_item *new_item = get_conf_item(newconf, i);
		cJSON *elem = json_item(conf, new_item);
		if(elem == NULL || getJSONvalue(new_item, elem) != NULL)
			continue;

		if(item->t == CONF_ALL_DEBUG_BOOL)
			apply_all_debug(newconf, new_item->v.b, clear_debug);

		log_debug(DEBUG_CONFIG, "Config item %s: Changed", item->k);

		result->changed = true;

		if(item->f & FLAG_RESTART_FTL)
			result->dnsmasq_changed = true;

		// The custom HOSTS file is generated from this item rather than
		// read from the configuration when a query arrives
		if(item == &config.dns.hosts)
			result->rewrite_hosts = true;

		// A lowered privacy level only takes effect once the queries
		// hidden until now are read back in
		if(item == &config.misc.privacylevel &&
		   new_item->v.privacy_level < item->v.privacy_level)
			result->privacy_decreased = true;
	}

	// Set through the password or the hash itself
	if(strcmp(newconf->webserver.api.pwhash.v.s, config.webserver.api.pwhash.v.s) != 0)
		revoke_mcp_token(newconf);

	return true;
}

bool config_install(struct config *newconf, const struct config_apply *result,
                    const bool from_cluster, const double *changed, char *errbuf,
                    bool *written)
{
	if(written != NULL)
		*written = true;

	if(!result->changed)
	{
		free_config(newconf, false);
		// Nothing to write, but a peer's newer stamp for a value this node
		// already holds is still the version this node holds now
		if(from_cluster && changed != NULL)
			config_stamp_cluster_change(changed);
		return true;
	}

	// Validate the merged proposal, not the snapshot taken before another
	// writer updated the file. The CLI uses the same temporary DNS files.
	bool restart = false, installed = false;
	int fd;
	if(!lock_config_install(&fd, newconf, &restart))
	{
		snprintf(errbuf, ERRBUF_SIZE, "%s cannot be updated, see FTL.log for details", GLOBALTOMLPATH);
		if(written != NULL)
			*written = false;
		goto discard;
	}

	// The path rules span several items and are checked on the assembled
	// configuration, before the dnsmasq test installs the file it tests
	char patherr[VALIDATOR_ERRBUF_LEN] = { 0 };
	if(!validate_config_paths(newconf, patherr, NULL))
	{
		snprintf(errbuf, ERRBUF_SIZE, "%s", patherr);
		goto discard;
	}

	// Not for what the cluster hands over: two changes made on different nodes
	// may collide here, and refusing the document would refuse all later ones
	if(!from_cluster && !validate_cluster_config(newconf, patherr))
	{
		snprintf(errbuf, ERRBUF_SIZE, "%s", patherr);
		goto discard;
	}

	if(result->dnsmasq_changed && !write_dnsmasq_config(newconf, DNSMASQ_TEST_INSTALL, errbuf))
		goto discard;

	// Written before it takes effect, so a failed write leaves this node on
	// the configuration the file still holds
	const bool released = result->dhcp_decided && cluster_dhcp_release();
	if(!save_locked_config(newconf, true))
	{
		if(released)
			cluster_dhcp_hold_back();

		// Restore the running configuration without probing the proxy's
		// own active listeners and selecting new addresses for them.
		if(result->dnsmasq_changed && !write_dnsmasq_config(&config, DNSMASQ_VALIDATED, errbuf))
			log_err("Could not restore dnsmasq.conf: %s", errbuf);
		snprintf(errbuf, ERRBUF_SIZE, "%s could not be written, see FTL.log for details", GLOBALTOMLPATH);
		if(written != NULL)
			*written = false;
		goto done;
	}
	set_debug_flags(&config);

	// Stamped only once the file holds it. A stamp on disk for values that
	// are not has the next start read the old file as a change made while
	// down and hand it to every peer
	if(from_cluster && changed != NULL)
		config_stamp_cluster_change(changed);
	else if(!from_cluster)
		config_stamp_local_change();

	// A persisted API or cluster edit needs the same retry as a file
	// reload if custom.list cannot be installed on the first attempt.
	if(result->rewrite_hosts)
		install_local_hosts();

	installed = true;
	goto done;

discard:
	free_config(newconf, false);
done:
	release_install_lock(&fd);
	if(restart)
		request_restart("pihole.toml change");
	return installed;
}
