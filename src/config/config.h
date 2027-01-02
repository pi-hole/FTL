/* Pi-hole: A black hole for Internet advertisements
*  (c) 2019 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  FTL config file prototypes
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */
#ifndef CONFIG_H
#define CONFIG_H

// Hardcoded PID path — see GHSA-6w8x-p785-6pm4
#define FTL_PID_FILE "/run/pihole-FTL.pid"

// enum privacy_level
#include "enums.h"
#include <stdbool.h>
// typedef int16_t
#include <sys/types.h>
// typedef uni32_t
#include <stdint.h>
// struct in_addr, in6_addr
#include <netinet/in.h>
// type bool
#include <stdbool.h>
// type FILE
#include <stdio.h>
// type cJSON
#include "webserver/cJSON/cJSON.h"
// enum web_theme
#include "api/theme.h"
// PIHOLE_INSTALL_DIR
#include "install_paths.h"

#define CONFIG_DIR PIHOLE_INSTALL_DIR
#define GLOBALTOMLPATH CONFIG_DIR "/pihole.toml"

// This static string represents an unchanged password
#define PASSWORD_VALUE "********"

// Size of the buffer used to report possible errors during config validation
#define VALIDATOR_ERRBUF_LEN 256
// Must not exceed ARRAY_MAX in the vendored tomlc17 parser
#define CONF_ARRAY_MAX (1 << 14)

// Days, meaningful as a certificate lifetime (100 years)
#define MAX_CERT_VALIDITY 36500u

// Location of the legacy (pre-v6.0) config file
#define GLOBALCONFFILE_LEGACY PIHOLE_INSTALL_DIR "/pihole-FTL.conf"

// Migration target for the legacy (pre-v6.0) config file
#define MIGRATION_TARGET_V6 PIHOLE_INSTALL_DIR "/migration_backup_v6"

// Location of the legacy (pre-v6.0) setupVars config file
#define SETUPVARS_CONF PIHOLE_INSTALL_DIR "/setupVars.conf"

union conf_value {
	bool b;                                     // boolean value
	int i;                                      // integer value
	unsigned int ui;                            // unsigned int value
	uint16_t u16;                               // 16 bit unsigned int value
	long l;                                     // long value
	unsigned long ul;                           // unsigned long value
	double d;                                   // double value
	char *s;                                    // char * value
	enum ptr_type ptr_type;                     // enum ptr_type value
	enum busy_reply busy_reply;                 // enum busy_reply value
	enum blocking_mode blocking_mode;           // enum blocking_mode value
	enum refresh_hostnames refresh_hostnames;   // enum refresh_hostnames value
	enum privacy_level privacy_level;           // enum privacy_level value
	enum debug_flag debug_flag;                 // enum debug_flag value
	enum listening_mode listeningMode;          // enum listening_mode value
	enum web_theme web_theme;                   // enum web_theme value
	enum temp_unit temp_unit;                   // enum temp_unit value
	enum tls_version tls_version;               // enum tls_version value
	enum edns_mode edns_mode;                   // enum edns_mode value
	enum designated_resolver_mode designated_resolver_mode; // enum designated_resolver_mode value
	struct in_addr in_addr;                     // struct in_addr value
	struct in6_addr in6_addr;                   // struct in6_addr value
	cJSON *json;                                // cJSON * value
};

enum conf_type {
	CONF_BOOL = 1,
	CONF_INT,
	CONF_UINT,
	CONF_UINT16,
	CONF_LONG,
	CONF_DOUBLE,
	CONF_STRING,
	CONF_PASSWORD,
	CONF_STRING_ALLOCATED,
	CONF_ENUM_PTR_TYPE,
	CONF_ENUM_BUSY_TYPE,
	CONF_ENUM_BLOCKING_MODE,
	CONF_ENUM_REFRESH_HOSTNAMES,
	CONF_ENUM_PRIVACY_LEVEL,
	CONF_ENUM_LISTENING_MODE,
	CONF_ENUM_WEB_THEME,
	CONF_ENUM_BLOCKING_EDNS_MODE,
	CONF_ENUM_TEMP_UNIT,
	CONF_ENUM_TLS_VERSION,
	CONF_ENUM_DESIGNATED_RESOLVER,
	CONF_STRUCT_IN_ADDR,
	CONF_STRUCT_IN6_ADDR,
	CONF_JSON_STRING_ARRAY,
	CONF_ALL_DEBUG_BOOL
} __attribute__ ((packed));

#define MAX_CONFIG_PATH_DEPTH 6

#define FLAG_RESTART_FTL           (1 << 0)
#define FLAG_PSEUDO_ITEM           (1 << 1)
#define FLAG_INVALIDATE_SESSIONS   (1 << 2)
#define FLAG_WRITE_ONLY            (1 << 3)
#define FLAG_ENV_VAR               (1 << 4)
#define FLAG_CONF_IMPORTED         (1 << 5)
// Settable in pihole.toml or through an environment variable, but neither
// through the API nor the CLI. For the switch that locks the configuration
// itself: letting either of them change it would defeat the lock.
#define FLAG_API_CLI_READ_ONLY     (1 << 6)
// As above, but the CLI may still set it. For options that hand code to
// something Pi-hole then runs: configuring those needs access to the host, which
// everyone with a legitimate use for them already has, and a web session on its
// own should not be enough.
#define FLAG_API_READ_ONLY         (1 << 8)
// Never leaves this node and is never taken from a peer. The nodes of a
// cluster are meant to be interchangeable, so everything is synchronized
// except what cannot be: a credential, something that is a configuration
// language rather than a setting, something that names this machine only, and
// what the cluster itself owns and every node holds a different view of. The
// sender leaves these out and the receiver refuses them, so neither a mistake
// on one node nor a peer with different ideas can move them
#define FLAG_NO_CLUSTER            (1 << 9)
// Travels between the nodes of a cluster only while cluster.sync.credentials is
// set. These are the credentials themselves, so the choice is the
// administrator's rather than ours - see cluster_syncable()
#define FLAG_CREDENTIAL            (1 << 10)

struct conf_item {
	const char *k;        // item Key
	char **p;             // item Path
	char *e;              // item Environment variable
	const char *h;        // Help text / description
	cJSON *a;             // JSON array or object of Allowed values (where applicable)
	enum conf_type t;     // variable Type
	uint16_t f;           // additional Flags
	union conf_value v;   // current Value
	union conf_value d;   // Default value
	bool (*c)(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN]); // Function pointer to validate the value
};

struct enum_options {
	const char *item;
	const char *description;
};

// When new config items are added, the following places need to be updated:
// - src/config/config.c: New default item
// - test/pihole.toml: Add the new item to the test config file
// - api/docs/content/specs/config.yml: Add the new item to the API documentation
struct config {
	struct {
		struct conf_item upstreams;
		struct conf_item fastRetry;
		struct conf_item CNAMEdeepInspect;
		struct conf_item EDNS0ECS;
		struct conf_item ignoreLocalhost;
		struct conf_item showDNSSEC;
		struct conf_item analyzeOnlyAandAAAA;
		struct conf_item piholePTR;
		struct conf_item replyWhenBusy;
		struct conf_item blockTTL;
		struct conf_item hosts;
		struct conf_item domainNeeded;
		struct conf_item expandHosts;
		struct conf_item bogusPriv;
		struct conf_item dnssec;
		struct conf_item interface;
		struct conf_item hostRecord;
		struct conf_item listeningMode;
		struct conf_item queryLogging;
		struct conf_item cnameRecords;
		struct conf_item port;
		struct conf_item localise;
		struct conf_item revServers;
		struct conf_item upstreamCA;
		struct conf_item doh;
		struct conf_item dohReverseProxy;
		struct conf_item dot;
		struct conf_item doq;
		struct conf_item tcpLimit;
		struct {
			struct conf_item name;
			struct conf_item local;
		} domain;
		struct {
			struct conf_item size;
			struct conf_item optimizer;
			struct conf_item upstreamBlockedTTL;
			struct conf_item rrtype;
		} cache;
		struct {
			struct conf_item active;
			struct conf_item mode;
			struct conf_item edns;
		} blocking;
		struct {
			struct conf_item mozillaCanary;
			struct conf_item iCloudPrivateRelay;
			struct conf_item designatedResolver;
		} specialDomains;
		struct {
			struct {
				struct conf_item force4;
				struct conf_item v4;
				struct conf_item force6;
				struct conf_item v6;
			} host;
			struct {
				struct conf_item force4;
				struct conf_item v4;
				struct conf_item force6;
				struct conf_item v6;
			} blocking;
		} reply;
		struct {
			struct conf_item count;
			struct conf_item interval;
		} rateLimit;
	} dns;

	struct {
		struct conf_item active;
		struct conf_item start;
		struct conf_item end;
		struct conf_item router;
		struct conf_item netmask;
		struct conf_item leaseTime;
		struct conf_item ipv6;
		struct conf_item rapidCommit;
		struct conf_item multiDNS;
		struct conf_item logging;
		struct conf_item ignoreUnknownClients;
		struct conf_item hosts;
	} dhcp;

	struct {
		struct {
			struct conf_item active;
			struct conf_item address;
		} ipv4;
		struct {
			struct conf_item active;
			struct conf_item address;
		} ipv6;
		struct {
			struct conf_item active;
			struct conf_item server;
			struct conf_item interval;
			struct conf_item count;
			struct {
				struct conf_item set;
				struct conf_item device;
				struct conf_item utc;
			} rtc;
		} sync;
	} ntp;

	struct {
		struct conf_item enabled;
		struct conf_item name;
		struct conf_item members;
		struct conf_item priority;
		struct conf_item preempt;
		struct conf_item loadAware;
		struct conf_item avoidGravity;
		struct conf_item interval;
		struct {
			struct conf_item ca;
		} tls;
		struct {
			struct conf_item credentials;
		} sync;
		struct {
			struct conf_item failover;
		} dhcp;
		struct {
			struct conf_item address;
			struct conf_item interface;
		} vip;
	} cluster;

	struct {
		struct conf_item resolveIPv4;
		struct conf_item resolveIPv6;
		struct conf_item macNames;
		struct conf_item networkNames;
		struct conf_item refreshNames;
	} resolver;

	struct {
		struct conf_item DBimport;
		struct conf_item maxDBdays;
		struct conf_item DBinterval;
		struct conf_item useWAL;
		struct {
			struct conf_item parseARPcache;
			struct conf_item expire;
		} network;
	} database;

	struct {
		struct conf_item domain;
		struct conf_item acl;
		struct conf_item port;
		struct conf_item threads;
		struct conf_item headers;
		struct conf_item serve_all;
		struct conf_item advancedOpts;
		struct conf_item trustedProxies;
		struct {
			struct conf_item timeout;
			struct conf_item restore;
		} session;
		struct {
			struct conf_item cert;
			struct conf_item validity;
			struct conf_item minVersion;
			struct conf_item groups;
		} tls;
		struct {
			struct conf_item webroot;
			struct conf_item webhome;
			struct conf_item prefix;
		} paths;
		struct {
			struct conf_item boxed;
			struct conf_item theme;
		} interface;
		struct {
			struct conf_item max_sessions;
			struct conf_item prettyJSON;
			struct conf_item pwhash;
			struct conf_item password; // This is a pseudo-item
			struct conf_item totp_secret; // This is a write-only item
			struct conf_item app_pwhash;
			struct conf_item app_sudo;
			struct conf_item cli_pw;
			struct conf_item excludeClients;
			struct conf_item excludeDomains;
			struct conf_item maxHistory;
			struct conf_item maxClients;
			struct conf_item client_history_global_max;
			struct conf_item allow_destructive;
			struct {
				struct conf_item limit;
				struct conf_item unit;
			} temp;
			struct {
				struct conf_item tokenHash;
				struct conf_item blocking;
				struct conf_item management;
				struct conf_item config;
				struct conf_item maintenance;
			} mcp;
			struct {
				struct conf_item token;
				struct conf_item perEntityMetrics;
				struct conf_item topN;
			} prometheus;
		} api;
	} webserver;

	struct {
		struct conf_item database;
		struct conf_item gravity;
		struct conf_item gravity_tmp;
		struct conf_item macvendor;
		struct conf_item pcap;
		struct {
			struct conf_item ftl;
			struct conf_item dnsmasq;
			struct conf_item webserver;
		} log;
	} files;

	struct {
		struct conf_item privacylevel;
		struct conf_item delay_startup;
		struct conf_item restart_delay;
		struct conf_item nice;
		struct conf_item addr2line;
		struct conf_item etc_dnsmasq_d;
		struct conf_item dnsmasq_lines;
		struct conf_item extraLogging;
		struct conf_item readOnly;
		struct conf_item normalizeCPU;
		struct conf_item hide_dnsmasq_warn;
		struct conf_item hide_connection_error;
		struct {
			struct conf_item load;
			struct conf_item shmem;
			struct conf_item disk;
		} check;
	} misc;

	struct {
		// The order of items in this struct has to match the order in
		// enum debug_flags due to a few simplifications made elsewhere
		// in the code
		struct conf_item database;
		struct conf_item networking;
		struct conf_item locks;
		struct conf_item queries;
		struct conf_item flags;
		struct conf_item shmem;
		struct conf_item gc;
		struct conf_item arp;
		struct conf_item regex;
		struct conf_item api;
		struct conf_item tls;
		struct conf_item overtime;
		struct conf_item status;
		struct conf_item caps;
		struct conf_item dnssec;
		struct conf_item vectors;
		struct conf_item resolver;
		struct conf_item edns0;
		struct conf_item clients;
		struct conf_item aliasclients;
		struct conf_item events;
		struct conf_item helper;
		struct conf_item config;
		struct conf_item inotify;
		struct conf_item webserver;
		struct conf_item extra;
		struct conf_item reserved;
		struct conf_item ntp;
		struct conf_item netlink;
		struct conf_item timing;
		struct conf_item performance;
		struct conf_item dotdoh;
		struct conf_item cluster;
		// all must be the last item in this struct
		struct conf_item all;
	} debug;
};

extern struct config config;

#define CONFIG_ELEMENTS (sizeof(config)/sizeof(struct conf_item))
#define DEBUG_ELEMENTS (sizeof(config.debug)/sizeof(struct conf_item))

// Defined in config.c
void initConfig(struct config *conf);
void yield_used_port(struct config *conf, struct conf_item *item);
void set_debug_flags(struct config *conf);
bool all_debug_enabled(struct config *conf) __attribute__ ((pure));
void set_all_debug(struct config *conf, const bool status);
bool migrate_config_v6(struct config *conf);
bool readFTLconf(struct config *conf, const bool rewrite);
bool config_from_fallback(void) __attribute__ ((pure));
bool getLogFilePath(bool try_read);
struct conf_item *get_conf_item(struct config *conf, const unsigned int n);
bool is_secret_conf_item(const struct conf_item *conf_item) __attribute__((pure));
struct conf_item *get_debug_item(struct config *conf, const enum debug_flag debug);
unsigned int config_path_depth(char **paths) __attribute__ ((pure));
void lock_config(void);
bool trylock_config(void);
void unlock_config(void);
void duplicate_config(struct config *dst, struct config *src);
void free_config(struct config *conf, const bool terminating);
bool compare_config_item(const enum conf_type t, const union conf_value *val1, const union conf_value *val2);
bool cluster_syncable(const struct conf_item *item) __attribute__ ((pure));
bool cluster_hashable_ignoring_transport(const struct conf_item *item) __attribute__ ((pure));

// Whether the credentials are part of what this node keeps in step at all. Not
// a property of one item: it depends on the member list, so it can change
// without anybody having configured this node
bool cluster_credentials_syncable(void) __attribute__ ((pure));
void cluster_pinned_items(const bool credentials, char *out, const size_t outlen);
bool config_env_pinned(const struct conf_item *item) __attribute__ ((pure));

// Recompute what is answered from the configuration rather than read out of it
// on every call. Called wherever a configuration becomes the live one
void config_update_derived(struct config *conf);
char **gen_config_path(const char *pathin, const char delim);
void free_config_path(char **paths);
bool check_paths_equal(char **paths1, char **paths2, unsigned int max_level) __attribute__ ((pure));
const char *get_conf_type_str(const enum conf_type type) __attribute__ ((const));
void replace_config(struct config *newconf);

// What applying a JSON configuration document to a copy of the configuration
// came to. The caller installs the copy with config_install() afterwards
// Why applying an item failed, so a caller can say the same thing it always did
enum config_apply_error {
	CONFIG_APPLY_OK = 0,
	CONFIG_APPLY_INVALID,      // the value is not what the item holds
	CONFIG_APPLY_VALIDATION,   // the value did not pass the item's validator
	CONFIG_APPLY_READ_ONLY,    // the item can only be set in pihole.toml
	CONFIG_APPLY_API_READ_ONLY, // the item can only be set on the host
	CONFIG_APPLY_ENV_VAR       // the item is pinned through the environment
};

struct config_apply {
	bool changed;              // at least one item took a new value
	bool dnsmasq_changed;      // an item requiring a restart changed
	bool rewrite_hosts;        // the custom HOSTS file has to be written again
	bool privacy_decreased;    // hidden queries have to be read back in
	bool dhcp_decided;         // dhcp.active was named while the cluster held it back
	const char *failed_key;    // the item that made this fail, NULL if none
	enum config_apply_error failure;
	char error[VALIDATOR_ERRBUF_LEN];
};

// Decide whether an item takes part in this document at all. NULL takes every
// item the document carries
typedef bool (*config_accept_fn)(const struct conf_item *item, void *ctx);
// ...and be told about one left at its current value without strict, and why
typedef void (*config_refuse_fn)(const struct conf_item *item, const char *why, void *ctx);

// Apply the items of a JSON configuration document to newconf, which the caller
// obtained from duplicate_config(). Values are judged on a copy first, so an
// item this node refuses never reaches newconf - with strict set, one such item
// fails the whole document, without it the item is left at its current value.
// Returns false only when strict rejected something
bool config_apply_json(struct config *newconf, cJSON *conf, config_accept_fn wanted,
                       config_refuse_fn refused, void *ctx, const bool strict,
                       struct config_apply *result);

// Install a configuration prepared by config_apply_json(): write the dnsmasq
// configuration, persist it, replace the running one and rewrite what is
// generated from it. from_cluster marks a configuration a peer handed us, which
// is not a change made on this node: changed carries, per item, the time it was
// changed at on whichever node that was, and zero for an item not taken.
// Returns false if the configuration is not usable or could not be written, and
// the running one stays. *written (unless NULL) is false for the latter
bool config_install(struct config *newconf, const struct config_apply *result,
                    const bool from_cluster, const double *changed, char *errbuf,
                    bool *written);

// Bumped whenever the configuration is replaced, so a reader can tell that
// something changed without comparing anything
extern volatile unsigned long config_generation;
// ...and the one the last change made on this node produced
extern volatile unsigned long config_local_generation;

// Date what changed, item by item - here, or on the peer we took it from. This
// decides who catches up whom when two nodes were out of touch and come back
// with different configurations. An item starts at zero, so a node nobody has
// configured yields to one somebody has, and the stamps are persisted, so a
// setting that asks FTL to restart does not lose them
void config_stamp_local_change(void);
void config_stamp_rewrite(void);

// Write the running configuration out, complaining if the file did not take it
bool config_write(void);
void config_stamp_baseline(const bool which[CONFIG_ELEMENTS]);
void config_stamp_cluster_change(const double changed[CONFIG_ELEMENTS]);
void reread_config(void);
void remember_config(struct config *conf);
bool merge_config_file(struct config *candidate);
bool reread_config_deferred(void);
bool validate_config(struct config *conf, const bool reset, char err[VALIDATOR_ERRBUF_LEN]);
enum number_result {
	NUMBER_INVALID,      // not a number, the item is unchanged
	NUMBER_OUT_OF_RANGE, // the item holds the closest possible value
	NUMBER_PARTIAL,      // the item holds the number the text starts with
	NUMBER_OKAY
};
enum number_result parse_conf_number(struct conf_item *item, const char *text);
bool keep_invalid_value(const struct conf_item *conf_item) __attribute__ ((pure));
char *copy_config_string(const struct conf_item *item) __attribute__ ((malloc));
// Restore a single config item to its compiled-in default
void reset_config_default(struct conf_item *conf_item);
void revoke_mcp_token(struct config *conf);
void revoke_mcp_token_on_new_password(struct config *conf);
bool create_migration_target_v6(void);
bool create_default_config(const char *filename);

void init_config_mutex(void);
enum blocking_status get_blockingstatus(void) __attribute__ ((pure));
void set_blockingstatus(bool enabled, double delay);
void share_blocking_settings(void);

// Add enum items with descriptions
#define CONFIG_ADD_ENUM_OPTIONS(json, opts)({ \
	json = cJSON_CreateArray(); \
	for(unsigned int i = 0; i < ArraySize(opts); i++) \
	{ \
		cJSON *jopt = cJSON_CreateObject(); \
		/* A single digit is a numeric option (privacy levels), anything else */ \
		/* is a string, even if it starts with a digit (TLS versions) */ \
		if(opts[i].item[0] >= '0' && opts[i].item[0] <= '9' && opts[i].item[1] == '\0') \
			cJSON_AddItemToObject(jopt, "item", cJSON_CreateNumber(opts[i].item[0] - '0')); \
		else \
			cJSON_AddItemToObject(jopt, "item", cJSON_CreateStringReference(opts[i].item)); \
		cJSON_AddItemToObject(jopt, "description", cJSON_CreateStringReference(opts[i].description)); \
		cJSON_AddItemToArray(json, jopt); \
	} \
})

// Get a string representation of the allowed value, this is always allocated
// and needs to be freed after use
#define CONFIG_ITEM_ARRAY(json, output)({ \
	if(cJSON_IsArray(json)) \
	{ \
		cJSON *array = cJSON_CreateArray(); \
		for(int icnt = 0; icnt < cJSON_GetArraySize(json); icnt++) \
		{ \
			cJSON *jopt = cJSON_GetArrayItem(json, icnt); \
			cJSON *item = cJSON_GetObjectItem(jopt, "item"); \
			if(cJSON_IsString(item)) \
				cJSON_AddItemToArray(array, cJSON_Duplicate(item, true)); \
		} \
		output = cJSON_PrintUnformatted(array); \
		cJSON_Delete(array); \
	} \
	else if(cJSON_IsString(json)) \
	{ \
		output = strdup(json->valuestring); \
	} \
})

#endif //CONFIG_H
