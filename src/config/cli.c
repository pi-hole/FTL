/* Pi-hole: A black hole for Internet advertisements
*  (c) 2023 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  CLI config routines
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */

#include "FTL.h"
#include <errno.h>
#include <stdlib.h>
#include "config/cli.h"
// validate_config_paths()
#include "config/validator.h"
#include "config/config.h"
#include "config/toml_helper.h"
#include "config/toml_writer.h"
#include "config/dnsmasq_config.h"
#include "log.h"
#include "datastructure.h"
// toml_table_t
#include "tomlc17/tomlc17.h"
// hash_password()
#include "config/password.h"
// check_capability()
#include "capabilities.h"
// has_env_value()
#include "config/env.h"
// suggest_closest_conf_key()
#include "config/suggest.h"
// CLI colors
#include "args.h"

enum exit_codes {
	OKAY = 0,
	FAIL = 1,
	VALUE_INVALID = 2,
	DNSMASQ_TEST_FAILED = 3,
	KEY_UNKNOWN = 4,
	ENV_VAR_FORCED = 5,
} __attribute__((packed));

// Read a TOML value from a table depending on its type
static bool readStringValue(struct conf_item *conf_item, const char *value)
{
	if(conf_item == NULL || value == NULL)
	{
		log_debug(DEBUG_CONFIG, "readStringValue(%p, %p) called with invalid arguments, skipping",
		          conf_item, value);
		return false;
	}
	switch(conf_item->t)
	{
		case CONF_BOOL:
		case CONF_ALL_DEBUG_BOOL:
		{
			if(strcasecmp(value, "true") == 0 || strcasecmp(value, "yes") == 0)
				conf_item->v.b = true;
			else if(strcasecmp(value, "false") == 0 || strcasecmp(value, "no") == 0)
				conf_item->v.b = false;
			else
			{
				log_err("Config setting %s is invalid, allowed options are: [ true, false, yes, no ]", conf_item->k);
				return false;
			}
			break;
		}
		case CONF_INT:
		{
			if(parse_conf_number(conf_item, value) != NUMBER_OKAY)
			{
				log_err("Config setting %s is invalid, allowed options are: integer", conf_item->k);
				return false;
			}
			break;
		}
		case CONF_UINT:
		{
			if(parse_conf_number(conf_item, value) != NUMBER_OKAY)
			{
				log_err("Config setting %s is invalid, allowed options are: unsigned integer", conf_item->k);
				return false;
			}
			break;
		}
		case CONF_UINT16:
		{
			if(parse_conf_number(conf_item, value) != NUMBER_OKAY)
			{
				log_err("Config setting %s is invalid, allowed options are: unsigned integer (16 bit)", conf_item->k);
				return false;
			}
			break;
		}
		case CONF_LONG:
		{
			if(parse_conf_number(conf_item, value) != NUMBER_OKAY)
			{
				log_err("Config setting %s is invalid, allowed options are: long integer", conf_item->k);
				return false;
			}
			break;
		}
		case CONF_DOUBLE:
		{
			if(parse_conf_number(conf_item, value) != NUMBER_OKAY)
			{
				log_err("Config setting %s is invalid, allowed options are: double", conf_item->k);
				return false;
			}
			break;
		}
		case CONF_STRING:
		case CONF_STRING_ALLOCATED:
		{
			if(conf_item->t == CONF_STRING_ALLOCATED)
					free(conf_item->v.s);
			conf_item->v.s = strdup(value);
			conf_item->t = CONF_STRING_ALLOCATED;
			break;
		}
		case CONF_PASSWORD:
		{
			// Get pointer to pwhash instead of the password by
			// decrementing the pointer by one. This is safe as we
			// know that the pwhash is the immediately preceding
			// item in the struct
			conf_item--;

			// Get password hash as allocated string (an empty string is hashed to an empty string)
			char *pwhash = strlen(value) > 0 ? create_password(value) : strdup("");

			// Verify that the password hash is either valid or empty
			const enum password_result status = verify_password(value, pwhash, false, NULL);
			if(status != PASSWORD_CORRECT && status != NO_PASSWORD_SET)
			{
				log_err("Failed to create password hash (verification failed), password remains unchanged");
				free(pwhash);
				return false;
			}

			// Free old password hash if it was allocated
			if(conf_item->t == CONF_STRING_ALLOCATED)
				free(conf_item->v.s);

			// Store new password hash
			conf_item->v.s = pwhash;
			conf_item->t = CONF_STRING_ALLOCATED;
			break;
		}
		case CONF_ENUM_PTR_TYPE:
		{
			const int ptr_type = get_ptr_type_val(value);
			if(ptr_type != -1)
				conf_item->v.ptr_type = ptr_type;
			else
			{
				char *allowed = NULL;
				CONFIG_ITEM_ARRAY(conf_item->a, allowed);
				log_err("Config setting %s is invalid, allowed options are: %s", conf_item->k, allowed);
				free(allowed);
				return false;
			}
			break;
		}
		case CONF_ENUM_BUSY_TYPE:
		{
			const int busy_reply = get_busy_reply_val(value);
			if(busy_reply != -1)
				conf_item->v.busy_reply = busy_reply;
			else
			{
				char *allowed = NULL;
				CONFIG_ITEM_ARRAY(conf_item->a, allowed);
				log_err("Config setting %s is invalid, allowed options are: %s", conf_item->k, allowed);
				free(allowed);
				return false;
			}
			break;
		}
		case CONF_ENUM_BLOCKING_MODE:
		{
			const int blocking_mode = get_blocking_mode_val(value);
			if(blocking_mode != -1)
				conf_item->v.blocking_mode = blocking_mode;
			else
			{
				char *allowed = NULL;
				CONFIG_ITEM_ARRAY(conf_item->a, allowed);
				log_err("Config setting %s is invalid, allowed options are: %s", conf_item->k, allowed);
				free(allowed);
				return false;
			}
			break;
		}
		case CONF_ENUM_DESIGNATED_RESOLVER:
		{
			const int mode = get_designated_resolver_mode_val(value);
			if(mode != -1)
				conf_item->v.designated_resolver_mode = mode;
			else
			{
				char *allowed = NULL;
				CONFIG_ITEM_ARRAY(conf_item->a, allowed);
				log_err("Config setting %s is invalid, allowed options are: %s", conf_item->k, allowed);
				free(allowed);
				return false;
			}
			break;
		}
		case CONF_ENUM_REFRESH_HOSTNAMES:
		{
			const int refresh_hostnames = get_refresh_hostnames_val(value);
			if(refresh_hostnames != -1)
				conf_item->v.refresh_hostnames = refresh_hostnames;
			else
			{
				char *allowed = NULL;
				CONFIG_ITEM_ARRAY(conf_item->a, allowed);
				log_err("Config setting %s is invalid, allowed options are: %s", conf_item->k, allowed);
				free(allowed);
				return false;
			}
			break;
		}
		case CONF_ENUM_LISTENING_MODE:
		{
			const int listeningMode = get_listeningMode_val(value);
			if(listeningMode != -1)
				conf_item->v.listeningMode = listeningMode;
			else
			{
				char *allowed = NULL;
				CONFIG_ITEM_ARRAY(conf_item->a, allowed);
				log_err("Config setting %s is invalid, allowed options are: %s", conf_item->k, allowed);
				free(allowed);
				return false;
			}
			break;
		}
		case CONF_ENUM_PRIVACY_LEVEL:
		{
			int val;
			if(sscanf(value, "%i", &val) == 1 && val >= PRIVACY_SHOW_ALL && val <= PRIVACY_MAXIMUM)
				conf_item->v.i = val;
			else
			{
				log_err("Config setting %s is invalid, allowed options are: integer between %d and %d", conf_item->k, PRIVACY_SHOW_ALL, PRIVACY_MAXIMUM);
				return false;
			}
			break;
		}
		case CONF_ENUM_WEB_THEME:
		{
			const int web_theme = get_web_theme_val(value);
			if(web_theme != -1)
				conf_item->v.web_theme = web_theme;
			else
			{
				char *allowed = NULL;
				CONFIG_ITEM_ARRAY(conf_item->a, allowed);
				log_err("Config setting %s is invalid, allowed options are: %s", conf_item->k, allowed);
				free(allowed);
				return false;
			}
			break;
		}
		case CONF_ENUM_TEMP_UNIT:
		{
			const int temp_unit = get_temp_unit_val(value);
			if(temp_unit != -1)
				conf_item->v.temp_unit = temp_unit;
			else
			{
				char *allowed = NULL;
				CONFIG_ITEM_ARRAY(conf_item->a, allowed);
				log_err("Config setting %s is invalid, allowed options are: %s", conf_item->k, allowed);
				free(allowed);
				return false;
			}
			break;
		}
		case CONF_ENUM_TLS_VERSION:
		{
			const int tls_version = get_tls_version_val(value);
			if(tls_version != -1)
				conf_item->v.tls_version = tls_version;
			else
			{
				char *allowed = NULL;
				CONFIG_ITEM_ARRAY(conf_item->a, allowed);
				log_err("Config setting %s is invalid, allowed options are: %s", conf_item->k, allowed);
				free(allowed);
				return false;
			}
			break;
		}
		case CONF_ENUM_BLOCKING_EDNS_MODE:
		{
			const int edns_mode = get_edns_mode_val(value);
			if(edns_mode != -1)
				conf_item->v.edns_mode = edns_mode;
			else
			{
				char *allowed = NULL;
				CONFIG_ITEM_ARRAY(conf_item->a, allowed);
				log_err("Config setting %s is invalid, allowed options are: %s", conf_item->k, allowed);
				free(allowed);
				return false;
			}
			break;
		}
		case CONF_STRUCT_IN_ADDR:
		{
			struct in_addr addr4 = { 0 };
			if(strlen(value) == 0)
			{
				// Special case: empty string -> 0.0.0.0
				conf_item->v.in_addr.s_addr = INADDR_ANY;
			}
			else if(inet_pton(AF_INET, value, &addr4))
				memcpy(&conf_item->v.in_addr, &addr4, sizeof(addr4));
			else
			{
				log_err("Config setting %s is invalid (%s), allowed options are: IPv4 address", conf_item->k, strerror(errno));
				return false;
			}
			break;
		}
		case CONF_STRUCT_IN6_ADDR:
		{
			struct in6_addr addr6 = { 0 };
			if(strlen(value) == 0)
			{
				// Special case: empty string -> ::
				memcpy(&conf_item->v.in6_addr, &in6addr_any, sizeof(in6addr_any));
			}
			else if(inet_pton(AF_INET6, value, &addr6))
				memcpy(&conf_item->v.in6_addr, &addr6, sizeof(addr6));
			else
			{
				log_err("Config setting %s is invalid (%s), allowed options are: IPv6 address", conf_item->k, strerror(errno));
				return false;
			}
			break;
		}
		case CONF_JSON_STRING_ARRAY:
		{
			const char *json_error = NULL;
			cJSON *elem = cJSON_ParseWithOpts(value, &json_error, 0);
			if(elem == NULL)
			{
				char *json_error_escaped = escape_control_chars(json_error);
				log_err("Config setting %s is invalid: not valid JSON, error at: %.20s", conf_item->k, json_error_escaped != NULL ? json_error_escaped : "(unable to display)");
				free(json_error_escaped);
				return false;
			}
			if(!cJSON_IsArray(elem))
			{
				log_err("Config setting %s is invalid: not a valid string array (example: [ \"a\", \"b\", \"c\" ])", conf_item->k);
				return false;
			}
			unsigned int i = 0;
			for(const cJSON *item = elem != NULL ? elem->child : NULL; item != NULL; item = item->next, i++)
			{
				if(!cJSON_IsString(item))
				{
					log_err("Config setting %s is invalid: element with index %u is not a string", conf_item->k, i);
					cJSON_Delete(elem);
					return false;
				}
			}
			// If we reach this point, all elements are valid
			// Free previously allocated JSON array and replace with new
			cJSON_Delete(conf_item->v.json);
			conf_item->v.json = elem;
			break;
		}
	}

	return true;
}

// Check whether the calling user may modify Pi-hole's config. This requires
// either root or user pihole with the CAP_CHOWN capability on the binary.
static bool config_writable_from_CLI(void)
{
	// Check if we are either
	// - root, or
	// - pihole with CAP_CHOWN capability on the pihole-FTL binary
	const uid_t euid = geteuid();
	const struct passwd *current_user = getpwuid(euid);
	const bool is_root = euid == 0;
	const bool is_pihole = current_user != NULL && strcmp(current_user->pw_name, "pihole") == 0;
	const bool have_chown_cap = check_capability(CAP_CHOWN);
	if(!is_root && !(is_pihole && have_chown_cap))
	{
		if(is_pihole)
			printf("Permission error: CAP_CHOWN is missing on the binary\n");
		else
			printf("Permission error: User %s is not allowed to edit Pi-hole's config\n",
			       current_user != NULL ? current_user->pw_name : "(unknown)");

		printf("Please run this command using sudo\n\n");
		return false;
	}

	// Return early if the user tries to change some settings but the config
	// is in read-only mode
	if(config.misc.readOnly.v.b)
	{
		printf("Config is in read-only mode, changes are not allowed (misc.readOnly = true)\n");
		return false;
	}

	return true;
}

static void log_unknown_conf_key(const char *key)
{
	char *escaped = escape_control_chars(key);

	log_err("Unknown config option %s, did you mean:",
	        escaped != NULL ? escaped : "(unable to display)");

	free(escaped);
}

// Check the proposal without installing it. A repeated assignment can be
// a retry after the TOML write succeeded but a derived file failed.
static int apply_cli_config(struct config *newconf, struct conf_item *new_item,
                            struct conf_item *item, const bool changed, const bool test_only)
{
	const bool dnsmasq = item->f & FLAG_RESTART_FTL;
	char errbuf[ERRBUF_SIZE] = { 0 };
	if(dnsmasq && !write_dnsmasq_config(newconf, DNSMASQ_TEST_ONLY, errbuf))
	{
		log_debug(DEBUG_CONFIG, "Config item %s: dnsmasq config test failed", item->k);
		free_config(newconf, false);
		return DNSMASQ_TEST_FAILED;
	}

	if(test_only)
	{
		writeTOMLvalue(stdout, -1, new_item->t, &new_item->v);
		putchar('\n');
		free_config(newconf, false);
		return OKAY;
	}

	// save_locked_config() consumes the proposal. From here on item points
	// at the saved value in the global config.
	if(!save_locked_config(newconf, false))
	{
		log_err("Could not save %s to "GLOBALTOMLPATH, item->k);
		return FAIL;
	}

	if(changed)
		config_stamp_local_change();

	if(dnsmasq && !write_dnsmasq_config(&config, DNSMASQ_INSTALL, errbuf))
	{
		log_err("Saved %s to "GLOBALTOMLPATH" but could not update dnsmasq.conf", item->k);
		return FAIL;
	}

	// The running FTL writes custom.list when it takes in the new file
	writeTOMLvalue(stdout, -1, item->t, &item->v);
	putchar('\n');
	return OKAY;
}

static int env_forced(struct config *newconf, const char *key)
{
	log_err("Config option %s is read-only (set via environmental variable)", key);
	free_config(newconf, false);
	return ENV_VAR_FORCED;
}

static int set_config_item(const char *key, const char *value, const bool test_only)
{
	// Identify config option
	struct config newconf;
	duplicate_config(&newconf, &config);
	struct conf_item *conf_item = NULL;
	struct conf_item *new_item = NULL;
	for(unsigned int i = 0; i < CONFIG_ELEMENTS; i++)
	{
		// Get pointer to (copied) memory location of this conf_item
		struct conf_item *item = get_conf_item(&newconf, i);

		if(strcmp(item->k, key) != 0)
			continue;

		// Check if this is a read-only config option (forced by env var)
		if(config_env_pinned(get_conf_item(&config, i)))
			return env_forced(&newconf, key);

		// Check if this the special read-only config option
		if(item->f & FLAG_API_CLI_READ_ONLY)
		{
			log_err("Config option %s can only be set in pihole.toml, not via the CLI", key);
			free_config(&newconf, false);
			return EXIT_FAILURE;
		}

		// This is the config option we are looking for
		new_item = item;

		// Also get pointer to memory location of this conf_item
		conf_item = get_conf_item(&config, i);

		// Break early
		break;
	}

	// Check if we found the config option
	if(new_item == NULL)
	{
		unsigned int N = 0;
		char **matches = suggest_closest_conf_key(false, key, &N);
		log_unknown_conf_key(key);
		for(unsigned int i = 0; i < N; i++)
			log_err(" - %s", matches[i]);
		free(matches);

		free_config(&newconf, false);
		return KEY_UNKNOWN;
	}

	// Parse value
	if(!readStringValue(new_item, value))
	{
		free_config(&newconf, false);
		return VALUE_INVALID;
	}

	// Check if value changed compared to current value
	// Also check if this is the password config item change as this
	// actually changed pwhash behind the scenes
	bool changed = !compare_config_item(conf_item->t, &new_item->v, &conf_item->v) ||
	               conf_item->t == CONF_PASSWORD;

	if(new_item->t == CONF_ALL_DEBUG_BOOL)
	{
		// An explicit --config debug.all false disables all flags. In
		// TOML the same false merely records that some flags are off.
		// Flags set through the environment keep their value.
		for(unsigned int i = 0; i < DEBUG_ELEMENTS-1; i++)
		{
			struct conf_item *flag = get_debug_item(&newconf, i);
			if(flag->v.b == new_item->v.b || has_env_value(flag))
				continue;
			flag->v.b = new_item->v.b;
			changed = true;
		}
	}
	else if((newconf.debug.all.f & FLAG_ENV_VAR) && newconf.debug.all.v.b != all_debug_enabled(&newconf))
		return env_forced(&newconf, newconf.debug.all.k);

	if(changed)
	{
		// Config item changed

		// Set through the password or the hash itself
		if(strcmp(newconf.webserver.api.pwhash.v.s, config.webserver.api.pwhash.v.s) != 0)
			revoke_mcp_token(&newconf);

		// Validate new value (if validation function is defined)
		{
			char errbuf[VALIDATOR_ERRBUF_LEN] = { 0 };
			if(config_array_too_large(new_item, errbuf))
			{
				free_config(&newconf, false);
				log_err("Invalid value: %s", errbuf);
				return 3;
			}
			if(new_item->c != NULL && !new_item->c(&new_item->v, new_item->k, errbuf))
			{
				free_config(&newconf, false);
				log_err("Invalid value: %s", errbuf);
				return 3;
			}
		}

		// The path and cluster rules span several items and are checked
		// on the assembled configuration
		char pathbuf[VALIDATOR_ERRBUF_LEN] = { 0 };
		if(!validate_config_paths(&newconf, pathbuf, NULL) ||
		   !validate_cluster_config(&newconf, pathbuf))
		{
			free_config(&newconf, false);
			log_err("Invalid value: %s", pathbuf);
			return 3;
		}
	}
	else
		log_debug(DEBUG_CONFIG, "Config item %s: Unchanged", conf_item->k);

	return apply_cli_config(&newconf, new_item, conf_item, changed, test_only);
}

int set_config_from_CLI(const char *key, const char *value, const bool test_only)
{
	// Testing whether a config value is valid never writes to the config file
	if(!test_only && !config_writable_from_CLI())
		return EXIT_FAILURE;

	if(test_only)
		return set_config_item(key, value, true);

	int fd;
	if(!lock_config_install(&fd, NULL, NULL))
		return FAIL;

	const int status = set_config_item(key, value, false);
	release_install_lock(&fd);
	return status;
}

int prometheus_token_from_CLI(const bool revoke)
{
	if(!config_writable_from_CLI())
		return EXIT_FAILURE;

	// An environment variable always wins over pihole.toml, so storing a hash
	// here would leave the printed token unusable.
	if(config.webserver.api.prometheus.token.f & FLAG_ENV_VAR)
	{
		log_err("Config option %s is read-only (set via environmental variable)",
		        config.webserver.api.prometheus.token.k);
		return ENV_VAR_FORCED;
	}

	// Generate a random 256 bit token. We reuse generate_password() (without
	// requesting the slow balloon hash) purely to obtain a base64-encoded,
	// cryptographically secure random string. Only its SHA-256 hash is stored,
	// so this is the one and only time the raw token can be shown.
	char *token = NULL, *hash = NULL;
	if(revoke)
		hash = strdup("");
	else
	{
		if(!generate_password(&token, NULL))
		{
			log_err("Failed to generate Prometheus token");
			return EXIT_FAILURE;
		}

		hash = sha256_hex(token);
	}

	if(hash == NULL)
	{
		log_err("Failed to hash Prometheus token");
		free(token);
		return EXIT_FAILURE;
	}

	// Prepared once the lock merged in pihole.toml, as set_config_from_CLI()
	// does, so it cannot undo another writer's change
	int fd;
	if(!lock_config_install(&fd, NULL, NULL))
	{
		free(token);
		free(hash);
		return EXIT_FAILURE;
	}

	// Install the new hash, replacing (and thereby invalidating) any
	// previously configured token. Ownership of hash is transferred to the
	// config item here.
	struct config newconf;
	duplicate_config(&newconf, &config);
	struct conf_item *new_item = &newconf.webserver.api.prometheus.token;
	if(new_item->t == CONF_STRING_ALLOCATED)
		free(new_item->v.s);
	new_item->v.s = hash;
	new_item->t = CONF_STRING_ALLOCATED;

	// Dated like any other change, so the token reaches the other members
	// along with the credentials
	const bool saved = save_locked_config(&newconf, false);
	if(saved)
		config_stamp_local_change();
	release_install_lock(&fd);

	if(!saved)
	{
		log_err("Failed to write config file");
		free(token);
		return EXIT_FAILURE;
	}

	if(revoke)
	{
		puts("Prometheus scrape token revoked, /api/metrics is disabled");
		return EXIT_SUCCESS;
	}

	puts("New Prometheus scrape token (shown only once):\n");
	printf("  %s\n\n", token);
	puts("Stored hash in webserver.api.prometheus.token");
	free(token);

	return EXIT_SUCCESS;
}

int get_config_from_CLI(const char *key, const bool quiet)
{
	// Identify config option
	struct conf_item *conf_item = NULL;

	// We first loop over all config options to check if the one we are
	// looking for is an exact match, use partial match otherwise
	bool exactMatch = false;
	if(key != NULL)
	{
		for(unsigned int i = 0; i < CONFIG_ELEMENTS; i++)
		{
			// Get pointer to memory location of this conf_item
			struct conf_item *item = get_conf_item(&config, i);

			// Check if item.k is identical with key
			if(strcmp(item->k, key) == 0)
			{
				exactMatch = true;
				break;
			}
		}
	}

	// Do not allow enforcing colors from --config
	const char *red = getenv("FORCE_COLOR") == NULL ? cli_color(COL_RED) : "";
	const char *normal = getenv("FORCE_COLOR") == NULL ? cli_normal() : "";

	// Loop over all config options again to find the one we are looking for
	// (possibly partial match)
	for(unsigned int i = 0; i < CONFIG_ELEMENTS; i++)
	{
		// Get pointer to memory location of this conf_item
		struct conf_item *item = get_conf_item(&config, i);

		// Check if item.k starts with key
		if(key != NULL &&
		   ((exactMatch && strcmp(item->k, key) != 0) ||
		    (!exactMatch && strncmp(item->k, key, strlen(key)))))
			continue;

		// This is the config option we are looking for
		conf_item = item;

		const bool is_default = compare_config_item(item->t, &item->v, &item->d);

		// Print key if this is not an exact match
		if(key == NULL || strcmp(item->k, key) != 0)
			printf("%s%s = ", is_default ? "" : red, item->k);

		// Print value - for write-only items show "********" if set, nothing if not
		if(conf_item->f & FLAG_WRITE_ONLY)
		{
			const bool is_set = conf_item->v.s != NULL && strlen(conf_item->v.s) > 0;
			printf("%s", is_set ? PASSWORD_VALUE : "");
		}
		else
			writeTOMLvalue(stdout, -1, conf_item->t, &conf_item->v);
		puts(normal);
	}

	// Check if we found the config option
	if(conf_item == NULL)
	{
		unsigned int N = 0;
		char **matches = suggest_closest_conf_key(false, key, &N);
		log_unknown_conf_key(key);
		for(unsigned int i = 0; i < N; i++)
			log_err(" - %s", matches[i]);
		free(matches);

		return KEY_UNKNOWN;
	}

	// Use return status if this is a boolean value
	// and we are in quiet mode
	if(quiet && conf_item != NULL &&
	   (conf_item->t == CONF_BOOL || (exactMatch && conf_item->t == CONF_ALL_DEBUG_BOOL)))
		return conf_item->v.b ? OKAY : FAIL;

	return OKAY;
}
