/* Pi-hole: A black hole for Internet advertisements
*  (c) 2023 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  Environment-related routines
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */

#include "env.h"
#include "log.h"
#include "config/config.h"
// get_refresh_hostnames_str()
#include "datastructure.h"
//set_and_check_password()
#include "config/password.h"
// cli_tick()
#include "args.h"
// suggest_closest()
#include "config/suggest.h"
// LINE_MAX
#include <limits.h>
// openFTLtoml()
#include "config/toml_helper.h"
// config_array_too_large()
#include "config/validator.h"
// escape_control_chars()
#include "webserver/http-common.h"
struct env_item
{
	bool used :1;
	bool valid :1;
	bool error_allocated :1;
	char *key;
	char *value;
	char *error;
	struct env_item *next;
};

static struct env_item *env_list = NULL;

void getEnvVars(void)
{
	// Read environment variables only once
	if(env_list != NULL)
		return;

	// Get all environment variables
	for(char **env = environ; *env != NULL; env++)
	{
		// Check if this is a FTLCONF_ variable
		if(strncmp(*env, FTLCONF_PREFIX, sizeof(FTLCONF_PREFIX) - 1) == 0)
		{
			// Make a copy of the environment variable to avoid
			// modifying the original string
			char *env_copy = strdup(*env);

			// Split key and value using strtok_r
			char *saveptr = NULL;
			char *key = strtok_r(env_copy, "=", &saveptr);

			char *escaped_key = escape_control_chars(key);
			const char *name = escaped_key != NULL ? escaped_key : "(unable to display)";

			// Log warning if value is missing
			char *value;
			if(strlen(*env) <= strlen(key) + 1)
			{
				log_warn("Environment variable %s has no value, substituting with empty string", name);
				value = (char*)"";
			}
			else
			{
				// The entire string *after* the key + 1 (for
				// the '=') is the value
				value = *env + strlen(key) + 1;
			}

			char *escaped_value = escape_control_chars(value);
			log_debug(DEBUG_CONFIG, "ENV \"%s\" = \"%s\"", name,
			          escaped_value != NULL ? escaped_value : "(unable to display)");
			free(escaped_value);
			free(escaped_key);

			// Add to list
			struct env_item *new_item = calloc(1, sizeof(struct env_item));
			new_item->used = false;
			new_item->key = strdup(key);
			new_item->value = strdup(value);
			new_item->error = NULL;
			new_item->next = env_list;
			env_list = new_item;

			// Free the copy of the environment variable
			free(env_copy);
		}
	}

}

static void log_env_item(struct env_item *item)
{
	char *escaped = escape_control_chars(item->key);
	const char *key = escaped != NULL ? escaped : "(unable to display)";

	if(item->used)
	{
		if(item->valid)
			log_info("   %s %s is used", cli_tick(), key);
		else
		{
			if(item->error != NULL)
				log_err("  %s %s %s, using default instead",
					cli_cross(), key, item->error);
			else
				log_err("  %s %s is invalid, using default instead",
				        cli_cross(), key);

			if(item->error_allocated)
			{
				free(item->error);
				item->error = NULL;
				item->error_allocated = false;
			}
		}

		free(escaped);
		return;
	}

	// else: print warning
	unsigned int N = 0;
	char **matches = suggest_closest_conf_key(true, item->key, &N);

	// Print the closest matches
	log_warn("%s %s is unknown, did you mean any of these?", cli_qst(), key);
	for(size_t i = 0; i < N; ++i)
		log_warn("    - %s", matches[i]);

	free(matches);
	free(escaped);
}

void printFTLenv(void)
{
	// Nothing to print if no env vars are used
	if(env_list == NULL)
		return;

	// Count number of used and ignored env vars
	unsigned int used = 0, invalid = 0, ignored = 0;
	for(struct env_item *item = env_list; item != NULL; item = item->next)
	{
		if(item->used)
			if(item->valid)
				used++;
			else
				invalid++;
		else
			ignored++;
	}

	const unsigned int sum = used + invalid + ignored;
	log_info("%u FTLCONF environment variable%s found (%u used, %u invalid, %u ignored)",
	         sum, sum == 1 ? "" : "s", used, invalid, ignored);

	// Iterate over all known FTLCONF environment variables
	for(struct env_item *item = env_list; item != NULL; item = item->next)
		log_env_item(item);
}

static struct env_item *__attribute__((pure)) getFTLenv(const char *key)
{
	// "Normalize" the environment variable to conventional names by using a case insensitive comparison,
	// See: https://pubs.opengroup.org/onlinepubs/9699919799/basedefs/V1_chap08.html
	// Iterate over all known FTLCONF environment variables
	for(struct env_item *item = env_list; item != NULL; item = item->next)
	{
		// Check if this is the requested key
		if(strcasecmp(item->key, key) == 0)
			return item;
	}

	// Return NULL if the key was not found
	return NULL;
}

// True if the environment provides the value of this item. FLAG_ENV_VAR is
// also set for invalid variables, which only leave the default in place
bool __attribute__((pure)) has_env_value(const struct conf_item *conf_item)
{
	if(!(conf_item->f & FLAG_ENV_VAR))
		return false;

	const struct env_item *item = getFTLenv(conf_item->e);
	return item != NULL && item->valid;
}

void freeEnvVars(void)
{
	// Free all environment variables
	while(env_list != NULL)
	{
		struct env_item *next = env_list->next;
		free(env_list->key);
		free(env_list->value);
		free(env_list);
		env_list = next;
	}
}

/**
 * @brief Marks an environment item as invalid and logs a warning message.
 *
 * @param envvar The value of the environment variable.
 * @param conf_item A pointer to the configuration item structure.
 * @param item A pointer to the environment item structure to be marked as invalid.
 */
static void invalid_enum_item(const char *envvar, struct conf_item *conf_item, struct env_item *item)
{
	item->valid = false;

	cJSON *allowed_items = cJSON_CreateArray();
	cJSON *it = NULL;
	cJSON_ArrayForEach(it, conf_item->a)
	{
		cJSON *sub_item = cJSON_GetObjectItem(it, "item");
		cJSON_AddItemToArray(allowed_items, cJSON_Duplicate(sub_item, true));
	}
	char *allowed_values = cJSON_PrintUnformatted(allowed_items);
	char *escaped_value = escape_control_chars(envvar);

	// Build the error message. Mark it as allocated so printFTLenv()
	// actually frees it again instead of leaking it on every reload.
	if(asprintf(&item->error, "= \"%s\" is invalid, allowed options are: %s",
	            escaped_value ? escaped_value : "(null)",
	            allowed_values ? allowed_values : "(null)") > 0)
		item->error_allocated = true;
	else
		item->error = NULL;

	free(escaped_value);
	free(allowed_values);
	cJSON_Delete(allowed_items);
}

// Older versions took such values without a word. Keep a container running with
// what it got from them, but say what it is
static void warn_inexact_number(const struct conf_item *conf_item, const char *envvar)
{
	const double used = conf_item->t == CONF_INT ? conf_item->v.i :
	                    conf_item->t == CONF_UINT ? conf_item->v.ui :
	                    conf_item->t == CONF_UINT16 ? conf_item->v.u16 :
	                    conf_item->t == CONF_LONG ? conf_item->v.l : conf_item->v.d;
	char *escaped = escape_control_chars(envvar);
	log_warn("%s = \"%s\" is not a valid number, using %.15g", conf_item->e,
	         escaped != NULL ? escaped : "(unable to display)", used);
	free(escaped);
}

bool __attribute__((nonnull(1,2,3))) readEnvValue(struct conf_item *conf_item, struct config *newconf, cJSON *forced_vars, bool *reset)
{
	// First check if a environmental variable with the given key exists by
	// iterating over the list of FTLCONF_ variables
	struct env_item *item = getFTLenv(conf_item->e);

	if(item == NULL)
	{
		// Environment variable does not exist

		// Check if this was a forced setting before
		// If so, we revert the config option to default
		// forced_vars is declared nonnull, so walk the list directly:
		// cJSON_ArrayForEach() compares it to NULL, which trips
		// -Werror=nonnull-compare.
		for(cJSON *forced = forced_vars->child; forced != NULL; forced = forced->next)
		{
			const char *forced_var = forced->valuestring;
			if(strcmp(forced_var, conf_item->k) == 0)
			{
				log_info("Resetting %s to default (not forced anymore)", conf_item->k);

				// Revert to default, giving allocated strings
				// and arrays their own copy of the default
				reset_config_default(conf_item);

				// Mark this environment variable as reset to
				// default
				if(reset != NULL)
					*reset = true;
				break;
			}
		}

		// Return false as this setting is not forced by an environment
		// variable
		return false;
	}

	// Mark this environment variable as used
	item->used = true;

	// else: We found an environment variable with the given key
	const char *envvar = item != NULL ? item->value : NULL;

	char *escaped_envvar = is_secret_conf_item(conf_item) ? NULL : escape_control_chars(envvar);
	log_debug(DEBUG_CONFIG, "ENV %s = %s", conf_item->e,
	          is_secret_conf_item(conf_item) ? "(hidden)" : (escaped_envvar ? escaped_envvar : "(unable to display)"));
	if(escaped_envvar != NULL)
		free(escaped_envvar);

	// Snapshot the previous value and type before the type switch commits
	// the new value into conf_item->v. If the validator below rejects the
	// new value, we revert to this snapshot so the rejected value never
	// reaches the generated config. Owned members (allocated string, JSON
	// array) are deep-copied so the snapshot stays valid even though the
	// switch frees/replaces the live value.
	const enum conf_type old_t = conf_item->t;
	union conf_value old_v = conf_item->v;
	if(old_t == CONF_STRING_ALLOCATED)
		old_v.s = conf_item->v.s != NULL ? strdup(conf_item->v.s) : NULL;
	else if(old_t == CONF_JSON_STRING_ARRAY)
		old_v.json = cJSON_Duplicate(conf_item->v.json, true);

	switch(conf_item->t)
	{
		case CONF_BOOL:
		{
			if(strcasecmp(envvar, "true") == 0 || strcasecmp(envvar, "yes") == 0)
			{
				conf_item->v.b = true;
				item->valid = true;
			}
			else if(strcasecmp(envvar, "false") == 0 || strcasecmp(envvar, "no") == 0)
			{
				conf_item->v.b = false;
				item->valid = true;
			}
			else
			{
				item->error = (char *)"is not a boolean";
				item->valid = false;
			}
			break;
		}
		case CONF_ALL_DEBUG_BOOL:
		{
			if(strcasecmp(envvar, "true") == 0 || strcasecmp(envvar, "yes") == 0)
			{
				set_all_debug(newconf, true);
				item->valid = true;
			}
			else if(strcasecmp(envvar, "false") == 0 || strcasecmp(envvar, "no") == 0)
			{
				set_all_debug(newconf, false);
				item->valid = true;
			}
			else
			{
				item->error = (char *)"is not a boolean";
				item->valid = false;
			}
			break;
		}
		case CONF_INT:
		case CONF_UINT:
		case CONF_UINT16:
		case CONF_LONG:
		case CONF_DOUBLE:
		{
			const enum number_result result = parse_conf_number(conf_item, envvar);
			item->valid = result != NUMBER_INVALID &&
			              (conf_item->t != CONF_UINT16 || result != NUMBER_OUT_OF_RANGE);
			if(!item->valid)
			{
				item->error = (char *)(conf_item->t == CONF_INT ? "is not an integer" :
				                       conf_item->t == CONF_UINT ? "is not an unsigned integer" :
				                       conf_item->t == CONF_UINT16 ? "is not an unsigned integer (16 bit)" :
				                       conf_item->t == CONF_LONG ? "is not a long integer" : "is not a double");
				// Drop a clamped value again
				conf_item->v = old_v;
			}
			else if(result != NUMBER_OKAY)
				warn_inexact_number(conf_item, envvar);
			break;
		}
		case CONF_STRING:
		case CONF_STRING_ALLOCATED:
		{
			if(conf_item->t == CONF_STRING_ALLOCATED)
				free(conf_item->v.s);
			conf_item->v.s = strdup(envvar);
			conf_item->t = CONF_STRING_ALLOCATED;
			item->valid = true;
			break;
		}
		case CONF_ENUM_PTR_TYPE:
		{
			const int ptr_type = get_ptr_type_val(envvar);
			if(ptr_type != -1)
			{
				conf_item->v.ptr_type = ptr_type;
				item->valid = true;
			}
			else
			{
				invalid_enum_item(envvar, conf_item, item);
			}
			break;
		}
		case CONF_ENUM_BUSY_TYPE:
		{
			const int busy_reply = get_busy_reply_val(envvar);
			if(busy_reply != -1)
			{
				conf_item->v.busy_reply = busy_reply;
				item->valid = true;
			}
			else
			{

				invalid_enum_item(envvar, conf_item, item);
			}
			break;
		}
		case CONF_ENUM_BLOCKING_MODE:
		{
			const int blocking_mode = get_blocking_mode_val(envvar);
			if(blocking_mode != -1)
			{
				conf_item->v.blocking_mode = blocking_mode;
				item->valid = true;
			}
			else
			{

				invalid_enum_item(envvar, conf_item, item);
			}
			break;
		}
		case CONF_ENUM_DESIGNATED_RESOLVER:
		{
			const int mode = get_designated_resolver_mode_val(envvar);
			if(mode != -1)
			{
				conf_item->v.designated_resolver_mode = mode;
				item->valid = true;
			}
			else
			{
				invalid_enum_item(envvar, conf_item, item);
			}
			break;
		}
		case CONF_ENUM_REFRESH_HOSTNAMES:
		{
			const int refresh_hostnames = get_refresh_hostnames_val(envvar);
			if(refresh_hostnames != -1)
			{
				conf_item->v.refresh_hostnames = refresh_hostnames;
				item->valid = true;
			}
			else
			{

				invalid_enum_item(envvar, conf_item, item);
			}
			break;
		}
		case CONF_ENUM_LISTENING_MODE:
		{
			const int listeningMode = get_listeningMode_val(envvar);
			if(listeningMode != -1)
			{
				conf_item->v.listeningMode = listeningMode;
				item->valid = true;
			}
			else
			{

				invalid_enum_item(envvar, conf_item, item);
			}
			break;
		}
		case CONF_ENUM_WEB_THEME:
		{
			const int web_theme = get_web_theme_val(envvar);
			if(web_theme != -1)
			{
				conf_item->v.web_theme = web_theme;
				item->valid = true;
			}
			else
			{

				invalid_enum_item(envvar, conf_item, item);
			}
			break;
		}
		case CONF_ENUM_TEMP_UNIT:
		{
			const int temp_unit = get_temp_unit_val(envvar);
			if(temp_unit != -1)
			{
				conf_item->v.temp_unit = temp_unit;
				item->valid = true;
			}
			else
			{

				invalid_enum_item(envvar, conf_item, item);
			}
			break;
		}
		case CONF_ENUM_TLS_VERSION:
		{
			const int tls_version = get_tls_version_val(envvar);
			if(tls_version != -1)
			{
				conf_item->v.tls_version = tls_version;
				item->valid = true;
			}
			else
			{

				invalid_enum_item(envvar, conf_item, item);
			}
			break;
		}
		case CONF_ENUM_BLOCKING_EDNS_MODE:
		{
			const int edns_mode = get_edns_mode_val(envvar);
			if(edns_mode != -1)
			{
				conf_item->v.edns_mode = edns_mode;
				item->valid = true;
			}
			else
			{

				invalid_enum_item(envvar, conf_item, item);
			}
			break;
		}
		case CONF_ENUM_PRIVACY_LEVEL:
		{
			int val = 0;
			if(sscanf(envvar, "%i", &val) == 1 && val >= PRIVACY_SHOW_ALL && val <= PRIVACY_MAXIMUM)
			{
				conf_item->v.i = val;
				item->valid = true;
			}
			else
			{
				item->error = (char *)"is not an integer or outside allowed bounds";
				item->valid = false;
			}
			break;
		}
		case CONF_STRUCT_IN_ADDR:
		{
			struct in_addr addr4 = { 0 };
			if(strlen(envvar) == 0)
			{
				// Special case: empty string -> 0.0.0.0
				conf_item->v.in_addr.s_addr = INADDR_ANY;
				item->valid = true;
			}
			else if(inet_pton(AF_INET, envvar, &addr4))
			{
				memcpy(&conf_item->v.in_addr, &addr4, sizeof(addr4));
				item->valid = true;
			}
			else
			{
				item->error = (char *)"is not an IPv4 address";
				item->valid = false;
			}
			break;
		}
		case CONF_STRUCT_IN6_ADDR:
		{
			struct in6_addr addr6 = { 0 };
			if(strlen(envvar) == 0)
			{
				// Special case: empty string -> ::
				memcpy(&conf_item->v.in6_addr, &in6addr_any, sizeof(in6addr_any));
				item->valid = true;
			}
			else if(inet_pton(AF_INET6, envvar, &addr6))
			{
				memcpy(&conf_item->v.in6_addr, &addr6, sizeof(addr6));
				item->valid = true;
			}
			else
			{
				item->error = (char *)"is not an IPv6 address";
				item->valid = false;
			}
			break;
		}
		case CONF_JSON_STRING_ARRAY:
		{
			// Make a copy of envvar as strtok modified the input string
			char *envvar_copy = strdup(envvar);
			// Free previously allocated JSON array
			cJSON_Delete(conf_item->v.json);
			conf_item->v.json = cJSON_CreateArray();
			// Parse envvar array and generate a JSON array (env var
			// arrays are ; or \n-delimited)
			const char delim[] =";\n";
			char *saveptr = NULL;
			const char *elem = strtok_r(envvar_copy, delim, &saveptr);
			while(elem != NULL)
			{
				// Only import non-empty entries
				if(strlen(elem) > 0)
				{
					// Add string to our JSON array
					cJSON *citem = cJSON_CreateString(elem);
					cJSON_AddItemToArray(conf_item->v.json, citem);
				}

				// Search for the next element
				elem = strtok_r(NULL, delim, &saveptr);
			}
			free(envvar_copy);
			item->valid = true;
			break;
		}
		case CONF_PASSWORD:
		{
			if(!set_and_check_password(conf_item, envvar))
			{
				item->error = (char *)"is not a valid password";
				item->valid = false;
				break;
			}
			item->valid = true;
			break;
		}
	}

	// Validate enum value if it is valid and validation function is defined
	char errbuf[VALIDATOR_ERRBUF_LEN] = { 0 };
	const bool array_too_large = config_array_too_large(conf_item, errbuf);
	if(array_too_large || (conf_item->c != NULL && !keep_invalid_value(conf_item) &&
	                       !conf_item->c(&conf_item->v, conf_item->k, errbuf)))
	{
		log_debug(DEBUG_CONFIG, "Config item validation failed for %s: %s", conf_item->k, errbuf);

		// The validator rejected the newly committed value. Free it and
		// revert to the snapshot taken before the type switch so the
		// rejected value never reaches the generated config.
		if(conf_item->t == CONF_STRING_ALLOCATED)
		{
			free(conf_item->v.s);
		}
		else if(conf_item->t == CONF_JSON_STRING_ARRAY)
		{
			cJSON_Delete(conf_item->v.json);
		}
		conf_item->v = old_v;
		conf_item->t = old_t;

		item->error = strdup(errbuf);
		item->error_allocated = true;
		item->valid = false;
		return false;
	}

	// Validation passed: release the owned snapshot copy as the new value
	// is now committed and owns its own memory
	if(old_t == CONF_STRING_ALLOCATED)
	{
		free(old_v.s);
	}
	else if(old_t == CONF_JSON_STRING_ARRAY)
	{
		cJSON_Delete(old_v.json);
	}

	log_debug(DEBUG_CONFIG, "Env var %s passed validation successfully", conf_item->k);

	return true;
}

// Apply the FTLCONF_ variables to a config that was not read from a file, the
// way readFTLtoml() applies them on top of pihole.toml
void applyEnvVars(struct config *conf)
{
	// Without a file, no setting was forced before
	cJSON *forced_vars = cJSON_CreateArray();

	// debug.config first, so that its messages cover the other items
	readEnvValue(&conf->debug.config, conf, forced_vars, NULL);
	set_debug_flags(conf);

	for(unsigned int i = 0; i < CONFIG_ELEMENTS; i++)
	{
		struct conf_item *conf_item = get_conf_item(conf, i);
		if(readEnvValue(conf_item, conf, forced_vars, NULL))
			conf_item->f |= FLAG_ENV_VAR;
	}
	cJSON_Delete(forced_vars);

	set_debug_flags(conf);
	printFTLenv();
}

cJSON *read_forced_vars(const unsigned int version)
{
	// Create cJSON array to store forced variables
	cJSON *env_vars = cJSON_CreateArray();

	// Try to open default config file. Use fallback if not found
	bool locked = false;
	FILE *fp = openFTLtoml("r", version, &locked);
	if(fp == NULL)
	{
		// Return empty cJSON array
		return env_vars;
	}

	// Read file line by line until we get to the end of the file where the
	// statistics are stored, specifically, the line starting with
	// "# X entr{y is,ies are} forced through environment"
	char line[LINE_MAX] = { 0 };
	while(fgets(line, sizeof(line), fp) != NULL)
	{
		// Check if this is the line we are looking for
		if(strncmp(line, "# ", 2) == 0)
		{
			// Check if this is the line we are looking for
			if(strstr(line, "forced through environment:") != NULL)
				break;
		}
	}

	// Read the next lines to extract the variables
	while(fgets(line, sizeof(line), fp) != NULL)
	{
		// Check if this is the line we are looking for
		if(strncmp(line, "#   - ", 6) != 0)
		{
			// We are done, break out of the loop
			break;
		}

		// else: Add the variable to the cJSON array
		// Trim the string (remove leading "#   - " and trailing newline)
		line[strcspn(line, "\n")] = '\0';
		cJSON_AddItemToArray(env_vars, cJSON_CreateString(line + 6));
	}

	// Close file and release exclusive lock
	closeFTLtoml(fp, locked);

	// Return cJSON array
	return env_vars;
}
