/* Pi-hole: A black hole for Internet advertisements
*  (c) 2020 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  API Implementation /api/{allow,deny}list
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */

#include "FTL.h"
// cluster_sync_lock()
#include "cluster/sync.h"
#include "webserver/http-common.h"
#include "webserver/json_macros.h"
#include "api.h"
#include "database/gravity-db.h"
#include "events.h"
#include "shmem.h"
// getNameFromIP()
#include "database/network-table.h"
// dbopen()
#include "database/common.h"
// valid_domain()
#include "tools/gravity-parseList.h"
// parse_groupIDs()
#include "webserver/http-common.h"
#include <idn2.h>

// cJSON_AddStringToObject() that reports a failure rather than returning 500
// from the middle of a loop that is holding a database handle open
static bool add_string_to_object(cJSON *object, const char *key, const char *string,
                                 const bool reference)
{
	cJSON *item = NULL;
	if(string == NULL)
		item = cJSON_CreateNull();
	else
		item = reference ? cJSON_CreateStringReference(string)
		                 : cJSON_CreateString(string);
	if(item == NULL)
		return false;

	cJSON_AddItemToObject(object, key, item);
	return true;
}

// The JSON_* macros answer 500 and return where they fail. Inside the row loop
// of api_list_read() that would strand the statement and the name-resolution
// connection it holds, so these do the same job and leave through a label that
// releases both
#define ROW_COPY_STR(obj, key, str) do { \
	if(!add_string_to_object(obj, key, str, false)) goto list_read_fail; \
} while(0)
#define ROW_REF_STR(obj, key, str) do { \
	if(!add_string_to_object(obj, key, str, true)) goto list_read_fail; \
} while(0)
#define ROW_ADD_NUM(obj, key, num) do { \
	if(cJSON_AddNumberToObject(obj, key, num) == NULL) goto list_read_fail; \
} while(0)
#define ROW_ADD_BOOL(obj, key, val) do { \
	if(cJSON_AddBoolToObject(obj, key, val) == NULL) goto list_read_fail; \
} while(0)

static bool matches_filter(const tablerow *row, const enum gravity_list_type listtype,
                           const char *filter, const char *idn_filter)
{
	if(row->comment && strcasestr(row->comment, filter))
		return true;

	const char *value = listtype == GRAVITY_ADLISTS ? row->address :
	                    listtype == GRAVITY_GROUPS ? row->name :
	                    listtype == GRAVITY_CLIENTS ? row->client : row->domain;
	// Match what is returned, credentials in a URL must not be guessable
	if(listtype == GRAVITY_ADLISTS && value != NULL)
	{
		char *clean = strip_url_userinfo(value);
		const bool matched = clean != NULL && strcasestr(clean, filter) != NULL;
		if(clean != NULL)
			free(clean);
		return matched;
	}
	if(value && strcasestr(value, filter))
		return true;

	// Match the Unicode spelling of a domain as well as its Punycode form
	if(listtype != GRAVITY_DOMAINLIST_ALL_ALL || !row->kind || strcmp(row->kind, "exact") != 0 ||
	   !value || !strstr(value, "xn--"))
		return false;
	char *unicode = NULL;
	const int rc = idn2_to_unicode_lzlz(value, &unicode, IDN2_NONTRANSITIONAL);
	const bool matched = rc == IDN2_OK && unicode && strcasestr(unicode, idn_filter ? idn_filter : filter);
	if(unicode != NULL)
		free(unicode);
	return matched;
}

static int api_list_read(struct ftl_conn *api,
                         const int code,
                         const enum gravity_list_type listtype,
                         const char *item,
                         cJSON *processed)
{
	const char *sql_msg = NULL;
	sqlite3_stmt *stmt = NULL;

	// A read-only connection of our own, as api_search() already takes.
	// Passing NULL here would borrow the shared handle, which the database
	// thread closes and rebuilds in gravityDB_reopen() on every gravity
	// reload - the reason this endpoint used to be wrapped in the global
	// shared memory lock. With a connection that nobody else can pull away,
	// that lock is not needed, and it is the lock every DNS query has to
	// take
	sqlite3 *gravitydb = gravityDB_open_RO();
	if(gravitydb == NULL)
	{
		JSON_DELETE(processed);
		return send_json_error(api, 500, // 500 Internal Server Error
		                       "database_error",
		                       "Could not open gravity database",
		                       NULL);
	}

	if(!gravityDB_readTable(gravitydb, listtype, item, &sql_msg, true, NULL, &stmt))
	{
		gravityDB_close_RO(gravitydb);
		JSON_DELETE(processed);
		return send_json_error(api, 500, // 500 Internal Server Error
		                       "database_error",
		                       "Could not read domains from database table",
		                       sql_msg);
	}

	// Everything below leaves through list_read_fail, which releases the
	// statement, the name-resolution connection and the JSON built so far.
	// ret stays 0 while nothing has been sent yet
	int ret = 0;
	cJSON *row = NULL;

	// Resolving a client name reads pihole-FTL.db, and the lookups open
	// their own connection when they are not handed one. That is once per
	// returned row, so open it once here and let every row share it. Both
	// lookups give up on their own config before they touch the database,
	// so a setup that resolves nothing must not pay an open at all, and the
	// open waits for the first row that actually wants a name so an empty
	// client list does not pay one either. A failure is not fatal, the
	// lookups then fall back to opening their own
	const bool resolve_names = listtype == GRAVITY_CLIENTS &&
	                           (config.resolver.resolveIPv4.v.b ||
	                            config.resolver.resolveIPv6.v.b ||
	                            config.resolver.macNames.v.b);
	sqlite3 *namedb = NULL;
	bool namedb_tried = false;

	// MCP collection reads page the filtered rows before allocating JSON.
	const bool paged = api->capture && api->method == HTTP_GET;
	const cJSON *args = paged ? api->payload.json : NULL;
	const char *filter = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(args, "filter"));
	// strcasestr() only folds ASCII, libidn2 lowercases the rest
	char *idn_filter = NULL;
	if(filter && listtype == GRAVITY_DOMAINLIST_ALL_ALL)
	{
		char *ascii = NULL;
		if(idn2_to_ascii_lz(filter, &ascii, IDN2_NONTRANSITIONAL) == IDN2_OK && strstr(ascii, "xn--"))
			idn2_to_unicode_lzlz(ascii, &idn_filter, IDN2_NONTRANSITIONAL);
		if(ascii != NULL)
			free(ascii);
	}
	const cJSON *start = cJSON_GetObjectItemCaseSensitive(args, "offset");
	const cJSON *limit = cJSON_GetObjectItemCaseSensitive(args, "limit");
	const unsigned int offset = start ? start->valueint : 0;
	const unsigned int size = limit ? limit->valueint : 50;
	unsigned int matched = 0;
	bool more = false;

	tablerow table = { 0 };
	cJSON *rows = JSON_NEW_ARRAY();
	while(gravityDB_readTableGetRow(listtype, &table, &sql_msg, stmt))
	{
		if(paged)
		{
			if(filter && !matches_filter(&table, listtype, filter, idn_filter))
				continue;
			if(matched++ < offset)
				continue;
			if(matched > offset + size)
			{
				more = true;
				break;
			}
		}

		row = JSON_NEW_OBJECT();
		if(row == NULL)
			goto list_read_fail;

		// Special fields
		if(listtype == GRAVITY_GROUPS)
		{
			ROW_COPY_STR(row, "name", table.name);
			ROW_COPY_STR(row, "comment", table.comment);
		}
		else if(listtype == GRAVITY_ADLISTS ||
		        listtype == GRAVITY_ADLISTS_BLOCK ||
		        listtype == GRAVITY_ADLISTS_ALLOW)
		{
			ROW_COPY_STR(row, "address", table.address);
			ROW_COPY_STR(row, "comment", table.comment);
		}
		else if(listtype == GRAVITY_CLIENTS)
		{
			char name[MAXDOMAINLEN] = { 0 };
			if(table.client != NULL && resolve_names)
			{
				const bool is_ip = isValidIPv4(table.client) ||
				                   isValidIPv6(table.client);
				if(is_ip || isMAC(table.client))
				{
					// First row that needs a name opens the
					// connection the remaining ones reuse
					if(!namedb_tried)
					{
						namedb = dbopen(false, false);
						namedb_tried = true;
					}

					// Try to obtain hostname
					if(is_ip)
						getNameFromIP(namedb, name, table.client);
					else
						getNameFromMAC(namedb, table.client, name);
				}
			}

			ROW_COPY_STR(row, "client", table.client);
			ROW_COPY_STR(row, "name", name);
			ROW_COPY_STR(row, "comment", table.comment);
		}
		else // domainlists
		{
			char *unicode = NULL;
			const int rc = idn2_to_unicode_lzlz(table.domain, &unicode, IDN2_NONTRANSITIONAL);
			ROW_COPY_STR(row, "domain", table.domain);
			if(rc == IDN2_OK)
				ROW_COPY_STR(row, "unicode", unicode);
			else
				ROW_COPY_STR(row, "unicode", table.domain);
			ROW_REF_STR(row, "type", table.type);
			ROW_REF_STR(row, "kind", table.kind);
			ROW_COPY_STR(row, "comment", table.comment);
			if(unicode != NULL)
				free(unicode);
		}

		// Groups don't have the groups property
		if(listtype != GRAVITY_GROUPS)
		{
			if(table.group_ids != NULL)
			{
				ret = parse_groupIDs(api, &table, row);
				if(ret != 0)
					goto list_read_fail;

			}
			else
			{
				// Empty group set
				cJSON *group_ids = JSON_NEW_ARRAY();
				JSON_ADD_ITEM_TO_OBJECT(row, "groups", group_ids);
			}
		}

		// Clients don't have the enabled property
		if(listtype != GRAVITY_CLIENTS)
			ROW_ADD_BOOL(row, "enabled", table.enabled);

		// Add read-only database parameters
		ROW_ADD_NUM(row, "id", table.id);
		ROW_ADD_NUM(row, "date_added", table.date_added);
		ROW_ADD_NUM(row, "date_modified", table.date_modified);

		// Properties added in https://github.com/pi-hole/pi-hole/pull/3951
		if(listtype == GRAVITY_ADLISTS ||
		   listtype == GRAVITY_ADLISTS_BLOCK ||
		   listtype == GRAVITY_ADLISTS_ALLOW)
		{
			ROW_REF_STR(row, "type", table.type);
			ROW_ADD_NUM(row, "date_updated", table.date_updated);
			ROW_ADD_NUM(row, "number", table.number);
			ROW_ADD_NUM(row, "invalid_domains", table.invalid_domains);
			ROW_ADD_NUM(row, "abp_entries", table.abp_entries);
			ROW_ADD_NUM(row, "status", table.status);
		}

		JSON_ADD_ITEM_TO_ARRAY(rows, row);
		row = NULL;
	}
	if(idn_filter != NULL)
		free(idn_filter);
	gravityDB_readTableFinalize(stmt);
	gravityDB_close_RO(gravitydb);

	if(namedb != NULL)
		dbclose(&namedb);

	if(sql_msg == NULL)
	{
		// No error, send domains array
		const char *objname;
		cJSON *json = JSON_NEW_OBJECT();
		if(listtype == GRAVITY_GROUPS)
			objname = "groups";
		else if(listtype == GRAVITY_ADLISTS ||
		        listtype == GRAVITY_ADLISTS_BLOCK ||
		        listtype == GRAVITY_ADLISTS_ALLOW)
			objname = "lists";
		else if(listtype == GRAVITY_CLIENTS)
			objname = "clients";
		else // domainlists
			objname = "domains";
		JSON_ADD_ITEM_TO_OBJECT(json, objname, rows);
		if(more)
			JSON_ADD_NUMBER_TO_OBJECT(json, "next_offset", offset + size);
		else if(paged)
			JSON_ADD_NULL_TO_OBJECT(json, "next_offset");

		// Add processed count (if applicable)
		if(processed != NULL)
			JSON_ADD_ITEM_TO_OBJECT(json, "processed", processed);

		JSON_SEND_OBJECT_CODE(json, code);
	}
	else
	{
		JSON_DELETE(rows);
		JSON_DELETE(processed);
		return send_json_error(api, 400, // 400 Bad Request
		                       "database_error",
		                       "Could not read from gravity database",
		                       sql_msg);
	}

list_read_fail:
	// row is not in rows yet, it is only handed over at the end of the loop
	JSON_DELETE(row);
	JSON_DELETE(rows);
	JSON_DELETE(processed);
	if(idn_filter != NULL)
		free(idn_filter);
	gravityDB_readTableFinalize(stmt);
	gravityDB_close_RO(gravitydb);

	if(namedb != NULL)
		dbclose(&namedb);

	// A non-zero ret means a reply has gone out already
	return ret != 0 ? ret : send_http_internal_error(api);
}

// Bring an exact domain into the form it is stored in: Punycode, lowercase
static int normalize_exact_domain(struct ftl_conn *api, cJSON *item)
{
	char *domain = item->valuestring;
	for(const char *p = domain; *p; p++)
	{
		if((unsigned char)*p <= 0x7f)
			continue;

		const int rc = idn2_to_ascii_lz(item->valuestring, &domain, IDN2_NFC_INPUT | IDN2_NONTRANSITIONAL);
		if(rc != IDN2_OK)
			return send_json_error(api, 400, "bad_request", "Invalid request: Invalid domain name", idn2_strerror(rc));
		if(!(item->type & cJSON_IsReference))
			free(item->valuestring);
		item->valuestring = domain;
		item->type &= ~cJSON_IsReference;
		break;
	}

	// A reference may point into the request buffer, lowercase a copy
	if(item->type & cJSON_IsReference)
	{
		domain = strdup(domain);
		if(domain == NULL)
			return send_http_internal_error(api);
		item->valuestring = domain;
		item->type &= ~cJSON_IsReference;
	}
	for(char *p = domain; *p; p++)
		*p = tolower((unsigned char)*p);
	return 0;
}

// Performs the write and, on success, hands back what the GET-style reply needs
// rather than rendering it: returns 0 with *code, *reply_item and *processed
// filled in, and the caller sends the reply once it has dropped the shared
// memory lock. Rendering in here would open the read-only gravity connection
// under that lock, and that connection waits on a busy database - so a
// gravity.db held by someone else would park the resolver along with it.
// Any other return value is a status this function has already answered with
static int api_list_write(struct ftl_conn *api,
                          const enum gravity_list_type listtype,
                          const char *item, const bool item_in_query,
                          int *code, char **reply_item, cJSON **processed_out)
{
	tablerow row = { 0 };

	// Check if valid JSON payload is available
	const int json_ret = check_json_payload(api);
	if(json_ret != 0)
		return json_ret;

	// Spaces are allowed in groups
	const bool spaces_allowed = listtype == GRAVITY_GROUPS;
	bool allocated_json = false;
	if(api->method == HTTP_POST)
	{
		// Extract domain/name/client/address from payload when using POST, all
		// others specify it as URI-component
		switch(listtype)
		{
			case GRAVITY_DOMAINLIST_ALLOW_EXACT:
			case GRAVITY_DOMAINLIST_ALLOW_REGEX:
			case GRAVITY_DOMAINLIST_DENY_EXACT:
			case GRAVITY_DOMAINLIST_DENY_REGEX:
			{
				cJSON* json_domain = cJSON_GetObjectItemCaseSensitive(api->payload.json, "domain");
				if(cJSON_IsString(json_domain) && strlen(json_domain->valuestring) > 0)
				{
					row.items = cJSON_CreateArray();
					cJSON_AddItemToArray(row.items, cJSON_CreateStringReference(json_domain->valuestring));
					allocated_json = true;
				}
				else if(cJSON_IsArray(json_domain) && cJSON_GetArraySize(json_domain) > 0)
					row.items = json_domain;
				else
				{
					return send_json_error(api, 400,
					                       "bad_request",
					                       "Invalid request: No valid \"domain\" in payload (must be either string or array)",
					                       NULL);
				}
				break;
			}

			case GRAVITY_GROUPS:
			{
				cJSON *json_name = cJSON_GetObjectItemCaseSensitive(api->payload.json, "name");
				if(cJSON_IsString(json_name) && strlen(json_name->valuestring) > 0)
				{
					row.items = cJSON_CreateArray();
					cJSON_AddItemToArray(row.items, cJSON_CreateStringReference(json_name->valuestring));
					allocated_json = true;
				}
				else if(cJSON_IsArray(json_name) && cJSON_GetArraySize(json_name) > 0)
					row.items = json_name;
				else
				{
					return send_json_error(api, 400,
					                       "bad_request",
					                       "Invalid request: No valid \"name\" in payload (must be either string or array)",
					                       NULL);
				}
				break;
			}

			case GRAVITY_CLIENTS:
			{
				cJSON *json_client = cJSON_GetObjectItemCaseSensitive(api->payload.json, "client");
				if(cJSON_IsString(json_client) && strlen(json_client->valuestring) > 0)
				{
					row.items = cJSON_CreateArray();
					cJSON_AddItemToArray(row.items, cJSON_CreateStringReference(json_client->valuestring));
					allocated_json = true;
				}
				else if(cJSON_IsArray(json_client) && cJSON_GetArraySize(json_client) > 0)
					row.items = json_client;
				else
				{
					return send_json_error(api, 400,
					                       "bad_request",
					                       "Invalid request: No valid \"client\" in payload (must be either string or array)",
					                       NULL);
				}
				break;
			}

			case GRAVITY_ADLISTS:
			case GRAVITY_ADLISTS_BLOCK:
			case GRAVITY_ADLISTS_ALLOW:
			{
				cJSON *json_address = cJSON_GetObjectItemCaseSensitive(api->payload.json, "address");
				if(cJSON_IsString(json_address) && strlen(json_address->valuestring) > 0)
				{
					row.items = cJSON_CreateArray();
					cJSON_AddItemToArray(row.items,  cJSON_CreateStringReference(json_address->valuestring));
					allocated_json = true;
				}
				else if(cJSON_IsArray(json_address) && cJSON_GetArraySize(json_address) > 0)
					row.items = json_address;
				else
				{
					return send_json_error(api, 400,
					                       "bad_request",
					                       "Invalid request: No valid \"address\" in payload (must be either string or array)",
					                       NULL);
				}
				break;
			}

			// Aggregate types (and gravity) are not handled by this routine
			case GRAVITY_DOMAINLIST_ALL_ALL:
			case GRAVITY_DOMAINLIST_ALL_EXACT:
			case GRAVITY_DOMAINLIST_ALL_REGEX:
			case GRAVITY_DOMAINLIST_ALLOW_ALL:
			case GRAVITY_DOMAINLIST_DENY_ALL:
			case GRAVITY_GRAVITY:
			case GRAVITY_ANTIGRAVITY:
				return send_json_error(api, 400, // 400 Bad Request
				                       "bad_request",
				                       "Aggregate types (and gravity) are not handled by this routine",
				                       NULL);
		}
	}
	else
	{
		// PUT = Use URI item
		row.items = cJSON_CreateArray();
		cJSON_AddItemToArray(row.items, cJSON_CreateStringReference(item));
		allocated_json = true;
	}

	cJSON *json_comment = cJSON_GetObjectItemCaseSensitive(api->payload.json, "comment");
	row.keep_comment = api->capture != NULL && json_comment == NULL;
	if(cJSON_IsString(json_comment) && strlen(json_comment->valuestring) > 0)
		row.comment = json_comment->valuestring;
	else
		row.comment = NULL; // Default value


	// Check if there is a type field in the payload (only for lists)
	if(listtype == GRAVITY_ADLISTS)
	{
		cJSON *json_type = cJSON_GetObjectItemCaseSensitive(api->payload.json, "type");
		if(cJSON_IsString(json_type) && strlen(json_type->valuestring) > 0)
			row.type_int = strcasecmp(json_type->valuestring, "allow") == 0 ? ADLIST_ALLOW : ADLIST_BLOCK;
		else
		{
			return send_json_error(api, 400,
			                       "bad_request",
			                       "Invalid request: No valid item \"type\" in payload",
			                       NULL);
		}
	}
	else if(listtype == GRAVITY_ADLISTS_BLOCK)
		row.type_int = ADLIST_BLOCK;
	else if(listtype == GRAVITY_ADLISTS_ALLOW)
		row.type_int = ADLIST_ALLOW;
	else
	{
		cJSON *json_type = cJSON_GetObjectItemCaseSensitive(api->payload.json, "type");
		if(cJSON_IsString(json_type) && strlen(json_type->valuestring) > 0)
			row.type = json_type->valuestring;
		else
			row.type = NULL; // Default value
	}

	cJSON *json_kind = cJSON_GetObjectItemCaseSensitive(api->payload.json, "kind");
	if(cJSON_IsString(json_kind) && strlen(json_kind->valuestring) > 0)
		row.kind = json_kind->valuestring;
	else
		row.kind = NULL; // Default value

	cJSON *json_enabled = cJSON_GetObjectItemCaseSensitive(api->payload.json, "enabled");
	if (cJSON_IsBool(json_enabled))
		row.enabled = cJSON_IsTrue(json_enabled);
	else
		row.enabled = true; // Default value

	cJSON *json_name = cJSON_GetObjectItemCaseSensitive(api->payload.json, "name");
	if(cJSON_IsString(json_name) && strlen(json_name->valuestring) > 0)
		row.name = json_name->valuestring;
	else
		row.name = NULL; // Default value

	bool okay = true;
	char *regex_msg = NULL;

	// Pre-pass: every array element must be a string. This covers ALL list
	// types (including GRAVITY_GROUPS, where the type-specific validation
	// below is skipped) so a non-string element can never reach the SQL bind
	// or error logging with a NULL valuestring.
	{
		cJSON *it = NULL;
		cJSON_ArrayForEach(it, row.items)
		{
			if(!cJSON_IsString(it))
			{
				if(allocated_json)
					cJSON_Delete(row.items);
				return send_json_error(api, 400, // 400 Bad Request
				                       "bad_request",
				                       "all array items must be strings",
				                       NULL);
			}
		}
	}

	// A group rename echoes the new name in the Location response header,
	// so it is held to the same newline rule as the items below
	if(row.name != NULL && strpbrk(row.name, "\r\n") != NULL)
	{
		if(allocated_json)
			cJSON_Delete(row.items);
		return send_json_error(api, 400, // 400 Bad Request
		                       "bad_request",
		                       "Newlines and carriage returns are not allowed in any input",
		                       row.name);
	}

	// "groups" replaces every group link of the items written, so anything
	// but an array of group IDs would only delete the existing links
	cJSON *json_groups = NULL;
	if(listtype != GRAVITY_GROUPS)
	{
		json_groups = cJSON_GetObjectItemCaseSensitive(api->payload.json, "groups");
		bool groups_okay = json_groups == NULL || cJSON_IsArray(json_groups);
		cJSON *gid = NULL;
		if(groups_okay)
		{
			cJSON_ArrayForEach(gid, json_groups)
			{
				if(!cJSON_IsNumber(gid))
				{
					groups_okay = false;
					break;
				}
			}
		}
		if(!groups_okay)
		{
			if(allocated_json)
				cJSON_Delete(row.items);
			return send_json_error(api, 400, // 400 Bad Request
			                       "bad_request",
			                       "Invalid request: \"groups\" must be an array of group IDs",
			                       NULL);
		}
	}

	if(listtype == GRAVITY_DOMAINLIST_ALLOW_REGEX || listtype == GRAVITY_DOMAINLIST_DENY_REGEX)
	{
		// Test validity of this regex
		cJSON *it = NULL;
		cJSON_ArrayForEach(it, row.items)
		{
			// If any element isn't a string, break early
			if(!cJSON_IsString(it))
			{
				okay = false;
				break;
			}

			// Newlines and carriage returns are never allowed (prevents
			// HTTP header injection when the item is echoed back in the
			// Location response header). Regex items reach that header too,
			// so this must be checked here as well as in the branch below.
			if(strpbrk(it->valuestring, "\r\n") != NULL)
			{
				if(allocated_json)
					cJSON_Delete(row.items);
				return send_json_error(api, 400, // 400 Bad Request
				                       "bad_request",
				                       "Newlines and carriage returns are not allowed in any input",
				                       it->valuestring);
			}

			// Check every array element for its validity, each one
			// starting from a clean regex data structure
			regexData regex = { 0 };
			okay = compile_regex(it->valuestring, &regex, &regex_msg);

			// Release everything compile_regex() allocated
			if(regex.available)
				regfree(&regex.regex);
			if(regex.string != NULL)
				free(regex.string);
			if(regex.ext.cname_target != NULL)
				free(regex.ext.cname_target);

			// Fail fast if any regex in the passed array is invalid
			if(!okay)
				break;
		}
	}
	else
	{
		cJSON *it = NULL;
		cJSON_ArrayForEach(it, row.items)
		{
			// If any element isn't a string, break early
			if(!cJSON_IsString(it))
			{
				okay = false;
				break;
			}

			// Check validity: Spaces are not allowed in any domain/URL (but allowed in group names)
			if(!spaces_allowed)
			{
				if(strchr(it->valuestring, ' ') != NULL ||
					strchr(it->valuestring, '\t') != NULL)
				{
					if(allocated_json)
						cJSON_Delete(row.items);
					return send_json_error(api, 400, // 400 Bad Request
					                       "bad_request",
					                       "Spaces and tabs are not allowed in domains and URLs",
					                       it->valuestring);
				}
			}

			// Check validity: newlines and carriage returns are never allowed (prevents HTTP header injection)
			if(strpbrk(it->valuestring, "\r\n") != NULL)
			{
				if(allocated_json)
					cJSON_Delete(row.items);
				return send_json_error(api, 400, // 400 Bad Request
				                       "bad_request",
				                       "Newlines and carriage returns are not allowed in any input",
				                       it->valuestring);
			}

			if(listtype == GRAVITY_DOMAINLIST_ALLOW_EXACT ||
			   listtype == GRAVITY_DOMAINLIST_DENY_EXACT)
			{
				const int status = normalize_exact_domain(api, it);
				if(status != 0)
				{
					if(allocated_json)
						cJSON_Delete(row.items);
					return status;
				}

				// Validate domain
				// An internationalized name has to be added in its
				// punycode form: the query name is matched byte-wise
				// and always arrives as an A-label
				if(!valid_domain(it->valuestring, strlen(it->valuestring), false))
				{
					if(allocated_json)
						cJSON_Delete(row.items);
					return send_json_error(api, 400, // 400 Bad Request
							"bad_request",
							"Invalid domain",
							it->valuestring);
				}
			}
		}
	}

	// Fail fast if any regex in the passed array is invalid
	if(!okay)
	{
		// Send error reply
		if(allocated_json)
			cJSON_Delete(row.items);
		return send_json_error_free(api, 400, // 400 Bad Request
		                            "regex_error",
		                            "Regex validation failed",
		                            regex_msg, true, true);
	}

	// Try to add item(s) to table
	const char *sql_msg = NULL;
	cJSON *elem = NULL;
	cJSON *processed = JSON_NEW_OBJECT();
	cJSON *errors = JSON_NEW_ARRAY();
	cJSON *success = JSON_NEW_ARRAY();
	cJSON_AddItemToObject(processed, "errors", errors);
	cJSON_AddItemToObject(processed, "success", success);

	// The caller holds the cluster's sync lock, see api_list(): these are the
	// seven tables that travel between nodes, and an import that lands
	// mid-batch would replace the rows already written

	// One connection for the whole batch. Adding N items used to open and
	// close a gravity connection twice per item, once for the item and once
	// for its groups
	sqlite3 *db = gravityDB_write_open(&sql_msg);
	if(db == NULL)
	{
		const int ret = send_json_error(api, 500, // 500 Internal Server Error
		                                "database_error",
		                                "Could not open gravity database for writing",
		                                sql_msg);
		cJSON_Delete(processed);
		if(allocated_json)
			cJSON_Delete(row.items);
		return ret;
	}

	// And one transaction for the whole batch, so it costs a single commit
	// rather than one per item. Without it, every item would wait for other
	// writers with SHM locked, so a busy database fails the request here
	//
	// IMMEDIATE, not the default DEFERRED: a deferred transaction takes only
	// SHARED and has to promote to RESERVED on the first INSERT, and SQLite
	// skips the busy handler on that promotion because waiting there could
	// deadlock. The batch would fail instantly with "database is locked"
	// during a gravity run, where every item used to get the full
	// DATABASE_BUSY_TIMEOUT to itself
	if(!gravityDB_write_begin(db))
	{
		log_warn("Could not start transaction for gravity batch add: %s",
		         sqlite3_errmsg(db));
		const int ret = send_json_error(api, 400, // 400 Bad Request
		                                "database_error",
		                                "Could not add to gravity database",
		                                sqlite3_errmsg(db));
		gravityDB_write_close(db);
		cJSON_Delete(processed);
		if(allocated_json)
			cJSON_Delete(row.items);
		return ret;
	}

	cJSON_ArrayForEach(elem, row.items)
	{
		row.item = elem->valuestring;

		// Each item gets its own savepoint inside the batch transaction so
		// that an item reported as failed leaves nothing behind, not even
		// the row written before its group links failed
		const bool item_savepoint = sqlite3_get_autocommit(db) == 0 &&
		                            sqlite3_exec(db, "SAVEPOINT item;", NULL, NULL, NULL) == SQLITE_OK;

		if((okay = gravityDB_addToTable(db, listtype, &row, &sql_msg, api->method)))
		{
			if(listtype != GRAVITY_GROUPS)
			{
				if(json_groups != NULL)
					okay = gravityDB_edit_groups(db, listtype, json_groups, &row, &sql_msg);
				else
					// The groups array is optional, we still succeed if it
					// is omitted (groups stay as they are)
					okay = true;
			}
			else
			{
				// Groups cannot be assigned to groups
				okay = true;
			}
		}

		// The savepoint is gone if SQLite has ended the transaction by
		// itself, the commit below reports that case
		if(item_savepoint && sqlite3_get_autocommit(db) == 0)
		{
			if(!okay)
				sqlite3_exec(db, "ROLLBACK TO item;", NULL, NULL, NULL);
			sqlite3_exec(db, "RELEASE item;", NULL, NULL, NULL);
		}

		cJSON *details = JSON_NEW_OBJECT();
		if(details == NULL ||
		   !add_string_to_object(details, "item", row.item, false) ||
		   (!okay && !add_string_to_object(details, "error", sql_msg, false)))
		{
			// Leaving through the JSON macros here would return
			// from inside the transaction and strand the write
			// connection, locking gravity.db for good
			cJSON_Delete(details);
			goto batch_abort;
		}
		cJSON_AddItemToArray(okay ? success : errors, details);
	}

	// Commit the batch. Nothing above reached the disk before this, so a
	// failure here has to be reported rather than logged - every item this
	// response is about to call a success would be lost
	//
	// SQLite rolls a transaction back by itself on some errors, a
	// full disk among them, and returns the connection to
	// autocommit. Items after that point were then written on their
	// own while the ones before it were undone, so neither the
	// per-item results above nor a plain commit failure describe
	// what is in the database
	// SQLite has ended the transaction itself if the connection is
	// back in autocommit, which means part of the batch is on disk
	const bool partially_applied = sqlite3_get_autocommit(db) != 0;
	const char *commit_msg = partially_applied
	                       ? "Gravity database batch was only partially applied"
	                       : NULL;

	char commit_err[256] = { 0 };
	if(commit_msg == NULL &&
	   sqlite3_exec(db, "COMMIT;", NULL, NULL, NULL) != SQLITE_OK)
	{
		// The message belongs to the connection, take a copy
		// of it before the handle goes away
		strncpy(commit_err, sqlite3_errmsg(db), sizeof(commit_err) - 1);
		commit_msg = "Could not commit to gravity database";
	}

	if(commit_msg != NULL)
	{
		gravityDB_write_close(db);

		// A partially applied batch left rows behind that the
		// resolver has to pick up, a failed commit left none
		if(partially_applied)
			set_event(RELOAD_GRAVITY);

		const int ret = send_json_error(api, 500, // 500 Internal Server Error
		                                "database_error",
		                                commit_msg,
		                                commit_err[0] != '\0' ? commit_err : NULL);
		cJSON_Delete(processed);
		if(allocated_json)
			cJSON_Delete(row.items);
		return ret;
	}
	gravityDB_write_close(db);

	// If all items failed, return a database error instead of
	// a success response with an empty result set
	if(cJSON_GetArraySize(success) == 0 && cJSON_GetArraySize(errors) > 0)
	{
		const int ret = send_json_error(api, 400, // 400 Bad Request
		                       "database_error",
		                       "Could not add to gravity database",
		                       sql_msg);
		cJSON_Delete(processed);
		if(allocated_json)
			cJSON_Delete(row.items);
		return ret;
	}

	// Inform the resolver that it needs to reload gravity
	set_event(RELOAD_GRAVITY);

	int response_code = 201; // 201 - Created
	if(api->method == HTTP_PUT)
		response_code = 200; // 200 - OK

	// A group PUT carrying a name has renamed the group to it, so the
	// Location header and the reply have to use that name
	const char *reply_name = row.item;
	if(api->method == HTTP_PUT && listtype == GRAVITY_GROUPS && row.name != NULL)
		reply_name = row.name;

	// Add "Location" header to response. Point at ?item= when the item came
	// from there or is no plain path segment: clients drop a "." or ".."
	// segment, and anything mg_url_encode() changes needs percent-encoding
	char encoded[sizeof(pi_hole_extra_headers)];
	const bool complete = mg_url_encode(reply_name, encoded, sizeof(encoded)) >= 0;
	const bool use_query = item_in_query || strcmp(encoded, reply_name) != 0 ||
	                       strcmp(reply_name, ".") == 0 || strcmp(reply_name, "..") == 0;
	int loclen;
	if(use_query)
	{
		loclen = snprintf(pi_hole_extra_headers, sizeof(pi_hole_extra_headers), "Location: %s?item=%s", api->action_path, encoded);
		if(!complete)
			loclen = sizeof(pi_hole_extra_headers);
	}
	else
		loclen = snprintf(pi_hole_extra_headers, sizeof(pi_hole_extra_headers), "Location: %s/%s", api->action_path, reply_name);
	if(loclen >= (int)sizeof(pi_hole_extra_headers))
	{
		// This may happen for *extremely* long URLs but is not issue in
		// itself. Merely add a warning to the log file
		log_web(LOG_WARNING, "Could not add Location header to response: URL too long");

		// Truncate location by replacing the last characters with "...\0"
		pi_hole_extra_headers[sizeof(pi_hole_extra_headers)-4] = '.';
		pi_hole_extra_headers[sizeof(pi_hole_extra_headers)-3] = '.';
		pi_hole_extra_headers[sizeof(pi_hole_extra_headers)-2] = '.';
		pi_hole_extra_headers[sizeof(pi_hole_extra_headers)-1] = '\0';
	}

	// Hand the reply over to the caller, which renders it outside the lock.
	// reply_name points into row.items (released just below) or the payload
	*code = response_code;
	*reply_item = strdup(reply_name);
	*processed_out = processed;

	// Free allocated memory
	if(allocated_json)
		cJSON_Delete(row.items);

	if(*reply_item == NULL)
	{
		cJSON_Delete(processed);
		*processed_out = NULL;
		return send_json_error(api, 500, // 500 Internal Server Error
		                       "internal_error",
		                       "Memory allocation failed",
		                       NULL);
	}

	return 0;

batch_abort:
	// The response cannot be assembled any more. Undo what this transaction
	// holds if it is still ours to undo - if SQLite has already ended it,
	// part of the batch is on disk and the resolver has to hear about it
	{
		const bool committed = sqlite3_get_autocommit(db) != 0;
		if(!committed)
			sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);

		gravityDB_write_close(db);

		if(committed)
			set_event(RELOAD_GRAVITY);
	}

	cJSON_Delete(processed);
	if(allocated_json)
		cJSON_Delete(row.items);

	return send_http_internal_error(api);
}

static int api_list_remove(struct ftl_conn *api,
                           const enum gravity_list_type listtype,
                           const char *item)
{
	const char *sql_msg = NULL;
	cJSON *array = api->payload.json;
	bool allocated_json = false;

	// If this is not a :batchDelete call, then the item is specified in the
	// URI, not in the payload. Create a JSON array with the item and use
	// that instead
	const bool isBatchDelete = api->opts.flags & API_BATCHDELETE;

	// If this is a domain callback, we need to translate type/kind into an
	// integer for use in the database
	if(listtype == GRAVITY_DOMAINLIST_ALLOW_EXACT ||
	   listtype == GRAVITY_DOMAINLIST_DENY_EXACT ||
	   listtype == GRAVITY_DOMAINLIST_ALLOW_REGEX ||
	   listtype == GRAVITY_DOMAINLIST_DENY_REGEX ||
	   listtype == GRAVITY_ADLISTS_BLOCK ||
	   listtype == GRAVITY_ADLISTS_ALLOW)
	{
		int type = -1;
		switch (listtype)
		{
			case GRAVITY_DOMAINLIST_ALLOW_EXACT:
				type = 0;
				break;
			case GRAVITY_DOMAINLIST_DENY_EXACT:
				type = 1;
				break;
			case GRAVITY_DOMAINLIST_ALLOW_REGEX:
				type = 2;
				break;
			case GRAVITY_DOMAINLIST_DENY_REGEX:
				type = 3;
				break;
			case GRAVITY_ADLISTS_BLOCK:
				type = ADLIST_BLOCK;
				break;
			case GRAVITY_ADLISTS_ALLOW:
				type = ADLIST_ALLOW;
				break;
			// Not handled herein
			case GRAVITY_GROUPS:
			case GRAVITY_ADLISTS:
			case GRAVITY_CLIENTS:
			case GRAVITY_GRAVITY:
			case GRAVITY_ANTIGRAVITY:
			case GRAVITY_DOMAINLIST_ALLOW_ALL:
			case GRAVITY_DOMAINLIST_DENY_ALL:
			case GRAVITY_DOMAINLIST_ALL_EXACT:
			case GRAVITY_DOMAINLIST_ALL_REGEX:
			case GRAVITY_DOMAINLIST_ALL_ALL:
			default:
				break;
		}

		// Create new JSON array with the item and type:
		// array = [{"item": "example.com", "type": 0}]
		cJSON *key = cJSON_CreateStringReference(item);
		if(key == NULL)
			return send_http_internal_error(api);
		if(api->capture && (listtype == GRAVITY_DOMAINLIST_ALLOW_EXACT ||
		                    listtype == GRAVITY_DOMAINLIST_DENY_EXACT))
		{
			const int status = normalize_exact_domain(api, key);
			if(status != 0)
			{
				cJSON_Delete(key);
				return status;
			}
		}
		array = cJSON_CreateArray();
		cJSON *obj = cJSON_CreateObject();
		cJSON_AddItemToObject(obj, "item", key);
		cJSON_AddItemToObject(obj, "type", cJSON_CreateNumber(type));
		cJSON_AddItemToArray(array, obj);
		allocated_json = true;
	}
	else if(isBatchDelete && listtype == GRAVITY_DOMAINLIST_ALL_ALL)
	{
		// Loop over all items and parse type/kind for each item
		cJSON *it = NULL;
		cJSON_ArrayForEach(it, array)
		{
			if(!cJSON_IsObject(it))
			{
				return send_json_error(api, 400,
				                       "bad_request",
				                       "Invalid request: Batch delete requires an array of objects",
				                       NULL);
			}

			// Check if item is a string
			cJSON *json_item = cJSON_GetObjectItemCaseSensitive(it, "item");
			if(!cJSON_IsString(json_item))
			{
				return send_json_error(api, 400,
				                       "bad_request",
				                       "Invalid request: Batch delete requires an array of objects with \"item\" as string",
				                       NULL);
			}

			// Check if type and kind are both present and strings
			cJSON *json_type = cJSON_GetObjectItemCaseSensitive(it, "type");
			cJSON *json_kind = cJSON_GetObjectItemCaseSensitive(it, "kind");
			if(!cJSON_IsString(json_type) || !cJSON_IsString(json_kind))
			{
				return send_json_error(api, 400,
				                       "bad_request",
				                       "Invalid request: Batch delete requires an array of objects with \"type\" and \"kind\" as string",
				                       NULL);
			}

			// Parse type and kind
			// 0 = allow exact
			// 1 = deny exact
			// 2 = allow regex
			// 3 = deny regex
			int type = -1;
			if(strcasecmp(json_type->valuestring, "allow") == 0)
			{
				if(strcasecmp(json_kind->valuestring, "exact") == 0)
					type = 0;
				else if(strcasecmp(json_kind->valuestring, "regex") == 0)
					type = 2;
			}
			else if(strcasecmp(json_type->valuestring, "deny") == 0)
			{
				if(strcasecmp(json_kind->valuestring, "exact") == 0)
					type = 1;
				else if(strcasecmp(json_kind->valuestring, "regex") == 0)
					type = 3;
			}

			// Check if type/kind combination is valid
			if(type == -1)
			{
				return send_json_error(api, 400,
				                       "bad_request",
				                       "Invalid request: Batch delete requires an valid combination of \"type\" and \"kind\" for each object",
				                       NULL);
			}

			// Replace type/kind with integer type
			// array = [{"item": "example.com", "type": 0}]
			cJSON_DeleteItemFromObject(it, "type");
			cJSON_DeleteItemFromObject(it, "kind");
			cJSON_AddNumberToObject(it, "type", type);
		}
	}
	else if(!isBatchDelete)
	{
		// Create array with object (used for clients, groups, lists)
		// array = [{"item": <item>}]
		array = cJSON_CreateArray();
		cJSON *obj = cJSON_CreateObject();
		cJSON_AddItemToObject(obj, "item", cJSON_CreateStringReference(item));
		cJSON_AddItemToArray(array, obj);
		allocated_json = true;
	}

	// Verify that the payload is an array of objects each containing an
	// item
	if(isBatchDelete)
	{
		cJSON *it = NULL;
		cJSON_ArrayForEach(it, array)
		{
			if(!cJSON_IsObject(it))
			{
				return send_json_error(api, 400,
				                       "bad_request",
				                       "Invalid request: Batch delete requires an array of objects",
				                       NULL);
			}

			// Check if item is a string
			cJSON *json_item = cJSON_GetObjectItemCaseSensitive(it, "item");
			if(!cJSON_IsString(json_item))
			{
				return send_json_error(api, 400,
				                       "bad_request",
				                       "Invalid request: Batch delete requires an array of objects with \"item\" as string",
				                       NULL);
			}
		}
	}

	// From here on, we can assume the JSON payload is valid. The caller holds
	// the lock the cluster's import takes, as for the additions
	unsigned int deleted = 0u;
	const bool removed = gravityDB_delFromTable(listtype, array, &deleted, &sql_msg);
	if(removed)
	{
		// Inform the resolver that it needs to reload gravity
		set_event(RELOAD_GRAVITY);

		// Free memory allocated above
		if(allocated_json)
			cJSON_Delete(array);

		// Send empty reply with codes:
		// - 204 No Content (if any items were deleted)
		// - 404 Not Found (if no items were deleted)
		cJSON *json = JSON_NEW_OBJECT();
		JSON_SEND_OBJECT_CODE(json, deleted > 0u ? 204 : 404);
	}
	else
	{
		// Free memory allocated above
		if(allocated_json)
			cJSON_Delete(array);

		// Send error reply
		return send_json_error(api, 400,
		                       "database_error",
		                       "Could not remove entries from table",
		                       sql_msg);
	}
}

int api_list(struct ftl_conn *api)
{
	enum gravity_list_type listtype;
	bool can_modify = false;
	bool batchDelete = false;
	bool listtype_optional = true;
	if((api->item = startsWith("/api/groups", api)) != NULL)
	{
		listtype = GRAVITY_GROUPS;
		can_modify = true;
	}
	else if((api->item = startsWith("/api/groups:batchDelete", api)) != NULL)
	{
		listtype = GRAVITY_GROUPS;
		can_modify = true;
		batchDelete = true;
	}
	else if((api->item = startsWith("/api/lists", api)) != NULL)
	{
		listtype = GRAVITY_ADLISTS;
		listtype_optional = api->method == HTTP_GET;
		can_modify = true;
	}
	else if((api->item = startsWith("/api/lists:batchDelete", api)) != NULL)
	{
		listtype = GRAVITY_ADLISTS;
		can_modify = true;
		batchDelete = true;
	}
	else if((api->item = startsWith("/api/clients", api)) != NULL)
	{
		listtype = GRAVITY_CLIENTS;
		can_modify = true;
	}
	else if((api->item = startsWith("/api/clients:batchDelete", api)) != NULL)
	{
		listtype = GRAVITY_CLIENTS;
		can_modify = true;
		batchDelete = true;
	}
	else if((api->item = startsWith("/api/domains/allow/exact", api)) != NULL)
	{
		listtype = GRAVITY_DOMAINLIST_ALLOW_EXACT;
		can_modify = true;
	}
	else if((api->item = startsWith("/api/domains/allow/regex", api)) != NULL)
	{
		listtype = GRAVITY_DOMAINLIST_ALLOW_REGEX;
		can_modify = true;
	}
	else if((api->item = startsWith("/api/domains/allow", api)) != NULL)
	{
		listtype = GRAVITY_DOMAINLIST_ALLOW_ALL;
	}
	else if((api->item = startsWith("/api/domains/deny/exact", api)) != NULL)
	{
		listtype = GRAVITY_DOMAINLIST_DENY_EXACT;
		can_modify = true;
	}
	else if((api->item = startsWith("/api/domains/deny/regex", api)) != NULL)
	{
		listtype = GRAVITY_DOMAINLIST_DENY_REGEX;
		can_modify = true;
	}
	else if((api->item = startsWith("/api/domains/deny", api)) != NULL)
	{
		listtype = GRAVITY_DOMAINLIST_DENY_ALL;
	}
	else if((api->item = startsWith("/api/domains/exact", api)) != NULL)
	{
		listtype = GRAVITY_DOMAINLIST_ALL_EXACT;
	}
	else if((api->item = startsWith("/api/domains/regex", api)) != NULL)
	{
		listtype = GRAVITY_DOMAINLIST_ALL_REGEX;
	}
	else if((api->item = startsWith("/api/domains", api)) != NULL)
	{
		listtype = GRAVITY_DOMAINLIST_ALL_ALL;
	}
	else if((api->item = startsWith("/api/domains:batchDelete", api)) != NULL)
	{
		listtype = GRAVITY_DOMAINLIST_ALL_ALL;
		can_modify = true;
		batchDelete = true;
	}
	else
	{
			return send_json_error(api, 400,
			                       "bad_request",
			                       "Invalid request: Specified endpoint not available",
			                       api->request->local_uri_raw);
	}

	// If this is a request for a list, we check if there is a request
	// parameter narrowing down which kind of list. If so, we modify the
	// list type accordingly
	if(listtype == GRAVITY_ADLISTS)
	{
		// Check if there is a type parameter
		char typestr[16] = { 0 };
		if(api->request->query_string != NULL &&
		   get_string_var(api->request->query_string, "type", typestr, sizeof(typestr)) > 0)
		{
			if(strcasecmp(typestr, "allow") == 0)
				listtype = GRAVITY_ADLISTS_ALLOW;
			else if(strcasecmp(typestr, "block") == 0)
				listtype = GRAVITY_ADLISTS_BLOCK;
			else
			{
				// Invalid type parameter
				return send_json_error_free(api, 400,
				                            "bad_request",
				                            "Invalid request: Invalid type parameter (should be either \"allow\" or \"block\")",
				                            mask_sid(api->request->query_string), true, true);
			}
		}
		else if(!listtype_optional)
		{
			// If this is not a GET request, we require the type parameter
			return send_json_error_free(api, 400,
			                            "bad_request",
			                            "Invalid request: Specify type parameter (should be either \"allow\" or \"block\")",
			                            mask_sid(api->request->query_string), true, true);
		}
	}

	// Browsers collapse a URL path segment equal to "." or ".." - and their
	// percent-encoded forms %2e / %2e%2e - while resolving the URL (WHATWG URL
	// standard, "single-/double-dot path segment"). Such an item can never
	// reach us as a path component, which breaks editing or deleting a list
	// entry that is literally "." or "..". The web therefore identifies the
	// item to edit/delete with an "?item=..." query parameter, which is not
	// subject to path normalization. Honor it whenever the URI path carries no
	// item. POST intentionally specifies the item in the payload and is left
	// untouched.
	// Resolve the effective item locally without mutating the shared api
	// struct. startsWith() points api->item into the request's URI memory; we
	// keep that as the default and only shadow it with the query value, so no
	// local/heap pointer is ever stored back into the longer-lived api struct.
	const char *item = api->item;
	char *item_from_query = NULL;
	if(api->method != HTTP_POST && item != NULL &&
	   api->request->query_string != NULL)
	{
		// The URL-decoded value is never longer than the raw query string, so
		// a buffer of that length is always sufficient - no truncation, even
		// for long regular expressions or adlist URLs.
		const size_t buflen = strlen(api->request->query_string) + 1u;
		item_from_query = calloc(buflen, sizeof(char));
		if(item_from_query == NULL)
			return send_json_error(api, 500,
			                       "internal_error",
			                       "Failed to allocate memory for query parameter",
			                       NULL);

		if(get_string_var(api->request->query_string, "item", item_from_query, buflen) > 0)
		{
			if(item[0] == '\0')
				item = item_from_query;
			else if(strcmp(item, item_from_query) != 0)
			{
				// The path identifies the resource, so a query value
				// must never silently overrule it - that would make us
				// act on something else than what any proxy or access
				// log in front of us has seen. Both may be given at
				// once only if they agree.
				free(item_from_query);
				return send_json_error(api, 400,
				                       "bad_request",
				                       "Invalid request: The item in the URI path and the \"item\" query parameter disagree",
				                       api->request->local_uri_raw);
			}
		}
	}

	int ret = 0;
	if(api->method == HTTP_GET)
	{
		// Read list item identified by URI (or read them all)
		// No lock: api_list_read() reads through a connection of its own
		ret = api_list_read(api, 200, listtype, item, NULL);
	}
	else if(can_modify && api->method == HTTP_PUT)
	{
		// Add/update item identified by URI
		if(item != NULL && strlen(item) == 0)
		{
			ret = send_json_error(api, 400,
			                      "uri_error",
			                      "Invalid request: Specify item in URI",
			                      NULL);
		}
		else
		{
			// The write needs the lock, the reply that follows it does
			// not - and must not have it, since rendering opens the
			// read-only gravity connection, which waits on a busy
			// database and would hold the resolver up with it
			int code = 0;
			char *reply_item = NULL;
			cJSON *processed = NULL;

			// Sync lock first, then shm, as every other writer does
			cluster_sync_lock();
			lock_shm();
			ret = api_list_write(api, listtype, item, item_from_query != NULL && item == item_from_query, &code, &reply_item, &processed);
			unlock_shm();
			cluster_note_list_write();
			cluster_sync_unlock();

			if(ret == 0)
			{
				ret = api_list_read(api, code, listtype, reply_item, processed);
				free(reply_item);
			}
		}
	}
	else if(can_modify && api->method == HTTP_POST && !batchDelete)
	{
		// Add item to list identified by payload
		if(item != NULL && strlen(item) != 0)
		{
			ret = send_json_error(api, 400,
			                      "uri_error",
			                      "Invalid request: Specify item in payload, not as URI parameter",
			                      item);
		}
		else
		{
			// The write needs the lock, the reply that follows it does
			// not - and must not have it, since rendering opens the
			// read-only gravity connection, which waits on a busy
			// database and would hold the resolver up with it
			int code = 0;
			char *reply_item = NULL;
			cJSON *processed = NULL;

			// Sync lock first, then shm, as every other writer does
			cluster_sync_lock();
			lock_shm();
			ret = api_list_write(api, listtype, item, false, &code, &reply_item, &processed);
			unlock_shm();
			cluster_note_list_write();
			cluster_sync_unlock();

			if(ret == 0)
			{
				ret = api_list_read(api, code, listtype, reply_item, processed);
				free(reply_item);
			}
		}
	}
	else if(can_modify && api->method == HTTP_DELETE && item != NULL && strlen(item) == 0)
	{
		// Delete without an item in the URI or in ?item=
		ret = send_json_error(api, 400,
		                      "uri_error",
		                      "Invalid request: Specify item in URI",
		                      NULL);
	}
	else if(can_modify && (api->method == HTTP_DELETE || (api->method == HTTP_POST && batchDelete)))
	{
		// Delete item from list, under the lock: it writes
		cluster_sync_lock();
		lock_shm();
		ret = api_list_remove(api, listtype, item);
		unlock_shm();
		cluster_note_list_write();
		cluster_sync_unlock();
	}
	else if(!can_modify)
	{
		// This list type cannot be modified (e.g., ALL_ALL)
		ret = send_json_error(api, 400,
		                      "uri_error",
		                      "Invalid request: Specify list to modify more precisely",
		                      api->request->local_uri_raw);
	}
	// else: ret stays 0, which results in error 404

	if(item_from_query != NULL)
		free(item_from_query);

	return ret;
}
