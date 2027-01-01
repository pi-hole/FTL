/* Pi-hole: A black hole for Internet advertisements
*  (c) 2021 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  API Implementation
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */

#include "FTL.h"
#include "webserver/http-common.h"
#include "webserver/json_macros.h"
#include "api/api.h"
#include "datastructure.h"
// config struct
#include "config/config.h"
// get_import_window(), get_db_info()
#include "database/query-table.h"
// dbopen(false, ), dbclose()
#include "database/common.h"
// ALIASCLIENT_PREFIX
#include "database/aliasclients.h"
#include "api/queries.h"
// db_import_done
#include "gc.h"
// PRIu64
#include <inttypes.h>
// lock_shm(), unlock_shm()
#include "shmem.h"
// filter_regex_unsupported()
#include "config/validator.h"


int api_queries_suggestions(struct ftl_conn *api)
{
	// Does the user request a custom number of records to be included?
	int count = 30;
	get_int_var(api->request->query_string, "count", &count);

	// Get domains
	cJSON *domain = get_top_domains(api, count, false, true);
	cJSON *blocked = get_top_domains(api, count, true, true);
	// Add domains from both arrays, avoiding duplicates
	cJSON *entry = NULL;
	cJSON_ArrayForEach(entry, blocked)
	{
		// Check if the domain is already in the list
		bool found = false;
		cJSON *entry2 = NULL;
		cJSON_ArrayForEach(entry2, domain)
		{
			if(strcmp(cJSON_GetStringValue(entry), cJSON_GetStringValue(entry2)) == 0)
			{
				found = true;
				break;
			}
		}
		if(!found)
			JSON_ADD_ITEM_TO_ARRAY(domain, cJSON_Duplicate(entry, true));
	}
	// Free the blocked list
	cJSON_Delete(blocked);

	// Get clients, both by IP and names
	cJSON *client_ip = get_top_clients(api, count, false, true, false, false);
	cJSON *client_name = get_top_clients(api, count, false, true, true, false);

	// Delete duplicate entries from client_name
	cJSON_unique_array(client_name);

	// Get upstreams
	cJSON *upstream = get_top_upstreams(api, true);
	// Get types
	cJSON *type = JSON_NEW_ARRAY();
	queriesData query = { 0 };
	for(enum query_type t = TYPE_A; t < TYPE_MAX; t++)
	{
		query.type = t;
		const char *string = get_query_type_str(t, &query, NULL);
		JSON_REF_STR_IN_ARRAY(type, string);
	}

	// Get status
	cJSON *status = JSON_NEW_ARRAY();
	for(enum query_status s = QUERY_UNKNOWN; s <QUERY_STATUS_MAX; s++)
	{
		query.status = s;
		const char *string = get_query_status_str(query.status);
		JSON_REF_STR_IN_ARRAY(status, string);
	}

	// Get reply types
	cJSON *reply = JSON_NEW_ARRAY();
	for(enum reply_type r = REPLY_UNKNOWN; r <QUERY_REPLY_MAX; r++)
	{
		query.reply = r;
		const char *string = get_query_reply_str(query.reply);
		JSON_REF_STR_IN_ARRAY(reply, string);
	}

	// Get dnssec status
	cJSON *dnssec = JSON_NEW_ARRAY();
	for(enum dnssec_status d = DNSSEC_UNKNOWN; d < DNSSEC_MAX; d++)
	{
		query.dnssec = d;
		const char *string = get_query_dnssec_str(query.dnssec);
		JSON_REF_STR_IN_ARRAY(dnssec, string);
	}

	// Add special "permitted" upstream which is the sum of forwarded and
	// cached queries
	JSON_REF_STR_IN_ARRAY(upstream, "permitted");

	cJSON *suggestions = JSON_NEW_OBJECT();
	JSON_ADD_ITEM_TO_OBJECT(suggestions, "domain", domain);
	JSON_ADD_ITEM_TO_OBJECT(suggestions, "client_ip", client_ip);
	JSON_ADD_ITEM_TO_OBJECT(suggestions, "client_name", client_name);
	JSON_ADD_ITEM_TO_OBJECT(suggestions, "upstream", upstream);
	JSON_ADD_ITEM_TO_OBJECT(suggestions, "type", type);
	JSON_ADD_ITEM_TO_OBJECT(suggestions, "status", status);
	JSON_ADD_ITEM_TO_OBJECT(suggestions, "reply", reply);
	JSON_ADD_ITEM_TO_OBJECT(suggestions, "dnssec", dnssec);
	cJSON *json = JSON_NEW_OBJECT();
	JSON_ADD_ITEM_TO_OBJECT(json, "suggestions", suggestions);

	JSON_SEND_OBJECT(json);
}

#define QUERYSTR "SELECT q.id,timestamp,q.type,status,d.domain,f.forward,additional_info,reply_type,reply_time,dnssec,c.ip,c.name,a.content,list_id,ede"
// JOIN: Only return rows where there is a match in BOTH tables
// LEFT JOIN: Return all rows from the left table, and the matched rows from the right table
#define JOIN_CLIENTS " JOIN client_by_id c ON q.client = c.id"
#define JOIN_DOMAINS " JOIN domain_by_id d ON q.domain = d.id"
#define QUERY_FROM " FROM query_storage q" JOIN_CLIENTS JOIN_DOMAINS
#define JOIN_FORWARD " LEFT JOIN forward_by_id f ON q.forward = f.id"
#define JOIN_INFO " LEFT JOIN addinfo_by_id a ON a.id = q.additional_info"
#define QUERYSTRBUFFERLEN 4096
// The newest ID with both required names and the time of the earliest row
#define QLOG_DISK_BOUNDS "(SELECT q.id" QUERY_FROM " ORDER BY q.id DESC LIMIT 1)," \
                         "(SELECT MIN(timestamp) FROM query_storage)"
#define QLOG_IMPORT_WINDOW "timestamp BETWEEN :tswfrom AND :tswuntil" \
                           " AND (:ignore_localhost = 0 OR c.ip NOT IN ('127.0.0.1','::1'))"

// Older rows can predate the reply, DNSSEC and EDE columns. Sort and
// filter their NULLs as the importer reads them. An unnamed client may
// have either a NULL or an empty name in client_by_id.
#define QLOG_CLIENT_NAME_SQL "COALESCE(c.name,'')"
#define QLOG_REPLY_SQL "COALESCE(q.reply_type,0)"
#define QLOG_DNSSEC_SQL "COALESCE(q.dnssec,0)"

static void add_querystr_string(char *querystr, const char *sql, const char *val, bool *where)
{
	const size_t strpos = strlen(querystr);
	const char *glue = *where ? "AND" : "WHERE";
	*where = true;
	snprintf(querystr + strpos, QUERYSTRBUFFERLEN - strpos, " %s (%s%s)", glue, sql, val);
}

// The sort column and direction of a request. Anything unknown sorts by ID,
// newest first
static void parse_sort(const char *sort_col, const char *sort_dir, struct qlog_request *req)
{
	static const struct { const char *name; enum qlog_sort sort; } columns[] = {
		{ "time", QLOG_SORT_TIME },
		{ "domain", QLOG_SORT_DOMAIN },
		{ "client.ip", QLOG_SORT_CLIENT_IP },
		{ "client.name", QLOG_SORT_CLIENT_NAME },
		{ "upstream", QLOG_SORT_UPSTREAM },
		{ "type", QLOG_SORT_TYPE },
		{ "status", QLOG_SORT_STATUS },
		{ "reply", QLOG_SORT_REPLY },
		{ "reply.time", QLOG_SORT_REPLY_TIME },
		{ "dnssec", QLOG_SORT_DNSSEC },
		{ "list_id", QLOG_SORT_LIST_ID },
		{ "ede", QLOG_SORT_EDE },
	};

	req->sort = QLOG_SORT_ID;
	req->sort_desc = true;
	if(sort_col[0] == '\0' || sort_dir[0] == '\0')
		return;

	bool desc = false;
	if(strcasecmp(sort_dir, "asc") == 0 || strcasecmp(sort_dir, "ascending") == 0)
		desc = false;
	else if(strcasecmp(sort_dir, "desc") == 0 || strcasecmp(sort_dir, "descending") == 0)
		desc = true;
	else
		return;

	for(unsigned int i = 0; i < ArraySize(columns); i++)
	{
		if(strcasecmp(sort_col, columns[i].name) == 0)
		{
			req->sort = columns[i].sort;
			req->sort_desc = desc;
			return;
		}
	}
}

// The SQL expression of a sort column
static const char *sort_column_sql(const enum qlog_sort sort)
{
	switch(sort)
	{
		case QLOG_SORT_TIME:
			return "timestamp";
		case QLOG_SORT_DOMAIN:
			return "d.domain";
		case QLOG_SORT_CLIENT_IP:
			return "c.ip";
		case QLOG_SORT_CLIENT_NAME:
			return QLOG_CLIENT_NAME_SQL;
		case QLOG_SORT_UPSTREAM:
			return "f.forward";
		case QLOG_SORT_TYPE:
			return "q.type";
		case QLOG_SORT_STATUS:
			return "q.status";
		case QLOG_SORT_REPLY:
			return QLOG_REPLY_SQL;
		case QLOG_SORT_REPLY_TIME:
			return "q.reply_time";
		case QLOG_SORT_DNSSEC:
			return QLOG_DNSSEC_SQL;
		case QLOG_SORT_LIST_ID:
			return "list_id";
		case QLOG_SORT_EDE:
			return "COALESCE(q.ede,-1)";
		case QLOG_SORT_ID:
		default:
			// Most recent query first, sorting by ID (which is the same
			// as timestamp but faster)
			return "q.id";
	}
}

// Is the character special in a LIKE pattern with '\' as escape character?
static bool __attribute__((const)) like_special(const char c)
{
	return c == '_' || c == '%' || c == '\\';
}

// Turn a filter with a '*' in it into a LIKE pattern, modifying it inline: '*'
// becomes '%', everything else is matched literally. The buffer has to hold
// twice the length of the filter
static bool is_wildcard(char *string)
{
	// Check if wildcards are requested
	if(strchr(string, '*') == NULL)
		return false;

	const size_t stringlen = strlen(string);
	size_t escapes = 0;
	for(size_t i = 0; i < stringlen; i++)
		if(like_special(string[i]))
			escapes++;

	// From the end (with the terminator), so nothing is overwritten unread
	for(size_t i = stringlen + 1; i-- > 0;)
	{
		const char c = string[i];
		string[i + escapes] = c == '*' ? '%' : c;
		if(like_special(c))
			string[i + --escapes] = '\\';
	}
	return true;
}

// Turn a column search into a LIKE pattern, modifying it inline: '*' becomes
// '%', and the pattern gets a leading and a trailing '%' unless it has one
static void search_pattern(char *search, const size_t size)
{
	// Leave room for a leading and a trailing wildcard plus the terminating
	// NUL that are added below
	size_t searchlen = min(strlen(search), size - 3);

	// Replace "*" by SQLite3 wildcard character "%"
	for(unsigned int i = 0; i < searchlen; i++)
	{
		if(search[i] == '*')
			search[i] = '%';
	}

	// Add % at the end of the search string to make it a wildcard if there
	// is none. Guard against searchlen == 0 (empty value), which would make
	// searchlen - 1 underflow into an out-of-bounds read.
	if(searchlen == 0 || search[searchlen - 1] != '%')
	{
		search[searchlen] = '%';
		search[searchlen + 1] = '\0';
		searchlen++;
	}

	// Add % at the beginning of the search string to make it a wildcard if
	// there is none
	if(search[0] != '%')
	{
		memmove(search + 1, search, searchlen + 1);
		search[0] = '%';
	}
}

// Read the string parameter var into dest of the given size, as
// get_string_var() does. Returns the length of its value, zero or less when it
// is absent or empty. A value that does not fit is answered with a 400 naming
// the parameter (as name) and the limit, the status of that reply goes to *ret
static int get_filter_var(struct ftl_conn *api, const char *qs, const char *var,
                          const char *name, char *dest, const size_t size, int *ret)
{
	const int len = get_string_var(qs, var, dest, size);
	if(len == -2)
	{
		char hint[64];
		snprintf(hint, sizeof(hint), "%s: at most %zu bytes", name, size - 1);
		*ret = send_json_error(api, 400,
		                       "bad_request",
		                       "Requested filter is too long",
		                       hint);
	}
	return len;
}

// Parse filters before opening a database. The selected query log supplies
// the upper bound for the cursor once we know the request is valid.
static int parse_queries_request(struct ftl_conn *api, struct qlog_request *req)
{
	int ret = 0;
	req->length = 100;

	char typename[32] = { 0 };
	char statusname[32] = { 0 };
	char replyname[32] = { 0 };
	char dnssecname[32] = { 0 };
	char sort_dir[16] = { 0 };
	char sort_col[16] = { 0 };

	const char *qs = api->request->query_string;
	if(qs != NULL)
	{
		// Time filtering FROM (inclusive) and UNTIL (exclusive)
		const char *msg = NULL;
		req->has_from = get_double_var_msg(qs, "from", &req->from, &msg);
		if(msg != NULL)
			return send_json_error(api, 400, "bad_request", "Invalid from timestamp", msg);
		req->has_until = get_double_var_msg(qs, "until", &req->until, &msg);
		if(msg != NULL)
			return send_json_error(api, 400, "bad_request", "Invalid until timestamp", msg);

		// Domain filtering?
		const int len = get_filter_var(api, qs, "domain", "domain", req->domain,
		                               sizeof(req->domain) / 2, &ret);
		if(len > 0)
		{
			// Match the DNS logger's spelling once, keeping indexed lookups.
			if(len > 1 && req->domain[len - 1] == '.')
				req->domain[len - 1] = '\0';
			req->has_domain = true;
			req->domain_like = is_wildcard(req->domain);
			if(!req->domain_like)
				strcpy_tolower(req->domain, req->domain, sizeof(req->domain));
		}
		if(ret != 0)
			return ret;

		// Upstream filtering?
		if(get_filter_var(api, qs, "upstream", "upstream", req->upstreamname,
		                  sizeof(req->upstreamname) / 2, &ret) > 0)
		{
			// If there is a space in the upstream name, truncate
			// the string to the first space. This is necessary as
			// upstreams may contains a hostname in parentheses,
			// after the IP address
			char *space = strchr(req->upstreamname, ' ');
			if(space != NULL)
				*space = '\0';

			// Pseudo-upstreams for blocked, cached and permitted queries
			if(strcmp(req->upstreamname, "blocklist") == 0)
				req->upstream = QLOG_UPSTREAM_BLOCKLIST;
			else if(strcmp(req->upstreamname, "cache") == 0)
				req->upstream = QLOG_UPSTREAM_CACHE;
			else if(strcmp(req->upstreamname, "permitted") == 0)
				req->upstream = QLOG_UPSTREAM_PERMITTED;
			else
			{
				req->upstream = QLOG_UPSTREAM_NAME;
				req->upstream_like = is_wildcard(req->upstreamname);
			}
		}
		if(ret != 0)
			return ret;

		// Client IP filtering?
		if(get_filter_var(api, qs, "client_ip", "client_ip", req->client_ip,
		                  sizeof(req->client_ip) / 2, &ret) > 0)
		{
			req->has_client_ip = true;
			req->client_ip_like = is_wildcard(req->client_ip);
			req->client_ip_alias = !req->client_ip_like &&
			                       strncmp(req->client_ip, ALIASCLIENT_PREFIX, strlen(ALIASCLIENT_PREFIX)) == 0;
			// Equivalent IPv6 spellings identify the same DNS client.
			if(!req->client_ip_like && strchr(req->client_ip, ':') != NULL)
			{
				struct in6_addr addr;
				if(inet_pton(AF_INET6, req->client_ip, &addr) == 1)
					inet_ntop(AF_INET6, &addr, req->client_ip, sizeof(req->client_ip));
			}
		}
		if(ret != 0)
			return ret;

		// Client filtering?
		if(get_filter_var(api, qs, "client_name", "client_name", req->client_name,
		                  sizeof(req->client_name) / 2, &ret) > 0)
		{
			req->has_client_name = true;
			req->client_name_like = is_wildcard(req->client_name);
		}
		if(ret != 0)
			return ret;

		// DataTables server-side processing protocol
		// Draw counter: This is used by DataTables to ensure that the
		//               Ajax returns from server-side processing
		//               requests are drawn in sequence by DataTables
		//               (Ajax requests are asynchronous and thus can
		//               return out of sequence).
		get_int_var(qs, "draw", &req->draw);

		// Does the user request a non-default number of replies?
		// Note: We do not accept zero query requests here
		get_int_var(qs, "length", &req->length);

		// Enforce a hard upper bound on the number of rows materialized into
		// the JSON response to prevent memory-exhaustion DoS. This cap applies
		// regardless of disk=true and regardless of the requested length.
		// Deliberate, documented behavior change: the length <= 0 ("all") case
		// is limited to the cap as well, so "all" now means "all up to
		// API_QUERIES_MAX_ROWS".
		if(req->length <= 0 || req->length > API_QUERIES_MAX_ROWS)
			req->length = API_QUERIES_MAX_ROWS;

		// Does the user request an offset from the cursor?
		get_uint_var(qs, "start", &req->start);

		req->cursor_set = get_uint64_var_msg(qs, "cursor", &req->cursor, &msg);
		if(msg != NULL)
			return send_json_error(api, 400, "bad_request", "Requested cursor is invalid", msg);

		// Query type, status, reply type and DNSSEC status filtering?
		// Checked below, after the exclusion regexes
		if(get_filter_var(api, qs, "type", "type", typename, sizeof(typename), &ret) == -2 ||
		   get_filter_var(api, qs, "status", "status", statusname, sizeof(statusname), &ret) == -2 ||
		   get_filter_var(api, qs, "reply", "reply", replyname, sizeof(replyname), &ret) == -2 ||
		   get_filter_var(api, qs, "dnssec", "dnssec", dnssecname, sizeof(dnssecname), &ret) == -2)
			return ret;

		// Sorting?
		int sort_column = -1;
		// Encoded URI string: %5B = [ and %5D = ]
		if(get_int_var(qs, "order%5B0%5D%5Bcolumn%5D", &sort_column) &&
		   GET_STR("order%5B0%5D%5Bdir%5D", sort_dir, qs) > 0)
		{
			char sort_col_id[32] = { 0 };
			snprintf(sort_col_id, sizeof(sort_col_id), "columns%%5B%d%%5D%%5Bdata%%5D",
			         sort_column);

			// Encoded URI string: %5B = [ and %5D = ]
			if(GET_VAR(sort_col_id, sort_col, qs) > 0)
			{
				log_web_debug(DEBUG_API, "Sorting by column %s (%s)", sort_col, sort_dir);
			}
			else
			{
				log_web(LOG_WARNING, "Sorting by column %d (%s) requested, but column name not found",
				         sort_column, sort_dir);
			}
		}

		// Column searching?
		// ID 3 = domain, ID 4 = client, every other combination is requested
		for(unsigned int j = 0; j < 2; j++)
		{
			// Encoded URI string: %5B = [ and %5D = ]
			// columns[X][search][value] is the search string for column X
			char *search = j == 0 ? req->domain_search : req->client_search;
			char search_col[] = "columns%5BX%5D%5Bsearch%5D%5Bvalue%5D";
			search_col[10] = '3' + j;
			char search_name[] = "columns[X][search][value]";
			search_name[8] = '3' + j;
			// Leave room for the two wildcards search_pattern() may add
			if(get_filter_var(api, qs, search_col, search_name, search,
			                  QLOG_SEARCH_LEN - 2, &ret) <= 0)
			{
				if(ret != 0)
					return ret;
				continue;
			}

			// columns[X][data] is the name of column X
			char search_col_id[] = "columns%5BX%5D%5Bdata%5D";
			search_col_id[10] = '3' + j;

			// Encoded URI string: %5B = [ and %5D = ]
			char search_col_id_str[32] = { 0 };
			if(GET_VAR(search_col_id, search_col_id_str, qs) <= 0)
			{
				log_web(LOG_WARNING, "Column %u is not searchable (allowed: 3 = domain, 4 = client)", 3 + j);
				continue;
			}

			search_pattern(search, QLOG_SEARCH_LEN);

			// Apply the search string to the query if this is an allowed column
			if(j == 0 && strcasecmp(search_col_id_str, "domain") == 0)
			{
				log_web_debug(DEBUG_API, "Searching column domain: \"%s\"", search);
				req->has_domain_search = true;
			}
			else if(j == 1 && (strcasecmp(search_col_id_str, "client.ip") == 0 || strcasecmp(search_col_id_str, "client") == 0))
			{
				log_web_debug(DEBUG_API, "Searching column client: \"%s\"", search);
				req->has_client_search = true;
			}
			else
				log_web(LOG_WARNING, "Column %u with name \"%s\" is not searchable (allowed: 3 = domain, 4 = client)",
				         3 + j, search_col_id_str);
		}
	}
	parse_sort(sort_col, sort_dir, req);

	// We use this boolean to memorize if we are filtering at all. It is used
	// later to decide if we can short-circuit the query counting for
	// performance reasons. The cursor is accounted for separately
	req->filtering = req->has_from || req->has_until || req->has_domain ||
	                 req->upstream != QLOG_UPSTREAM_NONE || req->has_client_ip ||
	                 req->has_client_name || req->has_domain_search || req->has_client_search;

	// Regex filtering?
	int regex_ret = 0;
	if(compile_filter_regex(api, &config.webserver.api.excludeDomains,
	                        &req->regex_domains, &req->N_regex_domains, &regex_ret))
		req->filtering = true;
	if(regex_ret != 0)
		return regex_ret;

	if(compile_filter_regex(api, &config.webserver.api.excludeClients,
	                        &req->regex_clients, &req->N_regex_clients, &regex_ret))
		req->filtering = true;
	if(regex_ret != 0)
		return regex_ret;

	if(typename[0] != '\0')
	{
		enum query_type type;
		for(type = TYPE_A; type < TYPE_MAX; type++)
		{
			if(strcasecmp(typename, get_query_type_str(type, NULL, NULL)) == 0)
				break;
		}
		// Stored value to select: the enum value for a mapped type, 100
		// for OTHER (q.type>=100), 100 + nnn for TYPEnnn
		int type_val = -1;
		char *endptr = NULL;
		unsigned long nnn = 0;
		if(type == TYPE_OTHER)
			type_val = 100;
		else if(type < TYPE_MAX)
			type_val = type;
		else if(strncasecmp(typename, "TYPE", 4) == 0 && isdigit((unsigned char)typename[4]) &&
		        (nnn = strtoul(typename + 4, &endptr, 10)) <= UINT16_MAX &&
		        *endptr == '\0')
			type_val = 100 + nnn;
		if(type_val < 0)
			return send_json_error(api, 400,
			                       "bad_request",
			                       "Requested type is invalid",
			                       typename);
		req->has_type = true;
		req->type_other = type == TYPE_OTHER;
		req->type = type_val;
		req->filtering = true;
	}

	if(statusname[0] != '\0')
	{
		enum query_status status;
		for(status = QUERY_UNKNOWN; status < QUERY_STATUS_MAX; status++)
		{
			if(strcasecmp(statusname, get_query_status_str(status)) == 0)
				break;
		}
		if(status >= QUERY_STATUS_MAX)
			return send_json_error(api, 400,
			                       "bad_request",
			                       "Requested status is invalid",
			                       statusname);
		req->has_status = true;
		req->status = status;
		req->filtering = true;
	}

	if(replyname[0] != '\0')
	{
		enum reply_type reply;
		for(reply = REPLY_UNKNOWN; reply < QUERY_REPLY_MAX; reply++)
		{
			if(strcasecmp(replyname, get_query_reply_str(reply)) == 0)
				break;
		}
		if(reply >= QUERY_REPLY_MAX)
			return send_json_error(api, 400,
			                       "bad_request",
			                       "Requested reply is invalid",
			                       replyname);
		req->has_reply = true;
		req->reply = reply;
		req->filtering = true;
	}

	if(dnssecname[0] != '\0')
	{
		enum dnssec_status dnssec;
		for(dnssec = DNSSEC_UNKNOWN; dnssec < DNSSEC_MAX; dnssec++)
		{
			if(strcasecmp(dnssecname, get_query_dnssec_str(dnssec)) == 0)
				break;
		}
		if(dnssec >= DNSSEC_MAX)
			return send_json_error(api, 400,
			                       "bad_request",
			                       "Requested dnssec is invalid",
			                       dnssecname);
		req->has_dnssec = true;
		req->dnssec = dnssec;
		req->filtering = true;
	}

	return 0;
}

// Does an exclusion regex hide this domain?
bool qlog_domain_excluded(const struct qlog_request *req, const char *domain)
{
	for(unsigned int i = 0; i < req->N_regex_domains; i++)
		if(regexec(&req->regex_domains[i], domain, 0, NULL, 0) == 0)
			return true;
	return false;
}

// Does an exclusion regex hide this client? The name is only matched when
// the client has one
bool qlog_client_excluded(const struct qlog_request *req, const char *client_ip, const char *client_name)
{
	for(unsigned int i = 0; i < req->N_regex_clients; i++)
	{
		if(regexec(&req->regex_clients[i], client_ip, 0, NULL, 0) == 0)
			return true;
		if(client_name != NULL && regexec(&req->regex_clients[i], client_name, 0, NULL, 0) == 0)
			return true;
	}
	return false;
}

// Attach value to object, or free it if that fails, as nothing else owns it
static bool add_or_free(cJSON *object, const char *key, cJSON *value)
{
	if(cJSON_AddItemToObject(object, key, value))
		return true;
	cJSON_Delete(value);
	return false;
}

// Add the JSON object of one query to the queries array. Returns 0, or the
// status of the error reply sent when memory runs out
int add_query_item(struct ftl_conn *api, cJSON *queries, const struct qlog_row *row)
{
	cJSON *item = JSON_NEW_OBJECT();
	if(item == NULL)
		goto oom;

	// Unmapped query types are stored as 100 + the DNS type
	queriesData query = { 0 };
	if(row->type >= 100)
	{
		query.type = TYPE_OTHER;
		query.qtype = row->type - 100;
	}
	else
		query.type = row->type;
	char buffer[20] = { 0 };

	JSON_ADD_NUMBER_TO_OBJECT(item, "id", row->id);
	JSON_ADD_NUMBER_TO_OBJECT(item, "time", row->time);
	// We have to copy the string as TYPExxx string won't be static
	JSON_COPY_STR_TO_OBJECT(item, "type", get_query_type_str(query.type, &query, buffer));
	JSON_REF_STR_IN_OBJECT(item, "status", get_query_status_str(row->status));
	JSON_REF_STR_IN_OBJECT(item, "dnssec", get_query_dnssec_str(row->dnssec));
	JSON_COPY_STR_TO_OBJECT(item, "domain", row->domain);
	JSON_COPY_STR_TO_OBJECT(item, "upstream", row->upstream);

	// The nested objects are added to item before they are filled, so
	// deleting item on failure releases them as well. The JSON_* macros
	// cannot fill them, as they would delete only the nested object
	cJSON *reply = cJSON_AddObjectToObject(item, "reply");
	if(reply == NULL ||
	   !add_or_free(reply, "type", cJSON_CreateStringReference(get_query_reply_str(row->reply))) ||
	   cJSON_AddNumberToObject(reply, "time", row->reply_time) == NULL)
		goto oom;

	cJSON *client = cJSON_AddObjectToObject(item, "client");
	if(client == NULL ||
	   cJSON_AddStringToObject(client, "ip", row->client_ip) == NULL ||
	   (row->client_name != NULL ? cJSON_AddStringToObject(client, "name", row->client_name) :
	                               cJSON_AddNullToObject(client, "name")) == NULL)
		goto oom;

	// Add list_id if it exists
	if(row->has_list_id)
		JSON_ADD_NUMBER_TO_OBJECT(item, "list_id", row->list_id);
	else
		JSON_ADD_NULL_TO_OBJECT(item, "list_id");

	// Add EDE code and text (if applicable)
	cJSON *ede = cJSON_AddObjectToObject(item, "ede");
	if(ede == NULL ||
	   cJSON_AddNumberToObject(ede, "code", row->ede) == NULL ||
	   !add_or_free(ede, "text", row->ede > 0 ? cJSON_CreateStringReference(edestr(row->ede)) :
	                                            cJSON_CreateNull()))
		goto oom;

	// Add CNAME information if it exists
	JSON_COPY_STR_TO_OBJECT(item, "cname", row->cname);

	JSON_ADD_ITEM_TO_ARRAY(queries, item);
	return 0;

oom:
	log_err("add_query_item(): Failed to allocate JSON object");
	cJSON_Delete(item);
	// The reply writer returns 0 once the error is sent, which the row
	// loops would take as success
	send_http_internal_error(api);
	return 500;
}

// Use identical filters and bindings for the page and its count.
static int prepare_query_log(struct ftl_conn *api, const struct qlog_request *req, sqlite3 *db,
                             const char *querystr, sqlite3_stmt **stmt)
{
	// Prepare SQLite3 statement
	sqlite3_stmt *read_stmt = NULL;
	int rc = sqlite3_prepare_v2(db, querystr, -1, &read_stmt, NULL);
	if( rc != SQLITE_OK )
	{
		return send_json_error(api, 500,
		                       "internal_error",
		                       "Internal server error, failed to prepare read SQL query",
		                       sqlite3_errstr(rc));
	}

	// Bind items to prepared statement
	struct {
		const char *name;
		bool text;
		const char *str;
		double num;
		const char *what;
	} binds[] = {
		{ ":tsfrom", false, NULL, req->from, "timestamp:from" },
		{ ":tsuntil", false, NULL, req->until, "timestamp:until" },
		{ ":tswfrom", false, NULL, req->window_from, "window:from" },
		{ ":tswuntil", false, NULL, req->window_until, "window:until" },
		{ ":ignore_localhost", false, NULL, req->ignore_localhost, "window:ignore_localhost" },
		{ ":domain", true, req->domain, 0.0, "domain" },
		{ ":cip", true, req->client_ip, 0.0, "cip" },
		{ ":cname", true, req->client_name, 0.0, "client" },
		{ ":upstream", true, req->upstreamname, 0.0, "upstream" },
		{ ":type", false, NULL, req->type, "type" },
		{ ":status", false, NULL, req->status, "status" },
		{ ":reply_type", false, NULL, req->reply, "reply" },
		{ ":dnssec", false, NULL, req->dnssec, "dnssec" },
		{ ":cursor", false, NULL, 0.0, "count" },
		{ ":domain_search", true, req->domain_search, 0.0, "domain_search" },
		{ ":client_search", true, req->client_search, 0.0, "client_search" },
	};
	for(unsigned int i = 0; i < ArraySize(binds); i++)
	{
		const int idx = sqlite3_bind_parameter_index(read_stmt, binds[i].name);
		if(idx <= 0)
			continue;
		if(binds[i].text)
		{
			log_web_debug(DEBUG_API, "adding %s = \"%s\" to query", binds[i].name, binds[i].str);
			rc = sqlite3_bind_text(read_stmt, idx, binds[i].str, -1, SQLITE_STATIC);
		}
		else if(strcmp(binds[i].name, ":cursor") == 0)
		{
			log_web_debug(DEBUG_API, "adding :cursor = %"PRIu64" to query", req->cursor);
			rc = sqlite3_bind_int64(read_stmt, idx, req->cursor);
		}
		else if(strncmp(binds[i].name, ":ts", 3) == 0)
		{
			log_web_debug(DEBUG_API, "adding %s = %lf to query", binds[i].name, binds[i].num);
			rc = sqlite3_bind_double(read_stmt, idx, binds[i].num);
		}
		else
		{
			log_web_debug(DEBUG_API, "adding %s = %d to query", binds[i].name, (int)binds[i].num);
			rc = sqlite3_bind_int(read_stmt, idx, (int)binds[i].num);
		}
		if(rc != SQLITE_OK)
		{
			char message[96] = { 0 };
			snprintf(message, sizeof(message), "Internal server error, failed to bind %s to SQL query",
			         binds[i].what);
			sqlite3_finalize(read_stmt);
			return send_json_error(api, 500,
			                       "internal_error",
			                       message,
			                       sqlite3_errstr(rc));
		}
	}

	*stmt = read_stmt;
	return 0;
}

// Exclusion check for one name of the dictionaries, with the same functions
// and empty names as the page
static void qlog_excluded(sqlite3_context *ctx, int argc, sqlite3_value **argv)
{
	const struct qlog_request *req = sqlite3_user_data(ctx);
	const char *value = (const char *)sqlite3_value_text(argv[0]);
	if(value == NULL)
	{
		sqlite3_result_error_nomem(ctx);
		return;
	}

	if(argc == 1)
	{
		sqlite3_result_int(ctx, qlog_domain_excluded(req, value));
		return;
	}

	const char *name = NULL;
	if(sqlite3_value_type(argv[1]) == SQLITE_TEXT)
	{
		name = (const char *)sqlite3_value_text(argv[1]);
		if(name == NULL)
		{
			sqlite3_result_error_nomem(ctx);
			return;
		}
		if(sqlite3_value_bytes(argv[1]) == 0)
			name = NULL;
	}
	sqlite3_result_int(ctx, qlog_client_excluded(req, value, name));
}

// Match the exclusion regexes once against the names instead of every stored
// query, so the count and the page can stay in SQL. The private connection
// closes before the compiled regexes of the request are freed
static bool add_exclusions(sqlite3 *db, const struct qlog_request *req, char *filters, bool *where)
{
	// Checking every domain costs more than filtering a day of queries
	if(req->N_regex_domains != 0 &&
	   (!req->disk || (req->has_from && req->has_until && req->until - req->from <= 86400.0)))
		return false;

	// On failure the filters stay untouched and the exclusions apply in C
	const int flags = SQLITE_UTF8 | SQLITE_DIRECTONLY;
	if(req->N_regex_domains != 0 &&
	   sqlite3_create_function(db, "qlog_excluded", 1, flags, (void *)req,
	                           qlog_excluded, NULL, NULL) != SQLITE_OK)
		return false;
	if(req->N_regex_clients != 0 &&
	   sqlite3_create_function(db, "qlog_excluded", 2, flags, (void *)req,
	                           qlog_excluded, NULL, NULL) != SQLITE_OK)
		return false;

	if(req->N_regex_domains != 0)
		add_querystr_string(filters, "q.domain NOT IN ",
		                    "(SELECT id FROM domain_by_id WHERE qlog_excluded(domain))", where);
	if(req->N_regex_clients != 0)
		add_querystr_string(filters, "q.client NOT IN ",
		                    "(SELECT id FROM client_by_id WHERE qlog_excluded(ip,name))", where);
	return true;
}

// Wide ranges hold millions of queries but only a few thousand distinct names,
// the bitmaps tell which IDs exist without joining the names (34 KiB)
#define QLOG_DOMAIN_IDS 262144
struct qlog_ids {
	uint8_t domains[QLOG_DOMAIN_IDS / 8];
	uint8_t clients[2048];
};

static bool read_qlog_ids(sqlite3 *db, const char *sql, uint8_t *bits, const size_t bytes)
{
	sqlite3_stmt *stmt = NULL;
	if(sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
		return false;

	// Read in descending order so an ID beyond the bitmap fails right away
	int rc;
	while((rc = sqlite3_step(stmt)) == SQLITE_ROW)
	{
		const uint64_t id = sqlite3_column_int64(stmt, 0);
		if(id >= bytes * 8)
			break;

		bits[id / 8] |= 1u << (id % 8);
	}
	sqlite3_finalize(stmt);
	return rc == SQLITE_DONE;
}

// Old rows can hold text instead of integer IDs, returning NULL leaves them
// to SQLite so its affinity rules agree with the joins of the page
static void qlog_known(sqlite3_context *ctx, int argc, sqlite3_value **argv)
{
	(void)argc;
	if(sqlite3_value_type(argv[0]) != SQLITE_INTEGER ||
	   sqlite3_value_type(argv[1]) != SQLITE_INTEGER)
	{
		sqlite3_result_null(ctx);
		return;
	}

	const struct qlog_ids *ids = sqlite3_user_data(ctx);
	const uint64_t domain = sqlite3_value_int64(argv[0]);
	const uint64_t client = sqlite3_value_int64(argv[1]);
	sqlite3_result_int(ctx, domain < sizeof(ids->domains) * 8 &&
	                        client < sizeof(ids->clients) * 8 &&
	                        (ids->domains[domain / 8] & (1u << (domain % 8))) &&
	                        (ids->clients[client / 8] & (1u << (client % 8))));
}

#define QLOG_KNOWN " COALESCE(qlog_known(q.domain,q.client)," \
                   "q.domain IN (SELECT id FROM domain_by_id) AND q.client IN (SELECT id FROM client_by_id))"

static bool prepare_qlog_ids(sqlite3 *db)
{
	struct qlog_ids *ids = sqlite3_malloc(sizeof(*ids));
	if(ids == NULL)
		return false;
	memset(ids, 0, sizeof(*ids));
	if(!read_qlog_ids(db, "SELECT id FROM domain_by_id ORDER BY id DESC", ids->domains, sizeof(ids->domains)) ||
	   !read_qlog_ids(db, "SELECT id FROM client_by_id ORDER BY id DESC", ids->clients, sizeof(ids->clients)))
	{
		sqlite3_free(ids);
		return false;
	}

	// SQLite frees ids even when the registration fails
	return sqlite3_create_function_v2(db, "qlog_known", 2, SQLITE_UTF8 | SQLITE_DIRECTONLY,
	                                  ids, qlog_known, NULL, NULL, sqlite3_free) == SQLITE_OK;
}

// Sorting a wide range by domain compares each domain's position in the name
// order instead of the names themselves
struct domain_order {
	unsigned int size;
	uint32_t rank[];
};

static void qlog_domain_rank(sqlite3_context *ctx, int argc, sqlite3_value **argv)
{
	(void)argc;
	const struct domain_order *order = sqlite3_user_data(ctx);
	// Apply numeric affinity first, a legacy text key may use an exponent
	if(sqlite3_value_type(argv[0]) == SQLITE_TEXT)
		sqlite3_value_numeric_type(argv[0]);
	const uint64_t id = sqlite3_value_int64(argv[0]);
	if(id < order->size)
		sqlite3_result_int(ctx, (int)order->rank[id]);
	else
		sqlite3_result_null(ctx);
}

// Only called after prepare_qlog_ids() has checked all domain IDs
static bool prepare_domain_order(sqlite3 *db)
{
	sqlite3_stmt *stmt = NULL;
	if(sqlite3_prepare_v2(db, "SELECT MAX(id) FROM domain_by_id", -1, &stmt, NULL) != SQLITE_OK)
		return false;
	const sqlite3_int64 max_id = sqlite3_step(stmt) == SQLITE_ROW ? sqlite3_column_int64(stmt, 0) : -1;
	sqlite3_finalize(stmt);
	if(max_id < 0 || max_id >= QLOG_DOMAIN_IDS)
		return false;

	const unsigned int size = (unsigned int)max_id + 1;
	struct domain_order *order = sqlite3_malloc64(sizeof(*order) + size * sizeof(*order->rank));
	if(order == NULL)
		return false;
	order->size = size;
	memset(order->rank, 0, size * sizeof(*order->rank));

	// The unique index on domain gives the same order as d.domain
	int rc = sqlite3_prepare_v2(db, "SELECT id FROM domain_by_id ORDER BY domain", -1, &stmt, NULL);
	if(rc == SQLITE_OK)
	{
		unsigned int rank = 0;
		while((rc = sqlite3_step(stmt)) == SQLITE_ROW)
		{
			const sqlite3_int64 id = sqlite3_column_int64(stmt, 0);
			if(id >= 0 && (uint64_t)id < size)
				order->rank[id] = rank++;
		}
		sqlite3_finalize(stmt);
	}
	if(rc != SQLITE_DONE)
	{
		sqlite3_free(order);
		return false;
	}

	return sqlite3_create_function_v2(db, "qlog_domain_rank", 1, SQLITE_UTF8 | SQLITE_DIRECTONLY,
	                                  order, qlog_domain_rank, NULL, NULL, sqlite3_free) == SQLITE_OK;
}

#define QLOG_ESCAPE " ESCAPE '\\'"
// The addresses of the devices managed by an alias-client
#define QLOG_ALIAS_SQL "c.ip IN (SELECT ip FROM network_addresses WHERE network_id IN " \
                       "(SELECT id FROM network WHERE '" ALIASCLIENT_PREFIX "' || aliasclient_id = :cip))"

static void add_client_filters(const struct qlog_request *req, char *filters, bool *where)
{
	if(req->has_client_ip)
		add_querystr_string(filters, req->client_ip_like ? "c.ip LIKE :cip" QLOG_ESCAPE :
		                             req->client_ip_alias ? QLOG_ALIAS_SQL : "c.ip=:cip", "", where);
	if(req->has_client_name)
		add_querystr_string(filters, req->client_name_like ? QLOG_CLIENT_NAME_SQL " LIKE :cname" QLOG_ESCAPE : "c.name=:cname", "", where);
	// We search both client IP and name
	if(req->has_client_search)
		add_querystr_string(filters, "c.ip LIKE :client_search ESCAPE '\\' OR " QLOG_CLIENT_NAME_SQL " LIKE", ":client_search ESCAPE '\\'", where);
}

static void add_domain_filters(const struct qlog_request *req, char *filters, bool *where)
{
	if(req->has_domain)
		add_querystr_string(filters, req->domain_like ? "d.domain LIKE :domain" QLOG_ESCAPE : "d.domain=:domain", "", where);
	if(req->has_domain_search)
		add_querystr_string(filters, "d.domain LIKE", ":domain_search ESCAPE '\\'", where);
}

static void add_upstream_filter(const struct qlog_request *req, char *filters, bool *where)
{
	if(req->upstream == QLOG_UPSTREAM_NAME)
		add_querystr_string(filters, req->upstream_like ? "f.forward LIKE :upstream" QLOG_ESCAPE : "f.forward=:upstream", "", where);
}

enum qlog_dict { QLOG_DICT_CLIENT, QLOG_DICT_DOMAIN, QLOG_DICT_UPSTREAM };

// Match the names in the small dictionary instead of once per stored query.
// No match ends the request, one becomes an ID comparison. Several client or
// upstream IDs (an IP seen under several names, a wildcard) become a subquery
static int filter_query_ids(struct ftl_conn *api, const struct qlog_request *req, sqlite3 *db,
                            const enum qlog_dict dict, char *filters, bool *where, bool *empty, bool *single)
{
	static const struct { const char *table, *column; void (*add)(const struct qlog_request *, char *, bool *); } dicts[] = {
		[QLOG_DICT_CLIENT] = { "client_by_id c", "q.client", add_client_filters },
		[QLOG_DICT_DOMAIN] = { "domain_by_id d", "q.domain", add_domain_filters },
		[QLOG_DICT_UPSTREAM] = { "forward_by_id f", "q.forward", add_upstream_filter },
	};
	// One byte more for the closing parenthesis of IN below
	char sql[QUERYSTRBUFFERLEN + 1], column[16];
	snprintf(sql, sizeof(sql), "SELECT id FROM %s", dicts[dict].table);
	bool predicate = false;
	dicts[dict].add(req, sql, &predicate);

	sqlite3_stmt *stmt = NULL;
	const int ret = prepare_query_log(api, req, db, sql, &stmt);
	if(ret != 0)
		return ret;

	int rc = sqlite3_step(stmt);
	*empty = rc == SQLITE_DONE;
	*single = false;
	if(rc == SQLITE_ROW)
	{
		const sqlite3_int64 id = sqlite3_column_int64(stmt, 0);
		rc = sqlite3_step(stmt);
		if(rc == SQLITE_DONE)
		{
			// CAST keeps the integer affinity of q.client = c.id for legacy rows
			char value[64];
			snprintf(value, sizeof(value), "CAST(%lld AS INTEGER)", (long long)id);
			snprintf(column, sizeof(column), "%s=", dicts[dict].column);
			add_querystr_string(filters, column, value, where);
			*single = true;
		}
		else if(rc == SQLITE_ROW && dict != QLOG_DICT_DOMAIN)
		{
			const size_t len = strlen(sql);
			sql[len] = ')';
			sql[len + 1] = '\0';
			snprintf(column, sizeof(column), "%s IN (", dicts[dict].column);
			add_querystr_string(filters, column, sql, where);
			*single = true;
		}
	}
	sqlite3_finalize(stmt);
	if(rc != SQLITE_DONE && rc != SQLITE_ROW)
		return send_json_error(api, 500, "internal_error", "Failed to read query log filter IDs", sqlite3_errstr(rc));
	return 0;
}

// Read the unfiltered total and newest available ID from the same snapshot
// as the page. A new live query may already have an ID without being on disk.
// During import the log shows the whole window, including rows the background
// thread has yet to load. Keep the joins of the page for that count.
static int sql_query_log_counts(struct ftl_conn *api, const struct qlog_request *req, sqlite3 *db,
                                sqlite3_int64 *newest_id, sqlite3_int64 *total, double *earliest_disk,
                                sqlite3_int64 *newer)
{
	// The transaction ends when this request's read-only connection closes.
	const int begin = sqlite3_exec(db, "BEGIN", NULL, NULL, NULL);
	if(begin != SQLITE_OK)
		return send_json_error(api, 500, "internal_error", "Failed to start query log read",
		                       sqlite3_errstr(begin));

	// The database thread keeps the number of rows on disk up to date.
	// Counting them reads the whole timestamp index, so do that only as
	// long as the number is not known.
	uint64_t disk_rows = 0;
	if(req->disk)
		get_db_info(true, &disk_rows, NULL);
	const char *sql = req->disk ?
		disk_rows > 0 ?
		"SELECT NULL, " QLOG_DISK_BOUNDS :
		"SELECT (SELECT COUNT(*) FROM query_storage), " QLOG_DISK_BOUNDS :
		"SELECT COUNT(*), MAX(q.id), (SELECT MIN(timestamp) FROM query_storage)"
		QUERY_FROM " WHERE " QLOG_IMPORT_WINDOW;

	sqlite3_stmt *stmt = NULL;
	const int ret = prepare_query_log(api, req, db, sql, &stmt);
	if(ret != 0)
		return ret;
	const int rc = sqlite3_step(stmt);
	if(rc == SQLITE_ROW)
	{
		*total = disk_rows > 0 ? (sqlite3_int64)disk_rows : sqlite3_column_int64(stmt, 0);
		*newest_id = sqlite3_column_type(stmt, 1) == SQLITE_NULL ? -1 : sqlite3_column_int64(stmt, 1);
		*earliest_disk = sqlite3_column_double(stmt, 2);
	}
	sqlite3_finalize(stmt);
	if(rc != SQLITE_ROW)
		return send_json_error(api, 500, "internal_error", "Failed to read query log totals", sqlite3_errstr(rc));

	// Without other filters the page stops as soon as it is full. Count
	// only the tail added since the cursor, on this same snapshot. During
	// import seek by ID rather than scanning the entire timestamp range.
	if(!req->filtering && req->cursor_set && *newest_id >= 0 && req->cursor < (uint64_t)*newest_id)
	{
		sql = req->disk ? "SELECT COUNT(*) FROM query_storage WHERE id > :cursor" :
		      "SELECT COUNT(*) FROM query_storage q NOT INDEXED" JOIN_CLIENTS JOIN_DOMAINS
		      " WHERE q.id > :cursor AND " QLOG_IMPORT_WINDOW;
		const int prepared = prepare_query_log(api, req, db, sql, &stmt);
		if(prepared != 0)
			return prepared;
		const int step = sqlite3_step(stmt);
		if(step == SQLITE_ROW)
			*newer = sqlite3_column_int64(stmt, 0);
		sqlite3_finalize(stmt);
		if(step != SQLITE_ROW)
			return send_json_error(api, 500, "internal_error", "Failed to count newer queries", sqlite3_errstr(step));
	}
	return 0;
}

// Read the matching rows on the connection opened for sql_query_log_counts().
static int queries_from_sql(struct ftl_conn *api, const struct qlog_request *req, sqlite3 *db,
                            cJSON *queries, unsigned int *records)
{
	// Start building database query string
	char filters[QUERYSTRBUFFERLEN] = { 0 };

	bool where = false;
	// Until the import is done, the query log in memory is its window
	if(!req->disk)
		add_querystr_string(filters, QLOG_IMPORT_WINDOW, "", &where);
	if(req->has_from)
		add_querystr_string(filters, "timestamp>=", ":tsfrom", &where);
	if(req->has_until)
		add_querystr_string(filters, "timestamp<", ":tsuntil", &where);
	if(req->upstream == QLOG_UPSTREAM_BLOCKLIST)
		add_querystr_string(filters, "q.status IN ", get_blocked_statuslist(), &where);
	else if(req->upstream == QLOG_UPSTREAM_CACHE)
		add_querystr_string(filters, "q.status IN ", get_cached_statuslist(), &where);
	else if(req->upstream == QLOG_UPSTREAM_PERMITTED)
		add_querystr_string(filters, "q.status IN ", get_permitted_statuslist(), &where);
	if(req->cursor_set)
		add_querystr_string(filters, "q.id<=", ":cursor", &where);
	// Unmapped query types are stored as 100 + the DNS type, so OTHER
	// matches everything at or above 100
	if(req->has_type)
		add_querystr_string(filters, req->type_other ? "q.type>=" : "q.type=", ":type", &where);
	if(req->has_status)
		add_querystr_string(filters, "q.status=", ":status", &where);
	if(req->has_reply)
		add_querystr_string(filters, req->reply == REPLY_UNKNOWN ? QLOG_REPLY_SQL "=" : "q.reply_type=", ":reply_type", &where);
	if(req->has_dnssec)
		add_querystr_string(filters, req->dnssec == DNSSEC_UNKNOWN ? QLOG_DNSSEC_SQL "=" : "q.dnssec=", ":dnssec", &where);

	// Count in SQL unless exclusions left for C need every row or an exact
	// domain (few matches) would scan twice; other sorts page with a LIMIT
	const bool exact_domain = req->has_domain && !req->domain_like;
	const bool exclusions = req->N_regex_domains != 0 || req->N_regex_clients != 0;
	const bool filter_in_c = exclusions && (exact_domain || !add_exclusions(db, req, filters, &where));
	const bool limited_sort = req->sort != QLOG_SORT_ID && req->sort != QLOG_SORT_TIME &&
	                          !filter_in_c && !exact_domain &&
	                          req->start <= API_QUERIES_MAX_ROWS - (unsigned int)req->length;
	const bool count_in_sql = req->filtering && !exact_domain && !filter_in_c &&
	                          (req->sort == QLOG_SORT_ID || req->sort == QLOG_SORT_TIME || limited_sort);
	// Wide disk ranges without name filters check the IDs against bitmaps
	// instead of joining the names into the count and the sorted page. A
	// range without an end lasts until now, e.g., Last 7 Days
	const double until = req->has_until ? req->until : api->now;
	const bool wide_range = req->has_from ? until - req->from > 86400.0 : !req->has_until;
	// The name filters of wide ranges are resolved to IDs on one snapshot
	// with the count and the page, the private connection ends it on close
	const bool resolve_ids = req->disk && wide_range && count_in_sql;
	const bool client_ids = resolve_ids &&
	                        (req->has_client_ip || req->has_client_name || req->has_client_search);
	const bool domain_ids = resolve_ids && (req->domain_like || req->has_domain_search);
	const bool upstream_ids = resolve_ids && req->upstream == QLOG_UPSTREAM_NAME;
	bool client_done = false, domain_done = false, upstream_done = false;
	if(client_ids || domain_ids || upstream_ids)
	{
		bool empty = false;
		int ret = 0;
		if(upstream_ids)
			ret = filter_query_ids(api, req, db, QLOG_DICT_UPSTREAM, filters, &where, &empty, &upstream_done);
		if(client_ids && ret == 0 && !empty)
			ret = filter_query_ids(api, req, db, QLOG_DICT_CLIENT, filters, &where, &empty, &client_done);
		if(domain_ids && ret == 0 && !empty)
			ret = filter_query_ids(api, req, db, QLOG_DICT_DOMAIN, filters, &where, &empty, &domain_done);
		if(ret != 0 || empty)
		{
			*records = 0;
			return ret;
		}
	}
	if(!client_done)
		add_client_filters(req, filters, &where);
	if(!domain_done)
		add_domain_filters(req, filters, &where);
	if(!upstream_done)
		add_upstream_filter(req, filters, &where);
	const bool join_forward = req->upstream == QLOG_UPSTREAM_NAME && !upstream_done;

	const bool use_ids = req->disk && wide_range && (count_in_sql || limited_sort) &&
	                     !req->has_domain && !req->has_domain_search &&
	                     !req->has_client_ip && !req->has_client_name && !req->has_client_search &&
	                     !join_forward && prepare_qlog_ids(db);
	const char *known = use_ids ? (where ? " AND" QLOG_KNOWN : " WHERE" QLOG_KNOWN) : "";
	char querystr[QUERYSTRBUFFERLEN + 1024], bounds[96] = { 0 };
	sqlite3_stmt *count_stmt = NULL, *read_stmt = NULL;
	unsigned int counted = 0;
	int rc;
	if(count_in_sql)
	{
		// The inner joins or the bitmaps skip orphaned rows, only an
		// upstream filter needs a third join
		snprintf(querystr, sizeof(querystr), "SELECT COUNT(*)%s%s%s%s%s",
		         req->sort == QLOG_SORT_ID ? ",MIN(q.id),MAX(q.id)" : "",
		         use_ids ? " FROM query_storage q" : client_done ? " FROM query_storage q" JOIN_DOMAINS : QUERY_FROM,
		         join_forward ? JOIN_FORWARD : "", filters, known);
		const int ret = prepare_query_log(api, req, db, querystr, &count_stmt);
		if(ret != 0)
			return ret;

		if((rc = sqlite3_step(count_stmt)) != SQLITE_ROW)
		{
			sqlite3_finalize(count_stmt);
			return send_json_error(api, 500, "internal_error", "Failed to count queries", sqlite3_errstr(rc));
		}
		counted = sqlite3_column_int(count_stmt, 0);
		if(counted <= req->start)
		{
			sqlite3_finalize(count_stmt);
			*records = counted;
			return 0;
		}

		// Seek to the matching IDs, the filters stay for gaps and for queries
		// stored out of timestamp order
		if(req->sort == QLOG_SORT_ID)
			snprintf(bounds, sizeof(bounds), " AND q.id BETWEEN %lld AND %lld",
			         sqlite3_column_int64(count_stmt, 1), sqlite3_column_int64(count_stmt, 2));
	}

	const bool paginate = (count_in_sql && req->sort == QLOG_SORT_ID) || limited_sort;
	char limit[64] = { 0 };
	if(paginate)
		snprintf(limit, sizeof(limit), " LIMIT %d OFFSET %u", req->length, req->start);
	const char *column = sort_column_sql(req->sort);
	const char *direction = req->sort_desc ? "DESC" : "ASC";
	// Break ties as in shared memory, both when selecting a limited page
	// and when ordering the full rows of that page.
	const char *tie = req->sort == QLOG_SORT_ID ? "" : req->sort_desc ? ",q.id DESC" : ",q.id ASC";
	if(use_ids && limited_sort)
	{
		// Sort the IDs with only the name the order needs, then look up
		// the details of the page. The page drives the outer loop so ties
		// keep their order
		const char *lookup = "", *key = column;
		if(req->sort == QLOG_SORT_DOMAIN)
		{
			if(prepare_domain_order(db))
				key = "qlog_domain_rank(q.domain)";
			else
				lookup = JOIN_DOMAINS;
		}
		else if(req->sort == QLOG_SORT_CLIENT_IP || req->sort == QLOG_SORT_CLIENT_NAME)
			lookup = JOIN_CLIENTS;
		else if(req->sort == QLOG_SORT_UPSTREAM)
			lookup = JOIN_FORWARD;
		snprintf(querystr, sizeof(querystr),
		         QUERYSTR " FROM (SELECT q.id FROM query_storage q%s%s%s"
		         " ORDER BY %s %s%s%s) page CROSS JOIN query_storage q ON q.id = page.id"
		         JOIN_CLIENTS JOIN_DOMAINS JOIN_FORWARD JOIN_INFO " ORDER BY %s %s%s",
		         lookup, filters, known, key, direction, tie, limit, column, direction, tie);
	}
	else
		snprintf(querystr, sizeof(querystr), QUERYSTR QUERY_FROM JOIN_FORWARD JOIN_INFO "%s%s ORDER BY %s %s%s%s",
		         filters, bounds, column, direction, tie, limit);
	const int prepared = prepare_query_log(api, req, db, querystr, &read_stmt);
	if(prepared != 0)
	{
		sqlite3_finalize(count_stmt);
		return prepared;
	}

	// Debug logging
	log_web_debug(DEBUG_API, "SQL: %s", querystr);
	log_web_debug(DEBUG_API, "  with cursor: %"PRIu64", start: %u, length: %d",
	              req->cursor, req->start, req->length);

	unsigned int added = 0, seen = 0, regex_skipped = 0;
	while((rc = sqlite3_step(read_stmt)) == SQLITE_ROW)
	{
		if(count_in_sql && !paginate && ++seen <= req->start)
			continue;

		struct qlog_row row = { 0 };
		row.id = sqlite3_column_int64(read_stmt, 0); // q.id
		row.time = sqlite3_column_double(read_stmt, 1); // timestamp
		row.type = sqlite3_column_int(read_stmt, 2); // type
		row.status = sqlite3_column_int(read_stmt, 3); // status
		// A broken row can carry a NULL domain. Substitute an empty string
		// so neither the regex filters nor the JSON output see a NULL
		row.domain = (const char*)sqlite3_column_text(read_stmt, 4); // d.domain
		if(row.domain == NULL)
			row.domain = "";
		if(sqlite3_column_type(read_stmt, 5) == SQLITE_TEXT &&
		   sqlite3_column_bytes(read_stmt, 5) > 0)
			row.upstream = (const char*)sqlite3_column_text(read_stmt, 5); // f.forward
		row.reply = sqlite3_column_int(read_stmt, 7); // reply_type
		row.reply_time = sqlite3_column_double(read_stmt, 8); // reply_time
		row.dnssec = sqlite3_column_int(read_stmt, 9); // dnssec
		row.client_ip = (const char*)sqlite3_column_text(read_stmt, 10); // c.ip
		if(row.client_ip == NULL)
			row.client_ip = "";
		if(sqlite3_column_type(read_stmt, 11) == SQLITE_TEXT && sqlite3_column_bytes(read_stmt, 11) > 0)
			row.client_name = (const char*)sqlite3_column_text(read_stmt, 11); // c.name

		// Apply possible domain and client regex filters to Query Log
		if(qlog_domain_excluded(req, row.domain) ||
		   qlog_client_excluded(req, row.client_ip, row.client_name))
		{
			regex_skipped++;
			continue;
		}

		// Regex exclusions have to count every surviving row, not only the page
		if(!count_in_sql)
		{
			counted++;
			if(!paginate && counted <= req->start)
				continue;
			if(added >= (unsigned int)req->length)
			{
				if(!req->filtering)
					break;
				continue;
			}
		}

		// Add list_id if it exists
		row.has_list_id = sqlite3_column_type(read_stmt, 13) == SQLITE_INTEGER;
		row.list_id = sqlite3_column_int(read_stmt, 13); // list_id
		// Add EDE code, -1 for none as query_get_ede() reports it. Rows
		// stored before the column existed have NULL there
		row.ede = sqlite3_column_type(read_stmt, 14) == SQLITE_INTEGER ?
		          sqlite3_column_int(read_stmt, 14) : -1; // ede
		// CNAME information for the CNAME blocking statuses
		if(row.status == QUERY_GRAVITY_CNAME || row.status == QUERY_REGEX_CNAME ||
		   row.status == QUERY_DENYLIST_CNAME)
			row.cname = (const char*)sqlite3_column_text(read_stmt, 12); // a.content

		const int ret = add_query_item(api, queries, &row);
		if(ret != 0)
		{
			sqlite3_finalize(read_stmt);
			sqlite3_finalize(count_stmt);
			return ret;
		}
		added++;
		if(count_in_sql && added >= (unsigned int)req->length)
			break;
	}
	log_web_debug(DEBUG_API, "Sending %u queries (counted %u, skipped %u)",
	              added, counted, regex_skipped);

	// Finalize statements
	sqlite3_finalize(read_stmt);
	sqlite3_finalize(count_stmt);
	if(rc != SQLITE_DONE && rc != SQLITE_ROW)
		return send_json_error(api, 500, "internal_error", "Failed to read queries", sqlite3_errstr(rc));

	*records = counted;
	return 0;
}

int api_queries(struct ftl_conn *api)
{
	// Exit before processing any data if requested via config setting
	if(config.misc.privacylevel.v.privacy_level >= PRIVACY_MAXIMUM)
	{
		// Same keys as the regular reply below, with nothing to show:
		// there are no queries available, send NULL cursor and zero counts
		cJSON *json = JSON_NEW_OBJECT();
		cJSON *queries = JSON_NEW_ARRAY();
		JSON_ADD_ITEM_TO_OBJECT(json, "queries", queries);
		JSON_ADD_NULL_TO_OBJECT(json, "cursor");
		JSON_ADD_NUMBER_TO_OBJECT(json, "recordsTotal", 0);
		JSON_ADD_NUMBER_TO_OBJECT(json, "recordsFiltered", 0);
		int draw = 0;
		if(api->request->query_string != NULL)
			get_int_var(api->request->query_string, "draw", &draw);
		JSON_ADD_NUMBER_TO_OBJECT(json, "draw", draw);
		JSON_ADD_NUMBER_TO_OBJECT(json, "earliest_timestamp", 0.0);
		JSON_ADD_NUMBER_TO_OBJECT(json, "earliest_timestamp_disk", 0.0);
		JSON_SEND_OBJECT(json);
	}

	struct qlog_request req = { 0 };

	// On-disk database lookup requested?
	if(api->request->query_string != NULL)
		get_bool_var(api->request->query_string, "disk", &req.disk);

	// Choose the source once. The import may finish during this request.
	const bool from_shm = !req.disk && db_import_done;
	if(!req.disk && !from_shm)
		get_import_window(&req.window_from, &req.window_until, &req.ignore_localhost);
	// Read before the snapshot below is opened, so no database lock is held
	// while waiting for the SHM lock
	const sqlite3_int64 last_id = shm_last_query_id();
	sqlite3_int64 largest_db_index = -1, recordsTotal = 0, newer = 0;
	double earliest_timestamp_disk = 0.0;
	sqlite3 *db = NULL;
	unsigned int records = 0;
	cJSON *queries = NULL;
	int ret = parse_queries_request(api, &req);
	if(ret == 0 && from_shm)
	{
		shm_query_log_counts(&largest_db_index, &recordsTotal);
		get_db_info(true, NULL, &earliest_timestamp_disk);
	}
	else if(ret == 0)
	{
		db = dbopen(true, false);
		if(db == NULL)
			ret = send_json_error(api, 500, "database_error", "Could not read from the long-term database", NULL);
		else
			ret = sql_query_log_counts(api, &req, db, &largest_db_index, &recordsTotal, &earliest_timestamp_disk, &newer);
	}

	// Any ID assigned so far is a valid cursor. The selected log can end
	// below it, e.g., after a flush or when the query is not on disk yet
	if(ret == 0 && req.cursor_set && (req.cursor > INT64_MAX ||
	   ((int64_t)req.cursor > largest_db_index && (int64_t)req.cursor > last_id)))
		ret = send_json_error(api, 400, "bad_request", "Requested cursor is invalid",
		                      "Cursor larger than largest database index");
	if(!req.cursor_set)
		req.cursor = (uint64_t)largest_db_index;

	if(ret == 0 && (queries = JSON_NEW_ARRAY()) == NULL)
	{
		send_http_internal_error(api);
		ret = 500;
	}
	if(ret == 0 && from_shm)
		ret = queries_from_shm(api, &req, queries, &records);
	else if(ret == 0)
		ret = queries_from_sql(api, &req, db, queries, &records);
	if(db != NULL)
		dbclose(&db);

	// Release the compiled regexes
	free_filter_regex(req.regex_domains, req.N_regex_domains);
	free_filter_regex(req.regex_clients, req.N_regex_clients);
	if(ret != 0)
	{
		if(queries != NULL)
			cJSON_Delete(queries);
		return ret;
	}


	cJSON *json = JSON_NEW_OBJECT();
	JSON_ADD_ITEM_TO_OBJECT(json, "queries", queries);

	if(largest_db_index < 0 && !req.cursor_set)
	{
		JSON_ADD_NULL_TO_OBJECT(json, "cursor");
	}
	else
	{
		// Repeat the requested cursor or send the newest ID of this source.
		log_web_debug(DEBUG_API, "Sending cursor %"PRIu64, req.cursor);
		JSON_ADD_NUMBER_TO_OBJECT(json, "cursor", req.cursor);
	}

	// DataTables specific properties
	JSON_ADD_NUMBER_TO_OBJECT(json, "recordsTotal", recordsTotal);
	// The total on disk can lag behind the rows just written
	const sqlite3_int64 available = req.filtering || (from_shm && req.cursor_set) ? records :
	                                recordsTotal > newer ? recordsTotal - newer : 0;
	JSON_ADD_NUMBER_TO_OBJECT(json, "recordsFiltered", available);
	JSON_ADD_NUMBER_TO_OBJECT(json, "draw", req.draw);

	// Add earliest timestamp in memory
	// A page served from the import window keeps its lower bound even
	// if the import completed between the count and the page.
	double earliest_timestamp_mem = req.window_from;
	if(req.disk || from_shm)
		get_db_info(false, NULL, &earliest_timestamp_mem);
	JSON_ADD_NUMBER_TO_OBJECT(json, "earliest_timestamp", earliest_timestamp_mem);

	JSON_ADD_NUMBER_TO_OBJECT(json, "earliest_timestamp_disk", earliest_timestamp_disk);

	JSON_SEND_OBJECT(json);
}

// Release the regexes compiled by compile_filter_regex()
void free_filter_regex(regex_t *regex, const unsigned int N_regex)
{
	if(N_regex == 0)
		return;

	for(unsigned int i = 0; i < N_regex; i++)
		regfree(&regex[i]);

	free(regex);
}

// Returns whether any regex was compiled, i.e. whether filtering is in effect.
//
// A caller that can carry an HTTP status passes ret, and a failure then answers
// the request and reports the code it sent through it. Answering without that
// is not allowed: a caller which cannot propagate the code - get_top_domains()
// and get_top_clients() return a cJSON object, not a status - would go on to
// send a second body on the same connection. Those pass NULL, and a failure is
// logged and treated as "no filtering" instead.
static bool compile_filter_regex_json(struct ftl_conn *api, const char *path, cJSON *json,
                                      regex_t **regex, unsigned int *N_regex, int *ret)
{
	if(ret != NULL)
		*ret = 0;

	const int N = cJSON_GetArraySize(json);
	if(N < 1)
		return false;

	// Allocate memory for the regex array. N is the upper bound; empty or
	// invalid entries are skipped below, so the number actually compiled
	// (reported via *N_regex) may be smaller.
	*regex = calloc(N, sizeof(regex_t));
	if(*regex == NULL)
	{
		if(ret != NULL)
			*ret = send_json_error(api, 500,
			                       "internal_error",
			                       "Internal server error, failed to allocate memory for regex array",
			                       NULL);
		else
			log_web(LOG_ERR, "Cannot allocate regex array for %s", path);

		return false;
	}

	// Compile regexes
	unsigned int i = 0;
	cJSON *filter = NULL;
	cJSON_ArrayForEach(filter, json)
	{
		// Skip non-string, invalid and empty values
		if(!cJSON_IsString(filter) || filter->valuestring == NULL || strlen(filter->valuestring) == 0)
		{
			log_web(LOG_WARNING, "Skipping invalid regex at %s.%u", path, i);
			continue;
		}

		// Compile regex. A value from a hand-edited pihole.toml has not
		// been through the validator
		const char *too_complex = regex_too_complex(filter->valuestring);
		int rc = too_complex == NULL ?
		         regcomp(&(*regex)[i], filter->valuestring, REG_EXTENDED | REG_ICASE | REG_NOSUB) :
		         REG_ESPACE;
		const char *unsupported = rc == 0 ? filter_regex_unsupported(&(*regex)[i]) : NULL;
		if(unsupported != NULL)
		{
			regfree(&(*regex)[i]);
			rc = REG_BADPAT;
		}
		if(rc != 0)
		{
			// Failed to compile regex
			char errbuf[1024] = { 0 };
			if(too_complex != NULL || unsupported != NULL)
				snprintf(errbuf, sizeof(errbuf), "%s", too_complex != NULL ? too_complex : unsupported);
			else
				regerror(rc, &(*regex)[i], errbuf, sizeof(errbuf));
			log_web(LOG_ERR, "Failed to compile regex \"%s\": %s",
			        filter->valuestring, errbuf);

			// Release the regexes compiled so far and the array itself
			// before returning so the partially-built array does not leak
			for(unsigned int j = 0; j < i; j++)
				regfree(&(*regex)[j]);
			free(*regex);
			*regex = NULL;
			*N_regex = 0;

			if(ret != NULL)
				*ret = send_json_error(api, 400,
				                       "bad_request",
				                       "Failed to compile regex",
				                       filter->valuestring);

			return false;
		}

		i++;
	}

	// Only the first i slots were actually compiled; skipped (empty or
	// invalid) entries leave zero-initialized regex_t slots behind. Report
	// the real count so the caller never runs regexec()/regfree() over an
	// uncompiled slot, whose NULL program pointer would crash the daemon
	// (and, since one process serves DNS, take resolution down with it).
	*N_regex = i;

	// If no valid regex remained, drop the unused allocation and report that
	// no filtering is in effect for this list.
	if(i == 0)
	{
		free(*regex);
		*regex = NULL;
		return false;
	}

	// We are filtering, so we have to continue to step over the
	// remaining rows to get the correct number of total records
	return true;
}

// Compile the regexes of the string array config item into *regex. A config
// change frees the previous arrays under the SHM lock, so the array is copied
// under it rather than read from the live config while it may be replaced
bool compile_filter_regex(struct ftl_conn *api, const struct conf_item *item,
                          regex_t **regex, unsigned int *N_regex, int *ret)
{
	lock_shm();
	cJSON *json = cJSON_Duplicate(item->v.json, true);
	unlock_shm();

	const bool filtering = compile_filter_regex_json(api, item->k, json, regex, N_regex, ret);
	cJSON_Delete(json);
	return filtering;
}
