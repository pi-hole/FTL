/* Pi-hole: A black hole for Internet advertisements
*  (c) 2019 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  Common HTTP server routines
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */

#include "FTL.h"
#include "webserver/http-common.h"
#include "config/config.h"
#include "log.h"
#include "webserver/json_macros.h"
// no_password_hint
#include "api/api.h"
// password_is_set()
#include "config/password.h"
// cluster_response_signature()
#include "cluster/auth.h"
// cluster_node_id()
#include "cluster/sync.h"
// UINT_MAX
#include <limits.h>
// isfinite()
#include <math.h>

// Thread-local to prevent races between concurrent civetweb worker threads.
// Each request is handled entirely within a single thread, so the buffer is
// written by the API handler and then read by send_additional_header() in
// the same thread.
_Thread_local char pi_hole_extra_headers[PIHOLE_HEADERS_MAXLEN] = { 0 };

// Provides a compile-time flag for JSON formatting
// This should never be needed as all modern browsers
// typically contain a JSON explorer
// This string needs to be freed after using it
char *json_formatter(const cJSON *object)
{
	if(config.webserver.api.prettyJSON.v.b)
	{
		/* Exemplary output:
		{
			"queries in database":	70,
			"database filesize":	49152,
			"SQLite version":	"3.30.1"
		}
		*/
		return cJSON_Print(object);
	}
	else
	{
		/* Exemplary output
		{"queries in database":70,"database filesize":49152,"SQLite version":"3.30.1"}
		*/
		return cJSON_PrintUnformatted(object);
	}
}

int send_http(struct ftl_conn *api, const char *mime_type,
              const char *msg)
{
	const size_t len = strlen(msg);
	send_http_ok_signed(api, mime_type, msg, len);
	return mg_write(api->conn, msg, len);
}

// The header block of a successful answer. An answer to a peer of our cluster
// carries a signature over what it says: the peers decide who runs DHCP and
// whose lists to take from these answers, so being able to make one up would be
// enough to move the DHCP server or to hand a node somebody else's blocklists
void send_http_ok_signed(struct ftl_conn *api, const char *mime_type,
                         const char *body, const size_t len)
{
	char sig[CLUSTER_SIGLEN] = "";
	if(!cluster_response_signature(api, body, len, sig))
	{
		mg_send_http_ok(api->conn, mime_type, (long long)len);
		return;
	}

	char lenstr[32] = "";
	snprintf(lenstr, sizeof(lenstr), "%zu", len);

	mg_response_header_start(api->conn, 200);
	if(mime_type != NULL)
		mg_response_header_add(api->conn, "Content-Type", mime_type, -1);
	mg_response_header_add(api->conn, "Content-Length", lenstr, -1);
	mg_response_header_add(api->conn, CLUSTER_HDR_SIG, sig, -1);
	mg_response_header_add(api->conn, CLUSTER_HDR_BY, cluster_node_id(), -1);
	mg_response_header_send(api->conn);
}

int send_http_code(struct ftl_conn *api, const char *mime_type,
                   int code, const char *msg)
{
	if(api->held.active)
	{
		// Without memory for the copy, an internal error is sent
		api->held.msg = strdup(msg);
		api->held.code = api->held.msg != NULL ? code : 500;
		api->held.mime_type = mime_type;
		return 0;
	}

	// Payload will be sent with text/plain encoding due to
	// the first line being "Error <code>" by definition
	//return mg_send_http_error(conn, code, "%s", msg);
	my_send_http_error_headers(api->conn, code,
	                           mime_type,
	                           strlen(msg));

	// Codes 1xx, 204 and 304 are not allowed to have a body
	if(code < 200 || code == 204 || code == 304)
		return 0;

	return mg_write(api->conn, msg, strlen(msg));
}

int send_json_unauthorized(struct ftl_conn *api)
{
	// Without a password, only a refused browser request ends up here
	const bool no_password = !password_is_set();

	// Log API warnings only if debug.api is true
	return send_json_error_free(api, 401,
	                            "unauthorized",
	                            "Unauthorized",
	                            no_password ? (char*)no_password_hint : NULL, false,
	                            config.debug.api.v.b);
}

int send_json_error(struct ftl_conn *api, const int code,
                    const char *key, const char* message,
                    const char *hint)
{
	return send_json_error_free(api, code, key, message,
	                            (char*)hint, false, true);
}

int send_json_error_free(struct ftl_conn *api, const int code,
                         const char *key, const char* message,
                         char *hint, const bool free_hint, const bool log)
{
	// Codes 1xx, 204, and 304 are not allowed to have a body
	// Log to the logfile instead
	if(code < 200 || code == 204 || code == 304)
	{
		if(hint != NULL)
			log_web(LOG_WARNING, "API: %s (key: %s, hint: %s)", message, key, hint);
		else
			log_web(LOG_WARNING, "API: %s (key: %s)", message, key);

		return send_http_code(api, NULL, code, "");
	}

	if(log)
	{
		// Client errors (4xx) are routinely triggered by unauthenticated
		// or malformed requests. Logging them at WARNING level on every
		// request lets an attacker inflate the log file (and exhaust the
		// disk, e.g. an SD card) simply by flooding invalid requests, so
		// only record them at debug level. Rate-limit responses (429) are
		// kept at WARNING as a bounded, security-relevant signal (brute-
		// force attempts), as are genuine server errors (5xx).
		if(code >= 500 || code == 429)
		{
			if(hint != NULL)
				log_web(LOG_WARNING, "API: %s (key: %s, hint: %s)", message, key, hint);
			else
				log_web(LOG_WARNING, "API: %s (key: %s)", message, key);
		}
		else if(hint != NULL)
		{
			log_web_debug(DEBUG_API, "API: %s (key: %s, hint: %s)", message, key, hint);
		}
		else
		{
			log_web_debug(DEBUG_API, "API: %s (key: %s)", message, key);
		}
	}

	cJSON *error = JSON_NEW_OBJECT();
	JSON_REF_STR_IN_OBJECT(error, "key", key);
	JSON_REF_STR_IN_OBJECT(error, "message", message);
	if(hint != NULL)
		JSON_COPY_STR_TO_OBJECT(error, "hint", hint);
	else
		JSON_ADD_NULL_TO_OBJECT(error, "hint");
	if(free_hint && hint != NULL)
		free(hint);

	cJSON *json = JSON_NEW_OBJECT();
	JSON_ADD_ITEM_TO_OBJECT(json, "error", error);
	JSON_SEND_OBJECT_CODE(json, code);
}

int send_json_success(struct ftl_conn *api)
{
	cJSON *json = JSON_NEW_OBJECT();
	JSON_REF_STR_IN_OBJECT(json, "status", "success");
	JSON_SEND_OBJECT(json);
}

int send_http_internal_error(struct ftl_conn *api)
{
	if(api->capture != NULL)
		return 500;
	if(api->held.active)
	{
		api->held.code = 500;
		return 500;
	}
	return mg_send_http_error(api->conn, 500, "Internal server error");
}

// A client that does not read blocks the thread sending to it. Code that has to
// hold a lock across functions sending replies keeps the reply until the lock
// is released. Not for functions using JSON_SEND_OBJECT() or send_http()
void hold_reply(struct ftl_conn *api)
{
	api->held.active = true;
}

void send_held_reply(struct ftl_conn *api)
{
	api->held.active = false;
	if(api->held.msg != NULL)
	{
		send_http_code(api, api->held.mime_type, api->held.code, api->held.msg);
		free(api->held.msg);
		api->held.msg = NULL;
	}
	else if(api->held.code == 500)
		send_http_internal_error(api);
}

bool get_bool_var(const char *source, const char *var, bool *boolean)
{
	if(!source)
		return false;

	char buffer[16] = { 0 };
	const int ret = GET_VAR(var, buffer, source);
	if(ret == -1)
		return false; // Variable not found

	// else:
	if(strcasecmp(buffer, "true") == 0)
	{
		*boolean = true;
		return true;
	}
	else if(strcasecmp(buffer, "false") == 0)
	{
		*boolean = false;
		return true;
	}
	// else: error
	log_web(LOG_WARNING, "Cannot parse parameter %s in query string: \"%s\" is neither \"true\" nor \"false\"", var, buffer);
	return false;
}

static bool get_int64_var_msg(const char *source, const char *var, int64_t *num, const char **msg)
{
	if(!source)
		return false;

	char buffer[128] = { 0 };
	const int ret = GET_VAR(var, buffer, source);
	if(ret < 1)
	{
		if(ret == -1)
			*msg = NULL; // Variable not found
		else if(ret == -2)
			*msg = "Internal error: destination buffer too small to hold the decoded value";
		else // ret == 0
			*msg = "Parameter empty";
		return false;
	}

	// Try to get the value
	char *endptr = NULL;
	errno = 0;
#if __BITS_PER_LONG == 64
	const int64_t val = strtol(buffer, &endptr, 10);
#else
	const int64_t val = strtoll(buffer, &endptr, 10);
#endif
	// Error checking
	if ((errno == ERANGE && (val == INT64_MAX || val == INT64_MIN)) ||
	    (errno != 0 && val == 0))
	{
		*msg = strerror(errno);
		return false;
	}

	if (endptr == buffer)
	{
		*msg = "No digits were found";
		return false;
	}

	// Otherwise: success
	*num = val;
	return true;
}

bool get_uint64_var_msg(const char *source, const char *var, uint64_t *num, const char **msg)
{
	if(!source)
		return false;

	char buffer[128] = { 0 };
	const int ret = GET_VAR(var, buffer, source);
	if(ret < 1)
	{
		if(ret == -1)
			*msg = NULL; // Variable not found
		else if(ret == -2)
			*msg = "Internal error: destination buffer too small to hold the decoded value";
		else // ret == 0
			*msg = "Parameter empty";
		return false;
	}

	// Try to get the value
	char *endptr = NULL;
	errno = 0;
#if __BITS_PER_LONG == 64
	const uint64_t val = strtoul(buffer, &endptr, 10);
#else
	const uint64_t val = strtoull(buffer, &endptr, 10);
#endif

	// Error checking
	if ((errno == ERANGE && val == UINT64_MAX) ||
	    (errno != 0 && val == 0))
	{
		*msg = strerror(errno);
		return false;
	}

	if (endptr == buffer)
	{
		*msg = "No digits were found";
		return false;
	}

	// Otherwise: success
	*num = val;
	return true;
}

bool get_int_var_msg(const char *source, const char *var, int *num, const char **msg)
{
	if(!source)
		return false;

	int64_t val = 0;
	if(!get_int64_var_msg(source, var, &val, msg))
		return false;

	if(val > (int64_t)INT_MAX)
	{
		*msg = "Specified integer too large, maximum allowed number is "  xstr(INT_MAX);
		return false;
	}

	if(val < (int64_t)INT_MIN)
	{
		*msg = "Specified integer too negative, minimum allowed number is "  xstr(INT_MIN);
		return false;
	}

	*num = (int)val;
	return true;
}

bool get_int_var(const char *source, const char *var, int *num)
{
	if(!source)
		return false;

	const char *msg = NULL;
	const bool result = get_int_var_msg(source, var, num, &msg);
	// We don't log an error here if msg == NULL, because it's perfectly valid
	// for a parameter to be missing
	if(!result && msg != NULL)
		log_web(LOG_WARNING, "Cannot parse integer parameter %s in query string: %s", var, msg);
	return result;
}

bool get_uint_var_msg(const char *source, const char *var, unsigned int *num, const char **msg)
{
	int64_t val = 0;
	if(!get_int64_var_msg(source, var, &val, msg))
		return false;

	if(val > (int64_t)UINT_MAX)
	{
		*msg = "Specified integer too large, maximum allowed number is "  xstr(UINT_MAX);
		return false;
	}

	if(val < 0)
	{
		*msg = "Specified integer negative, this is not allowed";
		return false;
	}

	*num = (unsigned int)val;
	return true;
}

bool get_uint_var(const char *source, const char *var, unsigned int *num)
{
	const char *msg = NULL;
	if(!source)
		return false;
	const bool result = get_uint_var_msg(source, var, num, &msg);
	// We don't log an error here if msg == NULL, because it's perfectly valid
	// for a parameter to be missing
	if(!result && msg != NULL)
		log_web(LOG_WARNING, "Cannot parse unsigned integer parameter %s in query string: %s", var, msg);
	return result;
}

bool get_double_var_msg(const char *source, const char *var, double *num, const char **msg)
{
	if(!source)
		return false;

	char buffer[128] = { 0 };
	const int ret = GET_VAR(var, buffer, source);
	if(ret < 1)
	{
		if(ret == -1)
			*msg = NULL; // Variable not found
		else if(ret == -2)
			*msg = "Internal error: destination buffer too small to hold the decoded value";
		else // ret == 0
			*msg = "Parameter empty";
		return false;
	}

	// Try to get the value
	char *endptr = NULL;
	errno = 0;
	const double val = strtod(buffer, &endptr);

	// Error checking
	if (errno != 0)
	{
		*msg = strerror(errno);
		return false;
	}

	// A timestamp must be one finite decimal number. In particular,
	// strtod() accepts the year at the start of an ISO date on its own.
	if(endptr != buffer + ret || !isfinite(val) || strspn(buffer, "+-0123456789.eE") != (size_t)ret)
	{
		*msg = "Expected a decimal number";
		return false;
	}

	*num = val;
	return true;
}

bool get_double_var(const char *source, const char *var, double *num)
{
	const char *msg = NULL;
	if(!source)
		return false;
	const bool result = get_double_var_msg(source, var, num, &msg);
	// We don't log an error here if msg == NULL, because it's perfectly valid
	// for a parameter to be missing
	if(!result && msg != NULL)
		log_web(LOG_WARNING, "Cannot parse double parameter %s in query string: %s", var, msg);
	return result;
}

int get_string_var(const char *source, const char *var, char *dest, size_t dest_len)
{
	if(!source)
		return -1;

	// Allocate a temporary buffer to store the possibly URI-encoded value
	// of the variable. We use the real destination later to store the
	// decoded value. The decoded value will always be shorter than the
	// encoded value, so using the same length is fine.
	char *tempbuf = calloc(dest_len, sizeof(char));
	if(!tempbuf)
	{
		log_web(LOG_ERR, "get_string_var: Out of memory");
		return -1;
	}

	// Extract value of the particular variable. mg_get_var() already
	// URL-decodes what it returns, so this must not decode it a second time:
	// a value that legitimately contains a percent sign, or a space that
	// arrived as '+', comes back from the second pass as -1 and the caller
	// silently drops the filter
	int len = mg_get_var(source, strlen(source), var, tempbuf, dest_len);

	if(len > 0)
	{
		// Copy rather than decode. The temporary buffer is still needed:
		// mg_get_var() wants a buffer of its own and dest may be shorter
		// than dest_len suggests to it
		if((size_t)len >= dest_len)
			len = (int)dest_len - 1;

		memcpy(dest, tempbuf, len);
		dest[len] = '\0';
	}

	// Free the temporary buffer, the value is now stored in dest
	free(tempbuf);

	// Return the length of the decoded string
	return len;
}

// Copy a query string, or a log line containing one, with the value of every
// sid parameter masked so a session ID never ends up in a log
char *mask_sid(const char *str)
{
	if(str == NULL)
		return NULL;

	char *masked = strdup(str);
	if(masked == NULL)
		return NULL;

	// Keys are matched like mg_get_var() does, a raw query string has
	// neither '&' nor ' ' inside a value
	for(char *p = masked; *p != '\0'; p++)
	{
		if((p == masked || p[-1] == '?' || p[-1] == '&') &&
		   strncasecmp(p, "sid=", 4) == 0)
		{
			for(p += 4; *p != '\0' && *p != '&' && *p != ' '; p++)
				*p = '*';
			if(*p == '\0')
				break;
		}
	}

	return masked;
}

const char* startsWith(const char *path, struct ftl_conn *api)
{
	// We use local_uri_raw here to get the unescaped URI, see
	// https://github.com/civetweb/civetweb/pull/975
	if(strncmp(path, api->request->local_uri_raw, strlen(path)) == 0)
		if(api->request->local_uri_raw[strlen(path)] == '/')
		{
			// Path match with argument after ".../"
			if(api->action_path != NULL)
				free(api->action_path);
			api->action_path = strdup(api->request->local_uri_raw);
			// Returning NULL reads as "route did not match", which yields a
			// 404 instead of dereferencing the failed allocation right below
			if(api->action_path == NULL)
				return NULL;
			api->action_path[strlen(path)] = '\0';
			return api->request->local_uri_raw + strlen(path) + 1u;
		}
		else if(strlen(path) == strlen(api->request->local_uri_raw))
		{
			// Path match directly, no argument
			if(api->action_path != NULL)
				free(api->action_path);
			api->action_path = strdup(api->request->local_uri_raw);
			if(api->action_path == NULL)
				return NULL;
			return "";
		}
		else
		{
			// Further components in URL, assume this did't match, e.g.
			// /api/domains/regex[123].com
			return NULL;
		}
	else
		// Path does not match
		return NULL;
}

bool http_get_cookie_int(struct ftl_conn *api, const char *cookieName, int *i)
{
	// Maximum cookie length is 4KB
	char cookieValue[4096];
	const char *cookie = mg_get_header(api->conn, "Cookie");
	if(mg_get_cookie(cookie, cookieName, cookieValue, sizeof(cookieValue)) > 0)
	{
		*i = atoi(cookieValue);
		return true;
	}
	return false;
}

bool http_get_cookie_str(struct ftl_conn *api, const char *cookieName, char *str, size_t str_size)
{
	const char *cookie = mg_get_header(api->conn, "Cookie");
	if(mg_get_cookie(cookie, cookieName, str, str_size) > 0)
	{
		return true;
	}
	return false;
}

enum http_method __attribute__((pure)) http_method(struct mg_connection *conn)
{
	const struct mg_request_info *request = mg_get_request_info(conn);
	if(strcmp(request->request_method, "GET") == 0)
		return HTTP_GET;
	else if(strcmp(request->request_method, "DELETE") == 0)
		return HTTP_DELETE;
	else if(strcmp(request->request_method, "PUT") == 0)
		return HTTP_PUT;
	else if(strcmp(request->request_method, "POST") == 0)
		return HTTP_POST;
	else if(strcmp(request->request_method, "PATCH") == 0)
		return HTTP_PATCH;
	else if(strcmp(request->request_method, "OPTIONS") == 0)
		return HTTP_OPTIONS;
	else
		return HTTP_UNKNOWN;
}

const char * __attribute__((const)) get_http_method_str(const enum http_method method)
{
	switch(method)
	{
		case HTTP_GET:
			return "GET";
		case HTTP_DELETE:
			return "DELETE";
		case HTTP_PUT:
			return "PUT";
		case HTTP_POST:
			return "POST";
		case HTTP_PATCH:
			return "PATCH";
		case HTTP_OPTIONS:
			return "OPTIONS";
		case HTTP_UNKNOWN: // fall through
		default:
			return "UNKNOWN";
	}
}

// Does this request carry a body at all? civetweb leaves content_length at -1
// both for a request that announced no length and for a chunked one, so the
// encoding header has to be read as well - the same test civetweb makes before
// it sets is_chunked, and it has already rejected any other encoding with a 400
static bool payload_expected(struct ftl_conn *api)
{
	if(api->request->content_length > 0)
		return true;

	const char *encoding = mg_get_header(api->conn, "Transfer-Encoding");
	return encoding != NULL && strcasecmp(encoding, "identity") != 0;
}

bool read_and_parse_payload(struct ftl_conn *api)
{
	// Most requests are bodyless - every GET a dashboard polls - and those
	// need no buffer at all
	if(!payload_expected(api))
		return true;

	// A peer's push carries whole items, and dns.hosts on its own outgrows
	// what any other request needs. Only a sender that has signed a request
	// here before gets the larger buffer, as the signature over these bytes
	// can only be checked once they have all been read
	const bool cluster_push = api->method == HTTP_PATCH &&
	                          strcmp(api->request->local_uri_raw, "/api/config") == 0 &&
	                          cluster_push_plausible(api);
	const size_t max = cluster_push ? CLUSTER_MAX_PUSH_BYTES : MAX_PAYLOAD_BYTES;

	api->payload.raw = calloc(max, sizeof(char));
	if(api->payload.raw == NULL)
		return false;

	// Read payload. mg_read() reports a read error as a negative number,
	// which must not reach the unsigned payload size - it would wrap and
	// read as a payload too large to handle
	const int nread = mg_read(api->conn, api->payload.raw, max - 1);
	if (nread < 0)
	{
		log_web_debug(DEBUG_API, "Error reading payload");
		return true;
	}

	api->payload.size = (long unsigned int)nread;
	if (api->payload.size < 1)
	{
		log_web_debug(DEBUG_API, "Received no payload");
		return true;
	}
	else if (api->payload.size >= max - 1)
	{
		// If we reached the upper limit of payload size, we have likely
		// truncated the payload. The only reasonable thing to do here is to
		// discard the payload altogether. This runs before authentication,
		// so it is logged at debug level only.
		log_web_debug(DEBUG_API, "API: Received too large payload - DISCARDING");
		return true;
	}

	// Debug output of received payload (if enabled)
	log_web_debug(DEBUG_API, "Received payload with size: %lu", api->payload.size);

	// Terminate string
	api->payload.raw[api->payload.size] = '\0';

	// Set flag to indicate that we have a payload
	api->payload.avail = true;

	// Try to parse possibly existing JSON payload
	api->payload.json = cJSON_ParseWithOpts(api->payload.raw, &api->payload.json_error, 0);

	return true;
}

// Escape a string to mask HTML special characters, the resulting string is
// always allocated and must be freed (unless NULL is returned)
// See https://www.w3.org/International/questions/qa-escapes#use
char *__attribute__((malloc)) escape_html(const char *string)
{
	// If the string is NULL, return NULL
	if(string == NULL)
		return NULL;

	// Allocate memory for escaped string
	char *escaped = calloc(strlen(string) * 6 + 1, sizeof(char));
	if(!escaped)
		return NULL;

	// Iterate over string and escape special characters
	char *ptr = escaped;
	for(const char *c = string; *c != '\0'; c++)
	{
		switch(*c)
		{
			case '&':
				strcpy(ptr, "&amp;");
				ptr += 5;
				break;
			case '<':
				strcpy(ptr, "&lt;");
				ptr += 4;
				break;
			case '>':
				strcpy(ptr, "&gt;");
				ptr += 4;
				break;
			case '"':
				strcpy(ptr, "&quot;");
				ptr += 6;
				break;
			case '\'':
				strcpy(ptr, "&apos;");
				ptr += 6;
				break;
			default:
				*ptr = *c;
				ptr++;
				break;
		}
	}
	*ptr = '\0';

	return escaped;
}

// Check if the payload is valid JSON, if not send an error response with the
// appropriate status code. If the payload is NULL, send a 400 Bad Request
// response with a hint that no payload was received. If the payload is not
// valid JSON, send a 400 Bad Request response with a hint that the payload is
// invalid JSON.
int check_json_payload(struct ftl_conn *api)
{
	if (api->payload.json == NULL)
	{
		if (api->payload.json_error == NULL)
			return send_json_error(api, 400,
			                       "bad_request",
			                       "No request body data",
			                       NULL);
		else
			return send_json_error(api, 400,
			                       "bad_request",
			                       "Invalid request body data (no valid JSON), error at hint",
			                       api->payload.json_error);
	}

	// All okay
	return 0;
}

// Black magic at work here: We build a JSON array from the group_concat result
// delivered from the database, parse it as valid array and append it as row to
// the data
int parse_groupIDs(struct ftl_conn *api, tablerow *table, cJSON *row)
{
	const size_t buflen = strlen(table->group_ids) + 3u;
	char *group_ids_str = calloc(buflen, sizeof(char));
	if(group_ids_str == NULL)
	{
		return send_json_error(api, 500, // 500 Internal Server Error
		                       "out_of_memory",
		                       "Out of memory",
		                       NULL);
	}
	group_ids_str[0] = '[';
	strcpy(group_ids_str+1u , table->group_ids);
	group_ids_str[buflen-2u] = ']';
	group_ids_str[buflen-1u] = '\0';
	const char *json_error = NULL;
	cJSON *group_ids = cJSON_ParseWithOpts(group_ids_str, &json_error, false);
	free(group_ids_str);
	if(group_ids == NULL)
	{
		// Error parsing group_ids, substitute empty array
		// Note: This should never happen as the database's aggregate
		//       function should always return a valid JSON array
		log_web(LOG_ERR, "Error parsing group_ids, error at: %.20s", json_error);
		JSON_ADD_ITEM_TO_OBJECT(row, "groups", JSON_NEW_ARRAY());
	}
	else
	{
		JSON_ADD_ITEM_TO_OBJECT(row, "groups", group_ids);
	}

	// Success
	return 0;
}

// Escape a string to mask JSON special characters, the resulting string is
// always allocated and must be freed (unless NULL is returned)
// See https://tools.ietf.org/html/rfc8259#section-7
char *__attribute__((malloc)) escape_json(const char *string)
{
	// If the string is NULL, return NULL
	if(string == NULL)
		return NULL;

	// Create a cJSON object (reference, no copy) from the string string
	cJSON *json = cJSON_CreateStringReference(string);
	if(json == NULL)
		return NULL;

	// Get the string representation of the cJSON object. This allocates
	// memory for the string which needs to be free'd later on
	char *namep = cJSON_PrintUnformatted(json);

	// Free cJSON object
	cJSON_Delete(json);

	// Return the JSON escaped string
	return namep;
}

// Remove duplicates from a cJSON array
// Remove duplicate string entries from a JSON array in place.
// Walks the underlying linked list directly and deletes duplicates by pointer.
// This avoids the O(index) cJSON_GetArrayItem()/cJSON_GetArraySize() calls that
// turned the nested scan into O(n^3); it is now O(n^2). The duplicate is always
// located after the current outer item, so deleting it never invalidates the
// outer traversal, and the inner "next" pointer is saved before the deletion.
void cJSON_unique_array(cJSON *array)
{
	// Check if the array is an array
	if(!cJSON_IsArray(array))
		return;

	for(cJSON *outer_item = array->child; outer_item != NULL; outer_item = outer_item->next)
	{
		// Check if the item is a string
		if (!cJSON_IsString(outer_item))
			continue;

		// Check for duplicates in the remainder of the array
		cJSON *inner_item = outer_item->next;
		while(inner_item != NULL)
		{
			// Remember the next item before a possible deletion
			cJSON *next = inner_item->next;
			if(cJSON_IsString(inner_item) &&
			   strcmp(outer_item->valuestring, inner_item->valuestring) == 0)
				cJSON_Delete(cJSON_DetachItemViaPointer(array, inner_item));
			inner_item = next;
		}
	}
}
