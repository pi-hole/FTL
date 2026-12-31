/* Pi-hole: A black hole for Internet advertisements
*  (c) 2019 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  API routes
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */

#include "FTL.h"
// atomic_uint
#include <stdatomic.h>
// struct mg_connection
#include "webserver/civetweb/civetweb.h"
#include "webserver/http-common.h"
#include "webserver/json_macros.h"
#include "api.h"
#include "shmem.h"
// exit_code
#include "signals.h"
// struct config
#include "config/config.h"

static int api_endpoints(struct ftl_conn *api);

static struct {
	const char *uri;
	const char *parameters;
	int (*func)(struct ftl_conn *api);
	struct api_options opts;
	bool require_auth;
	enum http_method methods;
} api_request[] = {
	// URI                                      ARGUMENTS                     FUNCTION                               OPTIONS                                        AUTH   ALLOWED METHODS
	//                                                                                                               flags             fifo ID
	// Note: The order of appearance matters here, more specific URIs have to
	// appear *before* less specific URIs: 1. "/a/b/c", 2. "/a/b", 3. "/a"
	// Note: The list endpoints accept PUT and DELETE without the item in the
	// URI as well, naming it in "?item=" instead. The more specific row above
	// is what serves such a request, the methods are repeated on the row
	// without arguments so /api/endpoints reports the URI actually usable.
	{ "/api/mcp",                               "",                           api_mcp,                               { API_MCP, 0                                }, true,  HTTP_POST },
	{ "/api/auth/sessions",                     "",                           api_auth_sessions,                     { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/auth/session",                      "/{id}",                      api_auth_session_delete,               { API_PARSE_JSON, 0                         }, true,  HTTP_DELETE },
	{ "/api/auth/mcp",                          "",                           api_mcp_token,                         { API_FLAG_NONE, 0                          }, true,  HTTP_POST | HTTP_DELETE },
	{ "/api/auth/app",                          "",                           generateAppPw,                         { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/auth/totp",                         "",                           generateTOTP,                          { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/auth",                              "",                           api_auth,                              { API_PARSE_JSON, 0                         }, false, HTTP_GET | HTTP_POST | HTTP_DELETE },
	{ "/api/dns/blocking",                      "",                           api_dns_blocking,                      { API_PARSE_JSON, 0                         }, true,  HTTP_GET | HTTP_POST },
	{ "/api/clients/_suggestions",              "",                           api_client_suggestions,                { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/clients",                           "/{client}",                  api_list,                              { API_PARSE_JSON, 0                         }, true,  HTTP_GET | HTTP_PUT | HTTP_DELETE },
	{ "/api/clients",                           "",                           api_list,                              { API_PARSE_JSON, 0                         }, true,  HTTP_GET | HTTP_POST | HTTP_PUT | HTTP_DELETE },
	{ "/api/clients:batchDelete",               "",                           api_list,                              { API_PARSE_JSON | API_BATCHDELETE, 0       }, true,  HTTP_POST },
	{ "/api/domains",                           "/{type}/{kind}/{domain}",    api_list,                              { API_PARSE_JSON, 0                         }, true,  HTTP_GET | HTTP_PUT | HTTP_DELETE },
	{ "/api/domains",                           "/{type}/{kind}",             api_list,                              { API_PARSE_JSON, 0                         }, true,  HTTP_GET | HTTP_POST | HTTP_PUT | HTTP_DELETE },
	{ "/api/domains",                           "/{type}",                    api_list,                              { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/domains",                           "",                           api_list,                              { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/domains:batchDelete",               "",                           api_list,                              { API_PARSE_JSON | API_BATCHDELETE, 0       }, true,  HTTP_POST },
	{ "/api/search",                            "/{domain}",                  api_search,                            { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/groups",                            "/{name}",                    api_list,                              { API_PARSE_JSON, 0                         }, true,  HTTP_GET | HTTP_PUT | HTTP_DELETE },
	{ "/api/groups",                            "",                           api_list,                              { API_PARSE_JSON, 0                         }, true,  HTTP_GET | HTTP_POST | HTTP_PUT | HTTP_DELETE },
	{ "/api/groups:batchDelete",                "",                           api_list,                              { API_PARSE_JSON | API_BATCHDELETE, 0       }, true,  HTTP_POST },
	{ "/api/lists",                             "/{list}",                    api_list,                              { API_PARSE_JSON, 0                         }, true,  HTTP_GET | HTTP_PUT | HTTP_DELETE },
	{ "/api/lists",                             "",                           api_list,                              { API_PARSE_JSON, 0                         }, true,  HTTP_GET | HTTP_POST | HTTP_PUT | HTTP_DELETE },
	{ "/api/lists:batchDelete",                 "",                           api_list,                              { API_PARSE_JSON | API_BATCHDELETE, 0       }, true,  HTTP_POST },
	{ "/api/info/client",                       "",                           api_info_client,                       { API_PARSE_JSON, 0                         }, false, HTTP_GET },
	{ "/api/info/login",                        "",                           api_info_login,                        { API_PARSE_JSON, 0                         }, false, HTTP_GET },
	{ "/api/info/system",                       "",                           api_info_system,                       { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/info/database",                     "",                           api_info_database,                     { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/info/sensors",                      "",                           api_info_sensors,                      { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/info/host",                         "",                           api_info_host,                         { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/info/ftl",                          "",                           api_info_ftl,                          { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/info/version",                      "",                           api_info_version,                      { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/info/messages/count",               "",                           api_info_messages_count,               { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/info/messages",                     "/{message_id}",              api_info_messages,                     { API_PARSE_JSON, 0                         }, true,  HTTP_DELETE },
	{ "/api/info/messages",                     "",                           api_info_messages,                     { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/info/metrics",                      "",                           api_info_metrics,                      { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/logs/dnsmasq",                      "",                           api_logs,                              { API_PARSE_JSON, FIFO_DNSMASQ              }, true,  HTTP_GET },
	{ "/api/logs/ftl",                          "",                           api_logs,                              { API_PARSE_JSON, FIFO_FTL                  }, true,  HTTP_GET },
	{ "/api/logs/webserver",                    "",                           api_logs,                              { API_PARSE_JSON, FIFO_WEBSERVER            }, true,  HTTP_GET },
	{ "/api/history/clients",                   "",                           api_history_clients,                   { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/history/database/clients",          "",                           api_history_database_clients,          { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/history/database",                  "",                           api_history_database,                  { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/history",                           "",                           api_history,                           { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/queries/suggestions",               "",                           api_queries_suggestions,               { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/queries",                           "",                           api_queries,                           { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/stats/summary",                     "",                           api_stats_summary,                     { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/stats/query_types",                 "",                           api_stats_query_types,                 { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/stats/dns/findings",                "",                           api_stats_dns_findings,                { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/stats/dns/waiting",                 "",                           api_stats_dns_waiting,                 { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/stats/dns/impact",                  "",                           api_stats_dns_impact,                  { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/stats/dns",                         "",                           api_stats_dns,                         { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/stats/upstreams",                   "",                           api_stats_upstreams,                   { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/stats/top_domains",                 "",                           api_stats_top_domains,                 { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/stats/top_clients",                 "",                           api_stats_top_clients,                 { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/stats/recent_blocked",              "",                           api_stats_recentblocked,               { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/stats/database/top_domains",        "",                           api_stats_database_top_items,          { API_DOMAINS | API_PARSE_JSON, 0           }, true,  HTTP_GET },
	{ "/api/stats/database/top_clients",        "",                           api_stats_database_top_items,          { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/stats/database/summary",            "",                           api_stats_database_summary,            { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/stats/database/query_types",        "",                           api_stats_database_query_types,        { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/stats/database/upstreams",          "",                           api_stats_database_upstreams,          { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/config/_properties",                "",                           api_config_properties,                 { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/config",                            "",                           api_config,                            { API_PARSE_JSON, 0                         }, true,  HTTP_GET | HTTP_PATCH },
	{ "/api/config",                            "/{element}",                 api_config,                            { API_PARSE_JSON, 0                         }, true,  HTTP_GET | HTTP_PATCH },
	{ "/api/config",                            "/{element}/{value}",         api_config,                            { API_PARSE_JSON, 0                         }, true,  HTTP_DELETE | HTTP_PUT },
	{ "/api/network/gateway",                   "",                           api_network_gateway,                   { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/network/routes",                    "",                           api_network_routes,                    { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/network/interfaces",                "",                           api_network_interfaces,                { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/network/devices",                   "",                           api_network_devices,                   { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/network/devices",                   "/{device_id}",               api_network_devices,                   { API_PARSE_JSON, 0                         }, true,  HTTP_DELETE },
	{ "/api/endpoints",                         "",                           api_endpoints,                         { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/teleporter",                        "",                           api_teleporter,                        { API_FLAG_NONE, 0                          }, true,  HTTP_GET | HTTP_POST },
	{ "/api/dhcp/leases",                       "",                           api_dhcp_leases_GET,                   { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/dhcp/leases",                       "/{ip}",                      api_dhcp_leases_DELETE,                { API_PARSE_JSON, 0                         }, true,  HTTP_DELETE },
	{ "/api/action/gravity",                    "",                           api_action_gravity,                    { API_PARSE_JSON, 0                         }, true,  HTTP_POST },
	{ "/api/action/restartdns",                 "",                           api_action_restartDNS,                 { API_PARSE_JSON, 0                         }, true,  HTTP_POST },
	{ "/api/action/flush/logs",                 "",                           api_action_flush_logs,                 { API_PARSE_JSON, 0                         }, true,  HTTP_POST },
	{ "/api/action/flush/network",              "",                           api_action_flush_network,              { API_PARSE_JSON, 0                         }, true,  HTTP_POST },
	{ "/api/cluster/lists",                     "",                           api_cluster_lists,                     { API_FLAG_NONE, 0                          }, true,  HTTP_GET },
	{ "/api/cluster/leases",                    "",                           api_cluster_leases,                    { API_FLAG_NONE, 0                          }, true,  HTTP_GET },
	{ "/api/cluster/discover",                  "",                           api_cluster_discover,                  { API_FLAG_NONE, 0                          }, true,  HTTP_GET },
	{ "/api/cluster/enroll",                    "",                           api_cluster_enroll,                    { API_PARSE_JSON, 0                         }, true,  HTTP_POST },
	{ "/api/cluster/join",                      "",                           api_cluster_join,                      { API_PARSE_JSON, 0                         }, true,  HTTP_POST },
	{ "/api/cluster/leave",                     "",                           api_cluster_leave,                     { API_PARSE_JSON, 0                         }, true,  HTTP_POST },
	{ "/api/cluster/status",                    "",                           api_cluster_status,                    { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/padd",                              "",                           api_padd,                              { API_PARSE_JSON, 0                         }, true,  HTTP_GET },
	{ "/api/docs",                              "",                           api_docs,                              { API_PARSE_JSON, 0                         }, false, HTTP_GET },
};

// Only called with a fixed route from the MCP tool table, after authenticating
// the outer request. Reuse the handler and its options (e.g. API_DOMAINS).
int api_tool_call(struct ftl_conn *api, const char *route)
{
	if(!(api->opts.flags & API_MCP) || api->capture == NULL)
		return 401;

	for(unsigned int i = 0; i < ArraySize(api_request); i++)
	{
		if(strcmp(api_request[i].uri, route) == 0 &&
		   (api_request[i].methods & api->method) &&
		   (api_request[i].opts.flags & API_PARSE_JSON) && api_request[i].require_auth)
		{
			api->opts = api_request[i].opts;
			return api_request[i].func(api);
		}
	}
	return 404;
}

// Format the methods an endpoint accepts as an Allow header value, e.g.
// "GET, POST, OPTIONS". OPTIONS is answered for every endpoint by the handler
// itself, so it belongs in a header a client is meant to act on
static void format_allowed_methods(char *buffer, const size_t size, const enum http_method allowed)
{
	size_t len = 0;
	buffer[0] = '\0';
	for(enum http_method j = HTTP_GET; j <= HTTP_OPTIONS; j <<= 1)
	{
		if(!(allowed & j))
			continue;

		const int n = snprintf(buffer + len, size - len, "%s%s",
		                       len > 0 ? ", " : "", get_http_method_str(j));
		if(n < 0 || (size_t)n >= size - len)
			break;

		len += n;
	}
}

static atomic_uint active_requests = 0;

bool api_requests_active(void)
{
	return atomic_load(&active_requests) != 0;
}

static int handle_request(struct mg_connection *conn)
{
	// Prepare API info struct
	struct ftl_conn api = {
		conn,
		mg_get_request_info(conn),
		http_method(conn),
		NULL,
		NULL,
		NULL,
		API_AUTH_UNAUTHORIZED,
		double_time(),
		{ false, NULL, NULL, NULL, 0u },
		{ false },
		{ 0 },
		{ API_FLAG_NONE, 0 },
		NULL,
		{ false }
	};

	if(config.debug.api.v.b)
	{
		// The query string may carry a session ID
		char *query = mask_sid(api.request->query_string);
		log_web_debug(DEBUG_API, "Requested API URI: %s -> %s %s ? %s (Content-Type %s)",
		          api.request->remote_addr,
		          api.request->request_method,
		          api.request->local_uri_raw,
		          query,
		          mg_get_header(conn, "Content-Type"));
		if(query != NULL)
			free(query);
	}

	int ret = 0;

	// Loop over all API endpoints and check if the requested URI matches
	bool unauthorized = false;
	bool handler_ran = false;
	enum http_method allowed_methods = 0;
	for(unsigned int i = 0; i < ArraySize(api_request); i++)
	{
		// Check if the requested URI starts with the API endpoint
		if((api.item = startsWith(api_request[i].uri, &api)) != NULL)
		{
			// The MCP endpoint authenticates a dedicated bearer token instead of
			// creating, checking or refreshing a Pi-hole web session.
			if(api_request[i].opts.flags & API_MCP)
			{
				if(api.item[0] != '\0')
					break;
				ret = mcp_authorize(&api);
				if(ret != 0)
					break;
			}

			// The URI exists. Remember every method its rows accept, for
			// OPTIONS and for a 405. The rows describe the documented shapes
			// of a URI, not all a handler takes, so they are not told apart
			allowed_methods |= api_request[i].methods | HTTP_OPTIONS;

			// If this is an OPTIONS request, collecting the
			// methods is all there is to do here
			if(api.method == HTTP_OPTIONS)
				continue;

			// Check if the requested method is allowed
			if(!(api_request[i].methods & api.method))
				continue;

			// Copy options to API struct
			memcpy(&api.opts, &api_request[i].opts, sizeof(api.opts));

			if(api_request[i].opts.flags & API_PARSE_JSON)
			{
				// Read and try to parse payload. The buffer is
				// allocated in there, and only for a request that
				// actually carries a body
				if(!read_and_parse_payload(&api))
				{
					log_crit("Cannot handle API request %s %s: %s",
							api.request->request_method,
							api.request->local_uri_raw,
							strerror(ENOMEM));
					// Break (not return) so the cleanup block below runs
					ret = send_json_error(&api, 500,
					                      "internal_error",
					                      "Failed to allocate memory for payload",
					                      NULL);
					break;
				}
			}

			// Verify requesting client is allowed to see this resource
			if(api_request[i].require_auth && !(api.opts.flags & API_MCP) &&
			   check_client_auth(&api, true) == API_AUTH_UNAUTHORIZED)
			{
				unauthorized = true;
				break;
			}

			// A peer of our cluster reads what we publish about
			// ourselves and hands us its configuration. It has no
			// business anywhere else, so a stolen cluster secret
			// reads neither the password hashes in /api/config nor
			// the Teleporter archive that carries them. It can still
			// replace them while cluster.sync.credentials is on
			const bool cluster_read = api.method == HTTP_GET &&
			    strncmp(api.request->local_uri_raw, "/api/cluster/", sizeof("/api/cluster/") - 1) == 0 &&
			    strcmp(api.request->local_uri_raw, "/api/cluster/discover") != 0;
			const bool cluster_push = api.method == HTTP_PATCH &&
			    strcmp(api.request->local_uri_raw, "/api/config") == 0;
			if(api.session.used && api.session.cluster && !cluster_read && !cluster_push)
			{
				ret = send_json_error(&api, 403,
				                      "forbidden",
				                      "Cluster requests are confined to synchronization",
				                      "A peer reads /api/cluster and hands us its configuration through PATCH /api/config, and needs nothing beyond that");
				break;
			}

			// Call the API function and get the return code
			log_web_debug(DEBUG_API, "Processing %s %s in %s",
			          api.request->request_method,
			          api.request->local_uri_raw,
			          api_request[i].uri);
			handler_ran = true;
			ret = api_request[i].func(&api);
			log_web_debug(DEBUG_API, "Done");
			break;
		}
	}

	// Free memory allocated for action path (if allocated)
	if(api.action_path != NULL)
	{
		free(api.action_path);
		api.action_path = NULL;
	}

	// Free JSON-parsed payload memory (if allocated)
	if(api.payload.json != NULL)
	{
		cJSON_Delete(api.payload.json);
		api.payload.json = NULL;
	}

	// Free raw payload bytes
	if(api.payload.raw != NULL)
	{
		free(api.payload.raw);
		api.payload.raw = NULL;
	}

	// Check if we need to return with unauthorized payload
	if(unauthorized)
	{
		// Return with unauthorized payload
		// Do this only after having cleaned up above
		return send_json_unauthorized(&api);
	}

	// The HTTP OPTIONS method requests permitted communication options for
	// a given URL or server. We no not implement the wildcard OPTIONS method
	// but instead return the allowed methods for the requested endpoint
	// in the Allow header.
	// See https://developer.mozilla.org/en-US/docs/Web/HTTP/Methods/OPTIONS
	if(api.method == HTTP_OPTIONS && ret == 0)
	{
		char allow[128];
		format_allowed_methods(allow, sizeof(allow), allowed_methods);

		// Send Allow header and an empty body
		mg_printf(conn, "HTTP/1.1 204 No Content\r\n"
		                "Allow: %s\r\n"
		                "Content-Length: 0\r\n"
		                "Connection: close\r\n\r\n", allow);
		return 204;
	}

	if(ret == 0)
	{
		// A handler that ran and returned 0 is asking for a 404 of its
		// own - api_docs() does that for a file it does not have - and
		// must not be turned into a 405 refusing the method it just
		// served
		if(allowed_methods != 0 && !handler_ran)
		{
			// The URI exists, the method does not. RFC 9110 section
			// 15.5.6 requires a 405 to name the methods that do
			char allow[128];
			format_allowed_methods(allow, sizeof(allow), allowed_methods);
			snprintf(pi_hole_extra_headers, sizeof(pi_hole_extra_headers),
			         "Allow: %s", allow);

			ret = send_json_error(&api, 405,
			                      "method_not_allowed",
			                      "Method Not Allowed",
			                      api.request->request_method);
		}
		else
		{
			// not found or invalid request
			ret = send_json_error(&api, 404,
			                      "not_found",
			                      "Not found",
			                      api.request->local_uri_raw);
		}
	}

	// Restart FTL if requested. Config changes go through the delay so that a
	// burst of them results in a single restart. An explicit action such as a
	// Teleporter import restarts right away, as does /api/action/restartdns
	// which never reaches this point.
	if(api.ftl.restart)
	{
		if(api.ftl.restart_now)
			restart_ftl(api.ftl.restart_reason);
		else
			request_restart(api.ftl.restart_reason);
	}

	return ret;
}

// Include all return paths, including a restart action that asks FTL to
// stop before it has sent its HTTP response.
int api_handler(struct mg_connection *conn, void *ignored)
{
	(void)ignored;
	atomic_fetch_add(&active_requests, 1);
	const int ret = handle_request(conn);
	atomic_fetch_sub(&active_requests, 1);
	return ret;
}

static int api_endpoints(struct ftl_conn *api)
{
	cJSON *get = JSON_NEW_ARRAY();
	cJSON *post = JSON_NEW_ARRAY();
	cJSON *put = JSON_NEW_ARRAY();
	cJSON *patch = JSON_NEW_ARRAY();
	cJSON *delete = JSON_NEW_ARRAY();

	// Add endpoints to JSON array
	for(unsigned int i = 0; i < ArraySize(api_request); i++)
	{
		for(enum http_method method = HTTP_GET; method <= HTTP_DELETE; method <<= 1)
		{
			if(!(api_request[i].methods & method))
				continue;
			cJSON *endpoint = JSON_NEW_OBJECT();
			JSON_REF_STR_IN_OBJECT(endpoint, "uri", api_request[i].uri);
			JSON_REF_STR_IN_OBJECT(endpoint, "parameters", api_request[i].parameters);

			// Add endpoint to the correct array
			switch(method)
			{
				case HTTP_UNKNOWN: // fall through
				case HTTP_OPTIONS:
					cJSON_Delete(endpoint);
					break;
				case HTTP_GET:
					JSON_ADD_ITEM_TO_ARRAY(get, endpoint);
					break;
				case HTTP_POST:
					JSON_ADD_ITEM_TO_ARRAY(post, endpoint);
					break;
				case HTTP_PUT:
					JSON_ADD_ITEM_TO_ARRAY(put, endpoint);
					break;
				case HTTP_PATCH:
					JSON_ADD_ITEM_TO_ARRAY(patch, endpoint);
					break;
				case HTTP_DELETE:
					JSON_ADD_ITEM_TO_ARRAY(delete, endpoint);
					break;
				default:
					break;
			}
		}
	}

	// Add endpoints to JSON object
	cJSON *endpoints = JSON_NEW_OBJECT();
	JSON_ADD_ITEM_TO_OBJECT(endpoints, "get", get);
	JSON_ADD_ITEM_TO_OBJECT(endpoints, "post", post);
	JSON_ADD_ITEM_TO_OBJECT(endpoints, "put", put);
	JSON_ADD_ITEM_TO_OBJECT(endpoints, "patch", patch);
	JSON_ADD_ITEM_TO_OBJECT(endpoints, "delete", delete);
	cJSON *json = JSON_NEW_OBJECT();
	JSON_ADD_ITEM_TO_OBJECT(json, "endpoints", endpoints);

	// Send response
	JSON_SEND_OBJECT(json);
}
