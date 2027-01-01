/* Pi-hole: A black hole for Internet advertisements
*  (c) 2017 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  API route prototypes
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */
#ifndef ROUTES_H
#define ROUTES_H

// type cJSON
#include "webserver/cJSON/cJSON.h"
#include "webserver/http-common.h"
// regex_t
#include "regex_r.h"
// enum conf_type
#include "config/config.h"

// API router
bool api_requests_active(void);
int api_handler(struct mg_connection *conn, void *ignored);

// Model Context Protocol
int api_mcp(struct ftl_conn *api);
int api_mcp_token(struct ftl_conn *api);
int mcp_authorize(struct ftl_conn *api);
bool mcp_setting_allowed(const struct conf_item *item) __attribute__((const));
int api_tool_call(struct ftl_conn *api, const char *route);

// Statistic methods
int __attribute__((pure)) cmpdesc(const void *a, const void *b);
unsigned int get_active_clients(void);
int api_stats_summary(struct ftl_conn *api);
int api_stats_query_types(struct ftl_conn *api);
int api_stats_upstreams(struct ftl_conn *api);
int api_stats_top_domains(struct ftl_conn *api);
int api_stats_top_clients(struct ftl_conn *api);
int api_stats_recentblocked(struct ftl_conn *api);
cJSON *get_top_domains(struct ftl_conn *api, const int count,
                       const bool blocked, const bool domains_only);
cJSON *get_top_clients(struct ftl_conn *api, const int count,
                       const bool blocked, const bool clients_only,
                       const bool names_only, const bool ip_if_no_name);
cJSON *get_top_upstreams(struct ftl_conn *api, const bool upstreams_only);

// History methods
int api_history(struct ftl_conn *api);
int api_history_clients(struct ftl_conn *api);

// History methods (database)
int api_history_database(struct ftl_conn *api);
int api_history_database_clients(struct ftl_conn *api);

// Query methods
int api_queries(struct ftl_conn *api);
int api_queries_suggestions(struct ftl_conn *api);
bool compile_filter_regex(struct ftl_conn *api, const struct conf_item *item,
                          regex_t **regex, unsigned int *N_regex, int *ret);
void free_filter_regex(regex_t *regex, const unsigned int N_regex);
bool matches_exclude_filter(const regex_t *regex, const unsigned int N_regex, const char *str);

// Statistics methods (database)
int api_stats_database_top_items(struct ftl_conn *api);
int api_stats_database_summary(struct ftl_conn *api);
int api_stats_database_query_types(struct ftl_conn *api);
int api_stats_database_upstreams(struct ftl_conn *api);

// Info methods
int api_info_client(struct ftl_conn *api);
int api_info_database(struct ftl_conn *api);
int api_info_system(struct ftl_conn *api);
int api_info_ftl(struct ftl_conn *api);
int api_info_host(struct ftl_conn *api);
int api_info_sensors(struct ftl_conn *api);
int api_info_version(struct ftl_conn *api);
int api_info_messages_count(struct ftl_conn *api);
int api_info_messages(struct ftl_conn *api);
int api_info_metrics(struct ftl_conn *api);
int api_info_login(struct ftl_conn *api);
cJSON *read_sys_property(const char *path);
int get_system_obj(struct ftl_conn *api, cJSON *system);
int get_sensors_obj(struct ftl_conn *api, cJSON *sensors, const bool add_list);
int get_version_obj(struct ftl_conn *api, cJSON *version);

// Config methods
int api_config(struct ftl_conn *api);
int api_config_properties(struct ftl_conn *api);
// cluster selects the document a peer is handed. encrypted says whether the
// connection it travels over hides it: the credentials are left out when it
// does not, because a signature keeps them from being changed but not from
// being read
int get_json_config(struct ftl_conn *api, cJSON *json, const bool detailed, const bool cluster,
                    const bool encrypted);
cJSON *addJSONConfValue(const enum conf_type conf_type, union conf_value *val);

// Log methods
int api_logs(struct ftl_conn *api);

// Network methods
int api_network_gateway(struct ftl_conn *api);
int api_network_routes(struct ftl_conn *api);
int api_network_interfaces(struct ftl_conn *api);
int api_network_devices(struct ftl_conn *api);
int api_client_suggestions(struct ftl_conn *api);
int get_gateway(struct ftl_conn *api, cJSON * json, const bool detailed);

// DNS methods
int api_dns_blocking(struct ftl_conn *api);

// List methods
int api_list(struct ftl_conn *api);

// Auth method
void init_api_sessions(void);
void free_api(void);
int check_client_auth(struct ftl_conn *api, const bool is_api);
extern const char no_password_hint[];
int api_auth(struct ftl_conn *api);
void delete_all_sessions(void);
int api_auth_sessions(struct ftl_conn *api);
int api_auth_session_delete(struct ftl_conn *api);

// 2FA methods
enum totp_status {
	TOTP_INVALID,
	TOTP_CORRECT,
	TOTP_REUSED,
	TOTP_RATE_LIMIT,
	TOTP_LOCKED
} __attribute__ ((packed));
bool totp_is_set(void);
enum totp_status verifyTOTP(const uint32_t code, const char *remote_addr);
// The last accepted TOTP time step, shared across a cluster so a code accepted
// on one node cannot be replayed on another within its validity window
uint64_t totp_last_counter(void);
uint64_t totp_local_counter(void);
void totp_observe_counter(const uint64_t counter);
int generateTOTP(struct ftl_conn *api);
int printTOTP(void);
int generateAppPw(struct ftl_conn *api);

// Prometheus methods
int generatePrometheusToken(struct ftl_conn *api);
int api_metrics(struct ftl_conn *api);

// Documentation methods
int api_docs(struct ftl_conn *api);

// Teleporter methods
int api_teleporter(struct ftl_conn *api);
int api_teleporter_export(struct ftl_conn *api);

// Action methods
int api_action_gravity(struct ftl_conn *api);
int api_action_restartDNS(struct ftl_conn *api);
int api_action_flush_logs(struct ftl_conn *api);
int api_action_flush_network(struct ftl_conn *api);

// Search methods
int api_search(struct ftl_conn *api);

// DHCP methods
int api_dhcp_leases_GET(struct ftl_conn *api);
int api_dhcp_leases_DELETE(struct ftl_conn *api);

// Cluster methods
int api_cluster_status(struct ftl_conn *api);
int api_cluster_discover(struct ftl_conn *api);
int api_cluster_enroll(struct ftl_conn *api);
int api_cluster_join(struct ftl_conn *api);
int api_cluster_lists(struct ftl_conn *api);
int api_cluster_leases(struct ftl_conn *api);
int api_cluster_leave(struct ftl_conn *api);

// PADD methods
int api_padd(struct ftl_conn *api);

#endif // ROUTES_H
