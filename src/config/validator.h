/* Pi-hole: A black hole for Internet advertisements
*  (c) 2023 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  Config validation routines
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */

#ifndef CONFIG_VALIDATOR_H
#define CONFIG_VALIDATOR_H

#include "FTL.h"
#include "config/config.h"
// regex_t
#include "regex_r.h"

bool validate_stub(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN]) __attribute__((const));
bool validate_dns_hosts(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN]);
bool validate_dns_cnames(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN]);
void normalize_cname(char *s);
bool validate_dns_domain(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN]);
bool validate_cidr(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN]);
bool validate_cidr_array(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN]);
bool validate_netmask(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN]);
bool validate_domain(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN]);
bool validate_filepath(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN]);
bool validate_urlpath_two_slash(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN]);
bool validate_urlpath_empty(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN]);
bool validate_filepath_empty(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN]);
bool validate_mcp_hash(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN]);
bool validate_totp_secret(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN]);
bool validate_config_paths(struct config *conf, char err[VALIDATOR_ERRBUF_LEN],
                           struct conf_item **offender);
void resolve_config_paths(struct config *conf);
bool validate_webroot(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN]);
bool validate_regex_array(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN]);
const char *filter_regex_unsupported(const regex_t *preg) __attribute__((pure));
bool validate_dns_revServers(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN]);
bool validate_ui_min_1(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN]);
bool validate_max_sessions(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN]);
bool validate_tcp_limit(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN]);
bool validate_webserver_acl(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN]);
bool validate_webserver_port(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN]);
bool validate_dns_fastRetry(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN]);
bool validate_ui_min_7_or_0(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN]);
// Implemented in src/webserver/x509.c, which is built with OpenSSL
bool validate_tls_groups(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN]);
bool validate_max_history(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN]);
bool validate_restart_delay(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN]);
void sanitize_dns_hosts(union conf_value *val);
bool validate_dns_domain_or_ip(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN]);
bool validate_str_no_newline(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN]);
bool validate_array_no_newline(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN]);
bool validate_upstreams(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN]);
bool validate_prometheus_token_hash(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN]);
bool validate_prometheus_topn(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN]);
bool validate_cluster_members(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN]);
bool validate_cluster_interval(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN]);
bool validate_cluster_vip(union conf_value *val, const char *key, char err[VALIDATOR_ERRBUF_LEN]);
bool validate_cluster_config(const struct config *conf, char err[VALIDATOR_ERRBUF_LEN]);
bool config_array_too_large(const struct conf_item *item, char err[VALIDATOR_ERRBUF_LEN]);

#endif // CONFIG_VALIDATOR_H
