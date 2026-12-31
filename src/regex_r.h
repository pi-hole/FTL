/* Pi-hole: A black hole for Internet advertisements
*  (c) 2019 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  Regex prototypes
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */
#ifndef REGEX_H
#define REGEX_H

// clientsData type
#include "datastructure.h"
#include "webserver/cJSON/cJSON.h"

extern const char *regextype[];

// Use TRE-Engine instead of GNU/MUSL regex libraries
#define USE_TRE_REGEX

#ifdef USE_TRE_REGEX
#include "tre-regex/regex.h"
#else
#include <regex.h>
#endif

#include <netinet/in.h>

typedef struct {
	bool available :1;
	struct {
		bool inverted :1;
		bool custom_ip4 :1;
		bool custom_ip6 :1;
		// The custom address was looked up for cname_target
		bool resolved_ip4 :1;
		bool resolved_ip6 :1;
		enum reply_type reply;
		char *cname_target;
		struct in_addr addr4;
		struct in6_addr addr6;
		uint32_t query_type;
	} ext;
	int database_id;
	unsigned int num_groups;
	int32_t *groups;
	char *string;
	regex_t regex;
} regexData;

#define REGEX_MSG_LEN 256
bool compile_regex(const char *regexin, regexData *regex, char **message);
const char *regex_too_complex(const char *re);
unsigned int get_num_regex(const enum regex_type regexid) __attribute__((pure));
bool in_regex(const char *domain, DNSCacheData *dns_cache, const int clientID, const enum regex_type regexid);
void read_regex_from_database(void);
bool regex_get_redirect(const int regexID, struct in_addr *addr4, struct in6_addr *addr6);
void free_regex(void);
bool check_all_regex(const char *domainin, cJSON *json);
void resolve_regex_cnames(void);

int regex_test(const bool debug_mode, const bool quiet, const char *domainin, const char *regexin);

#endif //REGEX_H
