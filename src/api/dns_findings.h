/* Pi-hole FTL, (c) 2026 Pi-hole, LLC. Licensed under the EUPL. */
#ifndef DNS_FINDINGS_H
#define DNS_FINDINGS_H

#include "api/queries.h"
#include "datastructure.h"

// One request owns these copies until the Query Log releases its string pool.
struct observation {
	const char *ip, *name, *up;
	double time, duration;
	int type;
	enum query_status status;
	enum reply_type reply;
	enum dnssec_status dnssec;
	bool selected;
};

enum finding_mode { INVESTIGATE, WAITING, CORRELATE, PRIOR };
struct dns_findings {
	enum finding_mode mode;
	struct observation *rows;
	unsigned int n, capacity, waiting;
	bool limited;
	double now;
	cJSON *out;
};

#define MAX_FINDING_ROWS 524288U
bool dns_findings_results(const struct qlog_request *req);

#endif
