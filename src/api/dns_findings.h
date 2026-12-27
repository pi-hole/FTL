/* Pi-hole FTL, (c) 2026 Pi-hole, LLC. Licensed under the EUPL. */
#ifndef DNS_FINDINGS_H
#define DNS_FINDINGS_H

#include "api/queries.h"
#include "datastructure.h"

// A terminal validation result can leave REPLY_NONE in the Query Log
// even though the client received SERVFAIL.
static inline bool validation_failed(const enum dnssec_status status)
{
	return status == DNSSEC_BOGUS || status == DNSSEC_ABANDONED;
}

static inline bool lookup_unanswered(const enum dnssec_status status, const enum reply_type reply)
{
	return status != DNSSEC_TRUNCATED && !validation_failed(status) &&
	       (reply == REPLY_NONE || reply == REPLY_UNKNOWN);
}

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
