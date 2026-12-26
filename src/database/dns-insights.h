/* Pi-hole: A black hole for Internet advertisements
*  (c) 2026 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  Hourly DNS Insights checkpoints
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */
#ifndef DNS_INSIGHTS_H
#define DNS_INSIGHTS_H

#include "database/sqlite3.h"
#include "webserver/cJSON/cJSON.h"
#include <stdbool.h>
#include <stdint.h>

bool create_dns_insights(sqlite3 *db);
void load_dns_insights(sqlite3 *db);
bool save_dns_insights(sqlite3 *db);
cJSON *dns_insights_history(uint64_t hour);

#endif
