/* Pi-hole FTL, (c) 2026 Pi-hole, LLC. Licensed under the EUPL. */
#ifndef DNS_ATTEMPTS_H
#define DNS_ATTEMPTS_H

#include <stdint.h>
#include <stdbool.h>
#include "database/sqlite3.h"
#include "webserver/cJSON/cJSON.h"

enum attempt_kind { ATT_CLIENT, ATT_REFRESH, ATT_VALIDATION, ATT_STREAM };
uint64_t attempt_sent(uint16_t wire, sqlite3_int64 query, int upstream, enum attempt_kind kind,
                      const char *address, int port, int fd, double now);
void attempt_retry(uint16_t wire);
void attempt_received(uint16_t wire, const char *address, int port, int code, bool truncated);
uint64_t attempt_late_ticket(uint64_t ticket, int fd);
uint64_t attempt_selected(uint64_t ticket, int upstream, bool rejected);
uint64_t attempt_proxy_start(uint16_t wire, const char *address, int port, uint16_t source);
uint64_t attempt_stream(int index, const char *address, int port);
void attempt_finish(uint64_t ticket, int code, bool truncated, bool timeout);
cJSON *attempt_snapshot(void);
bool save_attempts(sqlite3 *db, bool final);
#endif
