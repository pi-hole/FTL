/* Pi-hole: A black hole for Internet advertisements
*  (c) 2019 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  Timer prototypes
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */
#ifndef TIMERS_H
#define TIMERS_H

#include "shmem.h"

#include <stdbool.h>

#define NUMTIMERS LAST_TIMER

void timer_start(const enum timers i);
double timer_elapsed_msec(const enum timers i);
double time_diff(struct timespec start, struct timespec end) __attribute__((const));
void sleepms(const int milliseconds);
// Blocking overrides and their cached client decisions share the SHM lock.
double blocking_now(void);
bool domain_allowed(unsigned int clientID, unsigned int domainID) __attribute__ ((pure));
bool has_address_override(unsigned int clientID, bool include_domains) __attribute__ ((pure));
void update_blocking_exemption(clientsData *client);
void refresh_blocking(void);
bool set_blocking_override(enum blocking_scope scope, int32_t id, int32_t domain_id, int64_t added, enum blocking_status status, double delay);
void expire_blocking_overrides(double now, bool reload);
void *timer(void *val);

#endif //TIMERS_H
