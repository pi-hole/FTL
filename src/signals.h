/* Pi-hole: A black hole for Internet advertisements
*  (c) 2019 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  Signal handling prototypes
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */
#ifndef SIGNALS_H
#define SIGNALS_H

// pid_t
#include <sys/types.h>
// bool
#include <stdbool.h>

#include "enums.h"

#define SIGUSR6 (SIGRTMIN + 6)
#define SIGUSR32 (SIGRTMIN + 32)

void ignore_request_signals(void);
void handle_signals(void);
void start_crash_watchdog(void);
void crash_watchdog_progress(void);
void handle_realtime_signals(void);
extern int shutdown_event_fd;
void wait_for_shutdown(const int milliseconds);
void log_sigterm_info(void);
pid_t main_pid(void);
void check_if_want_terminate(void);
void thread_sleepms(const enum thread_types thread, const int milliseconds);
void init_backtrace(const char *argv0);
void generate_backtrace(void);
int sigtest(void);
int sigrtmin(void);
void restart_ftl(const char *reason);
void request_restart(const char *reason);
void check_pending_restart(void);
bool restart_pending(void);
int decide_exit_code(void);
void pass_on_late_stop(void);
const char *get_term_source(void);
pid_t debugger(void);

extern volatile int exit_code;
extern volatile sig_atomic_t killed;
extern volatile sig_atomic_t want_to_reimport_aliasclients;
extern volatile sig_atomic_t want_to_reload_lists;

extern const char * const thread_names[THREADS_MAX];

#define BREAK_IF_KILLED() { if(killed) break; }

#endif //SIGNALS_H
