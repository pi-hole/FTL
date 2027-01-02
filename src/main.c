/* Pi-hole: A black hole for Internet advertisements
*  (c) 2017 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  Core routine
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */

#include "FTL.h"
// setrlimit(), RLIMIT_NOFILE
#include <sys/resource.h>
// uintmax_t
#include <inttypes.h>
#include "daemon.h"
// api_requests_active()
#include "api/api.h"
#include "log.h"
#include "config/setupVars.h"
#include "args.h"
#include "config/config.h"
// watch_config()
#include "config/inotify.h"
#include "main.h"
// exit_code
#include "signals.h"
#include "regex_r.h"
// init_shmem()
#include "shmem.h"
#include "capabilities.h"
#include "timers.h"
#include "procps.h"
// init_overtime()
#include "overTime.h"
// export_queries_to_disk()
#include "database/query-table.h"
// db_import_done
#include "gc.h"
// verify_FTL()
#include "files.h"
// init_entropy()
#include "webserver/x509.h"
// SQLite3LogCallback()
#include "database/common.h"
// pihole_sqlite3_initalize()
#include "database/sqlite3-ext.h"

char *username;
bool startup = true;
bool forked = false;
jmp_buf exit_jmp;

// Raise the RLIMIT_NOFILE soft limit to the hard limit
static void raise_open_file_limit(void)
{
	struct rlimit lim;
	if(getrlimit(RLIMIT_NOFILE, &lim) != 0)
	{
		log_warn("Cannot read the open-file limit: %s", strerror(errno));
		return;
	}

	if(lim.rlim_cur == lim.rlim_max)
		return;

	const rlim_t was = lim.rlim_cur;
	lim.rlim_cur = lim.rlim_max;
	if(setrlimit(RLIMIT_NOFILE, &lim) != 0)
	{
		log_warn("Cannot raise the open-file limit from %ju: %s",
		         (uintmax_t)was, strerror(errno));
		return;
	}

	log_info("Raised the open-file limit from %ju to %ju",
	         (uintmax_t)was, (uintmax_t)lim.rlim_max);
}

// dnsmasq accepts this option only once in its config files, but lets them
// override the command line. This way, a limit set in misc.dnsmasq_lines or
// /etc/dnsmasq.d takes precedence over our default
static void set_default_tcp_limit(void)
{
	static char arg[sizeof("--max-tcp-connections=") + 10];

	if(config.dns.tcpLimit.v.ui != config.dns.tcpLimit.d.ui)
		return;

	for(int i = 1; i < argc_dnsmasq; i++)
		if(strncmp(argv_dnsmasq[i], "--max-tcp-connections", strlen("--max-tcp-connections")) == 0)
			return;

	const char **args = realloc(argv_dnsmasq, (argc_dnsmasq + 1) * sizeof(*args));
	if(args == NULL)
	{
		log_err("Cannot set the default TCP connection limit: %s", strerror(errno));
		return;
	}

	snprintf(arg, sizeof(arg), "--max-tcp-connections=%u", config.dns.tcpLimit.d.ui);
	argv_dnsmasq = args;
	argv_dnsmasq[argc_dnsmasq++] = arg;
}

int main (int argc, char *argv[])
{
	// Initialize locale (needed for libidn)
	init_locale();

	// Get user pihole-FTL is running as
	// We store this in a global variable
	// such that the log routine can access
	// it if needed
	username = getUserName();

	// Obtain FTL.log file location
	getLogFilePath(true);

	// Store binary path and PIE load base address for crash-time backtrace.
	// Must be called before handle_signals() so bin_path is populated before
	// the first possible signal.
	init_backtrace(argc > 0 ? argv[0] : NULL);

	// Parse arguments
	// We run this also for no direct arguments
	// to have arg{c,v}_dnsmasq initialized
	parse_args(argc, argv);

	// Open FTL.log early (other logs opened after config parse)
	open_log_fds(true);
	// Try to open FTL log
	init_config_mutex();
	timer_start(EXIT_TIMER);
	log_info("########## FTL started on %s! ##########", hostname());
	log_FTL_version(false);

	// Give the whole process the fd headroom the platform already permits,
	// so the webserver cannot exhaust the table out from under the resolver
	raise_open_file_limit();

	// Catch signals not handled by dnsmasq
	// We configure real-time signals later (after dnsmasq has forked)
	handle_signals();

	// Check if another FTL process is already running. This comes before
	// reading the config, which rewrites pihole.toml, dnsmasq.conf and
	// custom.list, the files a running instance uses and reloads
	if(another_FTL())
		return EXIT_FAILURE;

	// Process pihole.toml configuration file
	// The file is rewritten after parsing to ensure that all
	// settings are present and have a valid value
	if(readFTLconf(&config, true))
		log_info("Parsed config file %s successfully", GLOBALTOMLPATH);

	set_default_tcp_limit();

	// Set process priority
	set_nice();

	// Initialize shared memory
	if(!init_shmem())
	{
		log_crit("Initialization of shared memory failed.");
		return EXIT_FAILURE;
	}

	// pihole-FTL should really be run as user "pihole" to not mess up with file permissions
	// print warning otherwise
	if(strcmp(username, "pihole") != 0)
		log_warn("Starting pihole-FTL as user %s is not recommended", username);

	// Write PID early on so systemd cannot be fooled during DELAY_STARTUP
	// times. The PID in this file will later be overwritten after forking
	savePID();

	// Delay startup (if requested)
	// Do this before reading the database to make this option not only
	// useful for interfaces that aren't ready but also for fake-hwclocks
	// which aren't ready at this point
	delay_startup();

	// Initialize overTime datastructure
	initOverTime();

	// Check for availability of capabilities. The per-capability table this
	// prints is behind DEBUG_CAPS, but the warnings about the ones FTL needs
	// and does not have are not, and they are the reason to run this at all:
	// hiding them behind a debug flag means nobody sees them until they
	// already suspect the problem. The database is not ready yet, the first
	// reload repeats the check for the web interface
	check_capabilities(false);

	// Initialize pseudo-random number generator
	srand(time(NULL) + getpid());

	// Start the resolver
	startup = false;
	// Stop writing to STDOUT
	log_ctrl(true, false);

	// Initialize SQLite3 logging callback
	// This ensures SQLite3 errors and warnings are logged to FTL.log
	// We use this to possibly catch even more errors in places we do not
	// explicitly check for failures to have happened
	sqlite3_config(SQLITE_CONFIG_LOG, SQLite3LogCallback, NULL);

	// Register Pi-hole provided SQLite3 extensions (see sqlite3-ext.c) and
	// initialize SQLite3 engine
	pihole_sqlite3_initalize();

	// Call embedded dnsmasq only on the first run
	// Skip it here if we jump back to this point from die()
	const int jmpret = setjmp(exit_jmp);
	if(jmpret == 0)
	{
		// main_dnsmasq() opens by closing every descriptor it
		// inherited from us, a config watcher armed while the config
		// was read included, and the numbers are reissued afterwards.
		// Close it here, while it is still ours to close
		watch_config(false);

		main_dnsmasq(argc_dnsmasq, (char**)argv_dnsmasq);
	}
	else
	{
		// We are jumping back to this point from dnsmasq's die()
		log_debug(DEBUG_ANY, "Jumped back to main() from dnsmasq/die()");
		dnsmasq_failed = true;

		if(!forked)
		{
			// If dnsmasq never finished initializing, we need to
			// launch the threads
			FTL_fork_and_bind_sockets(NULL, false);
		}

		// Loop here to keep the webserver running unless requested to restart
		while(!killed)
			sleepms(100);
	}

	// Decided once, so the messages, cleanup() and the restart below agree
	const int code = decide_exit_code();

	log_info("Shutting down (exit code %d, jmpret %d)", code, jmpret);
	// Clean stops and internal restarts wait for open API requests and dnsmasq
	// children, up to the same limit. Failures keep the full grace
	if((code != EXIT_SUCCESS && code != RESTART_FTL_CODE) || jmpret != 0 || !forked)
		sleepms(250);
	else
		for(unsigned int waited = 0; waited < 250; waited += 5)
		{
			if(!FTL_has_dnsmasq_children() && !api_requests_active())
				break;
			sleepms(5);
		}

	// Save new queries to database, including those answered during an import
	// this aborts
	if(forked)
	{
		interrupt_import();

		// The database thread has seen killed by now but may still be
		// inside its periodic export or the daily cleanup, which locks the
		// disk file. Let it return before the final export. A periodic
		// export still running when it gives up finishes first
		crash_watchdog_progress();
		const bool joined = join_db_thread(DB_THREAD_JOIN_TIMEOUT);
		crash_watchdog_progress();
		if(!joined)
			log_warn("Database thread still busy after %d seconds, %s",
			         DB_THREAD_JOIN_TIMEOUT, db_import_done ? "exporting anyway" : "not exporting");

		// Store what the periodic runs have not
		if(!joined && !db_import_done)
			log_err("Final database update skipped");
		else if(export_queries_to_disk(true))
			log_info("Finished final database update");
		else
			log_err("Final database update failed");
		crash_watchdog_progress();
	}

	cleanup(code);

#ifndef FTL_EXIT_ON_RESTART
	if(code == RESTART_FTL_CODE)
	{
		pass_on_late_stop();

		// A binary without file capabilities only keeps the ambient set
		// across execvp(). All threads are gone and nothing else is
		// executed from here, the restarted FTL withholds it again
		if(getuid() != 0)
			restore_capability_for_exec(CAP_CHOWN);
		// A pending alarm survives execvp(), and SIGALRM terminates the
		// new image until dnsmasq installs its handler
		alarm(0);
		ignore_request_signals();
		execvp(argv[0], argv);
	}
#endif

	return code;
}
