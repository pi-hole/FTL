/* Pi-hole: A black hole for Internet advertisements
*  (c) 2023 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  API Implementation /api/action
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */

#include "FTL.h"
#include "webserver/http-common.h"
#include "webserver/json_macros.h"
#include "api/api.h"
// wait()
#include <sys/wait.h>
// O_CLOEXEC
#include <fcntl.h>
// reboot()
#include <sys/reboot.h>
#include <unistd.h>
// exit_code
#include "signals.h"
// flush_network_table()
#include "database/network-table.h"
// db_import_done
#include "gc.h"
#include "config/config.h"
// gravity_running
#include "daemon.h"
#include "install_paths.h"
// syscall(), SYS_close_range
#include <sys/syscall.h>

// Close every file descriptor above STDERR except <keep>. Neither the command
// nor the helper process waiting for it may hold on to dnsmasq's listening
// sockets or our internal pipes: they run in a session of their own and
// outlive an FTL that dies meanwhile. This runs in the helper, a child of a
// multithreaded process, so it does not allocate or lock anything
static void close_inherited_fds(const int keep)
{
#ifdef SYS_close_range
	const unsigned int above = keep < 3 ? 3 : (unsigned int)keep + 1;
	if((keep <= 3 || syscall(SYS_close_range, 3, keep - 1, 0) == 0) &&
	   syscall(SYS_close_range, above, ~0U, 0) == 0)
		return;
#endif
	// Without close_range(), close them one by one. FTL's descriptors are
	// nowhere near this cap, which keeps a huge RLIMIT_NOFILE from turning
	// this into millions of calls
	long max_fd = sysconf(_SC_OPEN_MAX);
	if(max_fd <= 0 || max_fd > 65536)
		max_fd = 65536;
	for(long fd = 3; fd < max_fd; fd++)
		if(fd != keep)
			close((int)fd);
}

static int run_and_stream_command(struct ftl_conn *api, const char *path, const char *const args[], const char *extra_env)
{
	// Create a pipe for communication with our child
	int pipefd[2];
	if(pipe(pipefd) !=0)
	{
		// This function returns an HTTP status code, so a plain false
		// would be a 0 the caller turns into a 404
		log_err("Cannot create pipe while running gravity action: %s", strerror(errno));
		return send_json_error(api, 500,
		                       "server_error",
		                       "Cannot create pipe",
		                       strerror(errno));
	}

	// dnsmasq reaps every child of this process on SIGCHLD, so the exit
	// status of the command comes back through a pipe of its own
	int statusfd[2];
	if(pipe2(statusfd, O_CLOEXEC) != 0)
	{
		const int err = errno;
		log_err("Cannot create status pipe while running gravity action: %s", strerror(err));
		close(pipefd[0]);
		close(pipefd[1]);
		return send_json_error(api, 500,
		                       "server_error",
		                       "Cannot create pipe",
		                       strerror(err));
	}

	// Fork!
	pid_t cpid = fork();
	int code = -1;
	bool crashed = false;
	// Cleared once the client stops taking the output. MCP only gets the exit
	// status, as the output can contain subscription URLs.
	bool sending = api->capture == NULL;
	if(cpid == -1)
	{
		// Neither branch below tests for this, and the parent one ends in
		// waitpid(-1, ...): it would reap an unrelated child of ours - a
		// dnsmasq TCP helper, say, whose tcp_pids slot then leaks - and
		// report that child's exit status as the result of this command.
		// test_dnsmasq_config() has the same fork and is fixed alongside
		// the config write path
		// Kept across the close() calls, which may clobber errno
		const int err = errno;
		log_err("Cannot fork to run command: %s", strerror(err));
		close(pipefd[0]);
		close(pipefd[1]);
		close(statusfd[0]);
		close(statusfd[1]);
		return send_json_error(api, 500,
		                       "server_error",
		                       "Cannot fork to run command",
		                       strerror(err));
	}

	if (cpid == 0)
	{
		/*** CHILD ***/
		// Close the reading ends of the pipes
		close(pipefd[0]);
		close(statusfd[0]);

		// Disable logging
		log_ctrl(false, false);

		// Flush STDERR
		fflush(stderr);

		// Redirect STDERR into our pipe
		dup2(pipefd[1], STDERR_FILENO);
		dup2(pipefd[1], STDOUT_FILENO);

		// Keep nothing of FTL but the status pipe, the command inherits
		// what is left
		close_inherited_fds(statusfd[1]);

		// Set extra environment variable if requested
		if(extra_env != NULL)
			setenv(extra_env, "1", 1);

		// Detach child into its own session/process group so signals
		// sent to the parent's process group (like SIGTERM) do not
		// propagate to this child.
		(void)setsid();

		// Ignore SIGTERM so systemd's cgroup-level kill (the
		// default KillMode=control-group sends SIGTERM to ALL
		// processes in the cgroup) doesn't terminate gravity
		// mid-run. SIG_IGN is preserved across execv(), unlike
		// custom handlers which are reset to SIG_DFL.
		signal(SIGTERM, SIG_IGN);

		// Run the command in a child of our own, which nobody else can
		// reap, and hand its exit status to the parent
		const pid_t gpid = fork();
		if(gpid == 0)
		{
			// Run pihole -g
			execv(path, (char *const *)args);

			// execv() only returns if it failed, so the command never ran.
			// Exit non-zero so the parent reports the action as failed.
			_exit(EXIT_FAILURE);
		}

		int gstatus = -1;
		if(gpid > 0)
		{
			pid_t waited;
			do
				waited = waitpid(gpid, &gstatus, 0);
			while(waited == -1 && errno == EINTR);
			if(waited == -1)
				gstatus = -1;
		}

		const ssize_t written = write(statusfd[1], &gstatus, sizeof(gstatus));
		_exit(written == sizeof(gstatus) ? EXIT_SUCCESS : EXIT_FAILURE);
	}
	else
	{
		/*** PARENT ***/
		// Close the writing ends of the pipes
		close(pipefd[1]);
		close(statusfd[1]);

		// Send 200 OK with chunked size (-1)
		if(sending)
			mg_send_http_ok(api->conn, "text/plain", -1);

		// Stream the redirected STDOUT/STDERR until EOF. A chunk that
		// cannot be sent means the client went away or stopped reading
		// for longer than the request timeout. Keep draining the pipe
		// without sending then, so the command does not block on it. The
		// response ends without its last chunk, the client sees a
		// truncated transfer when civetweb closes the connection
		char buf[1024];
		ssize_t nread;
		while((nread = read(pipefd[0], buf, sizeof(buf))) > 0)
		{
			// Send what read() returned as one chunk, the output may
			// contain NUL bytes
			if(sending && mg_send_chunk(api->conn, buf, (unsigned int)nread) < 0)
			{
				log_web_debug(DEBUG_API, "Client does not take the command output anymore");
				sending = false;
			}
		}

		// Get the exit status of the command from the status pipe
		int status = -1;
		ssize_t got;
		do
			got = read(statusfd[0], &status, sizeof(status));
		while(got == -1 && errno == EINTR);
		close(statusfd[0]);

		// Reap the helper, dnsmasq may have been faster
		pid_t waited;
		do
			waited = waitpid(cpid, NULL, 0);
		while(waited == -1 && errno == EINTR);

		// An unknown exit status is not a success
		if(got != sizeof(status) || status == -1)
		{
			log_err("Cannot get the exit status of the command");
			code = EXIT_FAILURE;
		}
		else if(WIFEXITED(status))
			code = WEXITSTATUS(status);
		else if(WIFSIGNALED(status))
		{
			crashed = true;
			log_err("gravity failed with signal %d %s",
			        WTERMSIG(status),
			        WCOREDUMP(status) ? "(core dumped)" : "");
		}

		log_web_debug(DEBUG_API, "Gravity return code: %d", code);

		// Close the reading end of the pipe
		close(pipefd[0]);
	}

	if(api->capture != NULL)
	{
		if(code != EXIT_SUCCESS || crashed)
			return send_json_error(api, 500, "gravity_failed", "Gravity update failed", NULL);
		return send_json_success(api);
	}

	// Report a failure inside the stream, while it can still reach the client.
	// The response is already committed as 200 chunked text/plain, so a status
	// sent from here is dropped by civetweb and the caller would see success
	// whatever happened
	if(sending && (code != EXIT_SUCCESS || crashed))
	{
		const char *const failmsg = "Gravity failed\n";
		mg_send_chunk(api->conn, failmsg, (unsigned int)strlen(failmsg));
	}

	// Send final chunk of size 0 showing end of data. Nothing may be written
	// after it - the message ends here
	if(sending)
		mg_printf(api->conn, "0\r\n\r\n");

	return (code == EXIT_SUCCESS && !crashed) ? 200 : 500;
}

int api_action_gravity(struct ftl_conn *api)
{
	// Only set FORCE_COLOR if the client explicitly requests it via "color=true" query parameter
	// This prevents ANSI escape codes from being included in the output for API consumers that don't need them
	bool color = false;
	const char *query = api->request != NULL ? api->request->query_string : "";
	if(query != NULL)
		get_bool_var(query, "color", &color);

	const char *extra_env = color ? "FORCE_COLOR" : NULL;

	// Refuse a second run while one is in flight, both would rebuild the same
	// database
	bool idle = false;
	if(!atomic_compare_exchange_strong(&gravity_running, &idle, true))
		return send_json_error(api, 409,
		                       "gravity_running",
		                       "Gravity is already running",
		                       NULL);

	const int ret = run_and_stream_command(api, PIHOLE_SCRIPT, (const char *const []){ "pihole", "-g", NULL }, extra_env);
	atomic_store(&gravity_running, false);

	// If a termination/restart was requested while gravity was running,
	// act on it now rather than waiting up to ~1s for the GC thread to pick it up
	check_if_want_terminate();

	return ret;
}

int api_action_restartDNS(struct ftl_conn *api)
{
	if(!config.webserver.api.allow_destructive.v.b)
		return send_json_error(api, 403,
		                       "forbidden",
		                       "Restarting DNS is not allowed",
		                       "Check setting webserver.api.allow_destructive");

	// Send the enclosing JSON-RPC response before restarting FTL.
	if(api->capture != NULL)
	{
		api->ftl.restart = true;
		api->ftl.restart_now = true;
		api->ftl.restart_reason = "MCP action request";
	}
	else
		restart_ftl("API action request");

	return send_json_success(api);
}

int api_action_flush_logs(struct ftl_conn *api)
{
	if(!config.webserver.api.allow_destructive.v.b)
		return send_json_error(api, 403,
		                       "forbidden",
		                       "Flushing the logs is not allowed",
		                       "Check setting webserver.api.allow_destructive");

	// runGC() cannot remove queries during the startup import. Leave the
	// file, log buffer and database untouched until the import finishes.
	if(!db_import_done)
		return send_json_error(api, 503,
		                       "service_unavailable",
		                       "Query import is still in progress",
		                       "Retry after the import finishes");

	log_web(LOG_INFO, "Received API request to flush the logs");

	// Flush the logs
	if(flush_dnsmasq_log())
		return send_json_success(api);
	else
		return send_json_error(api, 500,
		                       "server_error",
		                       "Cannot flush the logs",
		                       NULL);
}

int api_action_flush_network(struct ftl_conn *api)
{
	if(!config.webserver.api.allow_destructive.v.b)
		return send_json_error(api, 403,
		                       "forbidden",
		                       "Flushing the network tables is not allowed",
		                       "Check setting webserver.api.allow_destructive");

	log_web(LOG_INFO, "Received API request to flush the network tables");

	// Flush the network tables
	if(flush_network_table())
		return send_json_success(api);
	else
		return send_json_error(api, 500,
		                       "server_error",
		                       "Cannot flush the network tables",
		                       NULL);
}
