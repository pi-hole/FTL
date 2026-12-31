/* Pi-hole: A black hole for Internet advertisements
*  (c) 2017 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  Logging routines
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */

#include "FTL.h"
#include "version.h"
// is_fork()
#include "daemon.h"
#include "config/config.h"
#include "log.h"
// global variable username
#include "main.h"
// global variable daemonmode
#include "args.h"
// global counters variable
#include "shmem.h"
// main_pid()
#include "signals.h"
// logg_fatal_dnsmasq_message()
#include "database/message-table.h"
// delete_recent_queries_from_db()
#include "database/query-table.h"
// runGC()
#include "gc.h"
// open(), O_WRONLY, O_CREAT, O_APPEND, O_CLOEXEC
#include <fcntl.h>
// _Atomic
#include <stdatomic.h>
// mmap()
#include <sys/mman.h>

static bool print_log = true, print_stdout = true;
bool debug_flags[DEBUG_MAX] = { false };

// Per-file log state: fd, path (owned copy), writer-preferenced lock, reopen flag
struct log_fd {
	int fd;
	char *path;
	pthread_mutex_t lock;
	volatile sig_atomic_t reopen_needed;
};

static struct log_fd ftl_log = { .fd = -1, .lock = PTHREAD_MUTEX_INITIALIZER };
static struct log_fd webserver_log = { .fd = -1, .lock = PTHREAD_MUTEX_INITIALIZER };
static struct log_fd dnsmasq_log = { .fd = -1, .lock = PTHREAD_MUTEX_INITIALIZER };
// files.log.dnsmasq is empty: dnsmasq lines go to syslog instead of pihole.log
static bool dnsmasq_log_syslog = false;
static int dnsmasq_syslog_fd = -1;

// pihole.log is written by a thread of its own, as a write can block on the
// file system (e.g., while the journal commits) and must not stall DNS. Lines
// are appended to one buffer while the thread writes out the other
#define LOG_QUEUE_SIZE (512u*1024u)
// Warnings and errors per buffer, relayed to syslog if the buffer cannot be
// written. Each line has a 15-byte timestamp and a newline, so every line of a
// full buffer gets a slot. Slots are only backed by memory once used
#define LOG_QUEUE_WARN (LOG_QUEUE_SIZE/16u)
struct log_batch {
	char *buf;
	size_t used;
	// Lines from here on were queued after a SIGUSR2, SIZE_MAX if none
	size_t reopen_at;
	unsigned int nwarn;
	struct {
		size_t off;
		size_t len;
		int prio;
	} warn[LOG_QUEUE_WARN];
};
static struct log_batch log_batches[2];
static struct {
	pthread_mutex_t lock;
	pthread_cond_t wake;
	pthread_cond_t space;
	struct log_batch *cur;
	unsigned long queued;
	unsigned long fork_wait;
	bool fork_waiting;
	bool hurry;
	bool running;
} log_queue = { .lock = PTHREAD_MUTEX_INITIALIZER, .space = PTHREAD_COND_INITIALIZER, .cur = &log_batches[0] };
// Bytes written or dropped by the writer thread. Shared with forked TCP
// workers, which wait for the lines the parent queued before the fork
static _Atomic unsigned long *log_done = NULL;
// Held by the writer thread while it writes a batch and by a flush while it
// truncates, so a batch taken before a flush is never written after it.
// dnsmasq_log.lock is held only briefly, so fork() never waits for disk I/O
static pthread_mutex_t log_write_lock = PTHREAD_MUTEX_INITIALIZER;
// Advanced by a log flush, so lines taken before it are not written after it
static _Atomic unsigned int log_queue_generation = 0;
// Lines are queued only once pihole.log was written successfully. Otherwise,
// they are written directly so the caller can relay warnings to syslog
static _Atomic bool dnsmasq_log_ok = false;
// errno of a failing pihole.log, 0 again after the next successful write
static _Atomic int dnsmasq_log_error = 0;
// errno of a failure not stored as a diagnosis message yet
static _Atomic int dnsmasq_log_unreported = 0;

// Only the first error of a failure is kept, a later one may have found no
// open fd and carry a stale errno
static void dnsmasq_log_failed(const int err)
{
	if(dnsmasq_log.path == NULL)
		return;
	int expected = 0;
	if(atomic_compare_exchange_strong(&dnsmasq_log_error, &expected, err))
		atomic_store(&dnsmasq_log_unreported, err);
}

// dnsmasq forks per TCP query while FTL threads may be mid-write; without
// atfork handling the child would inherit a locked log mutex and hang on the
// first my_syslog() there.  Lock/unlock all log mutexes around fork().
static void log_atfork_prepare(void)
{
	pthread_mutex_lock(&ftl_log.lock);
	pthread_mutex_lock(&webserver_log.lock);
	pthread_mutex_lock(&dnsmasq_log.lock);
	pthread_mutex_lock(&log_queue.lock);
}
static void log_atfork_parent(void)
{
	pthread_mutex_unlock(&ftl_log.lock);
	pthread_mutex_unlock(&webserver_log.lock);
	pthread_mutex_unlock(&dnsmasq_log.lock);
	// The child waits for the queued lines, so write them out without delay
	if(log_queue.running && log_queue.cur->used > 0)
	{
		log_queue.hurry = true;
		pthread_cond_signal(&log_queue.wake);
	}
	pthread_mutex_unlock(&log_queue.lock);
}
static void log_atfork_child(void)
{
	pthread_mutex_unlock(&ftl_log.lock);
	pthread_mutex_unlock(&webserver_log.lock);
	pthread_mutex_unlock(&dnsmasq_log.lock);
	// Only the parent runs the writer thread and writes what is queued, the
	// child writes its own lines directly once the parent's are written
	log_queue.running = false;
	log_queue.cur->used = 0;
	log_queue.cur->reopen_at = SIZE_MAX;
	log_queue.cur->nwarn = 0;
	log_queue.fork_wait = log_queue.queued;
	log_queue.fork_waiting = log_done != NULL;
	pthread_mutex_unlock(&log_queue.lock);
}

// Return 1 if this fd is associated with any logfile to avoid
// dnsmasq closing it during initialization
int __attribute__((pure)) is_log_fd(const int fd)
{
	return fd == ftl_log.fd || fd == webserver_log.fd || fd == dnsmasq_log.fd ||
	       fd == dnsmasq_syslog_fd;
}

// The log directory belongs to the pihole user, so root does not follow a
// symbolic link in it
static int open_log(const char *path)
{
	const int nofollow = geteuid() == 0 ? O_NOFOLLOW : 0;
	return open(path, O_WRONLY|O_CREAT|O_APPEND|O_CLOEXEC|nofollow, S_IRUSR|S_IWUSR|S_IRGRP);
}

// Reopen the log if requested.  Must be called with log->lock held.
// Testing reopen_needed before fd == -1 lets SIGUSR2 revive a log whose
// initial open failed (missing directory, transient EACCES, ...) and makes
// sure a flush honors a rotation that happened since the last write.
static void reopen_log_fd(struct log_fd *log)
{
	if(!log->reopen_needed)
		return;

	log->reopen_needed = 0;
	if(log->fd != -1)
		close(log->fd);
	if(log->path != NULL)
		log->fd = open_log(log->path);
	else
		log->fd = -1;
}

// The logger writes with the raw write(2): FTLwrite() reports its failures
// through the logger, which would re-enter here under the lock already held
#undef write

// Append to FTL.log without its lock, for a caller that cannot wait on
// other threads (the crash watchdog)
void log_ftl_raw(const char *msg, const size_t len)
{
	if(ftl_log.fd == -1)
		return;
	const ssize_t ret = write(ftl_log.fd, msg, len);
	(void)ret;
}

static bool write_all(const int fd, const char *line, size_t len)
{
	ssize_t written = 0;
	while(written < (ssize_t)len)
	{
		ssize_t rc = write(fd, line + written, len - written);
		if(rc == -1)
		{
			if(errno == EINTR)
				continue;
			return false;
		}
		written += rc;
	}

	return true;
}

// Write to a log whose lock the caller holds
static bool write_log_locked(struct log_fd *log, const char *line, size_t len)
{
	// Reopen the log if requested.  This must be tested before the fd == -1
	// check so that SIGUSR2 can revive a log whose initial open failed (missing
	// directory, transient EACCES, ...).
	reopen_log_fd(log);

	// No usable descriptor: let the caller fall back to another channel
	if(log->fd == -1)
		return false;

	return write_all(log->fd, line, len);
}

// Writer-preferenced per-file lock: only the fd for this specific log is
// held, so writes to different files never contend.  The reopen flag is
// per-file so SIGUSR2 only touches the fd that actually needs it.
static bool write_log_line(struct log_fd *log, const char *line, size_t len)
{
	// Do not try to write when the path is unknown
	if(log->path == NULL)
		return false;

	// write() is a cancellation point, and a thread cancelled in it would
	// leave the lock held for every later log line, cleanup()'s included
	int cancelstate = PTHREAD_CANCEL_ENABLE;
	pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &cancelstate);

	// log->fd and log->reopen_needed are only accessed under the lock so a
	// reopen (e.g. from flush_dnsmasq_log()) can never race a concurrent write
	pthread_mutex_lock(&log->lock);
	const bool written = write_log_locked(log, line, len);
	pthread_mutex_unlock(&log->lock);
	pthread_setcancelstate(cancelstate, NULL);
	return written;
}

void clear_debug_flags(void)
{
	for(unsigned int i = 0; i < DEBUG_MAX; i++)
		debug_flags[i] = false;
}

void log_ctrl(bool plog, bool pstdout)
{
	print_log = plog;
	print_stdout = pstdout;
}

// Set a log_fd path from a config string.  The path is duplicated so
// that a config replacement (free_config + memcpy) cannot leave a
// dangling pointer in the reopen path.
static void set_log_path(struct log_fd *log, const char *path)
{
	if(log->path != NULL && path != NULL && strcmp(log->path, path) == 0)
		return; // unchanged
	if(log->path != NULL)
		free(log->path);
	log->path = path != NULL ? strdup(path) : NULL;
}

// Without pihole.log, send a dnsmasq line to syslog in the format dnsmasq
// itself sends: at the given facility, tagged dnsmasq[pid], dnsmasq-dhcp[pid], ...
// The socket is non-blocking, so a line is dropped rather than waited for when
// syslog cannot keep up. Returns false if pihole.log is used
bool FTL_syslog_dnsmasq(const int facility, const int priority, const char *func, const char *message)
{
	if(!dnsmasq_log_syslog)
		return false;

	// dnsmasq may read errno after logging
	const int saved_errno = errno;

	time_t now = time(NULL);
	char ctime_buf[26];
	const char *ctime_str = ctime_r(&now, ctime_buf);
	if(ctime_str == NULL)
		ctime_str = "Thu Jan  1 00:00:00 1970\n";

	// Cut at the length dnsmasq uses for its own syslog lines
	char line[1024];
	int len = snprintf(line, sizeof(line), "<%d>%.15s dnsmasq%s[%d]: %s", facility | priority,
	                   ctime_str + 4, func ? func : "", getpid(), message ? message : "");
	if(len < 0)
	{
		errno = saved_errno;
		return true;
	}
	if(len >= (int)sizeof(line))
		len = sizeof(line) - 1;

	// Under the pihole.log lock, which the atfork handlers already cover
	pthread_mutex_lock(&dnsmasq_log.lock);
	for(unsigned int attempt = 0; attempt < 2; attempt++)
	{
		if(dnsmasq_syslog_fd == -1)
		{
			dnsmasq_syslog_fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
			const struct sockaddr_un addr = { .sun_family = AF_UNIX, .sun_path = "/dev/log" };
			if(dnsmasq_syslog_fd != -1 &&
			   connect(dnsmasq_syslog_fd, (const struct sockaddr *)&addr, sizeof(addr)) == -1)
			{
				close(dnsmasq_syslog_fd);
				dnsmasq_syslog_fd = -1;
			}
			if(dnsmasq_syslog_fd == -1)
				break;
		}

		if(send(dnsmasq_syslog_fd, line, len, MSG_NOSIGNAL) != -1)
			break;

		// Reconnect once if the syslog daemon was restarted, drop the line
		// otherwise (EAGAIN: syslog is not keeping up)
		if(errno != ECONNREFUSED && errno != ENOTCONN && errno != ENOENT)
			break;
		close(dnsmasq_syslog_fd);
		dnsmasq_syslog_fd = -1;
	}
	pthread_mutex_unlock(&dnsmasq_log.lock);

	errno = saved_errno;
	return true;
}

// Open cached log fds from config paths.
// open_log_fds(true):  open FTL.log only (called early, before full config)
// open_log_fds(false): open webserver.log + pihole.log (called after config)
void open_log_fds(bool ftl)
{
	if(ftl)
	{
		// FTL.log - path is known from getLogFilePath()
		if(config.files.log.ftl.v.s != NULL)
		{
			set_log_path(&ftl_log, config.files.log.ftl.v.s);
			ftl_log.fd = open_log(ftl_log.path);
			if(ftl_log.fd == -1)
			{
				printf("ERROR: Opening of FTL log (%s) failed: %s\nUsing syslog instead!\n",
				       ftl_log.path, strerror(errno));
				syslog(LOG_ERR, "Opening of FTL\'s log file failed, using syslog instead!");
			}
		}
		return;
	}

	// webserver.log + pihole.log - paths are known after readFTLconf()
	if(config.files.log.webserver.v.s != NULL)
	{
		set_log_path(&webserver_log, config.files.log.webserver.v.s);
		if(webserver_log.fd >= 0)
			close(webserver_log.fd);
		webserver_log.fd = open_log(webserver_log.path);
		if(webserver_log.fd == -1)
		{
			log_warn("webserver.log is unavailable (%s); warnings are still relayed to the FTL log",
			         strerror(errno));
		}
	}

	// pihole.log (dnsmasq) - FTL owns this file from now on.  A stray "-"
	// sentinel (previously selected stderr) is healed by the config migration.
	// An empty path writes no pihole.log, every dnsmasq line goes to syslog
	if(config.files.log.dnsmasq.v.s != NULL)
	{
		const bool no_file = config.files.log.dnsmasq.v.s[0] == '\0';
		dnsmasq_log_syslog = no_file;
		set_log_path(&dnsmasq_log, no_file ? NULL : config.files.log.dnsmasq.v.s);
		if(dnsmasq_log.fd >= 0)
			close(dnsmasq_log.fd);
		dnsmasq_log.fd = no_file ? -1 : open_log(dnsmasq_log.path);
		if(dnsmasq_log.fd == -1 && !no_file)
		{
			dnsmasq_log_failed(errno);
			// misc.hide_dnsmasq_warn hides dnsmasq warnings from FTL.log and
			// the web diagnosis, not from pihole.log or syslog
			log_warn("pihole.log is unavailable (%s); dnsmasq warnings are relayed to syslog",
			         strerror(errno));
		}
	}

	// Register atfork handlers once, before any threads or dnsmasq forks
	// exist, so a TCP-query fork can never inherit a locked log mutex.
	// Invariant: fork() is never called from inside a log write, so these
	// handlers only need to cover the case where a thread holds a log mutex
	// at the moment of the fork.
	static bool atfork_registered = false;
	if(!atfork_registered)
	{
		atfork_registered = true;
		pthread_atfork(log_atfork_prepare, log_atfork_parent, log_atfork_child);
	}
}

// Signal that log fds need to be reopened (called from SIGUSR2 handler path)
void mark_log_reopen(void)
{
	ftl_log.reopen_needed = 1;
	webserver_log.reopen_needed = 1;
	dnsmasq_log.reopen_needed = 1;
}

// Return time(NULL) but with (up to) nanosecond accuracy
// The resolution of clock depends on the hardware implementation and cannot be
// changed by a particular process
double double_time(void)
{
	struct timespec tp;
	// POSIX.1-2008: "Applications should use the clock_gettime() function instead
	// of the obsolescent gettimeofday() function"
	clock_gettime(CLOCK_REALTIME, &tp);
	return tp.tv_sec + 1e-9*tp.tv_nsec;
}

// Get a human-readable time string
// timein is a double epoch-seconds timestamp as produced by double_time() so
// that the millisecond fraction comes from the timestamp itself
void get_timestr(char timestring[TIMESTR_SIZE], const double timein, const bool millis, const bool uri_compatible)
{
	const time_t seconds = (time_t)timein;
	struct tm tm;
	localtime_r(&seconds, &tm);
	char space = ' ';
	char colon = ':';
	if(uri_compatible)
	{
		space = '_';
		colon = '-';
	}

	if(millis)
	{
		// debug.extra bumps the resolution to microseconds so events
		// happening within the same millisecond can still be ordered.
		// Taken from timein rather than a gettimeofday() of its own: the
		// caller already sampled the clock, and a second sample here
		// would not describe the event being logged
		const bool micros = config.debug.extra.v.b;
		const double frac = timein - seconds;
		const int subsec = (int)(frac * (micros ? 1000000.0 : 1000.0));

		snprintf(timestring, TIMESTR_SIZE, "%d-%02d-%02d%c%02d%c%02d%c%02d.%0*i%c%s",
		        tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, space,
		        tm.tm_hour, colon, tm.tm_min, colon, tm.tm_sec, micros ? 6 : 3, subsec,
		        space, tm.tm_zone);
	}
	else
	{
		snprintf(timestring, TIMESTR_SIZE, "%d-%02d-%02d%c%02d%c%02d%c%02d%c%s",
		        tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, space,
		        tm.tm_hour, colon, tm.tm_min, colon, tm.tm_sec, space, tm.tm_zone);
	}

	// Ensure that the string is zero-terminated
	timestring[TIMESTR_SIZE - 1] = '\0';
}

// Return the current year
unsigned int get_year(const time_t timein)
{
	struct tm tm;
	localtime_r(&timein, &tm);
	return tm.tm_year + 1900;
}

static void get_idstr(char *idstr, size_t size)
{
	const int pid = getpid(); // Get the process ID of the calling process
	const int mpid = main_pid(); // Get the process ID of the main FTL process
	const int tid = gettid(); // Get the thread ID of the calling process

	// There are four cases we have to differentiate here:
	if(pid == tid)
		if(is_fork(mpid, pid))
			// Fork of the main process
			snprintf(idstr, size, "%i/F%i", pid, mpid);
		else
			// Main process
			snprintf(idstr, size, "%iM", pid);
	else
		if(is_fork(mpid, pid))
			// Thread of a fork of the main process
			snprintf(idstr, size, "%i/F%i/T%i", pid, mpid, tid);
		else
			// Thread of the main process
			snprintf(idstr, size, "%i/T%i", pid, tid);
}

const char * __attribute__((const)) priostr(const int priority, const enum debug_flag flag)
{
	switch (priority)
	{
		// system is unusable
		case LOG_EMERG:
			return "EMERG";
		// action must be taken immediately
		case LOG_ALERT:
			return "ALERT";
		// critical conditions
		case LOG_CRIT:
			return "CRIT";
		// error conditions
		case LOG_ERR:
			return "ERROR";
		// warning conditions
		case LOG_WARNING:
			return "WARNING";
		// normal but significant condition
		case LOG_NOTICE:
			return "NOTICE";
		// informational
		case LOG_INFO:
			return "INFO";
		// debug-level messages
		case LOG_DEBUG:
			return debugstr(flag);
		// invalid option
		default:
			return "UNKNOWN";
	}
}

const char *debugstr(const enum debug_flag flag)
{
	switch (flag)
	{
		case DEBUG_DATABASE:
			return "DEBUG_DATABASE";
		case DEBUG_NETWORKING:
			return "DEBUG_NETWORKING";
		case DEBUG_LOCKS:
			return "DEBUG_LOCKS";
		case DEBUG_QUERIES:
			return "DEBUG_QUERIES";
		case DEBUG_FLAGS:
			return "DEBUG_FLAGS";
		case DEBUG_SHMEM:
			return "DEBUG_SHMEM";
		case DEBUG_GC:
			return "DEBUG_GC";
		case DEBUG_ARP:
			return "DEBUG_ARP";
		case DEBUG_REGEX:
			return "DEBUG_REGEX";
		case DEBUG_API:
			return "DEBUG_API";
		case DEBUG_TLS:
			return "DEBUG_TLS";
		case DEBUG_OVERTIME:
			return "DEBUG_OVERTIME";
		case DEBUG_STATUS:
			return "DEBUG_STATUS";
		case DEBUG_CAPS:
			return "DEBUG_CAPS";
		case DEBUG_DNSSEC:
			return "DEBUG_DNSSEC";
		case DEBUG_VECTORS:
			return "DEBUG_VECTORS";
		case DEBUG_RESOLVER:
			return "DEBUG_RESOLVER";
		case DEBUG_EDNS0:
			return "DEBUG_EDNS0";
		case DEBUG_CLIENTS:
			return "DEBUG_CLIENTS";
		case DEBUG_ALIASCLIENTS:
			return "DEBUG_ALIASCLIENTS";
		case DEBUG_EVENTS:
			return "DEBUG_EVENTS";
		case DEBUG_HELPER:
			return "DEBUG_HELPER";
		case DEBUG_EXTRA:
			return "DEBUG_EXTRA";
		case DEBUG_CONFIG:
			return "DEBUG_CONFIG";
		case DEBUG_INOTIFY:
			return "DEBUG_INOTIFY";
		case DEBUG_WEBSERVER:
			return "DEBUG_WEBSERVER";
		case DEBUG_RESERVED:
			return "DEBUG_RESERVED";
		case DEBUG_NTP:
			return "DEBUG_NTP";
		case DEBUG_NETLINK:
			return "DEBUG_NETLINK";
		case DEBUG_TIMING:
			return "DEBUG_TIMING";
		case DEBUG_PERFORMANCE:
			return "DEBUG_PERFORMANCE";
		case DEBUG_DOTDOH:
			return "DEBUG_DOTDOH";
		case DEBUG_CLUSTER:
			return "DEBUG_CLUSTER";
		case DEBUG_MAX:
			return "DEBUG_MAX";
		case DEBUG_NONE: // fall through
		default:
			return "DEBUG_ANY";
	}
}

// Hand a line to the writer thread, waiting while the queue is full. The
// message starts at msg_off. Returns false if the thread is not running
static bool queue_dnsmasq_log(const char *line, const size_t len, const size_t msg_off, const int priority)
{
	const bool warn = priority <= LOG_WARNING;

	pthread_mutex_lock(&log_queue.lock);
	while(log_queue.running && log_queue.cur->used + len > LOG_QUEUE_SIZE)
	{
		// Do not let the writer thread wait for more lines
		pthread_cond_signal(&log_queue.wake);
		pthread_cond_wait(&log_queue.space, &log_queue.lock);
	}

	if(!log_queue.running)
	{
		pthread_mutex_unlock(&log_queue.lock);
		return false;
	}

	struct log_batch *cur = log_queue.cur;
	// The first line after logrotate's SIGUSR2 starts the new file
	if(dnsmasq_log.reopen_needed && cur->reopen_at == SIZE_MAX)
		cur->reopen_at = cur->used;
	if(warn && cur->nwarn < LOG_QUEUE_WARN)
	{
		cur->warn[cur->nwarn].off = cur->used + msg_off;
		cur->warn[cur->nwarn].len = len > msg_off + 1 ? len - msg_off - 1 : 0;
		cur->warn[cur->nwarn].prio = priority;
		cur->nwarn++;
	}
	memcpy(cur->buf + cur->used, line, len);
	const bool was_empty = cur->used == 0;
	cur->used += len;
	log_queue.queued += len;
	pthread_mutex_unlock(&log_queue.lock);

	// The writer thread sleeps only while the queue is empty
	if(was_empty)
		pthread_cond_signal(&log_queue.wake);

	return true;
}

// In a forked TCP worker, wait (up to 200 ms) until the lines the parent
// queued before the fork are written, so they precede the worker's own lines
static void wait_for_parent_log(void)
{
	if(!log_queue.fork_waiting)
		return;
	log_queue.fork_waiting = false;

	const struct timespec ms = { 0, 1000000L };
	for(unsigned int i = 0; i < 200; i++)
	{
		if((long)(atomic_load(log_done) - log_queue.fork_wait) >= 0)
			break;
		nanosleep(&ms, NULL);
	}
}

// Write a dnsmasq log line to pihole.log in dnsmasq's exact on-disk format.
// The message is the bare body (no timestamp, no prefix) as handed to
// FTL_dnsmasq_log() from my_syslog().  We reproduce dnsmasq's format:
//   "Jan  1 12:00:00 dnsmasq-dhcp[12345]: <message>\n"
// where the func suffix (e.g. "-dhcp", "-tftp") comes from the priority
// bits extracted in my_syslog().
bool FTL_write_dnsmasq_log(const char *message, const char *func, const int priority)
{
	// The prefix changes at most once a second, so format it only then:
	// ctime_r() costs more than everything else on this path together.
	// func is always one of my_syslog()'s string literals
	static _Thread_local char prefix[64];
	static _Thread_local size_t prefix_len = 0;
	static _Thread_local time_t prefix_time = 0;
	static _Thread_local pid_t prefix_pid = 0;
	static _Thread_local const char *prefix_func = NULL;
	time_t now = time(NULL);
	const pid_t pid = getpid();
	if(func == NULL)
		func = "";
	if(prefix_len == 0 || now != prefix_time || pid != prefix_pid || func != prefix_func)
	{
		// Locale-independent and thread-safe (unlike ctime()), and keeps the
		// on-disk format byte-identical to what dnsmasq wrote before.
		char ctime_buf[26];
		const char *ctime_str = ctime_r(&now, ctime_buf);
		if(ctime_str == NULL)
			ctime_str = "Thu Jan  1 00:00:00 1970\n";
		const int len = snprintf(prefix, sizeof(prefix), "%.15s dnsmasq%s[%d]: ", ctime_str + 4, func, pid);
		prefix_len = len > 0 && len < (int)sizeof(prefix) ? (size_t)len : 0;
		prefix_time = now;
		prefix_pid = pid;
		prefix_func = func;
	}

	char line[2048];
	size_t off = prefix_len;
	memcpy(line, prefix, off);
	const size_t msg_off = off;

	// Truncate so that the newline below still fits
	const char *msg = message ? message : "";
	const size_t len = strnlen(msg, sizeof(line) - 1 - off);
	memcpy(line + off, msg, len);
	off += len;

	if(off > 0 && line[off - 1] != '\n')
		line[off++] = '\n';

	if(atomic_load(&dnsmasq_log_ok) && queue_dnsmasq_log(line, off, msg_off, priority))
		return true;

	wait_for_parent_log();
	const bool written = write_log_line(&dnsmasq_log, line, off);
	if(written)
	{
		atomic_store(&dnsmasq_log_ok, true);
		atomic_store(&dnsmasq_log_error, 0);
	}
	else
		dnsmasq_log_failed(errno);
	return written;
}

// Store a failed pihole.log write as a diagnosis message, also when the log
// is writable again by now. Called every second, stores at most once a minute
void report_dnsmasq_log_error(void)
{
	static time_t last_try = 0;
	int err = atomic_load(&dnsmasq_log_unreported);
	if(err == 0)
		return;

	struct timespec now;
	clock_gettime(CLOCK_MONOTONIC, &now);
	if(last_try != 0 && now.tv_sec - last_try < 60)
		return;
	last_try = now.tv_sec;

	// Retried if the database cannot be written either, e.g., on a full disk
	if(log_logfile_error(dnsmasq_log.path, strerror(err)))
		atomic_compare_exchange_strong(&dnsmasq_log_unreported, &err, 0);
}

// Wait until the writer thread is woken up, but at most ms milliseconds
static void log_queue_wait(const long ms)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	ts.tv_sec += ms / 1000;
	ts.tv_nsec += (ms % 1000) * 1000000L;
	if(ts.tv_nsec >= 1000000000L)
	{
		ts.tv_sec++;
		ts.tv_nsec -= 1000000000L;
	}
	pthread_cond_timedwait(&log_queue.wake, &log_queue.lock, &ts);
}

// Write to pihole.log through a duplicate of its fd, so the log lock is not
// held during the write and a reopen cannot close the fd meanwhile
static bool write_log_part(const char *buf, const size_t len, const bool reopen)
{
	if(len == 0)
		return true;

	pthread_mutex_lock(&dnsmasq_log.lock);
	if(reopen || dnsmasq_log.fd == -1)
		reopen_log_fd(&dnsmasq_log);
	const int fd = dnsmasq_log.fd == -1 ? -1 : fcntl(dnsmasq_log.fd, F_DUPFD_CLOEXEC, 0);
	pthread_mutex_unlock(&dnsmasq_log.lock);
	if(fd == -1)
		return false;

	const bool written = write_all(fd, buf, len);
	close(fd);
	return written;
}

// Lines queued before logrotate's SIGUSR2 still go to the rotated file
static bool write_log_batch(const struct log_batch *batch)
{
	const size_t split = batch->reopen_at < batch->used ? batch->reopen_at : batch->used;
	const bool before = write_log_part(batch->buf, split, false);
	const bool after = write_log_part(batch->buf + split, batch->used - split, true);
	return before && after;
}

// Write out the lines queued for pihole.log until FTL shuts down, also those
// queued during the shutdown
void *dnsmasq_log_thread(void *val)
{
	(void)val; // Mark parameter as unused

	// Set thread name
	prctl(PR_SET_NAME, thread_names[LOG_WRITER], 0, 0, 0);

	// Cancelling the thread while it waits would leave the queue locked
	pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, NULL);

	char *front = malloc(LOG_QUEUE_SIZE);
	char *back = malloc(LOG_QUEUE_SIZE);
	if(front == NULL || back == NULL)
	{
		log_err("Cannot allocate memory for the pihole.log queue, writing it directly");
		free(front);
		free(back);
		return NULL;
	}

	// Without it, forked TCP workers do not wait for the queued lines
	_Atomic unsigned long *done = mmap(NULL, sizeof(*done), PROT_READ|PROT_WRITE,
	                                   MAP_SHARED|MAP_ANONYMOUS, -1, 0);
	if(done == MAP_FAILED)
	{
		log_warn("Cannot share the pihole.log queue state: %s", strerror(errno));
		done = NULL;
	}

	// Wait on a clock that is not affected by setting the system time
	pthread_condattr_t attr;
	pthread_condattr_init(&attr);
	pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
	pthread_cond_init(&log_queue.wake, &attr);
	pthread_condattr_destroy(&attr);

	pthread_mutex_lock(&log_queue.lock);
	if(done != NULL)
		atomic_store(done, log_queue.queued);
	log_done = done;
	log_batches[0].buf = front;
	log_batches[1].buf = back;
	log_queue.cur = &log_batches[0];
	log_queue.cur->used = 0;
	log_queue.cur->reopen_at = SIZE_MAX;
	log_queue.cur->nwarn = 0;
	log_queue.running = true;
	while(true)
	{
		// Wake up regularly to notice a shutdown
		while(log_queue.cur->used == 0 && !killed)
			log_queue_wait(500);

		// Shutting down and everything is written
		if(log_queue.cur->used == 0)
			break;

		// Collect lines for a moment, so the DNS thread wakes this thread up
		// only once per batch
		if(!killed && !log_queue.hurry)
			log_queue_wait(10);

		// Lines flushed meanwhile
		if(log_queue.cur->used == 0)
			continue;

		// Swap buffers so new lines can be queued while these are written
		struct log_batch *batch = log_queue.cur;
		const unsigned int generation = log_queue_generation;
		log_queue.cur = batch == &log_batches[0] ? &log_batches[1] : &log_batches[0];
		log_queue.cur->used = 0;
		log_queue.cur->reopen_at = SIZE_MAX;
		log_queue.cur->nwarn = 0;
		log_queue.hurry = false;
		pthread_cond_broadcast(&log_queue.space);
		pthread_mutex_unlock(&log_queue.lock);

		// Drop the lines if pihole.log was flushed after they were taken
		bool failed = false;
		pthread_mutex_lock(&log_write_lock);
		if(generation == log_queue_generation && !write_log_batch(batch))
		{
			dnsmasq_log_failed(errno);
			atomic_store(&dnsmasq_log_ok, false);
			failed = true;
		}
		pthread_mutex_unlock(&log_write_lock);

		// Relay the warnings and errors that did not make it to pihole.log
		if(failed)
			for(unsigned int i = 0; i < batch->nwarn; i++)
				syslog(batch->warn[i].prio, "%.*s", (int)batch->warn[i].len,
				       batch->buf + batch->warn[i].off);

		if(log_done != NULL)
			atomic_fetch_add(log_done, batch->used);

		pthread_mutex_lock(&log_queue.lock);
	}

	// Lines are written directly from now on
	log_queue.running = false;
	log_batches[0].buf = NULL;
	log_batches[1].buf = NULL;
	pthread_cond_broadcast(&log_queue.space);
	pthread_mutex_unlock(&log_queue.lock);

	free(front);
	free(back);
	return NULL;
}

void __attribute__ ((format (printf, 3, 4))) _FTL_log(const int priority, const enum debug_flag flag, const char *format, ...)
{
	char timestring[TIMESTR_SIZE];
	va_list args;

	// We have been explicitly asked to not print anything to the log
	if(!print_log && !print_stdout)
		return;

	// Get human-readable time
	get_timestr(timestring, double_time(), true, false);

	// Get and log PID of current process to avoid ambiguities when more than one
	// pihole-FTL instance is logging into the same file
	char idstr[42];
	get_idstr(idstr, sizeof(idstr));
	const char *prio = priostr(priority, flag);

	// Print to stdout before writing to file
	if((!daemonmode || cli_mode) && print_stdout)
	{
		// Only print time/ID string when not in direct user interaction (CLI mode)
		if(!cli_mode)
			printf("%s [%s] %s: ", timestring, idstr, prio);
		va_start(args, format);
		vprintf(format, args);
		va_end(args);
		printf("\n");
	}

	// Print to log file or syslog
	if(print_log)
	{
		// Add line to FIFO buffer
		char buffer[MAX_MSG_FIFO + 1u];
		va_start(args, format);
		const size_t len = vsnprintf(buffer, MAX_MSG_FIFO, format, args) + 1u; /* include zero-terminator */
		va_end(args);
		add_to_fifo_buffer(FIFO_FTL, buffer, prio, len > MAX_MSG_FIFO ? MAX_MSG_FIFO : len);

		// Format full line and write to cached fd.  Bounded to one 2048-byte
		// write per line so O_APPEND guarantees a line never interleaves with
		// another thread's - lines past the cap are truncated (a deliberate
		// trade-off of the cached-fd design vs. the old unbounded vfprintf()).
		char line[2048];
		int off = snprintf(line, sizeof(line), "%s [%s] %s: ", timestring, idstr, prio);

		// Clamp before using off as an offset - snprintf returns the would-be
		// length on truncation and sizeof(line) - off would underflow otherwise;
		// it may also return negative on an encoding error
		if(off < 0 || off >= (int)sizeof(line))
			off = sizeof(line) - 1;

		va_start(args, format);
		off += vsnprintf(line + off, sizeof(line) - off, format, args);
		va_end(args);

		// Clamp to buffer end - snprintf returns would-be length on truncation
		if(off < 0 || off >= (int)sizeof(line))
			off = sizeof(line) - 1;

		line[off++] = '\n';

		if(!write_log_line(&ftl_log, line, off))
		{
			// Fallback: syslog if fd is unavailable or write failed
			va_start(args, format);
			vsyslog(priority, format, args);
			va_end(args);
		}
	}
}

void __attribute__ ((format (printf, 3, 4))) _log_web(const int priority, const enum debug_flag flag, const char *format, ...)
{
	// We have been explicitly asked to not print anything to the log
	if(!print_log && !print_stdout)
		return;

	char timestring[TIMESTR_SIZE];
	const double now = double_time();
	va_list args;

	// Get human-readable time
	get_timestr(timestring, now, true, false);

	// Get and log PID of current process to avoid ambiguities when more than one
	// pihole-FTL instance is logging into the same file
	char idstr[42];
	get_idstr(idstr, sizeof(idstr));
	const char *prio = priostr(priority, flag);

	// Relay severe messages through _FTL_log() when webserver.log is
	// unavailable or a write fails, and skip the stdout print when a
	// relay will happen - _FTL_log() prints it itself, so it would
	// otherwise appear twice.
	const bool severe = print_log && priority <= LOG_WARNING;
	bool printed_stdout = false;

	// Print to stdout before writing to file
	if(!(severe && webserver_log.fd == -1) && (!daemonmode || cli_mode) && print_stdout)
	{
		printed_stdout = true;
		// Only print time/ID string when not in direct user interaction (CLI mode)
		if(!cli_mode)
			printf("%s [%s] %s: ", timestring, idstr, prio);
		va_start(args, format);
		vprintf(format, args);
		va_end(args);
		printf("\n");
	}

	// Print to log file or FIFO
	if(print_log)
	{
		// Add line to FIFO buffer
		char buffer[MAX_MSG_FIFO + 1u];
		va_start(args, format);
		const size_t len = vsnprintf(buffer, MAX_MSG_FIFO, format, args) + 1u; /* include zero-terminator */
		va_end(args);
		add_to_fifo_buffer(FIFO_WEBSERVER, buffer, prio, len > MAX_MSG_FIFO ? MAX_MSG_FIFO : len);

		// Format full line and write to cached fd
		char line[2048];
		int off = snprintf(line, sizeof(line), "%s [%s] %s: ", timestring, idstr, prio);

		// Clamp before using off as an offset - snprintf returns the would-be
		// length on truncation and sizeof(line) - off would underflow otherwise;
		// it may also return negative on an encoding error
		if(off < 0 || off >= (int)sizeof(line))
			off = sizeof(line) - 1;

		va_start(args, format);
		off += vsnprintf(line + off, sizeof(line) - off, format, args);
		va_end(args);

		// Clamp to buffer end - snprintf returns would-be length on truncation
		if(off < 0 || off >= (int)sizeof(line))
			off = sizeof(line) - 1;

		line[off++] = '\n';

		if(!write_log_line(&webserver_log, line, off))
		{
			// Web log write failed (unusable descriptor or a mid-write
			// error) - keep severe messages durable by relaying them to
			// FTL.log/syslog, matching _FTL_log()'s own fallback.  Skip
			// the relay when we already printed to stdout above so the
			// line does not appear twice on the console.
			if(severe && !printed_stdout)
				_FTL_log(priority, flag, "%s", buffer);
		}
	}
}

// Log helper activity (may be script or lua)
void FTL_log_helper(const unsigned int n, ...)
{
	// Only log helper debug messages if enabled
	if(!(config.debug.helper.v.b))
		return;

	// Extract all variable arguments
	va_list args;
	char **arg = calloc(n, sizeof(char*));
	va_start(args, n);
	for(unsigned int i = 0; i < n; i++)
	{
		char *argin = va_arg(args, char*);
		if(argin == NULL)
			arg[i] = NULL;
		else
			arg[i] = argin;
	}

	// Select appropriate logging format
	switch (n)
	{
		case 1:
			log_debug(DEBUG_HELPER, "Script: Starting helper for action \"%s\"", arg[0]);
			break;
		case 2:
			log_debug(DEBUG_HELPER, "Script: FAILED to execute \"%s\": %s", arg[0], arg[1]);
			break;
		case 5:
			log_debug(DEBUG_HELPER, "Script: Executing \"%s\" with arguments: \"%s %s %s %s\"",
			          arg[0], arg[1], arg[2], arg[3], arg[4]);
			break;
		default:
			log_debug(DEBUG_HELPER, "ERROR: Unsupported number of arguments passed to FTL_log_helper(): %u", n);
			break;
	}
	va_end(args);
	free(arg);
}

void format_memory_size(char prefix[2], const off_t bytes, double * const formatted)
{
	unsigned int i;
	*formatted = bytes;
	// Determine exponent for human-readable display
	const char prefixes[] = { '\0', 'k', 'M', 'G', 'T', 'P', 'E', 'Z', 'Y', 'R', '?' };
	for(i = 0; i < sizeof(prefixes)/sizeof(*prefixes) - 1; i++)
	{
		if(*formatted <= 1024.0)
			break;
		*formatted /= 1024.0;
	}
	// Chose matching SI prefix
	prefix[0] = prefixes[i];
	prefix[1] = '\0';
}

// Human-readable time
void format_time(char buffer[42], unsigned long seconds, double milliseconds)
{
	unsigned long umilliseconds = 0;
	if(milliseconds > 0)
	{
		seconds = milliseconds / 1000;
		umilliseconds = (unsigned long)milliseconds % 1000;
	}
	const unsigned int days = seconds / (60 * 60 * 24);
	seconds -= days * (60 * 60 * 24);
	const unsigned int hours = seconds / (60 * 60);
	seconds -= hours * (60 * 60);
	const unsigned int minutes = seconds / 60;
	seconds %= 60;

	buffer[0] = ' ';
	buffer[1] = '\0';
	if(days > 0)
		sprintf(buffer + strlen(buffer), "%ud ", days);
	if(hours > 0)
		sprintf(buffer + strlen(buffer), "%uh ", hours);
	if(minutes > 0)
		sprintf(buffer + strlen(buffer), "%um ", minutes);
	if(seconds > 0)
		sprintf(buffer + strlen(buffer), "%lus ", seconds);

	// Only append milliseconds when the timer value is less than 10 seconds
	if((days + hours + minutes) == 0 && seconds < 10 && umilliseconds > 0)
		sprintf(buffer + strlen(buffer), "%lums ", umilliseconds);
}

void FTL_log_dnsmasq_fatal(const char *format, ...)
{
	if(!print_log)
		return;
	// Build a complete string from possible multi-part string passed from dnsmasq
	char message[256] = { 0 };
	va_list args;
	va_start(args, format);
	vsnprintf(message, sizeof(message), format, args);
	va_end(args);
	message[255] = '\0';

	// Log error into FTL's log + message table
	logg_fatal_dnsmasq_message(message);
}

void log_counter_info(void)
{
	log_info(" -> Total DNS queries: %u", counters->queries);
	log_info(" -> Cached DNS queries: %u", get_cached_count());
	log_info(" -> Forwarded DNS queries: %u", get_forwarded_count());
	log_info(" -> Blocked DNS queries: %u", get_blocked_count());
	log_info(" -> Unknown DNS queries: %u", counters->status[QUERY_UNKNOWN]);
	log_info(" -> Unique domains: %u", counters->domains_total);
	log_info(" -> Unique clients: %u", counters->clients_total);
	log_info(" -> DNS cache records: %u", counters->dns_cache_size);
	log_info(" -> Known forward destinations: %u", counters->upstreams);
}

void log_FTL_version(const bool crashreport)
{
	log_info("FTL branch: %s", git_branch());
	log_info("FTL version: %s", get_FTL_version());
	log_info("FTL commit: %s", git_hash());
	log_info("FTL date: %s", git_date());
	if(crashreport)
	{
		char *username_now = getUserName();
		log_info("FTL user: started as %s, ended as %s", username, username_now);
		free(username_now);
	}
	else
		log_info("FTL user: %s", username);
	log_info("Compiled for %s using %s", ftl_arch(), ftl_cc());
}

static char *FTLversion = NULL;
const char __attribute__ ((malloc)) *get_FTL_version(void)
{
	// Obtain FTL version if not already determined
	if(FTLversion == NULL)
	{
		if(strlen(git_tag()) > 1 )
		{
			if (strlen(git_version()) > 1)
			{
				// Copy version string if this is a tagged release
				FTLversion = strdup(git_version());
			}

		}
		else if(strlen(git_hash()) > 0)
		{
			// Build special version string when there is a hash
			FTLversion = calloc(13, sizeof(char));
			// Build version by appending 7 characters of the hash to "vDev-"
			snprintf(FTLversion, 13, "vDev-%.7s", git_hash());
		}
		else
		{
			// Fallback for tarball build, etc. without any GIT subsystem
			FTLversion = strdup("UNKNOWN (not a GIT build)");
		}
	}

	return FTLversion;
}

const char __attribute__ ((const)) *get_ordinal_suffix(unsigned int number)
{
	if((number % 100) > 9 && (number % 100) < 20)
	{
		// If the tens digit of a number is 1, then "th" is written
		// after the number. For example: 13th, 19th, 112th, 9,311th.
		return "th";
	}

	// If the tens digit is not equal to 1, then the following table could be used:
	switch (number % 10)
	{
	case 1: // If the units digit is 1: This is written after the number "1st"
		return "st";
	case 2: // If the units digit is 2: This is written after the number "2nd"
		return "nd";
	case 3: // If the units digit is 3: This is written after the number "3rd"
		return "rd";
	default: // If the units digit is 0 or 4-9: This is written after the number "9th"
		return "th";
	}
	// For example: 2nd, 7th, 20th, 23rd, 52nd, 135th, 301st BUT 311th (covered above)
}

static size_t utf8_seq_len(const char *p, const size_t avail)
{
	const unsigned char c = (unsigned char)p[0];
	const size_t n = c >= 0xC2 && c <= 0xDF ? 1 :
	                 c >= 0xE0 && c <= 0xEF ? 2 :
	                 c >= 0xF0 && c <= 0xF4 ? 3 : 0;

	if(n == 0 || avail < n + 1u)
		return 0;

	const unsigned char lo = c == 0xE0 ? 0xA0u : c == 0xF0 ? 0x90u : 0x80u;
	const unsigned char hi = c == 0xED ? 0x9Fu : c == 0xF4 ? 0x8Fu : 0xBFu;
	const unsigned char first = (unsigned char)p[1];

	if(c == 0xC2 && first <= 0x9Fu)
		return 0;

	if(first < lo || first > hi)
		return 0;

	for(size_t i = 2; i <= n; i++)
		if(((unsigned char)p[i] & 0xC0u) != 0x80u)
			return 0;

	return n + 1u;
}

// Converts a buffer of specified length to ASCII representation as it was a C
// string literal. Returns how much bytes from source was processed
// Inspired by https://stackoverflow.com/a/56123950
static int binbuf_to_escaped_C_literal(const char *src_buf, size_t src_sz,
                                       char *dst_str, size_t dst_sz,
                                       const bool keep_utf8)
{
	const char *src = src_buf;
	char *dst = dst_str;

	// Special handling for empty strings
	if(src_sz == 0)
	{
		strncpy(dst_str, "(empty)", dst_sz);
		dst_str[dst_sz-1] = '\0';
		return 0;
	}

	while (src < src_buf + src_sz)
	{
		// Check if we have enough space before writing
		// Worst case: we need 4 chars for "0x00" + null terminator for
		// one byte of input
		if (dst > dst_str + dst_sz - 5)
			break;

		if(keep_utf8 && ((unsigned char)*src & 0x80u) != 0u)
		{
			const size_t seq = utf8_seq_len(src, (src_buf + src_sz) - src);
			if(seq > 1)
			{
				memcpy(dst, src, seq);
				dst += seq;
				src += seq;
			}
			else
			{
				sprintf(dst, "\\x%02X", (unsigned char)*src);
				dst += 4;
				src++;
			}
			continue;
		}

		// backslash matches isprint(), but escape it to distinguish a literal \n from a newline
		if(*src == '\\')
		{
			*dst++ = '\\';
			*dst++ = '\\';
			src++;
		}
		else if(keep_utf8 ? ((unsigned char)*src >= 0x20u && *src != 0x7F)
		             : isprint((unsigned char)*src))
		{
			*dst++ = *src++;
		}
		else
		{
			// Handle special characters
			switch(*src)
			{
				case '\n':
					*dst++ = '\\';
					*dst++ = 'n';
					break;
				case '\r':
					*dst++ = '\\';
					*dst++ = 'r';
					break;
				case '\t':
					*dst++ = '\\';
					*dst++ = 't';
					break;
				case '\0':
					*dst++ = '\\';
					*dst++ = '0';
					break;
				default:
					sprintf(dst, "\\x%02X", (unsigned char)*src);
					dst += 4;
					break;
			}
			src++;
		}
	}

	// Zero-terminate buffer
	*dst = '\0';

	return src - src_buf;
}

/**
 * @brief Escapes binary data to be printable as a C string literal.
 *
 * This function allocates a new string and converts the input buffer into an escaped
 * C string literal, suitable for safe printing or logging. Each character in the source
 * buffer may be escaped, so the output buffer is allocated with enough space for the
 * worst-case scenario (every character is escaped as \xNN).
 *
 * @param src_buf Pointer to the source buffer to escape.
 * @param src_sz  Size of the source buffer in bytes.
 * @return Pointer to the newly allocated escaped string, or NULL on allocation or conversion failure.
 *         The returned string must be freed by the caller.
 */
static char * __attribute__((malloc)) escape_buf(const char *src_buf, size_t src_sz,
                                                 const bool keep_utf8)
{
	// Allocate memory for the escaped string
	char *escaped_str = malloc(src_sz * 4 + 1); // Worst case: every char is escaped
	if(!escaped_str)
		return NULL;

	// Convert buffer to escaped C literal
	const int processed = binbuf_to_escaped_C_literal(src_buf, src_sz, escaped_str,
	                                                  src_sz * 4 + 1, keep_utf8);
	if(processed < 0)
	{
		free(escaped_str);
		return NULL;
	}

	return escaped_str;
}

/**
 * @brief Escapes binary data to be printable as a C string literal.
 *
 * @param src_buf Pointer to the source buffer to escape.
 * @param src_sz  Size of the source buffer in bytes.
 * @return Pointer to the newly allocated escaped string, or NULL on allocation or conversion failure.
 *         The returned string must be freed by the caller.
 */
char * __attribute__((malloc)) escape_data(const char *src_buf, size_t src_sz)
{
	return escape_buf(src_buf, src_sz, false);
}

/**
 * @brief Escapes a given input string into a C-style escaped string literal.
 *
 * This function takes an input string and returns a newly allocated string
 * where all characters are escaped as necessary to form a valid C string literal.
 * The returned string must be freed by the caller.
 *
 * @param input The input string to escape. May be NULL.
 * @return A pointer to the newly allocated escaped string, or NULL if input is NULL
 *         or memory allocation fails.
 *
 * @note The returned string is allocated with calloc and must be freed by the caller.
 * @note Uses binbuf_to_escaped_C_literal to perform the actual escaping.
 */
char * __attribute__ ((malloc)) escape_string(const char *input)
{
	return input == NULL ? NULL : escape_data(input, strlen(input));
}

char * __attribute__ ((malloc)) escape_control_chars(const char *input)
{
	if(input == NULL)
		return NULL;
	if(input[0] == '\0')
		return strdup("");
	return escape_buf(input, strlen(input), true);
}

const char * __attribute__ ((pure)) short_path(const char *full_path)
{
	const char *shorter = strstr(full_path, "src/");
	return shorter != NULL ? shorter : full_path;
}

void print_FTL_version(void)
{
    printf("Pi-hole FTL %s\n", get_FTL_version());
}

// Skip leading string if found
static const char *skipStr(const char *startstr, const char *message)
{
	const size_t startlen = strlen(startstr);
	if(strncmp(startstr, message, startlen) == 0)
		return message + startlen;
	else
		return message;
}

void dnsmasq_diagnosis_warning(const char *message)
{
	// Crop away any existing initial "warning: "
	logg_warn_dnsmasq_message(skipStr("warning: ", message));
}

void add_to_fifo_buffer(const enum fifo_logs which, const char *payload, const char *prio, const size_t length)
{
	const double now = double_time();

	// Do not try to log when shared memory isn't initialized yet
	if(!fifo_log)
		return;

	// Nothing to store. A zero length would index message[idx][-1] when
	// looking for a trailing newline below, so drop the record entirely
	// rather than consuming a slot for it
	if(payload == NULL || length == 0)
		return;

	// Ring buffer: message number n goes into slot n % LOG_SIZE, so a full
	// log overwrites its oldest message without moving the others
	const unsigned int idx = fifo_log->logs[which].next_id++ % LOG_SIZE;

	// Copy string
	// We need to use the pre-allocated buffer in shared memory as we share
	// this FIFO with forks and friends, so we can't use strdup()
	// Reserve one byte for the NUL terminator so we never write past the end
	// of message[idx] (which is MAX_MSG_FIFO bytes, indices 0..MAX_MSG_FIFO-1)
	size_t copybytes = length < (MAX_MSG_FIFO - 1u) ? length : (MAX_MSG_FIFO - 1u);
	memcpy(fifo_log->logs[which].message[idx], payload, copybytes);

	// Zero-terminate buffer, truncate newline if found
	if(fifo_log->logs[which].message[idx][copybytes - 1u] == '\n')
		fifo_log->logs[which].message[idx][copybytes - 1u] = '\0';
	else
		fifo_log->logs[which].message[idx][copybytes] = '\0';

	// Replace last bytes by "...\0" if we truncated the message
	if(length >= MAX_MSG_FIFO)
	{
		fifo_log->logs[which].message[idx][MAX_MSG_FIFO - 4] = '.';
		fifo_log->logs[which].message[idx][MAX_MSG_FIFO - 3] = '.';
		fifo_log->logs[which].message[idx][MAX_MSG_FIFO - 2] = '.';
		fifo_log->logs[which].message[idx][MAX_MSG_FIFO - 1] = '\0';
	}

	// Set timestamp
	fifo_log->logs[which].timestamp[idx] = now;

	// Set prio
	fifo_log->logs[which].prio[idx] = prio;
}

bool flush_dnsmasq_log(void)
{
	const double mintime = double_time();
	int trunc_err = 0;

	// Wait for a pending write before taking the SHM lock, so a stuck writer
	// cannot hold up DNS. Lock order is write lock, SHM, per-file lock
	pthread_mutex_lock(&log_write_lock);

	// Lock shared memory
	lock_shm();

	// Drop the lines not written yet, including those the writer thread has
	// already taken from the queue
	pthread_mutex_lock(&log_queue.lock);
	if(log_done != NULL)
		atomic_fetch_add(log_done, log_queue.cur->used);
	log_queue.cur->used = 0;
	log_queue.cur->reopen_at = SIZE_MAX;
	log_queue.cur->nwarn = 0;
	log_queue_generation++;
	pthread_cond_broadcast(&log_queue.space);
	pthread_mutex_unlock(&log_queue.lock);

	// Truncate pihole.log via its cached fd; O_APPEND appends future writes
	// to the empty file.
	pthread_mutex_lock(&dnsmasq_log.lock);

	// Reopen first if logrotate's SIGUSR2 fired since the last write, so the
	// truncation hits the current file instead of the rotated one the cached
	// fd still points at.
	reopen_log_fd(&dnsmasq_log);

	if(dnsmasq_log.path == NULL)
		trunc_err = 0;           // files.log.dnsmasq is empty, no pihole.log
	else if(dnsmasq_log.fd == -1)
	{
		dnsmasq_log_failed(errno);
		trunc_err = -1;          // no log file open
	}
	// EINVAL: not a regular file, e.g., /dev/null, there is nothing to truncate
	else if(ftruncate(dnsmasq_log.fd, 0) == -1 && errno != EINVAL)
		trunc_err = errno;       // the fd stays usable for future writes
	pthread_mutex_unlock(&dnsmasq_log.lock);
	pthread_mutex_unlock(&log_write_lock);

	// Flush the FIFO, in-memory datastructure and database even if the
	// truncation above failed; the log file is then just left non-empty
	if(fifo_log)
	{
		// Keep counting, clients ask for the messages after the last ID
		// they have seen
		const unsigned int next_id = fifo_log->logs[FIFO_DNSMASQ].next_id;
		memset(&fifo_log->logs[FIFO_DNSMASQ], 0, sizeof(fifo_log->logs[FIFO_DNSMASQ]));
		fifo_log->logs[FIFO_DNSMASQ].next_id = next_id;
	}

	// Clean internal datastructure
	runGC(time(NULL), NULL, true);

	// Unlock shared memory
	unlock_shm();

	// Report a failed truncation now that the SHM lock is released
	if(trunc_err == -1)
		log_warn("Could not truncate pihole.log: no log file is open");
	else if(trunc_err > 0)
		log_err("Could not truncate log file %s: %s", dnsmasq_log.path, strerror(trunc_err));

	// Flush last 24 hours of on-disk database
	if(!delete_recent_queries_from_db(mintime - 86400.0))
	{
		log_err("Could not flush on-disk database");
		return false;
	}

	if(trunc_err != 0)
		return false;

	log_info("Log has been flushed due to API request");

	return true;
}
