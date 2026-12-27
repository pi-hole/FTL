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
// open(), O_WRONLY, O_APPEND, O_CLOEXEC, O_NOFOLLOW
#include <fcntl.h>
// PATH_MAX
#include <limits.h>
// _Atomic
#include <stdatomic.h>

static bool print_log = true, print_stdout = true;
static bool ftl_log_available = true;
static const char *process = "";
bool debug_flags[DEBUG_MAX] = { false };

// Path of FTL.log for log_ftl_raw(). A copy, because cleanup() frees the
// configured path before a hanging exit() may still need it
static char ftl_log_raw_path[PATH_MAX] = "";

// Remember where log_ftl_raw() writes to. The path does not change while FTL
// runs, so this is called once, before anything could need it
void prepare_log_ftl_raw(void)
{
	if(config.files.log.ftl.v.s != NULL)
		strncpy(ftl_log_raw_path, config.files.log.ftl.v.s, sizeof(ftl_log_raw_path) - 1);
}

// Append to FTL.log without any lock or allocation, for a caller that cannot
// wait on other threads (the crash watchdog). Not in CLI mode, which does not
// log to FTL.log
void log_ftl_raw(const char *msg, const size_t len)
{
	if(!print_log || ftl_log_raw_path[0] == '\0')
		return;
	const int fd = open(ftl_log_raw_path, O_WRONLY|O_APPEND|O_CLOEXEC|O_NOFOLLOW);
	if(fd == -1)
		return;
	// libc's write(): FTLwrite() logs a failure, which may wait for a lock
	const ssize_t ret = (write)(fd, msg, len);
	(void)ret;
	close(fd);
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

void init_FTL_log(const char *name)
{
	// Open the log file in append/create mode
	if(config.files.log.ftl.v.s != NULL)
	{
		FILE *logfile = NULL;
		if((logfile = FTLfopen_nowarn(config.files.log.ftl.v.s, "a+")) == NULL)
		{
			printf("ERROR: Opening of FTL log (%s) failed: %s\nUsing syslog instead!\n",
			       config.files.log.ftl.v.s, strerror(errno));
			syslog(LOG_ERR, "Opening of FTL\'s log file failed, using syslog instead!");
			ftl_log_available = false;
		}
		else
			ftl_log_available = true;

		// Close log file
		if(logfile != NULL)
			fclose(logfile);
	}

	// Store process name (if available), strip path if found
	if(name != NULL)
	{
		if(strrchr(name, '/') != NULL)
			process = strrchr(name, '/')+1;
		else
			process = name;
	}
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
void get_timestr(char timestring[TIMESTR_SIZE], const time_t timein, const bool millis, const bool uri_compatible)
{
	struct tm tm;
	localtime_r(&timein, &tm);
	char space = ' ';
	char colon = ':';
	if(uri_compatible)
	{
		space = '_';
		colon = '-';
	}

	if(millis)
	{
		struct timeval tv;
		gettimeofday(&tv, NULL);
		const int millisec = tv.tv_usec/1000;

		snprintf(timestring, TIMESTR_SIZE, "%d-%02d-%02d%c%02d%c%02d%c%02d.%03i%c%s",
		        tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, space,
		        tm.tm_hour, colon, tm.tm_min, colon, tm.tm_sec, millisec, space, tm.tm_zone);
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

static const char * __attribute__((const)) priostr(const int priority, const enum debug_flag flag)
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
		case DEBUG_MAX:
			return "DEBUG_MAX";
		case DEBUG_NONE: // fall through
		default:
			return "DEBUG_ANY";
	}
}

void __attribute__ ((format (printf, 3, 4))) _FTL_log(const int priority, const enum debug_flag flag, const char *format, ...)
{
	char timestring[TIMESTR_SIZE];
	va_list args;

	// We have been explicitly asked to not print anything to the log
	if(!print_log && !print_stdout)
		return;

	// Get human-readable time
	get_timestr(timestring, time(NULL), true, false);

	// Get and log PID of current process to avoid ambiguities when more than one
	// pihole-FTL instance is logging into the same file
	char idstr[42];
	const int pid = getpid(); // Get the process ID of the calling process
	const int mpid = main_pid(); // Get the process ID of the main FTL process
	const int tid = gettid(); // Get the thread ID of the calling process

	const char *prio = priostr(priority, flag);

	// There are four cases we have to differentiate here:
	if(pid == tid)
		if(is_fork(mpid, pid))
			// Fork of the main process
			snprintf(idstr, sizeof(idstr)-1, "%i/F%i", pid, mpid);
		else
			// Main process
			snprintf(idstr, sizeof(idstr)-1, "%iM", pid);
	else
		if(is_fork(mpid, pid))
			// Thread of a fork of the main process
			snprintf(idstr, sizeof(idstr)-1, "%i/F%i/T%i", pid, mpid, tid);
		else
			// Thread of the main process
			snprintf(idstr, sizeof(idstr)-1, "%i/T%i", pid, tid);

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

		bool logged = false;
		if(ftl_log_available && config.files.log.ftl.v.s != NULL)
		{
			// Open log file, a failure is handled below and must not be
			// logged into this very file
			FILE *logfile = FTLfopen_nowarn(config.files.log.ftl.v.s, "a+");

			// Write to log file
			if(logfile != NULL)
			{
				// Prepend message with identification string and priority
				fprintf(logfile, "%s [%s] %s: ", timestring, idstr, prio);

				// Log message
				va_start(args, format);
				vfprintf(logfile, format, args);
				va_end(args);

				// Append newline character to the end of the file
				fputc('\n', logfile);

				// Close file after writing
				fclose(logfile);

				logged = true;
			}
			else if(!daemonmode)
			{
				printf("!!! WARNING: Writing to FTL\'s log file failed!\n");
				syslog(LOG_ERR, "Writing to FTL\'s log file failed!");
			}
		}
		if(!logged)
		{
			// Syslog logging
			va_start(args, format);
			vsyslog(priority, format, args);
			va_end(args);
		}
	}
}

void __attribute__ ((format (printf, 1, 2))) log_web(const char *format, ...)
{
	char timestring[TIMESTR_SIZE];
	const time_t now = time(NULL);
	va_list args;

	// Add line to FIFO buffer
	char buffer[MAX_MSG_FIFO + 1u];
	va_start(args, format);
	const size_t len = vsnprintf(buffer, MAX_MSG_FIFO, format, args) + 1u; /* include zero-terminator */
	va_end(args);
	add_to_fifo_buffer(FIFO_WEBSERVER, buffer, NULL, len > MAX_MSG_FIFO ? MAX_MSG_FIFO : len);

	// Get human-readable time
	get_timestr(timestring, now, true, false);

	// Get and log PID of current process to avoid ambiguities when more than one
	// pihole-FTL instance is logging into the same file
	const long pid = (long)getpid();

	// Open web log file
	FILE *weblog = FTLfopen_nowarn(config.files.log.webserver.v.s, "a+");

	// Write to web log file
	if(weblog != NULL)
	{
		fprintf(weblog, "[%s %ld] ", timestring, pid);
		va_start(args, format);
		vfprintf(weblog, format, args);
		va_end(args);
		fputc('\n',weblog);
		fclose(weblog);
	}
	else if(!daemonmode)
	{
		printf("!!! WARNING: Writing to web log file failed!\n");
		syslog(LOG_ERR, "Writing to web log file failed!");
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
	log_info(" -> Unique domains: %u", counters->domains);
	log_info(" -> Unique clients: %u", counters->clients);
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
static char *skipStr(const char *startstr, char *message)
{
	const size_t startlen = strlen(startstr);
	if(strncmp(startstr, message, startlen) == 0)
		return message + startlen;
	else
		return message;
}

void dnsmasq_diagnosis_warning(char *message)
{
	// Crop away any existing initial "warning: "
	logg_warn_dnsmasq_message(skipStr("warning: ", message));
}

// Error of a pihole.log write dnsmasq gave up on, not stored as a diagnosis
// message yet
static _Atomic(char *) dnsmasq_log_unreported = NULL;

// Only the first error is kept until it is stored
void dnsmasq_log_failed(const char *error)
{
	char *copy = strdup(error);
	char *expected = NULL;
	if(copy != NULL && !atomic_compare_exchange_strong(&dnsmasq_log_unreported, &expected, copy))
		free(copy);
}

// Store a failed pihole.log write as a diagnosis message, also when the log
// was reopened by now. Called every second, stores at most once a minute
void report_dnsmasq_log_error(void)
{
	static time_t last_try = 0;
	char *err = atomic_load(&dnsmasq_log_unreported);
	if(err == NULL)
		return;

	struct timespec now;
	clock_gettime(CLOCK_MONOTONIC, &now);
	if(last_try != 0 && now.tv_sec - last_try < 60)
		return;
	last_try = now.tv_sec;

	// Retried if the database cannot be written either, e.g., on a full disk
	if(log_logfile_error(config.files.log.dnsmasq.v.s, err))
	{
		atomic_store(&dnsmasq_log_unreported, NULL);
		free(err);
	}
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

	// Set prio (if available)
	fifo_log->logs[which].prio[idx] = prio;
}

bool flush_dnsmasq_log(void)
{
	const double mintime = double_time();

	// Lock shared memory
	lock_shm();

	// Open file in write mode to truncate it
	FILE *logfile = FTLfopen_nowarn(config.files.log.dnsmasq.v.s, "w");
	if(!logfile)
	{
		log_err("Could not open log file %s for truncation: %s\n", config.files.log.dnsmasq.v.s, strerror(errno));
		unlock_shm();
		return false;
	}
	fclose(logfile);

	// Flush dnsmasq FIFO logs
	if(fifo_log)
		memset(&fifo_log->logs[FIFO_DNSMASQ], 0, sizeof(fifo_log->logs[FIFO_DNSMASQ]));

	// Clean internal datastructure
	runGC(time(NULL), NULL, true);

	// Unlock shared memory
	unlock_shm();

	// Flush last 24 hours of on-disk database
	if(!delete_recent_queries_from_db(mintime - 86400.0))
	{
		log_err("Could not flush on-disk database");
		return false;
	}

	log_info("Log has been flushed due to API request");

	return true;
}
