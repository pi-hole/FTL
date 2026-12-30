/* Pi-hole: A black hole for Internet advertisements
*  (c) 2017 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  Argument parsing routines
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */

// DNSMASQ COPYRIGHT
#define FTLDNS
#include "dnsmasq/dnsmasq.h"
#undef __USE_XOPEN

#include <nettle/bignum.h>
#if !defined(NETTLE_VERSION_MAJOR)
#  define NETTLE_VERSION_MAJOR 2
#  define NETTLE_VERSION_MINOR 0
#endif

#ifdef HAVE_TLS
/*
 * dnsmasq.h (included above) defines common allocator names like `free` and
 * `strdup` as macros expanding to FTL's tracked wrappers. If still active while
 * the OpenSSL headers are included, they get expanded inside OpenSSL's
 * declarations/inline functions and produce invalid code (the exact breakage
 * depends on the OpenSSL version). Undefine them around the includes and
 * restore afterwards - the same protection src/FTL.h applies to its own system
 * headers.
 */
#ifdef __GNUC__
#pragma push_macro("free")
#pragma push_macro("strdup")
#undef free
#undef strdup
#endif
#include <openssl/opensslv.h>
#include <openssl/crypto.h>
#include <openssl/provider.h>
#ifdef __GNUC__
#pragma pop_macro("strdup")
#pragma pop_macro("free")
#endif
#endif

#ifdef HAVE_LIBJOURNAL
// journal_sendv(), LIBJOURNAL_VERSION_STRING
#include <journal.h>
#endif

#include "FTL.h"
#include "args.h"
#include "version.h"
#include "main.h"
#include "log.h"
// global variable killed
#include "signals.h"
// dnsmasq_failed
#include "daemon.h"
// regex_speedtest()
#include "regex_r.h"
// init_shmem()
#include "shmem.h"
// LUA dependencies
#include "lua/ftl_lua.h"
// gravity_parseList()
#include "tools/gravity-parseList.h"
// run_dhcp_discover()
#include "tools/dhcp-discover.h"
// mg_version()
#include "webserver/civetweb/civetweb.h"
// webserver_have_http2()/webserver_have_http3() for the --version report
#include "webserver/webserver.h"
// cJSON_Version()
#include "webserver/cJSON/cJSON.h"
// TOMLC17_RELEASE_AFTER
#include "config/tomlc17/tomlc17.h"
#include "config/cli.h"
#include "config/config.h"
// compression functions
#include "zip/gzip.h"
// teleporter functions
#include "zip/teleporter.h"
// printTOTP()
#include "api/api.h"
// generate_certificate()
#include "webserver/x509.h"
// run_dhcp_discover()
#include "tools/dhcp-discover.h"
// run_arp_scan()
#include "tools/arp-scan.h"
// run_performance_test()
#include "config/password.h"
// idn2_to_ascii_lz()
#include <idn2.h>
// sha256sum()
#include "files.h"
// resolveHostname()
#include "resolve.h"
// ntp_client()
#include "ntp/ntp.h"
// check_capability()
#include "capabilities.h"
// get_gateway_name()
#include "tools/netlink.h"
// wait_for_string_in_file()
#include "config/inotify.h"
// get_all_supported_ciphersuites()
#include "webserver/webserver.h"
#ifdef HAVE_CURL
// curl_version_info()
#include <curl/curl.h>
#endif
// mmap(), PROT_NONE, MAP_PRIVATE, MAP_ANONYMOUS — used for intentional crash
// test
#include <sys/mman.h>

// defined in dnsmasq.c
extern void print_dnsmasq_version(const char *yellow, const char *green, const char *bold, const char *normal);

// defined in database/shell.c
extern int sqlite3_shell_main(int argc, char **argv);

// defined in database/sqlite3_rsync.c
extern int sqlite3_rsync_main(int argc, char **argv);

bool debug_mode = false;
bool daemonmode = true, cli_mode = false;
int argc_dnsmasq = 0;
const char** argv_dnsmasq = NULL;

// Prototypes
static void suggest_complete(const int argc, char *argv[]);

static bool __attribute__ ((pure)) is_term(void)
{
	// test whether STDOUT refers to a terminal or if env variable
	// FORCE_COLOR is set
	return getenv("FORCE_COLOR") != NULL || isatty(fileno(stdout)) == 1;
}

// Returns green [✓]
const char __attribute__ ((pure)) *cli_tick(void)
{
	return is_term() ? "["COL_GREEN"✓"COL_NC"]" : "[✓]";
}

// Returns red [✗]
const char __attribute__ ((pure)) *cli_cross(void)
{
	return is_term() ? "["COL_RED"✗"COL_NC"]" : "[✗]";
}

// Returns [i]
const char __attribute__ ((pure)) *cli_info(void)
{
	return is_term() ? COL_BOLD"[i]"COL_NC : "[i]";
}

// Returns [?]
const char __attribute__ ((const)) *cli_qst(void)
{
	return "[?]";
}

// Returns green "done!""
const char __attribute__ ((pure)) *cli_done(void)
{
	return is_term() ? COL_GREEN"done!"COL_NC : "done!";
}

// Sets font to bold
const char __attribute__ ((pure)) *cli_bold(void)
{
	return is_term() ? COL_BOLD : "";
}

const char __attribute__ ((pure)) *cli_underline(void)
{
	return is_term() ? COL_ULINE : "";
}

const char __attribute__ ((pure)) *cli_italics(void)
{
	return is_term() ? COL_ITALIC : "";
}

// Resets font to normal
const char __attribute__ ((pure)) *cli_normal(void)
{
	return is_term() ? COL_NC : "";
}

// Set color if STDOUT is a terminal
const char __attribute__ ((pure)) *cli_color(const char *color)
{
	return is_term() ? color : "";
}

// Go back to beginning of line and erase to end of line if STDOUT is a terminal
const char __attribute__ ((pure)) *cli_over(void)
{
	// \x1b[K is the ANSI escape sequence for "erase to end of line"
	return is_term() ? CLI_OVER : "\r";
}

/**
 * @brief Checks if a given string ends with a specified substring.
 *
 * This function determines whether the string pointed to by @p input ends with the substring pointed to by @p end.
 *
 * @param input The input string to check.
 * @param end The substring to check for at the end of @p input.
 * @return true if @p input ends with @p end, false otherwise.
 */
static bool strEndsWith(const char *input, const char *end)
{
	const size_t input_len = strlen(input);
	const size_t end_len = strlen(end);
	// If the input is shorter than the end, it cannot end with it
	if(input_len < end_len)
		return false;
	return strcmp(input + input_len - end_len, end) == 0;
}

/**
 * @brief Checks if a given string starts with a specified prefix.
 *
 * This function compares the beginning of the input string with the start string.
 * It returns true if the input string starts with the prefix specified by start.
 *
 * @param input The string to check.
 * @param start The prefix to look for at the beginning of input.
 * @return true if input starts with start, false otherwise.
 */
static bool strStartsWith(const char *input, const char *start)
{
	return strncmp(input, start, strlen(start)) == 0;
}

/**
 * @brief Checks if a string starts with a given prefix, ignoring case.
 *
 * This function compares the beginning of the input string with the specified
 * prefix (start), ignoring the case of the characters. It returns true if the
 * input string starts with the prefix, false otherwise.
 *
 * @param input The input string to check.
 * @param start The prefix to look for at the start of the input string.
 * @return true if input starts with start (case-insensitive), false otherwise.
 */
static bool strStartsWithIgnoreCase(const char *input, const char *start)
{
	return strncasecmp(input, start, strlen(start)) == 0;
}

// Takes a stdio lock and crashes, see the "crash-thread" subcommand
static void *crash_holding_lock(void *arg)
{
	(void)arg;
	FILE *fp = fopen("/dev/null", "r");
	if(fp != NULL)
		flockfile(fp);
	void *addr = mmap(NULL, 4096u, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if(addr != MAP_FAILED)
	{
		volatile char *ptr = (volatile char *)addr;
		*ptr = 'x'; // Write to PROT_NONE page - SIGSEGV SEGV_ACCERR
	}
	raise(SIGSEGV);
	return NULL;
}

#ifdef HAVE_TLS
// Return the value part of an OpenSSL_version() string, skipping the leading
// "label: " prefix that most of them carry (e.g. "built on: <date>").
static const char *openssl_value(const char *s)
{
	const char *sep = strstr(s, ": ");
	return sep != NULL ? sep + 2 : s;
}
#endif

void parse_args(int argc, char *argv[])
{
	bool quiet = false;
	// Regardless of any arguments, we always pass "-k" (nofork) to dnsmasq
	argc_dnsmasq = 3;
	argv_dnsmasq = calloc(argc_dnsmasq, sizeof(char*));
	argv_dnsmasq[0] = "";
	argv_dnsmasq[1] = "-k";
	argv_dnsmasq[2] = "";

	bool consume_for_dnsmasq = false;
	// If the binary name is "dnsmasq" (e.g., symlink /usr/bin/dnsmasq -> /usr/bin/pihole-FTL),
	// we operate in drop-in mode and consume all arguments for the embedded dnsmasq core
	if(strEndsWith(argv[0], "dnsmasq"))
		consume_for_dnsmasq = true;

	// If the binary name is "lua"  (e.g., symlink /usr/bin/lua -> /usr/bin/pihole-FTL),
	// we operate in drop-in mode and consume all arguments for the embedded lua engine
	// Also, we do this if the first argument is a file with ".lua" ending
	if(strEndsWith(argv[0], "lua") ||
	   (argc > 1 && strEndsWith(argv[1], ".lua")))
		exit(run_lua_interpreter(argc, argv, false));

	// If the binary name is "luac"  (e.g., symlink /usr/bin/luac -> /usr/bin/pihole-FTL),
	// we operate in drop-in mode and consume all arguments for the embedded luac engine
	if(strEndsWith(argv[0], "luac"))
		exit(run_luac(argc, argv));

	// Special (undocumented) mode to test kernel signal handling
	if(argc == 2 && strcmp(argv[1], "sigtest") == 0)
		exit(sigtest());

	// Print the value of SIGRTMIN, for use in the scripts to avoid issues
	// caused by its inconsistent value across environments
	if(argc == 2 && strcmp(argv[1], "sigrtmin") == 0)
		exit(sigrtmin());

	// Intentional crash test — used in CI to verify the crash handler and
	// backtrace machinery work correctly.
	// We use mmap(PROT_NONE) + a write to produce SIGSEGV SEGV_ACCERR.
	// This is NOT undefined behaviour, NOT elided by the optimiser, and NOT
	// intercepted by ASan or UBSan — unlike a raw null/invalid-pointer cast.
	// handle_signals() and init_backtrace() are called here explicitly
	// because parse_args() runs before main() sets them up.
	if(argc == 2 && strcmp(argv[1], "crash") == 0)
	{
		cli_mode = true;
		log_ctrl(false, true);
		config.misc.addr2line.v.b = true; // Enable addr2line — config not loaded in subcommand context
		handle_signals();
		void *addr = mmap(NULL, 4096u, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if(addr != MAP_FAILED)
		{
			volatile char *ptr = (volatile char *)addr;
			*ptr = 'x'; // Write to PROT_NONE page — SIGSEGV SEGV_ACCERR
		}
		raise(SIGSEGV); // Fallback: mmap should never fail in practice
		exit(EXIT_FAILURE);
	}

	// Crash a thread while it holds a stdio lock, like a thread crashing
	// inside getgrgid() does. exit() then waits for that lock forever (on
	// musl), so the crash watchdog has to end this process
	if(argc == 2 && strcmp(argv[1], "crash-thread") == 0)
	{
		cli_mode = true;
		log_ctrl(false, true);
		// There is no dnsmasq to stop here, see terminate()
		dnsmasq_failed = true;
		start_crash_watchdog();
		handle_signals();
		pthread_t tid;
		if(pthread_create(&tid, NULL, crash_holding_lock, NULL) == 0)
			pthread_join(tid, NULL);
		exit(EXIT_FAILURE);
	}

	// Generate a backtrace without crashing — useful for manual inspection
	// of the backtrace output on a given build/platform.
	if(argc == 2 && strcmp(argv[1], "backtrace") == 0)
	{
		cli_mode = true;
		log_ctrl(false, true);
		config.misc.addr2line.v.b = true; // Enable addr2line — config not loaded in subcommand context
		generate_backtrace();
		exit(EXIT_SUCCESS);
	}

	// If the binary name is "sqlite3"  (e.g., symlink /usr/bin/sqlite3 -> /usr/bin/pihole-FTL),
	// we operate in drop-in mode and consume all arguments for the embedded SQLite3 engine
	// Also, we do this if the first argument is a file with ".db" ending
	if(strEndsWith(argv[0], "sqlite3") ||
	   (argc > 1 && strEndsWith(argv[1], ".db")))
			exit(sqlite3_shell_main(argc, argv));

	// If the binary name is "sqlite3_rsync"  (e.g., symlink /usr/bin/sqlite3_rsync -> /usr/bin/pihole-FTL),
	// we operate in drop-in mode and consume all arguments for the embedded sqlite3_rsync tool
	if(strEndsWith(argv[0], "sqlite3_rsync"))
		exit(sqlite3_rsync_main(argc, argv));

	if(argc > 1 && strcmp(argv[1], "--complete") == 0)
		suggest_complete(argc, argv);

	// Compression feature
	if((argc == 3 || argc == 4) &&
	   (strcmp(argv[1], "gzip") == 0 || strcmp(argv[1], "--gzip") == 0))
	{
		// Enable stdout printing
		cli_mode = true;
		log_ctrl(false, true);

		// Get input and output file names
		const char *infile = argv[2];
		bool is_gz = strEndsWith(infile, ".gz");
		char *outfile = NULL;
		if(argc == 4)
		{
			// If an output file is given, we use it
			outfile = strdup(argv[3]);
		}
		else if(is_gz)
		{
			// If no output file is given, and this is a gzipped
			// file, we use the input file name without ".gz"
			// appended
			outfile = calloc(strlen(infile)-2, sizeof(char));
			memcpy(outfile, infile, strlen(infile)-3);
		}
		else
		{
			// If no output file is given, and this is not a gzipped
			// file, we use the input file name with ".gz" appended
			outfile = calloc(strlen(infile)+4, sizeof(char));
			strcpy(outfile, infile);
			strcat(outfile, ".gz");
		}

		bool success = false;
		if(is_gz)
		{
			// If the input file is already gzipped, we decompress it
			success = inflate_file(infile, outfile, true);
		}
		else
		{
			// If the input file is not gzipped, we compress it
			success = deflate_file(infile, outfile, true);
		}

		// Free allocated memory
		free(outfile);

		// Return exit code
		exit(success ? EXIT_SUCCESS : EXIT_FAILURE);
	}

	// Set config option through CLI
	if(argc > 1 && strcmp(argv[1], "--config") == 0)
	{
		// Enable stdout printing
		cli_mode = true;
		log_ctrl(false, false);
		const bool conf_read = readFTLconf(&config, false);
		log_ctrl(false, true);
		clear_debug_flags(); // No debug printing wanted

		// When querying (not setting) a config value, warn the user if the
		// value we are about to print may not reflect the current
		// configuration. This happens when the primary config file exists
		// but cannot be read - most commonly because the command is run
		// without sudo as a user that is not allowed to read pihole.toml
		// (which is installed mode 0640 owned by pihole:pihole). In that
		// case, FTL silently falls back to a config backup or, if none can
		// be read either, to the compiled-in defaults. We warn on stderr so
		// the (possibly stale or default) value can still be consumed on
		// stdout (see GitHub issue #2849).
		const bool querying = argc == 2 || argc == 3 ||
		                      (argc == 4 && strcmp(argv[2], "-q") == 0);
		if(querying && file_exists(GLOBALTOMLPATH))
		{
			if(access(GLOBALTOMLPATH, R_OK) != 0)
			{
				const int err = errno;
				fprintf(stderr, "Warning: %s exists but cannot be read (%s).\n"
				                "         The value shown below may not reflect the current configuration.\n",
				        GLOBALTOMLPATH, strerror(err));
				// Only suggest sudo for permission-related errors; other
				// failures (e.g. I/O errors) are not fixed by elevated
				// privileges.
				if(err == EACCES || err == EPERM)
					fprintf(stderr, "         Try running this command with sudo.\n");
			}
			else if(!conf_read)
				fprintf(stderr, "Warning: %s could not be parsed.\n"
				                "         The value shown below may not reflect the current configuration.\n",
				        GLOBALTOMLPATH);
		}
		if(argc > 2 && strcmp(argv[2], "-t") == 0)
		{
			if(argc == 5)
				exit(set_config_from_CLI(argv[3], argv[4], true));
		}
		else if(argc == 2)
			exit(get_config_from_CLI(NULL, false));
		else if(argc == 3)
			exit(get_config_from_CLI(argv[2], false));
		else if(argc == 4 && strcmp(argv[2], "-q") == 0)
			exit(get_config_from_CLI(argv[3], true));
		else if(argc == 4 && strcmp(argv[3], "-") == 0)
		{
			// Read the value from stdin. Used to keep secrets out of argv
			// (visible via /proc/<pid>/cmdline and `ps -eo args=`).
			char buf[4096];
			if(fgets(buf, sizeof(buf), stdin) == NULL)
			{
				fprintf(stderr, "Error: Failed to read value from stdin\n");
				exit(EXIT_FAILURE);
			}
			// Strip trailing CR/LF
			size_t len = strlen(buf);
			while(len > 0 && (buf[len-1] == '\n' || buf[len-1] == '\r'))
				buf[--len] = '\0';
			// Reject values that did not fit in the buffer. fgets reads
			// at most sizeof(buf)-1 characters; if it filled the buffer
			// without encountering a newline, either the input was
			// truncated (more data follows) or the user sent an
			// unterminated value. Both are errors.
			if(len == sizeof(buf) - 1)
			{
				fprintf(stderr, "Error: Stdin value too long (max %zu bytes)\n", sizeof(buf) - 1);
				exit(EXIT_FAILURE);
			}
			exit(set_config_from_CLI(argv[2], buf, false));
		}
		else if(argc == 4)
			exit(set_config_from_CLI(argv[2], argv[3], false));

		// Anything else, including `--config -t key` with the value
		// forgotten, falls through to the usage text
		{
			printf("Usage: %s --config [<config item key>] [<value>]\n", argv[0]);
			printf("       %s --config -t <config item key> <value>\n", argv[0]);
			printf("Example: %s --config dns.CNAMEdeepInspect true\n", argv[0]);
			printf("         echo 'secret' | %s --config webserver.api.password -\n", argv[0]);
			exit(EXIT_FAILURE);
		}
	}

	// Set config option through CLI
	if(argc == 2 && strcmp(argv[1], "--totp") == 0)
	{
		cli_mode = true;
		log_ctrl(false, false);
		readFTLconf(&config, false);
		log_ctrl(false, true);
		clear_debug_flags(); // No debug printing wanted
		exit(printTOTP());
	}

	// Create teleporter archive through CLI
	if(argc == 2 && strcmp(argv[1], "--teleporter") == 0)
	{
		// Enable stdout printing
		cli_mode = true;
		log_ctrl(false, true);
		readFTLconf(&config, false);
		exit(write_teleporter_zip_to_disk() ? EXIT_SUCCESS : EXIT_FAILURE);
	}

	// Create test NTP client
	if((argc > 1 && argc < 5) && strcmp(argv[1], "ntp") == 0)
	{
		// Parse arguments
		const bool update = (argc > 2 && strcmp(argv[2], "--update") == 0) ||
		                    (argc > 3 && strcmp(argv[3], "--update") == 0);
		const char *server = "127.0.0.1";
		if(argc > 2 && strcmp(argv[2], "--update") != 0)
			server = argv[2];

		// Ensure we have the necessary capabilities
		if(update && !check_capability(CAP_SYS_TIME))
		{
			puts("Insufficient capabilities to run NTP client");
			const char *bold = cli_bold();
			const char *normal = cli_normal();
			printf("Try: %ssudo%s ", bold, normal);
			for(int i = 0; i < argc; i++)
				printf("%s ", argv[i]);
			puts("");
			exit(EXIT_FAILURE);
		}

		printf("Using NTP server: %s\n", server);

		// Enable stdout printing
		cli_mode = true;
		log_ctrl(false, true);
		readFTLconf(&config, false);
		exit(ntp_client(server, update, true) ? EXIT_SUCCESS : EXIT_FAILURE);
	}

	// Import teleporter archive through CLI
	if(argc == 3 && strcmp(argv[1], "--teleporter") == 0)
	{
		// Enable stdout printing
		cli_mode = true;
		log_ctrl(false, true);
		readFTLconf(&config, false);
		exit(read_teleporter_zip_from_disk(argv[2]) ? EXIT_SUCCESS : EXIT_FAILURE);
	}

	// Generate X.509 certificate
	if(argc > 1 && strcmp(argv[1], "--gen-x509") == 0)
	{
#ifdef HAVE_TLS
		if(argc < 3 || argc > 5)
		{
			printf("Usage: %s --gen-x509 <output file> [<domain>] [rsa]\n", argv[0]);
			printf("Example:          %s --gen-x509 %s/tls.pem\n", argv[0], PIHOLE_INSTALL_DIR);
			printf(" with domain:     %s --gen-x509 %s/tls.pem pi.hole\n", argv[0], PIHOLE_INSTALL_DIR);
			printf(" RSA with domain: %s --gen-x509 %s/tls.pem nanopi.lan rsa\n", argv[0], PIHOLE_INSTALL_DIR);
			exit(EXIT_FAILURE);
		}
		// Read config
		readFTLconf(&config, false);

		// Enable stdout printing
		cli_mode = true;
		log_ctrl(false, true);

		const char *domain = argc > 3 ? argv[3] : "pi.hole";
		const bool rsa = argc > 4 && strcasecmp(argv[4], "rsa") == 0;

		exit(generate_certificate(argv[2], rsa, domain, config.webserver.tls.validity.v.ui) ? EXIT_SUCCESS : EXIT_FAILURE);
#else
		printf("Error: FTL was compiled without TLS support. Certificate generation is not available.\n");
		exit(EXIT_FAILURE);
#endif
	}

	// Parse X.509 certificate
	if(argc > 1 &&
	  (strcmp(argv[1], "--read-x509") == 0 ||
	   strcmp(argv[1], "--read-x509-key") == 0))
	{
#ifdef HAVE_TLS
		if(argc > 4)
		{
			printf("Usage: %s %s [<input file>] [<domain>]\n", argv[0], argv[1]);
			printf("Example: %s %s %s/tls.pem\n", argv[0], argv[1], PIHOLE_INSTALL_DIR);
			printf(" with domain: %s %s %s/tls.pem pi.hole\n", argv[0], argv[1], PIHOLE_INSTALL_DIR);
			exit(EXIT_FAILURE);
		}

		// Option parsing
		// Should we report on the private key?
		const bool private_key = strcmp(argv[1], "--read-x509-key") == 0;
		// If no certificate file is given, we use the one from the config
		const char *certfile = NULL;
		if(argc == 2)
		{
			readFTLconf(&config, false);
			certfile = config.webserver.tls.cert.v.s;
		}
		else
			certfile = argv[2];

		// If no domain is given, we only check the certificate
		const char *domain = argc > 3 ? argv[3] : NULL;

		// Enable stdout printing
		cli_mode = true;
		log_ctrl(false, true);

		enum cert_check result = read_certificate(certfile, domain, private_key);

		if(argc < 4)
			exit(result == CERT_OKAY ? EXIT_SUCCESS : EXIT_FAILURE);
		else if(result == CERT_DOMAIN_MATCH)
		{
			printf("Certificate matches domain %s\n", argv[3]);
			exit(EXIT_SUCCESS);
		}
		else
		{
			printf("Certificate does not match domain %s\n", argv[3]);
			exit(EXIT_FAILURE);
		}
#else
		printf("Error: FTL was compiled without TLS support. Certificate reading is not available.\n");
		exit(EXIT_FAILURE);
#endif
	}

	// Send fields to the systemd journal
	if(argc > 1 && strcmp(argv[1], "journal-send") == 0)
	{
#ifdef HAVE_LIBJOURNAL
		// Check if MESSAGE is provided as an argument
		bool has_message = false;
		for(int i = 2; i < argc; i++)
		{
			if(strncmp(argv[i], "MESSAGE=", 9) == 0)
			{
				has_message = true;
				break;
			}
		}

		// If MESSAGE is not provided, read it from stdin
		char *stdin_message = NULL;
		if(!has_message)
		{
			size_t buf_size = 0;
			ssize_t len = getline(&stdin_message, &buf_size, stdin);
			if(len > 0)
			{
				// Remove trailing newline
				if(stdin_message[len - 1] == '\n')
					stdin_message[len - 1] = '\0';
			}
			else
			{
				free(stdin_message);
				stdin_message = NULL;
			}
		}

		if(argc < 3 && stdin_message == NULL)
		{
			printf("Usage: %s journal-send FIELD=VALUE [FIELD=VALUE ...]\n", argv[0]);
			printf("Example: %s journal-send MESSAGE=\"hello world\" PRIORITY=5\n", argv[0]);
			printf("       echo \"hello\" | %s journal-send PRIORITY=5\n", argv[0]);
			exit(EXIT_FAILURE);
		}

		// Valid fields: key must contain only printable ASCII (0x20-0x7E),
		// must not be empty, and must not start with '_'.
		for(int i = 2; i < argc; i++)
		{
			const char *eq = strchr(argv[i], '=');
			if(eq == NULL || eq == argv[i])
			{
				printf("Error: Invalid field '%s'. Fields must be in KEY=VALUE format.\n", argv[i]);
				exit(EXIT_FAILURE);
			}

			// Key must not start with underscore
			if(argv[i][0] == '_')
			{
				printf("Error: Field key in '%s' must not start with an underscore.\n", argv[i]);
				exit(EXIT_FAILURE);
			}

			// Validate key: all characters must be printable ASCII (0x20-0x7E)
			const char *key = argv[i];
			for(const char *p = key; p < eq; p++)
			{
				const unsigned char c = *p;
				if(c < 0x20 || c > 0x7E)
				{
					printf("Error: Field key in '%s' contains invalid character '%c'. "
					       "Keys may only contain printable ASCII characters.\n",
					       argv[i], c);
					exit(EXIT_FAILURE);
				}
			}
		}

		// Connect to the journal socket
		const int rc = journal_init();
		if(rc < 0)
		{
			printf("Error: Cannot connect to systemd-journald: %s\n", strerror(-rc));
			exit(EXIT_FAILURE);
		}

		// Build iovec array for journal_sendv()
		// Each field must be in "KEY=value" format; journal_sendv() adds newlines
		const int nfields = (argc - 2) + (stdin_message != NULL ? 1 : 0);
		struct iovec *iov = malloc(nfields * sizeof(struct iovec));
		if(iov == NULL)
		{
			printf("Error: Memory allocation failed.\n");
			exit(EXIT_FAILURE);
		}
		int idx = 0;
		for(int i = 2; i < argc; i++)
		{
			const char *arg = argv[i];
			const size_t len = strlen(arg);
			char *field = malloc(len);
			if(field == NULL)
			{
				printf("Error: Memory allocation failed.\n");
				exit(EXIT_FAILURE);
			}
			memcpy(field, arg, len);
			iov[idx].iov_base = field;
			iov[idx].iov_len = len;
			idx++;
		}

		// Append MESSAGE from stdin if it was not provided as an argument
		if(stdin_message != NULL)
		{
			const size_t msg_len = strlen(stdin_message);
			const size_t field_len = 8 + msg_len; // "MESSAGE=" + content
			char *field = malloc(field_len);
			if(field == NULL)
			{
				printf("Error: Memory allocation failed.\n");
				exit(EXIT_FAILURE);
			}
			memcpy(field, "MESSAGE=", 8);
			memcpy(field + 8, stdin_message, msg_len);
			iov[idx].iov_base = field;
			iov[idx].iov_len = field_len;
			free(stdin_message);
		}

		const int rc2 = journal_sendv(iov, nfields);
		if(rc2 < 0)
		{
			printf("Error: Failed to send journal message: %s\n", strerror(-rc2));
			exit(EXIT_FAILURE);
		}

		exit(EXIT_SUCCESS);
#else
		printf("Error: FTL was compiled without journal support. journal-send is not available.\n");
		exit(EXIT_FAILURE);
#endif
	}

	// If the first argument is "gravity" (e.g., /usr/bin/pihole-FTL gravity),
	// we offer some specialized gravity tools
	if(argc > 1 && (strcmp(argv[1], "gravity") == 0 || strcmp(argv[1], "antigravity") == 0))
	{
		const bool antigravity = strcmp(argv[1], "antigravity") == 0;

		// pihole-FTL gravity parseList <infile> <outfile> <adlistID> [<source URL>]
		if((argc == 6 || argc == 7) && strcasecmp(argv[2], "parseList") == 0)
		{
			// The optional source URL lets us suppress the invalid-entry
			// sample for local (file://) lists, whose contents must not leak
			const char *source_url = argc == 7 ? argv[6] : NULL;
			// Parse the given list and write the result to the given file
			exit(gravity_parseList(argv[3], argv[4], argv[5], false, antigravity, source_url));
		}

		// pihole-FTL gravity checkList <infile>
		if(argc == 4 && strcasecmp(argv[2], "checkList") == 0)
		{
			// Parse the given list and write the result to the given file
			exit(gravity_parseList(argv[3], "", "-1", true, antigravity, NULL));
		}

		printf("Incorrect usage of pihole-FTL gravity subcommand\n");
		exit(EXIT_FAILURE);
	}

	// DHCP discovery mode
	if(argc > 1 && strcmp(argv[1], "dhcp-discover") == 0)
	{
		// Enable stdout printing
		cli_mode = true;
		exit(run_dhcp_discover());
	}

	// Password hashing performance test
	if(argc > 1 && (strcmp(argv[1], "--perf") == 0 || strcmp(argv[1], "performance") == 0))
	{
		// Enable stdout printing
		cli_mode = true;
		exit(run_performance_test());
	}

	// ARP scanning mode
	if(argc > 1 && strcmp(argv[1], "arp-scan") == 0)
	{
		// Enable stdout printing
		cli_mode = true;
		const bool scan_all = argc > 2 && strcmp(argv[2], "-a") == 0;
		const bool extreme_mode = argc > 2 && strcmp(argv[2], "-x") == 0;
		exit(run_arp_scan(scan_all, extreme_mode));
	}

	// IDN2 conversion mode
	if(argc > 1 && strcmp(argv[1], "idn2") == 0)
	{
		// Enable stdout printing
		cli_mode = true;
		if(argc == 3)
		{
			// Convert unicode domain to punycode
			char *punycode = NULL;
			const int rc = idn2_to_ascii_lz(argv[2], &punycode, IDN2_NFC_INPUT | IDN2_NONTRANSITIONAL);
			if (rc != IDN2_OK)
			{
				// Invalid domain name
				printf("Invalid domain name: %s\n", argv[2]);
				exit(EXIT_FAILURE);
			}

			// Convert punycode domain to lowercase
			for(unsigned int i = 0u; i < strlen(punycode); i++)
				punycode[i] = tolower(punycode[i]);

			printf("%s\n", punycode);
			exit(EXIT_SUCCESS);

		}
		else if(argc == 4 && (strcmp(argv[2], "-d") == 0 || strcmp(argv[2], "--decode") == 0))
		{
			// Convert punycode domain to unicode
			char *unicode = NULL;
			const int rc = idn2_to_unicode_lzlz(argv[3], &unicode, IDN2_NFC_INPUT | IDN2_NONTRANSITIONAL);
			if (rc != IDN2_OK)
			{
				// Invalid domain name
				printf("Invalid domain name: %s\n", argv[3]);
				exit(EXIT_FAILURE);
			}

			printf("%s\n", unicode);
			exit(EXIT_SUCCESS);
		}
		else
		{
			printf("Usage: %s idn2 [--decode] <domain>\n", argv[0]);
			exit(EXIT_FAILURE);
		}
	}

	// sha256sum mode
	if(argc == 3 && strcmp(argv[1], "sha256sum") == 0)
	{
		// Enable stdout printing
		cli_mode = true;
		uint8_t checksum[SHA256_DIGEST_SIZE];
		if(!sha256sum(argv[2], checksum, false))
			exit(EXIT_FAILURE);

		// Convert checksum to hex string
		char hex[SHA256_DIGEST_SIZE*2+1];
		sha256_raw_to_hex(checksum, hex);

		// Print result
		printf("%s  %s\n", hex, argv[2]);
		exit(EXIT_SUCCESS);
	}

	// Checksum verification mode
	if(argc == 2 && strcmp(argv[1], "verify") == 0)
	{
		// Enable stdout printing
		cli_mode = true;
		const enum verify_result match = verify_FTL(true);
		printf("%s Binary integrity check: %s\n",
		       match == VERIFY_OK ? cli_tick() :
		         match == VERIFY_NO_CHECKSUM ? cli_qst() : cli_cross(),
		       match == VERIFY_OK ? "OK" :
		         match == VERIFY_NO_CHECKSUM ? "No checksum found" :
		           match == VERIFY_ERROR ? "Error" : "Failed");
		exit(match);
	}

	// Local reverse name resolver
	if((argc == 3 || argc == 4) && strcasecmp(argv[1], "ptr") == 0)
	{
		// Enable stdout printing
		cli_mode = true;

		// Need to get dns.port and the resolver settings
		readFTLconf(&config, false);

		// TCP or UDP (default)?
		const bool tcp = argc == 4 && strcasecmp(argv[3], "tcp") == 0;

		// Create a socket
		const int sock = create_socket(tcp);
		if(sock < 0)
		{
			// create_socket() has already logged the reason
			exit(EXIT_FAILURE);
		}

		char hostn[MAXDOMAINLEN] = { 0 };
		if(!resolveHostname(sock, tcp, hostn, argv[2], true, NULL))
		{
			// Close the socket
			close(sock);
			exit(EXIT_FAILURE);
		}

		// Close the socket
		close(sock);

		// Print result
		printf("%s\n", hostn);
		exit(EXIT_SUCCESS);
	}

	// Set config option through CLI
	if(argc == 3 && strcmp(argv[1], "migrate") == 0 && strcmp(argv[2], "v6") == 0)
	{
		cli_mode = true;
		log_ctrl(false, true);
		exit(migrate_config_v6(&config) ? EXIT_SUCCESS : EXIT_FAILURE);
	}

	// Get name of the default gateway
	if(argc == 2 && strcmp(argv[1], "--default-gateway") == 0)
	{
		cli_mode = true;
		char gateway[MAXIFACESTRLEN];
		get_gateway_name(gateway);
		printf("%s\n", gateway);
		exit(EXIT_SUCCESS);
	}

	// Undocumented option to create an all-default dummy config file
	if(argc == 3 && strcmp(argv[1], "create-default-config") == 0)
	{
		// Enable stdout printing
		cli_mode = true;
		log_ctrl(false, true);

		// Validate the output filename
		if(strstr(argv[2], "..") || strchr(argv[2], '/') || strchr(argv[2], '\\'))
		{
			fprintf(stderr, "Error: Invalid filename. Path traversal or special characters are not allowed.\n");
			exit(EXIT_FAILURE);
		}

		// Create the default config file
		if(create_default_config(argv[2]))
			exit(EXIT_SUCCESS);
		else
			exit(EXIT_FAILURE);
	}

	// Check file for given string
	// pihole-FTL wait-for <string> <file> <timeout> [<initial_filesize>]
	// Example: pihole-FTL wait-for "DNS service is running" /var/log/pihole/FTL.log 30
	// This will check /var/log/pihole/FTL.log for the string "DNS service is running"
	if((argc == 5 || argc == 6) && strcmp(argv[1], "wait-for") == 0)
	{
		// Enable stdout printing
		cli_mode = true;
		log_ctrl(false, true);
		const int timeout = atoi(argv[4]);
		if(timeout < 0)
		{
			fprintf(stderr, "Error: Timeout must be a non-negative integer.\n");
			exit(EXIT_FAILURE);
		}
		const long initial_filesize = (argc == 6) ? (long)atol(argv[5]) : -1;
		if(argc == 6 && initial_filesize < 0)
		{
			fprintf(stderr, "Error: Optional initial file size must be a non-negative integer if specified.\n");
			exit(EXIT_FAILURE);
		}
		exit(wait_for_string_in_file(argv[3], argv[2], (unsigned int)timeout, initial_filesize) ? EXIT_SUCCESS : EXIT_FAILURE);
	}

	if(argc == 2 && strcmp(argv[1], "--tls-ciphers") == 0)
	{
		cli_mode = true;
		log_ctrl(false, true);
		get_all_supported_ciphersuites();
		exit(EXIT_SUCCESS);
	}

	// start from 1, as argv[0] is the executable name
	for(int i = 1; i < argc; i++)
	{
		bool ok = false;

		// Expose internal lua interpreter
		if(strcmp(argv[i], "lua") == 0 ||
		   strcmp(argv[i], "--lua") == 0)
		{
			exit(run_lua_interpreter(argc - i, &argv[i], debug_mode));
		}

		// Expose internal lua compiler
		if(strcmp(argv[i], "luac") == 0 ||
		   strcmp(argv[i], "--luac") == 0)
		{
			exit(luac_main(argc - i, &argv[i]));
		}

		// Expose embedded SQLite3 engine
		if(strcmp(argv[i], "sql") == 0 ||
		   strcmp(argv[i], "sqlite3") == 0 ||
		   strcmp(argv[i], "--sqlite3") == 0)
		{
			// Human-readable table output mode
			if(i+1 < argc && strcmp(argv[i+1], "-h") == 0)
			{
				int argc2 = argc - i + 5 - 2;
				char **argv2 = calloc(argc2, sizeof(char*));
				argv2[0] = argv[0]; // Application name
				argv2[1] = (char*)"-column";
				argv2[2] = (char*)"-header";
				argv2[3] = (char*)"-nullvalue";
				argv2[4] = (char*)"(null)";
				// i = "sqlite3"
				// i+1 = "-h"
				for(int j = 0; j < argc - i - 2; j++)
					argv2[5 + j] = argv[i + 2 + j];
				exit(sqlite3_shell_main(argc2, argv2));
			}
			// Special non-interative mode
			else if(i+1 < argc && strcmp(argv[i+1], "-ni") == 0)
			{
				int argc2 = argc - i + 4 - 2;
				char **argv2 = calloc(argc2, sizeof(char*));
				argv2[0] = argv[0]; // Application name
				argv2[1] = (char*)"-batch";
				argv2[2] = (char*)"-init";
				argv2[3] = (char*)"/dev/null";
				// i = "sqlite3"
				// i+1 = "-ni"
				for(int j = 0; j < argc - i - 2; j++)
					argv2[4 + j] = argv[i + 2 + j];
				exit(sqlite3_shell_main(argc2, argv2));
			}
			else
				exit(sqlite3_shell_main(argc - i, &argv[i]));
		}

		if(strcmp(argv[i], "sqlite3_rsync") == 0 ||
		   strcmp(argv[i], "--sqlite3_rsync") == 0)
		{
			exit(sqlite3_rsync_main(argc - i, &argv[i]));
		}

		// Implement dnsmasq's test function, no need to prepare the entire FTL
		// environment (initialize shared memory, load queries from long-term
		// database, ...) when the task is a simple (dnsmasq) syntax check
		if(strcmp(argv[i], "dnsmasq-test") == 0 ||
		   strcmp(argv[i], "--test") == 0)
		{
			const char *arg[2];
			arg[0] = "";
			arg[1] = "--test";
			log_ctrl(false, true);
			// Signal dnsmasq's die() to exit() instead of trying to
			// jump back into FTL's main() via longjmp(exit_jmp, ...).
			// exit_jmp is only initialized (setjmp) once we reach
			// main(), which never happens on this early-exit path, so
			// a config read error (e.g., permission denied) would
			// otherwise longjmp through an uninitialized jmp_buf and
			// crash (see https://github.com/pi-hole/FTL/issues/2924).
			only_testing = true;
			exit(main_dnsmasq(2, (char**)arg));
		}

		// Implement dnsmasq's test function, no need to prepare the entire FTL
		// environment (initialize shared memory, lead queries from long-term
		// database, ...) when the task is a simple (dnsmasq) syntax check
		if(argc == 3 && strcmp(argv[1], "dnsmasq-test-file") == 0)
		{
			const char *arg[3];
			char *filename = calloc(strlen(argv[2])+strlen("--conf-file=")+1, sizeof(char));
			arg[0] = "";
			sprintf(filename, "--conf-file=%s", argv[2]);
			arg[1] = filename;
			arg[2] = "--test";
			log_ctrl(false, true);
			// See note above: ensure die() exit()s cleanly instead of
			// longjmp()ing through an uninitialized exit_jmp.
			only_testing = true;
			exit(main_dnsmasq(3, (char**)arg));
		}

		// If we find "--" we collect everything behind that for dnsmasq
		if(strcmp(argv[i], "--") == 0)
		{
			// Remember that the rest is for dnsmasq ...
			consume_for_dnsmasq = true;

			// ... and skip the current argument ("--")
			continue;
		}

		// List available DHCPv4 config options
		if(strcmp(argv[i], "--list-dhcp") == 0 || strcmp(argv[i], "--list-dhcp4") == 0)
		{
			display_opts();
			exit(EXIT_SUCCESS);
		}
		// List available DHCPv6 config options
		if(strcmp(argv[i], "--list-dhcp6") == 0)
		{
			display_opts6();
			exit(EXIT_SUCCESS);
		}

		// If consume_for_dnsmasq is true, we collect all remaining options for
		// dnsmasq
		if(consume_for_dnsmasq)
		{
			if(argv_dnsmasq != NULL)
				free(argv_dnsmasq);

			argc_dnsmasq = argc - i + 3;
			argv_dnsmasq = calloc(argc_dnsmasq, sizeof(const char*));
			argv_dnsmasq[0] = "";

			if(debug_mode)
			{
				argv_dnsmasq[1] = "-d";
				argv_dnsmasq[2] = "--log-debug";
			}
			else
			{
				argv_dnsmasq[1] = "-k";
				argv_dnsmasq[2] = "";
			}

			if(debug_mode)
			{
				printf("dnsmasq options: [0]: %s\n", argv_dnsmasq[0]);
				printf("dnsmasq options: [1]: %s\n", argv_dnsmasq[1]);
				printf("dnsmasq options: [2]: %s\n", argv_dnsmasq[2]);
			}

			int j = 3;
			while(i < argc)
			{
				argv_dnsmasq[j++] = strdup(argv[i++]);
				if(debug_mode)
					printf("dnsmasq options: [%i]: %s\n", j-1, argv_dnsmasq[j-1]);
			}

			// Return early: We have consumes all available command line arguments
			return;
		}

		// What follows beyond this point are FTL internal command line arguments

		if(strcmp(argv[i], "d") == 0 ||
		   strcmp(argv[i], "debug") == 0)
		{
			debug_mode = true;
			daemonmode = false;
			ok = true;

			// Replace "-k" by "-d" (debug_mode mode implies nofork)
			argv_dnsmasq[1] = "-d";
		}

		// Full start FTL but shut down immediately once everything is up
		// This ensures we'd catch any dnsmasq config errors,
		// incorrect file permissions, etc.
		if(strcmp(argv[i], "test") == 0)
		{
			killed = 1;
			ok = true;
		}

		if(strcmp(argv[i], "-v") == 0 ||
		   strcmp(argv[i], "version") == 0 ||
		   strcmp(argv[i], "--version") == 0)
		{
			printf("%s\n", get_FTL_version());
			exit(EXIT_SUCCESS);
		}

		// Extended version output
		if(strcmp(argv[i], "-vv") == 0)
		{
			const char *bold = cli_bold();
			const char *normal = cli_normal();
			const char *green = cli_color(COL_GREEN);
			const char *red = cli_color(COL_RED);
			const char *yellow = cli_color(COL_YELLOW);
			const char *blue = cli_color(COL_BLUE);

			// Print FTL version
			printf("****************************** %s%sFTL%s **********************************\n",
			       yellow, bold, normal);
			printf("Version:         %s%s%s%s\n",
			       green, bold, get_FTL_version(), normal);
			printf("Branch:          %s\n", git_branch());
			printf("Commit:          %s (%s)\n",git_hash(), git_date());
			printf("Architecture:    %s\n", ftl_arch());
			printf("Compiler:        %s\n", ftl_cc());
#if defined(__GLIBC__) && defined(__GLIBC_MINOR__)
			printf("GLIBC version:   %d.%d\n\n", __GLIBC__, __GLIBC_MINOR__);
#else
			printf("GLIBC version:   -\n\n");
#endif

			// Print dnsmasq version and compile time options
			print_dnsmasq_version(yellow, green, bold, normal);

			// Print SQLite3 version and compile time options
			printf("****************************** %s%sSQLite3%s ******************************\n",
			       yellow, bold, normal);
			printf("Version:         %s%s%s%s\n",
			       green, bold, sqlite3_libversion(), normal);
			printf("Features:        ");
			unsigned int o = 0;
			const char *opt = NULL;
			while((opt = sqlite3_compileoption_get(o++)) != NULL)
			{
				if(o != 1)
					printf(" ");
				printf("%s", opt);
			}
			printf("\n\n");
			printf("******************************** %s%sLUA%s ********************************\n",
			       yellow, bold, normal);
			printf("Version:         %s%s" LUA_RELEASE"%s\n",
			       green, bold, normal);
			printf("Libraries:       ");
			print_embedded_scripts();
			printf("\n\n");
			printf("***************************** %s%sLIBNETTLE%s *****************************\n",
			       yellow, bold, normal);
			printf("Version:         %s%s" xstr(NETTLE_VERSION_MAJOR) "." xstr(NETTLE_VERSION_MINOR) "%s\n",
			       green, bold, normal);
			printf("GMP:             %s\n", NETTLE_USE_MINI_GMP ? "Mini" : "Full");
			printf("\n");
			printf("****************************** %s%sCivetWeb%s *****************************\n",
			       yellow, bold, normal);
			printf("Version:         %s%s%s%s (modified by Pi-hole)\n",
			       green, bold, mg_version(), normal);
			printf("Features:        ");
			if(mg_check_feature(MG_FEATURES_FILES))
				printf("Files: %sYes%s, ", green, normal);
			else
				printf("Files: %sNo%s, ", red, normal);
			// CivetWeb is built NO_SSL, so its own TLS feature is always off;
			// TLS is provided by FTL's in-process backend instead.
#ifdef HAVE_TLS
			printf("TLS: %sYes%s %s(via TLS backend)%s, ", green, normal, blue, normal);
#else
			printf("TLS: %sNo%s, ", red, normal);
#endif
			if(mg_check_feature(MG_FEATURES_CGI))
				printf("CGI: %sYes%s, ", green, normal);
			else
				printf("CGI: %sNo%s, ", red, normal);
			if(mg_check_feature(MG_FEATURES_IPV6))
				printf("IPv6: %sYes%s, \n", green, normal);
			else
				printf("IPv6: %sNo%s, \n", red, normal);
			if(mg_check_feature(MG_FEATURES_WEBSOCKET))
				printf("                 WebSockets: %sYes%s, ", green, normal);
			else
				printf("                 WebSockets: %sNo%s, ", red, normal);
			if(mg_check_feature(MG_FEATURES_SSJS))
				printf("Server-side JavaScript: %sYes%s\n", green, normal);
			else
				printf("Server-side JavaScript: %sNo%s\n", red, normal);
			if(mg_check_feature(MG_FEATURES_LUA))
				printf("                 Lua: %sYes%s, ", green, normal);
			else
				printf("                 Lua: %sNo%s, ", red, normal);
			if(mg_check_feature(MG_FEATURES_CACHE))
				printf("Cache: %sYes%s, ", green, normal);
			else
				printf("Cache: %sNo%s, ", red, normal);
			if(mg_check_feature(MG_FEATURES_STATS))
				printf("Stats: %sYes%s, ", green, normal);
			else
				printf("Stats: %sNo%s, ", red, normal);
			if(mg_check_feature(MG_FEATURES_COMPRESSION))
				printf("Compression: %sYes%s\n", green, normal);
			else
				printf("Compression: %sNo%s\n", red, normal);
			// Likewise CivetWeb's native HTTP/2 stays off; the backend serves it.
			if(webserver_have_http2())
				printf("                 HTTP2: %sYes%s %s(via TLS backend)%s, ", green, normal, blue, normal);
			else
				printf("                 HTTP2: %sNo%s, ", red, normal);
			if(mg_check_feature(MG_FEATURES_X_DOMAIN_SOCKET))
				printf("Unix domain sockets: %sYes%s\n", green, normal);
			else
				printf("Unix domain sockets: %sNo%s\n", red, normal);
			printf("\n");
#ifdef HAVE_TLS
			// FTL fronts the (plain-HTTP) CivetWeb backend with an in-process
			// engine that terminates TLS and speaks the modern HTTP versions.
			// Unencrypted HTTP/1.0 and HTTP/1.1 stay served directly on non-TLS
			// ports, so this only adds capabilities, it removes none.
			printf("************************ %s%sAdvanced TLS backend%s ***********************\n",
			       yellow, bold, normal);
			printf("HTTP/1.0:        %sYes%s (plaintext)\n", green, normal);
			printf("HTTP/1.1:        %sYes%s\n", green, normal);
			if(webserver_have_http2())
				printf("HTTP/2:          %sYes%s\n", green, normal);
			else
				printf("HTTP/2:          %sNo%s\n", red, normal);
			if(webserver_have_http3())
				printf("HTTP/3:          %sYes%s\n", green, normal);
			else
				printf("HTTP/3:          %sNo%s\n", red, normal);
			printf("\n");
			printf("****************************** %s%sOpenSSL%s ******************************\n",
			       yellow, bold, normal);
			printf("Version:         %s%s"OPENSSL_FULL_VERSION_STR"%s\n", green, bold, normal);
			printf("Built on:        %s\n", openssl_value(OpenSSL_version(OPENSSL_BUILT_ON)));
			printf("Platform:        %s\n", openssl_value(OpenSSL_version(OPENSSL_PLATFORM)));
			printf("CPU info:        %s\n", openssl_value(OpenSSL_version(OPENSSL_CPU_INFO)));
			printf("Providers:       default: %s%s%s, legacy: %s%s%s, fips: %s%s%s\n",
			       OSSL_PROVIDER_available(NULL, "default") ? green : red,
			       OSSL_PROVIDER_available(NULL, "default") ? "Yes" : "No", normal,
			       OSSL_PROVIDER_available(NULL, "legacy") ? green : red,
			       OSSL_PROVIDER_available(NULL, "legacy") ? "Yes" : "No", normal,
			       OSSL_PROVIDER_available(NULL, "fips") ? green : red,
			       OSSL_PROVIDER_available(NULL, "fips") ? "Yes" : "No", normal);
			// QUIC (needed for DoQ/DoH3) is available from OpenSSL
			// 3.5 onwards, unless the library was built with the
			// build-time option "no-quic".
#if defined(OPENSSL_NO_QUIC) || !defined(OPENSSL_VERSION_NUMBER) || OPENSSL_VERSION_NUMBER < 0x30500000L
			printf("QUIC:            %sNo%s\n", red, normal);
#else
			printf("QUIC:            %sYes%s\n", green, normal);
#endif
			printf("\n");
#endif /* HAVE_TLS */
#ifdef HAVE_CURL
			// libcurl is the cluster's HTTP client. Ask the library in use, not
			// its headers, as a shared one may be a different build
			const curl_version_info_data *curl = curl_version_info(CURLVERSION_NOW);
			const int cf = curl->features;
			printf("****************************** %s%slibcurl%s ******************************\n",
			       yellow, bold, normal);
			printf("Version:         %s%s%s%s\n", green, bold, curl->version, normal);
			if(curl->ssl_version != NULL)
				printf("TLS backend:     %s\n", curl->ssl_version);
			else
				printf("TLS backend:     %sNo%s\n", red, normal);
			printf("Features:        libz: %s%s%s, HTTP/2: %s%s%s, HTTP/3: %s%s%s, IPv6: %s%s%s, Async DNS: %s%s%s\n",
			       cf & CURL_VERSION_LIBZ ? green : red, cf & CURL_VERSION_LIBZ ? "Yes" : "No", normal,
			       cf & CURL_VERSION_HTTP2 ? green : red, cf & CURL_VERSION_HTTP2 ? "Yes" : "No", normal,
			       cf & CURL_VERSION_HTTP3 ? green : red, cf & CURL_VERSION_HTTP3 ? "Yes" : "No", normal,
			       cf & CURL_VERSION_IPV6 ? green : red, cf & CURL_VERSION_IPV6 ? "Yes" : "No", normal,
			       cf & CURL_VERSION_ASYNCHDNS ? green : red, cf & CURL_VERSION_ASYNCHDNS ? "Yes" : "No", normal);
			printf("\n");
#endif /* HAVE_CURL */
			printf("****************************** %s%scJSON%s ********************************\n",
			       yellow, bold, normal);
			printf("Version:         %s%s%s%s\n", green, bold, cJSON_Version(), normal);
			printf("\n");
#ifdef HAVE_LIBJOURNAL
			printf("****************************** %s%slibjournal%s ********************************\n",
			       yellow, bold, normal);
			printf("Version:         %s%s%s%s\n", green, bold, LIBJOURNAL_VERSION_STRING, normal);
			printf("\n");
#endif
			printf("***************************** %s%stomlc17%s *******************************\n",
			       yellow, bold, normal);
			// The version macro is not updated for every tag and may lag behind
			printf("Version:         %s%snewer than R%s%s\n", green, bold, TOMLC17_RELEASE_AFTER, normal);
			printf("\n");
			exit(EXIT_SUCCESS);
		}

		if(strcmp(argv[i], "-t") == 0 ||
		   strcmp(argv[i], "tag") == 0)
		{
			printf("%s\n", git_tag());
			exit(EXIT_SUCCESS);
		}

		if(strcmp(argv[i], "-b") == 0 ||
		   strcmp(argv[i], "branch") == 0)
		{
			printf("%s\n", git_branch());
			exit(EXIT_SUCCESS);
		}

		if(strcmp(argv[i], "--hash") == 0)
		{
			printf("%s\n", git_hash());
			exit(EXIT_SUCCESS);
		}

		// Don't go into background
		if(strcmp(argv[i], "-f") == 0 ||
		   strcmp(argv[i], "no-daemon") == 0)
		{
			daemonmode = false;
			ok = true;
		}

		// Quiet mode
		if(strcmp(argv[i], "-q") == 0)
		{
			quiet = true;
			ok = true;
		}

		// Regex test mode
		if(strcmp(argv[i], "regex-test") == 0)
		{
			// Enable stdout printing
			cli_mode = true;
			if(argc == i + 2)
				exit(regex_test(debug_mode, quiet, argv[i + 1], NULL));
			else if(argc == i + 3)
				exit(regex_test(debug_mode, quiet, argv[i + 1], argv[i + 2]));
			else
			{
				printf("pihole-FTL: invalid option -- '%s' need either one or two parameters\nTry '%s --help' for more information\n", argv[i], argv[0]);
				exit(EXIT_FAILURE);
			}
		}

		// List of implemented arguments
		if(strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "help") == 0 || strcmp(argv[i], "--help") == 0)
		{
			const char *bold = cli_bold();
			const char *uline = cli_underline();
			const char *normal = cli_normal();
			const char *red = cli_color(COL_RED);
			const char *blue = cli_color(COL_BLUE);
			const char *cyan = cli_color(COL_CYAN);
			const char *green = cli_color(COL_GREEN);
			const char *yellow = cli_color(COL_YELLOW);
			const char *purple = cli_color(COL_PURPLE);

			printf("%sThe Pi-hole FTL engine - %s%s\n\n", bold, get_FTL_version(), normal);
			printf("Typically, pihole-FTL runs as a system service and is controlled\n");
			printf("by %ssudo service pihole-FTL %s<action>%s where %s<action>%s is one out\n", green, purple, normal, purple, normal);
			printf("of %sstart%s, %sstop%s, or %srestart%s.\n\n", green, normal, green, normal, green, normal);
			printf("pihole-FTL exposes some features going beyond the standard\n");
			printf("%sservice pihole-FTL%s command. These are:\n\n", green, normal);

			printf("%sVersion information:%s\n", yellow, normal);
			printf("\t%s-v%s, %sversion%s         Return FTL version\n", green, normal, green, normal);
			printf("\t%s-vv%s                 Return verbose version information\n", green, normal);
			printf("\t%s-t%s, %stag%s             Return git tag\n", green, normal, green, normal);
			printf("\t%s-b%s, %sbranch%s          Return git branch\n", green, normal, green, normal);
			printf("\t%s--hash%s              Return git commit hash\n\n", green, normal);

			printf("%sRegular expression testing:%s\n", yellow, normal);
			printf("\t%sregex-test %sstr%s      Test %sstr%s against all regular\n", green, blue, normal, blue, normal);
			printf("\t                    expressions in the database\n");
			printf("\t%sregex-test %sstr %srgx%s  Test %sstr%s against regular expression\n", green, blue, cyan, normal, blue, normal);
			printf("\t                    given by regular expression %srgx%s\n\n", cyan, normal);

			printf("    Example: %s%s regex-test %ssomebad.domain %sbad%s\n", green, argv[0], blue, cyan, normal);
			printf("    to test %ssomebad.domain%s against %sbad%s\n\n", blue, normal, cyan, normal);
			printf("    An optional %s-q%s prevents any output (exit code testing):\n", purple, normal);
			printf("    %s%s %s-q%s regex-test %ssomebad.domain %sbad%s\n\n", green, argv[0], purple, green, blue, cyan, normal);

			printf("%sEmbedded Lua engine:%s\n", yellow, normal);
			printf("\t%s--lua%s, %slua%s          FTL's lua interpreter\n", green, normal, green, normal);
			printf("\t%s--luac%s, %sluac%s        FTL's lua compiler\n\n", green, normal, green, normal);

			printf("    Usage: %s%s lua %s[OPTIONS] [SCRIPT [ARGS]]%s\n\n", green, argv[0], cyan, normal);
			printf("    Options:\n\n");
			printf("    - %s[OPTIONS]%s is an optional set of options. All available\n", cyan, normal);
			printf("      options can be seen by running %s%s lua --help%s\n", green, argv[0], normal);
			printf("    - %s[SCRIPT]%s is the optional name of a Lua script.\n", cyan, normal);
			printf("      If this script does not exist, an interactive shell is\n");
			printf("      started instead.\n");
			printf("    - %s[SCRIPT [ARGS]]%s can be used to pass optional args to\n", cyan, normal);
			printf("      the script.\n\n");

			printf("%sEmbedded SQLite3 shell:%s\n", yellow, normal);
			printf("\t%ssql%s, %ssqlite3%s                      FTL's SQLite3 shell\n", green, normal, green, normal);
			printf("    Usage: %s sqlite3 %s[OPTIONS] [FILENAME [SQL...]]%s\n\n", green, cyan, normal);
			printf("    Options:\n\n");
			printf("    - %s[OPTIONS]%s is an optional set of options. All available\n", cyan, normal);
			printf("      options can be found in %s%s sqlite3 --help%s.\n", green, argv[0], normal);
			printf("      The first option can be either %s-h%s or %s-ni%s, see below.\n", purple, normal, purple, normal);
			printf("    - %s[FILENAME]%s is the optional name of an SQLite database.\n", cyan, normal);
			printf("      A new database is created if the file does not previously\n");
			printf("      exist. If this argument is omitted, SQLite3 will use a\n");
			printf("      transient in-memory database instead.\n");
			printf("    - %s[SQL...]%s is an optional SQL statement to be executed. If\n", cyan, normal);
			printf("      omitted, an interactive shell is started instead.\n\n");
			printf("    There are two special %s%s sqlite3%s mode switches:\n", green, argv[0], normal);
			printf("    %s-h%s  %shuman-readable%s mode:\n", purple, normal, bold, normal);
			printf("        In this mode, the output of the shell is formatted in\n");
			printf("        a human-readable way. This is especially useful for\n");
			printf("        debugging purposes. %s-h%s is a shortcut for\n", purple, normal);
			printf("        %s%s sqlite3 %s-column -header -nullvalue '(null)'%s\n\n", green, argv[0], purple, normal);
			printf("    %s-ni%s %snon-interative%s mode\n", purple, normal, bold, normal);
			printf("        In this mode, batch mode is enforced and any possibly\n");
			printf("        existing .sqliterc file is ignored. %s-ni%s is a shortcut\n", purple, normal);
			printf("        for %s%s sqlite3 %s-batch -init /dev/null%s\n\n", green, argv[0], purple, normal);
			printf("    Usage: %s%s sqlite3 %s-ni %s[OPTIONS] [FILENAME [SQL...]]%s\n\n", green, argv[0], purple, cyan, normal);

			printf("%ssqlite3_rsync%s tool:\n", yellow, normal);
			printf("\t%ssqlite3_rsync%s           Synchronize SQLite3 databases\n", green, normal);
			printf("    Usage: %s%s sqlite3_rsync %sORIGIN REPLICA [OPTIONS]%s\n\n", green, argv[0], cyan, normal);
			printf("    This tool is used to synchronize a local database with a\n");
			printf("    remote one. The remote database is accessed via an SSH\n");
			printf("    connection. The main difference to rsync is that this\n");
			printf("    tool using SQLite3 transactions and, hence, can\n");
			printf("    synchronize the local database with the remote one in a\n");
			printf("    safe way, preventing data corruption. Both databases must\n");
			printf("    be using WAL mode.\n\n");
			printf("    For more information, see %s%s sqlite3_rsync --help%s\n\n", green, argv[0], normal);

			printf("%sEmbedded dnsmasq options:%s\n", yellow, normal);
			printf("\t%sdnsmasq-test%s        Test syntax of dnsmasq's config\n", green, normal);
			printf("\t%s--list-dhcp4%s        List known DHCPv4 config options\n", green, normal);
			printf("\t%s--list-dhcp6%s        List known DHCPv6 config options\n\n", green, normal);

			printf("%sDebugging and special use:%s\n", yellow, normal);
			printf("\t%sd%s, %sdebug%s            Enter debugging mode: Don't go into \n", green, normal, green, normal);
			printf("\t                    daemon mode and verbose logging\n");
			printf("\t%stest%s                Don't start pihole-FTL but instead\n", green, normal);
			printf("\t                    process everything and quit immediately\n");
			printf("\t%s-f%s, %sno-daemon%s       Don't go into daemon mode\n\n", green, normal, green, normal);

			printf("%sConfig options:%s\n", yellow, normal);
			printf("\t%s--config %skey%s        Get current value of config item %skey%s\n", green, blue, normal, blue, normal);
			printf("\t                    Config items with non-default values may\n");
			printf("\t                    be colored in %sred%s\n", red, normal);
			printf("\t%s--config %skey %svalue%s  Set new %svalue%s of config item %skey%s\n", green, blue, cyan, normal, cyan, normal, blue, normal);
			printf("\t%s--config %skey -%s      Set new value of config item %skey%s by reading from stdin\n", green, blue, normal, blue, normal);
			printf("\t%s--config -t %skey %svalue%s\n", green, blue, cyan, normal);
			printf("\t                    Check whether %svalue%s would be accepted for\n", cyan, normal);
			printf("\t                    %skey%s, without applying it or writing the\n", blue, normal);
			printf("\t                    config file\n\n");

			printf("%sEmbedded GZIP un-/compressor:%s\n", yellow, normal);
			printf("    A simple but fast in-memory gzip compressor\n\n");
			printf("    Usage: %s%s --gzip %sinfile %s[outfile]%s\n\n", green, argv[0], cyan, purple, normal);
			printf("    - %sinfile%s is the file to be processed. If the filename ends\n", cyan, normal);
			printf("      in %s.gz%s, FTL will uncompress, otherwise it will compress\n\n", yellow, normal);
			printf("    - %s[outfile]%s is the optional target file.\n", purple, normal);
			printf("      If omitted, FTL will try to derive the target file from\n");
			printf("      the source file.\n\n");
			printf("    Examples:\n");
			printf("      - %s%s --gzip %sfile.txt%s\n", green, argv[0], cyan, normal);
			printf("        compresses %sfile.txt%s to %sfile.txt%s.gz%s\n\n", cyan, normal, cyan, yellow, normal);
			printf("      - %s%s --gzip %sfile.txt%s.gz%s\n", green, cyan, argv[0], yellow, normal);
			printf("        %sun%scompresses %sfile.txt%s.gz%s to %sfile.txt%s\n\n", uline, normal, cyan, yellow, normal, cyan, normal);

			printf("%sTeleporter:%s\n", yellow, normal);
			printf("\t%s--teleporter%s        Create a Teleporter archive in the\n", green, normal);
			printf("\t                    current directory and print its name\n");
			printf("\t%s--teleporter%s file%s   Import the Teleporter archive %sfile%s\n\n", green, cyan, normal, cyan, normal);

			printf("%sTLS X.509 certificate generator:%s\n", yellow, normal);
			printf("    Generate a self-signed certificate suitable for SSL/TLS\n");
			printf("    and store it in %soutfile%s.\n\n", cyan, normal);
			printf("    By default, this new certificate is based on the elliptic\n");
			printf("    curve secp384r1 (NIST P-384). If the optional flag %s[rsa]%s is specified,\n", purple, normal);
			printf("    an RSA (4096 bit) key will be generated instead.\n\n");
			printf("    An optional %s[domain]%s can be given to specify the domain\n", blue, normal);
			printf("    for which the certificate is valid. If omitted, the domain\n");
			printf("    is set to %spi.hole%s.\n\n", blue, normal);
			printf("    Usage: %s%s --gen-x509 %soutfile %s[domain] %s[rsa]%s\n\n", green, argv[0], cyan, blue, purple, normal);

			printf("%sTLS X.509 certificate parser:%s\n", yellow, normal);
			printf("    Parse the given X.509 certificate and optionally check if\n");
			printf("    it matches a given domain. If no domain is given, only a\n");
			printf("    human-readable output string is printed.\n\n");
			printf("    If no certificate file is given, the one from the config\n");
			printf("    is used (if applicable). If --read-x509-key is used, details\n");
			printf("    about the private key are printed as well.\n\n");
			printf("    Usage: %s%s --read-x509 %s[certfile] %s[domain]%s\n", green, argv[0], cyan, purple, normal);
			printf("    Usage: %s%s --read-x509-key %s[certfile] %s[domain]%s\n\n", green, argv[0], cyan, purple, normal);

			printf("%sGravity tools:%s\n", yellow, normal);
			printf("    Check domains in a given file for validity using Pi-hole's\n");
			printf("    gravity filters. The expected input format is one domain\n");
			printf("    per line (no HOSTS lists, etc.)\n\n");
			printf("    Usage: %s%s gravity checkList %sinfile%s\n\n", green, argv[0], cyan, normal);

			printf("%sIDN2 conversion:%s\n", yellow, normal);
			printf("    Convert a given internationalized domain name (IDN) to\n");
			printf("    punycode or vice versa.\n\n");
			printf("    Encoding: %s%s idn2 %sdomain%s\n", green, argv[0], cyan, normal);
			printf("    Decoding: %s%s idn2 -d %spunycode%s\n\n", green, argv[0], cyan, normal);

			printf("%sNTP client:%s\n", yellow, normal);
			printf("    Query an NTP server for the current time and print the\n");
			printf("    result in human-readable format. An optional %sserver%s may be\n", cyan, normal);
			printf("    as argument. If the server is omitted, 127.0.0.1 is used.\n\n");
			printf("    The system time is updated on the system when the optional\n");
			printf("    %s--update%s flag is given.\n\n", purple, normal);
			printf("    Usage: %s%s ntp %s[server]%s %s[--update]%s\n\n", green, argv[0], cyan, normal, purple, normal);

			printf("%sSHA256 checksum tools:%s\n", yellow, normal);
			printf("    Calculates the SHA256 checksum of a file. The checksum is\n");
			printf("    computed as described in FIPS-180-2 and uses streaming\n");
			printf("    to allow processing arbitrary large files with a small\n");
			printf("    memory footprint.\n\n");
			printf("    Usage: %s%s sha256sum %sfile%s\n\n", green, argv[0], cyan, normal);

			printf("%sJournal:%s\n", yellow, normal);
			printf("    Send fields to the systemd journal (journald). Each argument\n");
			printf("    must be in %sFIELD=VALUE%s format.\n\n", cyan, normal);
			printf("    If no %sMESSAGE%s argument is provided, it is read from\n", cyan, normal);
			printf("    stdin (one line, trailing newline stripped).\n\n");
			printf("    Usage: %s%s journal-send %sFIELD=VALUE%s [%sFIELD=VALUE%s ...]\n", green, argv[0], cyan, normal, cyan, normal);
			printf("    Example: %s%s journal-send %sMESSAGE=\"hello world\" PRIORITY=5%s\n", green, argv[0], cyan, normal);
			printf("    Example: %s%secho \"hello\" | %s%s journal-send %sPRIORITY=5%s\n\n", normal, green, argv[0], normal, cyan, normal);

			printf("%sOther:%s\n", yellow, normal);
			printf("\t%sverify%s              Verify the integrity of the FTL binary\n", green, normal);
			printf("\t%sptr %sIP%s %s[tcp]%s        Resolve IP address to hostname\n", green, cyan, normal, purple, normal);
			printf("\t                    Append %stcp%s to use TCP instead of UDP\n", purple, normal);
			printf("\t%sdhcp-discover%s       Discover DHCP servers in the local\n", green, normal);
			printf("\t                    network\n");
			printf("\t%sarp-scan %s[-a/-x]%s    Use ARP to scan local network for\n", green, cyan, normal);
			printf("\t                    possible IP conflicts\n");
			printf("\t                    Append %s-a%s to force scan on all\n", cyan, normal);
			printf("\t                    interfaces\n");
			printf("\t                    Append %s-x%s to force scan on all\n", cyan, normal);
			printf("\t                    interfaces and scan 10x more often\n");
			printf("\t%s--totp%s              Generate valid TOTP token for 2FA\n", green, normal);
			printf("\t                    authentication (if enabled)\n");
			printf("\t%s--perf%s              Run performance-tests based on the\n", green, normal);
			printf("\t                    BALLOON password-hashing algorithm\n");
			printf("\t%s--default-gateway%s   Get default network interface's name\n", green, normal);
			printf("\t%s--tls-ciphers%s       List all supported TLS cipher suites\n", green, normal);
			printf("\t%s--%s [OPTIONS]%s        Pass OPTIONS to internal dnsmasq resolver\n", green, cyan, normal);
			printf("\t%s-h%s, %shelp%s            Display this help and exit\n\n", green, normal, green, normal);
			exit(EXIT_SUCCESS);
		}

		// Return success error code on this undocumented flag
		if(strcmp(argv[i], "--resolver") == 0)
		{
			printf("True\n");
			exit(EXIT_SUCCESS);
		}

		// Complain if invalid options have been found
		if(!ok)
		{
			printf("pihole-FTL: invalid option -- '%s'\n", argv[i]);
			printf("Command: '");
			for(int j = 0; j < argc; j++)
			{
				printf("%s", argv[j]);
				if(j < argc - 1)
					printf(" ");
			}
			printf("'\nTry '%s --help' for more information\n", argv[0]);
			exit(EXIT_FAILURE);
		}
	}
}

// defined in src/dnsmasq/option.c
extern void reset_usage_indicator(void);
// defined in src/log.h
bool only_testing = false;
void test_dnsmasq_options(int argc, const char *argv[])
{
	// Reset getopt before calling read_opts
	optind = 0;

	// Signal we don't want to jump back to FTL's main()
	// but die after configuration parsing
	only_testing = true;

	// Call dnsmasq's option parser
	reset_usage_indicator();
	read_opts(argc, (char**)argv, NULL);
}

static void list_matches(const char *last_word, const char *const *list, size_t list_size, const bool case_sensitive)
{
	// List all matching entries from the given list
	// that start with the last word we are trying to complete
	// If last_word is empty, all entries are listed

	if(!case_sensitive)
	{
		for(size_t i = 0; i < list_size; i++)
			if(list[i] != NULL &&
			   (strStartsWithIgnoreCase(list[i], last_word) ||
			    strlen(last_word) == 0))
				puts(list[i]);
		return;
	}

	// Case-sensitive matching
	for(size_t i = 0; i < list_size; i++)
		if(list[i] != NULL &&
		   (strStartsWith(list[i], last_word) ||
		    strlen(last_word) == 0))
			puts(list[i]);
}

/**
 * @brief Provides auto-complete suggestions for the CLI based on the current command-line arguments.
 *
 * This function analyzes the provided arguments and prints possible completions to stdout,
 * aiding in command-line auto-completion for the `pihole-FTL` utility and its subcommands.
 * It supports suggestions for root-level commands, subcommands, and configuration keys/values.
 *
 * @param argc The number of command-line arguments.
 * @param argv The array of command-line argument strings.
 */
void suggest_complete(const int argc, char *argv[])
{
	// Auto-complete suggestions for the CLI
	// Enable stdout printing
	cli_mode = true;
	log_ctrl(false, true);

	// Get the last word we are currently trying to complete
	// This is the last argument in the command line
	const char *last_word = argv[argc-1];

	if(argc == 4 && strEndsWith(argv[2], "pihole-FTL"))
	{
		// Root-level suggestion: "pihole-FTL ..."
		const char *options[] = {
			"arp-scan", "branch", "backtrace", "crash", "--config", "debug",
		    "--default-gateway", "dhcp-discover", "dnsmasq-test", "-f",
		    "--gen-x509", "gravity", "gzip", "help", "-h", "--help", "idn2",
			"journal-send", "--list-dhcp4", "--list-dhcp6", "--lua", "--luac",
			"lua", "luac", "ntp", "no-daemon", "--perf", "ptr", "--read-x509",
		    "--read-x509-key", "regex-test", "sha256sum", "sqlite3",
		    "sqlite3_rsync", "tag", "--teleporter", "test", "--totp",
		    "--tls-ciphers", "-v", "-vv", "--version", "version", "verify",
		};

		// Provide matching suggestions
		list_matches(last_word, options, ArraySize(options), true);
	}
	else if(argc == 5 && strEndsWith(argv[3], "gravity"))
	{
		// pihole-FTL gravity ...
		const char *options[] = {
			"checkList"
		};

		// Provide matching suggestions
		list_matches(last_word, options, ArraySize(options), true);
	}
	else if(argc == 5 && strEndsWith(argv[3], "ntp"))
	{
		// pihole-FTL ntp ...
		const char *options[] = {
			"--update"
		};

		// Provide matching suggestions
		list_matches(last_word, options, ArraySize(options), true);
	}
	else if((argc == 5 || argc == 6) && strEndsWith(argv[3], "sqlite3"))
	{
		// pihole-FTL sqlite3 ...
		const char *options[] = {
			"-h", "-ni"
		};

		if(argc ==6 && strcmp(argv[4], "-h") == 0)
		{
			// Remove the -h option from the list
			options[0] = NULL;
		}
		else if(argc == 6 && strcmp(argv[4], "-ni") == 0)
		{
			// Remove the -ni option from the list
			options[1] = NULL;
		}

		// Provide matching suggestions
		list_matches(last_word, options, ArraySize(options), true);
	}
	else if(argc == 5 && strEndsWith(argv[3], "arp-scan"))
	{
		// pihole-FTL lua ...
		const char *options[] = {
			"-a", "-x"
		};

		// Provide matching suggestions
		list_matches(last_word, options, ArraySize(options), true);
	}
	else if(argc == 5 && strEndsWith(argv[3], "idn2"))
	{
		// pihole-FTL gzip ...
		const char *options[] = {
			"-d", "--decode"
		};

		// Provide matching suggestions
		list_matches(last_word, options, ArraySize(options), true);
	}
	else if(argc > 4 && strEndsWith(argv[3], "--config"))
	{
		getLogFilePath(false);
		initConfig(&config);

		// Check if -t or -q was specified
		const bool test_value = strcmp(argv[4], "-t") == 0;
		const bool quiet_value = strcmp(argv[4], "-q") == 0;
		const bool flag_value = test_value || quiet_value;
		const int config_arg = flag_value ? 5 : 4;

		if(argc == config_arg + 1)
		{
			// suggest --config -t / -q (mutually exclusive, the first applies to setting only & the latter to querying only)
			if(!flag_value && (strlen(last_word) == 0 || strStartsWith("-q", last_word)))
				puts("-q");
			if(!flag_value && (strlen(last_word) == 0 || strStartsWith("-t", last_word)))
				puts("-t");

			// Completing --config [-t] <key>
			for(unsigned int i = 0; i < CONFIG_ELEMENTS; i++)
			{
				struct conf_item *conf_item = get_conf_item(&config, i);
				if(!conf_item)
					continue;
				if(strStartsWith(conf_item->k, last_word) || strlen(last_word) == 0)
					puts(conf_item->k);
			}
		}
		// -q (suppress errors) only applies to querying values, not setting them
		else if(argc == config_arg + 2 && !quiet_value)
		{
			// pihole-FTL --config [-t] <key> <value>
			// Suggest values for the specific key provided in argv[config_arg]
			const char *key = argv[config_arg];
			for(unsigned int i = 0; i < CONFIG_ELEMENTS; i++)
			{
				struct conf_item *conf_item = get_conf_item(&config, i);
				if(!conf_item)
					continue;
				if(strcmp(conf_item->k, key) == 0)
				{
					// See if we can suggest a value
					switch(conf_item->t)
					{
						case CONF_BOOL:
						case CONF_ALL_DEBUG_BOOL:
						{
							// pihole-FTL --config <boolean option> ...
							const char *options[] = {
								"true", "false"
							};

							// Provide matching suggestions
							list_matches(last_word, options, ArraySize(options), false);
							break;
						}

						case CONF_INT:
						case CONF_UINT:
						case CONF_UINT16:
						case CONF_LONG:
						case CONF_DOUBLE:
						case CONF_STRING:
						case CONF_STRING_ALLOCATED:
						case CONF_JSON_STRING_ARRAY:
						{
							// pihole-FTL --config ... <int/long/double/string>
							// Provide the default value as suggestion
							char *value = NULL;
							cJSON *val = addJSONConfValue(conf_item->t, &conf_item->d);
							if(val != NULL && (value = cJSON_PrintUnformatted(val)) != NULL)
							{
								// Add '' to the output if it is a string
								if(conf_item->t == CONF_JSON_STRING_ARRAY)
								{
									// Count number of ' in the string
									char *p = value;
									unsigned int count = 0;
									while(p != NULL && *p != '\0')
									{
										if(*p == '\'')
											count++;
										p++;
									}

									// Allocate enough space for the new string
									char *tmp = calloc(strlen(value) + 5*count + 3, sizeof(char));
									if(tmp != NULL)
									{
										memcpy(tmp + 1, value, strlen(value) + 1);
										// Scan for ' characters ...
										p = tmp + 1;
										while(*p != '\0')
										{
											if(*p == '\'')
											{
												// ... and replace them by '"'"'
												memmove(p + 4, p, strlen(p) + 1);
												*(p++) = '\'';
												*(p++) = '"';
												*(p++) = '\'';
												*(p++) = '"';
											}
											p++;
										}

										tmp[0] = '\'';
										tmp[strlen(tmp)] = '\'';
										free(value);
										value = tmp;
									}
								}

								// If the default value starts with the last word we are trying to complete,
								// print it as a suggestion
								// If the last word is empty, print the value anyway
								if(strStartsWith(value, last_word) || strlen(last_word) == 0)
									puts(value);
								free(value);
							}
							cJSON_Delete(val);
							break;
						}

						case CONF_ENUM_PTR_TYPE:
							// Provide matching suggestions
							for(size_t j = 0; j < PTR_MAX; j++)
							{
								const char *ptr = get_ptr_type_str(j);
								if(strStartsWithIgnoreCase(ptr, last_word) || strlen(last_word) == 0)
									puts(ptr);
							}
							break;

						case CONF_ENUM_BUSY_TYPE:
							// Provide matching suggestions
							for(size_t j = 0; j < BUSY_MAX; j++)
							{
								const char *busy = get_busy_reply_str(j);
								if(strStartsWithIgnoreCase(busy, last_word) || strlen(last_word) == 0)
									puts(busy);
							}
							break;

						case CONF_ENUM_BLOCKING_MODE:
							// Provide matching suggestions
							for(size_t j = 0; j < MODE_MAX; j++)
							{
								const char *mode = get_blocking_mode_str(j);
								if(strStartsWithIgnoreCase(mode, last_word) || strlen(last_word) == 0)
									puts(mode);
							}
							break;

						case CONF_ENUM_REFRESH_HOSTNAMES:
							// Provide matching suggestions
							for(size_t j = 0; j < REFRESH_MAX; j++)
							{
								const char *refresh = get_refresh_hostnames_str(j);
								if(strStartsWithIgnoreCase(refresh, last_word) || strlen(last_word) == 0)
									puts(refresh);
							}
							break;

						case CONF_ENUM_LISTENING_MODE:
							// Provide matching suggestions
							for(size_t j = 0; j < LISTEN_MAX; j++)
							{
								const char *listen = get_listeningMode_str(j);
								if(strStartsWithIgnoreCase(listen, last_word) || strlen(last_word) == 0)
									puts(listen);
							}
							break;

						case CONF_ENUM_WEB_THEME:
							// pihole-FTL --config webserver.interface.theme ...

							// Provide matching suggestions
							for(size_t j = 0; j < THEME_MAX; j++)
							{
								const char *theme = get_web_theme_str(j);
								if(strStartsWithIgnoreCase(theme, last_word) || strlen(last_word) == 0)
									puts(theme);
							}
							break;

						case CONF_ENUM_BLOCKING_EDNS_MODE:
							// Provide matching suggestions
							for(size_t j = 0; j < EDNS_MODE_MAX; j++)
							{
								const char *edns = get_edns_mode_str(j);
								if(strStartsWithIgnoreCase(edns, last_word) || strlen(last_word) == 0)
									puts(edns);
							}
							break;

						case CONF_ENUM_TEMP_UNIT:
							// Provide matching suggestions
							for(size_t j = 0; j < TEMP_UNIT_MAX; j++)
							{
								const char *temp = get_temp_unit_str(j);
								if(strStartsWithIgnoreCase(temp, last_word) || strlen(last_word) == 0)
									puts(temp);
							}
							break;

						case CONF_ENUM_LOG_DESTINATION:
							// Provide matching suggestions
							for(size_t j = 0; j < LOG_DEST_MAX; j++)
							{
								const char *dest = get_log_destination_str(j);
								if(strStartsWithIgnoreCase(dest, last_word) || strlen(last_word) == 0)
									puts(dest);
							}
							break;

						case CONF_ENUM_TLS_VERSION:
							// Provide matching suggestions
							for(size_t j = 0; j < TLS_VERSION_MAX; j++)
							{
								const char *version = get_tls_version_str(j);
								if(strStartsWith(version, last_word) || strlen(last_word) == 0)
									puts(version);
							}
							break;

						case CONF_ENUM_PRIVACY_LEVEL:
						{
							// This enum is in reality a numeric value
							char privacy_level[12];
							snprintf(privacy_level, sizeof(privacy_level), "%d", (int)conf_item->d.privacy_level);

							if(strlen(last_word) == 0 || strStartsWith(privacy_level, last_word))
								puts(privacy_level);
							break;
						}

						case CONF_PASSWORD:
							// No suggestions
							break;

						case CONF_STRUCT_IN_ADDR:
						{
							char ip[INET_ADDRSTRLEN] = { 0 };
							inet_ntop(AF_INET, &conf_item->d.in_addr.s_addr, ip, sizeof(ip));
							if(strStartsWith(ip, last_word) || strlen(last_word) == 0)
								puts(ip);
							break;
						}

						case CONF_STRUCT_IN6_ADDR:
						{
							char ip[INET6_ADDRSTRLEN] = { 0 };
							inet_ntop(AF_INET6, &conf_item->d.in6_addr, ip, sizeof(ip));
							if(strStartsWith(ip, last_word) || strlen(last_word) == 0)
								puts(ip);
							break;
						}
					}
					break;
				}
			}
		}
	}

	exit(EXIT_SUCCESS);
}
