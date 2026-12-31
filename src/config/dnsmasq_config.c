/* Pi-hole: A black hole for Internet advertisements
*  (c) 2022 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  dnsmasq config writer routines
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */

#include "FTL.h"
// open(), O_* flags for the atomic 0600 config-file creation
#include <fcntl.h>
#include "dnsmasq_config.h"
// logging routines
#include "log.h"
// set_event()
#include "events.h"
// get_blocking_mode_str()
#include "datastructure.h"
// struct config
#include "config/config.h"
// normalize_cname()
#include "config/validator.h"
// JSON array functions
#include "webserver/cJSON/cJSON.h"
// encrypted upstreams: parse_upstream_uri() + the deterministic loopback tuple
#include "dotdoh/upstream_uri.h"
#include "dotdoh/registry.h"
// directory_exists()
#include "files.h"
// gettid()
#include "daemon.h"
// trim_whitespace()
// cluster_peer_ipv4(), cluster_peer_address()
#include "cluster/cluster.h"

#include "config/setupVars.h"
// run_dnsmasq_main()
#include "args.h"
// optind
#include <unistd.h>
// wait
#include <sys/wait.h>
// get_gateway_name()
#include "tools/netlink.h"
// getifaddrs()
#include <ifaddrs.h>
// INT_MAX
#include <limits.h>

#define HEADER_WIDTH 80

// dnsmasq does not start with a smaller cache when DNSSEC is enabled (CACHESIZ)
#define DNSSEC_MIN_CACHE_SIZE 150u

// Starts the block of upstream servers in dnsmasq.conf
#define UPSTREAMS_HEADER "# List of upstream DNS server"


static bool test_dnsmasq_config(char errbuf[ERRBUF_SIZE])
{
	// Create a pipe for communication with our child
	int pipefd[2];
	if(pipe(pipefd) !=0)
	{
		log_err("Cannot create pipe while testing new dnsmasq config: %s", strerror(errno));
		return false;
	}

	// Fork!
	pid_t cpid = fork();
	int code = -1;
	bool crashed = false;
	if(cpid == -1)
	{
		// Without this the parent branch below would waitpid(-1, ...)
		// and reap some unrelated child of ours - a dnsmasq TCP helper -
		// then report its exit status as the result of the config test
		log_err("Cannot fork to test new dnsmasq config: %s", strerror(errno));
		close(pipefd[0]);
		close(pipefd[1]);
		strncpy(errbuf, strerror(errno), ERRBUF_SIZE - 1);
		errbuf[ERRBUF_SIZE - 1] = '\0';
		return false;
	}

	if (cpid == 0)
	{
		/*** CHILD ***/
		// Close the reading end of the pipe
		close(pipefd[0]);

		// Redirect STDERR into our pipe
		dup2(pipefd[1], STDERR_FILENO);

		// Run the check in a new process image: dnsmasq skips config files it
		// has read before, and another thread may have held a stdio lock
		// during the fork, which exit() would wait for
		execl("/proc/self/exe", "pihole-FTL", "dnsmasq-test-file", DNSMASQ_TEMP_CONF, (char*)NULL);

		// Only reached if the binary cannot be executed
		dprintf(STDERR_FILENO, "Cannot run dnsmasq test: %s\n", strerror(errno));
		_exit(EXIT_FAILURE);
	}
	else
	{
		/*** PARENT ***/
		// Close the writing end of the pipe
		close(pipefd[1]);

		// Read readirected STDERR until EOF
		if(errbuf != NULL)
		{
			// dnsmasq may deliver its output in several reads (observed on
			// slower architectures such as RISC-V). We are only interested
			// in the last pipe line, but reading one chunk at a time and
			// keeping the last read would let a trailing read (e.g. a lone
			// newline) discard the meaningful error captured earlier and
			// leave an empty message. Accumulate everything first, then keep
			// the last non-empty line.
			size_t total = 0;
			ssize_t nread;
			while(total < ERRBUF_SIZE - 1 &&
			      (nread = read(pipefd[0], errbuf + total, ERRBUF_SIZE - 1 - total)) > 0)
				total += (size_t)nread;
			errbuf[total] = '\0';

			// Strip trailing newline characters
			while(total > 0 && errbuf[total - 1] == '\n')
				errbuf[--total] = '\0';

			// Keep only the last line: drop everything up to and including
			// the last remaining newline
			char *last = strrchr(errbuf, '\n');
			if(last != NULL)
				memmove(errbuf, last + 1, strlen(last + 1) + 1);

			log_debug(DEBUG_CONFIG, "dnsmasq pipe: %s", errbuf);
		}

		// Wait until child has exited to get its return code
		int status;
		while(waitpid(cpid, &status, 0) == -1)
		{
			const int err = errno;
			log_debug(DEBUG_CONFIG, "Waiting for dnsmasq test returned: %s", strerror(err));

			// We can ignore EINTR as it just means that the wait
			// was interrupted, so we just try again. All other
			// errors are fatal: there is no status to evaluate and
			// the test counts as failed
			if(err != EINTR && err != EAGAIN && err != ECHILD)
			{
				log_err("Cannot wait for dnsmasq test: %s", strerror(err));
				if(errbuf != NULL)
					snprintf(errbuf, ERRBUF_SIZE, "Cannot wait for dnsmasq test: %s", strerror(err));
				code = EXIT_FAILURE;
				goto check_return;
			}

			// Check if the child exited too quickly for waitpid to
			// catch it. We cannot get the return code in this case
			// and have to check the pipe content instead
			if(err == ECHILD)
			{
				log_debug(DEBUG_CONFIG, "dnsmasq test exited too quickly for waitpid");
				code = strstr(errbuf, "syntax check OK") != NULL ? EXIT_SUCCESS : EXIT_FAILURE;
				goto check_return;
			}
		}

		// Get return code if child exited normally
		if(WIFEXITED(status))
			code = WEXITSTATUS(status);

		// Check if child crashed
		if(WIFSIGNALED(status))
		{
			crashed = true;
			log_err("dnsmasq test failed with signal %d %s",
			        WTERMSIG(status),
			        WCOREDUMP(status) ? "(core dumped)" : "");
		}

check_return:
		// Check if the error message contains a line number. If so, we
		// can append the offending line to the error message
		if(code != EXIT_SUCCESS)
		{
			const int lineno = get_lineno_from_string(errbuf);
			if(lineno > 0)
			{
				const size_t errbuf_size = strlen(errbuf);
				char *line = get_dnsmasq_line(lineno);
				// Append line to error message
				snprintf(errbuf+errbuf_size, ERRBUF_SIZE-errbuf_size, ": \"%s\"", line);
				free(line);
			}
		}

		log_debug(DEBUG_CONFIG, "Code: %d", code);

		// Close the reading end of the pipe
		close(pipefd[0]);
	}

	return code == EXIT_SUCCESS && !crashed;
}

int get_lineno_from_string(const char *string)
{
	int lineno = -1;
	char *ptr = strstr(string, " at line ");
	if(ptr == NULL)
		return -1;
	if(sscanf(ptr, " at line %d of ", &lineno) == 1)
		return lineno;
	else
		return -1;
}

char *get_dnsmasq_line(const unsigned int lineno)
{
	// Open temporary file, but not through a symlink planted after it was written
	const int fd = open(DNSMASQ_TEMP_CONF, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	FILE *fp = fd >= 0 ? fdopen(fd, "r") : NULL;
	if (fp == NULL)
	{
		log_warn("Cannot read "DNSMASQ_TEMP_CONF);
		if(fd >= 0)
			close(fd);
		return NULL;
	}

	// Read file line-by-line until we reach the requested line
	char *linebuffer = NULL;
	size_t size = 0u;
	unsigned int count = 1;
	while(getline(&linebuffer, &size, fp) != -1)
	{
		if (count == lineno)
		{
			fclose(fp);
			// Strip newline characters (if present)
			while(strlen(linebuffer) > 0 && linebuffer[strlen(linebuffer)-1] == '\n')
				linebuffer[strlen(linebuffer)-1] = '\0';
			return linebuffer;
		}
		else
			count++;
	}
	free(linebuffer);
	fclose(fp);
	return NULL;
}

static void write_config_header(FILE *fp, const char *description)
{
	const time_t now = time(NULL);
	char timestring[TIMESTR_SIZE];
	get_timestr(timestring, now, false, false);
	fputs("# Pi-hole: A black hole for Internet advertisements\n", fp);
	fprintf(fp, "# (c) %u Pi-hole, LLC (https://pi-hole.net)\n", get_year(now));
	fputs("# Network-wide ad blocking via your own hardware.\n", fp);
	fputs("#\n", fp);
	fputs("# ", fp);
	fputs(description, fp);
	fputs("\n", fp);
	fputs("#\n", fp);
	CONFIG_CENTER(fp, HEADER_WIDTH, "%s", "################################################################################");
	CONFIG_CENTER(fp, HEADER_WIDTH, "%s", "");
	CONFIG_CENTER(fp, HEADER_WIDTH, "%s", "FILE AUTOMATICALLY POPULATED BY PI-HOLE");
	CONFIG_CENTER(fp, HEADER_WIDTH, "%s", "ANY CHANGES MADE TO THIS FILE WILL BE LOST WHEN THE CONFIGURATION CHANGES");
	CONFIG_CENTER(fp, HEADER_WIDTH, "%s", "");
	CONFIG_CENTER(fp, HEADER_WIDTH, "%s", "IF YOU WISH TO CHANGE ANY OF THESE VALUES, CHANGE THEM IN");
	CONFIG_CENTER(fp, HEADER_WIDTH, "%s", GLOBALTOMLPATH);
	CONFIG_CENTER(fp, HEADER_WIDTH, "%s", "and restart pihole-FTL");
	CONFIG_CENTER(fp, HEADER_WIDTH, "%s", "");
	CONFIG_CENTER(fp, HEADER_WIDTH, "%s", "ANY OTHER CHANGES SHOULD BE MADE IN A SEPARATE CONFIG FILE");
	CONFIG_CENTER(fp, HEADER_WIDTH, "%s", "WITHIN /etc/dnsmasq.d/yourname.conf");
	CONFIG_CENTER(fp, HEADER_WIDTH, "(make sure misc.etc_dnsmasq_d is set to true in %s)", GLOBALTOMLPATH);
	CONFIG_CENTER(fp, HEADER_WIDTH, "%s", "");
	CONFIG_CENTER(fp, HEADER_WIDTH, "Last updated: %s", timestring);
	CONFIG_CENTER(fp, HEADER_WIDTH, "by FTL version %s", get_FTL_version());
	CONFIG_CENTER(fp, HEADER_WIDTH, "%s", "");
	CONFIG_CENTER(fp, HEADER_WIDTH, "%s", "################################################################################");
}

// The netmask of the subnet the DHCP server is going to serve. If it is not
// configured, we have to guess: dnsmasq takes it from the interface it serves
// on, which we cannot know here, so we fall back to the classful network the
// address belongs to (what dnsmasq itself does for relayed networks)
static uint32_t dhcp_netmask(struct config *conf)
{
	const uint32_t netmask = ntohl(conf->dhcp.netmask.v.in_addr.s_addr);
	if(netmask != 0)
		return netmask;

	const uint32_t addr = ntohl(conf->dhcp.start.v.in_addr.s_addr);
	if((addr & 0x80000000u) == 0)
		return 0xFF000000u; // class A
	if((addr & 0xC0000000u) == 0x80000000u)
		return 0xFFFF0000u; // class B
	return 0xFFFFFF00u; // class C
}

// Neither the network nor the broadcast address of the subnet can be used by a
// client. Which addresses these are depends on the netmask, e.g., x.x.x.255 is
// an ordinary host address in any subnet wider than a /24
static const char *invalid_host_address(const struct in_addr addr, const uint32_t netmask)
{
	const uint32_t host = ntohl(addr.s_addr) & ~netmask;
	if(host == 0)
		return "the network address of the subnet";
	if(host == (~netmask & 0xFFFFFFFFu))
		return "the broadcast address of the subnet";
	return NULL;
}

// dnsmasq writes the PCAP header itself and refuses an existing empty or
// non-PCAP file, so mirror its checks without leaving an empty file behind
static bool pcap_writeable(const char *path, const bool test_only)
{
	// Same access mode as dnsmasq, which also reads an existing file. On Linux,
	// O_RDWR opens a named pipe without a reader, a socket fails with ENXIO
	const int flags = O_RDWR | O_APPEND | O_NONBLOCK | O_NOCTTY;
	bool link = false, created = false;
	int fd = open(path, flags | O_NOFOLLOW);
	if(fd < 0 && errno == ELOOP)
	{
		// Open through a symlink, but never create its target
		link = true;
		fd = open(path, flags);
	}
	else if(fd < 0 && errno == ENOENT)
	{
		// O_EXCL never follows a symlink created in the meantime
		created = true;
		fd = open(path, flags | O_CREAT | O_EXCL, 0644);
	}
	if(fd < 0)
		return false;

	bool ok = false;
	struct stat st;
	if(created)
		ok = unlink(path) == 0;
	else if(fstat(fd, &st) != 0)
		ok = false;
	else if(S_ISFIFO(st.st_mode))
		ok = true;
	else if(!S_ISREG(st.st_mode))
		ok = false;
	else if(st.st_size == 0)
	{
		// Testing a config must not change the filesystem it checks. An empty
		// target behind a symlink is not ours to remove
		if(link)
			ok = false;
		else
			ok = test_only || unlink(path) == 0;
	}
	else
	{
		// dnsmasq reads the full header and checks the magic in host byte order
		unsigned char hdr[24];
		uint32_t magic;
		if(pread(fd, hdr, sizeof(hdr), 0) == (ssize_t)sizeof(hdr))
		{
			memcpy(&magic, hdr, sizeof(magic));
			ok = magic == 0xa1b2c3d4;
		}
	}
	close(fd);
	return ok;
}

// Can a DHCP server be run from this configuration at all? Asked before writing
// the dnsmasq configuration, and asked by the cluster before it tells its peers
// it could take DHCP over - a node that answers yes and then cannot write its
// configuration leaves the network without a server
bool __attribute__((nonnull(1,2))) dhcp_config_valid(struct config *conf, char errbuf[ERRBUF_SIZE])
{
	// Check if the addresses are valid
	// The addresses should neither be 0.0.0.0 nor 255.255.255.255
	if((ntohl(conf->dhcp.start.v.in_addr.s_addr) == 0) ||
	   (ntohl(conf->dhcp.start.v.in_addr.s_addr) == 0xFFFFFFFF))
	{
		strncpy(errbuf, "DHCP start address is not valid", ERRBUF_SIZE);
		return false;
	}
	if((ntohl(conf->dhcp.end.v.in_addr.s_addr) == 0) ||
	   (ntohl(conf->dhcp.end.v.in_addr.s_addr) == 0xFFFFFFFF))
	{
		strncpy(errbuf, "DHCP end address is not valid", ERRBUF_SIZE);
		return false;
	}
	if((ntohl(conf->dhcp.router.v.in_addr.s_addr) == 0) ||
	   (ntohl(conf->dhcp.router.v.in_addr.s_addr) == 0xFFFFFFFF))
	{
		strncpy(errbuf, "DHCP router address is not valid", ERRBUF_SIZE);
		return false;
	}

	// A netmask has to be a contiguous block of leading one-bits,
	// anything else has neither a network nor a broadcast address
	const uint32_t netmask = dhcp_netmask(conf);
	const uint32_t hostmask = ~netmask;
	if((hostmask & (hostmask + 1)) != 0)
	{
		strncpy(errbuf, "DHCP netmask is not valid", ERRBUF_SIZE);
		return false;
	}

	// The addresses may be neither the network nor the broadcast address
	// of the subnet they are used in
	const char *reason = invalid_host_address(conf->dhcp.start.v.in_addr, netmask);
	if(reason != NULL)
	{
		snprintf(errbuf, ERRBUF_SIZE, "DHCP start address is %s", reason);
		return false;
	}
	reason = invalid_host_address(conf->dhcp.end.v.in_addr, netmask);
	if(reason != NULL)
	{
		snprintf(errbuf, ERRBUF_SIZE, "DHCP end address is %s", reason);
		return false;
	}
	reason = invalid_host_address(conf->dhcp.router.v.in_addr, netmask);
	if(reason != NULL)
	{
		snprintf(errbuf, ERRBUF_SIZE, "DHCP router address is %s", reason);
		return false;
	}

	// Check if the DHCP range is valid (start needs to be smaller than end)
	if(ntohl(conf->dhcp.start.v.in_addr.s_addr) > ntohl(conf->dhcp.end.v.in_addr.s_addr))
	{
		strncpy(errbuf, "DHCP range start address is larger than the end address", ERRBUF_SIZE);
		return false;
	}

	// Check if the router address is within the DHCP range
	if(ntohl(conf->dhcp.router.v.in_addr.s_addr) >= ntohl(conf->dhcp.start.v.in_addr.s_addr) &&
	   ntohl(conf->dhcp.router.v.in_addr.s_addr) <= ntohl(conf->dhcp.end.v.in_addr.s_addr))
	{
		strncpy(errbuf, "DHCP router address should not be within DHCP range", ERRBUF_SIZE);
		return false;
	}
	return true;
}

// A reverse server and a local-only rule for the same DNS suffix
// conflict even if only one spelling includes the final root dot.
static bool same_dns_domain(const char *a, const char *b)
{
	size_t alen = strlen(a), blen = strlen(b);
	if(alen > 0 && a[alen-1] == '.')
		alen--;
	if(blen > 0 && b[blen-1] == '.')
		blen--;
	return alen > 0 && alen == blen && strncasecmp(a, b, alen) == 0;
}

// The cache size dnsmasq gets. It reads the number as an int, a larger one
// would switch off the cache
static unsigned int dnsmasq_cache_size(const struct config *conf)
{
	const unsigned int size = conf->dns.cache.size.v.ui;
	if(size > INT_MAX)
		return conf->dns.cache.size.d.ui;
	if(conf->dns.dnssec.v.b && size < DNSSEC_MIN_CACHE_SIZE)
		return DNSSEC_MIN_CACHE_SIZE;
	return size;
}

// With bind-interfaces, dnsmasq only starts if each interface of the
// comma-separated list has an address. A '*' ends a name and matches any rest
static bool interfaces_have_address(const char *list)
{
	struct ifaddrs *addrs = NULL;
	if(getifaddrs(&addrs) != 0)
	{
		log_warn("Cannot get the interface addresses: %s", strerror(errno));
		return true;
	}

	bool all_found = true;
	while(*list != '\0' && all_found)
	{
		const size_t len = strcspn(list, ", ");
		const size_t cmp = strcspn(list, "*, ");
		bool found = len == 0;
		for(const struct ifaddrs *ifa = addrs; ifa != NULL && !found; ifa = ifa->ifa_next)
			found = ifa->ifa_addr != NULL &&
			        (ifa->ifa_addr->sa_family == AF_INET || ifa->ifa_addr->sa_family == AF_INET6) &&
			        strncmp(ifa->ifa_name, list, cmp) == 0 &&
			        (cmp < len || ifa->ifa_name[cmp] == '\0');
		all_found = found;
		list += len + (list[len] != '\0' ? 1 : 0);
	}
	freeifaddrs(addrs);
	return all_found;
}

bool __attribute__((nonnull(1,3))) write_dnsmasq_config(struct config *conf, enum dnsmasq_write_mode mode, char errbuf[ERRBUF_SIZE])
{
	// Early config checks
	if(conf->dhcp.active.v.b && !dhcp_config_valid(conf, errbuf))
	{
		log_err("Unable to update dnsmasq configuration: %s", errbuf);
		return false;
	}

	// Check if an explicit interface is configured
	char interface[MAXIFACESTRLEN];
	strncpy(interface, conf->dns.interface.v.s, sizeof(interface) - 1);
	interface[sizeof(interface) - 1] = '\0';

	// If not, get the name of the current gateway
	if(strlen(interface) < 1)
		get_gateway_name(interface);

	// dnsmasq's own syntax test does not cover this
	if((mode == DNSMASQ_TEST_ONLY || mode == DNSMASQ_TEST_INSTALL) &&
	   conf->dns.listeningMode.v.listeningMode == LISTEN_BIND &&
	   !interfaces_have_address(interface))
	{
		char *escaped = escape_control_chars(interface);
		snprintf(errbuf, ERRBUF_SIZE, "dns.listeningMode is BIND, but interface \"%s\" does not exist or has no address",
		         escaped != NULL ? escaped : "(unable to display)");
		free(escaped);
		log_warn("New dnsmasq configuration is not valid (%s), config remains unchanged", errbuf);
		return false;
	}

	log_debug(DEBUG_CONFIG, "Opening "DNSMASQ_TEMP_CONF" for writing");
	// 0600, it carries the randomized loopback tuples. The rename below keeps
	// the mode, chown_pihole() sets the owner
	const int conf_fd = create_new_file(DNSMASQ_TEMP_CONF, S_IRUSR | S_IWUSR);
	FILE *pihole_conf = conf_fd >= 0 ? fdopen(conf_fd, "w") : NULL;
	// Return early if opening failed
	if(!pihole_conf)
	{
		snprintf(errbuf, ERRBUF_SIZE, "Cannot open "DNSMASQ_TEMP_CONF" for writing: %s", strerror(errno));
		log_err("%s, unable to update dnsmasq configuration", errbuf);
		if(conf_fd >= 0)
			close(conf_fd);
		return false;
	}

	// Lock file, may block if the file is currently opened
	const bool locked = lock_file(pihole_conf, DNSMASQ_TEMP_CONF);

	write_config_header(pihole_conf, "Dnsmasq config for Pi-hole's FTLDNS");
	fputs("hostsdir="DNSMASQ_HOSTSDIR"\n", pihole_conf);
	fputs("\n", pihole_conf);
	fputs("# Don't read /etc/resolv.conf. Get upstream servers only from the configuration\n", pihole_conf);
	fputs("no-resolv\n", pihole_conf);
	fputs("\n", pihole_conf);
	fputs("# DNS port to be used\n", pihole_conf);
	fprintf(pihole_conf, "port=%u\n", conf->dns.port.v.u16);
	fputs("\n", pihole_conf);
	if(cJSON_GetArraySize(conf->dns.upstreams.v.json) > 0)
	{
		fputs(UPSTREAMS_HEADER"\n", pihole_conf);

		// Encrypted upstreams are not handed to dnsmasq directly: it forwards their
		// plaintext to a loopback tuple the DoT/DoH proxy binds later, from the same
		// per-process table (so the two agree). No fail-closed check is needed here -
		// FTL_is_forward_available() skips any tuple the proxy does not actually own.
		int enc = 0;
		cJSON *server = NULL;
		cJSON_ArrayForEach(server, conf->dns.upstreams.v.json)
		{
			if(server == NULL || !cJSON_IsString(server) || server->valuestring == NULL)
				continue;

			struct upstream_uri u;
			const bool encrypted = parse_upstream_uri(server->valuestring, &u) && u.type != UST_PLAIN;
			if(encrypted)
			{
				// The proxy binds at most DOTDOH_MAX_UPSTREAMS loopback tuples
				// (proxy.c walks the same list with the same index). Never point
				// dnsmasq at a tuple beyond that range - it would be bound by
				// nothing and only add failover delay.
				if(enc >= DOTDOH_MAX_UPSTREAMS)
				{
					char *escaped = escape_control_chars(server->valuestring);
					log_warn("Ignoring encrypted upstream '%s': at most %d are supported",
					         escaped != NULL ? escaped : "(unable to display)",
					         DOTDOH_MAX_UPSTREAMS);
					free(escaped);
					continue;
				}
				// Settle on a tuple that actually binds (redrawing on a collision) so
				// dnsmasq is pointed at the one the proxy will bind; skip for validation.
				if(mode == DNSMASQ_INSTALL)
					dotdoh_tuple_ensure_bindable(enc);
				char ip[INET_ADDRSTRLEN];
				dotdoh_tuple_ip(enc, ip, sizeof(ip));
				fprintf(pihole_conf, "server=%s#%d\n", ip, dotdoh_tuple_port(enc));
				enc++;
			}
			else
				fprintf(pihole_conf, "server=%s\n", server->valuestring);
		}
		fputs("\n", pihole_conf);
	}
	fputs("# Set the size of dnsmasq's cache. The default is 150 names. Setting the cache\n", pihole_conf);
	fputs("# size to zero disables caching, with DNSSEC the minimum is 150 names.\n", pihole_conf);
	fputs("# Note: huge cache size impacts performance\n", pihole_conf);
	const unsigned int cache_size = dnsmasq_cache_size(conf);
	if(cache_size != conf->dns.cache.size.v.ui && mode == DNSMASQ_INSTALL)
		log_warn("dns.cache.size = %u is too %s, using %u", conf->dns.cache.size.v.ui,
		         cache_size > conf->dns.cache.size.v.ui ? "small for DNSSEC" : "large", cache_size);
	fprintf(pihole_conf, "cache-size=%u\n", cache_size);
	fputs("\n", pihole_conf);

	// The default is passed on the command line, see set_default_tcp_limit()
	if(conf->dns.tcpLimit.v.ui != conf->dns.tcpLimit.d.ui)
	{
		fputs("# Maximum number of concurrent TCP connections\n", pihole_conf);
		fprintf(pihole_conf, "max-tcp-connections=%u\n", conf->dns.tcpLimit.v.ui);
		fputs("\n", pihole_conf);
	}

	if(conf->dns.localise.v.b)
	{
		fputs("# Return answers to DNS queries from /etc/hosts and interface-name and\n", pihole_conf);
		fputs("# dynamic-host which depend on the interface over which the query was\n", pihole_conf);
		fputs("# received. If a name has more than one address associated with it, and\n", pihole_conf);
		fputs("# at least one of those addresses is on the same subnet as the interface\n", pihole_conf);
		fputs("# to which the query was sent, then return only the address(es) on that\n", pihole_conf);
		fputs("# subnet and return all the available addresses otherwise.\n", pihole_conf);
		fputs("localise-queries\n", pihole_conf);
		fputs("\n", pihole_conf);
	}

	if(conf->dns.queryLogging.v.b)
	{
		fputs("# Enable query logging\n", pihole_conf);
		// FTL writes pihole.log synchronously via a cached descriptor, so
		// dnsmasq's log-async queue is never used
		if(conf->misc.extraLogging.v.b)
			fputs("log-queries=proto\n", pihole_conf);
		else
			fputs("log-queries\n", pihole_conf);
		fputs("\n", pihole_conf);
	}
	else
	{
		fputs("# Disable query logging\n", pihole_conf);
		fputs("#log-queries\n", pihole_conf);
		fputs("\n", pihole_conf);
	}

	if(conf->dns.bogusPriv.v.b)
	{
		fputs("# Bogus private reverse lookups. All reverse lookups for private IP\n", pihole_conf);
		fputs("# ranges (ie 192.168.x.x, etc) which are not found in /etc/hosts or the\n", pihole_conf);
		fputs("# DHCP leases file are answered with NXDOMAIN rather than being forwarded\n", pihole_conf);
		fputs("bogus-priv\n", pihole_conf);
		fputs("\n", pihole_conf);
	}

	if(conf->dns.domainNeeded.v.b)
	{
		fputs("# Never forward A or AAAA queries for plain names, without dots or\n", pihole_conf);
		fputs("# domain parts, to upstream nameservers\n", pihole_conf);
		fputs("domain-needed\n", pihole_conf);
		fputs("\n", pihole_conf);
	}

	if(conf->dns.expandHosts.v.b)
	{
		fputs("# Add the domain to simple names (without a period) in /etc/hosts in\n", pihole_conf);
		fputs("# the same way as for DHCP-derived names\n", pihole_conf);
		fputs("expand-hosts\n", pihole_conf);
		fputs("\n", pihole_conf);
	}

	if(conf->dns.dnssec.v.b)
	{
		fputs("# Use DNNSEC\n", pihole_conf);
		fputs("dnssec\n", pihole_conf);
		fputs("# 2024-07-26 root zone trust anchor\n", pihole_conf);
		fputs("# https://www.iana.org/reports/2024/root-ksk-2024.pdf\n", pihole_conf);
		fputs("trust-anchor=.,38696,8,2,683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16\n",
		      pihole_conf);
		fputs("\n", pihole_conf);
	}

	if(strlen(conf->dns.hostRecord.v.s) > 0)
	{
		fputs("# Add A, AAAA and PTR records to the DNS\n", pihole_conf);
		fprintf(pihole_conf, "host-record=%s\n", conf->dns.hostRecord.v.s);
		fputs("\n", pihole_conf);
	}

	if(conf->dns.cache.optimizer.v.i > -1)
	{
		fputs("# Use stale cache entries for a given number of seconds to optimize cache utilization\n", pihole_conf);
		fputs("# Setting the time to zero will serve stale cache data regardless how long it has expired.\n", pihole_conf);
		fprintf(pihole_conf, "use-stale-cache=%i\n", conf->dns.cache.optimizer.v.i);
		fputs("\n", pihole_conf);
	}

	if(conf->dns.fastRetry.v.ui > 0)
	{
		fputs("# Retransmit an unanswered upstream query after this many milliseconds,\n", pihole_conf);
		fputs("# doubling the interval for every further attempt\n", pihole_conf);
		fprintf(pihole_conf, "fast-dns-retry=%u\n", conf->dns.fastRetry.v.ui);
		fputs("\n", pihole_conf);
	}

	switch(conf->dns.listeningMode.v.listeningMode)
	{
		case LISTEN_LOCAL:
			fputs("# Only respond to queries from devices that are at most one hop away (local devices)\n",
			      pihole_conf);
			fputs("local-service\n", pihole_conf);
			break;
		case LISTEN_ALL:
			fputs("# Listen on all interfaces, permit all origins\n", pihole_conf);
			fputs("except-interface=nonexisting\n", pihole_conf);
			break;
		case LISTEN_SINGLE:
			fputs("# Listen on one interface\n", pihole_conf);
			fprintf(pihole_conf, "interface=%s\n", interface);
			break;
		case LISTEN_BIND:
			fputs("# Bind to one interface\n", pihole_conf);
			fprintf(pihole_conf, "interface=%s\n", interface);
			fputs("bind-interfaces\n", pihole_conf);
			break;
		case LISTEN_NONE:
			fputs("# No interface configuration applied, make sure to cover this yourself\n", pihole_conf);
			break;
		case LISTEN_MAX:
		default:
			log_err("Unknown listening mode %d, unable to update dnsmasq configuration", conf->dns.listeningMode.v.listeningMode);
	}
	fputs("\n", pihole_conf);

	// Add upstream DNS servers for reverse lookups
	bool revServer_domain = false, revServer_homearpa = false, revServer_internal = false;
	unsigned int i = 0;
	cJSON *revServer = NULL;
	cJSON_ArrayForEach(revServer, conf->dns.revServers.v.json)
	{
		// 0-based index of this entry, captured before any continue below
		const unsigned int idx = i++;
		if(!cJSON_IsString(revServer))
		{
			char *dump = cJSON_Print(revServer);
			log_err("Skipped invalid dns.revServers[%u]: %s (not a string)",
			        idx, dump ? dump : "(null)");
			free(dump);
			continue;
		}

		// Split comma-separated string into its components
		char *copy = strdup(revServer->valuestring);
		char *saveptr = NULL;
		char *active = strtok_r(copy, ",", &saveptr);
		char *cidr = strtok_r(NULL, ",", &saveptr);
		char *target = strtok_r(NULL, ",", &saveptr);
		char *domain = strtok_r(NULL, ",", &saveptr);

		// Skip inactive reverse servers
		if(active != NULL &&
		   strcmp(active, "true") != 0 &&
		   strcmp(active, "1") != 0)
		{
			char *escaped = escape_control_chars(revServer->valuestring);
			log_debug(DEBUG_CONFIG, "Skipping inactive reverse server: %s",
			          escaped != NULL ? escaped : "(unable to display)");
			free(escaped);
			free(copy);
			continue;
		}

		if(active == NULL || cidr == NULL || target == NULL)
		{
			char *escaped = escape_control_chars(revServer->valuestring);
			log_err("Skipped invalid dns.revServers[%u]: %s (not fully defined)", idx,
			        escaped != NULL ? escaped : "(unable to display)");
			free(escaped);
			free(copy);
			continue;
		}

		fprintf(pihole_conf, "# Reverse server setting (%u%s server)\n",
		        idx+1, get_ordinal_suffix(idx+1));
		fprintf(pihole_conf, "rev-server=%s,%s\n", cidr, target);

		// If we have a reverse domain, we forward all queries to this domain to
		// the same destination
		if(domain != NULL && strlen(domain) > 0)
		{
			fprintf(pihole_conf, "server=/%s/%s\n", domain, target);

			// Check if the configured domain is the same as the main domain
			if(same_dns_domain(domain, conf->dns.domain.name.v.s))
				revServer_domain = true;

			// Flag if configured a server for queries for "home.arpa" TLD
			if(same_dns_domain(domain, "home.arpa"))
				revServer_homearpa = true;

			// Flag if configured a server for queries for "internal" TLD
			if(same_dns_domain(domain, "internal"))
				revServer_internal = true;
		}

		// Forward unqualified names to the target only when the "never forward
		// non-FQDN" option is NOT ticked
		if(!conf->dns.domainNeeded.v.b)
			fprintf(pihole_conf, "server=//%s\n", target);
		fputs("\n", pihole_conf);

		// Free copy of string
		free(copy);
	}

	// When "Never forward non-FQDNs" is ticked, we add `local=//` to signal
	// that non-FQDNs queries should never be sent to any upstream servers
	if(conf->dns.domainNeeded.v.b)
	{
		fputs("# Never forward queries for plain names, without\n",pihole_conf);
		fputs("# dots or domain parts, to upstream nameservers. If the name\n", pihole_conf);
		fputs("# is not known from /etc/hosts or DHCP, NXDOMAIN is returned\n", pihole_conf);
		fputs("local=//\n\n", pihole_conf);
	}

	// Ensure that home.arpa domains (RFC 8375) are not forwarded to
	// upstream servers by default. However, we skip adding the protection
	// when the user has explicitly configured an exception. The exceptions
	// are:
	//  - a reverse server has been configured for the "home.arpa" TLD, OR
	//  - the configured DNS domain equals "home.arpa" and that domain is
	//    explicitly marked non-local.
	const bool domain_homearpa = same_dns_domain(conf->dns.domain.name.v.s, "home.arpa");
	if(revServer_homearpa)
	{
		fputs("# A reverse server is configured for \"home.arpa\".\n", pihole_conf);
		fputs("# All queries for this domain will be forwarded to this\n", pihole_conf);
		fputs("# upstream server\n\n", pihole_conf);
	}
	else if(domain_homearpa && !conf->dns.domain.local.v.b)
	{
		fputs("# The configured DNS domain is \"home.arpa\" and is explicitly\n", pihole_conf);
		fputs("# marked non-local. Pi-hole will be forwarding queries for this\n", pihole_conf);
		fputs("# domain to upstream servers.\n\n", pihole_conf);
	}
	else
	{
		fputs("# Do not forward .home.arpa domains to upstream servers\n",pihole_conf);
		fputs("local=/home.arpa/\n\n",pihole_conf);
	}

	// Ensure that internal domains (Internet-Draft
	// draft-davies-internal-tld-05) are not forwarded to upstream servers
	// by default. However, we skip adding the protection when the user has
	// explicitly configured an exception. The exceptions are:
	//  - a reverse server has been configured for the "internal" TLD, OR
	//  - the configured DNS domain equals "internal" and that domain is
	//    explicitly marked non-local.
	const bool domain_internal = same_dns_domain(conf->dns.domain.name.v.s, "internal");
	if(revServer_internal)
	{
		fputs("# A reverse server is configured for \"internal\".\n", pihole_conf);
		fputs("# All queries for this domain will be forwarded to this\n", pihole_conf);
		fputs("# upstream server\n\n", pihole_conf);
	}
	else if(domain_internal && !conf->dns.domain.local.v.b)
	{
		fputs("# The configured DNS domain is \"internal\" and is explicitly\n", pihole_conf);
		fputs("# marked non-local. Pi-hole will be forwarding queries for this\n", pihole_conf);
		fputs("# domain to upstream servers.\n\n", pihole_conf);
	}
	else
	{
		fputs("# Do not forward .internal domains to upstream servers\n",pihole_conf);
		fputs("local=/internal/\n\n",pihole_conf);
	}

	// Add domain to DNS server. It will also be used for DHCP if the DHCP
	// server is enabled below
	if(strlen(conf->dns.domain.name.v.s) > 0)
	{
		fputs("# DNS domain for both the DNS and DHCP server\n", pihole_conf);
		if(revServer_domain || !conf->dns.domain.local.v.b)
		{
			if(revServer_domain)
			{
				fputs("# This DNS domain is also used for reverse lookups\n", pihole_conf);
				fputs("# It is forwarded to the upstream servers configured above\n", pihole_conf);
			}
			else // !conf->dns.domain.local.v.b
			{
				fputs("# This domain is explicitly configured to *not* be local. Ensure\n", pihole_conf);
				fputs("# that you have configured at least one upstream server for this\n", pihole_conf);
				fputs("# domain elsewhere to prevent it from being forwarded to the general\n", pihole_conf);
				fputs("# (probably public) upstream servers\n", pihole_conf);
			}
			fputs("# (see server=/<domain>/target above)\n", pihole_conf);
			fprintf(pihole_conf, "domain=%s\n\n", conf->dns.domain.name.v.s);
		}
		else
		{
			fputs("# This DNS domain is purely local. FTL may answer queries from\n", pihole_conf);
			fputs("# /etc/hosts or DHCP but should never forward queries on that\n", pihole_conf);
			fputs("# domain to any upstream servers\n", pihole_conf);
			fprintf(pihole_conf, "domain=%s\n", conf->dns.domain.name.v.s);
			fprintf(pihole_conf, "local=/%s/\n\n", conf->dns.domain.name.v.s);
		}
	}

	// The domain "pi.hole" is purely local, never forward it to upstream servers
	fputs("# Local domain for Pi-hole\n", pihole_conf);
	fputs("# This domain is purely local and should never be forwarded to any\n", pihole_conf);
	fputs("# upstream servers. We add a false A-record to this domain to prevent\n", pihole_conf);
	fputs("# NXDOMAIN responses for queries on this domain. The actual response\n", pihole_conf);
	fputs("# is handled by FTL at runtime\n", pihole_conf);
	fputs("local=/pi.hole/\n", pihole_conf);
	fputs("host-record=pi.hole,0.0.0.0,::\n", pihole_conf);

	if(conf->dhcp.active.v.b)
	{
		fputs("# DHCP server setting\n", pihole_conf);
		fputs("dhcp-authoritative\n", pihole_conf);
		fputs("dhcp-leasefile="DHCPLEASESFILE"\n", pihole_conf);
		char start[INET_ADDRSTRLEN] = { 0 },
		     end[INET_ADDRSTRLEN] = { 0 },
		     router[INET_ADDRSTRLEN] = { 0 };
		inet_ntop(AF_INET, &conf->dhcp.start.v.in_addr, start, INET_ADDRSTRLEN);
		inet_ntop(AF_INET, &conf->dhcp.end.v.in_addr, end, INET_ADDRSTRLEN);
		inet_ntop(AF_INET, &conf->dhcp.router.v.in_addr, router, INET_ADDRSTRLEN);
		fprintf(pihole_conf, "dhcp-range=%s,%s", start, end);
		// Net mask is optional, only add if it is not 0.0.0.0
		const struct in_addr inaddr_empty = {0};
		if(memcmp(&conf->dhcp.netmask.v.in_addr, &inaddr_empty, sizeof(inaddr_empty)) != 0)
		{
			char netmask[INET_ADDRSTRLEN] = { 0 };
			inet_ntop(AF_INET, &conf->dhcp.netmask.v.in_addr, netmask, INET_ADDRSTRLEN);
			fprintf(pihole_conf, ",%s", netmask);
		}
		// Lease time is optional, only add it if it is set
		if(strlen(conf->dhcp.leaseTime.v.s) > 0)
			fprintf(pihole_conf, ",%s", conf->dhcp.leaseTime.v.s);
		fprintf(pihole_conf, "\ndhcp-option=option:router,%s\n", router);

		if(conf->dhcp.rapidCommit.v.b)
			fputs("dhcp-rapid-commit\n", pihole_conf);

		// In a cluster, the clients have to keep resolving when this
		// node stops serving them, so they are told about more than
		// just this machine. The address 0.0.0.0 below has the special
		// meaning to take the address of the interface on which the
		// DHCP request was received.
		const bool cluster_dhcp = conf->cluster.enabled.v.b && conf->cluster.dhcp.failover.v.b;
		// DHCPv4 can only carry an IPv4 address here. An IPv6 virtual IP
		// address is advertised in the option6 block further down
		struct in_addr vip4 = { 0 };
		const bool cluster_vip4 = strlen(conf->cluster.vip.address.v.s) > 0 &&
		                          inet_pton(AF_INET, conf->cluster.vip.address.v.s, &vip4) == 1;
		if(cluster_dhcp && cluster_vip4)
		{
			fputs("# Cluster: the virtual IP address is the only address the\n", pihole_conf);
			fputs("# clients need to know, it follows whichever node answers.\n", pihole_conf);
			// Named more than once when dhcp.multiDNS asks for it, as
			// the two branches below do: some clients add a resolver
			// of their own unless several are advertised
			if(conf->dhcp.multiDNS.v.b)
				fprintf(pihole_conf, "dhcp-option=option:dns-server,%s,%s,%s\n",
				        conf->cluster.vip.address.v.s,
				        conf->cluster.vip.address.v.s,
				        conf->cluster.vip.address.v.s);
			else
				fprintf(pihole_conf, "dhcp-option=option:dns-server,%s\n",
				        conf->cluster.vip.address.v.s);
		}
		else if(cluster_dhcp)
		{
			// Without a virtual IP address, every node is advertised
			// individually so a client can fall back on its own
			char servers[512] = "0.0.0.0";
			unsigned int unnamed = 0, ipv6 = 0;
			cJSON *peers = conf->cluster.members.v.json;
			for(cJSON *item = peers != NULL ? peers->child : NULL; item != NULL; item = item->next)
			{
				char address[INET6_ADDRSTRLEN] = "";
				if(cJSON_IsString(item) &&
				   cluster_peer_address(item->valuestring, AF_INET6, address, sizeof(address)))
				{
					// Advertised through DHCPv6 below, if at all
					ipv6++;
					continue;
				}
				if(!cJSON_IsString(item) || !cluster_peer_ipv4(item->valuestring, address, sizeof(address)))
				{
					// A DHCP option carries an address, so a
					// member written as a name cannot go into
					// one. Saying so matters: the clients would
					// otherwise be handed this node alone, which
					// is the outage failing over exists to avoid
					unnamed++;
					continue;
				}

				if(strlen(servers) + strlen(address) + 2 > sizeof(servers))
					break;

				strcat(servers, ",");
				strcat(servers, address);
			}
			fputs("# Cluster: advertise every node so the clients keep\n", pihole_conf);
			fputs("# resolving when this one stops serving them.\n", pihole_conf);

			// The count includes this node's own entry, which the clients
			// do learn about through the 0.0.0.0 above - so this says what
			// cannot go into the option rather than how many resolvers are
			// lost, which would be one too many
			if(unnamed > 0)
				log_warn("cluster: %u member%s written as %s and cannot go into a DHCP option - set cluster.vip.address, or write the member list with IP addresses",
				         unnamed, unnamed == 1 ? " is" : "s are",
				         unnamed == 1 ? "a name" : "names");
			if(ipv6 > 0 && !conf->dhcp.ipv6.v.b)
				log_warn("cluster: %u member%s not an IPv4 address and cannot go into the DHCPv4 option - set cluster.vip.address, or enable dhcp.ipv6 to advertise %s through DHCPv6",
				         ipv6, ipv6 == 1 ? " is" : "s are", ipv6 == 1 ? "it" : "them");

			// dhcp.multiDNS asks for the server to be named more than
			// once, which some clients need before they stop adding
			// one of their own. A cluster list is several servers but
			// not several entries, so the repetition still applies
			if(conf->dhcp.multiDNS.v.b && strlen(servers) * 3 + 3 < sizeof(servers) * 3)
				fprintf(pihole_conf, "dhcp-option=option:dns-server,%s,%s,%s\n",
				        servers, servers, servers);
			else
				fprintf(pihole_conf, "dhcp-option=option:dns-server,%s\n", servers);
		}
		else if(conf->dhcp.multiDNS.v.b)
		{
			// The address :: has the special meaning to take the
			// global address of the interface on which the DHCP
			// request was received for IPv6, whilst [fd00::] is
			// replaced with the ULA, if it exists, and [fe80::]
			// with the link-local address.
			fputs("# Advertise the DNS server multiple times to work around\n", pihole_conf);
			fputs("# issues with some clients adding their own servers if only\n", pihole_conf);
			fputs("# one DNS server is advertised by the DHCP server.\n", pihole_conf);
			fputs("dhcp-option=option:dns-server,0.0.0.0,0.0.0.0,0.0.0.0\n", pihole_conf);
		}

		if(conf->dhcp.ipv6.v.b)
		{
			struct in6_addr vip6 = { 0 };
			const bool cluster_vip6 = strlen(conf->cluster.vip.address.v.s) > 0 &&
			                          inet_pton(AF_INET6, conf->cluster.vip.address.v.s, &vip6) == 1;

			// Every node written as an IPv6 address, as for IPv4 above. Without
			// any, the defaults below stay
			char servers[512] = "[::]";
			if(cluster_dhcp && !cluster_vip4 && !cluster_vip6)
			{
				cJSON *peers = conf->cluster.members.v.json;
				for(cJSON *item = peers != NULL ? peers->child : NULL; item != NULL; item = item->next)
				{
					char address[INET6_ADDRSTRLEN] = "";
					if(!cJSON_IsString(item) ||
					   !cluster_peer_address(item->valuestring, AF_INET6, address, sizeof(address)) ||
					   strlen(servers) + strlen(address) + 4 > sizeof(servers))
						continue;

					strcat(servers, ",[");
					strcat(servers, address);
					strcat(servers, "]");
				}
			}

			// Add dns-server option only if not already done above (dhcp.multiDNS)
			if(cluster_dhcp && cluster_vip6 && conf->dhcp.multiDNS.v.b)
				fprintf(pihole_conf, "dhcp-option=option6:dns-server,[%s],[%s],[%s]\n",
				        conf->cluster.vip.address.v.s, conf->cluster.vip.address.v.s,
				        conf->cluster.vip.address.v.s);
			else if(cluster_dhcp && cluster_vip6)
				fprintf(pihole_conf, "dhcp-option=option6:dns-server,[%s]\n",
				        conf->cluster.vip.address.v.s);
			else if(strcmp(servers, "[::]") != 0)
			{
				if(conf->dhcp.multiDNS.v.b)
					fprintf(pihole_conf, "dhcp-option=option6:dns-server,%s,%s,%s\n",
					        servers, servers, servers);
				else
					fprintf(pihole_conf, "dhcp-option=option6:dns-server,%s\n", servers);
			}
			else if(conf->dhcp.multiDNS.v.b)
				fputs("dhcp-option=option6:dns-server,[::],[::],[fd00::],[fd00::],[fe80::],[fe80::]\n", pihole_conf);
			else
				fputs("dhcp-option=option6:dns-server,[::]\n", pihole_conf);
			fputs("# Enable IPv6 DHCP variant\n", pihole_conf);
			fprintf(pihole_conf, "dhcp-range=::,constructor:%s,ra-names,ra-stateless,64\n", interface);
		}
		fputs("\n", pihole_conf);

		// Enable DHCP logging if requested
		if(conf->dhcp.logging.v.b)
		{
			fputs("# Enable DHCP logging\n", pihole_conf);
			fputs("log-dhcp\n\n", pihole_conf);
		}

		// Check if IPv4 NTP server is active and broadcast it as DHCP option
		if(conf->ntp.ipv4.active.v.b)
		{
			fputs("# Add NTP server to DHCP\n", pihole_conf);
			// The special address 0.0.0.0 is taken to mean "the
			// address of the machine running the DHCP server"
			fputs("dhcp-option=option:ntp-server,0.0.0.0\n\n", pihole_conf);
		}

		// Add option to ignore unknown clients if enabled
		if(conf->dhcp.ignoreUnknownClients.v.b)
		{
			fputs("# Ignore clients not configured below\n", pihole_conf);
			fputs("dhcp-ignore=tag:!known\n\n", pihole_conf);
		}

		// Add per-host parameters
		if(cJSON_GetArraySize(conf->dhcp.hosts.v.json) > 0)
		{
			fputs("# Per host parameters for the DHCP server\n", pihole_conf);
			cJSON *server = NULL;
			cJSON_ArrayForEach(server, conf->dhcp.hosts.v.json)
			{
				if(server != NULL && cJSON_IsString(server))
					fprintf(pihole_conf, "dhcp-host=%s\n", server->valuestring);
			}
			fputs("\n", pihole_conf);
		}
	}

	bool out_of_memory = false;
	if(cJSON_GetArraySize(conf->dns.cnameRecords.v.json) > 0)
	{
		fputs("# User-defined custom CNAMEs\n", pihole_conf);
		cJSON *server = NULL;
		cJSON_ArrayForEach(server, conf->dns.cnameRecords.v.json)
		{
			if(server == NULL || !cJSON_IsString(server))
				continue;

			// dnsmasq mis-parses whitespace in front of a comma
			char *entry = strdup(server->valuestring);
			if(entry == NULL)
			{
				// Fail the write, a config without this record must not go live
				out_of_memory = true;
				break;
			}
			normalize_cname(entry);
			fprintf(pihole_conf, "cname=%s\n", entry);
			free(entry);
		}
		fputs("\n", pihole_conf);
	}

	fputs("# RFC 6761: Caching DNS servers SHOULD recognize\n", pihole_conf);
	fputs("#     test, & invalid\n", pihole_conf);
	fputs("# names as special and SHOULD NOT attempt to look up NS records for them, or\n", pihole_conf);
	fputs("# otherwise query authoritative DNS servers in an attempt to resolve these\n", pihole_conf);
	fputs("# names.\n", pihole_conf);
	fputs("server=/test/\n", pihole_conf);
	fputs("server=/invalid/\n", pihole_conf);
	fputs("#     localhost\n", pihole_conf);
	fputs("# Instead, caching DNS servers SHOULD, for all such address queries, generate\n", pihole_conf);
	fputs("# an immediate positive response giving the IP loopback address\n", pihole_conf);
	fputs("address=/localhost/127.0.0.1\n", pihole_conf);
	fputs("address=/localhost/::1\n", pihole_conf);
	fputs("\n", pihole_conf);
	fputs("# The same RFC requests something similar for\n", pihole_conf);
	fputs("#     10.in-addr.arpa.      21.172.in-addr.arpa.  27.172.in-addr.arpa.\n", pihole_conf);
	fputs("#     16.172.in-addr.arpa.  22.172.in-addr.arpa.  28.172.in-addr.arpa.\n", pihole_conf);
	fputs("#     17.172.in-addr.arpa.  23.172.in-addr.arpa.  29.172.in-addr.arpa.\n", pihole_conf);
	fputs("#     18.172.in-addr.arpa.  24.172.in-addr.arpa.  30.172.in-addr.arpa.\n", pihole_conf);
	fputs("#     19.172.in-addr.arpa.  25.172.in-addr.arpa.  31.172.in-addr.arpa.\n", pihole_conf);
	fputs("#     20.172.in-addr.arpa.  26.172.in-addr.arpa.  168.192.in-addr.arpa.\n", pihole_conf);
	fputs("# Pi-hole implements this via the dnsmasq option \"bogus-priv\" above\n", pihole_conf);
	fputs("# (if enabled!) as this option also covers IPv6.\n", pihole_conf);
	fputs("\n", pihole_conf);
	fputs("# OpenWRT furthermore blocks bind, local, onion domains\n", pihole_conf);
	fputs("# see https://git.openwrt.org/?p=openwrt/openwrt.git;a=blob_plain;f=package/network/services/dnsmasq/files/rfc6761.conf;hb=HEAD\n", pihole_conf);
	fputs("# and https://www.iana.org/assignments/special-use-domain-names/special-use-domain-names.xhtml\n", pihole_conf);
	fputs("# We do not include the \".local\" rule ourselves, see https://github.com/pi-hole/pi-hole/pull/4282#discussion_r689112972\n", pihole_conf);
	fputs("server=/bind/\n", pihole_conf);
	fputs("server=/onion/\n", pihole_conf);
	fputs("\n", pihole_conf);

	if(directory_exists("/etc/dnsmasq.d") && conf->misc.etc_dnsmasq_d.v.b)
	{
		// Load additional user configs from /etc/dnsmasq.d if the
		// directory exists (it may not, e.g., in a container)
		// Load only files ending in .conf
		fputs("# Load additional user configs\n", pihole_conf);
		fputs("conf-dir=/etc/dnsmasq.d,*.conf\n", pihole_conf);
		fputs("\n", pihole_conf);
	}

	// Add option for which DNS records types to cache
	fputs("# Cache all DNS records\n", pihole_conf);
	fprintf(pihole_conf, "cache-rr=%s\n\n", conf->dns.cache.rrtype.v.s);
	fputs("\n", pihole_conf);

	// Add option for PCAP file recording
	if(strlen(conf->files.pcap.v.s) > 0)
	{
		if(pcap_writeable(conf->files.pcap.v.s, mode == DNSMASQ_TEST_ONLY))
		{
			fputs("# PCAP network traffic recording\n", pihole_conf);
			fprintf(pihole_conf, "dumpmask=0xFFFF\n");
			// Quoted and escaped: unquoted, '#' after a space starts a
			// comment, and '"' and '\' are special to dnsmasq's parser
			fputs("dumpfile=\"", pihole_conf);
			for(const char *p = conf->files.pcap.v.s; *p != '\0'; p++)
			{
				if(*p == '"' || *p == '\\')
					fputc('\\', pihole_conf);
				fputc(*p, pihole_conf);
			}
			fputs("\"\n", pihole_conf);
			fputs("\n", pihole_conf);
		}
		else
		{
			log_err("Cannot write to %s, disabling PCAP recording", conf->files.pcap.v.s);
		}
	}

	// Add ANY filtering
	fputs("# RFC 8482: Providing Minimal-Sized Responses to DNS Queries That Have QTYPE=ANY\n", pihole_conf);
	fputs("# Filters replies to queries for type ANY. Everything other than A, AAAA, MX and CNAME\n", pihole_conf);
	fputs("# records are removed. Since ANY queries with forged source addresses can be used in DNS amplification attacks\n", pihole_conf);
	fputs("# replies to ANY queries can be large) this defangs such attacks, whilst still supporting the\n", pihole_conf);
	fputs("# one remaining possible use of ANY queries. See RFC 8482 para 4.3 for details.\n", pihole_conf);
	fputs("filter-rr=ANY\n", pihole_conf);
	fputs("\n", pihole_conf);

	// Add additional config lines to disk (if present)
	if(conf->misc.dnsmasq_lines.v.json != NULL &&
	   cJSON_GetArraySize(conf->misc.dnsmasq_lines.v.json) > 0)
	{
		fputs("#### Additional user configuration - START ####\n", pihole_conf);
		cJSON *line = NULL;
		cJSON_ArrayForEach(line, conf->misc.dnsmasq_lines.v.json)
		{
			if(line != NULL && cJSON_IsString(line))
			{
				fputs(line->valuestring, pihole_conf);
				fputc('\n', pihole_conf);
			}
		}
		fputs("#### Additional user configuration - END ####\n\n", pihole_conf);
	}

	// Flush config file to disk and make sure all of it got there. Every
	// directive above is written without checking, and fclose() reports
	// success after a short write, so without this a disk that filled up
	// part-way through would be renamed over the live dnsmasq config as a
	// truncated file that dnsmasq would happily start from
	// The reason goes into errbuf as the callers report it as their hint
	const bool write_failed = out_of_memory || fflush(pihole_conf) != 0 ||
	                          ferror(pihole_conf) != 0 || fsync(fileno(pihole_conf)) != 0;
	if(write_failed)
	{
		snprintf(errbuf, ERRBUF_SIZE, "Cannot write "DNSMASQ_TEMP_CONF": %s",
		         strerror(out_of_memory ? ENOMEM : errno));
		log_err("%s", errbuf);
	}

	// Unlock file
	if(locked)
		unlock_file(pihole_conf, DNSMASQ_TEMP_CONF);

	// Close file
	if(fclose(pihole_conf) != 0)
	{
		if(!write_failed)
			snprintf(errbuf, ERRBUF_SIZE, "Cannot close "DNSMASQ_TEMP_CONF": %s", strerror(errno));
		log_err("Cannot close dnsmasq config file: %s", strerror(errno));
		return false;
	}

	// Leave the half-written temporary file behind rather than installing it
	if(write_failed)
	{
		if(remove(DNSMASQ_TEMP_CONF) != 0)
			log_err("Cannot remove incomplete dnsmasq config file: %s", strerror(errno));

		return false;
	}

	// Chown file if we are root
	if(geteuid() == 0)
		chown_pihole(DNSMASQ_TEMP_CONF, NULL);

	log_debug(DEBUG_CONFIG, "Testing "DNSMASQ_TEMP_CONF);
	if((mode == DNSMASQ_TEST_ONLY || mode == DNSMASQ_TEST_INSTALL) && !test_dnsmasq_config(errbuf))
	{
		log_warn("New dnsmasq configuration is not valid (%s), config remains unchanged", errbuf);

		if(debug_flags[DEBUG_ANY])
		{
			log_debug(DEBUG_ANY, "Temporary dnsmasq config file left in place for debugging purposes");
			return false;
		}

		// Remove temporary config file
		if(remove(DNSMASQ_TEMP_CONF) != 0)
		{
			log_err("Cannot remove temporary dnsmasq config file: %s", strerror(errno));
			return false;
		}

		return false;
	}

	// The caller only wanted to know whether the config is valid, so the
	// file it was tested from goes away again rather than being installed
	if(mode == DNSMASQ_TEST_ONLY)
	{
		if(remove(DNSMASQ_TEMP_CONF) != 0)
		{
			snprintf(errbuf, ERRBUF_SIZE, "Cannot remove "DNSMASQ_TEMP_CONF": %s", strerror(errno));
			log_err("%s", errbuf);
			return false;
		}

		return true;
	}

	// Check if the new config file is different from the old one
	// Skip the first 24 lines as they contain the header
	if(files_different(DNSMASQ_TEMP_CONF, DNSMASQ_PH_CONFIG, 24))
	{
		if(rename(DNSMASQ_TEMP_CONF, DNSMASQ_PH_CONFIG) != 0)
		{
			snprintf(errbuf, ERRBUF_SIZE, "Cannot install "DNSMASQ_PH_CONFIG": %s", strerror(errno));
			log_err("%s", errbuf);

			// Remove temporary config file
			if(remove(DNSMASQ_TEMP_CONF) != 0)
				log_err("Cannot remove temporary dnsmasq config file: %s", strerror(errno));

			return false;
		}

		log_debug(DEBUG_CONFIG, "Config file written to "DNSMASQ_PH_CONFIG);
	}
	else
	{
		log_debug(DEBUG_CONFIG, "dnsmasq.conf unchanged");
		// Unchanged content keeps the existing file; tighten its mode too, in case an
		// older FTL left it world-readable (the changed path creates it 0600 itself).
		if(chmod(DNSMASQ_PH_CONFIG, S_IRUSR | S_IWUSR) != 0)
			log_warn("Unable to restrict permissions on "DNSMASQ_PH_CONFIG": %s", strerror(errno));
		// Remove temporary config file
		if(remove(DNSMASQ_TEMP_CONF) != 0)
		{
			snprintf(errbuf, ERRBUF_SIZE, "Cannot remove "DNSMASQ_TEMP_CONF": %s", strerror(errno));
			log_err("%s", errbuf);
			return false;
		}
	}
	return true;
}

// dnsmasq keeps using the installed dnsmasq.conf when no new one could be
// written at start. Have the proxy listen where that file sends the queries for
// the encrypted upstreams, provided it lists the same servers as conf
void adopt_installed_upstreams(const struct config *conf)
{
	FILE *fp = fopen(DNSMASQ_PH_CONFIG, "r");
	if(fp == NULL)
		return;

	char *line = NULL;
	size_t size = 0;
	bool found = false;
	while(!found && getline(&line, &size, fp) > 0)
		found = strncmp(line, UPSTREAMS_HEADER, strlen(UPSTREAMS_HEADER)) == 0;

	struct { char ip[INET_ADDRSTRLEN]; int port; } tuples[DOTDOH_MAX_UPSTREAMS];
	int enc = 0;
	const cJSON *server = NULL;
	cJSON_ArrayForEach(server, conf->dns.upstreams.v.json)
	{
		if(!found)
			break;
		if(!cJSON_IsString(server))
			continue;

		struct upstream_uri u;
		const bool encrypted = parse_upstream_uri(server->valuestring, &u) && u.type != UST_PLAIN;
		if(encrypted && enc >= DOTDOH_MAX_UPSTREAMS)
			continue;

		found = getline(&line, &size, fp) > 0;
		if(!found)
			break;
		line[strcspn(line, "\n")] = '\0';
		if(encrypted)
		{
			found = sscanf(line, "server=%15[0-9.]#%d", tuples[enc].ip, &tuples[enc].port) == 2;
			enc++;
		}
		else
			found = strncmp(line, "server=", 7) == 0 && strcmp(line + 7, server->valuestring) == 0;
	}

	// The block ends with an empty line
	if(found && enc > 0 && getline(&line, &size, fp) > 0 && line[0] == '\n')
	{
		log_info("Keeping the addresses "DNSMASQ_PH_CONFIG" has for the encrypted upstreams");
		for(int i = 0; i < enc; i++)
			dotdoh_tuple_adopt(i, tuples[i].ip, tuples[i].port);
	}
	free(line);
	fclose(fp);
}

bool read_legacy_dhcp_static_config(struct config *conf)
{
	// Check if file exists, if not, there is nothing to do
	const char *path = DNSMASQ_STATIC_LEASES;
	if(!file_exists(path))
		return true;

	FILE *fp = fopen(path, "r");
	if(!fp)
	{
		log_err("Cannot read %s for reading, unable to import static leases: %s",
		        path, strerror(errno));
		return false;
	}

	// Clear out config.dhcp.hosts array if it exists
	if(conf->dhcp.hosts.v.json != NULL)
		cJSON_Delete(conf->dhcp.hosts.v.json);
	conf->dhcp.hosts.v.json = cJSON_CreateArray();

	// Read file line by line
	char *linebuffer = NULL;
	size_t size = 0u;
	errno = 0;
	unsigned int j = 0;
	while(getline(&linebuffer, &size, fp) != -1)
	{
		// Check if memory allocation failed
		if(linebuffer == NULL)
			break;

		// Skip comments and lines with other keys, the key has to
		// start the line
		const char *line = linebuffer + strspn(linebuffer, " \t");
		if(strncmp(line, "dhcp-host=", sizeof("dhcp-host=") - 1) != 0)
			continue;

		// Note: value is still a pointer into the linebuffer
		char *value = find_equals(linebuffer) + 1;
		// Trim whitespace at beginning and end, this function
		// modifies the string inplace
		trim_whitespace(value);

		// Add entry to config.dhcp.hosts
		cJSON *item = cJSON_CreateString(value);
		cJSON_AddItemToArray(conf->dhcp.hosts.v.json, item);

		log_debug(DEBUG_CONFIG, DNSMASQ_STATIC_LEASES": Setting %s[%u] = %s\n",
		          conf->dhcp.hosts.k, j++, item->valuestring);
	}

	// Free allocated memory
	free(linebuffer);

	// Close file
	if(fclose(fp) != 0)
	{
		log_err("Cannot close %s: %s", path, strerror(errno));
		return false;
	}

	return true;
}


bool read_legacy_cnames_config(struct config *conf)
{
	// Check if file exists, if not, there is nothing to do
	const char *path = DNSMASQ_CNAMES;
	if(!file_exists(path))
		return true;

	FILE *fp = fopen(path, "r");
	if(!fp)
	{
		log_err("Cannot read %s for reading, unable to import list of custom cnames: %s",
		        path, strerror(errno));
		return false;
	}

	// Clear out config.dns.cnameRecords array if it exists
	if(conf->dns.cnameRecords.v.json != NULL)
		cJSON_Delete(conf->dns.cnameRecords.v.json);
	conf->dns.cnameRecords.v.json = cJSON_CreateArray();

	// Read file line by line
	char *linebuffer = NULL;
	size_t size = 0u;
	errno = 0;
	unsigned int j = 0;
	while(getline(&linebuffer, &size, fp) != -1)
	{
		// Check if memory allocation failed
		if(linebuffer == NULL)
			break;

		// Skip comments and lines with other keys, the key has to
		// start the line
		const char *line = linebuffer + strspn(linebuffer, " \t");
		if(strncmp(line, "cname=", sizeof("cname=") - 1) != 0)
			continue;

		// Note: value is still a pointer into the linebuffer
		char *value = find_equals(linebuffer) + 1;
		// Trim whitespace at beginning and end, this function
		// modifies the string inplace
		trim_whitespace(value);

		// Add entry to config.dns.cnameRecords
		cJSON *item = cJSON_CreateString(value);
		cJSON_AddItemToArray(conf->dns.cnameRecords.v.json, item);

		log_debug(DEBUG_CONFIG, DNSMASQ_CNAMES": Setting %s[%u] = %s\n",
		          conf->dns.cnameRecords.k, j++, item->valuestring);
	}

	// Free allocated memory
	free(linebuffer);

	// Close file
	if(fclose(fp) != 0)
	{
		log_err("Cannot close %s: %s", path, strerror(errno));
		return false;
	}

	return true;
}

bool read_legacy_custom_hosts_config(struct config *conf)
{
	// Check if file exists, if not, there is nothing to do
	const char *path = DNSMASQ_CUSTOM_LIST_LEGACY;
	const char *target = DNSMASQ_CUSTOM_LIST_LEGACY_TARGET;
	if(!file_exists(path))
		return true;

	FILE *fp = fopen(path, "r");
	if(!fp)
	{
		log_err("Cannot read %s for reading, unable to import list of custom cnames: %s",
		        path, strerror(errno));
		return false;
	}

	// Clear out config.dns.hosts array if it exists
	if(conf->dns.hosts.v.json != NULL)
		cJSON_Delete(conf->dns.hosts.v.json);
	conf->dns.hosts.v.json = cJSON_CreateArray();

	// Read file line by line
	char *linebuffer = NULL;
	size_t size = 0u;
	errno = 0;
	while(getline(&linebuffer, &size, fp) != -1)
	{
		// Check if memory allocation failed
		if(linebuffer == NULL)
			break;

		// Import lines in the file
		// Trim whitespace at beginning and end, this function
		// modifies the string inplace
		trim_whitespace(linebuffer);

		// Skip empty lines
		if(strlen(linebuffer) == 0 ||
		   linebuffer[0] == '\n' ||
		   linebuffer[0] == '\r' ||
		   linebuffer[0] == '\0')
			continue;

		// Skip comments
		if(linebuffer[0] == '#')
			continue;

		// Add entry to config.dns.hosts
		cJSON *item = cJSON_CreateString(linebuffer);
		cJSON_AddItemToArray(conf->dns.hosts.v.json, item);
	}

	// Free allocated memory
	free(linebuffer);

	// Close file
	if(fclose(fp) != 0)
	{
		log_err("Cannot close %s: %s", path, strerror(errno));
		return false;
	}

	// Move file to backup location
	log_info("Moving %s to %s", path, target);
	if(rename(path, target) != 0)
		log_warn("Unable to move %s to %s: %s", path, target, strerror(errno));

	return true;
}

bool write_custom_list(void)
{
	// Ensure that the directory exists
	if(!directory_exists(DNSMASQ_HOSTSDIR))
	{
		log_debug(DEBUG_CONFIG, "Creating directory "DNSMASQ_HOSTSDIR);
		if(mkdir(DNSMASQ_HOSTSDIR, 0755) != 0)
		{
			log_err("Cannot create directory "DNSMASQ_HOSTSDIR": %s", strerror(errno));
			return false;
		}
	}

	// pihole-FTL --config and the running FTL may write at the same time, a
	// file per thread keeps each from installing or removing the other's
	char tmpfile[sizeof(DNSMASQ_CUSTOM_LIST_LEGACY".tmp.") + 12];
	snprintf(tmpfile, sizeof(tmpfile), DNSMASQ_CUSTOM_LIST_LEGACY".tmp.%d", (int)gettid());

	log_debug(DEBUG_CONFIG, "Opening %s for writing", tmpfile);
	const int list_fd = create_new_file(tmpfile, 0666);
	FILE *custom_list = list_fd >= 0 ? fdopen(list_fd, "w") : NULL;
	// Return early if opening failed
	if(!custom_list)
	{
		log_err("Cannot open %s for writing, unable to update custom.list: %s", tmpfile, strerror(errno));
		if(list_fd >= 0)
			close(list_fd);
		return false;
	}

	// Lock file, may block if the file is currently opened
	const bool locked = lock_file(custom_list, tmpfile);

	write_config_header(custom_list, "Custom DNS entries (HOSTS file)");
	fputc('\n', custom_list);

	const int N = cJSON_GetArraySize(config.dns.hosts.v.json);
	if(N > 0)
	{
		cJSON *entry = NULL;
		cJSON_ArrayForEach(entry, config.dns.hosts.v.json)
		{
			if(entry != NULL && cJSON_IsString(entry))
				fprintf(custom_list, "%s\n", entry->valuestring);
		}
		fputc('\n', custom_list);
	}

	if(N == 1)
		fprintf(custom_list, "\n# There is %d entry in this file\n", N);
	else if(N > 1)
		fprintf(custom_list, "\n# There are %d entries in this file\n", N);
	else if(N == 0)
		fputs("\n# There are currently no entries in this file\n", custom_list);

	// Make sure everything written above actually reached the disk, for the
	// same reason as in write_dnsmasq_config(): none of the writes is
	// checked and fclose() succeeds after a short one
	const bool write_failed = fflush(custom_list) != 0 || ferror(custom_list) != 0 ||
	                          fsync(fileno(custom_list)) != 0;
	if(write_failed)
		log_err("Cannot write custom.list: %s", strerror(errno));

	// Unlock file
	if(locked)
		unlock_file(custom_list, tmpfile);

	// Close file
	if(fclose(custom_list) != 0)
	{
		log_err("Cannot close custom.list: %s", strerror(errno));
		return false;
	}

	// Leave the half-written temporary file behind rather than installing it
	if(write_failed)
	{
		if(remove(tmpfile) != 0)
			log_err("Cannot remove incomplete custom.list: %s", strerror(errno));

		return false;
	}

	// Check if the new config file is different from the old one
	// Skip the first 24 lines as they contain the header
	if(files_different(tmpfile, DNSMASQ_CUSTOM_LIST, 24))
	{
		if(rename(tmpfile, DNSMASQ_CUSTOM_LIST) != 0)
		{
			log_err("Cannot install custom.list: %s", strerror(errno));
			return false;
		}
		log_debug(DEBUG_CONFIG, "HOSTS file written to "DNSMASQ_CUSTOM_LIST);
		set_event(RESOLVE_LOCAL_HOSTNAMES);
	}
	else
	{
		log_debug(DEBUG_CONFIG, "custom.list unchanged");
		// Remove temporary config file
		if(remove(tmpfile) != 0)
		{
			log_err("Cannot remove temporary custom.list: %s", strerror(errno));
			return false;
		}
	}

	return true;
}
