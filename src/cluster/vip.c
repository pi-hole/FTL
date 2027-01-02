/* Pi-hole: A black hole for Internet advertisements
*  (c) 2026 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  Cluster virtual IP address
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */

#include "FTL.h"
#include "log.h"
#include "config/config.h"
#include "cluster/vip.h"
// cluster_state_save()
#include "cluster/sync.h"
// get_gateway_name()
#include "tools/netlink.h"
// check_capability()
#include "capabilities.h"
// lock_shm()
#include "shmem.h"
// CLUSTER_STRLEN
#include "cluster/cluster.h"
#include "signals.h"

#include <ifaddrs.h>
#include <poll.h>
#include <net/if.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/neighbour.h>
#include <sys/ioctl.h>

// The interface the virtual IP address is added to: the configured one, or the
// interface holding the route to the default gateway
static bool vip_interface(char iface[IF_NAMESIZE])
{
	char configured[CLUSTER_STRLEN] = "";
	lock_shm();
	strncpy(configured, config.cluster.vip.interface.v.s, sizeof(configured) - 1);
	unlock_shm();
	configured[sizeof(configured) - 1] = '\0';

	if(strlen(configured) > 0)
	{
		strncpy(iface, configured, IF_NAMESIZE - 1);
		iface[IF_NAMESIZE - 1] = '\0';
		return true;
	}

	char gateway[MAXIFACESTRLEN] = { 0 };
	get_gateway_name(gateway);
	if(strlen(gateway) == 0)
	{
		log_debug(DEBUG_CLUSTER, "cluster: no interface for the virtual IP, set cluster.vip.interface");
		return false;
	}

	strncpy(iface, gateway, IF_NAMESIZE - 1);
	iface[IF_NAMESIZE - 1] = '\0';

	return true;
}

static bool parse_address(const char *address, int *family, void *buf)
{
	if(inet_pton(AF_INET, address, buf) == 1)
	{
		*family = AF_INET;
		return true;
	}

	if(inet_pton(AF_INET6, address, buf) == 1)
	{
		*family = AF_INET6;
		return true;
	}

	return false;
}

// Which interface the address is on, when it is on one at all. An address left
// behind by an earlier FTL is not necessarily on the interface this node would
// choose for it, and giving it back needs the one it is really on
// How many bits of the netmask are set, so a host address can be told from one
// that is part of a subnet
static unsigned int prefix_bits(const struct sockaddr *mask, const int family)
{
	if(mask == NULL)
		return 0;

	const unsigned char *bytes = NULL;
	size_t len = 0;
	if(family == AF_INET)
	{
		bytes = (const unsigned char *)&((const struct sockaddr_in *)(const void *)mask)->sin_addr;
		len = sizeof(struct in_addr);
	}
	else
	{
		bytes = (const unsigned char *)&((const struct sockaddr_in6 *)(const void *)mask)->sin6_addr;
		len = sizeof(struct in6_addr);
	}

	unsigned int bits = 0;
	for(size_t i = 0; i < len; i++)
		for(unsigned int b = 0; b < 8; b++)
			if(bytes[i] & (1u << (7 - b)))
				bits++;

	return bits;
}

static bool vip_present_on(const char *address, char iface[IF_NAMESIZE], unsigned int *bits)
{
	int family = 0;
	unsigned char want[sizeof(struct in6_addr)] = { 0 };
	if(!parse_address(address, &family, want))
		return false;

	struct ifaddrs *ifap = NULL;
	if(getifaddrs(&ifap) != 0)
	{
		log_debug(DEBUG_CLUSTER, "cluster: getifaddrs() failed: %s", strerror(errno));
		return false;
	}

	bool found = false;
	for(struct ifaddrs *ifa = ifap; ifa != NULL && !found; ifa = ifa->ifa_next)
	{
		if(ifa->ifa_addr == NULL || ifa->ifa_addr->sa_family != family)
			continue;

		if(family == AF_INET)
		{
			const struct sockaddr_in *sa = (const struct sockaddr_in *)(const void *)ifa->ifa_addr;
			found = memcmp(&sa->sin_addr, want, sizeof(struct in_addr)) == 0;
		}
		else
		{
			const struct sockaddr_in6 *sa = (const struct sockaddr_in6 *)(const void *)ifa->ifa_addr;
			found = memcmp(&sa->sin6_addr, want, sizeof(struct in6_addr)) == 0;
		}

		if(found && iface != NULL && ifa->ifa_name != NULL)
		{
			strncpy(iface, ifa->ifa_name, IF_NAMESIZE - 1);
			iface[IF_NAMESIZE - 1] = '\0';
		}

		if(found && bits != NULL)
			*bits = prefix_bits(ifa->ifa_netmask, family);
	}

	freeifaddrs(ifap);

	return found;
}

bool vip_present(const char *address)
{
	return vip_present_on(address, NULL, NULL);
}

// Add or remove the address through netlink. This is what "ip addr add" does,
// and it needs the same privilege - CAP_NET_ADMIN, which FTL holds for DHCP
static bool netlink_address(const bool add, const char *address, const char *iface)
{
	int family = 0;
	unsigned char addr[sizeof(struct in6_addr)] = { 0 };
	if(!parse_address(address, &family, addr))
	{
		log_debug(DEBUG_CLUSTER, "cluster: \"%s\" is not a valid IP address", address);
		return false;
	}

	const unsigned int ifindex = if_nametoindex(iface);
	if(ifindex == 0)
	{
		log_debug(DEBUG_CLUSTER, "cluster: interface \"%s\" does not exist: %s", iface, strerror(errno));
		return false;
	}

	const int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
	if(fd < 0)
	{
		log_debug(DEBUG_CLUSTER, "cluster: cannot open netlink socket: %s", strerror(errno));
		return false;
	}

	// This runs while FTL is shutting down as well, where waiting forever for
	// an answer would keep the daemon from exiting
	const struct timeval timeout = { .tv_sec = 2, .tv_usec = 0 };
	if(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0)
		log_warn("cluster: cannot set netlink timeout: %s", strerror(errno));

	const size_t addrlen = family == AF_INET ? sizeof(struct in_addr) : sizeof(struct in6_addr);
	struct {
		struct nlmsghdr nlh;
		struct ifaddrmsg ifa;
		char attrbuf[64];
	} req = { 0 };

	req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifaddrmsg));
	req.nlh.nlmsg_type = add ? RTM_NEWADDR : RTM_DELADDR;
	req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
	if(add)
		req.nlh.nlmsg_flags |= NLM_F_CREATE | NLM_F_REPLACE;
	req.nlh.nlmsg_seq = 1;
	req.ifa.ifa_family = (unsigned char)family;
	// A host route (/32 or /128) keeps the kernel from touching the subnet
	// route the interface's own address already provides
	req.ifa.ifa_prefixlen = family == AF_INET ? 32 : 128;
	req.ifa.ifa_scope = RT_SCOPE_UNIVERSE;
	req.ifa.ifa_index = ifindex;
	// An IPv6 address is tentative until duplicate address detection has run,
	// and the kernel answers our request before that. A floating address is
	// by definition one another node held a moment ago, so DAD would often
	// fail - leaving a permanently unusable address that still shows up as
	// present. It is ours to place, so it is placed without asking
	if(family == AF_INET6)
		req.ifa.ifa_flags = IFA_F_NODAD;

	// A delete carries the address alone: the kernel then matches on it
	// whatever prefix length it was added with, so an address somebody else
	// placed as part of a subnet still goes away. On an add both attributes
	// are wanted, identical as they are on a non-peer-to-peer link
	struct rtattr *rta = (struct rtattr *)(void *)((char *)&req + NLMSG_ALIGN(req.nlh.nlmsg_len));
	rta->rta_type = IFA_LOCAL;
	rta->rta_len = (unsigned short)RTA_LENGTH(addrlen);
	memcpy(RTA_DATA(rta), addr, addrlen);
	req.nlh.nlmsg_len = NLMSG_ALIGN(req.nlh.nlmsg_len) + RTA_ALIGN(rta->rta_len);

	// Both on an add, and on a delete as well: with IFA_ADDRESS present the
	// v4 path compares the prefix, so a delete can only remove an address
	// that was added exactly as this one was, and never a /24 the machine
	// answers on
	rta = (struct rtattr *)(void *)((char *)&req + NLMSG_ALIGN(req.nlh.nlmsg_len));
	rta->rta_type = IFA_ADDRESS;
	rta->rta_len = (unsigned short)RTA_LENGTH(addrlen);
	memcpy(RTA_DATA(rta), addr, addrlen);
	req.nlh.nlmsg_len = NLMSG_ALIGN(req.nlh.nlmsg_len) + RTA_ALIGN(rta->rta_len);

	struct sockaddr_nl sa = { 0 };
	sa.nl_family = AF_NETLINK;

	if(sendto(fd, &req, req.nlh.nlmsg_len, 0, (struct sockaddr *)&sa, sizeof(sa)) < 0)
	{
		// Said out loud rather than at debug level: "cannot claim" on its
		// own leaves an administrator with a virtual IP that is simply
		// not there and no reason for it. The two that actually happen -
		// no CAP_NET_ADMIN, and an interface name that does not exist -
		// are both fixed in a second once they are named
		log_warn("cluster: cannot %s the virtual IP: %s",
		         add ? "add" : "remove", strerror(errno));
		close(fd);
		return false;
	}

	// Read the acknowledgment: without it we would not notice being denied
	char buf[4096] __attribute__((aligned(NLMSG_ALIGNTO))) = { 0 };
	const ssize_t received = recv(fd, buf, sizeof(buf), 0);
	close(fd);

	if(received < 0)
	{
		log_debug(DEBUG_CLUSTER, "cluster: no answer from netlink: %s", strerror(errno));
		return false;
	}

	int len = (int)received;
	for(struct nlmsghdr *nlh = (struct nlmsghdr *)(void *)buf; NLMSG_OK(nlh, (unsigned int)len);
	    nlh = NLMSG_NEXT(nlh, len))
	{
		if(nlh->nlmsg_type != NLMSG_ERROR)
			continue;

		const struct nlmsgerr *err = (const struct nlmsgerr *)(const void *)NLMSG_DATA(nlh);
		// error == 0 is the plain acknowledgment
		if(err->error == 0)
			return true;

		// Removing an address we do not hold, or adding one we already
		// hold, is the state we wanted either way
		if((add && err->error == -EEXIST) || (!add && err->error == -EADDRNOTAVAIL))
			return true;

		log_warn("cluster: cannot %s %s on %s: %s",
		         add ? "add" : "remove", address, iface, strerror(-err->error));
		return false;
	}

	return true;
}

// The MAC of an interface, which both announcements need
static bool interface_mac(const int fd, const char *iface, unsigned char mac[ETH_ALEN])
{
	struct ifreq ifr = { 0 };
	strncpy(ifr.ifr_name, iface, IFNAMSIZ - 1);
	if(ioctl(fd, SIOCGIFHWADDR, &ifr) < 0)
	{
		log_warn("cluster: cannot read MAC of %s: %s", iface, strerror(errno));
		return false;
	}

	memcpy(mac, ifr.ifr_hwaddr.sa_data, ETH_ALEN);

	return true;
}

// The ones-complement sum ICMPv6 is checked with, taken over the pseudo-header
// and the message together
static uint16_t __attribute__((pure)) icmp6_checksum(const struct in6_addr *src,
                                                     const struct in6_addr *dst,
                                                     const unsigned char *msg, const size_t len)
{
	uint32_t sum = 0;

	const uint16_t *words = (const uint16_t *)(const void *)src;
	for(size_t i = 0; i < sizeof(*src) / 2; i++)
		sum += words[i];
	words = (const uint16_t *)(const void *)dst;
	for(size_t i = 0; i < sizeof(*dst) / 2; i++)
		sum += words[i];

	sum += htons((uint16_t)len);   // upper-layer length, the high half is zero
	sum += htons(IPPROTO_ICMPV6);  // next header, the rest of the field is zero

	for(size_t i = 0; i + 1 < len; i += 2)
		sum += (uint16_t)(msg[i] | (msg[i + 1] << 8));
	if(len % 2 != 0)
		sum += msg[len - 1];

	while(sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);

	return (uint16_t)~sum;
}

// The IPv6 counterpart of a gratuitous ARP: an unsolicited neighbor
// advertisement for the address, sent to every node on the link. Without it the
// switches and the neighbors keep sending the address to the node that held it
// before, for as long as their caches say so
static void unsolicited_na(const char *address, const char *iface, const unsigned int count)
{
	struct in6_addr addr = { 0 };
	if(inet_pton(AF_INET6, address, &addr) != 1)
		return;

	const int fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(ETH_P_IPV6));
	if(fd < 0)
	{
		log_warn("cluster: cannot open raw socket for neighbor advertisement: %s",
		         strerror(errno));
		return;
	}

	unsigned char mac[ETH_ALEN] = { 0 };
	if(!interface_mac(fd, iface, mac))
	{
		close(fd);
		return;
	}

	// All nodes on this link, and the Ethernet address that stands for it
	struct in6_addr all_nodes = { 0 };
	all_nodes.s6_addr[0] = 0xff;
	all_nodes.s6_addr[1] = 0x02;
	all_nodes.s6_addr[15] = 0x01;

	// The advertisement itself: type 136, the Override flag, the address
	// being announced, and the MAC to send it to from now on
	unsigned char icmp[32] = { 0 };
	icmp[0] = 136;                                  // neighbor advertisement
	icmp[4] = 0x20;                                 // Override, not Solicited
	memcpy(icmp + 8, &addr, sizeof(addr));          // target address
	icmp[24] = 0x02;                                // target link-layer address
	icmp[25] = 0x01;                                // ...one 8-byte unit long
	memcpy(icmp + 26, mac, ETH_ALEN);

	const uint16_t sum = icmp6_checksum(&addr, &all_nodes, icmp, sizeof(icmp));
	memcpy(icmp + 2, &sum, sizeof(sum));

	unsigned char frame[14 + 40 + sizeof(icmp)] = { 0 };
	// 33:33 followed by the last four bytes of the multicast address
	frame[0] = 0x33; frame[1] = 0x33;
	memcpy(frame + 2, &all_nodes.s6_addr[12], 4);
	memcpy(frame + ETH_ALEN, mac, ETH_ALEN);
	frame[12] = 0x86; frame[13] = 0xdd;             // ETH_P_IPV6

	frame[14] = 0x60;                               // version 6
	frame[18] = 0x00; frame[19] = sizeof(icmp);     // payload length
	frame[20] = IPPROTO_ICMPV6;
	frame[21] = 255;                                // hop limit, as ND requires
	memcpy(frame + 22, &addr, sizeof(addr));        // source: the address itself
	memcpy(frame + 38, &all_nodes, sizeof(all_nodes));
	memcpy(frame + 54, icmp, sizeof(icmp));

	struct sockaddr_ll sll = { 0 };
	sll.sll_family = AF_PACKET;
	sll.sll_protocol = htons(ETH_P_IPV6);
	sll.sll_ifindex = (int)if_nametoindex(iface);
	sll.sll_halen = ETH_ALEN;
	memcpy(sll.sll_addr, frame, ETH_ALEN);

	for(unsigned int i = 0; i < count; i++)
		if(sendto(fd, frame, sizeof(frame), 0, (struct sockaddr *)&sll, sizeof(sll)) < 0)
		{
			log_warn("cluster: cannot send neighbor advertisement for %s: %s",
			         address, strerror(errno));
			break;
		}

	close(fd);
}

// Tell the network that the address moved here. Without this, switches keep
// forwarding to the port of the previous holder and clients keep using the
// stale ARP entry until it expires - which is a minute of broken DNS for them
static void gratuitous_arp(const char *address, const char *iface, const unsigned int count)
{
	struct in_addr addr = { 0 };
	if(inet_pton(AF_INET, address, &addr) != 1)
	{
		unsolicited_na(address, iface, count);
		return;
	}

	const int fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(ETH_P_ARP));
	if(fd < 0)
	{
		log_warn("cluster: cannot open raw socket for ARP: %s", strerror(errno));
		return;
	}

	unsigned char mac[ETH_ALEN] = { 0 };
	if(!interface_mac(fd, iface, mac))
	{
		close(fd);
		return;
	}

	// Ethernet header followed by an ARP request in which sender and target
	// are both the virtual IP address - the classic gratuitous ARP
	unsigned char frame[42] = { 0 };
	memset(frame, 0xff, ETH_ALEN);                  // destination: broadcast
	memcpy(frame + ETH_ALEN, mac, ETH_ALEN);        // source
	frame[12] = 0x08; frame[13] = 0x06;             // ETH_P_ARP
	frame[14] = 0x00; frame[15] = 0x01;             // hardware type: Ethernet
	frame[16] = 0x08; frame[17] = 0x00;             // protocol type: IPv4
	frame[18] = ETH_ALEN;
	frame[19] = sizeof(struct in_addr);
	frame[20] = 0x00; frame[21] = 0x01;             // opcode: request
	memcpy(frame + 22, mac, ETH_ALEN);              // sender MAC
	memcpy(frame + 28, &addr, sizeof(addr));        // sender IP
	memset(frame + 32, 0x00, ETH_ALEN);             // target MAC
	memcpy(frame + 38, &addr, sizeof(addr));        // target IP

	struct sockaddr_ll sll = { 0 };
	sll.sll_family = AF_PACKET;
	sll.sll_protocol = htons(ETH_P_ARP);
	sll.sll_ifindex = (int)if_nametoindex(iface);
	sll.sll_halen = ETH_ALEN;
	memset(sll.sll_addr, 0xff, ETH_ALEN);

	for(unsigned int i = 0; i < count; i++)
		if(sendto(fd, frame, sizeof(frame), 0, (struct sockaddr *)&sll, sizeof(sll)) < 0)
		{
			log_warn("cluster: cannot send ARP for %s: %s", address, strerror(errno));
			break;
		}

	close(fd);
}

// Ask the link whether anybody holds the address, the way RFC 5227 and RFC 4862
// do before an address is used: from no address at all, so no cache learns ours.
// Returns how many MACs answered, up to max, or -1 when it could not ask
static int probe_address(const int family, const unsigned char *addr, const char *iface,
                         unsigned char macs[][ETH_ALEN], const unsigned int max)
{
	const uint16_t proto = family == AF_INET ? ETH_P_ARP : ETH_P_IPV6;
	const int fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(proto));
	if(fd < 0)
		return -1;

	struct sockaddr_ll sll = { 0 };
	sll.sll_family = AF_PACKET;
	sll.sll_protocol = htons(proto);
	sll.sll_ifindex = (int)if_nametoindex(iface);
	unsigned char mac[ETH_ALEN] = { 0 };
	if(sll.sll_ifindex == 0 || bind(fd, (struct sockaddr *)&sll, sizeof(sll)) != 0 ||
	   !interface_mac(fd, iface, mac))
	{
		close(fd);
		return -1;
	}

	unsigned char frame[14 + 40 + 24] = { 0 };
	size_t len = 0;
	sll.sll_halen = ETH_ALEN;
	memcpy(frame + ETH_ALEN, mac, ETH_ALEN);
	if(family == AF_INET)
	{
		// An ARP request for the address, the sender address left zero
		memset(frame, 0xff, ETH_ALEN);
		frame[12] = 0x08; frame[13] = 0x06;             // ETH_P_ARP
		frame[15] = 0x01;                               // hardware type: Ethernet
		frame[16] = 0x08;                               // protocol type: IPv4
		frame[18] = ETH_ALEN;
		frame[19] = sizeof(struct in_addr);
		frame[21] = 0x01;                               // opcode: request
		memcpy(frame + 22, mac, ETH_ALEN);              // sender MAC
		memcpy(frame + 38, addr, sizeof(struct in_addr)); // target IP
		len = 42;
	}
	else
	{
		// A neighbor solicitation from :: to the solicited-node address
		struct in6_addr src = { 0 }, dst = { 0 };
		dst.s6_addr[0] = 0xff; dst.s6_addr[1] = 0x02;
		dst.s6_addr[11] = 0x01; dst.s6_addr[12] = 0xff;
		memcpy(&dst.s6_addr[13], addr + 13, 3);

		unsigned char icmp[24] = { 0 };
		icmp[0] = 135;                                  // neighbor solicitation
		memcpy(icmp + 8, addr, sizeof(struct in6_addr)); // target address
		const uint16_t sum = icmp6_checksum(&src, &dst, icmp, sizeof(icmp));
		memcpy(icmp + 2, &sum, sizeof(sum));

		frame[0] = 0x33; frame[1] = 0x33;
		memcpy(frame + 2, &dst.s6_addr[12], 4);
		frame[12] = 0x86; frame[13] = 0xdd;             // ETH_P_IPV6
		frame[14] = 0x60;                               // version 6
		frame[19] = sizeof(icmp);                       // payload length
		frame[20] = IPPROTO_ICMPV6;
		frame[21] = 255;                                // hop limit, as ND requires
		memcpy(frame + 38, &dst, sizeof(dst));          // destination, the source stays ::
		memcpy(frame + 54, icmp, sizeof(icmp));
		len = sizeof(frame);
	}
	memcpy(sll.sll_addr, frame, ETH_ALEN);

	// Twice, as neither is acknowledged, and briefly: a host on the link
	// answers within milliseconds
	int found = 0;
	for(unsigned int attempt = 0; attempt < 2; attempt++)
	{
		if(sendto(fd, frame, len, 0, (struct sockaddr *)&sll, sizeof(sll)) < 0)
			break;

		const double until = double_time() + 0.25;
		for(int left = 250; left > 0; left = (int)((until - double_time()) * 1000.0))
		{
			struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
			if(poll(&pfd, 1, left) <= 0)
				break;

			unsigned char in[128] = { 0 };
			struct sockaddr_ll from = { 0 };
			socklen_t fromlen = sizeof(from);
			const ssize_t got = recvfrom(fd, in, sizeof(in), 0, (struct sockaddr *)&from, &fromlen);
			if(got < 0 || from.sll_pkttype == PACKET_OUTGOING)
				continue;

			// Whoever speaks for the address: an ARP packet sent from it,
			// or a neighbor advertisement for it
			const unsigned char *who = NULL;
			if(family == AF_INET && got >= 42 && in[12] == 0x08 && in[13] == 0x06 &&
			   memcmp(in + 28, addr, sizeof(struct in_addr)) == 0)
				who = in + 22;
			else if(family == AF_INET6 && got >= 78 && in[12] == 0x86 && in[13] == 0xdd &&
			        in[20] == IPPROTO_ICMPV6 && in[54] == 136 &&
			        memcmp(in + 62, addr, sizeof(struct in6_addr)) == 0)
				who = in + ETH_ALEN;
			if(who == NULL)
				continue;

			bool known = false;
			for(int i = 0; i < found; i++)
				known |= memcmp(macs[i], who, ETH_ALEN) == 0;
			if(!known && (unsigned int)found < max)
				memcpy(macs[found++], who, ETH_ALEN);
		}
	}

	close(fd);

	return found;
}

// Serializes claim, release, and announcement across the cluster thread and
// shutdown. Lock order: vip_op_lock before vip_state_lock (leaf lock, never
// held across netlink, SHM, or state-file writes). Cancellation stays disabled
// while vip_op_lock is held so cleanup() cannot deadlock behind a cancelled
// cluster thread.
static pthread_mutex_t vip_op_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t vip_state_lock = PTHREAD_MUTEX_INITIALIZER;

// Set once this process put the address there. An address FTL did not place is
// an address FTL does not remove, as the v4 delete matches on the address alone
// What this process put there, remembered as it was placed. Reading the address
// and the interface out of the configuration at release time would have a node
// that had cluster.vip.address changed under it delete the new address off the
// new interface - neither of which it ever added
static bool claimed = false;
static char claimed_address[CLUSTER_STRLEN] = "";
static char claimed_iface[IF_NAMESIZE] = "";

// The address this machine last recorded having placed. Written to the state
// file so that an FTL which was killed - and left the address behind - can tell
// its own address from one the administrator configured, which no netmask can:
// a machine's own IPv6 address is a /128 as often as not, and taking that away
// takes the machine with it
static char placed_address[CLUSTER_STRLEN] = "";

static void restore_cancelstate(const int state)
{
	if(!killed)
		pthread_setcancelstate(state, NULL);
}

void vip_note_placed(const char *address, const char *iface)
{
	(void)iface;
	pthread_mutex_lock(&vip_state_lock);
	strncpy(placed_address, address != NULL ? address : "", sizeof(placed_address) - 1);
	placed_address[sizeof(placed_address) - 1] = '\0';
	pthread_mutex_unlock(&vip_state_lock);
}

bool vip_placed_address(char *buf, const size_t size)
{
	pthread_mutex_lock(&vip_state_lock);
	const bool have = strlen(placed_address) > 0;
	if(have)
	{
		strncpy(buf, placed_address, size - 1);
		buf[size - 1] = '\0';
	}
	pthread_mutex_unlock(&vip_state_lock);

	return have;
}

bool vip_was_placed(const char *address)
{
	if(address == NULL)
		return false;

	pthread_mutex_lock(&vip_state_lock);
	const bool match = strlen(placed_address) > 0 && strcmp(placed_address, address) == 0;
	pthread_mutex_unlock(&vip_state_lock);

	return match;
}

bool vip_claimed(void)
{
	pthread_mutex_lock(&vip_state_lock);
	const bool held = claimed;
	pthread_mutex_unlock(&vip_state_lock);

	return held;
}

bool vip_claimed_address(char *buf, const size_t size)
{
	pthread_mutex_lock(&vip_state_lock);
	const bool held = claimed;
	if(held)
	{
		strncpy(buf, claimed_address, size - 1);
		buf[size - 1] = '\0';
	}
	pthread_mutex_unlock(&vip_state_lock);

	return held;
}



// What the neighbor cache holds for an address
struct neighbor {
	int family;
	unsigned char addr[sizeof(struct in6_addr)];
	unsigned char mac[ETH_ALEN];
	bool known;     // with a link-layer address
	bool confirmed; // ...that answered recently, not one merely remembered
};

static void neighbor_lookup(struct neighbor *want, const unsigned int n)
{
	const int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
	if(fd < 0)
		return;

	const struct timeval timeout = { .tv_sec = 2, .tv_usec = 0 };
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

	struct {
		struct nlmsghdr nlh;
		struct ndmsg ndm;
	} req = { 0 };
	req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(struct ndmsg));
	req.nlh.nlmsg_type = RTM_GETNEIGH;
	req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	req.nlh.nlmsg_seq = 1;
	req.ndm.ndm_family = AF_UNSPEC;

	struct sockaddr_nl sa = { 0 };
	sa.nl_family = AF_NETLINK;
	if(sendto(fd, &req, req.nlh.nlmsg_len, 0, (struct sockaddr *)&sa, sizeof(sa)) < 0)
	{
		close(fd);
		return;
	}

	char buf[16384] __attribute__((aligned(NLMSG_ALIGNTO)));
	for(bool done = false; !done;)
	{
		const ssize_t received = recv(fd, buf, sizeof(buf), 0);
		if(received <= 0)
			break;

		int len = (int)received;
		for(struct nlmsghdr *nlh = (struct nlmsghdr *)(void *)buf; NLMSG_OK(nlh, (unsigned int)len);
		    nlh = NLMSG_NEXT(nlh, len))
		{
			if(nlh->nlmsg_type == NLMSG_DONE || nlh->nlmsg_type == NLMSG_ERROR)
			{
				done = true;
				break;
			}
			if(nlh->nlmsg_type != RTM_NEWNEIGH)
				continue;

			const struct ndmsg *ndm = (const struct ndmsg *)NLMSG_DATA(nlh);
			const void *dst = NULL, *lladdr = NULL;
			size_t dstlen = 0, lllen = 0;
			int alen = (int)NLMSG_PAYLOAD(nlh, sizeof(struct ndmsg));
			for(struct rtattr *rta = (struct rtattr *)(void *)((char *)(void *)ndm + NLMSG_ALIGN(sizeof(struct ndmsg)));
			    RTA_OK(rta, alen); rta = RTA_NEXT(rta, alen))
			{
				if(rta->rta_type == NDA_DST)
				{
					dst = RTA_DATA(rta);
					dstlen = RTA_PAYLOAD(rta);
				}
				else if(rta->rta_type == NDA_LLADDR)
				{
					lladdr = RTA_DATA(rta);
					lllen = RTA_PAYLOAD(rta);
				}
			}
			if(dst == NULL || lladdr == NULL || lllen != ETH_ALEN)
				continue;

			for(unsigned int i = 0; i < n; i++)
			{
				const size_t size = want[i].family == AF_INET ? sizeof(struct in_addr) : sizeof(struct in6_addr);
				if(ndm->ndm_family != want[i].family || dstlen != size ||
				   memcmp(dst, want[i].addr, size) != 0)
					continue;

				memcpy(want[i].mac, lladdr, ETH_ALEN);
				want[i].known = true;
				want[i].confirmed = (ndm->ndm_state & (NUD_REACHABLE | NUD_PERMANENT)) != 0;
			}
		}
	}

	close(fd);
}

// Is this the MAC of one of this machine's interfaces?
static bool own_mac(const unsigned char mac[ETH_ALEN])
{
	struct ifaddrs *ifap = NULL;
	if(getifaddrs(&ifap) != 0)
		return false;

	bool found = false;
	for(struct ifaddrs *ifa = ifap; ifa != NULL && !found; ifa = ifa->ifa_next)
	{
		if(ifa->ifa_addr == NULL || ifa->ifa_addr->sa_family != AF_PACKET)
			continue;

		const struct sockaddr_ll *sll = (const struct sockaddr_ll *)(void *)ifa->ifa_addr;
		found = sll->sll_halen == ETH_ALEN && memcmp(sll->sll_addr, mac, ETH_ALEN) == 0;
	}

	freeifaddrs(ifap);

	return found;
}

// Is this the MAC a member answers under? want[0] is the address asked about
static bool member_mac(const struct neighbor *want, const unsigned int n, const unsigned char mac[ETH_ALEN])
{
	for(unsigned int i = 1; i < n; i++)
		if(want[i].known && memcmp(want[i].mac, mac, ETH_ALEN) == 0)
			return true;

	return false;
}

// Does another machine answer for this address? A member's own address is
// never the virtual one, and a machine that is not a member answering for it
// is somebody else's host. A member's MAC is what the address was last cached
// under after a takeover, so that one is fine
static bool vip_owned_elsewhere(const char *address, const char *iface)
{
	static char warned[CLUSTER_STRLEN] = "";

	struct neighbor want[1 + 2 * CLUSTER_MAX_PEERS] = { 0 };
	if(!parse_address(address, &want[0].family, want[0].addr))
		return false;

	char members[2 * CLUSTER_MAX_PEERS][CLUSTER_ADDRLEN] = { { 0 } };
	const unsigned int num = cluster_member_addresses(members, ArraySize(members));
	unsigned int n = 1;
	for(unsigned int i = 0; i < num; i++)
	{
		if(!parse_address(members[i], &want[n].family, want[n].addr))
			continue;

		if(want[n].family == want[0].family &&
		   memcmp(want[n].addr, want[0].addr, sizeof(want[0].addr)) == 0)
		{
			if(strcmp(warned, address) != 0)
				log_err("cluster: the virtual IP %s is the address of member %s, not claiming it",
				        address, members[i]);
			strncpy(warned, address, sizeof(warned) - 1);
			return true;
		}
		n++;
	}

	// Asked on the link first. A cached entry is only a host that answered
	// once, and the kernel does not check a stale one again in time
	unsigned char answered[4][ETH_ALEN] = { { 0 } };
	const int num_answered = probe_address(want[0].family, want[0].addr, iface,
	                                       answered, ArraySize(answered));

	neighbor_lookup(want, n);

	// Neither this node nor a member, answering the probe or in the cache:
	// confirmed recently, or at all where no probe could be sent
	const unsigned char *other = NULL;
	for(int i = 0; i < num_answered && other == NULL; i++)
		if(!own_mac(answered[i]) && !member_mac(want, n, answered[i]))
			other = answered[i];
	if(other == NULL && (num_answered < 0 ? want[0].known : want[0].confirmed) &&
	   !own_mac(want[0].mac) && !member_mac(want, n, want[0].mac))
		other = want[0].mac;

	if(other == NULL)
	{
		warned[0] = '\0';
		return false;
	}

	if(strcmp(warned, address) != 0)
		log_err("cluster: the virtual IP %s is in use by %02x:%02x:%02x:%02x:%02x:%02x, which is not a cluster member - not claiming it",
		        address, other[0], other[1], other[2], other[3], other[4], other[5]);
	strncpy(warned, address, sizeof(warned) - 1);

	return true;
}

static bool vip_release_locked(const char *address);

// Said once: a machine whose own address is the virtual one is a decision
// somebody made, not a fault to repeat every round
static bool warned_borrowed = false;

bool vip_claim(const char *address)
{
	int cancelstate = PTHREAD_CANCEL_ENABLE;
	pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &cancelstate);
	pthread_mutex_lock(&vip_op_lock);

	bool result = false;
	if(killed)
		goto out;

	// An address somebody changed cluster.vip.address away from is still on
	// this interface, and the clients still have it in their ARP caches.
	// Given back before the new one is taken, or this node answers for two
	char held_addr[CLUSTER_STRLEN] = "";
	if(vip_claimed_address(held_addr, sizeof(held_addr)) && strcmp(held_addr, address) != 0)
	{
		log_info("cluster: the virtual IP address changed, giving %s back",
		         held_addr);
		vip_release_locked(held_addr);
	}

	// ...and the same where cluster.vip.interface names another interface
	// than the one this node placed it on
	char configured[CLUSTER_STRLEN] = "", on[IF_NAMESIZE] = "";
	lock_shm();
	strncpy(configured, config.cluster.vip.interface.v.s, sizeof(configured) - 1);
	unlock_shm();
	if(strlen(configured) > 0 && vip_was_placed(address) &&
	   vip_present_on(address, on, NULL) && strcmp(on, configured) != 0)
	{
		log_info("cluster: cluster.vip.interface is %s, moving %s there from %s",
		         configured, address, on);
		if(!vip_release_locked(address))
			goto out;
	}

	char present_on[IF_NAMESIZE] = "";
	unsigned int bits = 0;
	if(vip_present_on(address, present_on, &bits))
	{
		// Already there, and the question is by whose hand. Two things say
		// it was not ours, and both have to be asked: a prefix covering a
		// whole subnet is never one FTL placed, and an address this machine
		// has no record of placing is not ours to remove even when the
		// prefix matches - a machine's own IPv6 address is a /128 as often
		// as not, and the release at the other end of a hand-over would
		// take it away along with the machine's reachability
		const unsigned int host_bits = strchr(address, ':') != NULL ? 128 : 32;
		if((bits != 0 && bits != host_bits) || !vip_was_placed(address))
		{
			if(!warned_borrowed)
				log_warn("cluster: %s was already on %s and this node did not put it there, so it stays whoever serves",
				         address, present_on);
			warned_borrowed = true;
			result = true;
			goto out;
		}
		warned_borrowed = false;

		// Left behind by an FTL that was killed, and the switches still
		// send it to whoever answered for it last. Taking it over silently
		// would leave them doing that
		bool newly_adopted = false;
		pthread_mutex_lock(&vip_state_lock);
		if(!claimed)
		{
			strncpy(claimed_address, address, sizeof(claimed_address) - 1);
			claimed_address[sizeof(claimed_address) - 1] = '\0';

			// The interface it is on, not the one we would have
			// picked: giving it back later goes through the same
			// netlink call that put it there, and that call needs the
			// interface the address really sits on
			strncpy(claimed_iface, present_on, sizeof(claimed_iface) - 1);
			claimed_iface[sizeof(claimed_iface) - 1] = '\0';
			claimed = true;
			newly_adopted = true;
		}
		pthread_mutex_unlock(&vip_state_lock);
		if(newly_adopted)
		{
			log_info("cluster: %s was already on %s, taking it over",
			         address, present_on);
			gratuitous_arp(address, present_on, 3);
		}
		result = true;
		goto out;
	}

	char iface[IF_NAMESIZE] = { 0 };
	if(!vip_interface(iface))
		goto out;

	if(vip_owned_elsewhere(address, iface))
		goto out;

	if(killed)
		goto out;

	if(!netlink_address(true, address, iface))
		goto out;

	pthread_mutex_lock(&vip_state_lock);
	claimed = true;
	strncpy(claimed_address, address, sizeof(claimed_address) - 1);
	claimed_address[sizeof(claimed_address) - 1] = '\0';
	strncpy(claimed_iface, iface, sizeof(claimed_iface) - 1);
	claimed_iface[sizeof(claimed_iface) - 1] = '\0';
	strncpy(placed_address, address, sizeof(placed_address) - 1);
	placed_address[sizeof(placed_address) - 1] = '\0';
	pthread_mutex_unlock(&vip_state_lock);
	cluster_state_save(NULL);
	log_info("cluster: claimed %s on %s", address, iface);
	// Three: ARP is unacknowledged
	gratuitous_arp(address, iface, 3);
	result = true;

out:
	pthread_mutex_unlock(&vip_op_lock);
	restore_cancelstate(cancelstate);
	return result;
}

// Said again while held, as keepalived does: a client that last heard another
// holder keeps sending there until its cache ages out
void vip_announce(const bool loud)
{
	int cancelstate = PTHREAD_CANCEL_ENABLE;
	pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &cancelstate);
	pthread_mutex_lock(&vip_op_lock);

	char addr[CLUSTER_STRLEN] = "";
	char iface[IF_NAMESIZE] = "";
	pthread_mutex_lock(&vip_state_lock);
	const bool held = claimed;
	if(held)
	{
		strncpy(addr, claimed_address, sizeof(addr) - 1);
		strncpy(iface, claimed_iface, sizeof(iface) - 1);
	}
	pthread_mutex_unlock(&vip_state_lock);

	if(held && !killed)
		gratuitous_arp(addr, iface, loud ? 3 : 1);

	pthread_mutex_unlock(&vip_op_lock);
	restore_cancelstate(cancelstate);
}

static bool vip_release_locked(const char *address)
{
	// Never an address this node did not place. Deleting one that was
	// already on the interface takes its subnet route with it, and with it
	// this machine's own reachability.
	//
	// Two things make it ours: this process put it there, or the record on
	// disk says an earlier FTL on this machine did and was killed before it
	// could give it back. Without the second, an address left behind by a
	// process that never ran its shutdown stays on the interface for good,
	// answering for a node that no longer holds the role
	char target[CLUSTER_STRLEN] = "";
	char iface[IF_NAMESIZE] = { 0 };
	pthread_mutex_lock(&vip_state_lock);
	const bool held = claimed;
	if(held)
	{
		// Exactly the one that was placed, on the interface it went on,
		// whatever the configuration says today
		strncpy(iface, claimed_iface, sizeof(iface) - 1);
		strncpy(target, claimed_address, sizeof(target) - 1);
	}
	pthread_mutex_unlock(&vip_state_lock);

	if(held)
	{
		address = target;
	}
	else if(vip_was_placed(address))
	{
		// Left behind by an FTL that was killed. The interface is
		// whichever one it is on now, which is what the removal needs
		unsigned int bits = 0;
		if(!vip_present_on(address, iface, &bits))
		{
			// Gone already - somebody rebooted, or removed it by hand
			vip_note_placed("", "");
			cluster_state_save(NULL);
			return true;
		}

		log_info("cluster: %s was left on %s by an earlier run, giving it back",
		         address, iface);
	}
	else
		return true;

	if(!vip_present(address))
	{
		pthread_mutex_lock(&vip_state_lock);
		claimed = false;
		placed_address[0] = '\0';
		pthread_mutex_unlock(&vip_state_lock);
		cluster_state_save(NULL);
		return true;
	}

	if(!netlink_address(false, address, iface))
		return false;

	// The kernel accepted the request, which is not the same as the address
	// being gone - somebody else may hold it in a way we may not remove.
	// Saying "released" once per round about an address that is still there
	// points the person reading the log away from the fault
	if(vip_present(address))
	{
		log_debug(DEBUG_CLUSTER, "cluster: %s is still on %s after releasing it",
		          address, iface);
		return false;
	}

	// Recorded as gone only now that it is: clearing it while the removal is
	// still failing would leave an address on this machine that no later run
	// knows to take back
	pthread_mutex_lock(&vip_state_lock);
	claimed = false;
	placed_address[0] = '\0';
	pthread_mutex_unlock(&vip_state_lock);
	cluster_state_save(NULL);
	log_info("cluster: released %s on %s", address, iface);

	return true;
}

bool vip_release(const char *address)
{
	int cancelstate = PTHREAD_CANCEL_ENABLE;
	pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &cancelstate);
	pthread_mutex_lock(&vip_op_lock);
	const bool ok = vip_release_locked(address);
	pthread_mutex_unlock(&vip_op_lock);
	restore_cancelstate(cancelstate);
	return ok;
}
