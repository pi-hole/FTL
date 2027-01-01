/* Pi-hole: A black hole for Internet advertisements
*  (c) 2019 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  Domain name resolution prototypes
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */
#ifndef RESOLVE_H
#define RESOLVE_H

// in_port_t
#include <netinet/in.h>

extern _Atomic in_port_t resolver_port;

void *DNSclient_thread(void *val);
int create_socket(bool tcp);
bool resolveHostname(const int sock, const bool tcp,
                     char hostn[MAXDOMAINLEN], const char *addr, const bool force, bool *truncated);
bool resolve_names(void) __attribute__((pure));
bool resolve_this_name(const char *ipaddr) __attribute__((pure));

// musl does not define MAXHOSTNAMELEN
// If it is not defined, we set the value
// found on a x86_64 glibc instance
#ifndef MAXHOSTNAMELEN
#define MAXHOSTNAMELEN 64
#endif

#endif //RESOLVE_H
