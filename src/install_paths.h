/* Pi-hole: A black hole for Internet advertisements
*  (c) 2019 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  Compile-time installation paths
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */
#ifndef INSTALL_PATHS_H
#define INSTALL_PATHS_H

// Base directory holding Pi-hole's configuration (pihole.toml, dnsmasq.conf,
// ...). It is baked in at compile time and can be overridden by packagers that
// install Pi-hole into a different prefix, e.g.
//   cmake -DPIHOLE_SYSCONF_DIR=/opt/pihole/etc ...
// This is a build-time knob only; it deliberately does not expose a runtime
// override (see GHSA-6w8x-p785-6pm4 for why some paths must stay fixed).
#ifndef PIHOLE_SYSCONF_DIR
#define PIHOLE_SYSCONF_DIR "/etc/pihole"
#endif

// Directory for Pi-hole mutable state (databases, leases, backups). Defaults to
// PIHOLE_SYSCONF_DIR to preserve the historical single-directory layout.
#ifndef PIHOLE_STATE_DIR
#define PIHOLE_STATE_DIR PIHOLE_SYSCONF_DIR
#endif

// Directory for Pi-hole shared/read-only data (macvendor database, versions
// file). Defaults to PIHOLE_SYSCONF_DIR to preserve the historical layout.
#ifndef PIHOLE_SHARE_DIR
#define PIHOLE_SHARE_DIR PIHOLE_SYSCONF_DIR
#endif

// Default web server document root. Kept as a separate knob for FHS/layout
// flexibility while the default remains the historical path.
#ifndef PIHOLE_WEBROOT
#define PIHOLE_WEBROOT "/var/www/html"
#endif

// Directory for Pi-hole log files. Kept as a separate knob so packagers can
// relocate logs independently while the default remains the historical path.
#ifndef PIHOLE_LOG_DIR
#define PIHOLE_LOG_DIR "/var/log/pihole"
#endif

// Path to the FTL PID file. Kept as a separate knob for FHS/layout flexibility
// while the default remains the historical path.
#ifndef PIHOLE_PID_FILE
#define PIHOLE_PID_FILE "/run/pihole-FTL.pid"
#endif

#ifndef PIHOLE_SCRIPT
#define PIHOLE_SCRIPT "/usr/local/bin/pihole"
#endif

#endif // INSTALL_PATHS_H
