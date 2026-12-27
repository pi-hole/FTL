/* dnsmasq is Copyright (c) 2000-2026 Simon Kelley

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; version 2 dated June, 1991, or
   (at your option) version 3 dated 29 June, 2007.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License for more details.

   You should have received a copy of the GNU General Public License
   along with this program.  If not, see <http://www.gnu.org/licenses/>.
*/

/* Optional Landlock sandbox (--sandbox) for the main process.

   Applied once at the end of start-up, after privileges are dropped and the
   script helper has been forked, so the helper is not affected. From then on
   the main process (and the TCP children it forks) can only read the files
   and directories which the configuration says will be re-read, write the log
   file, remove the pid file, and never execute anything.

   Everything which dnsmasq keeps open from start-up (sockets, the lease file,
   the dump file, the inotify fd) keeps working, since Landlock only checks
   opens which happen after the ruleset is enforced.

   The constants are defined here rather than taken from <linux/landlock.h>
   so that this builds with old kernel headers. The kernel tells us which
   ABI it supports and we only ask for what it knows about. */

#include "dnsmasq.h"

#ifdef HAVE_LANDLOCK

#include <sys/syscall.h>
#include <sys/prctl.h>
#include <libgen.h>

#ifndef __NR_landlock_create_ruleset
/* Kernel headers too old to know about Landlock: syscall() gives ENOSYS. */
#  define __NR_landlock_create_ruleset -1
#  define __NR_landlock_add_rule -1
#  define __NR_landlock_restrict_self -1
#endif

#define LL_CREATE_RULESET_VERSION  (1U << 0)
#define LL_RULE_PATH_BENEATH       1

#define LL_FS_EXECUTE      (1ULL << 0)
#define LL_FS_WRITE_FILE   (1ULL << 1)
#define LL_FS_READ_FILE    (1ULL << 2)
#define LL_FS_READ_DIR     (1ULL << 3)
#define LL_FS_REMOVE_FILE  (1ULL << 5)
#define LL_FS_MAKE_REG     (1ULL << 8)
#define LL_FS_REFER        (1ULL << 13)  /* ABI 2 */
#define LL_FS_TRUNCATE     (1ULL << 14)  /* ABI 3 */
#define LL_FS_IOCTL_DEV    (1ULL << 15)  /* ABI 5 */

#define LL_SCOPE_ABSTRACT_UNIX (1ULL << 0) /* ABI 6 */
#define LL_SCOPE_SIGNAL        (1ULL << 1) /* ABI 6 */

/* Rights which make sense on something other than a directory. */
#define LL_FS_FILE_RIGHTS (LL_FS_EXECUTE | LL_FS_WRITE_FILE | LL_FS_READ_FILE | \
			   LL_FS_TRUNCATE | LL_FS_IOCTL_DEV)

struct ll_ruleset_attr {
  uint64_t handled_access_fs;
  uint64_t handled_access_net;
  uint64_t scoped;
};

struct ll_path_beneath_attr {
  uint64_t allowed_access;
  int32_t parent_fd;
} __attribute__((packed));

static int ruleset_fd;
static uint64_t handled_fs;

/* Allow access to path. If parent is set, the rule goes on the directory
   holding path rather than on path itself. Landlock rules belong to inodes,
   and files like /etc/hosts and /etc/resolv.conf are usually replaced by
   rename(), so a rule on the file itself would not survive the next edit.
   Symlinks are followed first, so for /etc/resolv.conf -> /run/... the
   directory allowed is the one the link points into. */
static void allow(const char *path, uint64_t access, int parent)
{
  char *real, *dir = NULL;
  struct ll_path_beneath_attr pb;
  struct stat st;
  int fd;

  if (!path)
    return;

  if (!(real = realpath(path, NULL)))
    {
      /* A missing file may appear later: allow the directory it would be in. */
      if (!parent || !(dir = strdup(path)) || !(real = realpath(dirname(dir), NULL)))
	{
	  my_syslog(LOG_WARNING, _("sandbox: cannot access %s: %s"), path, strerror(errno));
	  free(dir);
	  return;
	}
      free(dir);
      dir = NULL;
      parent = 0;
    }

  if (parent)
    {
      dir = real;
      real = strdup(dirname(dir));
      free(dir);
      if (!real)
	return;
    }

  if ((fd = open(real, O_PATH | O_CLOEXEC)) == -1 || fstat(fd, &st) == -1)
    {
      my_syslog(LOG_WARNING, _("sandbox: cannot access %s: %s"), real, strerror(errno));
      if (fd != -1)
	close(fd);
      free(real);
      return;
    }

  if (!S_ISDIR(st.st_mode))
    access &= LL_FS_FILE_RIGHTS;

  memset(&pb, 0, sizeof(pb));
  pb.allowed_access = access & handled_fs;
  pb.parent_fd = fd;

  if (pb.allowed_access != 0 &&
      syscall(__NR_landlock_add_rule, ruleset_fd, LL_RULE_PATH_BENEATH, &pb, 0) == -1)
    my_syslog(LOG_WARNING, _("sandbox: cannot add rule for %s: %s"), real, strerror(errno));

  close(fd);
  free(real);
}

/* Directories are allowed to be read and listed. A file is re-read from
   time to time, so allow reading files in its directory. */
static void allow_read(const char *path)
{
  struct stat st;

  if (path && stat(path, &st) == 0 && S_ISDIR(st.st_mode))
    allow(path, LL_FS_READ_FILE | LL_FS_READ_DIR, 0);
  else
    allow(path, LL_FS_READ_FILE, 1);
}

static void allow_read_list(struct hostsfile *hf)
{
  for (; hf; hf = hf->next)
    allow_read(hf->fname);
}

/* Returns 0 when the sandbox is in place or the kernel can't do it,
   -1 with errno set on a real failure. */
int landlock_sandbox(void)
{
  struct ll_ruleset_attr attr;
  int abi;
  int saved_errno;

  abi = syscall(__NR_landlock_create_ruleset, NULL, 0, LL_CREATE_RULESET_VERSION);

  if (abi < 0)
    {
      if (errno == ENOSYS || errno == EOPNOTSUPP)
	{
	  my_syslog(LOG_WARNING, _("sandbox: Landlock not available in this kernel, running without it"));
	  return 0;
	}
      return -1;
    }

  /* ABI 1 handles bits 0 to 12, later versions add one right each. */
  handled_fs = (1ULL << 13) - 1;
  if (abi >= 2)
    handled_fs |= LL_FS_REFER;
  if (abi >= 3)
    handled_fs |= LL_FS_TRUNCATE;
  if (abi >= 5)
    handled_fs |= LL_FS_IOCTL_DEV;

  memset(&attr, 0, sizeof(attr));
  attr.handled_access_fs = handled_fs;
  /* Don't restrict TCP: upstream servers can be on any port and can
     change at run time (servers-file, DBus), so there is no useful
     fixed list of ports to allow. */
  attr.handled_access_net = 0;
  if (abi >= 6)
    attr.scoped = LL_SCOPE_ABSTRACT_UNIX | LL_SCOPE_SIGNAL;

  if ((ruleset_fd = syscall(__NR_landlock_create_ruleset, &attr, sizeof(attr), 0)) == -1)
    return -1;

  allow("/dev/null", LL_FS_READ_FILE | LL_FS_WRITE_FILE, 0);
  /* localtime() re-checks the zone file when log lines are written. */
  allow("/etc/localtime", LL_FS_READ_FILE, 1);
#ifdef LOCALEDIR
  allow(LOCALEDIR, LL_FS_READ_FILE | LL_FS_READ_DIR, 0);
#endif

  if (daemon->port != 0)
    {
      struct resolvc *res;

      if (!option_bool(OPT_NO_HOSTS))
	allow_read(HOSTSFILE);
      allow_read_list(daemon->addn_hosts);

      for (res = daemon->resolv_files; res; res = res->next)
	allow_read(res->name);

      allow_read(daemon->servers_file);
    }

#ifdef HAVE_DHCP
  if (option_bool(OPT_ETHERS))
    allow_read(ETHERSFILE);
  allow_read_list(daemon->dhcp_hosts_file);
  allow_read_list(daemon->dhcp_opts_file);
#endif

#ifdef HAVE_DHCP6
  /* radv.c reads the interface MTU from here. */
  if (daemon->doing_ra)
    allow("/proc/sys/net/ipv6/conf", LL_FS_READ_FILE | LL_FS_READ_DIR, 0);
#endif

#ifdef HAVE_INOTIFY
  {
    struct dyndir *dd;

    for (dd = daemon->dynamic_dirs; dd; dd = dd->next)
      allow_read(dd->dname);
  }
#endif

#ifdef HAVE_TFTP
  if (option_bool(OPT_TFTP))
    {
      struct tftp_prefix *p;

      if (daemon->tftp_prefix)
	allow_read(daemon->tftp_prefix);
      else
	{
	  my_syslog(MS_TFTP | LOG_WARNING, _("sandbox: no tftp-root set, TFTP can read any file"));
	  allow("/", LL_FS_READ_FILE | LL_FS_READ_DIR, 0);
	}

      for (p = daemon->if_prefix; p; p = p->next)
	allow_read(p->prefix);
    }
#endif

#ifdef HAVE_DBUS
  if (option_bool(OPT_DBUS))
    {
      allow("/etc/machine-id", LL_FS_READ_FILE, 0);
      allow("/var/lib/dbus/machine-id", LL_FS_READ_FILE, 0);
    }
#endif

  /* The log file is re-opened (and maybe created) on SIGUSR2 after log rotation. */
  if (daemon->log_file && strcmp(daemon->log_file, "-") != 0)
    allow(daemon->log_file, LL_FS_WRITE_FILE | LL_FS_MAKE_REG, 1);

  /* The pid file is removed on exit. */
  if (daemon->runfile)
    allow(daemon->runfile, LL_FS_REMOVE_FILE, 1);

  /* Not necessary if we're root, needed otherwise. */
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == -1 ||
      syscall(__NR_landlock_restrict_self, ruleset_fd, 0) == -1)
    {
      saved_errno = errno;
      close(ruleset_fd);
      errno = saved_errno;
      return -1;
    }

  close(ruleset_fd);

  my_syslog(LOG_INFO, _("sandbox: Landlock ABI %d enforced"), abi);

  return 0;
}

#endif
