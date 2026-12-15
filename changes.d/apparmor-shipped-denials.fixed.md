- SLES 15 SP7: AppArmor denials from the shipped profiles, which
  `mcp-gateway-admin doctor` reported (#572). The gateway may read
  `/etc/login.defs`: it had fallen back to the UID range
  1000–60000 for sign-ins mapped to local accounts. gateway-admin's
  doctor checked SELinux on SLES 15 SP7: its profile denied AppArmor's
  `enabled` parameter, so it took AppArmor for disabled. Its profile now
  allows the parameter. Where a profile denies it, a confined process
  goes by its own label, and an unconfined one by the kernel's list of
  active modules. A doctor that finds neither module no longer runs
  SELinux's checks. Every server may use nscd's maps
  and netconfig's `resolv.conf` for glibc's lookups, and the MIME types
  (`/usr/share/mime/globs2`). In `local/mcp-server-exec`, `uptime` may
  lock `/run/utmp`, `free` may read the kernel's release, and `rpm` may
  look up accounts and hosts and read `/etc/rpm/` and `/etc/popt.d/`. If
  you edited that file, the update installs the new one as `.rpmnew`;
  carry these rules over by hand.
