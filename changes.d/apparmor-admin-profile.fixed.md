- SLES 15 SP7: the gateway-admin server's doctor failed at once
  ("open /etc/mcp-gateway/gateway.d: permission denied"): with no
  AppArmor profile of its own it ran in `mcp-server-generic`, which
  denies the gateway's configuration. It now runs in `mcp-server-admin`
  (in `mcp-gateway-apparmor`), as `mcpsrv_admin_t`: the configuration
  without the credentials and the bundle's signing key, OPA's rendering
  of the role data, the journal and the audit log, `systemctl` (#568).
