- SLES 15: exec's commands ran into "fork/exec …: operation not
  permitted". The server runs with `no_new_privs`, under which AppArmor
  refused the plain `Cx -> child` transitions of
  `local/mcp-server-exec`. Each command is now stacked on the server's
  profile, `Pix -> &mcp-server-exec//<child>`, and the server's profile
  allows what the shipped commands need too. If you edited
  `/etc/apparmor.d/local/mcp-server-exec`, the update keeps your copy
  (the shipped one is `.rpmnew`): change your rules likewise (chapter 4,
  "Commands on SLES 15") and reload. The doctor now names rules that
  fail under `no_new_privs`, and `profile` drafts stacked rules (#557).
