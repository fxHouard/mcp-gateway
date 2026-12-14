- `mcp-gateway-admin exec apparmor` writes the AppArmor rules exec's
  commands need on SLES 15, from the command files: for each program
  without a working rule, the stacked rule, a child profile and what
  the server's profile must allow too, between generated lines in
  `/etc/apparmor.d/local/mcp-server-exec` that each run writes anew.
  `--learn` runs each read-only command once in complain mode and adds
  what it did, which is how a shell script's needs are found; `--write`
  writes the rules and reloads the profile. The doctor's `exec
  profiles` hint names it (#561).
