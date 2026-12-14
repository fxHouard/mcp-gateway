- SLES 15 SP7: a default installation boots with `security=apparmor`,
  which leaves Landlock out of the modules the kernel runs. On a host
  with AppArmor, servers whose definitions have `landlock` then do not
  start, among them the shipped `exec` and `systemd`. Chapter 2 now says
  how to turn Landlock on (`lsm=lockdown,capability,landlock,apparmor,bpf`
  in place of `security=apparmor`, tested on SP7), and the doctor's
  Landlock check names the `lsm=` line for the host's own list. It no
  longer tells you to add Landlock to an `lsm=` parameter the command
  line does not have. The docs also say that the SP7 kernel does not
  mediate Unix sockets beyond their paths, nor D-Bus (#527).
