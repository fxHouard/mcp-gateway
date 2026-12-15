- `mcp-gateway-admin exec apparmor --learn` took a shell's `${VAR}` in
  a script argument for a placeholder and did not run the command
  without an `-arg` for it; placeholders are exec's, `{name}` in lower
  case, only. A command whose program already has a rule outside the
  generated block (the shipped `df`, `free`, `rpm`, …) is now named,
  with the child profile it runs in, which to widen if the command is
  refused; it was left out without a word. A command's working
  directory (`dir`), which `rpm` opens ("Unable to open current
  directory: Permission denied"), gets a rule, or for a command left to
  an existing rule, the note names it; `--learn` runs a command in its
  `dir` (#565).
