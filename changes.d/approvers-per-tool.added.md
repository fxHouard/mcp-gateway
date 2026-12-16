- Approver rules per tool: a key `<server>/<tool>` of `approvers` in the
  role data names who may decide on that tool's requests, in place of
  the server's rules (and whom approval e-mail goes to). Grants,
  instances, tasks, sessions and sign-ins still follow the server's
  rules. Before, rules were per server only (#589).
