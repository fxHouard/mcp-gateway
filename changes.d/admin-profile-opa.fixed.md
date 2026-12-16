- SLES 15 SP7: gateway-admin's `explain_decision` failed for every call
  ("evaluating the policy: fork/exec /usr/bin/opa: permission denied"):
  its AppArmor profile `mcp-server-admin` did not let it run OPA, which
  evaluates the policy files. It does now (#582).
