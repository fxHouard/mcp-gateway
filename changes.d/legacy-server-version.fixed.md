- An agent on MCP 2026-07-28 without a handshake (Claude Code 2.1.x)
  made the gateway speak 2026-07-28 to a legacy server behind it too.
  The agent's protocol fields went along with each request, and
  `mcp-http-connector` turned them into an `MCP-Protocol-Version`
  header. A server that stops at 2025-11-25 refused it ("Unsupported
  protocol version"), and each of its tools failed. The gateway now
  speaks to a legacy server the version its `initialize` agreed on,
  whatever the agent speaks. The workaround `agents.max_version:
  2025-11-25` is no longer needed (#510).
