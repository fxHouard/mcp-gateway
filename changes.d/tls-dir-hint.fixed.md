- The TLS check of `doctor`, `setup http` and the gateway's self-check
  names the directory when the gateway cannot enter the one holding
  `cert_file` or `key_file`: `chgrp mcp-gateway DIR && chmod 0750 DIR`
  under `/etc/mcp-gateway`, else a move to `/etc/mcp-gateway/tls`. It
  named only the file, which left the directory as it was (#548).
