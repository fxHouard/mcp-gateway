- The approval page, opened under another host name than the origin of
  `http.audience` (the machine's own name, an address), sends the
  browser there before signing in. The sign-in failed after the identity
  provider with "This sign-in is unknown, used or expired", as the login
  cookie was set for the other name; that message now names the address
  to open the page at (#555).
