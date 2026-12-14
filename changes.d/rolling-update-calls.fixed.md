- Kubernetes, several replicas: during a rolling update a call
  sometimes failed:
  - "backend unavailable": a replica deleted the instance pods of a new
    replica it had not listed yet, as if that replica were gone. It now
    lists the replicas again before it deletes another replica's pods.
  - HTTP 404 for a session just opened: a draining replica gave its
    principal up between accepting a request and the session the
    request opened. A principal is now kept while a request of it is
    served (#541).
