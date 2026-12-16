- `approvals.webhooks[].ca_file`: CA certificates (PEM) a receiver's
  certificate may chain to besides the system's, for a receiver behind a
  private CA; the doctor's ping uses them too. Before, a receiver needed
  a certificate the system trusts (#593).
