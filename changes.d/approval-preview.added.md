- A server's preview of a call before its approval (#511, #512). A
  definition's `approval_preview` names, for a tool, another tool of the
  same server that changes nothing. Before the call's approval is asked
  for, the gateway calls it with the call's arguments. An error result
  refuses the call with its text and asks no one, so approvers are not
  asked about calls that cannot succeed. Any other result is shown with
  the approval as the server's account: on the approval page, in
  Cockpit, `approvals show`, the mail, the notification and the control
  API's `preview`. The preview is a call of the principal's: policy must
  allow it outright, its obligations apply, and it is audited with
  `preview_of`. One that cannot be made leaves the approval as before.
  With `server_approval_previews: true` the server names its previews
  itself, in its tools' `_meta`
  (`io.github.sdrahn.mcp-gateway/approvalPreview`). The doctor warns
  about a preview the server does not mark read-only.
