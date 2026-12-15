package router

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/sdrahn/mcp-gateway/internal/audit"
	"github.com/sdrahn/mcp-gateway/internal/jsonrpc"
	"github.com/sdrahn/mcp-gateway/internal/pep"
	"github.com/sdrahn/mcp-gateway/internal/proposal"
)

// A tool's preview (approval_preview; #511, #512): before the gateway
// asks for the approval of a call, it calls the server's preview tool
// for that tool, with the call's arguments. The preview changes nothing
// (the administrator vouches for it, or lets the server name it). An
// error result refuses the call at once, without asking anyone: an
// approval for a call that cannot succeed only teaches approvers to
// approve without reading. Any other result is the server's account of
// the call, shown with the approval beside the agent's proposal.
//
// The preview is a call of its own: policy must allow it outright for
// the principal (never asking for an approval of its own), its
// obligations apply to its result, and it is audited as any call. Where
// it cannot be made (not allowed, the server fails, it takes longer than
// previewTimeout), the approval is asked for without an account.

// previewTimeout bounds a preview call. (A variable for tests.)
var previewTimeout = 10 * time.Second

// previewTool returns the preview tool for server's tool name and its
// annotations: the definition's approval_preview, else the tool's own
// _meta where the definition lets the server name it. ok is false if
// the tool has none, or the server does not offer the preview tool.
func (s *Session) previewTool(ctx context.Context, server, name string) (tool string, ann map[string]any, ok bool) {
	b := s.endpoint().backends[server]
	if b == nil {
		return "", nil, false
	}
	tool = b.ApprovalPreview[name]
	if tool == "" && !b.ServerApprovalPreviews {
		return "", nil, false
	}
	items, err := s.fetchList(ctx, server, "tools/list", listSpecs["tools/list"])
	if err != nil {
		return "", nil, false
	}
	if tool == "" {
		for _, it := range items {
			if it.name != name {
				continue
			}
			var meta map[string]json.RawMessage
			_ = json.Unmarshal(it.raw["_meta"], &meta)
			_ = json.Unmarshal(meta[proposal.PreviewKey], &tool)
		}
		if tool == "" || tool == name {
			return "", nil, false
		}
	}
	for _, it := range items {
		if it.name == tool {
			_ = json.Unmarshal(it.raw["annotations"], &ann)
			return tool, ann, true
		}
	}
	s.log.Warn("approval preview: the server offers no such tool", "server", server, "tool", name, "preview", tool)
	return "", nil, false
}

// preview calls the preview tool of t, which waits for an approval on
// input in. It returns the server's refusal (the text of an error
// result: the call is refused, nobody is asked), or its account of the
// call for the approval, or neither.
func (s *Session) preview(ctx context.Context, t *callTarget, in pep.Input) (refusal string, account *proposal.Preview) {
	if t.action != "tools.call" || t.resource.SignIn || t.resource.Builtin || t.resource.Context {
		return "", nil
	}
	tool, ann, ok := s.previewTool(ctx, t.server, t.resource.Name)
	if !ok {
		return "", nil
	}
	ctx, cancel := context.WithTimeout(ctx, previewTimeout)
	defer cancel()

	// The call's resource (its server's privileged and discovered marks
	// included), naming the preview tool.
	res := t.resource
	res.Name, res.Annotations = tool, ann
	pt := &callTarget{server: t.server, action: t.action, args: t.args, resource: res}
	decisionID := newDecisionID()
	pin := in
	pin.Resource = pt.resource
	pin.Grants = s.r.Broker.Grants(in.Principal, t.server, tool)
	pin.Context = s.policyContext(decisionID)
	pin.Proposal, pin.Preview = nil, nil
	dec := pep.Evaluate(ctx, s.r.PDP, pin)
	ob, err := dec.Obligations.Compile()
	skip := ""
	switch {
	case dec.Effect != pep.Allow:
		skip = "policy does not allow the preview outright"
		if dec.Effect == pep.Ask {
			// Never an approval to show an approval.
			dec = pep.Decision{Effect: pep.Deny, Reason: "a preview is not asked for: " + skip}
		}
	case err != nil:
		skip, dec = "invalid obligations", pep.Decision{Effect: pep.Deny, Reason: "invalid obligations"}
	case len(ob.Reidentify) > 0:
		skip = "its arguments would be re-identified, which a preview does not do"
		dec = pep.Decision{Effect: pep.Deny, Reason: skip}
	case ob.CheckArgs(t.args) != nil:
		skip = "its arguments do not pass the policy's checks"
		dec = pep.Decision{Effect: pep.Deny, Reason: skip}
	case !s.r.limiter.Allow(rateKey(in.Principal, pt), ob.Rates):
		skip, dec = "rate limit exceeded", pep.Decision{Effect: pep.Deny, Reason: "rate limit exceeded"}
	}
	p := in.Principal
	s.r.Audit.Log(audit.Record{Session: p.SessionID, Sub: p.Sub, Action: pt.action, Server: t.server,
		Name: tool, Effect: string(dec.Effect), Reason: dec.Reason, DecisionID: decisionID, Args: t.args,
		FullArgs: ob != nil && ob.FullAudit, Privileged: t.resource.Privileged, Scopes: p.Scopes,
		OutsideScopes: dec.OutsideScopes, PreviewOf: t.resource.Name})
	if skip != "" {
		s.log.Info("approval preview skipped", "server", t.server, "tool", t.resource.Name, "preview", tool, "why", skip)
		return "", nil
	}

	u, err := s.upstream(ctx, t.server)
	if err != nil {
		s.log.Warn("approval preview: server unavailable", "server", t.server, "preview", tool, "err", err)
		return "", nil
	}
	started := time.Now()
	resp, err := u.request(ctx, s, "tools/call", map[string]any{"name": tool, "arguments": t.args})
	var raw json.RawMessage
	var rerr *jsonrpc.Error
	switch {
	case err != nil:
	case resp.Error != nil:
		rerr = resp.Error
	default:
		var inputRequired bool
		if raw, inputRequired = completeResult(resp.Result); inputRequired {
			// A preview answers at once; it does not ask the client.
			raw, rerr = nil, rpcError(jsonrpc.CodeInternalError, "the preview asked for input")
		}
	}
	r := audit.Result{Session: p.SessionID, Sub: p.Sub, Server: t.server, Name: tool, DecisionID: decisionID, Duration: time.Since(started)}
	r.Outcome, r.Error = callOutcome(ctx, raw, rerr, err)
	if !ob.FullAudit {
		r.Error = ""
	}
	s.r.Audit.Result(r)
	if raw == nil {
		s.log.Warn("approval preview failed", "server", t.server, "preview", tool, "outcome", r.Outcome, "err", err)
		return "", nil
	}
	out, stats, err := ob.ApplyOutput(raw, s.vault)
	if len(stats) > 0 {
		s.auditPseudonymized(p, t.server, tool, decisionID, stats)
	}
	if err != nil {
		s.log.Warn("approval preview: obligations on its result failed", "server", t.server, "preview", tool, "err", err)
		return "", nil
	}
	isError, text := resultText(out)
	if isError {
		if text == "" {
			text = "its preview " + tool + " says the call would fail"
		}
		if a := proposal.NewPreview(tool, text); a != nil {
			text = a.Text
		}
		return text, nil
	}
	return "", proposal.NewPreview(tool, text)
}

// refusedByPreview is the decision on t when its preview refused it.
func refusedByPreview(t *callTarget, refusal string) pep.Decision {
	return pep.Decision{Effect: pep.Deny, Reason: t.server + " refused the call before an approval was asked for: " + refusal}
}

// resultText returns whether a tool result is an error, and the text of
// its text content, the items' texts on lines of their own.
func resultText(raw json.RawMessage) (isError bool, text string) {
	var r struct {
		IsError bool `json:"isError"`
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	}
	if json.Unmarshal(raw, &r) != nil {
		return false, ""
	}
	var lines []string
	for _, c := range r.Content {
		if c.Type == "text" && strings.TrimSpace(c.Text) != "" {
			lines = append(lines, c.Text)
		}
	}
	return r.IsError, strings.Join(lines, "\n")
}
