package router

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sdrahn/mcp-gateway/internal/audit"
	"github.com/sdrahn/mcp-gateway/internal/broker"
	"github.com/sdrahn/mcp-gateway/internal/config"
	"github.com/sdrahn/mcp-gateway/internal/pep"
)

// previewRouter is a router with the server broker, whose env_sync asks
// for an approval and has the preview env_sync_preview, as def sets it.
func previewRouter(t *testing.T, def func(*config.Backend), ask ...string) (*Router, *fakeLauncher, *[]string, *syncWriter) {
	t.Helper()
	r, l := testRouter(t, time.Hour)
	b := &config.Backend{Name: "broker", Isolation: config.IsolationPrincipal}
	if def != nil {
		def(b)
	}
	r.Backends["broker"] = b
	asks := map[string]bool{"env_sync": true}
	for _, a := range ask {
		asks[a] = true
	}
	var mu sync.Mutex
	var inputs []string
	r.PDP = inputPDP{askPDP: askPDP{channel: pep.ChannelOOB, ask: asks}, mu: &mu, inputs: &inputs}
	r.Broker = mustBroker(t, broker.Options{Timeout: 5 * time.Second, OOB: true})
	logs := &syncWriter{w: &strings.Builder{}}
	r.Audit = audit.New(logs)
	return r, l, &inputs, logs
}

func adminPreview(b *config.Backend) {
	b.ApprovalPreview = map[string]string{"env_sync": "env_sync_preview"}
}

func syncCall(plan string) map[string]any {
	return map[string]any{"name": "env_sync", "arguments": map[string]any{"plan": plan}}
}

// The server's account, from the preview the definition names, goes with
// the approval; policy never sees it; the preview is audited as a call
// of its own, marked as the preview of env_sync.
func TestPreviewAccount(t *testing.T) {
	r, l, inputs, logs := previewRouter(t, adminPreview)
	c := connect(t, r, alice(), "broker", nil)
	c.send(1, "tools/call", syncCall("57f7"))
	p := pendingOne(t, r.Broker)
	if p.Preview == nil || p.Preview.Tool != "env_sync_preview" || p.Preview.Text != "plan 57f7: 3 bundles created\n1 updated\n1 removed" {
		t.Fatalf("pending's preview %+v", p.Preview)
	}
	if _, err := r.Broker.Resolve(context.Background(), broker.Approver{Name: "root"}, p.ID, true, "once"); err != nil {
		t.Fatal(err)
	}
	for {
		if m := c.read(); m.Key() == "1" {
			if text, _ := toolText(t, m); text != "synced" {
				t.Fatalf("approved call: %+v", m)
			}
			break
		}
	}
	methods, _, _ := l.started("broker")[0].seen()
	if !strings.Contains(strings.Join(methods, " "), "tools/call tools/call") {
		t.Fatalf("server's requests: %v", methods)
	}
	for _, in := range *inputs {
		if strings.Contains(in, "bundles") {
			t.Fatalf("policy input holds the account: %s", in)
		}
	}
	if out := logs.String(); !strings.Contains(out, `"preview_of":"env_sync"`) {
		t.Fatalf("the preview's decision record: %s", out)
	}
}

// A preview's error result refuses the call with its text, and nobody is
// asked; the tool itself is never called (#512).
func TestPreviewRefusal(t *testing.T) {
	r, l, _, _ := previewRouter(t, adminPreview)
	c := connect(t, r, alice(), "broker", nil)
	m := c.roundTrip(1, "tools/call", syncCall("stale"))
	text, isErr := toolText(t, m)
	if !isErr || !strings.Contains(text, "broker refused the call before an approval was asked for: plan stale is stale: validate again") {
		t.Fatalf("refusal: %q %v %+v", text, isErr, m.Error)
	}
	if ps := r.Broker.ListPending(context.Background(), broker.Approver{Name: "root"}); len(ps) != 0 {
		t.Fatalf("pending: %+v", ps)
	}
	// One tools/call reached the server: the preview's.
	methods, _, _ := l.started("broker")[0].seen()
	if n := strings.Count(strings.Join(methods, " "), "tools/call"); n != 1 {
		t.Fatalf("%d tools/calls: %v", n, methods)
	}
}

// The server's own _meta names the preview only where the definition
// lets it.
func TestPreviewFromServer(t *testing.T) {
	for _, allowed := range []bool{false, true} {
		r, _, _, _ := previewRouter(t, func(b *config.Backend) { b.ServerApprovalPreviews = allowed })
		c := connect(t, r, alice(), "broker", nil)
		c.send(1, "tools/call", syncCall("57f7"))
		p := pendingOne(t, r.Broker)
		if got := p.Preview != nil; got != allowed {
			t.Fatalf("server_approval_previews %v: preview %+v", allowed, p.Preview)
		}
		_, _ = r.Broker.Resolve(context.Background(), broker.Approver{Name: "root"}, p.ID, false, "")
		c.read()
	}
}

// A preview policy does not allow outright is not made, never asked for:
// the approval goes without an account. So does one that takes too long.
func TestPreviewSkipped(t *testing.T) {
	r, _, _, _ := previewRouter(t, adminPreview, "env_sync_preview")
	c := connect(t, r, alice(), "broker", nil)
	c.send(1, "tools/call", syncCall("57f7"))
	p := pendingOne(t, r.Broker)
	if p.Preview != nil || p.Name != "env_sync" {
		t.Fatalf("pending %+v", p)
	}

	old := previewTimeout
	previewTimeout = 50 * time.Millisecond
	t.Cleanup(func() { previewTimeout = old })
	r2, _, _, _ := previewRouter(t, adminPreview)
	c2 := connect(t, r2, alice(), "broker", nil)
	c2.send(1, "tools/call", syncCall("slow"))
	if p := pendingOne(t, r2.Broker); p.Preview != nil {
		t.Fatalf("slow preview: %+v", p.Preview)
	}
}

// A modern agent's call is refused by the preview as well.
func TestPreviewRefusalModern(t *testing.T) {
	r, _, _, _ := previewRouter(t, adminPreview)
	c := agent(t, r, alice(), "broker")
	m := c.roundTrip(1, "tools/call", withAgentMeta(syncCall("stale"), nil))
	text, isErr := toolText(t, m)
	if !isErr || !strings.Contains(text, "plan stale is stale") {
		t.Fatalf("refusal: %q %+v", text, m.Error)
	}
	if ps := r.Broker.ListPending(context.Background(), broker.Approver{Name: "root"}); len(ps) != 0 {
		t.Fatalf("pending: %+v", ps)
	}
}
