package proposal

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"unicode"
	"unicode/utf8"
)

// PreviewKey is the _meta key of a tool, in a server's tools/list, that
// names the server's preview tool for it: a read-only tool of the same
// server, which the gateway calls with the call's arguments before it
// asks for an approval (where the server's definition lets the server
// name it: server_approval_previews).
const PreviewKey = "io.github.sdrahn.mcp-gateway/approvalPreview"

// MaxPreview bounds the server's account shown with an approval, in
// bytes; a longer one is cut.
const MaxPreview = 1000

// Preview is the server's account of a call that waits for an approval:
// the text its preview tool answered. Unlike the client's Proposal, it
// comes from the server, which the administrator trusts with the call;
// the gateway does not check it either.
type Preview struct {
	// Tool is the preview tool that answered.
	Tool string `json:"tool"`
	// Text is its answer, plain text of at most MaxPreview bytes.
	Text string `json:"text"`
	// Cut is set when the answer was longer and Text its beginning.
	Cut bool `json:"cut,omitempty"`
}

// NewPreview returns the account of tool's answer text: control
// characters (but line breaks and tabs) and bidirectional overrides
// dropped, at most MaxPreview bytes. Nil if nothing is left.
func NewPreview(tool, text string) *Preview {
	text = strings.ToValidUTF8(text, "\uFFFD")
	var b strings.Builder
	for _, r := range text {
		switch {
		case r == '\n' || r == '\t':
		case unicode.IsControl(r), r == '\u2028', r == '\u2029',
			r >= '\u202a' && r <= '\u202e', r >= '\u2066' && r <= '\u2069':
			continue
		}
		b.WriteRune(r)
	}
	text = strings.TrimSpace(b.String())
	if text == "" {
		return nil
	}
	p := &Preview{Tool: tool, Text: text}
	if len(text) > MaxPreview {
		cut := MaxPreview
		for cut > 0 && !utf8.RuneStart(text[cut]) {
			cut--
		}
		p.Text, p.Cut = strings.TrimSpace(text[:cut]), true
	}
	return p
}

// Digest is a SHA-256 of the account as the gateway keeps and shows it,
// "sha256:<hex>"; "" for nil.
func (p *Preview) Digest() string {
	if p == nil {
		return ""
	}
	b, err := json.Marshal(p)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}
