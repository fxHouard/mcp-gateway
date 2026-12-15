package proposal

import (
	"strings"
	"testing"
)

// A server's account keeps lines and tabs, drops control characters and
// bidirectional overrides, and is cut at MaxPreview bytes on a character.
func TestNewPreview(t *testing.T) {
	p := NewPreview("check", "  3 bundles\tcreated\n\x1b[31mred\x1b[0m \u202eevil\u202c\n")
	if p == nil || p.Tool != "check" || p.Text != "3 bundles\tcreated\n[31mred[0m evil" || p.Cut {
		t.Fatalf("%+v", p)
	}
	if NewPreview("check", " \n\x07 ") != nil {
		t.Fatal("an empty account")
	}
	long := NewPreview("check", strings.Repeat("ä", MaxPreview))
	if !long.Cut || len(long.Text) > MaxPreview || !strings.HasPrefix(long.Text, "ää") || strings.ContainsRune(long.Text, '\uFFFD') {
		t.Fatalf("cut: %d bytes, %v", len(long.Text), long.Cut)
	}
	if long.Digest() == "" || (*Preview)(nil).Digest() != "" {
		t.Fatal("digest")
	}
}
