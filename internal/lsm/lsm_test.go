package lsm

import (
	"errors"
	"strings"
	"testing"
)

func TestHasSELinuxFS(t *testing.T) {
	with := `22 26 0:21 / /sys rw,nosuid,nodev,noexec,relatime shared:2 - sysfs sysfs rw
24 22 0:22 / /sys/fs/selinux rw,nosuid,noexec,relatime shared:3 - selinuxfs selinuxfs rw
`
	without := `22 26 0:21 / /sys rw,nosuid,nodev,noexec,relatime shared:2 - sysfs sysfs rw
30 22 0:26 / /sys/kernel/security rw,nosuid,nodev,noexec,relatime shared:7 - securityfs securityfs rw
`
	if !hasSELinuxFS(strings.NewReader(with)) {
		t.Error("selinuxfs mount not found")
	}
	if hasSELinuxFS(strings.NewReader(without)) {
		t.Error("selinuxfs found where there is none")
	}
}

func TestAppArmorOn(t *testing.T) {
	for in, want := range map[string]bool{"Y\n": true, "Y": true, "N\n": false, "": false} {
		if got := appArmorOn([]byte(in)); got != want {
			t.Errorf("appArmorOn(%q) = %v", in, got)
		}
	}
}

// Detect names one of the three modules, whatever the host.
func TestDetect(t *testing.T) {
	switch m := Detect(); m {
	case SELinux, AppArmor, None:
	default:
		t.Errorf("Detect() = %q", m)
	}
}

// A profile that denies AppArmor's parameter does not make AppArmor
// look disabled (#572).
func TestDetectAppArmor(t *testing.T) {
	denied := errors.New("permission denied")
	files := func(m map[string]string) func(string) ([]byte, error) {
		return func(p string) ([]byte, error) {
			if s, ok := m[p]; ok {
				return []byte(s), nil
			}
			return nil, denied
		}
	}
	label := func(l string, err error) func() (string, error) {
		return func() (string, error) { return l, err }
	}
	for _, c := range []struct {
		name  string
		files map[string]string
		label func() (string, error)
		want  string
	}{
		{"enabled", map[string]string{apparmorEnabled: "Y\n"}, label("unconfined", nil), AppArmor},
		{"disabled", map[string]string{apparmorEnabled: "N\n", "/sys/kernel/security/lsm": "lockdown,capability,apparmor"}, label("unconfined", nil), None},
		{"denied, confined", nil, label("mcp-server-admin (enforce)", nil), AppArmor},
		{"denied, unconfined, active", map[string]string{"/sys/kernel/security/lsm": "lockdown,capability,landlock,apparmor,bpf\n"}, label("unconfined", nil), AppArmor},
		{"denied, no label, inactive", map[string]string{"/sys/kernel/security/lsm": "lockdown,capability,bpf"}, label("", denied), None},
		{"nothing readable", nil, label("", denied), None},
	} {
		if got := detectAppArmor(files(c.files), c.label); got != c.want {
			t.Errorf("%s: detectAppArmor() = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestParseProfiles(t *testing.T) {
	got := parseProfiles(strings.NewReader("mcp-server-fs (enforce)\n/usr/bin/foo (complain)\nname with space (enforce)\njunk\n"))
	want := map[string]string{"mcp-server-fs": "enforce", "/usr/bin/foo": "complain", "name with space": "enforce"}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%q: %q, want %q", k, got[k], v)
		}
	}
}
