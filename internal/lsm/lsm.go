// Package lsm tells which Linux security module the host enforces:
// SELinux, AppArmor or none (docs/architecture.md, section 5.8; D26). The
// supervisor confines instances with it, and the label a local client's
// socket carries (SO_PEERSEC) is that module's.
package lsm

import (
	"bufio"
	"io"
	"os"
	"slices"
	"strings"
)

// The modules.
const (
	SELinux  = "selinux"
	AppArmor = "apparmor"
	None     = "none"
)

// apparmorEnabled is where the kernel says whether AppArmor is enabled
// ("Y"), readable by any process, unlike securityfs.
const apparmorEnabled = "/sys/module/apparmor/parameters/enabled"

// Detect returns the module the host enforces: SELinux when selinuxfs is
// mounted, else AppArmor when the kernel has AppArmor enabled, else None.
func Detect() string {
	if SELinuxEnabled() {
		return SELinux
	}
	return detectAppArmor(os.ReadFile, CurrentAppArmorLabel)
}

// detectAppArmor returns AppArmor when the kernel says it is enabled.
// A profile may deny the parameter (the gateway's own profiles allow it):
// then a process confined by AppArmor knows it is, from its own label,
// and the kernel's list of active modules decides for one that is not.
func detectAppArmor(read func(string) ([]byte, error), label func() (string, error)) string {
	if b, err := read(apparmorEnabled); err == nil {
		if appArmorOn(b) {
			return AppArmor
		}
		return None
	}
	if l, err := label(); err == nil && l != "" && l != "unconfined" {
		return AppArmor
	}
	if b, err := read("/sys/kernel/security/lsm"); err == nil && slices.Contains(strings.Split(strings.TrimSpace(string(b)), ","), AppArmor) {
		return AppArmor
	}
	return None
}

func appArmorOn(b []byte) bool {
	return strings.TrimSpace(string(b)) == "Y"
}

// SELinuxEnabled reports whether SELinux is enabled on this host: whether
// selinuxfs is mounted. It reads the mount table rather than selinuxfs
// itself, which a confined process may not be allowed to look at.
func SELinuxEnabled() bool {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		_, err := os.Stat("/sys/fs/selinux/enforce")
		return err == nil
	}
	defer func() { _ = f.Close() }()
	return hasSELinuxFS(f)
}

// hasSELinuxFS reports whether a mountinfo table lists a selinuxfs mount.
func hasSELinuxFS(r io.Reader) bool {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		// ... mount-point options [optional fields] - fstype source super-options
		_, after, ok := strings.Cut(sc.Text(), " - ")
		if ok && strings.HasPrefix(after, "selinuxfs ") {
			return true
		}
	}
	return false
}

// CurrentAppArmorLabel returns the AppArmor label of the calling process:
// "profile (mode)", or "unconfined". Any process may read its own.
func CurrentAppArmorLabel() (string, error) {
	b, err := os.ReadFile("/proc/self/attr/apparmor/current")
	if err != nil {
		// Kernels before 5.8 have the module's attributes in attr/ itself.
		if b, err = os.ReadFile("/proc/self/attr/current"); err != nil {
			return "", err
		}
	}
	return strings.TrimRight(string(b), "\x00\n"), nil
}

// appArmorProfiles lists the loaded AppArmor profiles, one per line:
// "name (mode)". Only root may read it (the kernel asks for root or
// CAP_MAC_ADMIN to show the policy).
const appArmorProfiles = "/sys/kernel/security/apparmor/profiles"

// AppArmorProfiles returns the loaded AppArmor profiles and their modes
// (enforce, complain, …).
func AppArmorProfiles() (map[string]string, error) {
	f, err := os.Open(appArmorProfiles)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return parseProfiles(f), nil
}

// parseProfiles reads the lines of appArmorProfiles: a name may contain
// spaces; the mode is the last parenthesized word.
func parseProfiles(r io.Reader) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		i := strings.LastIndex(line, " (")
		if i < 0 || !strings.HasSuffix(line, ")") {
			continue
		}
		out[line[:i]] = line[i+2 : len(line)-1]
	}
	return out
}
