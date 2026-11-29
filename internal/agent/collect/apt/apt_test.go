package apt

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/stamp/hafleet/internal/agent/hostfs"
	"github.com/stamp/hafleet/internal/report"
)

const ubuntu20auto = `APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
`

// Shortened version of Ubuntu's 50unattended-upgrades.
const ubuntu50uu = `// Automatically upgrade packages from these (origin:archive) pairs
Unattended-Upgrade::Allowed-Origins {
	"${distro_id}:${distro_codename}";
	"${distro_id}:${distro_codename}-security";
	// Extended Security Maintenance; doesn't necessarily exist for
	// every release and this system may not have it installed, but if
	// available, the policy for updates is such that unattended-upgrades
	// should also install from here by default.
	"${distro_id}ESMApps:${distro_codename}-apps-security";
//	"${distro_id}:${distro_codename}-updates";
};

/* Package blacklist */
Unattended-Upgrade::Package-Blacklist {
};

// Automatically reboot *WITHOUT CONFIRMATION* if
//  the file /var/run/reboot-required is found after the upgrade
//Unattended-Upgrade::Automatic-Reboot "false";
//Unattended-Upgrade::Automatic-Reboot-Time "02:00";
`

func TestParseConfig(t *testing.T) {
	c := NewConfig()
	for _, src := range []string{ubuntu20auto, ubuntu50uu, `
APT {
  Periodic {
    Download-Upgradeable-Packages "1";
  };
};
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-Time "02:30";
#clear Unattended-Upgrade::Package-Blacklist;
# a normal comment
`} {
		if err := c.Parse(src); err != nil {
			t.Fatal(err)
		}
	}
	if !c.Enabled("APT::Periodic::Unattended-Upgrade") || !c.Enabled("apt::periodic::download-upgradeable-packages") {
		t.Fatal("periodic settings not parsed")
	}
	if c.Enabled("APT::Periodic::AutocleanInterval") {
		t.Fatal("unset interval reported enabled")
	}
	if !c.Bool("Unattended-Upgrade::Automatic-Reboot", false) || c.Get("Unattended-Upgrade::Automatic-Reboot-Time", "") != "02:30" {
		t.Fatal("reboot settings not parsed")
	}
	want := []string{"${distro_id}:${distro_codename}", "${distro_id}:${distro_codename}-security", "${distro_id}ESMApps:${distro_codename}-apps-security"}
	if got := c.List("Unattended-Upgrade::Allowed-Origins"); !reflect.DeepEqual(got, want) {
		t.Fatalf("origins = %q", got)
	}
}

func TestParseConfigErrors(t *testing.T) {
	for _, src := range []string{`A { "x";`, `}`, `/* open`, `A "x`} {
		if err := NewConfig().Parse(src); err == nil {
			t.Errorf("expected error for %q", src)
		}
	}
}

func TestConfigFileNames(t *testing.T) {
	got := SortConfigFiles([]string{"50unattended-upgrades", "20auto-upgrades", "50unattended-upgrades.dpkg-old", "99 my file", "10periodic", "x.ucf-dist"})
	want := []string{"10periodic", "20auto-upgrades", "50unattended-upgrades"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("files = %q", got)
	}
}

const dpkgStatusFixture = `Package: openssl
Status: install ok installed
Priority: optional
Architecture: amd64
Version: 3.0.13-0ubuntu3.4
Description: Secure Sockets Layer toolkit
 continuation line with Version: 99 in it

Package: tzdata
Status: install ok installed
Architecture: all
Version: 2024a-3ubuntu1.1

Package: vim
Status: hold ok installed
Architecture: amd64
Version: 2:9.1.0016-1ubuntu7.3

Package: removed-thing
Status: deinstall ok config-files
Architecture: amd64
Version: 1.0

Package: curl
Status: install ok installed
Architecture: amd64
Version: 8.5.0-2ubuntu10.4

Package: unattended-upgrades
Status: install ok installed
Architecture: all
Version: 2.9.1+nmu4ubuntu1

Package: libfoo
Status: install ok installed
Architecture: amd64
Version: 1.0-1
`

const updatesList = `Package: openssl
Architecture: amd64
Version: 3.0.13-0ubuntu3.5

Package: tzdata
Architecture: all
Version: 2024b-0ubuntu0.24.04

Package: vim
Architecture: amd64
Version: 2:9.1.0016-1ubuntu7.5

Package: curl
Architecture: amd64
Version: 8.5.0-2ubuntu10.6
Phased-Update-Percentage: 10

Package: not-installed
Architecture: amd64
Version: 9.9
`

const securityList = `Package: openssl
Architecture: amd64
Version: 3.0.13-0ubuntu3.5

Package: libfoo
Architecture: amd64
Version: 0.9-1
`

func write(t *testing.T, root, p, content string) string {
	t.Helper()
	full := filepath.Join(root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return full
}

func ubuntuRoot(t *testing.T) string {
	root := t.TempDir()
	write(t, root, dpkgStatus, dpkgStatusFixture)
	write(t, root, listsDir+"/archive.ubuntu.com_ubuntu_dists_noble-updates_main_binary-amd64_Packages", updatesList)
	write(t, root, listsDir+"/security.ubuntu.com_ubuntu_dists_noble-security_main_binary-amd64_Packages", securityList)
	write(t, root, listsDir+"/archive.ubuntu.com_ubuntu_dists_noble-updates_InRelease", "x")
	// Backports: newer versions are ignored unless installed from there.
	write(t, root, listsDir+"/archive.ubuntu.com_ubuntu_dists_noble-backports_InRelease",
		"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nOrigin: Ubuntu\nSuite: noble-backports\nNotAutomatic: yes\nButAutomaticUpgrades: yes\n")
	write(t, root, listsDir+"/archive.ubuntu.com_ubuntu_dists_noble-backports_main_binary-amd64_Packages",
		"Package: libfoo\nArchitecture: amd64\nVersion: 2.0-1\n\nPackage: unattended-upgrades\nArchitecture: all\nVersion: 2.9.1+nmu4ubuntu1\n\nPackage: unattended-upgrades\nArchitecture: all\nVersion: 3.0\n")
	write(t, root, listsDir+"/lock", "")
	write(t, root, aptConfDir+"/20auto-upgrades", ubuntu20auto)
	write(t, root, aptConfDir+"/50unattended-upgrades", ubuntu50uu)
	write(t, root, timersWants+"/apt-daily.timer", "")
	write(t, root, timersWants+"/apt-daily-upgrade.timer", "")
	write(t, root, uuLog, `2026-11-28 06:10:00,001 INFO Starting unattended upgrades script
2026-11-28 06:10:30,002 INFO No packages found that can be upgraded unattended and no pending auto-removals
2026-11-29 06:12:03,123 INFO Starting unattended upgrades script
2026-11-29 06:12:03,124 INFO Allowed origins are: o=Ubuntu,a=noble, o=Ubuntu,a=noble-security
2026-11-29 06:12:40,456 INFO Packages that will be upgraded: libssl3t64 openssl
2026-11-29 06:13:10,789 INFO All upgrades installed
`)
	// /var/run -> /run as on Ubuntu; the file lives in /run.
	write(t, root, "/run/reboot-required", "*** System restart required ***\n")
	write(t, root, "/run/reboot-required.pkgs", "linux-image-6.8.0-90-generic\nlinux-base\nlinux-base\n")
	if err := os.Symlink("/run", filepath.Join(root, "var/run")); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestCollectUbuntu(t *testing.T) {
	root := ubuntuRoot(t)
	var r report.Report
	if err := (Collector{FS: hostfs.New(root)}).Collect(context.Background(), &r); err != nil {
		t.Fatal(err)
	}

	if len(r.Components) != 1 {
		t.Fatalf("components = %+v", r.Components)
	}
	c := r.Components[0]
	// openssl (security), tzdata and unattended-upgrades (installed from
	// backports) are pending; vim is held; curl is phased; libfoo's newer
	// version is only in backports, its security version is older.
	if c.Pending != 3 || c.PendingSecurity != 1 || !reflect.DeepEqual(c.Details, []string{"openssl"}) {
		t.Fatalf("pending = %d, security = %d %v", c.Pending, c.PendingSecurity, c.Details)
	}
	if c.Extra["held"] != "1" || c.Extra["phased"] != "1" || c.Extra["installed"] != "6" || c.Extra["lists_updated"] == "" {
		t.Fatalf("extra = %v", c.Extra)
	}

	p := r.UpdatePolicy
	if p == nil || !p.Installed || !p.UnattendedUpgrades || !p.TimersEnabled || p.AutoReboot || p.AutoRebootTime != "now" {
		t.Fatalf("policy = %+v", p)
	}
	if p.LastRun == nil || p.LastResult != "ok" || p.LastUpgraded != 2 || p.LastRun.Day() != 29 {
		t.Fatalf("last run = %v %q %d", p.LastRun, p.LastResult, p.LastUpgraded)
	}
	if len(p.Origins) != 3 {
		t.Fatalf("origins = %v", p.Origins)
	}

	rr := r.RebootRequired
	if rr == nil || !rr.Required || rr.Since == nil || !reflect.DeepEqual(rr.Packages, []string{"linux-image-6.8.0-90-generic", "linux-base"}) {
		t.Fatalf("reboot = %+v", rr)
	}
}

func TestCollectPolicyVariants(t *testing.T) {
	root := ubuntuRoot(t)
	write(t, root, aptConfDir+"/52local", `Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-Time "03:00";`)
	write(t, root, aptConfDir+"/99disable.dpkg-old", `APT::Periodic::Unattended-Upgrade "0";`)
	// Masked timer.
	os.Remove(filepath.Join(root, unitDir, "apt-daily-upgrade.timer"))
	if err := os.Symlink("/dev/null", filepath.Join(root, unitDir, "apt-daily-upgrade.timer")); err != nil {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(root, "run/reboot-required"))
	write(t, root, uuLog, "2026-11-29 06:12:03,123 INFO Starting unattended upgrades script\n2026-11-29 06:12:05,000 ERROR Cache has broken packages, exiting\n")

	var r report.Report
	if err := (Collector{FS: hostfs.New(root)}).Collect(context.Background(), &r); err != nil {
		t.Fatal(err)
	}
	p := r.UpdatePolicy
	if !p.UnattendedUpgrades {
		t.Fatal("ignored .dpkg-old file was read")
	}
	if !p.AutoReboot || p.AutoRebootTime != "03:00" || p.TimersEnabled || p.LastResult != "error" {
		t.Fatalf("policy = %+v", p)
	}
	if r.RebootRequired.Required {
		t.Fatal("reboot reported without the file")
	}
}

func TestCollectNonDebian(t *testing.T) {
	var r report.Report
	if err := (Collector{FS: hostfs.New(t.TempDir())}).Collect(context.Background(), &r); err != nil {
		t.Fatal(err)
	}
	if len(r.Components) != 0 || r.UpdatePolicy != nil {
		t.Fatalf("non-dpkg host produced data: %+v", r)
	}
}

func TestClassifyList(t *testing.T) {
	cases := map[string]struct{ ok, sec bool }{
		"archive.ubuntu.com_ubuntu_dists_noble_main_binary-amd64_Packages":                  {true, false},
		"se.archive.ubuntu.com_ubuntu_dists_noble-security_universe_binary-amd64_Packages":  {true, true},
		"deb.debian.org_debian-security_dists_bookworm-security_main_binary-arm64_Packages": {true, true},
		"esm.ubuntu.com_apps_ubuntu_dists_noble-apps-security_main_binary-amd64_Packages":   {true, true},
		"download.docker.com_linux_ubuntu_dists_noble_stable_binary-amd64_Packages.gz":      {true, false},
		"archive.ubuntu.com_ubuntu_dists_noble_InRelease":                                   {false, false},
		"archive.ubuntu.com_ubuntu_dists_noble_main_i18n_Translation-en":                    {false, false},
	}
	for name, want := range cases {
		lf, ok := classifyList(name)
		if ok != want.ok || lf.Security != want.sec {
			t.Errorf("%s: ok=%v sec=%v, want %v %v", name, ok, lf.Security, want.ok, want.sec)
		}
	}
}

func TestUnattendedLogTimezone(t *testing.T) {
	loc := time.FixedZone("CET", 3600)
	run, err := parseUnattendedLog(strings.NewReader("2026-11-29 06:12:03,123 INFO Starting unattended upgrades script\n"), loc)
	if err != nil || run == nil {
		t.Fatal(err)
	}
	if run.Start.Hour() != 5 || run.Result != "unknown" {
		t.Fatalf("run = %+v", run)
	}
}
