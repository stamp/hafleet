// Package hostinfo collects basic facts about a Linux host: hostname, OS
// release, kernel, uptime and free disk space.
//
// The agent normally runs in a container with the host's root file system
// mounted read-only at Root (e.g. /host). /proc is the container's own, but
// kernel version and uptime are shared with the host.
package hostinfo

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/stamp/hafleet/internal/agent/hostfs"
	"github.com/stamp/hafleet/internal/report"
)

// Collector implements collect.Collector.
type Collector struct {
	Root     string // host root, "/" when not in a container
	ProcRoot string // usually "/proc"
}

func (Collector) Name() string { return "hostinfo" }

func (c Collector) fs() hostfs.FS { return hostfs.New(c.Root) }

func (c Collector) Collect(_ context.Context, r *report.Report) error {
	var errs []error

	r.Host.Hostname = c.hostname()
	r.Host.Arch = runtime.GOARCH

	osr, err := c.readOSRelease("/etc/os-release")
	if errors.Is(err, os.ErrNotExist) {
		osr, err = c.readOSRelease("/usr/lib/os-release")
	}
	if err != nil {
		errs = append(errs, fmt.Errorf("os-release: %w", err))
	} else {
		r.Host.OS, r.Host.OSID, r.Host.OSVersion = osr["PRETTY_NAME"], osr["ID"], osr["VERSION_ID"]
		r.Components = append(r.Components, report.Component{
			Type: report.ComponentOS, Name: osr["ID"], Installed: osr["VERSION_ID"],
			Extra: nonEmpty(map[string]string{"codename": osr["VERSION_CODENAME"]}),
		})
	}

	if b, err := os.ReadFile(filepath.Join(c.ProcRoot, "sys/kernel/osrelease")); err != nil {
		errs = append(errs, fmt.Errorf("kernel: %w", err))
	} else {
		r.Host.Kernel = strings.TrimSpace(string(b))
		r.Components = append(r.Components, report.Component{
			Type: report.ComponentKernel, Name: "linux", Installed: r.Host.Kernel,
		})
	}

	if b, err := os.ReadFile(filepath.Join(c.ProcRoot, "uptime")); err != nil {
		errs = append(errs, fmt.Errorf("uptime: %w", err))
	} else if f := strings.Fields(string(b)); len(f) > 0 {
		if secs, err := strconv.ParseFloat(f[0], 64); err == nil {
			r.Host.UptimeSeconds = int64(secs)
		}
	}

	if pct, total, free, err := diskUsage(c.Root); err != nil {
		errs = append(errs, fmt.Errorf("disk: %w", err))
	} else {
		r.Health.DiskFreePct = &pct
		r.Health.DiskTotalBytes, r.Health.DiskFreeBytes = total, free
	}
	return errors.Join(errs...)
}

func (c Collector) hostname() string {
	if b, err := c.fs().ReadFile("/etc/hostname"); err == nil {
		if h := strings.TrimSpace(string(b)); h != "" {
			return h
		}
	}
	h, _ := os.Hostname()
	return h
}

func (c Collector) readOSRelease(p string) (map[string]string, error) {
	f, err := c.fs().Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ParseOSRelease(f)
}

// ParseOSRelease parses an os-release file into a map.
func ParseOSRelease(f io.Reader) (map[string]string, error) {
	out := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if uq, err := strconv.Unquote(v); err == nil {
			v = uq
		} else {
			v = strings.Trim(v, `"'`)
		}
		out[k] = v
	}
	return out, sc.Err()
}

func nonEmpty(m map[string]string) map[string]string {
	for k, v := range m {
		if v == "" {
			delete(m, k)
		}
	}
	if len(m) == 0 {
		return nil
	}
	return m
}
