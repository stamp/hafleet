package agent

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// HostExcludes are paths (relative to the scanned root) left out of host
// SBOMs: virtual file systems, container storage (images are scanned on
// the server), user data and caches.
var HostExcludes = []string{
	"./proc/**", "./sys/**", "./dev/**", "./run/**", "./tmp/**",
	"./var/lib/docker/**", "./var/lib/containers/**", "./var/lib/containerd/**",
	"./home/**", "./root/**", "./mnt/**", "./media/**", "./srv/**", "./snap/**",
	"./var/log/**", "./var/cache/**", "./var/tmp/**", "./lost+found/**",
}

// SyftHostSBOM returns an SBOM function that scans root with syft.
func SyftHostSBOM(bin, root string) func(context.Context) ([]byte, error) {
	if bin == "" {
		bin = "syft"
	}
	return func(ctx context.Context) ([]byte, error) {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Hour)
		defer cancel()
		args := []string{"dir:" + root, "-o", "cyclonedx-json", "-q"}
		for _, e := range HostExcludes {
			args = append(args, "--exclude", e)
		}
		cmd := exec.CommandContext(ctx, bin, args...) //nolint:gosec // G204: fixed binary and arguments from configuration
		cmd.Env = append(cmd.Environ(), "SYFT_CHECK_FOR_APP_UPDATE=false")
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Run(); err != nil {
			msg := strings.TrimSpace(stderr.String())
			if len(msg) > 300 {
				msg = msg[:300]
			}
			return nil, fmt.Errorf("syft: %w: %s", err, msg)
		}
		return stdout.Bytes(), nil
	}
}
