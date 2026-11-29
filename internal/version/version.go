// Package version holds build information, set with -ldflags at build time:
//
//	-X github.com/stamp/hafleet/internal/version.Version=1.2.3
//	-X github.com/stamp/hafleet/internal/version.Commit=abc123
package version

var (
	Version = "dev"
	Commit  = "unknown"
)
