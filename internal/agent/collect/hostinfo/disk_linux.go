//go:build linux

package hostinfo

import (
	"math"
	"syscall"
)

// diskUsage returns the free share (percent, as an unprivileged user sees
// it) and the total and available bytes of the filesystem at path.
func diskUsage(path string) (pct float64, total, free uint64, err error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0, 0, err
	}
	if st.Blocks == 0 {
		return 0, 0, 0, nil
	}
	bs := uint64(st.Bsize) //nolint:gosec // G115: block size is positive
	pct = float64(st.Bavail) / float64(st.Blocks) * 100
	return math.Round(pct*10) / 10, st.Blocks * bs, st.Bavail * bs, nil
}
