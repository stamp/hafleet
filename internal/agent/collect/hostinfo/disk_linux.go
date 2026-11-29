//go:build linux

package hostinfo

import (
	"math"
	"syscall"
)

func diskFreePct(path string) (float64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, err
	}
	if st.Blocks == 0 {
		return 0, nil
	}
	pct := float64(st.Bavail) / float64(st.Blocks) * 100
	return math.Round(pct*10) / 10, nil
}
