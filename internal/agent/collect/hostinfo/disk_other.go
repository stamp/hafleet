//go:build !linux

package hostinfo

import "errors"

func diskUsage(string) (float64, uint64, uint64, error) {
	return 0, 0, 0, errors.New("disk usage only supported on linux")
}
