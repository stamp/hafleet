//go:build !linux

package hostinfo

import "errors"

func diskFreePct(string) (float64, error) {
	return 0, errors.New("disk usage only supported on linux")
}
