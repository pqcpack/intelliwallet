//go:build !unix && !windows

package agentsync

import "errors"

func diskSpace(string) (uint64, uint64, error) {
	return 0, 0, errors.New("disk space query not supported on this platform")
}
