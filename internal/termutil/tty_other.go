//go:build !unix && !windows

package termutil

import "os"

func openControllingTTY() (*os.File, error) {
	return nil, ErrNoTerminal
}
