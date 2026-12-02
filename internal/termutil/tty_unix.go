//go:build unix

package termutil

import "os"

// openControllingTTY opens /dev/tty so interactive prompts still work when
// stdin is redirected (for example, under xargs or a pipeline).
func openControllingTTY() (*os.File, error) {
	f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, ErrNoTerminal
	}
	return f, nil
}
