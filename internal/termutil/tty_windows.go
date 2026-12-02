//go:build windows

package termutil

import "os"

// openControllingTTY opens CONIN$ so interactive prompts still work when stdin
// is redirected on Windows.
func openControllingTTY() (*os.File, error) {
	f, err := os.OpenFile("CONIN$", os.O_RDWR, 0)
	if err != nil {
		return nil, ErrNoTerminal
	}
	return f, nil
}
