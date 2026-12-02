//go:build windows

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"os/user"
	"strings"
	"time"

	"github.com/Microsoft/go-winio"
)

// windowsPipeName derives a per-user, per-action Windows named pipe path
// (\\.\pipe\celo-menu-<user>-<hash>) so concurrent actions do not collide.
func windowsPipeName(actionKey string) string {
	uname := "user"
	if u, err := user.Current(); err == nil && u.Username != "" {
		uname = u.Username
	}
	// Sanitize domain\user to pipe-safe characters.
	uname = strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, uname)
	sum := sha256.Sum256([]byte(actionKey))
	return `\\.\pipe\celo-menu-` + uname + `-` + hex.EncodeToString(sum[:6])
}

// coalescePlatform batches concurrent Windows Explorer "%1" launches into a
// single primary invocation via a per-user Windows named pipe.
func coalescePlatform(ctx context.Context, actionKey string, files []string) ([]string, bool, error) {
	tr := PipeTransport{
		Listen: func(key string) (net.Listener, error) {
			return winio.ListenPipe(windowsPipeName(key), nil)
		},
		Dial: func(key string, timeout time.Duration) (net.Conn, error) {
			return winio.DialPipe(windowsPipeName(key), &timeout)
		},
	}
	return CoalesceFiles(ctx, actionKey, files, defaultCoalesceDebounce, defaultCoalesceMaxWait, tr)
}
