//go:build windows

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/user"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

const (
	// defaultCoalesceDebounce is the idle window the primary instance waits
	// after the last sibling arrival before closing the pipe and running the batch.
	defaultCoalesceDebounce = 250 * time.Millisecond
	// defaultCoalesceMaxWait caps total coalescing delay when many files are selected.
	defaultCoalesceMaxWait = 1 * time.Second
)

// windowsPipeIdentity derives a per-SID, per-action Windows named pipe path
// (\\.\pipe\celo-menu-<sidHash>-<actionHash>) and returns the current user's
// SID so both listener ACLs and client owner verification bind to the user.
func windowsPipeIdentity(actionKey string) (pipeName, userSID string, err error) {
	u, err := user.Current()
	if err != nil || u == nil || u.Uid == "" {
		return "", "", fmt.Errorf("resolve current user SID: %w", err)
	}
	sidSum := sha256.Sum256([]byte(u.Uid))
	actSum := sha256.Sum256([]byte(actionKey))
	pipeName = `\\.\pipe\celo-menu-` + hex.EncodeToString(sidSum[:8]) + `-` + hex.EncodeToString(actSum[:6])
	return pipeName, u.Uid, nil
}

// verifyPipeOwner checks the opened pipe handle's owner SID against userSID to
// prevent local pipe-squatting attacks before forwarding file paths.
func verifyPipeOwner(conn net.Conn, userSID string) error {
	fdConn, ok := conn.(interface{ Fd() uintptr })
	if !ok {
		return os.ErrPermission
	}
	sd, err := windows.GetSecurityInfo(
		windows.Handle(fdConn.Fd()),
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION,
	)
	if err != nil || sd == nil {
		return os.ErrPermission
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return os.ErrPermission
	}
	wantSID, err := windows.StringToSid(userSID)
	if err != nil || wantSID == nil || !owner.Equals(wantSID) {
		return os.ErrPermission
	}
	return nil
}

// coalescePlatform batches concurrent Windows Explorer "%1" launches into a
// single primary invocation via an owner-restricted Windows named pipe.
func coalescePlatform(ctx context.Context, actionKey string, files []string) ([]string, bool, error) {
	pipeName, userSID, err := windowsPipeIdentity(actionKey)
	if err != nil {
		return nil, false, err
	}
	sddl := fmt.Sprintf("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;%s)", userSID)

	tr := PipeTransport{
		Listen: func(_ string) (net.Listener, error) {
			return winio.ListenPipe(pipeName, &winio.PipeConfig{
				SecurityDescriptor: sddl,
			})
		},
		Dial: func(_ string, timeout time.Duration) (net.Conn, error) {
			conn, err := winio.DialPipe(pipeName, &timeout)
			if err != nil {
				return nil, err
			}
			if err := verifyPipeOwner(conn, userSID); err != nil {
				_ = conn.Close()
				return nil, err
			}
			return conn, nil
		},
	}
	return CoalesceFiles(ctx, actionKey, files, defaultCoalesceDebounce, defaultCoalesceMaxWait, tr)
}
