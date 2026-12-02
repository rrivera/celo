//go:build !windows

package main

import "context"

// coalescePlatform is a pass-through on non-Windows platforms where unit tests
// invoke RunMenuAction directly with a full file list.
func coalescePlatform(_ context.Context, _ string, files []string) ([]string, bool, error) {
	return dedupePaths(files), true, nil
}
