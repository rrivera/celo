//go:build !windows

package main

import "context"

func coalescePlatform(_ context.Context, _ string, files []string) ([]string, bool, error) {
	return dedupePaths(files), true, nil
}
