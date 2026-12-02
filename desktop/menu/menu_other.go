//go:build !linux && !windows

package menu

// Install returns ErrUnsupportedOS on platforms without context menu registration.
func Install(_ Options) (InstallReport, error) {
	return InstallReport{}, ErrUnsupportedOS
}

// Uninstall returns ErrUnsupportedOS on platforms without context menu registration.
func Uninstall(_ Options) (InstallReport, error) {
	return InstallReport{}, ErrUnsupportedOS
}
