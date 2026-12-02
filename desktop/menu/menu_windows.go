//go:build windows

package menu

import (
	"errors"

	"golang.org/x/sys/windows/registry"
)

// winMenuRoot is the per-user HKCU Registry key for Explorer's "Celo" submenu
// (requires no Administrator privileges).
const winMenuRoot = `Software\Classes\*\shell\Celo`

// Install registers the per-user cascading Celo submenu in HKCU Registry.
func Install(opts Options) (InstallReport, error) {
	binPath := opts.MenuBinaryPath
	if binPath == "" {
		var err error
		binPath, err = ResolveMenuBinaryPath()
		if err != nil {
			return InstallReport{}, err
		}
	}

	rootKey, _, err := registry.CreateKey(registry.CURRENT_USER, winMenuRoot, registry.SET_VALUE|registry.CREATE_SUB_KEY)
	if err != nil {
		return InstallReport{}, err
	}
	if err := rootKey.SetStringValue("MUIVerb", "Celo"); err != nil {
		_ = rootKey.Close()
		return InstallReport{}, err
	}
	if err := rootKey.SetStringValue("SubCommands", ""); err != nil {
		_ = rootKey.Close()
		return InstallReport{}, err
	}
	_ = rootKey.Close()

	for _, a := range DefaultActions() {
		actionPath := winMenuRoot + `\shell\` + a.ID
		ak, _, err := registry.CreateKey(registry.CURRENT_USER, actionPath, registry.SET_VALUE|registry.CREATE_SUB_KEY)
		if err != nil {
			return InstallReport{}, err
		}
		if err := ak.SetStringValue("MUIVerb", a.Label); err != nil {
			_ = ak.Close()
			return InstallReport{}, err
		}
		_ = ak.Close()

		cmdKey, _, err := registry.CreateKey(registry.CURRENT_USER, actionPath+`\command`, registry.SET_VALUE)
		if err != nil {
			return InstallReport{}, err
		}
		if err := cmdKey.SetStringValue("", FormatWindowsCommand(binPath, a.Args)); err != nil {
			_ = cmdKey.Close()
			return InstallReport{}, err
		}
		_ = cmdKey.Close()
	}

	return InstallReport{Targets: []string{"windows-explorer-hkcu"}}, nil
}

// Uninstall deletes the per-user Celo context menu keys from HKCU Registry.
// Keys are removed bottom-up because Windows Registry requires leaf keys to be
// deleted before their parent keys.
func Uninstall(_ Options) (InstallReport, error) {
	removed := false
	for _, a := range DefaultActions() {
		actionPath := winMenuRoot + `\shell\` + a.ID
		_ = registry.DeleteKey(registry.CURRENT_USER, actionPath+`\command`)
		if err := registry.DeleteKey(registry.CURRENT_USER, actionPath); err == nil {
			removed = true
		}
	}
	_ = registry.DeleteKey(registry.CURRENT_USER, winMenuRoot+`\shell`)
	if err := registry.DeleteKey(registry.CURRENT_USER, winMenuRoot); err == nil {
		removed = true
	} else if !errors.Is(err, registry.ErrNotExist) {
		return InstallReport{}, err
	}

	if !removed {
		return InstallReport{}, nil
	}
	return InstallReport{Targets: []string{"windows-explorer-hkcu"}}, nil
}
