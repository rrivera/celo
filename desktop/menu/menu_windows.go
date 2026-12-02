//go:build windows

package menu

import (
	"errors"

	"golang.org/x/sys/windows/registry"
)

// winMenuRoot is the per-user HKCU Registry key for Explorer's "Celo" submenu
// (requires no Administrator privileges).
const winMenuRoot = `Software\Classes\*\shell\Celo`

// deleteKeyTree recursively enumerates and removes path and all of its child
// subkeys bottom-up under root. It returns removed=false and nil error if path
// does not exist.
func deleteKeyTree(root registry.Key, path string) (bool, error) {
	k, err := registry.OpenKey(root, path, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	children, readErr := k.ReadSubKeyNames(-1)
	_ = k.Close()
	if readErr != nil {
		return false, readErr
	}

	for _, child := range children {
		if _, err := deleteKeyTree(root, path+`\`+child); err != nil {
			return false, err
		}
	}

	if err := registry.DeleteKey(root, path); err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// Install registers the per-user cascading Celo submenu in HKCU Registry.
// Partial keys are rolled back if any step fails.
func Install(opts Options) (InstallReport, error) {
	var (
		binPath string
		err     error
	)
	if opts.MenuBinaryPath == "" {
		binPath, err = ResolveMenuBinaryPath()
	} else {
		binPath, err = ValidateMenuBinaryPath(opts.MenuBinaryPath)
	}
	if err != nil {
		return InstallReport{}, err
	}

	rollback := func() {
		_, _ = deleteKeyTree(registry.CURRENT_USER, winMenuRoot)
	}

	rootKey, _, err := registry.CreateKey(registry.CURRENT_USER, winMenuRoot, registry.SET_VALUE|registry.CREATE_SUB_KEY)
	if err != nil {
		return InstallReport{}, err
	}
	if err := rootKey.SetStringValue("MUIVerb", "Celo"); err != nil {
		_ = rootKey.Close()
		rollback()
		return InstallReport{}, err
	}
	if err := rootKey.SetStringValue("SubCommands", ""); err != nil {
		_ = rootKey.Close()
		rollback()
		return InstallReport{}, err
	}
	if err := rootKey.Close(); err != nil {
		rollback()
		return InstallReport{}, err
	}

	for _, a := range DefaultActions() {
		actionPath := winMenuRoot + `\shell\` + a.ID
		ak, _, err := registry.CreateKey(registry.CURRENT_USER, actionPath, registry.SET_VALUE|registry.CREATE_SUB_KEY)
		if err != nil {
			rollback()
			return InstallReport{}, err
		}
		if err := ak.SetStringValue("MUIVerb", a.Label); err != nil {
			_ = ak.Close()
			rollback()
			return InstallReport{}, err
		}
		if err := ak.Close(); err != nil {
			rollback()
			return InstallReport{}, err
		}

		cmdKey, _, err := registry.CreateKey(registry.CURRENT_USER, actionPath+`\command`, registry.SET_VALUE)
		if err != nil {
			rollback()
			return InstallReport{}, err
		}
		if err := cmdKey.SetStringValue("", FormatWindowsCommand(binPath, a.Args)); err != nil {
			_ = cmdKey.Close()
			rollback()
			return InstallReport{}, err
		}
		if err := cmdKey.Close(); err != nil {
			rollback()
			return InstallReport{}, err
		}
	}

	return InstallReport{Targets: []string{"windows-explorer-hkcu"}}, nil
}

// Uninstall recursively deletes the per-user Celo context menu keys from HKCU
// Registry, including any legacy or custom subkeys under winMenuRoot.
func Uninstall(_ Options) (InstallReport, error) {
	removed, err := deleteKeyTree(registry.CURRENT_USER, winMenuRoot)
	if err != nil {
		return InstallReport{}, err
	}
	if !removed {
		return InstallReport{}, nil
	}
	return InstallReport{Targets: []string{"windows-explorer-hkcu"}}, nil
}
