package menu

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestDefaultActionsAndWindowsCommandFormatting(t *testing.T) {
	actions := DefaultActions()
	if len(actions) != 6 {
		t.Fatalf("len(DefaultActions) = %d, want 6", len(actions))
	}

	got := FormatWindowsCommand(`C:\Program Files\Celo\celo-menu.exe`, []string{"encrypt", "-rm-source"})
	want := `"C:\Program Files\Celo\celo-menu.exe" encrypt -rm-source "%1"`
	if got != want {
		t.Fatalf("FormatWindowsCommand:\ngot  %s\nwant %s", got, want)
	}
}

func TestLinuxMenuInstallIdempotencyAndSpaces(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux-only menu filesystem test")
	}

	tmp := t.TempDir()
	dataHome := filepath.Join(tmp, "data")
	configHome := filepath.Join(tmp, "config")
	thunarDir := filepath.Join(configHome, "Thunar")
	if err := os.MkdirAll(thunarDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Pre-existing Thunar uca.xml with a custom user action (Review Focus #4).
	const existingUCA = `<?xml version="1.0" encoding="UTF-8"?>
<actions>
<action>
	<icon>utilities-terminal</icon>
	<name>Open Terminal Here</name>
	<unique-id>user-custom-1</unique-id>
	<command>exo-open --working-directory %f --launch TerminalEmulator</command>
	<description>Custom user action</description>
	<patterns>*</patterns>
	<directories/>
</action>
</actions>
`
	ucaPath := filepath.Join(thunarDir, "uca.xml")
	if err := os.WriteFile(ucaPath, []byte(existingUCA), 0o644); err != nil {
		t.Fatal(err)
	}

	binWithSpaces := "/tmp/My Celo Tools/celo-menu"
	opts := Options{
		MenuBinaryPath: binWithSpaces,
		XDGDataHome:    dataHome,
		XDGConfigHome:  configHome,
		LookPath: func(name string) (string, error) {
			return "/usr/bin/" + name, nil
		},
	}

	// Install twice to verify idempotency.
	rep1, err := Install(opts)
	if err != nil {
		t.Fatalf("Install #1: %v", err)
	}
	if len(rep1.Targets) != 4 {
		t.Fatalf("Targets = %v, want 4 (dolphin, nemo, nautilus, thunar)", rep1.Targets)
	}
	if _, err := Install(opts); err != nil {
		t.Fatalf("Install #2: %v", err)
	}

	// Dolphin servicemenu checks.
	dolphinFile := filepath.Join(dataHome, "kio", "servicemenus", "celo.desktop")
	dolphinData, err := os.ReadFile(dolphinFile)
	if err != nil {
		t.Fatalf("read dolphin desktop: %v", err)
	}
	if !strings.Contains(string(dolphinData), `"`+binWithSpaces+`" encrypt -rm-source %F`) {
		t.Fatalf("dolphin desktop missing quoted binary path:\n%s", string(dolphinData))
	}

	// Nemo actions checks.
	nemoFile := filepath.Join(dataHome, "nemo", "actions", "celo-05obfuscate.nemo_action")
	nemoData, err := os.ReadFile(nemoFile)
	if err != nil {
		t.Fatalf("read nemo action: %v", err)
	}
	if !strings.Contains(string(nemoData), `"`+binWithSpaces+`" obfuscate %F`) {
		t.Fatalf("nemo action missing quoted binary path:\n%s", string(nemoData))
	}

	// Nautilus script checks (executable + quoted path).
	nautScript := filepath.Join(dataHome, "nautilus", "scripts", "Celo", "Encrypt (delete source)")
	nautInfo, err := os.Stat(nautScript)
	if err != nil {
		t.Fatalf("stat nautilus script: %v", err)
	}
	if nautInfo.Mode().Perm()&0o111 == 0 {
		t.Fatalf("nautilus script is not executable: %o", nautInfo.Mode().Perm())
	}
	nautData, _ := os.ReadFile(nautScript)
	if !strings.Contains(string(nautData), "'"+binWithSpaces+"'") {
		t.Fatalf("nautilus script missing shell-quoted binary path:\n%s", string(nautData))
	}

	// Thunar uca.xml checks: custom action preserved + no duplicate Celo entries after 2 installs.
	ucaAfterInstall, err := os.ReadFile(ucaPath)
	if err != nil {
		t.Fatal(err)
	}
	ucaStr := string(ucaAfterInstall)
	if !strings.Contains(ucaStr, "Open Terminal Here") || !strings.Contains(ucaStr, "<directories/>") {
		t.Fatalf("existing Thunar action was damaged:\n%s", ucaStr)
	}
	if count := strings.Count(ucaStr, "celo-v2-01encrypt"); count != 1 {
		t.Fatalf("expected 1 celo-v2-01encrypt in uca.xml after 2 installs, got %d", count)
	}

	// Uninstall removes all Celo entries while preserving Open Terminal Here.
	if _, err := Uninstall(opts); err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	if _, err := os.Stat(dolphinFile); !os.IsNotExist(err) {
		t.Fatalf("dolphin desktop not removed")
	}
	if _, err := os.Stat(nemoFile); !os.IsNotExist(err) {
		t.Fatalf("nemo action not removed")
	}
	if _, err := os.Stat(nautScript); !os.IsNotExist(err) {
		t.Fatalf("nautilus script not removed")
	}
	ucaAfterUninstall, err := os.ReadFile(ucaPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(ucaAfterUninstall), "Open Terminal Here") {
		t.Fatalf("existing Thunar action lost on uninstall:\n%s", string(ucaAfterUninstall))
	}
	if strings.Contains(string(ucaAfterUninstall), "celo-v2-") {
		t.Fatalf("celo entries remained in uca.xml after uninstall:\n%s", string(ucaAfterUninstall))
	}
}

func TestRootPackageHasZeroDesktopDeps(t *testing.T) {
	cmd := exec.Command("go", "list", "-deps", "github.com/rrivera/celo")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps: %v\n%s", err, string(out))
	}
	for _, forbidden := range []string{"desktop", "zenity", "go-winio", "golang.org/x/term"} {
		if strings.Contains(string(out), forbidden) {
			t.Fatalf("root celo package transitively imports forbidden dependency %q", forbidden)
		}
	}
}
