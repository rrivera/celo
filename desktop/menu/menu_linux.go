//go:build linux

package menu

import (
	"bytes"
	"cmp"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/rrivera/celo/internal/fileio"
)

const celoThunarPrefix = "celo-v2-"

// resolveXDGPaths returns the effective XDG data/config directories and
// executable lookup function, honoring any explicit overrides in opts.
func resolveXDGPaths(opts Options) (dataHome, configHome string, lookPath func(string) (string, error), err error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", "", nil, err
	}
	dataHome = cmp.Or(opts.XDGDataHome, os.Getenv("XDG_DATA_HOME"), filepath.Join(home, ".local", "share"))
	configHome = cmp.Or(opts.XDGConfigHome, os.Getenv("XDG_CONFIG_HOME"), filepath.Join(home, ".config"))
	lookPath = opts.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	return dataHome, configHome, lookPath, nil
}

// desktopExecCommand formats a FreeDesktop Exec value with proper double-quote
// escaping and a "--" separator before %F so filenames starting with '-' are
// never parsed as flags.
func desktopExecCommand(binPath string, args []string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range binPath {
		switch r {
		case '\\', '"', '`', '$':
			b.WriteByte('\\')
			b.WriteRune(r)
		case '%':
			b.WriteString("%%")
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	for _, a := range args {
		b.WriteByte(' ')
		b.WriteString(a)
	}
	b.WriteString(" -- %F")
	return b.String()
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// hasManager reports whether a Linux file manager is installed (on PATH or via
// an existing per-user configuration directory).
func hasManager(lookPath func(string) (string, error), bin, dir string) bool {
	if _, err := lookPath(bin); err == nil {
		return true
	}
	if dir != "" {
		if fi, err := os.Stat(dir); err == nil && fi.IsDir() {
			return true
		}
	}
	return false
}

// removeIfExists deletes path if present, distinguishing missing files from
// real removal errors.
func removeIfExists(path string) (bool, error) {
	if err := os.Remove(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// Install registers Celo context menu actions for all detected Linux file
// managers (Dolphin, Nemo, Nautilus, and Thunar) under per-user XDG paths.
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

	dataHome, configHome, lookPath, err := resolveXDGPaths(opts)
	if err != nil {
		return InstallReport{}, err
	}

	var rep InstallReport
	if hasManager(lookPath, "dolphin", filepath.Join(dataHome, "kio")) {
		if err := installDolphin(dataHome, binPath); err != nil {
			return rep, err
		}
		rep.Targets = append(rep.Targets, "dolphin")
	}
	if hasManager(lookPath, "nemo", filepath.Join(dataHome, "nemo")) {
		if err := installNemo(dataHome, binPath); err != nil {
			return rep, err
		}
		rep.Targets = append(rep.Targets, "nemo")
	}
	if hasManager(lookPath, "nautilus", filepath.Join(dataHome, "nautilus")) {
		if err := installNautilus(dataHome, binPath); err != nil {
			return rep, err
		}
		rep.Targets = append(rep.Targets, "nautilus")
	}
	if hasManager(lookPath, "thunar", filepath.Join(configHome, "Thunar")) {
		if err := installThunar(configHome, binPath); err != nil {
			return rep, err
		}
		rep.Targets = append(rep.Targets, "thunar")
	}
	return rep, nil
}

// Uninstall removes Celo context menu entries from Linux file managers while
// preserving all unrelated user entries.
func Uninstall(opts Options) (InstallReport, error) {
	dataHome, configHome, _, err := resolveXDGPaths(opts)
	if err != nil {
		return InstallReport{}, err
	}

	var rep InstallReport
	dolphinFile := filepath.Join(dataHome, "kio", "servicemenus", "celo.desktop")
	removed, err := removeIfExists(dolphinFile)
	if err != nil {
		return rep, err
	}
	if removed {
		rep.Targets = append(rep.Targets, "dolphin")
	}

	nemoRemoved := false
	for _, a := range DefaultActions() {
		p := filepath.Join(dataHome, "nemo", "actions", "celo-"+a.ID+".nemo_action")
		ok, err := removeIfExists(p)
		if err != nil {
			return rep, err
		}
		if ok {
			nemoRemoved = true
		}
	}
	if nemoRemoved {
		rep.Targets = append(rep.Targets, "nemo")
	}

	nautDir := filepath.Join(dataHome, "nautilus", "scripts", "Celo")
	if _, err := os.Stat(nautDir); err == nil {
		if err := os.RemoveAll(nautDir); err != nil {
			return rep, err
		}
		rep.Targets = append(rep.Targets, "nautilus")
	} else if !errors.Is(err, os.ErrNotExist) {
		return rep, err
	}

	if thunarRemoved, err := uninstallThunar(configHome); err != nil {
		return rep, err
	} else if thunarRemoved {
		rep.Targets = append(rep.Targets, "thunar")
	}

	return rep, nil
}

// installDolphin writes a KDE KIO service menu with all Celo actions under a
// "Celo" submenu.
func installDolphin(dataHome, binPath string) error {
	dir := filepath.Join(dataHome, "kio", "servicemenus")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}

	actions := DefaultActions()
	ids := make([]string, len(actions))
	for i, a := range actions {
		ids[i] = a.ID
	}

	var b strings.Builder
	b.WriteString("[Desktop Entry]\n")
	b.WriteString("Type=Service\n")
	b.WriteString("MimeType=application/octet-stream;all/allfiles;\n")
	b.WriteString("X-KDE-Submenu=Celo\n")
	b.WriteString("Actions=" + strings.Join(ids, ";") + ";\n\n")

	for _, a := range actions {
		fmt.Fprintf(&b, "[Desktop Action %s]\n", a.ID)
		fmt.Fprintf(&b, "Name=%s\n", a.Label)
		fmt.Fprintf(&b, "Exec=%s\n\n", desktopExecCommand(binPath, a.Args))
	}

	return os.WriteFile(filepath.Join(dir, "celo.desktop"), []byte(b.String()), 0o644)
}

// installNemo writes one .nemo_action file per Celo action for Cinnamon Nemo.
func installNemo(dataHome, binPath string) error {
	dir := filepath.Join(dataHome, "nemo", "actions")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}

	for _, a := range DefaultActions() {
		var b strings.Builder
		b.WriteString("[Nemo Action]\n")
		fmt.Fprintf(&b, "Name=Celo: %s\n", a.Label)
		fmt.Fprintf(&b, "Exec=%s\n", desktopExecCommand(binPath, a.Args))
		b.WriteString("Selection=notnone\n")
		b.WriteString("Extensions=nodirs;\n")
		if err := os.WriteFile(filepath.Join(dir, "celo-"+a.ID+".nemo_action"), []byte(b.String()), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// installNautilus creates executable shell scripts under Nautilus's Celo
// scripts submenu, forwarding selected file paths after "--".
func installNautilus(dataHome, binPath string) error {
	dir := filepath.Join(dataHome, "nautilus", "scripts", "Celo")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}

	quotedBin := shellSingleQuote(binPath)
	for _, a := range DefaultActions() {
		quotedArgs := make([]string, len(a.Args))
		for i, arg := range a.Args {
			quotedArgs[i] = shellSingleQuote(arg)
		}
		script := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
files=()
while IFS= read -r line; do
  [ -n "$line" ] && files+=("$line")
done <<< "${NAUTILUS_SCRIPT_SELECTED_FILE_PATHS:-}"
if [ "${#files[@]}" -gt 0 ]; then
  exec %s %s -- "${files[@]}"
fi
`, quotedBin, strings.Join(quotedArgs, " "))

		scriptPath := filepath.Join(dir, a.Label)
		if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
			return err
		}
	}
	return nil
}

// thunarActionsDoc models the root <actions> element of XFCE Thunar's uca.xml.
type thunarActionsDoc struct {
	// XMLName matches the <actions> root element.
	XMLName xml.Name `xml:"actions"`
	// Actions holds all <action> elements preserved verbatim by InnerXML.
	Actions []thunarRawAction `xml:"action"`
}

// thunarRawAction captures an individual Thunar <action> entry so unrelated
// user-defined actions are preserved byte-for-byte during edits.
type thunarRawAction struct {
	// UniqueID identifies Celo-managed actions via the celoThunarPrefix prefix.
	UniqueID string `xml:"unique-id"`
	// InnerXML holds the raw XML content inside the <action> element.
	InnerXML string `xml:",innerxml"`
}

// parseThunarUCA loads and parses Thunar's uca.xml, returning an empty
// document if the file does not exist yet.
func parseThunarUCA(path string) (thunarActionsDoc, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return thunarActionsDoc{}, nil
		}
		return thunarActionsDoc{}, err
	}
	var doc thunarActionsDoc
	if err := xml.Unmarshal(data, &doc); err != nil {
		return thunarActionsDoc{}, fmt.Errorf("parse %s: %w", path, err)
	}
	return doc, nil
}

// writeThunarUCA atomically writes Thunar's uca.xml so crashes or disk-full
// errors cannot truncate a user's existing custom actions.
func writeThunarUCA(path string, actions []thunarRawAction) error {
	var buf bytes.Buffer
	buf.WriteString(xml.Header)
	buf.WriteString("<actions>\n")
	for _, a := range actions {
		buf.WriteString("<action>")
		buf.WriteString(a.InnerXML)
		buf.WriteString("</action>\n")
	}
	buf.WriteString("</actions>\n")

	return fileio.AtomicWrite(context.Background(), path, 0o644, true, func(w io.Writer) error {
		_, err := w.Write(buf.Bytes())
		return err
	})
}

func escapeXMLText(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// installThunar merges Celo actions into Thunar's uca.xml idempotently while
// preserving all existing non-Celo user actions.
func installThunar(configHome, binPath string) error {
	dir := filepath.Join(configHome, "Thunar")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	ucaPath := filepath.Join(dir, "uca.xml")
	doc, err := parseThunarUCA(ucaPath)
	if err != nil {
		return err
	}

	var kept []thunarRawAction
	for _, a := range doc.Actions {
		if strings.HasPrefix(strings.TrimSpace(a.UniqueID), celoThunarPrefix) {
			continue
		}
		kept = append(kept, a)
	}

	for _, a := range DefaultActions() {
		uid := celoThunarPrefix + a.ID
		cmd := desktopExecCommand(binPath, a.Args)
		inner := fmt.Sprintf("\n\t<icon></icon>\n\t<name>Celo: %s</name>\n\t<submenu>Celo</submenu>\n\t<unique-id>%s</unique-id>\n\t<command>%s</command>\n\t<description>Celo %s</description>\n\t<patterns>*</patterns>\n\t<audio-files/>\n\t<image-files/>\n\t<other-files/>\n\t<text-files/>\n\t<video-files/>\n",
			escapeXMLText(a.Label),
			escapeXMLText(uid),
			escapeXMLText(cmd),
			escapeXMLText(a.Label),
		)
		kept = append(kept, thunarRawAction{UniqueID: uid, InnerXML: inner})
	}
	return writeThunarUCA(ucaPath, kept)
}

// uninstallThunar removes Celo-managed actions from Thunar's uca.xml while
// preserving all other custom actions.
func uninstallThunar(configHome string) (bool, error) {
	ucaPath := filepath.Join(configHome, "Thunar", "uca.xml")
	if _, err := os.Stat(ucaPath); errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	doc, err := parseThunarUCA(ucaPath)
	if err != nil {
		return false, err
	}

	var kept []thunarRawAction
	removed := false
	for _, a := range doc.Actions {
		if strings.HasPrefix(strings.TrimSpace(a.UniqueID), celoThunarPrefix) {
			removed = true
			continue
		}
		kept = append(kept, a)
	}
	if !removed {
		return false, nil
	}
	return true, writeThunarUCA(ucaPath, kept)
}
