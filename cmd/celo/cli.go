package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/rrivera/celo"
	"github.com/rrivera/celo/desktop/menu"
	"github.com/rrivera/celo/internal/fileio"
	"github.com/rrivera/celo/internal/termutil"
)

const exitInterrupted = 130

const usageText = `celo - file encryption and fast in-place obfuscation

Usage:
  celo <command> [flags] <file|glob...>

Commands:
  encrypt, e       Encrypt file(s) with streaming AES-256-GCM (.celo)
  decrypt, d       Decrypt .celo file(s)
  obfuscate, o     Fast in-place sparse obfuscation for large files (.celob)
  unobfuscate, u   Reverse in-place obfuscation
  keygen, k        Generate a portable 32-byte keyfile
  install-menu     Install right-click context menu (Linux & Windows)
  uninstall-menu   Remove right-click context menu (Linux & Windows)
  version, v       Show version information

Run "celo <command> -h" for command-specific flags.
`

// Run executes the CLI and returns the process exit code.
func Run(ctx context.Context, args []string, env func(string) string, stdout, stderr io.Writer, readPass termutil.PasswordReader) int {
	if len(args) == 0 {
		_, _ = fmt.Fprint(stderr, usageText)
		return 2
	}

	cmd := args[0]
	rest := args[1:]

	switch cmd {
	case "-h", "--help", "help":
		_, _ = fmt.Fprint(stdout, usageText)
		return 0
	case "version", "v":
		_, _ = fmt.Fprintf(stdout, "celo %s\n", version)
		return 0
	case "encrypt", "e":
		return runEncrypt(ctx, rest, env, stdout, stderr, readPass)
	case "decrypt", "d":
		return runDecrypt(ctx, rest, env, stdout, stderr, readPass)
	case "obfuscate", "o":
		return runObfuscate(ctx, rest, env, stdout, stderr, readPass)
	case "unobfuscate", "u":
		return runUnobfuscate(ctx, rest, env, stdout, stderr, readPass)
	case "keygen", "k":
		return runKeygen(rest, stdout, stderr)
	case "install-menu":
		return runInstallMenu(rest, stdout, stderr)
	case "uninstall-menu":
		return runUninstallMenu(rest, stdout, stderr)
	case "worker":
		return runWorker(ctx, rest, env, os.Stdin, stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "unknown command: %s\n\n%s", cmd, usageText)
		return 2
	}
}

// normalizeFlagArgs moves flags that appear after positional file arguments to
// the front so standard flag.FlagSet parses both "celo e -ow f" and "celo e f -ow".
// Any "--" terminator is stripped and re-inserted cleanly between flags and
// positional arguments so filenames starting with '-' are preserved without
// leaking "--" into fs.Args().
func normalizeFlagArgs(args []string, boolFlags map[string]bool) []string {
	var flags, positional []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			name := strings.TrimLeft(a, "-")
			if strings.Contains(name, "=") {
				flags = append(flags, a)
				continue
			}
			flags = append(flags, a)
			if !boolFlags[name] && name != "h" && name != "help" && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		} else {
			positional = append(positional, a)
		}
	}
	if len(positional) == 0 {
		return flags
	}
	out := make([]string, 0, len(flags)+1+len(positional))
	out = append(out, flags...)
	out = append(out, "--")
	out = append(out, positional...)
	return out
}

// flagWasSet reports whether flag name was explicitly passed on the command line,
// distinguishing an explicit -ext "" from the default flag value.
func flagWasSet(fs *flag.FlagSet, name string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}

// runEncrypt parses flags and encrypts all matched files with streaming AES-256-GCM.
func runEncrypt(ctx context.Context, args []string, env func(string) string, stdout, stderr io.Writer, readPass termutil.PasswordReader) int {
	fs := flag.NewFlagSet("encrypt", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		cf           credFlags
		overwrite    bool
		removeSource bool
		ext          string
		exclude      string
	)
	fs.StringVar(&cf.keyPath, "key", "", "Path to keyfile")
	fs.BoolVar(&cf.phrase, "phrase", false, "Prompt for passphrase (overrides CELO_KEY_FILE)")
	fs.StringVar(&cf.phraseEnv, "phrase-env", "", "Environment variable containing passphrase")
	fs.BoolVar(&cf.noConfirm, "nc", false, "Skip passphrase confirmation")
	fs.BoolVar(&overwrite, "ow", false, "Overwrite existing output file")
	fs.BoolVar(&removeSource, "rm-source", false, "Delete source file after successful encryption")
	fs.StringVar(&ext, "ext", celo.DefaultEncryptExt, "Output file extension (empty disables renaming)")
	fs.StringVar(&exclude, "exclude", "*.celo", "Glob pattern to exclude")

	norm := normalizeFlagArgs(args, map[string]bool{"phrase": true, "nc": true, "ow": true, "rm-source": true})
	if err := fs.Parse(norm); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if err := cf.validateExclusive(); err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	if err := fileio.ValidateExtension(ext); err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	if fs.NArg() == 0 {
		_, _ = fmt.Fprintln(stderr, "error: at least one file or glob pattern is required")
		return 2
	}

	files, inputErrs := fileio.ResolveInputs(fs.Args(), exclude)
	failed := len(inputErrs)
	for _, err := range inputErrs {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
	}
	if len(files) == 0 {
		if failed > 0 {
			return 1
		}
		_, _ = fmt.Fprintln(stdout, "0 file(s) matched.")
		return 0
	}

	cred, err := resolveEncryptCredential(cf, env, stderr, readPass)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return exitInterrupted
		}
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	defer cred.Wipe()

	opts := celo.FileOptions{
		Extension:    ext,
		HasCustomExt: flagWasSet(fs, "ext"),
		Overwrite:    overwrite,
		RemoveSource: removeSource,
	}

	var succeeded []string
	for _, f := range files {
		if ctx.Err() != nil {
			printInterruptedSummary(stdout, stderr, "encrypted", succeeded, failed)
			return exitInterrupted
		}
		outPath, err := celo.EncryptFile(ctx, f, cred, opts)
		if err != nil {
			if errors.Is(err, context.Canceled) {
				printInterruptedSummary(stdout, stderr, "encrypted", succeeded, failed)
				return exitInterrupted
			}
			failed++
			_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
			continue
		}
		succeeded = append(succeeded, outPath)
	}

	printSummary(stdout, "encrypted", succeeded, failed)
	if failed > 0 {
		return 1
	}
	return 0
}

// runDecrypt parses flags, pre-scans CELO v2 headers so each detected KeyMode
// is resolved at most once, and decrypts all matched files.
func runDecrypt(ctx context.Context, args []string, env func(string) string, stdout, stderr io.Writer, readPass termutil.PasswordReader) int {
	fs := flag.NewFlagSet("decrypt", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		cf           credFlags
		overwrite    bool
		removeSource bool
		ext          string
		exclude      string
	)
	fs.StringVar(&cf.keyPath, "key", "", "Path to keyfile")
	fs.BoolVar(&cf.phrase, "phrase", false, "Prompt for passphrase (overrides CELO_KEY_FILE)")
	fs.StringVar(&cf.phraseEnv, "phrase-env", "", "Environment variable containing passphrase")
	fs.BoolVar(&overwrite, "ow", false, "Overwrite existing output file")
	fs.BoolVar(&removeSource, "rm-source", false, "Delete source file after successful decryption")
	fs.StringVar(&ext, "ext", celo.DefaultEncryptExt, "Encrypted file extension to strip")
	fs.StringVar(&exclude, "exclude", "", "Glob pattern to exclude")

	norm := normalizeFlagArgs(args, map[string]bool{"phrase": true, "ow": true, "rm-source": true})
	if err := fs.Parse(norm); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if err := cf.validateExclusive(); err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	if err := fileio.ValidateExtension(ext); err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	if fs.NArg() == 0 {
		_, _ = fmt.Fprintln(stderr, "error: at least one file or glob pattern is required")
		return 2
	}

	files, inputErrs := fileio.ResolveInputs(fs.Args(), exclude)
	failed := len(inputErrs)
	for _, err := range inputErrs {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
	}
	if len(files) == 0 {
		if failed > 0 {
			return 1
		}
		_, _ = fmt.Fprintln(stdout, "0 file(s) matched.")
		return 0
	}

	// Pre-scan headers so each detected KeyMode is resolved at most once.
	modes := make(map[string]celo.KeyMode, len(files))
	neededModes := make(map[celo.KeyMode]bool)
	var validFiles []string
	for _, f := range files {
		if ctx.Err() != nil {
			printInterruptedSummary(stdout, stderr, "decrypted", nil, failed)
			return exitInterrupted
		}
		hdr, err := celo.PeekEncryptHeader(f)
		if err != nil {
			failed++
			_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
			continue
		}
		modes[f] = hdr.KeyMode
		neededModes[hdr.KeyMode] = true
		validFiles = append(validFiles, f)
	}

	creds := make(map[celo.KeyMode]celo.Credential, len(neededModes))
	credErrs := make(map[celo.KeyMode]error)
	defer func() {
		for k, c := range creds {
			c.Wipe()
			delete(creds, k)
		}
	}()
	for _, m := range []celo.KeyMode{celo.KeyModeKeyFile, celo.KeyModePhrase} {
		if !neededModes[m] {
			continue
		}
		if ctx.Err() != nil {
			printInterruptedSummary(stdout, stderr, "decrypted", nil, failed)
			return exitInterrupted
		}
		c, err := resolveModeCredential(m, cf, env, stderr, readPass)
		if err != nil {
			if errors.Is(err, context.Canceled) {
				printInterruptedSummary(stdout, stderr, "decrypted", nil, failed)
				return exitInterrupted
			}
			credErrs[m] = err
			_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
			continue
		}
		creds[m] = c
	}

	opts := celo.FileOptions{
		Extension:    ext,
		HasCustomExt: flagWasSet(fs, "ext"),
		Overwrite:    overwrite,
		RemoveSource: removeSource,
	}

	var succeeded []string
	for _, f := range validFiles {
		if ctx.Err() != nil {
			printInterruptedSummary(stdout, stderr, "decrypted", succeeded, failed)
			return exitInterrupted
		}
		m := modes[f]
		if credErrs[m] != nil {
			failed++
			continue
		}
		outPath, err := celo.DecryptFile(ctx, f, creds[m], opts)
		if err != nil {
			if errors.Is(err, context.Canceled) {
				printInterruptedSummary(stdout, stderr, "decrypted", succeeded, failed)
				return exitInterrupted
			}
			failed++
			_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
			continue
		}
		succeeded = append(succeeded, outPath)
	}

	printSummary(stdout, "decrypted", succeeded, failed)
	if failed > 0 {
		return 1
	}
	return 0
}

// runObfuscate parses flags and performs in-place sparse obfuscation on all matched files.
func runObfuscate(ctx context.Context, args []string, env func(string) string, stdout, stderr io.Writer, readPass termutil.PasswordReader) int {
	fs := flag.NewFlagSet("obfuscate", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		cf        credFlags
		overwrite bool
		ext       string
		exclude   string
	)
	fs.StringVar(&cf.keyPath, "key", "", "Path to keyfile (enables keyed obfuscation; CELO_KEY_FILE is ignored by default)")
	fs.BoolVar(&cf.phrase, "phrase", false, "Prompt for passphrase (enables keyed obfuscation)")
	fs.StringVar(&cf.phraseEnv, "phrase-env", "", "Environment variable containing passphrase")
	fs.BoolVar(&cf.noConfirm, "nc", false, "Skip passphrase confirmation")
	fs.BoolVar(&overwrite, "ow", false, "Overwrite existing destination file")
	fs.StringVar(&ext, "ext", celo.DefaultObfuscateExt, "Output file extension (empty disables renaming)")
	fs.StringVar(&exclude, "exclude", "*.celob", "Glob pattern to exclude")

	norm := normalizeFlagArgs(args, map[string]bool{"phrase": true, "nc": true, "ow": true})
	if err := fs.Parse(norm); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if err := cf.validateExclusive(); err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	if err := fileio.ValidateExtension(ext); err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	if fs.NArg() == 0 {
		_, _ = fmt.Fprintln(stderr, "error: at least one file or glob pattern is required")
		return 2
	}

	files, inputErrs := fileio.ResolveInputs(fs.Args(), exclude)
	failed := len(inputErrs)
	for _, err := range inputErrs {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
	}
	if len(files) == 0 {
		if failed > 0 {
			return 1
		}
		_, _ = fmt.Fprintln(stdout, "0 file(s) matched.")
		return 0
	}

	cred, err := resolveObfuscateCredential(cf, env, stderr, readPass)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return exitInterrupted
		}
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	defer cred.Wipe()

	opts := celo.ObfuscateOptions{
		Extension:    ext,
		HasCustomExt: flagWasSet(fs, "ext"),
		Overwrite:    overwrite,
	}

	var succeeded []string
	for _, f := range files {
		if ctx.Err() != nil {
			printInterruptedSummary(stdout, stderr, "obfuscated", succeeded, failed)
			return exitInterrupted
		}
		outPath, err := celo.ObfuscateFile(ctx, f, cred, opts)
		if err != nil {
			if errors.Is(err, context.Canceled) {
				printInterruptedSummary(stdout, stderr, "obfuscated", succeeded, failed)
				return exitInterrupted
			}
			failed++
			_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
			continue
		}
		succeeded = append(succeeded, outPath)
	}

	printSummary(stdout, "obfuscated", succeeded, failed)
	if failed > 0 {
		return 1
	}
	return 0
}

// runUnobfuscate parses flags, pre-scans CLOB v2 footers so each detected KeyMode
// is resolved at most once, and reverses obfuscation in-place.
func runUnobfuscate(ctx context.Context, args []string, env func(string) string, stdout, stderr io.Writer, readPass termutil.PasswordReader) int {
	fs := flag.NewFlagSet("unobfuscate", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		cf        credFlags
		overwrite bool
		ext       string
		exclude   string
	)
	fs.StringVar(&cf.keyPath, "key", "", "Path to keyfile")
	fs.BoolVar(&cf.phrase, "phrase", false, "Prompt for passphrase")
	fs.StringVar(&cf.phraseEnv, "phrase-env", "", "Environment variable containing passphrase")
	fs.BoolVar(&overwrite, "ow", false, "Overwrite existing destination file")
	fs.StringVar(&ext, "ext", celo.DefaultObfuscateExt, "Obfuscated file extension to strip")
	fs.StringVar(&exclude, "exclude", "", "Glob pattern to exclude")

	norm := normalizeFlagArgs(args, map[string]bool{"phrase": true, "ow": true})
	if err := fs.Parse(norm); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if err := cf.validateExclusive(); err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	if err := fileio.ValidateExtension(ext); err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	if fs.NArg() == 0 {
		_, _ = fmt.Fprintln(stderr, "error: at least one file or glob pattern is required")
		return 2
	}

	files, inputErrs := fileio.ResolveInputs(fs.Args(), exclude)
	failed := len(inputErrs)
	for _, err := range inputErrs {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
	}
	if len(files) == 0 {
		if failed > 0 {
			return 1
		}
		_, _ = fmt.Fprintln(stdout, "0 file(s) matched.")
		return 0
	}

	modes := make(map[string]celo.KeyMode, len(files))
	neededModes := make(map[celo.KeyMode]bool)
	var validFiles []string
	for _, f := range files {
		if ctx.Err() != nil {
			printInterruptedSummary(stdout, stderr, "unobfuscated", nil, failed)
			return exitInterrupted
		}
		ftr, err := celo.PeekObfuscateFooter(f)
		if err != nil {
			failed++
			_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
			continue
		}
		modes[f] = ftr.KeyMode
		neededModes[ftr.KeyMode] = true
		validFiles = append(validFiles, f)
	}

	creds := make(map[celo.KeyMode]celo.Credential, len(neededModes))
	credErrs := make(map[celo.KeyMode]error)
	defer func() {
		for k, c := range creds {
			c.Wipe()
			delete(creds, k)
		}
	}()
	for _, m := range []celo.KeyMode{celo.KeyModeKeyless, celo.KeyModeKeyFile, celo.KeyModePhrase} {
		if !neededModes[m] {
			continue
		}
		if ctx.Err() != nil {
			printInterruptedSummary(stdout, stderr, "unobfuscated", nil, failed)
			return exitInterrupted
		}
		c, err := resolveModeCredential(m, cf, env, stderr, readPass)
		if err != nil {
			if errors.Is(err, context.Canceled) {
				printInterruptedSummary(stdout, stderr, "unobfuscated", nil, failed)
				return exitInterrupted
			}
			credErrs[m] = err
			_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
			continue
		}
		creds[m] = c
	}

	opts := celo.ObfuscateOptions{
		Extension:    ext,
		HasCustomExt: flagWasSet(fs, "ext"),
		Overwrite:    overwrite,
	}

	var succeeded []string
	for _, f := range validFiles {
		if ctx.Err() != nil {
			printInterruptedSummary(stdout, stderr, "unobfuscated", succeeded, failed)
			return exitInterrupted
		}
		m := modes[f]
		if credErrs[m] != nil {
			failed++
			continue
		}
		outPath, err := celo.UnobfuscateFile(ctx, f, creds[m], opts)
		if err != nil {
			if errors.Is(err, context.Canceled) {
				printInterruptedSummary(stdout, stderr, "unobfuscated", succeeded, failed)
				return exitInterrupted
			}
			failed++
			_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
			continue
		}
		succeeded = append(succeeded, outPath)
	}

	printSummary(stdout, "unobfuscated", succeeded, failed)
	if failed > 0 {
		return 1
	}
	return 0
}

// runKeygen generates a new random Celo v2 keyfile at the path given by -o.
func runKeygen(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		outPath   string
		overwrite bool
	)
	fs.StringVar(&outPath, "o", "celo.key", "Output path for generated keyfile")
	fs.BoolVar(&overwrite, "ow", false, "Overwrite existing keyfile")

	norm := normalizeFlagArgs(args, map[string]bool{"ow": true})
	if err := fs.Parse(norm); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "error: unexpected argument %q (use -o to specify output path)\n", fs.Arg(0))
		return 2
	}
	if err := celo.GenerateKeyFile(outPath, overwrite); err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "Keyfile generated: %s\n", outPath)
	return 0
}

// runInstallMenu registers the OS right-click context menu via desktop/menu.
func runInstallMenu(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("install-menu", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var binPath string
	fs.StringVar(&binPath, "bin", "", "Path to celo-menu executable (auto-detected if empty)")

	norm := normalizeFlagArgs(args, nil)
	if err := fs.Parse(norm); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "error: unexpected argument %q (use -bin to specify celo-menu path)\n", fs.Arg(0))
		return 2
	}

	rep, err := menu.Install(menu.Options{MenuBinaryPath: binPath})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if len(rep.Targets) == 0 {
		_, _ = fmt.Fprintln(stdout, "No supported file managers detected.")
		return 0
	}
	_, _ = fmt.Fprintf(stdout, "Installed Celo context menu for: %s\n", strings.Join(rep.Targets, ", "))
	return 0
}

// runUninstallMenu removes the OS right-click context menu via desktop/menu.
func runUninstallMenu(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("uninstall-menu", flag.ContinueOnError)
	fs.SetOutput(stderr)

	norm := normalizeFlagArgs(args, nil)
	if err := fs.Parse(norm); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "error: unexpected argument %q\n", fs.Arg(0))
		return 2
	}

	rep, err := menu.Uninstall(menu.Options{})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if len(rep.Targets) == 0 {
		_, _ = fmt.Fprintln(stdout, "No Celo context menu entries found to remove.")
		return 0
	}
	_, _ = fmt.Fprintf(stdout, "Removed Celo context menu from: %s\n", strings.Join(rep.Targets, ", "))
	return 0
}

// printSummary writes a batch completion summary and lists each output path
// using %s formatting so filenames containing '%' are printed literally.
func printSummary(w io.Writer, verb string, paths []string, failed int) {
	_, _ = fmt.Fprintf(w, "%d file(s) %s. (%d failed)\n", len(paths), verb, failed)
	for _, p := range paths {
		_, _ = fmt.Fprintf(w, "  %s\n", p)
	}
}

// printInterruptedSummary prints partial progress if any files finished before
// cancellation and notes the interruption on stderr.
func printInterruptedSummary(stdout, stderr io.Writer, verb string, paths []string, failed int) {
	if len(paths) > 0 || failed > 0 {
		printSummary(stdout, verb, paths, failed)
	}
	_, _ = fmt.Fprintln(stderr, "interrupted.")
}
