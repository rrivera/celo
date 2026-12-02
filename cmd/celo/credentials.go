package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"

	"github.com/rrivera/celo"
	"github.com/rrivera/celo/internal/termutil"
)

// credFlags groups CLI flags that select how credentials are sourced.
type credFlags struct {
	// keyPath is the explicit -key path to a Celo v2 keyfile.
	keyPath string
	// phrase forces an interactive passphrase prompt (overriding CELO_KEY_FILE).
	phrase bool
	// phraseEnv names an environment variable holding the passphrase.
	phraseEnv string
	// noConfirm skips passphrase confirmation on encrypt/obfuscate.
	noConfirm bool
}

// validateExclusive rejects conflicting combinations of -key, -phrase, and -phrase-env.
func (f credFlags) validateExclusive() error {
	if f.keyPath != "" && (f.phrase || f.phraseEnv != "") {
		return errors.New("flags -key and -phrase/-phrase-env are mutually exclusive")
	}
	if f.phrase && f.phraseEnv != "" {
		return errors.New("flags -phrase and -phrase-env are mutually exclusive")
	}
	return nil
}

// warnInsecureKeyFile prints a warning to stderr on POSIX systems when a
// keyfile has group or world permission bits set.
func warnInsecureKeyFile(path string, stderr io.Writer) {
	if runtime.GOOS == "windows" || stderr == nil {
		return
	}
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		_, _ = fmt.Fprintf(stderr, "warning: keyfile %s has permissive mode %04o (recommended 0600)\n", path, perm)
	}
}

// resolveEncryptCredential selects the encryption credential using the precedence:
// -phrase-env > -phrase > -key > CELO_KEY_FILE > interactive passphrase prompt.
func resolveEncryptCredential(cf credFlags, env func(string) string, stderr io.Writer, readPass termutil.PasswordReader) (celo.Credential, error) {
	if err := cf.validateExclusive(); err != nil {
		return celo.Credential{}, err
	}
	if cf.phraseEnv != "" {
		val := env(cf.phraseEnv)
		if val == "" {
			return celo.Credential{}, fmt.Errorf("environment variable %s is empty", cf.phraseEnv)
		}
		return celo.FromPhrase([]byte(val))
	}
	if cf.phrase {
		return readInteractivePhrase(stderr, !cf.noConfirm, readPass)
	}
	if cf.keyPath != "" {
		warnInsecureKeyFile(cf.keyPath, stderr)
		return celo.FromKeyFile(cf.keyPath)
	}
	if envKey := env("CELO_KEY_FILE"); envKey != "" {
		warnInsecureKeyFile(envKey, stderr)
		return celo.FromKeyFile(envKey)
	}
	return readInteractivePhrase(stderr, !cf.noConfirm, readPass)
}

// resolveObfuscateCredential selects the obfuscation credential. Unlike encrypt,
// obfuscation defaults to keyless even when CELO_KEY_FILE is set unless a keyed
// flag (-key, -phrase, or -phrase-env) is passed explicitly.
func resolveObfuscateCredential(cf credFlags, env func(string) string, stderr io.Writer, readPass termutil.PasswordReader) (celo.Credential, error) {
	if err := cf.validateExclusive(); err != nil {
		return celo.Credential{}, err
	}
	if cf.phraseEnv != "" {
		val := env(cf.phraseEnv)
		if val == "" {
			return celo.Credential{}, fmt.Errorf("environment variable %s is empty", cf.phraseEnv)
		}
		return celo.FromPhrase([]byte(val))
	}
	if cf.phrase {
		return readInteractivePhrase(stderr, !cf.noConfirm, readPass)
	}
	if cf.keyPath != "" {
		warnInsecureKeyFile(cf.keyPath, stderr)
		return celo.FromKeyFile(cf.keyPath)
	}
	// Obfuscate defaults to keyless even if CELO_KEY_FILE is set in the environment.
	return celo.Keyless(), nil
}

// resolveModeCredential resolves a credential for a specific detected KeyMode
// (used during decrypt and unobfuscate batch pre-scanning).
func resolveModeCredential(mode celo.KeyMode, cf credFlags, env func(string) string, stderr io.Writer, readPass termutil.PasswordReader) (celo.Credential, error) {
	switch mode {
	case celo.KeyModeKeyless:
		return celo.Keyless(), nil
	case celo.KeyModePhrase:
		if cf.keyPath != "" {
			return celo.Credential{}, fmt.Errorf("%w: file requires passphrase, but -key was specified", celo.ErrKeyModeMismatch)
		}
		if cf.phraseEnv != "" {
			val := env(cf.phraseEnv)
			if val == "" {
				return celo.Credential{}, fmt.Errorf("environment variable %s is empty", cf.phraseEnv)
			}
			return celo.FromPhrase([]byte(val))
		}
		return readInteractivePhrase(stderr, false, readPass)
	case celo.KeyModeKeyFile:
		if cf.phrase || cf.phraseEnv != "" {
			return celo.Credential{}, fmt.Errorf("%w: file requires keyfile, but -phrase/-phrase-env was specified", celo.ErrKeyModeMismatch)
		}
		kp := cf.keyPath
		if kp == "" {
			kp = env("CELO_KEY_FILE")
		}
		if kp == "" {
			return celo.Credential{}, fmt.Errorf("%w: keyfile required (pass -key or set CELO_KEY_FILE)", celo.ErrMissingCredential)
		}
		warnInsecureKeyFile(kp, stderr)
		return celo.FromKeyFile(kp)
	default:
		return celo.Credential{}, fmt.Errorf("%w: unsupported key mode %s", celo.ErrCorruptHeader, mode)
	}
}

// readInteractivePhrase prompts for a passphrase (with optional 3-try
// confirmation) and zeroes the temporary input buffer after constructing the Credential.
func readInteractivePhrase(w io.Writer, confirm bool, readPass termutil.PasswordReader) (celo.Credential, error) {
	var (
		raw []byte
		err error
	)
	if confirm {
		raw, err = termutil.ReadAndConfirmPhrase(w, 3, readPass)
	} else {
		raw, err = termutil.ReadPhrase(w, "Enter Phrase:", readPass)
	}
	if err != nil {
		return celo.Credential{}, err
	}
	defer clear(raw)
	return celo.FromPhrase(raw)
}
