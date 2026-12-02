package termutil

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

func seqReader(inputs ...string) PasswordReader {
	i := 0
	return func() ([]byte, error) {
		if i >= len(inputs) {
			return nil, errors.New("unexpected extra read")
		}
		v := []byte(inputs[i])
		i++
		return v, nil
	}
}

func TestReadAndConfirmPhraseRetries(t *testing.T) {
	t.Run("mismatch retries and succeeds on second attempt", func(t *testing.T) {
		var out bytes.Buffer
		got, err := ReadAndConfirmPhrase(&out, 3, seqReader("alpha", "beta", "gamma", "gamma"))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if string(got) != "gamma" {
			t.Fatalf("got %q, want gamma", string(got))
		}
	})

	t.Run("retries=0 allows unlimited retries on empty and mismatch", func(t *testing.T) {
		var out bytes.Buffer
		got, err := ReadAndConfirmPhrase(&out, 0, seqReader("", "one", "two", "ok", "ok"))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if string(got) != "ok" {
			t.Fatalf("got %q, want ok", string(got))
		}
	})

	t.Run("exhausted retries returns mismatch error", func(t *testing.T) {
		var out bytes.Buffer
		_, err := ReadAndConfirmPhrase(&out, 2, seqReader("a", "b", "c", "d"))
		if !errors.Is(err, ErrPhraseMismatch) {
			t.Fatalf("got %v, want ErrPhraseMismatch", err)
		}
	})
}

func TestReadPhraseWipesPartialBytesOnErrorAndCanceledContext(t *testing.T) {
	partial := []byte("partial-secret")
	wantErr := errors.New("interrupted read")

	var out bytes.Buffer
	got, err := ReadPhrase(&out, "Enter:", func() ([]byte, error) {
		return partial, wantErr
	})
	if !errors.Is(err, wantErr) || got != nil {
		t.Fatalf("got (%v, %v), want (nil, %v)", got, err, wantErr)
	}
	for i, b := range partial {
		if b != 0 {
			t.Fatalf("partial byte[%d] = %d, want 0 (cleared)", i, b)
		}
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := ContextPasswordReader(ctx)(); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled ContextPasswordReader: got %v, want context.Canceled", err)
	}
}
