package dialog

import (
	"errors"
	"testing"

	"github.com/ncruces/zenity"
)

func TestMapZenityError(t *testing.T) {
	if err := mapZenityErr(nil); err != nil {
		t.Fatalf("nil -> %v", err)
	}
	if err := mapZenityErr(zenity.ErrCanceled); !errors.Is(err, ErrCanceled) {
		t.Fatalf("ErrCanceled -> %v, want dialog.ErrCanceled", err)
	}
	other := errors.New("other")
	if err := mapZenityErr(other); !errors.Is(err, other) {
		t.Fatalf("other -> %v, want %v", err, other)
	}
}

func TestNewZenityPrompterImplementsPrompter(t *testing.T) {
	var p Prompter = NewZenityPrompter()
	if p == nil {
		t.Fatal("NewZenityPrompter returned nil")
	}
}
