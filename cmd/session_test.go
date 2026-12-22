package cmd

import (
	"bytes"
	"testing"

	"github.com/entryguard-io/cli/internal/api"
)

func TestPrintWarningsSaysWhyAnOpenSessionWillBeRefused(t *testing.T) {
	var out bytes.Buffer
	printWarnings(&out, &api.Session{ID: "s1"})
	if out.Len() != 0 {
		t.Errorf("nothing to say about a session without warnings: %q", out.String())
	}

	printWarnings(&out, &api.Session{ID: "s1", Warnings: []api.SessionWarning{
		{Code: "ADDRESS_BLOCKED", Message: "203.0.113.9 is on the blocklist 'Abusive clients'."}}})
	if out.String() != "Warning: 203.0.113.9 is on the blocklist 'Abusive clients'.\n" {
		t.Errorf("got %q", out.String())
	}
}
