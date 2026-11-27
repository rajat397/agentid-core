package agentid

import (
	"io"
	"testing"
)

func TestEnterpriseCommandRegistration(t *testing.T) {
	clearEnterpriseCommands()
	handler := func(args []string, stdout, stderr io.Writer) int { return 0 }
	if err := RegisterEnterpriseCommand("config", handler); err != nil {
		t.Fatal(err)
	}
	got, ok := EnterpriseCommand("config")
	if !ok || got == nil {
		t.Fatal("enterprise command was not registered")
	}
	if got(nil, io.Discard, io.Discard) != 0 {
		t.Fatal("registered handler did not execute")
	}
	clearEnterpriseCommands()
	if _, ok := EnterpriseCommand("config"); ok {
		t.Fatal("enterprise command was not unregistered")
	}
}
