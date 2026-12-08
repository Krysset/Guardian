package fault

import (
	"errors"
	"strings"
	"testing"
)

// Covers: P9
func TestProblems(t *testing.T) {
	cause := errors.New("connection refused")
	p := Internal.From(cause).With("saving a code")
	if !errors.Is(p, cause) || !errors.Is(p, Internal.Problem()) || errors.Is(p, NotFound.Problem()) {
		t.Error("a problem must match its cause and its reason, and nothing else")
	}
	if got, ok := As(errors.Join(errors.New("x"), p)); !ok || got != p {
		t.Error("As must find a wrapped problem")
	}
	if p.Error() != "server_error: saving a code: connection refused" {
		t.Errorf("Error() = %q", p.Error())
	}
	if Forbidden.Problem().Problem().Code != "forbidden" {
		t.Error("a reason and a problem are both a Failure")
	}
	stack := Stack(0)
	if len(stack) == 0 || !strings.Contains(stack[0], "fault.TestProblems") || !strings.Contains(stack[0], "fault_test.go:") {
		t.Errorf("stack = %v", stack)
	}
	for _, f := range stack {
		if strings.HasPrefix(f, "runtime.") {
			t.Errorf("the stack holds the runtime's frames: %v", stack)
		}
	}
}
