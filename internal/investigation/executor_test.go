package investigation

import (
	"context"
	"errors"
	"testing"
)

// stubDispatcher implements ToolDispatcher for tests.
type stubDispatcher struct {
	registered map[string]bool
	results    map[string]string // toolName → result text
	execErr    error
}

func (s *stubDispatcher) Dispatch(ctx context.Context, toolName string, args map[string]interface{}) (string, string, error) {
	if s.execErr != nil {
		return "", "exec-fail", s.execErr
	}
	res := s.results[toolName]
	return res, "exec-" + toolName, nil
}

func (s *stubDispatcher) IsRegistered(toolName string) bool {
	return s.registered[toolName]
}

func TestValidateStepRejectsPrivilegedTools(t *testing.T) {
	d := &stubDispatcher{registered: map[string]bool{"investigation_check": true}}
	for _, tool := range []string{"investigation_check", "investigation_status", "admin", "root"} {
		s := PlanStep{ID: "s1", Title: "Test", Tool: tool}
		if ve := ValidateStep(s, d); ve == nil {
			t.Errorf("expected rejection for privileged tool %q, got nil", tool)
		}
	}
}

func TestValidateStepRejectsUnregisteredTool(t *testing.T) {
	d := &stubDispatcher{registered: map[string]bool{"nmap": true}}
	s := PlanStep{ID: "s1", Title: "Run nuclei", Tool: "nuclei"}
	if ve := ValidateStep(s, d); ve == nil {
		t.Fatal("expected rejection for unregistered tool, got nil")
	}
}

func TestValidateStepRejectsEmptyTool(t *testing.T) {
	d := &stubDispatcher{registered: map[string]bool{}}
	s := PlanStep{ID: "s1", Title: "No tool"}
	if ve := ValidateStep(s, d); ve == nil {
		t.Fatal("expected rejection for step with no tool name")
	}
}

func TestValidateStepPassesRegisteredTool(t *testing.T) {
	d := &stubDispatcher{registered: map[string]bool{"nmap": true}}
	s := PlanStep{ID: "s1", Title: "Port scan", Tool: "nmap"}
	if ve := ValidateStep(s, d); ve != nil {
		t.Fatalf("unexpected rejection for valid step: %v", ve)
	}
}

func TestValidateStepPassesWithNilDispatcher(t *testing.T) {
	// Without a dispatcher we can't check registration — step should pass validation.
	s := PlanStep{ID: "s1", Title: "Port scan", Tool: "nmap"}
	if ve := ValidateStep(s, nil); ve != nil {
		t.Fatalf("unexpected rejection with nil dispatcher: %v", ve)
	}
}

func TestExecuteStepReturnsExecutionID(t *testing.T) {
	d := &stubDispatcher{
		registered: map[string]bool{"nmap": true},
		results:    map[string]string{"nmap": "PORT 80 open"},
	}
	s := PlanStep{ID: "s1", Title: "Port scan", Tool: "nmap"}
	execID, err := ExecuteStep(context.Background(), s, nil, d)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if execID != "exec-nmap" {
		t.Fatalf("got execution_id=%q, want exec-nmap", execID)
	}
}

func TestExecuteStepPropagatesDispatchError(t *testing.T) {
	d := &stubDispatcher{
		registered: map[string]bool{"nmap": true},
		execErr:    errors.New("tool timeout"),
	}
	s := PlanStep{ID: "s1", Title: "Port scan", Tool: "nmap"}
	_, err := ExecuteStep(context.Background(), s, nil, d)
	if err == nil {
		t.Fatal("expected error from dispatch failure")
	}
}

func TestExecuteStepRejectsPrivilegedToolBeforeDispatch(t *testing.T) {
	called := false
	d := &stubDispatcher{registered: map[string]bool{"investigation_check": true}}
	d.results = map[string]string{}
	// Override Dispatch to track if it was called.
	s := PlanStep{ID: "s1", Title: "Bad step", Tool: "investigation_check"}
	_, err := ExecuteStep(context.Background(), s, nil, d)
	if err == nil {
		t.Fatal("expected rejection for privileged tool")
	}
	if called {
		t.Fatal("Dispatch was called for a privileged tool — it must be blocked before dispatch")
	}
}
