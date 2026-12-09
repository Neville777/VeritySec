package investigation

import "testing"

func TestAllRequiredChecksTerminal(t *testing.T) {
	s := &State{Checks: []Check{
		{ID: "A", Required: true, Status: CheckPass},
		{ID: "B", Required: false, Status: CheckPending},
	}}
	if !s.AllRequiredChecksTerminal() {
		t.Fatal("optional pending check should not block completion")
	}
	s.Checks = append(s.Checks, Check{ID: "C", Required: true, Status: CheckNotTested})
	if !s.AllRequiredChecksTerminal() {
		t.Fatal("not_tested is terminal")
	}
	s.Checks = append(s.Checks, Check{ID: "D", Required: true, Status: CheckPending})
	if s.AllRequiredChecksTerminal() {
		t.Fatal("pending required check should block completion")
	}
}
