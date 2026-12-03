package detect

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PrimelPJ/aegis/internal/audit"
)

func evFull(actor, action, resource, outcome string, tnano int64) *audit.Event {
	return &audit.Event{Actor: actor, Action: action, Resource: resource, Outcome: outcome, TimeUnixN: tnano}
}

func ruleByID(t *testing.T, id string) Rule {
	t.Helper()
	for _, r := range DefaultRules() {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("default rule %q not found", id)
	return Rule{}
}

func TestDefaultRulesAreValid(t *testing.T) {
	if err := validateRules(DefaultRules()); err != nil {
		t.Fatalf("default rules must pass validation: %v", err)
	}
}

func TestPrivilegeEscalationRule(t *testing.T) {
	en := NewEngine([]Rule{ruleByID(t, "privilege-escalation")})
	if f := en.Evaluate(evFull("a", "iam.role.grant", "role/admin", "success", 1)); len(f) != 1 {
		t.Fatalf("granting an admin role should fire, got %d", len(f))
	}
	if f := en.Evaluate(evFull("a", "iam.role.grant", "role/viewer", "success", 2)); len(f) != 0 {
		t.Fatal("granting a non-admin role must not fire")
	}
	if f := en.Evaluate(evFull("a", "object.read", "role/admin", "success", 3)); len(f) != 0 {
		t.Fatal("other actions on an admin resource must not fire")
	}
}

func TestBruteForceDefaultRule(t *testing.T) {
	sec := int64(time.Second)
	fail := func(en *Engine, actor string, at int64) int {
		return len(en.Evaluate(evFull(actor, "auth.login", "", "failure", at)))
	}

	en := NewEngine([]Rule{ruleByID(t, "brute-force-auth")})
	fired := 0
	for i := 0; i < 6; i++ {
		fired += fail(en, "mallory", int64(i)*sec)
	}
	if fired != 1 {
		t.Fatalf("6 failures in 60s should fire once, got %d", fired)
	}

	en = NewEngine([]Rule{ruleByID(t, "brute-force-auth")})
	fired = 0
	for i := 0; i < 5; i++ { // within the limit
		fired += fail(en, "alice", int64(i)*sec)
	}
	if fired != 0 {
		t.Fatal("5 failures is within the limit and must not fire")
	}

	en = NewEngine([]Rule{ruleByID(t, "brute-force-auth")})
	fired = 0
	for i := 0; i < 20; i++ { // slow failures spread over 20 minutes
		fired += fail(en, "bob", int64(i)*60*sec)
	}
	if fired != 0 {
		t.Fatal("failures spread far apart must not fire")
	}

	if f := NewEngine([]Rule{ruleByID(t, "brute-force-auth")}).Evaluate(evFull("c", "auth.login", "", "success", 1)); len(f) != 0 {
		t.Fatal("successful logins must not count")
	}
}

func TestSensitiveDeleteRule(t *testing.T) {
	en := NewEngine([]Rule{ruleByID(t, "sensitive-resource-delete")})
	if f := en.Evaluate(evFull("a", "resource.delete", "critical://db/main", "success", 1)); len(f) != 1 {
		t.Fatal("deleting a critical:// resource should fire")
	}
	if f := en.Evaluate(evFull("a", "resource.delete", "tmp://scratch", "success", 2)); len(f) != 0 {
		t.Fatal("deleting an ordinary resource must not fire")
	}
	if f := en.Evaluate(evFull("a", "resource.read", "critical://db/main", "success", 3)); len(f) != 0 {
		t.Fatal("reading a critical resource must not fire the delete rule")
	}
}

func TestValidateRejectsBadRules(t *testing.T) {
	good := Condition{Field: "action", Op: OpEq, Value: "x"}
	cases := map[string]Rule{
		"no id":               {Severity: "high", When: []Condition{good}},
		"bad severity":        {ID: "r", Severity: "urgent", When: []Condition{good}},
		"no conditions":       {ID: "r", Severity: "high"},
		"no field":            {ID: "r", Severity: "high", When: []Condition{{Op: OpEq, Value: "x"}}},
		"unknown operator":    {ID: "r", Severity: "high", When: []Condition{{Field: "action", Op: "equals", Value: "x"}}},
		"negative":            {ID: "r", Severity: "high", When: []Condition{good}, Threshold: -1},
		"threshold no window": {ID: "r", Severity: "high", When: []Condition{good}, Threshold: 3},
	}
	for name, r := range cases {
		if err := r.Validate(); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	ok := Rule{ID: "r", Severity: "high", When: []Condition{good}, Threshold: 3, WindowSeconds: 10}
	if err := ok.Validate(); err != nil {
		t.Errorf("valid rule rejected: %v", err)
	}
}

func TestLoadRules(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	rules, err := LoadRules("")
	if err != nil || len(rules) == 0 {
		t.Fatalf("empty path should give defaults, got %d, %v", len(rules), err)
	}

	p := write("ok.json", `[{"id":"a","severity":"high","when":[{"field":"action","op":"eq","value":"x"}]}]`)
	if rules, err := LoadRules(p); err != nil || len(rules) != 1 {
		t.Fatalf("valid file should load, got %d, %v", len(rules), err)
	}

	p = write("typo.json", `[{"id":"a","severity":"high","when":[{"field":"action","op":"equals","value":"x"}]}]`)
	if _, err := LoadRules(p); err == nil || !strings.Contains(err.Error(), "unknown operator") {
		t.Fatalf("operator typo should be rejected, got %v", err)
	}

	dup := `{"id":"a","severity":"high","when":[{"field":"action","op":"eq","value":"x"}]}`
	p = write("dup.json", "["+dup+","+dup+"]")
	if _, err := LoadRules(p); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("duplicate ids should be rejected, got %v", err)
	}

	if _, err := LoadRules(write("bad.json", "not json")); err == nil {
		t.Fatal("malformed JSON should be rejected")
	}
	if _, err := LoadRules(filepath.Join(dir, "missing.json")); err == nil {
		t.Fatal("missing file should be an error")
	}
}

func TestShippedRulesFileIsValid(t *testing.T) {
	if _, err := LoadRules("../../configs/rules.json"); err != nil {
		t.Fatalf("configs/rules.json must load: %v", err)
	}
}
