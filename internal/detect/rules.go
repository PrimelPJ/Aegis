package detect

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
)

// DefaultRules is a starter rule set covering common security signals.
func DefaultRules() []Rule {
	return []Rule{
		{
			ID:            "brute-force-auth",
			Description:   "Repeated failed authentication for one actor",
			Severity:      "high",
			When:          []Condition{{Field: "action", Op: OpEq, Value: "auth.login"}, {Field: "outcome", Op: OpEq, Value: "failure"}},
			Threshold:     5,
			WindowSeconds: 60,
			GroupBy:       "actor",
		},
		{
			ID:          "privilege-escalation",
			Description: "Privilege or role elevation performed",
			Severity:    "critical",
			When:        []Condition{{Field: "action", Op: OpEq, Value: "iam.role.grant"}, {Field: "resource", Op: OpContains, Value: "admin"}},
		},
		{
			ID:          "audit-log-tamper-attempt",
			Description: "Direct operation against the audit subsystem",
			Severity:    "critical",
			When:        []Condition{{Field: "resource", Op: OpPrefix, Value: "aegis://"}},
		},
		{
			ID:            "data-exfiltration-volume",
			Description:   "High volume of object reads by one actor",
			Severity:      "medium",
			When:          []Condition{{Field: "action", Op: OpEq, Value: "object.read"}},
			Threshold:     50,
			WindowSeconds: 30,
			GroupBy:       "actor",
		},
		{
			ID:          "security-control-disabled",
			Description: "A security control was disabled",
			Severity:    "high",
			When:        []Condition{{Field: "action", Op: OpEq, Value: "control.disable"}},
		},
		{
			ID:          "service-account-created",
			Description: "A service account or API credential was created",
			Severity:    "medium",
			When:        []Condition{{Field: "action", Op: OpEq, Value: "iam.serviceaccount.create"}},
		},
		{
			ID:          "new-user-created",
			Description: "A new IAM user account was created",
			Severity:    "medium",
			When:        []Condition{{Field: "action", Op: OpEq, Value: "iam.user.create"}},
		},
		{
			ID:          "cross-account-assume-role",
			Description: "Principal assumed a role in a different account (lateral movement)",
			Severity:    "high",
			When:        []Condition{{Field: "action", Op: OpEq, Value: "sts.assumerole"}},
		},
		{
			ID:          "account-mfa-disabled",
			Description: "MFA was disabled on an account",
			Severity:    "critical",
			When:        []Condition{{Field: "action", Op: OpEq, Value: "iam.mfa.disable"}},
		},
		{
			ID:            "token-spray",
			Description:   "Unusual burst of token creation by one actor (credential stuffing signal)",
			Severity:      "high",
			When:          []Condition{{Field: "action", Op: OpEq, Value: "token.create"}},
			Threshold:     10,
			WindowSeconds: 30,
			GroupBy:       "actor",
		},
		{
			ID:          "sensitive-resource-delete",
			Description: "Deletion of a sensitive or protected resource (database, key store, audit log)",
			Severity:    "critical",
			When: []Condition{
				{Field: "action", Op: OpEq, Value: "resource.delete"},
				{Field: "resource", Op: OpPrefix, Value: "critical://"},
			},
		},
		{
			ID:          "ssh-key-upload",
			Description: "SSH public key added to an IAM identity (potential persistent access)",
			Severity:    "medium",
			When:        []Condition{{Field: "action", Op: OpEq, Value: "iam.sshkey.upload"}},
		},
		{
			ID:          "password-change",
			Description: "IAM user password was changed (account takeover preparation or insider threat signal)",
			Severity:    "medium",
			When:        []Condition{{Field: "action", Op: OpEq, Value: "iam.password.change"}},
		},
		{
			ID:          "api-key-rotation-required",
			Description: "An API key has not been rotated within the required window (stale credential)",
			Severity:    "medium",
			When:        []Condition{{Field: "action", Op: OpEq, Value: "iam.apikey.age_exceeded"}},
		},
	}
}

// LoadRules reads a JSON rule array from path, falling back to
// DefaultRules if path is empty.
func LoadRules(path string) ([]Rule, error) {
	if path == "" {
		return DefaultRules(), nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rules []Rule
	if err := json.Unmarshal(b, &rules); err != nil {
		return nil, err
	}
	if err := validateRules(rules); err != nil {
		return nil, fmt.Errorf("invalid rules in %s: %w", path, err)
	}
	return rules, nil
}

// Validate reports problems that would make a rule silently never fire
// (or fire on every event).
func (r *Rule) Validate() error {
	if r.ID == "" {
		return errors.New("rule has no id")
	}
	switch r.Severity {
	case "low", "medium", "high", "critical":
	default:
		return fmt.Errorf("rule %q: unknown severity %q", r.ID, r.Severity)
	}
	if len(r.When) == 0 {
		return fmt.Errorf("rule %q: no conditions, it would match every event", r.ID)
	}
	for _, c := range r.When {
		if c.Field == "" {
			return fmt.Errorf("rule %q: condition has no field", r.ID)
		}
		switch c.Op {
		case OpEq, OpNeq, OpContains, OpPrefix:
		default:
			return fmt.Errorf("rule %q: unknown operator %q", r.ID, c.Op)
		}
	}
	if r.Threshold < 0 || r.WindowSeconds < 0 {
		return fmt.Errorf("rule %q: threshold and window_seconds must not be negative", r.ID)
	}
	if r.Threshold > 0 && r.WindowSeconds == 0 {
		return fmt.Errorf("rule %q: threshold rules need window_seconds greater than 0", r.ID)
	}
	return nil
}

func validateRules(rules []Rule) error {
	seen := make(map[string]bool, len(rules))
	for i := range rules {
		if err := rules[i].Validate(); err != nil {
			return err
		}
		if seen[rules[i].ID] {
			return fmt.Errorf("duplicate rule id %q", rules[i].ID)
		}
		seen[rules[i].ID] = true
	}
	return nil
}
