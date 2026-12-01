package api

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/PrimelPJ/aegis/internal/detect"
	"github.com/PrimelPJ/aegis/internal/store"
)

func newTestServer(t *testing.T) (http.Handler, *store.Store) {
	t.Helper()
	st, err := store.Open(t.TempDir(), store.DefaultMaxSegmentSize)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	srv := New(st, detect.NewEngine(detect.DefaultRules()), log.New(io.Discard, "", 0))
	return srv.Routes(), st
}

func do(t *testing.T, h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func ingest(t *testing.T, h http.Handler, body string) *httptest.ResponseRecorder {
	t.Helper()
	return do(t, h, "POST", "/v1/events", body)
}

func TestIngestRejectsBadInput(t *testing.T) {
	h, st := newTestServer(t)
	cases := map[string]string{
		"not json":       `{nope`,
		"missing actor":  `{"action":"auth.login"}`,
		"missing action": `{"actor":"alice"}`,
		"empty object":   `{}`,
	}
	for name, body := range cases {
		if rec := ingest(t, h, body); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: want 400, got %d", name, rec.Code)
		}
	}
	if st.Len() != 0 {
		t.Fatalf("rejected requests must not be appended, log has %d events", st.Len())
	}
}

func TestIngestRejectsOversizedBody(t *testing.T) {
	h, st := newTestServer(t)
	big := `{"actor":"a","action":"x","resource":"` + strings.Repeat("A", 2<<20) + `"}`
	if rec := ingest(t, h, big); rec.Code != http.StatusBadRequest {
		t.Fatalf("want 400 for body over 1 MiB, got %d", rec.Code)
	}
	if st.Len() != 0 {
		t.Fatalf("oversized event was appended")
	}
}

func TestIngestAppendsAndVerifies(t *testing.T) {
	h, _ := newTestServer(t)
	rec := ingest(t, h, `{"actor":"alice","action":"object.read","resource":"doc1","outcome":"success"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("want 201, got %d: %s", rec.Code, rec.Body)
	}
	var out struct{ Seq uint64 }
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Seq != 0 {
		t.Fatalf("first event should have seq 0, got %d", out.Seq)
	}
	if rec := do(t, h, "GET", "/v1/events/0", ""); rec.Code != http.StatusOK {
		t.Fatalf("get seq 0: %d", rec.Code)
	}
	if rec := do(t, h, "GET", "/v1/verify", ""); rec.Code != http.StatusOK {
		t.Fatalf("verify: %d %s", rec.Code, rec.Body)
	}
}

func TestGetEventErrors(t *testing.T) {
	h, _ := newTestServer(t)
	if rec := do(t, h, "GET", "/v1/events/abc", ""); rec.Code != http.StatusBadRequest {
		t.Errorf("non-numeric seq: want 400, got %d", rec.Code)
	}
	if rec := do(t, h, "GET", "/v1/events/-1", ""); rec.Code != http.StatusBadRequest {
		t.Errorf("negative seq: want 400, got %d", rec.Code)
	}
	if rec := do(t, h, "GET", "/v1/events/99", ""); rec.Code != http.StatusNotFound {
		t.Errorf("unknown seq: want 404, got %d", rec.Code)
	}
}

type alertsResp struct {
	Count    int `json:"count"`
	Findings []struct {
		RuleID  string `json:"rule_id"`
		Subject string `json:"subject"`
	} `json:"findings"`
}

func alerts(t *testing.T, h http.Handler) alertsResp {
	t.Helper()
	rec := do(t, h, "GET", "/v1/alerts", "")
	var a alertsResp
	if err := json.Unmarshal(rec.Body.Bytes(), &a); err != nil {
		t.Fatalf("alerts decode: %v", err)
	}
	return a
}

// True positive: a single matching event raises a finding, and the
// finding is written back into the tamper-evident log.
func TestDetectionFindingIsLogged(t *testing.T) {
	h, st := newTestServer(t)
	ingest(t, h, `{"actor":"mallory","action":"iam.mfa.disable","resource":"user/bob","outcome":"success"}`)

	a := alerts(t, h)
	if a.Count != 1 || a.Findings[0].RuleID != "account-mfa-disabled" {
		t.Fatalf("want one account-mfa-disabled finding, got %+v", a)
	}
	if st.Len() != 2 {
		t.Fatalf("want event + finding in log (2), got %d", st.Len())
	}
	e, err := st.Get(1)
	if err != nil || e.Action != "detection.finding" || e.Resource != "account-mfa-disabled" {
		t.Fatalf("finding not persisted correctly: %+v err=%v", e, err)
	}
	if rec := do(t, h, "GET", "/v1/verify", ""); rec.Code != http.StatusOK {
		t.Fatalf("log must still verify after finding write-back: %d", rec.Code)
	}
}

// False positive check: ordinary activity must not raise findings.
func TestBenignEventsRaiseNoFindings(t *testing.T) {
	h, _ := newTestServer(t)
	ingest(t, h, `{"actor":"alice","action":"object.read","resource":"doc1","outcome":"success"}`)
	ingest(t, h, `{"actor":"alice","action":"auth.login","resource":"app","outcome":"success"}`)
	ingest(t, h, `{"actor":"alice","action":"iam.role.grant","resource":"role/viewer","outcome":"success"}`)
	if a := alerts(t, h); a.Count != 0 {
		t.Fatalf("expected no findings, got %+v", a)
	}
}

// Threshold rule: brute force fires only for failures, only once the
// count exceeds the limit, and is tracked per actor.
func TestBruteForceThresholdPerActor(t *testing.T) {
	h, _ := newTestServer(t)
	fail := func(actor string) {
		ingest(t, h, `{"actor":"`+actor+`","action":"auth.login","resource":"app","outcome":"failure"}`)
	}
	// Five failures for each of two actors: at the limit, not over it.
	for i := 0; i < 5; i++ {
		fail("alice")
		fail("bob")
	}
	if a := alerts(t, h); a.Count != 0 {
		t.Fatalf("5 failures per actor must not fire, got %+v", a)
	}
	// Successful logins never count.
	for i := 0; i < 10; i++ {
		ingest(t, h, `{"actor":"alice","action":"auth.login","resource":"app","outcome":"success"}`)
	}
	if a := alerts(t, h); a.Count != 0 {
		t.Fatalf("successful logins must not fire, got %+v", a)
	}
	// The sixth failure for alice crosses the threshold; bob is unaffected.
	fail("alice")
	a := alerts(t, h)
	if a.Count != 1 || a.Findings[0].RuleID != "brute-force-auth" || a.Findings[0].Subject != "alice" {
		t.Fatalf("want one brute-force finding for alice, got %+v", a)
	}
}

func TestCheckpointAndProofFlow(t *testing.T) {
	h, _ := newTestServer(t)
	if rec := do(t, h, "GET", "/v1/checkpoint/latest", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("no checkpoint yet: want 404, got %d", rec.Code)
	}
	ingest(t, h, `{"actor":"alice","action":"object.read","resource":"d","outcome":"success"}`)
	if rec := do(t, h, "POST", "/v1/checkpoint", ""); rec.Code != http.StatusCreated {
		t.Fatalf("checkpoint: %d %s", rec.Code, rec.Body)
	}
	if rec := do(t, h, "GET", "/v1/checkpoint/latest", ""); rec.Code != http.StatusOK {
		t.Fatalf("latest checkpoint: %d", rec.Code)
	}
	rec := do(t, h, "GET", "/v1/proof/0", "")
	if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte(`"proof"`)) {
		t.Fatalf("proof: %d %s", rec.Code, rec.Body)
	}
	if rec := do(t, h, "GET", "/v1/proof/500", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("proof for unknown seq: want 400, got %d", rec.Code)
	}
}
