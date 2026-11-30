package client

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A definition's archive is fetched as the bytes the platform sent, with the agent's credential, and no more than the limit.
func TestGetBytesReturnsTheAnswerAsItIsWithinItsLimit(t *testing.T) {
	archive := []byte("not json \x00\xff at all")
	var path, auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, auth = r.URL.Path, r.Header.Get("Authorization")
		_, _ = w.Write(archive)
	}))
	defer srv.Close()
	c, _ := New(srv.URL, "1", true)
	c.Credential = "nca_x"
	got, err := c.GetBytes(context.Background(), "/api/agent/v1/task-definitions/sha256:ab", 1024)
	if err != nil || string(got) != string(archive) || path != "/api/agent/v1/task-definitions/sha256:ab" || auth != "Bearer nca_x" {
		t.Fatalf("%v %q %s %q", err, got, path, auth)
	}
	if _, err := c.GetBytes(context.Background(), "/x", int64(len(archive)-1)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("oversize: %v", err)
	}
}

// The check-in answer carries the trust file and the runs as they were sent; a run's report goes to its own route, and a 409 is not an error.
func TestCheckInCarriesTrustAndRunsAndARunIsReportedToItsRoute(t *testing.T) {
	var reportPath, reportBody string
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/agent/checkin" {
			_, _ = w.Write([]byte(`{"pollIntervalSeconds":30,"trust":{"payload":"eA","keyId":"k","signature":"s"},"machineTaskRuns":[{"runEnvelope":{"payload":"cA","keyId":"t","signature":"u"},"definitionSignature":"sig"}]}`))
			return
		}
		raw, _ := io.ReadAll(r.Body)
		reportPath, reportBody = r.URL.Path, string(raw)
		w.WriteHeader(status)
	}))
	defer srv.Close()
	c, _ := New(srv.URL, "1", true)
	c.Credential = "nca_x"
	resp, err := c.CheckIn(context.Background())
	if err != nil || string(resp.Trust) != `{"payload":"eA","keyId":"k","signature":"s"}` || len(resp.MachineTaskRuns) != 1 ||
		string(resp.MachineTaskRuns[0].RunEnvelope) != `{"payload":"cA","keyId":"t","signature":"u"}` || string(resp.MachineTaskRuns[0].DefinitionSignature) != `"sig"` {
		t.Fatalf("%v %+v", err, resp)
	}
	exit := 0
	if err := c.ReportMachineTaskRun(context.Background(), RunReport{RunID: "sha256:aa", Nonce: "n", Definition: &RunDefinition{Name: "a/b", Digest: "sha256:bb"}, OK: true, Exit: &exit, Output: "hi"}); err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	_ = json.Unmarshal([]byte(reportBody), &body)
	if reportPath != MachineTaskRunResultPath || body["ok"] != true || body["exit"] != 0.0 || body["nonce"] != "n" || body["refused"] != nil || !strings.Contains(reportBody, `"definition":{"name":"a/b","digest":"sha256:bb"}`) {
		t.Errorf("%s %s", reportPath, reportBody)
	}
	status = http.StatusConflict
	if err := c.ReportMachineTaskRun(context.Background(), RunReport{RunID: "sha256:aa"}); err != nil {
		t.Errorf("409: %v", err)
	}
	status = http.StatusBadRequest
	var se *StatusError
	if err := c.ReportMachineTaskRun(context.Background(), RunReport{RunID: "sha256:aa"}); !errors.As(err, &se) || se.Status != 400 {
		t.Errorf("400: %v", err)
	}
}

// Every check-in says which trust file version the agent holds (0 when none, or when it was not told), so the platform sends `trust` only when newer.
func TestCheckInSaysWhichTrustVersionTheAgentHolds(t *testing.T) {
	var bodies []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b map[string]any
		_ = json.NewDecoder(r.Body).Decode(&b)
		bodies = append(bodies, b)
		_, _ = w.Write([]byte(`{"pollIntervalSeconds":30}`))
	}))
	defer srv.Close()
	c, _ := New(srv.URL, "1", true)
	c.Credential = "nca_x"
	if _, err := c.CheckIn(context.Background()); err != nil {
		t.Fatal(err)
	}
	version := int64(0)
	c.TrustVersion = func() int64 { return version }
	_, _ = c.CheckIn(context.Background())
	version = 7
	_, _ = c.CheckIn(context.Background())
	if len(bodies) != 3 || bodies[0]["machineTaskTrustVersion"] != 0.0 || bodies[1]["machineTaskTrustVersion"] != 0.0 || bodies[2]["machineTaskTrustVersion"] != 7.0 {
		t.Errorf("%v", bodies)
	}
}
