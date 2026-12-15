package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

type testEnv struct {
	t       *testing.T
	dataDir string
	store   *Store
	srv     *httptest.Server
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	dir := t.TempDir()
	st, err := OpenStore(dir)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	hs := httptest.NewServer(NewServer(st))
	t.Cleanup(func() {
		hs.Close()
		_ = st.Close()
	})
	return &testEnv{t: t, dataDir: dir, store: st, srv: hs}
}

func (e *testEnv) restart() {
	e.t.Helper()
	e.srv.Close()
	if err := e.store.Close(); err != nil {
		e.t.Fatalf("close store: %v", err)
	}
	st, err := OpenStore(e.dataDir)
	if err != nil {
		e.t.Fatalf("reopen store: %v", err)
	}
	e.store = st
	e.srv = httptest.NewServer(NewServer(st))
}

func (e *testEnv) req(method, path, token, idemKey, body string) (int, string, map[string]any) {
	e.t.Helper()
	var bodyReader io.Reader
	if body != "" {
		bodyReader = bytes.NewBufferString(body)
	}
	req, err := http.NewRequest(method, e.srv.URL+path, bodyReader)
	if err != nil {
		e.t.Fatalf("NewRequest: %v", err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if idemKey != "" {
		req.Header.Set("Idempotency-Key", idemKey)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatalf("Do(%s %s): %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		e.t.Fatalf("ReadAll: %v", err)
	}
	var parsed map[string]any
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &parsed)
	}
	return resp.StatusCode, string(raw), parsed
}

func assertError(t *testing.T, gotStatus int, parsed map[string]any, wantStatus int, wantCode string) {
	t.Helper()
	if gotStatus != wantStatus {
		t.Fatalf("status = %d, want %d (body=%v)", gotStatus, wantStatus, parsed)
	}
	errObj, ok := parsed["error"].(map[string]any)
	if !ok {
		t.Fatalf("missing error object in %v", parsed)
	}
	if errObj["code"] != wantCode {
		t.Fatalf("error.code = %v, want %q (full=%v)", errObj["code"], wantCode, parsed)
	}
}

func seedStandardReset(t *testing.T, e *testEnv) {
	t.Helper()
	st, raw, _ := e.req("POST", "/_test/reset", "", "", `{
		"teams": [
			{"team_id": "t1", "token": "tok-t1"},
			{"team_id": "t2", "token": "tok-t2"}
		],
		"deployments": [
			{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
			{"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [0, 2]}
		],
		"feed_token": "tok-feed",
		"scanner_token": "tok-scanner",
		"ops_token": "tok-ops"
	}`)
	if st != 204 {
		t.Fatalf("reset failed: %d %s", st, raw)
	}
}

func TestVersionAndRangeValidation(t *testing.T) {
	valid := []string{"0.0.0", "1.2.0", "1.10.0", "999999999.999999999.999999999"}
	for _, s := range valid {
		if _, err := ParseVersion(s); err != nil {
			t.Errorf("ParseVersion(%q) unexpected error: %v", s, err)
		}
	}
	invalid := []string{
		"", "1.2", "1.2.3.4", "01.0.0", "0.00.0", "0.0.01",
		"-1.0.0", "+1.0.0", "1.0.0-rc1", "1000000000.0.0", "1.2.3\n", " 1.2.3",
	}
	for _, s := range invalid {
		if _, err := ParseVersion(s); err == nil {
			t.Errorf("ParseVersion(%q) succeeded, expected failure", s)
		}
	}

	v19, _ := ParseVersion("1.9.0")
	v110, _ := ParseVersion("1.10.0")
	if v110.Compare(v19) <= 0 {
		t.Fatalf("expected 1.10.0 > 1.9.0")
	}

	s100 := "1.0.0"
	s120 := "1.2.0"
	pr, err := ParseAndValidateRange(VersionRange{Introduced: &s100, Fixed: &s120})
	if err != nil {
		t.Fatalf("valid range rejected: %v", err)
	}
	v099, _ := ParseVersion("0.9.9")
	v100, _ := ParseVersion("1.0.0")
	v119, _ := ParseVersion("1.1.9")
	v120, _ := ParseVersion("1.2.0")
	if pr.Contains(v099) || !pr.Contains(v100) || !pr.Contains(v119) || pr.Contains(v120) {
		t.Fatalf("range [1.0.0, 1.2.0) boundary mismatch")
	}
	if _, err := ParseAndValidateRange(VersionRange{Introduced: &s120, Fixed: &s120}); err == nil {
		t.Fatalf("expected introduced == fixed to fail")
	}
	if _, err := ParseAndValidateRange(VersionRange{Introduced: &s120, Fixed: &s100}); err == nil {
		t.Fatalf("expected introduced > fixed to fail")
	}
	if prAll, err := ParseAndValidateRange(VersionRange{Introduced: nil, Fixed: nil}); err != nil || !prAll.Contains(v099) {
		t.Fatalf("expected [null, null] range to be valid and match all: %v", err)
	}
}

func TestStrictCheckOrderAndValidation(t *testing.T) {
	e := newTestEnv(t)
	seedStandardReset(t, e)

	// 1. Missing/unknown token -> 401 before role/path/body/idempotency
	st, _, p := e.req("POST", "/deployments/unknown_dep/scans", "bad-tok", "", `{bad json`)
	assertError(t, st, p, 401, "unauthenticated")

	// 2. Wrong role -> 403 before unknown path ID / missing Idempotency-Key / bad body
	st, _, p = e.req("POST", "/deployments/unknown_dep/scans", "tok-feed", "", `{bad json`)
	assertError(t, st, p, 403, "forbidden")

	// 3. Unknown path ID -> 404 before missing Idempotency-Key or bad body!
	st, _, p = e.req("POST", "/deployments/unknown_dep/scans", "tok-scanner", "", `{bad json`)
	assertError(t, st, p, 404, "not_found")

	st, _, p = e.req("POST", "/advisories/unknown_adv/exploited", "tok-feed", "", `{bad json`)
	assertError(t, st, p, 404, "not_found")

	st, _, p = e.req("POST", "/deployments/unknown_dep/changes", "tok-ops", "", `{bad json`)
	assertError(t, st, p, 404, "not_found")

	// Team reading another team's deployment -> 404 not_found (NOT 403!)
	st, _, p = e.req("GET", "/deployments/d2", "tok-t1", "", "")
	assertError(t, st, p, 404, "not_found")
	st, _, p = e.req("GET", "/exposures?deployment_id=d2", "tok-t1", "", "")
	assertError(t, st, p, 404, "not_found")

	// Path traversal / double-dot -> 404 not_found (no 301 redirect!)
	st, _, p = e.req("GET", "/deployments/..", "tok-ops", "", "")
	assertError(t, st, p, 404, "not_found")

	// 4. Strict JSON checks: case-sensitive keys, extra fields, floats, duplicate keys, trailing data
	badPayloads := []string{
		`{"Package": "libz", "version": "1.0.0", "day": 0}`,
		`{"package": "libz", "version": "1.0.0", "day": 0, "extra": 1}`,
		`{"package": "libz", "version": "1.0.0", "day": 0.0}`,
		`{"package": "libz", "version": "1.0.0", "day": "0"}`,
		`{"package": "libz", "version": "1.0.0", "day": null}`,
		`{"package": "libz", "version": "1.0.0", "day": 0, "day": 0}`,
		`{"package": "libz", "version": "1.0.0", "day": 0} {}`,
		`{"package": "Upper", "version": "1.0.0", "day": 0}`,
	}
	for i, bp := range badPayloads {
		st, _, p = e.req("POST", "/releases", "tok-feed", fmt.Sprintf("bad-%d", i), bp)
		assertError(t, st, p, 422, "validation_failed")
	}

	// Missing range key vs null
	st, _, p = e.req("POST", "/advisories", "tok-feed", "adv-missing-fixed", `{
		"advisory_id": "A1", "package": "libz",
		"ranges": [{"introduced": "1.0.0"}],
		"severity": 50, "likelihood": 100, "day": 1
	}`)
	assertError(t, st, p, 422, "validation_failed")

	// Body validation (Step 4) runs BEFORE repeated key (Step 5)
	st, _, _ = e.req("POST", "/releases", "tok-feed", "k-rel-1", `{"package":"libz","version":"1.0.0","day":5}`)
	if st != 201 {
		t.Fatalf("release failed: %d", st)
	}
	st, _, p = e.req("POST", "/releases", "tok-feed", "k-rel-1", `{"package":"BAD!","version":"1.0.0","day":5}`)
	assertError(t, st, p, 422, "validation_failed")
}

func TestEndToEndLifecycleTokensIdempotencyAndCrashRecovery(t *testing.T) {
	e := newTestEnv(t)

	// Health check works before reset
	st, _, _ := e.req("GET", "/health", "", "", "")
	if st != 200 {
		t.Fatalf("health = %d", st)
	}

	seedStandardReset(t, e)

	// Publish advisory BEFORE package has any release (§7)
	st, advResp, _ := e.req("POST", "/advisories", "tok-feed", "idem-adv-1", `{
		"advisory_id": "A1", "package": "libz",
		"ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
		"severity": 75, "likelihood": 120, "day": 3
	}`)
	if st != 201 {
		t.Fatalf("post advisory: %d %s", st, advResp)
	}

	// Stale release on day 2 (< 3) must fail with 409 stale_time AND record idempotency refusal!
	st, staleBody, p := e.req("POST", "/releases", "tok-feed", "idem-stale", `{"package":"libz","version":"1.0.0","day":2}`)
	assertError(t, st, p, 409, "stale_time")

	// Release 1.0.0, 1.1.0, 1.2.0 on day 3
	for i, v := range []string{"1.0.0", "1.1.0", "1.2.0"} {
		st, raw, _ := e.req("POST", "/releases", "tok-feed", fmt.Sprintf("rel-%d", i),
			fmt.Sprintf(`{"package":"libz","version":%q,"day":3}`, v))
		if st != 201 {
			t.Fatalf("release %s: %d %s", v, st, raw)
		}
	}

	// Scan d1 on day 4 with 1.0.0 -> opens exposure A1 (opened_day=4, fix_by=4+30=34)
	st, raw, _ := e.req("POST", "/deployments/d1/scans", "tok-scanner", "scan-1",
		`{"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]}`)
	if st != 200 {
		t.Fatalf("scan d1: %d %s", st, raw)
	}

	// Scan d1 on day 5 with 1.1.0 (still vulnerable to A1!) -> opened_day=4, fix_by=34 unchanged, version=1.1.0
	st, raw, _ = e.req("POST", "/deployments/d1/scans", "tok-scanner", "scan-2",
		`{"day": 5, "packages": [{"package": "libz", "version": "1.1.0"}]}`)
	if st != 200 {
		t.Fatalf("scan d1 1.1.0: %d %s", st, raw)
	}

	st, _, expMap := e.req("GET", "/exposures", "tok-t1", "", "")
	if st != 200 {
		t.Fatalf("get exposures: %d", st)
	}
	exps := expMap["exposures"].([]any)
	if len(exps) != 1 {
		t.Fatalf("expected 1 exposure, got %d", len(exps))
	}
	e0 := exps[0].(map[string]any)
	if e0["version"] != "1.1.0" || int64(e0["opened_day"].(float64)) != 4 || int64(e0["fix_by"].(float64)) != 34 {
		t.Fatalf("unexpected exposure after still-vulnerable update: %v", e0)
	}

	// Close exposure on day 6 by scanning 1.2.0, then reopen on day 8 by scanning 1.0.0 -> new opened_day=8, fix_by=38!
	st, _, _ = e.req("POST", "/deployments/d1/scans", "tok-scanner", "scan-3",
		`{"day": 6, "packages": [{"package": "libz", "version": "1.2.0"}]}`)
	if st != 200 {
		t.Fatalf("scan close: %d", st)
	}
	st, _, _ = e.req("POST", "/deployments/d1/scans", "tok-scanner", "scan-4",
		`{"day": 8, "packages": [{"package": "libz", "version": "1.0.0"}]}`)
	if st != 200 {
		t.Fatalf("scan reopen: %d", st)
	}

	// Flag A1 exploited on day 9
	st, _, _ = e.req("POST", "/advisories/A1/exploited", "tok-feed", "exp-flag-1", `{"day": 9}`)
	if st != 200 {
		t.Fatalf("flag exploited: %d", st)
	}

	// Rotate feed token on day 10
	st, tokResp, tokMap := e.req("POST", "/tokens", "tok-ops", "rot-feed-1",
		`{"role": "feed", "token": "tok-feed-v2", "day": 10}`)
	if st != 200 {
		t.Fatalf("rotate token: %d %s", st, tokResp)
	}
	if _, leaked := tokMap["token"].(map[string]any)["token"]; leaked {
		t.Fatalf("POST /tokens leaked raw token: %s", tokResp)
	}

	// Old feed token immediately 401
	st, _, p = e.req("POST", "/releases", "tok-feed", "new-key", `{"package":"libz","version":"2.0.0","day":10}`)
	assertError(t, st, p, 401, "unauthenticated")

	// Reusing old token in POST /tokens -> 409 token_taken
	st, _, p = e.req("POST", "/tokens", "tok-ops", "rot-feed-dup",
		`{"role": "feed", "token": "tok-feed", "day": 10}`)
	assertError(t, st, p, 409, "token_taken")

	// Feed caller keeps idempotency keys across token rotation AND replays BEFORE stale_time!
	// Replay day-3 advisory creation (now highest_accepted_day=10) with different JSON key order:
	st, replayAdv, _ := e.req("POST", "/advisories", "tok-feed-v2", "idem-adv-1", `{
		"day": 3, "likelihood": 120, "severity": 75,
		"ranges": [{"fixed": "1.2.0", "introduced": "1.0.0"}],
		"package": "libz", "advisory_id": "A1"
	}`)
	if st != 201 || replayAdv != advResp {
		t.Fatalf("idempotency replay after rotation mismatch: %d %s vs %s", st, replayAdv, advResp)
	}
	// Replay recorded refusal (idem-stale) after rotation:
	st, replayStale, _ := e.req("POST", "/releases", "tok-feed-v2", "idem-stale", `{"day":2,"version":"1.0.0","package":"libz"}`)
	if st != 409 || replayStale != staleBody {
		t.Fatalf("refusal replay mismatch: %d %s vs %s", st, replayStale, staleBody)
	}
	// Reusing idem-adv-1 on different path or different body -> 409 idempotency_key_reuse
	st, _, p = e.req("POST", "/releases", "tok-feed-v2", "idem-adv-1", `{"package":"libz","version":"2.0.0","day":10}`)
	assertError(t, st, p, 409, "idempotency_key_reuse")

	// Change deployment d1 criticality to 5 and windows to [3] on day 10; fix_by must stay 38!
	st, _, _ = e.req("POST", "/deployments/d1/changes", "tok-ops", "chg-1",
		`{"day": 10, "criticality": 5, "windows": [3]}`)
	if st != 200 {
		t.Fatalf("change deployment: %d", st)
	}

	// Ask for plan on day 10 (10 mod 7 == 3, in d1's window [3]): should upgrade d1 libz to 1.2.0
	st, planRaw, planMap := e.req("POST", "/plans", "tok-ops", "plan-10", `{"day": 10, "slots": 5}`)
	if st != 201 {
		t.Fatalf("post plan: %d %s", st, planRaw)
	}
	ups := planMap["plan"].(map[string]any)["upgrades"].([]any)
	if len(ups) != 1 || ups[0].(map[string]any)["version"] != "1.2.0" {
		t.Fatalf("unexpected plan upgrades: %s", planRaw)
	}
	// Plan does NOT change what d1 runs!
	st, _, depMap := e.req("GET", "/deployments/d1", "tok-t1", "", "")
	if st != 200 || depMap["deployment"].(map[string]any)["packages"].([]any)[0].(map[string]any)["version"] != "1.0.0" {
		t.Fatalf("plan mutated deployment packages: %v", depMap)
	}
	// Second plan for day 10 -> 409 already_planned
	st, _, p = e.req("POST", "/plans", "tok-ops", "plan-10-b", `{"day": 10, "slots": 5}`)
	assertError(t, st, p, 409, "already_planned")

	// Verify summary on day 10: d1 crit=5, A1 sev=75, exploited=true (x10), overdue=false (10 <= 38) -> weight = 5*75*10 = 3750
	st, sumBeforeRestart, sumMap := e.req("GET", "/summary", "tok-ops", "", "")
	if st != 200 || int64(sumMap["risk"].(float64)) != 3750 {
		t.Fatalf("unexpected summary: %d %s", st, sumBeforeRestart)
	}

	// Append partial corrupt bytes to wal.log to simulate SIGKILL mid-write of an uncommitted request, then restart!
	walPath := filepath.Join(e.dataDir, "wal.log")
	wf, err := os.OpenFile(walPath, os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatalf("open wal for corruption test: %v", err)
	}
	_, _ = wf.Write([]byte("EXP1\x00\x00\x00\x50partial-uncommitted-bytes"))
	_ = wf.Close()

	e.restart()

	// Verify state and idempotency survived restart identically!
	st, sumAfterRestart, _ := e.req("GET", "/summary", "tok-ops", "", "")
	if st != 200 || sumAfterRestart != sumBeforeRestart {
		t.Fatalf("summary changed after crash restart: %s vs %s", sumAfterRestart, sumBeforeRestart)
	}
	st, replayPlan, _ := e.req("POST", "/plans", "tok-ops", "plan-10", `{"slots": 5, "day": 10}`)
	if st != 201 || replayPlan != planRaw {
		t.Fatalf("plan idempotency replay failed after restart: %d %s", st, replayPlan)
	}

	// Test GET /_test/export -> Python-like re-marshal -> POST /_test/import into fresh instance
	st, _, exportParsed := e.req("GET", "/_test/export", "", "", "")
	if st != 200 {
		t.Fatalf("export failed: %d", st)
	}
	reformattedExport, err := json.MarshalIndent(exportParsed, "", "  ")
	if err != nil {
		t.Fatalf("remarshal export: %v", err)
	}

	e2 := newTestEnv(t)
	seedStandardReset(t, e2)

	// Invalid/foreign/tampered import documents MUST return 422 and leave e2 untouched!
	st, _, p = e2.req("POST", "/_test/import", "", "", `{"foreign": true}`)
	assertError(t, st, p, 422, "validation_failed")

	tampered := make(map[string]any)
	_ = json.Unmarshal(reformattedExport, &tampered)
	tampered["data"].(map[string]any)["highest_accepted_day"] = 999
	tamperedBytes, _ := json.Marshal(tampered)
	st, _, p = e2.req("POST", "/_test/import", "", "", string(tamperedBytes))
	assertError(t, st, p, 422, "validation_failed")

	// Verify e2 state was untouched by failed imports
	st, _, e2Sum := e2.req("GET", "/summary", "tok-ops", "", "")
	if st != 200 || int64(e2Sum["day"].(float64)) != 0 {
		t.Fatalf("failed import mutated e2 state: %v", e2Sum)
	}

	// Valid import into e2 -> 204
	st, raw, _ = e2.req("POST", "/_test/import", "", "", string(reformattedExport))
	if st != 204 {
		t.Fatalf("valid import failed: %d %s", st, raw)
	}
	st, e2SumRaw, _ := e2.req("GET", "/summary", "tok-ops", "", "")
	if st != 200 || e2SumRaw != sumBeforeRestart {
		t.Fatalf("imported summary mismatch: %s vs %s", e2SumRaw, sumBeforeRestart)
	}
	// Historical token "tok-feed" must still be rejected as token_taken on e2 after import!
	st, _, p = e2.req("POST", "/tokens", "tok-ops", "check-hist-tok", `{"role":"feed","token":"tok-feed","day":11}`)
	assertError(t, st, p, 409, "token_taken")
}

func TestPaginationAndConcurrencyAndMaxScale(t *testing.T) {
	e := newTestEnv(t)

	// Build max-scale reset: 20 teams, 300 deployments
	type resetTeam struct {
		TeamID string `json:"team_id"`
		Token  string `json:"token"`
	}
	type resetDep struct {
		DeploymentID string `json:"deployment_id"`
		TeamID       string `json:"team_id"`
		Criticality  int    `json:"criticality"`
		Windows      []int  `json:"windows"`
	}
	teams := make([]resetTeam, 20)
	for i := 0; i < 20; i++ {
		teams[i] = resetTeam{
			TeamID: fmt.Sprintf("team-%02d", i),
			Token:  fmt.Sprintf("tok-team-%02d", i),
		}
	}
	deps := make([]resetDep, 300)
	for i := 0; i < 300; i++ {
		deps[i] = resetDep{
			DeploymentID: fmt.Sprintf("dep-%03d", i),
			TeamID:       fmt.Sprintf("team-%02d", i%20),
			Criticality:  (i % 5) + 1,
			Windows:      []int{i % 7, (i + 3) % 7},
		}
	}
	resetBody, _ := json.Marshal(map[string]any{
		"teams":         teams,
		"deployments":   deps,
		"feed_token":    "tok-feed",
		"scanner_token": "tok-scanner",
		"ops_token":     "tok-ops",
	})
	st, raw, _ := e.req("POST", "/_test/reset", "", "", string(resetBody))
	if st != 204 {
		t.Fatalf("max-scale reset failed: %d %s", st, raw)
	}

	// 50 concurrent workers publishing 200 releases + racing on shared idempotency keys
	var wg sync.WaitGroup
	errCh := make(chan error, 300)
	for w := 0; w < 50; w++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for j := 0; j < 4; j++ {
				pkgIdx := (worker*4 + j) % 100
				verIdx := (worker*4 + j) / 100
				pkg := fmt.Sprintf("pkg-%03d", pkgIdx)
				ver := fmt.Sprintf("1.%d.0", verIdx)
				idem := fmt.Sprintf("rel-%s-%s", pkg, ver)
				body := fmt.Sprintf(`{"package":%q,"version":%q,"day":0}`, pkg, ver)
				code, respRaw, _ := e.req("POST", "/releases", "tok-feed", idem, body)
				if code != 201 {
					errCh <- fmt.Errorf("release %s@%s status=%d body=%s", pkg, ver, code, respRaw)
					return
				}
			}
			// Concurrent duplicate Idempotency-Key race!
			code, _, _ := e.req("POST", "/releases", "tok-feed", "shared-race-key",
				`{"package":"pkg-000","version":"9.9.9","day":0}`)
			if code != 201 {
				errCh <- fmt.Errorf("shared-race-key status=%d", code)
			}
		}(w)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	// Publish fixed version 2.0.0 for first 30 packages and 60 advisories, scan 50 deployments with 30 packages each
	for pIdx := 0; pIdx < 30; pIdx++ {
		pkg := fmt.Sprintf("pkg-%03d", pIdx)
		st, _, _ = e.req("POST", "/releases", "tok-feed", fmt.Sprintf("fix-%d", pIdx),
			fmt.Sprintf(`{"package":%q,"version":"2.0.0","day":1}`, pkg))
		if st != 201 {
			t.Fatalf("fix release: %d", st)
		}
		for a := 0; a < 2; a++ {
			advID := fmt.Sprintf("ADV-%03d-%d", pIdx, a)
			st, _, _ = e.req("POST", "/advisories", "tok-feed", "adv-"+advID, fmt.Sprintf(`{
				"advisory_id": %q, "package": %q,
				"ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
				"severity": %d, "likelihood": 250, "day": 1
			}`, advID, pkg, 40+(pIdx%60)))
			if st != 201 {
				t.Fatalf("advisory %s: %d", advID, st)
			}
		}
	}

	scanPkgs := make([]PackageVersion, 30)
	for pIdx := 0; pIdx < 30; pIdx++ {
		scanPkgs[pIdx] = PackageVersion{Package: fmt.Sprintf("pkg-%03d", pIdx), Version: "1.0.0"}
	}
	scanPkgsJSON, _ := json.Marshal(scanPkgs)
	for dIdx := 0; dIdx < 50; dIdx++ {
		depID := fmt.Sprintf("dep-%03d", dIdx)
		st, _, _ = e.req("POST", "/deployments/"+depID+"/scans", "tok-scanner", "scan-"+depID,
			fmt.Sprintf(`{"day": 2, "packages": %s}`, string(scanPkgsJSON)))
		if st != 200 {
			t.Fatalf("scan %s: %d", depID, st)
		}
	}

	// Test pagination across all 50 * 60 = 3,000 open exposures in chunks of 500
	start := time.Now()
	totalFetched := 0
	after := ""
	for {
		path := "/exposures?limit=500"
		if after != "" {
			path += "&after=" + after
		}
		st, _, page := e.req("GET", path, "tok-ops", "", "")
		if st != 200 {
			t.Fatalf("exposures page failed: %d", st)
		}
		items := page["exposures"].([]any)
		totalFetched += len(items)
		hasMore := page["has_more"].(bool)
		if !hasMore {
			break
		}
		last := items[len(items)-1].(map[string]any)
		after = last["deployment_id"].(string) + "/" + last["advisory_id"].(string)
	}
	if totalFetched != 3000 {
		t.Fatalf("paginated exposures = %d, want 3000", totalFetched)
	}

	// Plan generation with 200 slots must be sub-second
	planStart := time.Now()
	st, _, planRes := e.req("POST", "/plans", "tok-ops", "scale-plan", `{"day": 3, "slots": 200}`)
	planElapsed := time.Since(planStart)
	if st != 201 {
		t.Fatalf("scale plan failed: %d", st)
	}
	if planElapsed > 500*time.Millisecond {
		t.Fatalf("plan took too long: %v", planElapsed)
	}
	if len(planRes["plan"].(map[string]any)["upgrades"].([]any)) != 200 {
		t.Fatalf("expected 200 upgrades")
	}
	t.Logf("3,000 exposures paginated + 200-slot plan computed in %v (plan=%v)", time.Since(start), planElapsed)
}

func TestMaxScaleExportUnderOneSecond(t *testing.T) {
	// Directly populate a full §2 max-scale state (20 teams, 300 deployments x 30 packages,
	// 3,000 releases, 600 advisories -> 54,000 open exposures) and verify GET /_test/export < 1s
	// and pretty-printed/key-sorted POST /_test/import < 10s.
	e := newTestEnv(t)

	teams := make([]Team, 20)
	activeTokens := []ActiveTokenEntry{
		{Token: "tok-feed", Kind: CallerFeed},
		{Token: "tok-scanner", Kind: CallerScanner},
		{Token: "tok-ops", Kind: CallerOps},
	}
	usedTokens := []string{"tok-feed", "tok-scanner", "tok-ops"}
	for i := 0; i < 20; i++ {
		tid := fmt.Sprintf("team-%02d", i)
		tok := fmt.Sprintf("tok-team-%02d", i)
		teams[i] = Team{TeamID: tid}
		activeTokens = append(activeTokens, ActiveTokenEntry{Token: tok, Kind: CallerTeam, TeamID: tid})
		usedTokens = append(usedTokens, tok)
	}

	releases := make([]Release, 0, 3000)
	for p := 0; p < 100; p++ {
		pkg := fmt.Sprintf("pkg-%03d", p)
		for v := 0; v < 30; v++ {
			releases = append(releases, Release{
				Package: pkg,
				Version: fmt.Sprintf("1.%d.0", v),
				Day:     0,
			})
		}
	}

	s100 := "1.0.0"
	s129 := "1.29.0"
	advisories := make([]Advisory, 0, 600)
	for p := 0; p < 100; p++ {
		pkg := fmt.Sprintf("pkg-%03d", p)
		for a := 0; a < 6; a++ {
			advisories = append(advisories, Advisory{
				AdvisoryID:   fmt.Sprintf("ADV-%03d-%d", p, a),
				Package:      pkg,
				Ranges:       []VersionRange{{Introduced: &s100, Fixed: &s129}},
				Severity:     75,
				Likelihood:   300,
				PublishedDay: 1,
			})
		}
	}

	scanDay := int64(2)
	deployments := make([]Deployment, 300)
	openExposures := make([]StoredExposure, 0, 54000)
	for d := 0; d < 300; d++ {
		did := fmt.Sprintf("dep-%03d", d)
		pkgs := make([]PackageVersion, 30)
		for j := 0; j < 30; j++ {
			pIdx := (d + j) % 100
			pkg := fmt.Sprintf("pkg-%03d", pIdx)
			pkgs[j] = PackageVersion{Package: pkg, Version: "1.0.0"}
			for a := 0; a < 6; a++ {
				openExposures = append(openExposures, StoredExposure{
					DeploymentID: did,
					AdvisoryID:   fmt.Sprintf("ADV-%03d-%d", pIdx, a),
					Package:      pkg,
					Version:      "1.0.0",
					OpenedDay:    2,
					FixBy:        32,
				})
			}
		}
		deployments[d] = Deployment{
			DeploymentID: did,
			TeamID:       fmt.Sprintf("team-%02d", d%20),
			Criticality:  (d % 5) + 1,
			Windows:      []int{d % 7, (d + 3) % 7},
			Packages:     pkgs,
			LastScanDay:  &scanDay,
		}
	}

	idempRecords := make([]IdempotencyRecord, 0, 4000)
	for i := 0; i < 4000; i++ {
		idempRecords = append(idempRecords, IdempotencyRecord{
			CallerScope:   "role:feed",
			Key:           fmt.Sprintf("idem-scale-%04d", i),
			Method:        "POST",
			Path:          "/releases",
			CanonicalBody: fmt.Sprintf(`{"day":0,"package":"pkg-%03d","version":"1.%d.0"}`, i%100, i%30),
			Status:        201,
			ResponseBody:  fmt.Sprintf(`{"release":{"package":"pkg-%03d","version":"1.%d.0","day":0}}`, i%100, i%30),
		})
	}

	seedSnap := SnapshotData{
		Teams:              teams,
		ActiveTokens:       activeTokens,
		UsedTokens:         usedTokens,
		Deployments:        deployments,
		Releases:           releases,
		Advisories:         advisories,
		OpenExposures:      openExposures,
		Plans:              []Plan{},
		HighestAcceptedDay: 2,
		IdempotencyRecords: idempRecords,
	}
	seedDoc, err := MarshalExportDocument(seedSnap)
	if err != nil {
		t.Fatalf("MarshalExportDocument: %v", err)
	}
	// Notice seedSnap wasn't sorted via toSnapshotData yet, so load into store directly via buildStateFromSnapshot
	st0, err := buildStateFromSnapshot(seedSnap, 1, 0)
	if err != nil {
		t.Fatalf("buildStateFromSnapshot: %v", err)
	}
	_ = seedDoc
	e.store.mu.Lock()
	e.store.state = st0
	e.store.mu.Unlock()

	t0 := time.Now()
	resp, err := http.Get(e.srv.URL + "/_test/export")
	if err != nil {
		t.Fatalf("http.Get export: %v", err)
	}
	exportRawBytes, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	exportElapsed := time.Since(t0)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("max-scale export status=%d err=%v", resp.StatusCode, err)
	}
	if exportElapsed >= 800*time.Millisecond {
		t.Fatalf("max-scale GET /_test/export too slow: %v (bytes=%d)", exportElapsed, len(exportRawBytes))
	}

	var exportParsed map[string]any
	if err := json.Unmarshal(exportRawBytes, &exportParsed); err != nil {
		t.Fatalf("unmarshal export: %v", err)
	}

	// Pretty-print with sorted map keys (equivalent to Python json.dumps(..., indent=2, sort_keys=True))
	prettyBytes, err := json.MarshalIndent(exportParsed, "", "  ")
	if err != nil {
		t.Fatalf("MarshalIndent: %v", err)
	}

	e2 := newTestEnv(t)
	t1 := time.Now()
	impCode, impRaw, _ := e2.req("POST", "/_test/import", "", "", string(prettyBytes))
	importElapsed := time.Since(t1)
	if impCode != 204 {
		t.Fatalf("max-scale import failed: %d %s", impCode, impRaw)
	}
	if importElapsed >= 9*time.Second {
		t.Fatalf("max-scale POST /_test/import too slow: %v", importElapsed)
	}
	t.Logf("max-scale (54,000 exposures, %d bytes): export=%v, pretty-import=%v", len(exportRawBytes), exportElapsed, importElapsed)
}
