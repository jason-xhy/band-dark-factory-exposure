package main

import (
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func s4MustReq(t *testing.T, srv http.Handler, method, path, token, idemKey, body string) (int, []byte) {
	t.Helper()
	var rBody *strings.Reader
	if body != "" {
		rBody = strings.NewReader(body)
	} else {
		rBody = strings.NewReader("")
	}
	req := httptest.NewRequest(method, path, rBody)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if idemKey != "" {
		req.Header.Set("Idempotency-Key", idemKey)
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

func s4SetupServer(t *testing.T) (*Store, *Server, string) {
	t.Helper()
	dir := t.TempDir()
	store, err := OpenStore(dir)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	srv := NewServer(store)

	resetBody := `{
		"teams": [
			{"team_id": "t1", "token": "tok-t1"},
			{"team_id": "t2", "token": "tok-t2"}
		],
		"deployments": [
			{"deployment_id": "d1", "team_id": "t1", "criticality": 4, "windows": [0, 1, 2, 3, 4, 5, 6]},
			{"deployment_id": "d2", "team_id": "t2", "criticality": 2, "windows": [0, 3]}
		],
		"feed_token": "tok-feed",
		"scanner_token": "tok-scan",
		"ops_token": "tok-ops"
	}`
	code, resp := s4MustReq(t, srv, http.MethodPost, "/_test/reset", "", "", resetBody)
	if code != http.StatusNoContent {
		t.Fatalf("reset got %d: %s", code, string(resp))
	}
	return store, srv, dir
}

func TestStage4AmendmentsWithdrawalsAndLateExploits(t *testing.T) {
	_, srv, _ := s4SetupServer(t)

	// Publish releases 1.0.0, 1.1.0, 1.2.0, 1.3.0 on day 0.
	for i, v := range []string{"1.0.0", "1.1.0", "1.2.0", "1.3.0"} {
		code, b := s4MustReq(t, srv, http.MethodPost, "/releases", "tok-feed", fmt.Sprintf("rel-%d", i),
			fmt.Sprintf(`{"ecosystem":"wren","package":"libz","version":%q,"day":0}`, v))
		if code != http.StatusCreated {
			t.Fatalf("release %s got %d: %s", v, code, string(b))
		}
	}

	// Publish advisory A1 on day 3 (severity=50 -> +90d SLA).
	code, b := s4MustReq(t, srv, http.MethodPost, "/advisories", "tok-feed", "adv-A1",
		`{"advisory_id":"A1","ecosystem":"wren","package":"libz","ranges":[{"introduced":"1.0.0","fixed":"1.2.0"}],"severity":50,"likelihood":200,"day":3}`)
	if code != http.StatusCreated {
		t.Fatalf("post advisory got %d: %s", code, string(b))
	}
	var advResp struct {
		Advisory Advisory `json:"advisory"`
	}
	if err := json.Unmarshal(b, &advResp); err != nil {
		t.Fatalf("unmarshal advisory: %v", err)
	}
	if advResp.Advisory.AmendedDay != nil || advResp.Advisory.WithdrawnDay != nil {
		t.Fatalf("expected null amended_day and withdrawn_day, got %+v", advResp.Advisory)
	}
	if !bytes.Contains(b, []byte(`"amended_day":null`)) || !bytes.Contains(b, []byte(`"withdrawn_day":null`)) {
		t.Fatalf("expected explicit amended_day:null and withdrawn_day:null in JSON: %s", string(b))
	}

	// Scan d1 on day 4 with libz 1.1.0 -> exposed (opened_day=4, fix_by=94).
	code, b = s4MustReq(t, srv, http.MethodPost, "/deployments/d1/scans", "tok-scan", "scan-1",
		`{"day":4,"packages":[{"ecosystem":"wren","package":"libz","version":"1.1.0"}]}`)
	if code != http.StatusOK {
		t.Fatalf("scan got %d: %s", code, string(b))
	}

	// Validation & §4 order checks on amendments:
	// 1. Unknown advisory returns 404 before body check.
	code, _ = s4MustReq(t, srv, http.MethodPost, "/advisories/NO_SUCH/amendments", "tok-feed", "", `not-json`)
	if code != http.StatusNotFound {
		t.Fatalf("unknown advisory amendment expected 404, got %d", code)
	}
	// 2. Forbidden caller returns 403.
	code, _ = s4MustReq(t, srv, http.MethodPost, "/advisories/A1/amendments", "tok-ops", "k1", `{"day":5,"severity":80}`)
	if code != http.StatusForbidden {
		t.Fatalf("ops amendment expected 403, got %d", code)
	}
	// 3. Neither ranges nor severity -> 422.
	code, _ = s4MustReq(t, srv, http.MethodPost, "/advisories/A1/amendments", "tok-feed", "k-empty", `{"day":5}`)
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("amendment without ranges/severity expected 422, got %d", code)
	}
	// 4. Stale day (< 4) -> 409 stale_time, cached under idempotency.
	code, bStale := s4MustReq(t, srv, http.MethodPost, "/advisories/A1/amendments", "tok-feed", "k-stale-amd", `{"day":2,"severity":80}`)
	if code != http.StatusConflict {
		t.Fatalf("stale amendment expected 409, got %d", code)
	}

	// Amend severity from 50 (+90d) to 95 (+7d) on day 12!
	// Now live fix_by becomes 4 + 7 = 11 -> overdue on day 12!
	// But as_of=10 still had severity 50 -> fix_by = 4 + 90 = 94 (not overdue)!
	code, b = s4MustReq(t, srv, http.MethodPost, "/advisories/A1/amendments", "tok-feed", "amd-1",
		`{"day":12,"severity":95}`)
	if code != http.StatusOK {
		t.Fatalf("amend severity got %d: %s", code, string(b))
	}
	_ = json.Unmarshal(b, &advResp)
	if advResp.Advisory.AmendedDay == nil || *advResp.Advisory.AmendedDay != 12 || advResp.Advisory.Severity != 95 {
		t.Fatalf("unexpected amended advisory: %+v", advResp.Advisory)
	}

	// Replay earlier stale refusal after day advanced to 12.
	codeReplay, bReplay := s4MustReq(t, srv, http.MethodPost, "/advisories/A1/amendments", "tok-feed", "k-stale-amd", `{"day":2,"severity":80}`)
	if codeReplay != http.StatusConflict || !bytes.Equal(bStale, bReplay) {
		t.Fatalf("expected exact idempotent replay of stale amendment")
	}

	// Live exposures at day 12: fix_by=11, overdue=true, accepted_until=null.
	code, b = s4MustReq(t, srv, http.MethodGet, "/exposures", "tok-ops", "", "")
	if code != http.StatusOK {
		t.Fatalf("get exposures live got %d", code)
	}
	var expList struct {
		Exposures []ExposureView `json:"exposures"`
	}
	_ = json.Unmarshal(b, &expList)
	if len(expList.Exposures) != 1 || expList.Exposures[0].FixBy != 11 || !expList.Exposures[0].Overdue || expList.Exposures[0].AcceptedUntil != nil {
		t.Fatalf("unexpected live exposure after severity amendment: %+v (%s)", expList.Exposures, string(b))
	}
	if !bytes.Contains(b, []byte(`"accepted_until":null`)) {
		t.Fatalf("expected explicit accepted_until:null in exposure JSON: %s", string(b))
	}

	// Historical as_of=10: severity on day 10 was 50 -> fix_by=94, overdue=false!
	code, b = s4MustReq(t, srv, http.MethodGet, "/exposures?as_of=10", "tok-ops", "", "")
	if code != http.StatusOK {
		t.Fatalf("get exposures as_of=10 got %d", code)
	}
	_ = json.Unmarshal(b, &expList)
	if len(expList.Exposures) != 1 || expList.Exposures[0].FixBy != 94 || expList.Exposures[0].Overdue {
		t.Fatalf("expected as_of=10 fix_by=94 overdue=false, got %+v", expList.Exposures)
	}

	// Amend ranges on day 14 to [1.0.0, 1.1.0) -> narrows out 1.1.0, closing exposure!
	code, b = s4MustReq(t, srv, http.MethodPost, "/advisories/A1/amendments", "tok-feed", "amd-2",
		`{"day":14,"ranges":[{"introduced":"1.0.0","fixed":"1.1.0"}]}`)
	if code != http.StatusOK {
		t.Fatalf("amend ranges narrow got %d: %s", code, string(b))
	}
	code, b = s4MustReq(t, srv, http.MethodGet, "/exposures", "tok-ops", "", "")
	_ = json.Unmarshal(b, &expList)
	if len(expList.Exposures) != 0 {
		t.Fatalf("expected 0 exposures after narrowing amendment, got %+v", expList.Exposures)
	}

	// Amend ranges on day 16 back to [1.0.0, 1.3.0) -> reopens NEW exposure with opened_day=16!
	code, b = s4MustReq(t, srv, http.MethodPost, "/advisories/A1/amendments", "tok-feed", "amd-3",
		`{"day":16,"ranges":[{"introduced":"1.0.0","fixed":"1.3.0"}]}`)
	if code != http.StatusOK {
		t.Fatalf("amend ranges widen got %d: %s", code, string(b))
	}
	code, b = s4MustReq(t, srv, http.MethodGet, "/exposures", "tok-ops", "", "")
	_ = json.Unmarshal(b, &expList)
	if len(expList.Exposures) != 1 || expList.Exposures[0].OpenedDay != 16 || expList.Exposures[0].FixBy != 23 {
		t.Fatalf("expected reopened exposure opened_day=16 fix_by=23, got %+v", expList.Exposures)
	}

	// Late exploit checks on day 20:
	// 1. since > day -> 422
	code, _ = s4MustReq(t, srv, http.MethodPost, "/advisories/A1/exploited", "tok-feed", "exp-bad1", `{"day":20,"since":21}`)
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("since > day expected 422, got %d", code)
	}
	// 2. since < 0 -> 422
	code, _ = s4MustReq(t, srv, http.MethodPost, "/advisories/A1/exploited", "tok-feed", "exp-bad2", `{"day":20,"since":-1}`)
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("since < 0 expected 422, got %d", code)
	}
	// 3. since < published_day (3) -> 409 before_publication
	code, _ = s4MustReq(t, srv, http.MethodPost, "/advisories/A1/exploited", "tok-feed", "exp-before", `{"day":20,"since":2}`)
	if code != http.StatusConflict {
		t.Fatalf("since < published_day expected 409 before_publication, got %d", code)
	}
	// 4. Valid late exploit: day=20, since=8!
	code, b = s4MustReq(t, srv, http.MethodPost, "/advisories/A1/exploited", "tok-feed", "exp-ok", `{"day":20,"since":8}`)
	if code != http.StatusOK {
		t.Fatalf("valid late exploit got %d: %s", code, string(b))
	}
	_ = json.Unmarshal(b, &advResp)
	if advResp.Advisory.ExploitedDay == nil || *advResp.Advisory.ExploitedDay != 8 {
		t.Fatalf("expected exploited_day=8, got %+v", advResp.Advisory)
	}

	// Verify as_of=10 (no known) sees exploited=true (8 <= 10), while as_of=10&known=16 sees exploited=false!
	_, b = s4MustReq(t, srv, http.MethodGet, "/exposures?as_of=10", "tok-ops", "", "")
	_ = json.Unmarshal(b, &expList)
	if len(expList.Exposures) != 1 || !expList.Exposures[0].Exploited {
		t.Fatalf("expected as_of=10 (known now) exploited=true, got %+v", expList.Exposures)
	}
	_, b = s4MustReq(t, srv, http.MethodGet, "/exposures?as_of=10&known=16", "tok-ops", "", "")
	_ = json.Unmarshal(b, &expList)
	if len(expList.Exposures) != 1 || expList.Exposures[0].Exploited {
		t.Fatalf("expected as_of=10&known=16 exploited=false, got %+v", expList.Exposures)
	}
	_, b = s4MustReq(t, srv, http.MethodGet, "/exposures?as_of=10&known=20", "tok-ops", "", "")
	_ = json.Unmarshal(b, &expList)
	if len(expList.Exposures) != 1 || !expList.Exposures[0].Exploited {
		t.Fatalf("expected as_of=10&known=20 exploited=true, got %+v", expList.Exposures)
	}

	// Withdraw A1 on day 22:
	code, _ = s4MustReq(t, srv, http.MethodPost, "/advisories/A1/withdrawal", "tok-feed", "wdr-extra", `{"day":22,"reason":"fp"}`)
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("withdrawal extra field expected 422, got %d", code)
	}
	code, b = s4MustReq(t, srv, http.MethodPost, "/advisories/A1/withdrawal", "tok-feed", "wdr-1", `{"day":22}`)
	if code != http.StatusOK {
		t.Fatalf("withdraw got %d: %s", code, string(b))
	}
	_ = json.Unmarshal(b, &advResp)
	if advResp.Advisory.WithdrawnDay == nil || *advResp.Advisory.WithdrawnDay != 22 || advResp.Advisory.AmendedDay == nil || *advResp.Advisory.AmendedDay != 16 {
		t.Fatalf("unexpected withdrawn advisory record: %+v", advResp.Advisory)
	}

	// Live exposures now 0; amending, withdrawing, or flagging withdrawn advisory is 409 withdrawn!
	_, b = s4MustReq(t, srv, http.MethodGet, "/exposures", "tok-ops", "", "")
	_ = json.Unmarshal(b, &expList)
	if len(expList.Exposures) != 0 {
		t.Fatalf("expected 0 open exposures after withdrawal, got %+v", expList.Exposures)
	}
	for _, tc := range []struct {
		path string
		body string
		key  string
	}{
		{"/advisories/A1/amendments", `{"day":22,"severity":50}`, "post-wdr-amd"},
		{"/advisories/A1/withdrawal", `{"day":22}`, "post-wdr-wdr"},
		{"/advisories/A1/exploited", `{"day":22}`, "post-wdr-exp"},
	} {
		c, rb := s4MustReq(t, srv, http.MethodPost, tc.path, "tok-feed", tc.key, tc.body)
		if c != http.StatusConflict || !bytes.Contains(rb, []byte(`"withdrawn"`)) {
			t.Fatalf("%s on withdrawn advisory expected 409 withdrawn, got %d: %s", tc.path, c, string(rb))
		}
	}
}

func TestStage4LateScansAndReadingKnown(t *testing.T) {
	_, srv, _ := s4SetupServer(t)

	for i, v := range []string{"1.0.0", "1.1.0", "1.2.0"} {
		code, _ := s4MustReq(t, srv, http.MethodPost, "/releases", "tok-feed", fmt.Sprintf("r-%d", i),
			fmt.Sprintf(`{"package":"pkg","version":%q,"day":0}`, v))
		if code != http.StatusCreated {
			t.Fatalf("release failed: %d", code)
		}
	}
	// Advisory A1 published day 2 covering [1.0.0, 1.2.0)
	code, _ := s4MustReq(t, srv, http.MethodPost, "/advisories", "tok-feed", "a1",
		`{"advisory_id":"A1","package":"pkg","ranges":[{"introduced":"1.0.0","fixed":"1.2.0"}],"severity":75,"likelihood":100,"day":2}`)
	if code != http.StatusCreated {
		t.Fatalf("advisory failed: %d", code)
	}

	// Scan d1 on day 15 with 1.1.0 -> advances highestAcceptedDay to 15, opened_day=15.
	code, _ = s4MustReq(t, srv, http.MethodPost, "/deployments/d1/scans", "tok-scan", "s-15",
		`{"day":15,"packages":[{"package":"pkg","version":"1.1.0"}]}`)
	if code != http.StatusOK {
		t.Fatalf("scan day 15 failed: %d", code)
	}
	// Advance highestAcceptedDay to 20 via POST /plans on day 20 (slots=0).
	code, _ = s4MustReq(t, srv, http.MethodPost, "/plans", "tok-ops", "p-20", `{"day":20,"slots":0}`)
	if code != http.StatusCreated {
		t.Fatalf("plan day 20 failed: %d", code)
	}

	// Late scan boundary: 20 - 15 = 5 -> 409 stale_time; 20 - 14 = 6 -> 200 OK!
	code, b := s4MustReq(t, srv, http.MethodPost, "/deployments/d1/scans", "tok-scan", "s-5-too-old",
		`{"day":5,"packages":[{"package":"pkg","version":"1.0.0"}]}`)
	if code != http.StatusConflict || !bytes.Contains(b, []byte(`"stale_time"`)) {
		t.Fatalf("scan day 5 at max_day=20 expected 409 stale_time, got %d: %s", code, string(b))
	}
	// Non-scan endpoints still enforce day >= 20.
	code, _ = s4MustReq(t, srv, http.MethodPost, "/deployments/d1/changes", "tok-ops", "c-19", `{"day":19,"criticality":5}`)
	if code != http.StatusConflict {
		t.Fatalf("non-scan day 19 expected 409 stale_time, got %d", code)
	}

	// Late scan on day 6 (1.0.0, vulnerable) -> backdates opened_day from 15 to 6, while keeping last_scan_day=15 and packages=[1.1.0]!
	code, b = s4MustReq(t, srv, http.MethodPost, "/deployments/d1/scans", "tok-scan", "s-6",
		`{"day":6,"packages":[{"package":"pkg","version":"1.0.0"}]}`)
	if code != http.StatusOK {
		t.Fatalf("late scan day 6 expected 200, got %d: %s", code, string(b))
	}
	var depResp struct {
		Deployment Deployment `json:"deployment"`
	}
	_ = json.Unmarshal(b, &depResp)
	if depResp.Deployment.LastScanDay == nil || *depResp.Deployment.LastScanDay != 15 ||
		len(depResp.Deployment.Packages) != 1 || depResp.Deployment.Packages[0].Version != "1.1.0" {
		t.Fatalf("late scan must keep highest last_scan_day=15 and current version=1.1.0, got %+v", depResp.Deployment)
	}

	// Check live opened_day is now 6!
	_, b = s4MustReq(t, srv, http.MethodGet, "/exposures", "tok-ops", "", "")
	var expList struct {
		Exposures []ExposureView `json:"exposures"`
	}
	_ = json.Unmarshal(b, &expList)
	if len(expList.Exposures) != 1 || expList.Exposures[0].OpenedDay != 6 || expList.Exposures[0].Version != "1.1.0" {
		t.Fatalf("expected backdated opened_day=6 with version=1.1.0, got %+v", expList.Exposures)
	}

	// Check as_of=16&known=18 (before day 20 plan & before s-6 arrived!) -> opened_day was still 15!
	_, b = s4MustReq(t, srv, http.MethodGet, "/exposures?as_of=16&known=18", "tok-ops", "", "")
	_ = json.Unmarshal(b, &expList)
	if len(expList.Exposures) != 1 || expList.Exposures[0].OpenedDay != 15 {
		t.Fatalf("expected as_of=16&known=18 opened_day=15, got %+v", expList.Exposures)
	}
	// And as_of=8&known=18 -> 0 exposures (on day 18, service didn't know d1 ran anything on day 8)!
	_, b = s4MustReq(t, srv, http.MethodGet, "/exposures?as_of=8&known=18", "tok-ops", "", "")
	_ = json.Unmarshal(b, &expList)
	if len(expList.Exposures) != 0 {
		t.Fatalf("expected as_of=8&known=18 to have 0 exposures, got %+v", expList.Exposures)
	}

	// Now late scan on day 10 reports SAFE version 1.2.0 -> splits [6, 10) and [15, inf)!
	code, _ = s4MustReq(t, srv, http.MethodPost, "/deployments/d1/scans", "tok-scan", "s-10-safe",
		`{"day":10,"packages":[{"package":"pkg","version":"1.2.0"}]}`)
	if code != http.StatusOK {
		t.Fatalf("late safe scan day 10 failed: %d", code)
	}
	// Live opened_day reverts to 15!
	_, b = s4MustReq(t, srv, http.MethodGet, "/exposures", "tok-ops", "", "")
	_ = json.Unmarshal(b, &expList)
	if len(expList.Exposures) != 1 || expList.Exposures[0].OpenedDay != 15 {
		t.Fatalf("expected split exposure opened_day=15, got %+v", expList.Exposures)
	}
	// as_of=8 (known now) -> open with opened_day=6, version=1.0.0
	_, b = s4MustReq(t, srv, http.MethodGet, "/exposures?as_of=8", "tok-ops", "", "")
	_ = json.Unmarshal(b, &expList)
	if len(expList.Exposures) != 1 || expList.Exposures[0].OpenedDay != 6 || expList.Exposures[0].Version != "1.0.0" {
		t.Fatalf("expected as_of=8 opened_day=6 version=1.0.0, got %+v", expList.Exposures)
	}
	// as_of=12 (known now) -> 0 exposures!
	_, b = s4MustReq(t, srv, http.MethodGet, "/exposures?as_of=12", "tok-ops", "", "")
	_ = json.Unmarshal(b, &expList)
	if len(expList.Exposures) != 0 {
		t.Fatalf("expected as_of=12 0 exposures, got %+v", expList.Exposures)
	}
	// GET /deployments/d1?as_of=12 -> last_scan_day=10, version=1.2.0
	code, b = s4MustReq(t, srv, http.MethodGet, "/deployments/d1?as_of=12", "tok-ops", "", "")
	if code != http.StatusOK {
		t.Fatalf("get deployment as_of=12 failed: %d", code)
	}
	_ = json.Unmarshal(b, &depResp)
	if depResp.Deployment.LastScanDay == nil || *depResp.Deployment.LastScanDay != 10 || depResp.Deployment.Packages[0].Version != "1.2.0" {
		t.Fatalf("expected deployment as_of=12 last_scan_day=10 version=1.2.0, got %+v", depResp.Deployment)
	}

	// Query validation precedence checks on GET /exposures and GET /summary:
	// known without as_of -> 422
	code, _ = s4MustReq(t, srv, http.MethodGet, "/exposures?known=10", "tok-ops", "", "")
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("known without as_of expected 422, got %d", code)
	}
	code, _ = s4MustReq(t, srv, http.MethodGet, "/summary?known=10", "tok-ops", "", "")
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("summary known without as_of expected 422, got %d", code)
	}
	// known < as_of checked before deployment_id 404!
	code, _ = s4MustReq(t, srv, http.MethodGet, "/exposures?deployment_id=nonexistent&as_of=10&known=9", "tok-ops", "", "")
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("known < as_of before deployment_id 404 expected 422, got %d", code)
	}
	// valid known + nonexistent deployment_id -> 404!
	code, _ = s4MustReq(t, srv, http.MethodGet, "/exposures?deployment_id=nonexistent&as_of=10&known=10", "tok-ops", "", "")
	if code != http.StatusNotFound {
		t.Fatalf("valid known with unknown deployment_id expected 404, got %d", code)
	}
}

func TestStage4AcceptedRiskAndCoupledPlans(t *testing.T) {
	_, srv, _ := s4SetupServer(t)

	// Setup coupled dependencies in wren:
	// app 1.0.0 requires libz [1.0.0, 1.1.0); app 2.0.0 requires libz [1.1.0, 2.0.0)
	// libz 1.0.0, libz 1.1.0
	s4MustReq(t, srv, http.MethodPost, "/releases", "tok-feed", "r1", `{"ecosystem":"wren","package":"libz","version":"1.0.0","day":0}`)
	s4MustReq(t, srv, http.MethodPost, "/releases", "tok-feed", "r2", `{"ecosystem":"wren","package":"libz","version":"1.1.0","day":0}`)
	s4MustReq(t, srv, http.MethodPost, "/releases", "tok-feed", "r3",
		`{"ecosystem":"wren","package":"app","version":"1.0.0","day":0,"requires":[{"package":"libz","range":{"introduced":"1.0.0","fixed":"1.1.0"}}]}`)
	s4MustReq(t, srv, http.MethodPost, "/releases", "tok-feed", "r4",
		`{"ecosystem":"wren","package":"app","version":"2.0.0","day":0,"requires":[{"package":"libz","range":{"introduced":"1.1.0","fixed":"2.0.0"}}]}`)

	// Advisory A_libz (severity=95 -> +7d SLA) and A_app (severity=80 -> +30d SLA)
	s4MustReq(t, srv, http.MethodPost, "/advisories", "tok-feed", "a-libz",
		`{"advisory_id":"A_libz","ecosystem":"wren","package":"libz","ranges":[{"introduced":"1.0.0","fixed":"1.1.0"}],"severity":95,"likelihood":500,"day":1}`)
	s4MustReq(t, srv, http.MethodPost, "/advisories/A_libz/exploited", "tok-feed", "exp-libz", `{"day":1}`)

	// Scan d1 on day 2 running app 1.0.0 + libz 1.0.0 -> exposed to A_libz (opened=2, fix_by=9).
	s4MustReq(t, srv, http.MethodPost, "/deployments/d1/scans", "tok-scan", "sc-d1",
		`{"day":2,"packages":[{"ecosystem":"wren","package":"app","version":"1.0.0"},{"ecosystem":"wren","package":"libz","version":"1.0.0"}]}`)

	// RBAC & error checks on POST /acceptances:
	// Team t2 trying to accept d1 (owned by t1) -> 404 not_found!
	code, _ := s4MustReq(t, srv, http.MethodPost, "/acceptances", "tok-t2", "acc-t2",
		`{"deployment_id":"d1","advisory_id":"A_libz","until":20,"day":12}`)
	if code != http.StatusNotFound {
		t.Fatalf("other team acceptance expected 404, got %d", code)
	}
	// until < day -> 422
	code, _ = s4MustReq(t, srv, http.MethodPost, "/acceptances", "tok-t1", "acc-bad",
		`{"deployment_id":"d1","advisory_id":"A_libz","until":11,"day":12}`)
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("until < day expected 422, got %d", code)
	}
	// Unknown advisory -> 409 not_exposed
	code, b := s4MustReq(t, srv, http.MethodPost, "/acceptances", "tok-t1", "acc-unexp",
		`{"deployment_id":"d1","advisory_id":"UNKNOWN","until":20,"day":12}`)
	if code != http.StatusConflict || !bytes.Contains(b, []byte(`"not_exposed"`)) {
		t.Fatalf("unknown advisory expected 409 not_exposed, got %d: %s", code, string(b))
	}

	// Team t1 accepts (d1, A_libz) on day 12 until 20 -> 201!
	code, b = s4MustReq(t, srv, http.MethodPost, "/acceptances", "tok-t1", "acc-1",
		`{"deployment_id":"d1","advisory_id":"A_libz","until":20,"day":12}`)
	if code != http.StatusCreated {
		t.Fatalf("accept risk got %d: %s", code, string(b))
	}
	// Ops adds overlapping acceptance on day 12 until 30 -> accepted_until becomes 30!
	code, _ = s4MustReq(t, srv, http.MethodPost, "/acceptances", "tok-ops", "acc-2",
		`{"deployment_id":"d1","advisory_id":"A_libz","until":30,"day":12}`)
	if code != http.StatusCreated {
		t.Fatalf("ops overlapping acceptance got %d", code)
	}

	// Check GET /summary on day 12 (past fix_by=9 and exploited=true, but accepted!):
	// open_exposures=1, overdue=0, exploited_open=1, risk=0!
	code, b = s4MustReq(t, srv, http.MethodGet, "/summary", "tok-ops", "", "")
	if code != http.StatusOK {
		t.Fatalf("summary got %d", code)
	}
	var sum struct {
		Day           int64 `json:"day"`
		OpenExposures int   `json:"open_exposures"`
		Overdue       int   `json:"overdue"`
		ExploitedOpen int   `json:"exploited_open"`
		Risk          int64 `json:"risk"`
	}
	_ = json.Unmarshal(b, &sum)
	if sum.OpenExposures != 1 || sum.Overdue != 0 || sum.ExploitedOpen != 1 || sum.Risk != 0 {
		t.Fatalf("expected accepted exposure summary open=1 overdue=0 exploited_open=1 risk=0, got %+v", sum)
	}

	// Check POST /plans on day 12 with slots=5: only exposure is accepted -> 0 upgrades!
	code, b = s4MustReq(t, srv, http.MethodPost, "/plans", "tok-ops", "plan-12", `{"day":12,"slots":5}`)
	if code != http.StatusCreated {
		t.Fatalf("plan day 12 got %d: %s", code, string(b))
	}
	var planResp struct {
		Plan Plan `json:"plan"`
	}
	_ = json.Unmarshal(b, &planResp)
	if len(planResp.Plan.Upgrades) != 0 {
		t.Fatalf("expected 0 upgrades when all open exposures are accepted, got %+v", planResp.Plan.Upgrades)
	}

	// Now publish A_app (NOT accepted!) on day 13 covering app [1.0.0, 2.0.0)!
	// Closing A_app requires upgrading app -> 2.0.0 AND libz -> 1.1.0 together (2 slots).
	s4MustReq(t, srv, http.MethodPost, "/advisories", "tok-feed", "a-app",
		`{"advisory_id":"A_app","ecosystem":"wren","package":"app","ranges":[{"introduced":"1.0.0","fixed":"2.0.0"}],"severity":80,"likelihood":300,"day":13}`)
	code, b = s4MustReq(t, srv, http.MethodPost, "/plans", "tok-ops", "plan-13", `{"day":13,"slots":2}`)
	if code != http.StatusCreated {
		t.Fatalf("plan day 13 got %d: %s", code, string(b))
	}
	_ = json.Unmarshal(b, &planResp)
	if len(planResp.Plan.Upgrades) != 2 {
		t.Fatalf("expected coupled 2-upgrade bundle closing non-accepted A_app alongside accepted libz, got %+v", planResp.Plan.Upgrades)
	}

	// Simulate failed upgrade execution: no scan arrives, advance to day 31 (past until=30)!
	// Even if A_app is withdrawn on day 31, A_libz's acceptance expired on day 31 -> overdue=1, risk>0, and plan upgrades it!
	s4MustReq(t, srv, http.MethodPost, "/advisories/A_app/withdrawal", "tok-feed", "wdr-app", `{"day":31}`)
	_, b = s4MustReq(t, srv, http.MethodGet, "/summary", "tok-ops", "", "")
	_ = json.Unmarshal(b, &sum)
	if sum.OpenExposures != 1 || sum.Overdue != 1 || sum.Risk == 0 {
		t.Fatalf("expected expired acceptance on day 31 to become overdue with risk>0, got %+v", sum)
	}
	code, b = s4MustReq(t, srv, http.MethodPost, "/plans", "tok-ops", "plan-31", `{"day":31,"slots":2}`)
	_ = json.Unmarshal(b, &planResp)
	if code != http.StatusCreated || len(planResp.Plan.Upgrades) != 2 {
		t.Fatalf("expected day 31 plan to upgrade expired-acceptance A_libz via coupled bundle, got %d %+v", code, planResp.Plan.Upgrades)
	}
}

func TestStage4UpgradesTamperMatrixAndWALRecovery(t *testing.T) {
	store, srv, dataDir := s4SetupServer(t)

	// Build rich Stage 4 state, export v4z, test all 13 tamper cases, and verify WAL crash recovery!
	s4MustReq(t, srv, http.MethodPost, "/releases", "tok-feed", "r1", `{"ecosystem":"heron","package":"core","version":"1.0","day":0}`)
	s4MustReq(t, srv, http.MethodPost, "/releases", "tok-feed", "r2", `{"ecosystem":"heron","package":"core","version":"2.0","day":0}`)
	s4MustReq(t, srv, http.MethodPost, "/advisories", "tok-feed", "a1",
		`{"advisory_id":"ADV1","ecosystem":"heron","package":"core","ranges":[{"introduced":"1.0","fixed":"2.0"}],"severity":60,"likelihood":150,"day":2}`)
	s4MustReq(t, srv, http.MethodPost, "/deployments/d1/scans", "tok-scan", "sc1",
		`{"day":5,"packages":[{"ecosystem":"heron","package":"core","version":"1.0"}]}`)
	s4MustReq(t, srv, http.MethodPost, "/advisories/ADV1/amendments", "tok-feed", "am1", `{"day":8,"severity":92}`)
	s4MustReq(t, srv, http.MethodPost, "/advisories/ADV1/exploited", "tok-feed", "ex1", `{"day":10,"since":4}`)
	s4MustReq(t, srv, http.MethodPost, "/deployments/d1/scans", "tok-scan", "sc-late",
		`{"day":3,"packages":[{"ecosystem":"heron","package":"core","version":"1.0"}]}`)
	s4MustReq(t, srv, http.MethodPost, "/acceptances", "tok-t1", "ac1",
		`{"deployment_id":"d1","advisory_id":"ADV1","until":25,"day":10}`)
	s4MustReq(t, srv, http.MethodPost, "/plans", "tok-ops", "pl1", `{"day":12,"slots":4}`)

	code, exportDoc := s4MustReq(t, srv, http.MethodGet, "/_test/export", "", "", "")
	if code != http.StatusOK {
		t.Fatalf("export got %d: %s", code, string(exportDoc))
	}

	// Verify WAL recovery before compaction produces byte-identical export!
	if err := store.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}
	reopened, err := OpenStore(dataDir)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	srvReopened := NewServer(reopened)
	_, reExportDoc := s4MustReq(t, srvReopened, http.MethodGet, "/_test/export", "", "", "")
	if !bytes.Equal(exportDoc, reExportDoc) {
		t.Fatalf("export after WAL recovery differs from pre-crash export")
	}

	// Parse valid v4z envelope to synthesize 13 adversarial tamper cases against an independent target server.
	_, targetSrv, _ := s4SetupServer(t)
	_, baselineExport := s4MustReq(t, targetSrv, http.MethodGet, "/_test/export", "", "", "")

	var env struct {
		Format        string `json:"format"`
		FormatVersion int64  `json:"format_version"`
		Sha256        string `json:"sha256"`
		PayloadZ      string `json:"payload_z"`
	}
	if err := json.Unmarshal(exportDoc, &env); err != nil {
		t.Fatalf("unmarshal export envelope: %v", err)
	}
	compBytes, _ := base64.StdEncoding.DecodeString(env.PayloadZ)
	fr := flate.NewReader(bytes.NewReader(compBytes))
	var canonBuf bytes.Buffer
	_, _ = canonBuf.ReadFrom(fr)
	_ = fr.Close()
	canonicalRaw := canonBuf.Bytes()

	shaV4Z := func(b []byte) string {
		h := sha256.New()
		h.Write([]byte(exportChecksumPrefV4Z))
		h.Write(b)
		return hex.EncodeToString(h.Sum(nil))
	}
	deflateLevel := func(raw []byte, level int) []byte {
		var z bytes.Buffer
		w, _ := flate.NewWriter(&z, level)
		_, _ = w.Write(raw)
		_ = w.Close()
		return z.Bytes()
	}

	// Build tampered payloads:
	withTrailingGarbage := append(append([]byte(nil), compBytes...), 0xde, 0xad, 0xbe, 0xef)
	compLvl9 := deflateLevel(canonicalRaw, flate.BestCompression)
	compLvl0 := deflateLevel(canonicalRaw, flate.NoCompression)
	flipped := append([]byte(nil), compBytes...)
	flipped[len(flipped)/2] ^= 0x01
	prettyInner := append([]byte(" "), canonicalRaw...)
	compPrettyInner := deflateLevel(prettyInner, flate.BestSpeed)
	reorderedTeamsInner := bytes.Replace(canonicalRaw,
		[]byte(`[{"team_id":"t1"},{"team_id":"t2"}]`),
		[]byte(`[{"team_id":"t2"},{"team_id":"t1"}]`), 1)
	compReorderedInner := deflateLevel(reorderedTeamsInner, flate.BestSpeed)

	hWrongPref := sha256.New()
	hWrongPref.Write([]byte(exportChecksumPrefV3Z))
	hWrongPref.Write(compBytes)
	wrongPrefSha := hex.EncodeToString(hWrongPref.Sum(nil))

	tamperCases := []struct {
		name string
		body string
	}{
		{"trailing_garbage_orig_sha", fmt.Sprintf(`{"format":%q,"format_version":4,"sha256":%q,"payload_z":%q}`, env.Format, env.Sha256, base64.StdEncoding.EncodeToString(withTrailingGarbage))},
		{"trailing_garbage_recomputed_sha", fmt.Sprintf(`{"format":%q,"format_version":4,"sha256":%q,"payload_z":%q}`, env.Format, shaV4Z(withTrailingGarbage), base64.StdEncoding.EncodeToString(withTrailingGarbage))},
		{"deflate_level9_recomputed_sha", fmt.Sprintf(`{"format":%q,"format_version":4,"sha256":%q,"payload_z":%q}`, env.Format, shaV4Z(compLvl9), base64.StdEncoding.EncodeToString(compLvl9))},
		{"deflate_level0_recomputed_sha", fmt.Sprintf(`{"format":%q,"format_version":4,"sha256":%q,"payload_z":%q}`, env.Format, shaV4Z(compLvl0), base64.StdEncoding.EncodeToString(compLvl0))},
		{"wrong_v3z_domain_prefix", fmt.Sprintf(`{"format":%q,"format_version":4,"sha256":%q,"payload_z":%q}`, env.Format, wrongPrefSha, env.PayloadZ)},
		{"bitflip_orig_sha", fmt.Sprintf(`{"format":%q,"format_version":4,"sha256":%q,"payload_z":%q}`, env.Format, env.Sha256, base64.StdEncoding.EncodeToString(flipped))},
		{"bitflip_recomputed_sha", fmt.Sprintf(`{"format":%q,"format_version":4,"sha256":%q,"payload_z":%q}`, env.Format, shaV4Z(flipped), base64.StdEncoding.EncodeToString(flipped))},
		{"non_canonical_whitespace_inner_recomputed_sha", fmt.Sprintf(`{"format":%q,"format_version":4,"sha256":%q,"payload_z":%q}`, env.Format, shaV4Z(compPrettyInner), base64.StdEncoding.EncodeToString(compPrettyInner))},
		{"non_canonical_team_order_inner_recomputed_sha", fmt.Sprintf(`{"format":%q,"format_version":4,"sha256":%q,"payload_z":%q}`, env.Format, shaV4Z(compReorderedInner), base64.StdEncoding.EncodeToString(compReorderedInner))},
		{"uppercase_sha256", fmt.Sprintf(`{"format":%q,"format_version":4,"sha256":%q,"payload_z":%q}`, env.Format, strings.ToUpper(env.Sha256), env.PayloadZ)},
		{"both_data_and_payload_z", fmt.Sprintf(`{"format":%q,"format_version":4,"sha256":%q,"payload_z":%q,"data":{}}`, env.Format, env.Sha256, env.PayloadZ)},
		{"unknown_outer_field", fmt.Sprintf(`{"format":%q,"format_version":4,"sha256":%q,"payload_z":%q,"extra":1}`, env.Format, env.Sha256, env.PayloadZ)},
		{"trailing_json_bytes", string(exportDoc) + " {}"},
	}

	for _, tc := range tamperCases {
		c, rb := s4MustReq(t, targetSrv, http.MethodPost, "/_test/import", "", "", tc.body)
		if c != http.StatusUnprocessableEntity {
			t.Fatalf("tamper case %s expected 422, got %d: %s", tc.name, c, string(rb))
		}
	}
	// Verify zero live-state mutation after all 13 rejected imports!
	_, afterTamperExport := s4MustReq(t, targetSrv, http.MethodGet, "/_test/export", "", "", "")
	if !bytes.Equal(baselineExport, afterTamperExport) {
		t.Fatalf("live state mutated after rejected tamper imports")
	}

	// Pretty-printed outer v4z import must succeed (204) and re-export byte-identically!
	prettyOuter := fmt.Sprintf("{\n  \"payload_z\": %q,\n  \"sha256\": %q,\n  \"format_version\": 4,\n  \"format\": %q\n}\n",
		env.PayloadZ, env.Sha256, env.Format)
	c, rb := s4MustReq(t, targetSrv, http.MethodPost, "/_test/import", "", "", prettyOuter)
	if c != http.StatusNoContent {
		t.Fatalf("pretty outer v4z import got %d: %s", c, string(rb))
	}
	_, importedExport := s4MustReq(t, targetSrv, http.MethodGet, "/_test/export", "", "", "")
	if !bytes.Equal(exportDoc, importedExport) {
		t.Fatalf("re-export after v4z import was not byte-identical")
	}

	// Test Stage 3 compact v3z upgrade import and floor rules (minAsOfDay=0, importFloorDay=15)!
	v3Data := SnapshotData{
		Teams: []Team{{TeamID: "t1"}},
		ActiveTokens: []ActiveTokenEntry{
			{Token: "f", Kind: CallerFeed},
			{Token: "o", Kind: CallerOps},
			{Token: "s", Kind: CallerScanner},
			{Token: "t", Kind: CallerTeam, TeamID: "t1"},
		},
		UsedTokens: []string{"f", "o", "s", "t"},
		Deployments: []Deployment{{
			DeploymentID: "d1",
			TeamID:       "t1",
			Criticality:  3,
			Windows:      []int{0, 3},
			Packages:     []PackageVersion{{Ecosystem: "plain", Package: "libz", Version: "1.0.0"}},
			LastScanDay:  ptrInt64(10),
		}},
		DepHistories: []DepHistoryRecordV3{{
			DeploymentID:     "d1",
			CurrentConfigDay: 0,
			PriorConfigs:     []DepConfigAtDay{},
			PriorScans: []DepScanRecord{{
				Day:      3,
				Packages: []PackageVersion{{Ecosystem: "plain", Package: "libz", Version: "1.0.0"}},
			}},
		}},
		Releases: []Release{
			{Ecosystem: "plain", Package: "libz", Version: "1.0.0", Day: 0, Requires: []Requirement{}},
			{Ecosystem: "plain", Package: "libz", Version: "1.2.0", Day: 0, Requires: []Requirement{}},
		},
		Yanks:   []Yank{},
		Freezes: []Freeze{},
		Advisories: []Advisory{{
			AdvisoryID:   "A1",
			Ecosystem:    "plain",
			Package:      "libz",
			Ranges:       []VersionRange{{Introduced: ptrStr("1.0.0"), Fixed: ptrStr("1.2.0")}},
			Severity:     75,
			Likelihood:   100,
			PublishedDay: 4,
			ExploitedDay: nil,
		}},
		OpenExposures: []StoredExposure{{
			DeploymentID: "d1",
			AdvisoryID:   "A1",
			Ecosystem:    "plain",
			Package:      "libz",
			Version:      "1.0.0",
			OpenedDay:    10,
			FixBy:        40,
		}},
		ClosedSpans: []ClosedExposureSpan{{
			DeploymentID: "d1",
			AdvisoryID:   "A1",
			StartDay:     4,
			EndDay:       7,
			OpenedDay:    4,
			FixBy:        34,
		}},
		Plans:              []Plan{},
		HighestAcceptedDay: 15,
		MinAsOfDay:         0,
		IdempotencyRecords: []IdempotencyRecord{{
			CallerScope:   "role:feed",
			Key:           "pre-s3-adv",
			Method:        "POST",
			Path:          "/advisories",
			CanonicalBody: `{"advisory_id":"A1","day":4,"likelihood":100,"package":"libz","ranges":[{"fixed":"1.2.0","introduced":"1.0.0"}],"severity":75}`,
			Status:        201,
			ResponseBody:  `{"advisory":{"advisory_id":"A1","ecosystem":"plain","package":"libz","ranges":[{"introduced":"1.0.0","fixed":"1.2.0"}],"severity":75,"likelihood":100,"published_day":4,"exploited_day":null}}`,
		}},
	}
	v3Canon, err := appendCanonicalSnapshotDataV3(nil, v3Data)
	if err != nil {
		t.Fatalf("appendCanonicalSnapshotDataV3: %v", err)
	}
	v3Doc, err := compressAndWrapExportV3(v3Canon)
	if err != nil {
		t.Fatalf("compressAndWrapExportV3: %v", err)
	}

	c, rb = s4MustReq(t, targetSrv, http.MethodPost, "/_test/import", "", "", string(v3Doc))
	if c != http.StatusNoContent {
		t.Fatalf("import Stage 3 v3z got %d: %s", c, string(rb))
	}

	// 1. Pre-export idempotency replay is byte-exact (no amended_day/withdrawn_day injected into cached Stage 3 response).
	c, rb = s4MustReq(t, targetSrv, http.MethodPost, "/advisories", "f", "pre-s3-adv",
		`{"advisory_id":"A1","package":"libz","ranges":[{"introduced":"1.0.0","fixed":"1.2.0"}],"severity":75,"likelihood":100,"day":4}`)
	if c != http.StatusCreated || string(rb) != v3Data.IdempotencyRecords[0].ResponseBody {
		t.Fatalf("Stage 3 pre-export replay mismatch: got %d %s", c, string(rb))
	}

	// 2. Stage 3 as_of history (< 15) still works!
	c, rb = s4MustReq(t, targetSrv, http.MethodGet, "/exposures?as_of=5", "o", "", "")
	if c != http.StatusOK || !bytes.Contains(rb, []byte(`"opened_day":4`)) {
		t.Fatalf("expected Stage 3 as_of=5 closed span opened_day=4, got %d %s", c, string(rb))
	}

	// 3. Stage 4 floor rules after Stage 3 import:
	// scan dated < 15 -> 409 stale_time (even though 15 - 14 = 1 <= 14)!
	c, rb = s4MustReq(t, targetSrv, http.MethodPost, "/deployments/d1/scans", "s", "post-imp-s14",
		`{"day":14,"packages":[{"package":"libz","version":"1.0.0"}]}`)
	if c != http.StatusConflict || !bytes.Contains(rb, []byte(`"stale_time"`)) {
		t.Fatalf("scan < docMaxDay (15) after Stage 3 import expected 409 stale_time, got %d: %s", c, string(rb))
	}
	// scan dated == 15 -> 200 OK!
	c, _ = s4MustReq(t, targetSrv, http.MethodPost, "/deployments/d1/scans", "s", "post-imp-s15",
		`{"day":15,"packages":[{"package":"libz","version":"1.0.0"}]}`)
	if c != http.StatusOK {
		t.Fatalf("scan == docMaxDay (15) expected 200, got %d", c)
	}
	// known < 15 -> 422 validation_failed; known == 15 with as_of=5 -> 200 OK!
	c, _ = s4MustReq(t, targetSrv, http.MethodGet, "/exposures?as_of=5&known=14", "o", "", "")
	if c != http.StatusUnprocessableEntity {
		t.Fatalf("known < docMaxDay (15) expected 422, got %d", c)
	}
	c, rb = s4MustReq(t, targetSrv, http.MethodGet, "/exposures?as_of=5&known=15", "o", "", "")
	if c != http.StatusOK || !bytes.Contains(rb, []byte(`"opened_day":4`)) {
		t.Fatalf("as_of=5&known=15 expected 200 with opened_day=4, got %d: %s", c, string(rb))
	}
}

func TestStage4MaxScalePerformance(t *testing.T) {
	_, srv, _ := s4SetupServer(t)

	// Build 300 deployments, 30 packages, 180 advisories -> 54,000 open exposures!
	var teamsJSON, depsJSON strings.Builder
	teamsJSON.WriteString(`[{"team_id":"t1","token":"tok-t1"}]`)
	depsJSON.WriteString(`[`)
	for d := 0; d < 300; d++ {
		if d > 0 {
			depsJSON.WriteByte(',')
		}
		fmt.Fprintf(&depsJSON, `{"deployment_id":"d-%03d","team_id":"t1","criticality":%d,"windows":[0,1,2,3,4,5,6]}`, d, (d%5)+1)
	}
	depsJSON.WriteString(`]`)
	resetBody := fmt.Sprintf(`{"teams":%s,"deployments":%s,"feed_token":"tok-feed","scanner_token":"tok-scan","ops_token":"tok-ops"}`,
		teamsJSON.String(), depsJSON.String())
	code, _ := s4MustReq(t, srv, http.MethodPost, "/_test/reset", "", "", resetBody)
	if code != http.StatusNoContent {
		t.Fatalf("scale reset failed: %d", code)
	}

	var scanPkgs strings.Builder
	scanPkgs.WriteByte('[')
	for p := 0; p < 30; p++ {
		pkg := fmt.Sprintf("pkg-%02d", p)
		s4MustReq(t, srv, http.MethodPost, "/releases", "tok-feed", fmt.Sprintf("r1-%d", p),
			fmt.Sprintf(`{"ecosystem":"wren","package":%q,"version":"1.0.0","day":0}`, pkg))
		s4MustReq(t, srv, http.MethodPost, "/releases", "tok-feed", fmt.Sprintf("r2-%d", p),
			fmt.Sprintf(`{"ecosystem":"wren","package":%q,"version":"2.0.0","day":0}`, pkg))
		if p > 0 {
			scanPkgs.WriteByte(',')
		}
		fmt.Fprintf(&scanPkgs, `{"ecosystem":"wren","package":%q,"version":"1.0.0"}`, pkg)
	}
	scanPkgs.WriteByte(']')
	for p := 0; p < 30; p++ {
		pkg := fmt.Sprintf("pkg-%02d", p)
		for a := 0; a < 6; a++ {
			advID := fmt.Sprintf("A-%02d-%d", p, a)
			s4MustReq(t, srv, http.MethodPost, "/advisories", "tok-feed", "adv-"+advID,
				fmt.Sprintf(`{"advisory_id":%q,"ecosystem":"wren","package":%q,"ranges":[{"introduced":"1.0.0","fixed":"2.0.0"}],"severity":%d,"likelihood":200,"day":1}`,
					advID, pkg, 50+(a*8)))
		}
	}
	scanBody := fmt.Sprintf(`{"day":5,"packages":%s}`, scanPkgs.String())
	for d := 0; d < 300; d++ {
		c, _ := s4MustReq(t, srv, http.MethodPost, fmt.Sprintf("/deployments/d-%03d/scans", d), "tok-scan", fmt.Sprintf("sc-%d", d), scanBody)
		if c != http.StatusOK {
			t.Fatalf("scan d-%03d failed: %d", d, c)
		}
	}

	// Verify 54,000 open exposures!
	t0 := time.Now()
	_, sumBytes := s4MustReq(t, srv, http.MethodGet, "/summary", "tok-ops", "", "")
	sumDur := time.Since(t0)
	if !bytes.Contains(sumBytes, []byte(`"open_exposures":54000`)) {
		t.Fatalf("expected 54000 open exposures, got %s", string(sumBytes))
	}

	t0 = time.Now()
	c, expDoc := s4MustReq(t, srv, http.MethodGet, "/_test/export", "", "", "")
	expDur := time.Since(t0)
	if c != http.StatusOK {
		t.Fatalf("export failed: %d", c)
	}

	t0 = time.Now()
	c, _ = s4MustReq(t, srv, http.MethodPost, "/_test/import", "", "", string(expDoc))
	impDur := time.Since(t0)
	if c != http.StatusNoContent {
		t.Fatalf("import failed: %d", c)
	}

	t0 = time.Now()
	c, _ = s4MustReq(t, srv, http.MethodPost, "/plans", "tok-ops", "pl-10", `{"day":10,"slots":50}`)
	planDur := time.Since(t0)
	if c != http.StatusCreated {
		t.Fatalf("plan failed: %d", c)
	}

	t0 = time.Now()
	c, _ = s4MustReq(t, srv, http.MethodGet, "/exposures?as_of=5&known=5&limit=50", "tok-ops", "", "")
	knownExpDur := time.Since(t0)
	if c != http.StatusOK {
		t.Fatalf("as_of+known exposures failed: %d", c)
	}

	t0 = time.Now()
	c, _ = s4MustReq(t, srv, http.MethodGet, "/summary?as_of=5&known=5", "tok-ops", "", "")
	knownSumDur := time.Since(t0)
	if c != http.StatusOK {
		t.Fatalf("as_of+known summary failed: %d", c)
	}

	t.Logf("54k-scale timings: summary=%v export=%v (%d bytes) import=%v plan50=%v exp_known=%v sum_known=%v",
		sumDur, expDur, len(expDoc), impDur, planDur, knownExpDur, knownSumDur)
}

func TestStage4LateScanBitemporalRegressions(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenStore(dir)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	closed := false
	t.Cleanup(func() {
		if !closed {
			_ = store.Close()
		}
	})
	srv := NewServer(store)

	resetBody := `{
		"teams": [
			{"team_id": "t1", "token": "tok-t1"}
		],
		"deployments": [
			{"deployment_id": "d-first", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]},
			{"deployment_id": "d-wdr-prev", "team_id": "t1", "criticality": 2, "windows": [0, 1, 2, 3, 4, 5, 6]},
			{"deployment_id": "d-wdr-first", "team_id": "t1", "criticality": 2, "windows": [0, 1, 2, 3, 4, 5, 6]},
			{"deployment_id": "d-amd", "team_id": "t1", "criticality": 4, "windows": [0, 1, 2, 3, 4, 5, 6]},
			{"deployment_id": "d-short", "team_id": "t1", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]}
		],
		"feed_token": "tok-feed",
		"scanner_token": "tok-scan",
		"ops_token": "tok-ops"
	}`
	if code, b := s4MustReq(t, srv, http.MethodPost, "/_test/reset", "", "", resetBody); code != http.StatusNoContent {
		t.Fatalf("reset got %d: %s", code, string(b))
	}

	// Seed releases on day 0 for five distinct packages (isolating each scenario cleanly).
	seedReleases := []struct {
		pkg  string
		vers []string
	}{
		{"pkg-pub", []string{"1.0.0", "1.2.0"}},
		{"pkg-wdr", []string{"1.0.0", "2.0.0"}},
		{"pkg-narrow", []string{"1.0.0", "1.2.0", "1.5.0", "2.0.0", "3.0.0"}},
		{"pkg-widen", []string{"1.0.0", "1.2.0", "1.5.0", "2.0.0", "3.0.0"}},
		{"pkg-short", []string{"1.0.0", "1.5.0", "2.0.0"}},
	}
	relIdx := 0
	for _, sr := range seedReleases {
		for _, v := range sr.vers {
			relIdx++
			code, b := s4MustReq(t, srv, http.MethodPost, "/releases", "tok-feed", fmt.Sprintf("seed-rel-%d", relIdx),
				fmt.Sprintf(`{"ecosystem":"wren","package":%q,"version":%q,"day":0}`, sr.pkg, v))
			if code != http.StatusCreated {
				t.Fatalf("seed release %s@%s got %d: %s", sr.pkg, v, code, string(b))
			}
		}
	}

	// Day 1: d-wdr-prev gets an initial safe scan (last_scan_day = 1).
	if code, b := s4MustReq(t, srv, http.MethodPost, "/deployments/d-wdr-prev/scans", "tok-scan", "sc-wdr-d1",
		`{"day":1,"packages":[{"ecosystem":"wren","package":"pkg-wdr","version":"2.0.0"}]}`); code != http.StatusOK {
		t.Fatalf("d-wdr-prev day 1 scan got %d: %s", code, string(b))
	}

	// Day 2: d-amd gets an initial safe scan (last_scan_day = 2); publish A-SHORT-WDR and A-SHORT-AMD for Scenario 4.
	if code, b := s4MustReq(t, srv, http.MethodPost, "/deployments/d-amd/scans", "tok-scan", "sc-amd-d2",
		`{"day":2,"packages":[{"ecosystem":"wren","package":"pkg-narrow","version":"3.0.0"},{"ecosystem":"wren","package":"pkg-widen","version":"3.0.0"}]}`); code != http.StatusOK {
		t.Fatalf("d-amd day 2 scan got %d: %s", code, string(b))
	}
	if code, b := s4MustReq(t, srv, http.MethodPost, "/advisories", "tok-feed", "adv-short-wdr",
		`{"advisory_id":"A-SHORT-WDR","ecosystem":"wren","package":"pkg-short","ranges":[{"introduced":"1.0.0","fixed":"2.0.0"}],"severity":70,"likelihood":150,"day":2}`); code != http.StatusCreated {
		t.Fatalf("publish A-SHORT-WDR got %d: %s", code, string(b))
	}
	if code, b := s4MustReq(t, srv, http.MethodPost, "/advisories", "tok-feed", "adv-short-amd",
		`{"advisory_id":"A-SHORT-AMD","ecosystem":"wren","package":"pkg-short","ranges":[{"introduced":"1.0.0","fixed":"2.0.0"}],"severity":70,"likelihood":150,"day":2}`); code != http.StatusCreated {
		t.Fatalf("publish A-SHORT-AMD got %d: %s", code, string(b))
	}

	// Day 3:
	// - Scenario 3: publish A-NARROW ([1.0.0, 2.0.0), sev 50 -> +90d) and A-WIDEN ([1.0.0, 1.2.0), sev 50 -> +90d).
	// - Scenario 4: scan d-short with vulnerable pkg-short@1.5.0 -> opens (d-short, A-SHORT-WDR) and (d-short, A-SHORT-AMD) on day 3.
	if code, b := s4MustReq(t, srv, http.MethodPost, "/advisories", "tok-feed", "adv-narrow",
		`{"advisory_id":"A-NARROW","ecosystem":"wren","package":"pkg-narrow","ranges":[{"introduced":"1.0.0","fixed":"2.0.0"}],"severity":50,"likelihood":100,"day":3}`); code != http.StatusCreated {
		t.Fatalf("publish A-NARROW got %d: %s", code, string(b))
	}
	if code, b := s4MustReq(t, srv, http.MethodPost, "/advisories", "tok-feed", "adv-widen",
		`{"advisory_id":"A-WIDEN","ecosystem":"wren","package":"pkg-widen","ranges":[{"introduced":"1.0.0","fixed":"1.2.0"}],"severity":50,"likelihood":100,"day":3}`); code != http.StatusCreated {
		t.Fatalf("publish A-WIDEN got %d: %s", code, string(b))
	}
	if code, b := s4MustReq(t, srv, http.MethodPost, "/deployments/d-short/scans", "tok-scan", "sc-short-d3",
		`{"day":3,"packages":[{"ecosystem":"wren","package":"pkg-short","version":"1.5.0"}]}`); code != http.StatusOK {
		t.Fatalf("d-short day 3 scan got %d: %s", code, string(b))
	}

	// Day 6: Scenario 2 advisory A-WDR published ([1.0.0, 2.0.0), sev 75 -> +30d).
	if code, b := s4MustReq(t, srv, http.MethodPost, "/advisories", "tok-feed", "adv-wdr",
		`{"advisory_id":"A-WDR","ecosystem":"wren","package":"pkg-wdr","ranges":[{"introduced":"1.0.0","fixed":"2.0.0"}],"severity":75,"likelihood":200,"day":6}`); code != http.StatusCreated {
		t.Fatalf("publish A-WDR got %d: %s", code, string(b))
	}

	// Day 7: Scenario 1 advisory A-PUB7 published ([1.0.0, 1.2.0), sev 90 -> +7d).
	if code, b := s4MustReq(t, srv, http.MethodPost, "/advisories", "tok-feed", "adv-pub7",
		`{"advisory_id":"A-PUB7","ecosystem":"wren","package":"pkg-pub","ranges":[{"introduced":"1.0.0","fixed":"1.2.0"}],"severity":90,"likelihood":300,"day":7}`); code != http.StatusCreated {
		t.Fatalf("publish A-PUB7 got %d: %s", code, string(b))
	}

	// Day 9: Scenario 3 amendments:
	// - A-NARROW narrows to [1.0.0, 1.2.0) and severity 90 (excluding 1.5.0 from day 9 onward).
	// - A-WIDEN widens to [1.0.0, 2.0.0) and severity 90 (including 1.5.0 from day 9 onward).
	if code, b := s4MustReq(t, srv, http.MethodPost, "/advisories/A-NARROW/amendments", "tok-feed", "amd-narrow-d9",
		`{"day":9,"ranges":[{"introduced":"1.0.0","fixed":"1.2.0"}],"severity":90}`); code != http.StatusOK {
		t.Fatalf("amend A-NARROW got %d: %s", code, string(b))
	}
	if code, b := s4MustReq(t, srv, http.MethodPost, "/advisories/A-WIDEN/amendments", "tok-feed", "amd-widen-d9",
		`{"day":9,"ranges":[{"introduced":"1.0.0","fixed":"2.0.0"}],"severity":90}`); code != http.StatusOK {
		t.Fatalf("amend A-WIDEN got %d: %s", code, string(b))
	}

	// Day 10: Scenario 2 withdrawal of A-WDR on day 10.
	if code, b := s4MustReq(t, srv, http.MethodPost, "/advisories/A-WDR/withdrawal", "tok-feed", "wdr-awdr-d10",
		`{"day":10}`); code != http.StatusOK {
		t.Fatalf("withdraw A-WDR got %d: %s", code, string(b))
	}

	// Day 11: Scenario 4 closes both (d-short, A-SHORT-WDR) via withdrawal and (d-short, A-SHORT-AMD) via narrowing amendment -> closedSpans [3, 11).
	if code, b := s4MustReq(t, srv, http.MethodPost, "/advisories/A-SHORT-WDR/withdrawal", "tok-feed", "wdr-short-d11",
		`{"day":11}`); code != http.StatusOK {
		t.Fatalf("withdraw A-SHORT-WDR got %d: %s", code, string(b))
	}
	if code, b := s4MustReq(t, srv, http.MethodPost, "/advisories/A-SHORT-AMD/amendments", "tok-feed", "amd-short-d11",
		`{"day":11,"ranges":[{"introduced":"1.0.0","fixed":"1.5.0"}]}`); code != http.StatusOK {
		t.Fatalf("amend A-SHORT-AMD got %d: %s", code, string(b))
	}

	// Day 12: Advance highestAcceptedDay to 12, then deliver all 4 late-scan scenarios!
	if code, b := s4MustReq(t, srv, http.MethodPost, "/releases", "tok-feed", "rel-clock-12",
		`{"ecosystem":"wren","package":"pkg-pub","version":"1.3.0","day":12}`); code != http.StatusCreated {
		t.Fatalf("clock advance day 12 got %d: %s", code, string(b))
	}

	// 1) Scenario 1: First-ever late scan on d-first (len(scans) == 0) with day=4 < published_day=7 <= highestAcceptedDay=12.
	if code, b := s4MustReq(t, srv, http.MethodPost, "/deployments/d-first/scans", "tok-scan", "late-s1",
		`{"day":4,"packages":[{"ecosystem":"wren","package":"pkg-pub","version":"1.0.0"}]}`); code != http.StatusOK {
		t.Fatalf("late scan s1 got %d: %s", code, string(b))
	}

	// 2) Scenario 2: Late scans against later-withdrawn A-WDR (published=6, withdrawn=10):
	//    - d-wdr-prev has last_scan_day=1 < e.Day=4 < p=6 < w=10 <= 12.
	//    - d-wdr-first has len(scans)==0 and p=6 < e.Day=7 < w=10 <= 12.
	if code, b := s4MustReq(t, srv, http.MethodPost, "/deployments/d-wdr-prev/scans", "tok-scan", "late-s2a",
		`{"day":4,"packages":[{"ecosystem":"wren","package":"pkg-wdr","version":"1.0.0"}]}`); code != http.StatusOK {
		t.Fatalf("late scan s2a got %d: %s", code, string(b))
	}
	if code, b := s4MustReq(t, srv, http.MethodPost, "/deployments/d-wdr-first/scans", "tok-scan", "late-s2b",
		`{"day":7,"packages":[{"ecosystem":"wren","package":"pkg-wdr","version":"1.0.0"}]}`); code != http.StatusOK {
		t.Fatalf("late scan s2b got %d: %s", code, string(b))
	}

	// 3) Scenario 3: Late scan on d-amd (last_scan_day=2 < e.Day=5 < amend_day=9 < 12) running 1.5.0 on both pkg-narrow and pkg-widen.
	if code, b := s4MustReq(t, srv, http.MethodPost, "/deployments/d-amd/scans", "tok-scan", "late-s3",
		`{"day":5,"packages":[{"ecosystem":"wren","package":"pkg-narrow","version":"1.5.0"},{"ecosystem":"wren","package":"pkg-widen","version":"1.5.0"}]}`); code != http.StatusOK {
		t.Fatalf("late scan s3 got %d: %s", code, string(b))
	}

	// 4) Scenario 4: Late safe scan on d-short (last_scan_day=3 < e.Day=8 < close_day=11 < 12) upgrading pkg-short to safe 2.0.0,
	//    which must shorten existing closedSpans [3, 11) to [3, 8)!
	if code, b := s4MustReq(t, srv, http.MethodPost, "/deployments/d-short/scans", "tok-scan", "late-s4",
		`{"day":8,"packages":[{"ecosystem":"wren","package":"pkg-short","version":"2.0.0"}]}`); code != http.StatusOK {
		t.Fatalf("late scan s4 got %d: %s", code, string(b))
	}

	getExps := func(h http.Handler, query string) []ExposureView {
		t.Helper()
		path := "/exposures"
		if query != "" {
			path += "?" + query
		}
		code, b := s4MustReq(t, h, http.MethodGet, path, "tok-ops", "", "")
		if code != http.StatusOK {
			t.Fatalf("GET %s got %d: %s", path, code, string(b))
		}
		var out struct {
			Exposures []ExposureView `json:"exposures"`
		}
		if err := json.Unmarshal(b, &out); err != nil {
			t.Fatalf("unmarshal %s: %v", path, err)
		}
		return out.Exposures
	}

	type s4Summary struct {
		Day           int64 `json:"day"`
		OpenExposures int   `json:"open_exposures"`
		Overdue       int   `json:"overdue"`
		ExploitedOpen int   `json:"exploited_open"`
		Risk          int64 `json:"risk"`
	}

	getSummary := func(h http.Handler, query string) s4Summary {
		t.Helper()
		path := "/summary"
		if query != "" {
			path += "?" + query
		}
		code, b := s4MustReq(t, h, http.MethodGet, path, "tok-ops", "", "")
		if code != http.StatusOK {
			t.Fatalf("GET %s got %d: %s", path, code, string(b))
		}
		var out s4Summary
		if err := json.Unmarshal(b, &out); err != nil {
			t.Fatalf("unmarshal %s: %v", path, err)
		}
		return out
	}

	verifyAllScenarios := func(label string, h http.Handler, currentClock int64) {
		t.Helper()

		// --- Live state checks ---
		// Only two exposures are open now (at day 12 or day 15):
		// 1) (d-first, A-PUB7): opened_day=7, fix_by=14 (overdue=false on day 12, overdue=true on day 15)
		// 2) (d-amd, A-WIDEN): opened_day=9, fix_by=16 (overdue=false on both day 12 and day 15)
		live := getExps(h, "")
		if len(live) != 2 {
			t.Fatalf("[%s] expected 2 live exposures, got %d: %+v", label, len(live), live)
		}
		// Sorted by (deployment_id, advisory_id): d-amd/A-WIDEN then d-first/A-PUB7.
		if live[0].DeploymentID != "d-amd" || live[0].AdvisoryID != "A-WIDEN" || live[0].OpenedDay != 9 || live[0].FixBy != 16 || live[0].Overdue {
			t.Fatalf("[%s] Scenario 3b live d-amd/A-WIDEN mismatch: %+v", label, live[0])
		}
		wantPubOverdue := currentClock > 14
		if live[1].DeploymentID != "d-first" || live[1].AdvisoryID != "A-PUB7" || live[1].OpenedDay != 7 || live[1].FixBy != 14 || live[1].Overdue != wantPubOverdue {
			t.Fatalf("[%s] Scenario 1 live d-first/A-PUB7 mismatch (clock=%d): %+v", label, currentClock, live[1])
		}
		liveSum := getSummary(h, "")
		wantOverdueCnt := 0
		if wantPubOverdue {
			wantOverdueCnt = 1
		}
		if liveSum.Day != currentClock || liveSum.OpenExposures != 2 || liveSum.Overdue != wantOverdueCnt {
			t.Fatalf("[%s] live summary mismatch: %+v", label, liveSum)
		}

		// --- Scenario 1 historical as_of & known checks ---
		for _, prePubDay := range []int64{4, 5, 6} {
			exps := getExps(h, fmt.Sprintf("deployment_id=d-first&as_of=%d", prePubDay))
			if len(exps) != 0 {
				t.Fatalf("[%s] Scenario 1 expected 0 exposures on d-first at pre-publication as_of=%d, got %+v", label, prePubDay, exps)
			}
		}
		expsPub7 := getExps(h, "deployment_id=d-first&as_of=7")
		if len(expsPub7) != 1 || expsPub7[0].OpenedDay != 7 || expsPub7[0].FixBy != 14 {
			t.Fatalf("[%s] Scenario 1 expected d-first exposed at as_of=7 with opened_day=7 fix_by=14, got %+v", label, expsPub7)
		}
		if exps := getExps(h, "deployment_id=d-first&as_of=8&known=11"); len(exps) != 0 {
			t.Fatalf("[%s] Scenario 1 expected 0 exposures at as_of=8&known=11 before late scan arrived, got %+v", label, exps)
		}
		if exps := getExps(h, "deployment_id=d-first&as_of=8&known=12"); len(exps) != 1 || exps[0].OpenedDay != 7 || exps[0].FixBy != 14 {
			t.Fatalf("[%s] Scenario 1 expected d-first exposed at as_of=8&known=12 with opened_day=7 fix_by=14, got %+v", label, exps)
		}

		// --- Scenario 2 historical as_of & known checks (withdrawn advisory A-WDR: p=6, w=10) ---
		if exps := getExps(h, "deployment_id=d-wdr-prev&as_of=5"); len(exps) != 0 {
			t.Fatalf("[%s] Scenario 2 expected 0 exposures on d-wdr-prev at as_of=5, got %+v", label, exps)
		}
		if exps := getExps(h, "deployment_id=d-wdr-prev&as_of=6"); len(exps) != 1 || exps[0].AdvisoryID != "A-WDR" || exps[0].OpenedDay != 6 || exps[0].FixBy != 36 {
			t.Fatalf("[%s] Scenario 2 expected d-wdr-prev exposed at as_of=6 (opened_day=6 fix_by=36), got %+v", label, exps)
		}
		if exps := getExps(h, "deployment_id=d-wdr-first&as_of=6"); len(exps) != 0 {
			t.Fatalf("[%s] Scenario 2 expected d-wdr-first unexposed at as_of=6 (scanned day 7), got %+v", label, exps)
		}
		if exps := getExps(h, "deployment_id=d-wdr-prev&as_of=8"); len(exps) != 1 || exps[0].OpenedDay != 6 || exps[0].FixBy != 36 {
			t.Fatalf("[%s] Scenario 2 expected d-wdr-prev exposed at as_of=8, got %+v", label, exps)
		}
		if exps := getExps(h, "deployment_id=d-wdr-first&as_of=8"); len(exps) != 1 || exps[0].AdvisoryID != "A-WDR" || exps[0].OpenedDay != 7 || exps[0].FixBy != 37 {
			t.Fatalf("[%s] Scenario 2 expected d-wdr-first exposed at as_of=8 (opened_day=7 fix_by=37), got %+v", label, exps)
		}
		if exps := getExps(h, "deployment_id=d-wdr-prev&as_of=10"); len(exps) != 0 {
			t.Fatalf("[%s] Scenario 2 expected d-wdr-prev unexposed at withdrawal day as_of=10, got %+v", label, exps)
		}
		if exps := getExps(h, "deployment_id=d-wdr-first&as_of=10"); len(exps) != 0 {
			t.Fatalf("[%s] Scenario 2 expected d-wdr-first unexposed at withdrawal day as_of=10, got %+v", label, exps)
		}
		if exps := getExps(h, "deployment_id=d-wdr-prev&as_of=8&known=11"); len(exps) != 0 {
			t.Fatalf("[%s] Scenario 2 expected d-wdr-prev unexposed at as_of=8&known=11, got %+v", label, exps)
		}
		if exps := getExps(h, "deployment_id=d-wdr-prev&as_of=8&known=12"); len(exps) != 1 || exps[0].OpenedDay != 6 {
			t.Fatalf("[%s] Scenario 2 expected d-wdr-prev exposed at as_of=8&known=12, got %+v", label, exps)
		}
		if exps := getExps(h, "deployment_id=d-wdr-first&as_of=8&known=12"); len(exps) != 1 || exps[0].OpenedDay != 7 {
			t.Fatalf("[%s] Scenario 2 expected d-wdr-first exposed at as_of=8&known=12, got %+v", label, exps)
		}

		// --- Scenario 3 historical as_of & known checks (amendment narrow & widen at day 9) ---
		if exps := getExps(h, "deployment_id=d-amd&as_of=4"); len(exps) != 0 {
			t.Fatalf("[%s] Scenario 3 expected 0 exposures on d-amd at as_of=4, got %+v", label, exps)
		}
		// Days 5..8: ONLY A-NARROW was open (opened_day=5, severity on day read was 50 -> fix_by=95); A-WIDEN did not cover 1.5.0 yet!
		for _, d := range []int64{5, 7, 8} {
			exps := getExps(h, fmt.Sprintf("deployment_id=d-amd&as_of=%d", d))
			if len(exps) != 1 || exps[0].AdvisoryID != "A-NARROW" || exps[0].OpenedDay != 5 || exps[0].FixBy != 95 {
				t.Fatalf("[%s] Scenario 3 expected only A-NARROW (opened_day=5 fix_by=95) on d-amd at as_of=%d, got %+v", label, d, exps)
			}
		}
		// Day 9..12: A-NARROW closed on day 9; A-WIDEN opened on day 9 with severity 90 -> fix_by=16!
		for _, d := range []int64{9, 10, 12} {
			exps := getExps(h, fmt.Sprintf("deployment_id=d-amd&as_of=%d", d))
			if len(exps) != 1 || exps[0].AdvisoryID != "A-WIDEN" || exps[0].OpenedDay != 9 || exps[0].FixBy != 16 {
				t.Fatalf("[%s] Scenario 3 expected only A-WIDEN (opened_day=9 fix_by=16) on d-amd at as_of=%d, got %+v", label, d, exps)
			}
		}
		if exps := getExps(h, "deployment_id=d-amd&as_of=7&known=11"); len(exps) != 0 {
			t.Fatalf("[%s] Scenario 3 expected 0 exposures on d-amd at as_of=7&known=11, got %+v", label, exps)
		}
		if exps := getExps(h, "deployment_id=d-amd&as_of=7&known=12"); len(exps) != 1 || exps[0].AdvisoryID != "A-NARROW" || exps[0].OpenedDay != 5 || exps[0].FixBy != 95 {
			t.Fatalf("[%s] Scenario 3 expected A-NARROW at as_of=7&known=12, got %+v", label, exps)
		}
		if exps := getExps(h, "deployment_id=d-amd&as_of=10&known=11"); len(exps) != 0 {
			t.Fatalf("[%s] Scenario 3 expected 0 exposures on d-amd at as_of=10&known=11, got %+v", label, exps)
		}
		if exps := getExps(h, "deployment_id=d-amd&as_of=10&known=12"); len(exps) != 1 || exps[0].AdvisoryID != "A-WIDEN" || exps[0].OpenedDay != 9 || exps[0].FixBy != 16 {
			t.Fatalf("[%s] Scenario 3 expected A-WIDEN at as_of=10&known=12, got %+v", label, exps)
		}

		// --- Scenario 4 historical as_of & known checks (closedSpans [3, 11) shortened to [3, 8) by late safe scan) ---
		if exps := getExps(h, "deployment_id=d-short&as_of=7"); len(exps) != 2 || exps[0].OpenedDay != 3 || exps[1].OpenedDay != 3 {
			t.Fatalf("[%s] Scenario 4 expected 2 exposures on d-short at as_of=7, got %+v", label, exps)
		}
		for _, safeDay := range []int64{8, 9, 10, 11} {
			if exps := getExps(h, fmt.Sprintf("deployment_id=d-short&as_of=%d", safeDay)); len(exps) != 0 {
				t.Fatalf("[%s] Scenario 4 expected 0 exposures on d-short at shortened as_of=%d, got %+v", label, safeDay, exps)
			}
		}
		// Before the late safe scan arrived (known=11), day 9 was still believed exposed to both!
		if exps := getExps(h, "deployment_id=d-short&as_of=9&known=11"); len(exps) != 2 {
			t.Fatalf("[%s] Scenario 4 expected 2 exposures on d-short at as_of=9&known=11, got %+v", label, exps)
		}
		// Once known=12 includes the late safe scan, day 9 has 0 exposures on d-short!
		if exps := getExps(h, "deployment_id=d-short&as_of=9&known=12"); len(exps) != 0 {
			t.Fatalf("[%s] Scenario 4 expected 0 exposures on d-short at as_of=9&known=12, got %+v", label, exps)
		}

		// --- Summary cross-check at as_of=9 (known=11 vs known=12 vs current knowledge) ---
		// At as_of=9&known=11: only d-short had 2 exposures (A-SHORT-WDR, A-SHORT-AMD); none of the day-12 late scans existed yet!
		sum9Known11 := getSummary(h, "as_of=9&known=11")
		if sum9Known11.OpenExposures != 2 {
			t.Fatalf("[%s] expected summary as_of=9&known=11 open_exposures=2, got %+v", label, sum9Known11)
		}
		// At as_of=9 (current knowledge) and as_of=9&known=12:
		// - d-first/A-PUB7 (open [7, inf))
		// - d-wdr-prev/A-WDR (open [6, 10))
		// - d-wdr-first/A-WDR (open [7, 10))
		// - d-amd/A-WIDEN (open [9, inf))
		// - d-short has 0 (shortened to [3, 8))
		// Total = 4 open exposures on day 9!
		sum9Now := getSummary(h, "as_of=9")
		sum9Known12 := getSummary(h, "as_of=9&known=12")
		if sum9Now.OpenExposures != 4 || sum9Known12 != sum9Now {
			t.Fatalf("[%s] expected summary as_of=9 and as_of=9&known=12 open_exposures=4 and equal, got now=%+v known12=%+v", label, sum9Now, sum9Known12)
		}
	}

	// 1. Verify at fleet clock = 12 (known=12 has maxSeq == acceptSeq).
	verifyAllScenarios("live-day12", srv, 12)

	// 2. Advance fleet clock to 15 so known=12 now exercises maxSeq < acceptSeq (evaluatePairTimelineUpToLocked path) as well!
	if code, b := s4MustReq(t, srv, http.MethodPost, "/releases", "tok-feed", "rel-clock-15",
		`{"ecosystem":"wren","package":"pkg-pub","version":"1.4.0","day":15}`); code != http.StatusCreated {
		t.Fatalf("clock advance day 15 got %d: %s", code, string(b))
	}
	verifyAllScenarios("live-day15", srv, 15)

	// 3. Verify WAL restart durability (replaying uncompacted WalOpScanDeployment entries from disk via OpenStore).
	if err := store.Close(); err != nil {
		t.Fatalf("store.Close: %v", err)
	}
	closed = true

	reopenedStore, err := OpenStore(dir)
	if err != nil {
		t.Fatalf("reopen OpenStore: %v", err)
	}
	defer func() { _ = reopenedStore.Close() }()
	reopenedSrv := NewServer(reopenedStore)
	verifyAllScenarios("wal-reopened-day15", reopenedSrv, 15)

	// 4. Verify v4z export -> import into fresh store produces byte-identical re-export and identical bitemporal answers.
	code, exportDoc := s4MustReq(t, reopenedSrv, http.MethodGet, "/_test/export", "", "", "")
	if code != http.StatusOK {
		t.Fatalf("export got %d: %s", code, string(exportDoc))
	}
	_, importedSrv, _ := s4SetupServer(t)
	if code, b := s4MustReq(t, importedSrv, http.MethodPost, "/_test/import", "", "", string(exportDoc)); code != http.StatusNoContent {
		t.Fatalf("import v4z got %d: %s", code, string(b))
	}
	_, reExportDoc := s4MustReq(t, importedSrv, http.MethodGet, "/_test/export", "", "", "")
	if !bytes.Equal(exportDoc, reExportDoc) {
		t.Fatalf("v4z re-export after late-scan import was not byte-identical")
	}
	verifyAllScenarios("v4z-imported-day15", importedSrv, 15)
}


