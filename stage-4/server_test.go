package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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
			{"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [0, 2, 3]},
			{"deployment_id": "d3", "team_id": "t1", "criticality": 2, "windows": [3]}
		],
		"feed_token": "tok-feed",
		"scanner_token": "tok-scanner",
		"ops_token": "tok-ops"
	}`)
	if st != 204 {
		t.Fatalf("reset failed: %d %s", st, raw)
	}
}

func TestAllFourEcosystemVersions(t *testing.T) {
	// 1. Global 64-char limit
	v64 := "1.0.0+" + strings.Repeat("a", 58) // 6 + 58 = 64
	if len(v64) != 64 {
		t.Fatalf("len=%d", len(v64))
	}
	if _, err := ParseEcoVersion(EcoWren, v64); err != nil {
		t.Fatalf("64-char wren version should succeed: %v", err)
	}
	v65 := v64 + "b"
	if _, err := ParseEcoVersion(EcoWren, v65); err == nil {
		t.Fatalf("65-char wren version should fail")
	}

	// 2. wren ordering (CRITICAL: numeric > alphanumeric in pre-release!)
	wrenOrdered := []string{
		"1.0.0--",
		"1.0.0-01a", // alphanumeric because of 'a', valid despite leading '0'
		"1.0.0-Alpha",
		"1.0.0-alpha",
		"1.0.0-alpha.beta",
		"1.0.0-alpha.0", // numeric 0 > alphanumeric "beta"!
		"1.0.0-alpha.1",
		"1.0.0-0",  // numeric 0 > alphanumeric "alpha"!
		"1.0.0-2",  // 2 < 10
		"1.0.0-10", // numeric comparison
		"1.0.0",    // no pre-release > any pre-release
	}
	for i := 0; i < len(wrenOrdered); i++ {
		vi, err := ParseEcoVersion(EcoWren, wrenOrdered[i])
		if err != nil {
			t.Fatalf("parse wren %q: %v", wrenOrdered[i], err)
		}
		for j := i + 1; j < len(wrenOrdered); j++ {
			vj, err := ParseEcoVersion(EcoWren, wrenOrdered[j])
			if err != nil {
				t.Fatalf("parse wren %q: %v", wrenOrdered[j], err)
			}
			if vi.Compare(vj) >= 0 || vj.Compare(vi) <= 0 || vi.CanonKey() == vj.CanonKey() {
				t.Fatalf("wren order failed: %q should be < %q", wrenOrdered[i], wrenOrdered[j])
			}
		}
	}
	// wren build metadata equivalence & numeric pre-release validation
	w1, _ := ParseEcoVersion(EcoWren, "1.4.0+001.exp-7")
	w2, _ := ParseEcoVersion(EcoWren, "1.4.0+20261215999999")
	w3, _ := ParseEcoVersion(EcoWren, "1.4.0")
	if w1.Compare(w2) != 0 || w1.Compare(w3) != 0 || w1.CanonKey() != w2.CanonKey() || w1.CanonKey() != w3.CanonKey() {
		t.Fatalf("wren build metadata should be ignored")
	}
	for _, bad := range []string{"1.0.0-01", "1.0.0-1234567890", "1.0.0-", "1.0.0+", "1.0.0+a..b", "1.0.0+a+b", "1.0.0-+a"} {
		if _, err := ParseEcoVersion(EcoWren, bad); err == nil {
			t.Fatalf("expected invalid wren %q to fail", bad)
		}
	}

	// 3. heron ordering & equivalence
	heronOrdered := []string{
		"1.0.dev0",
		"1.0.dev2",
		"1.0a0",
		"1.0a1",
		"1.0b0",
		"1.0rc0",
		"1.0rc9",
		"1", // == 1.0.0.0.0
		"1.0.post0",
		"1.0.post3",
		"1.0.0.0.1",
		"1!0.1.dev0",
		"1!0.3",
	}
	for i := 0; i < len(heronOrdered); i++ {
		vi, err := ParseEcoVersion(EcoHeron, heronOrdered[i])
		if err != nil {
			t.Fatalf("parse heron %q: %v", heronOrdered[i], err)
		}
		for j := i + 1; j < len(heronOrdered); j++ {
			vj, err := ParseEcoVersion(EcoHeron, heronOrdered[j])
			if err != nil {
				t.Fatalf("parse heron %q: %v", heronOrdered[j], err)
			}
			if vi.Compare(vj) >= 0 || vj.Compare(vi) <= 0 || vi.CanonKey() == vj.CanonKey() {
				t.Fatalf("heron order failed: %q should be < %q", heronOrdered[i], heronOrdered[j])
			}
		}
	}
	h1, _ := ParseEcoVersion(EcoHeron, "2")
	h2, _ := ParseEcoVersion(EcoHeron, "2.0.0")
	h3, _ := ParseEcoVersion(EcoHeron, "0!2.0.0.0.0")
	if h1.Compare(h2) != 0 || h1.Compare(h3) != 0 || h1.CanonKey() != h2.CanonKey() || h1.CanonKey() != h3.CanonKey() {
		t.Fatalf("heron zero-padded equivalence failed")
	}
	for _, bad := range []string{"01!1.0", "!1.0", "1.2.3.4.5.6", "2.0.rc1", "2.0post1", "2.0dev0", "2.0rc01", "2.0a1.post1", "1234567890"} {
		if _, err := ParseEcoVersion(EcoHeron, bad); err == nil {
			t.Fatalf("expected invalid heron %q to fail", bad)
		}
	}

	// 4. crane ordering & equivalence
	craneOrdered := []string{
		"0.9~~",
		"0.9~",
		"0.9~rc1-1",
		"0.9-0",
		"0.9-1",
		"0.9A",
		"0.9a",
		"0.9.1",
		"0.9+dfsg.1",
		"1.2",
		"1.10+dfsg.1",
		"2:0.1~",
	}
	for i := 0; i < len(craneOrdered); i++ {
		vi, err := ParseEcoVersion(EcoCrane, craneOrdered[i])
		if err != nil {
			t.Fatalf("parse crane %q: %v", craneOrdered[i], err)
		}
		for j := i + 1; j < len(craneOrdered); j++ {
			vj, err := ParseEcoVersion(EcoCrane, craneOrdered[j])
			if err != nil {
				t.Fatalf("parse crane %q: %v", craneOrdered[j], err)
			}
			if vi.Compare(vj) >= 0 || vj.Compare(vi) <= 0 || vi.CanonKey() == vj.CanonKey() {
				t.Fatalf("crane order failed: %q should be < %q", craneOrdered[i], craneOrdered[j])
			}
		}
	}
	c1, _ := ParseEcoVersion(EcoCrane, "1.2")
	c2, _ := ParseEcoVersion(EcoCrane, "0:000000001.02-00")
	c3, _ := ParseEcoVersion(EcoCrane, "1.2-0")
	if c1.Compare(c2) != 0 || c1.Compare(c3) != 0 || c1.CanonKey() != c2.CanonKey() || c1.CanonKey() != c3.CanonKey() {
		t.Fatalf("crane semantic equivalence failed: %q %q %q", c1.CanonKey(), c2.CanonKey(), c3.CanonKey())
	}
	cDot, _ := ParseEcoVersion(EcoCrane, "1.")
	cZero, _ := ParseEcoVersion(EcoCrane, "1.0")
	if cDot.Compare(cZero) != 0 || cDot.CanonKey() != cZero.CanonKey() {
		t.Fatalf("crane 1. vs 1.0 equivalence failed: %q vs %q", cDot.CanonKey(), cZero.CanonKey())
	}
	for _, bad := range []string{"01:1.2", ":1.2", "a1.2", "1.2-", "1.2-3-4", "0000000001.2", "1.2-1234567890"} {
		if _, err := ParseEcoVersion(EcoCrane, bad); err == nil {
			t.Fatalf("expected invalid crane %q to fail", bad)
		}
	}
}

func TestStage2EcosystemsYanksFreezesSharedSlotsAndPiggybacking(t *testing.T) {
	e := newTestEnv(t)
	seedStandardReset(t, e)

	// Release heron libz: "1.0", "1.5", "2.0", "2.1" and plain libz: "1.0.0", "1.2.0"
	for i, rel := range []string{
		`{"ecosystem":"heron","package":"libz","version":"1.0","day":1}`,
		`{"ecosystem":"heron","package":"libz","version":"1.5","day":1}`,
		`{"ecosystem":"heron","package":"libz","version":"2.0","day":1}`,
		`{"ecosystem":"heron","package":"libz","version":"2.1","day":1}`,
		`{"package":"libz","version":"1.0.0","day":1}`,
		`{"package":"libz","version":"1.2.0","day":1}`,
	} {
		st, raw, _ := e.req("POST", "/releases", "tok-feed", fmt.Sprintf("r-%d", i), rel)
		if st != 201 {
			t.Fatalf("release %d: %d %s", i, st, raw)
		}
	}

	// Releasing semantically equal heron "0!2.0.0" -> 409 already_released
	st, _, p := e.req("POST", "/releases", "tok-feed", "r-dup-sem",
		`{"ecosystem":"heron","package":"libz","version":"0!2.0.0","day":1}`)
	assertError(t, st, p, 409, "already_released")

	// Advisories:
	// - AH-HIGH on heron libz [1.0, 2.0) sev=90 (requires >= 2.0)
	// - AH-LOW  on heron libz [1.0, 1.5) sev=40 (1.5 would close it if slot available, 2.0 also closes it!)
	// - AP-MID  on plain libz [1.0.0, 1.2.0) sev=70
	for i, adv := range []string{
		`{"advisory_id":"AH-HIGH","ecosystem":"heron","package":"libz","ranges":[{"introduced":"1.0.0","fixed":"2.0.0"}],"severity":90,"likelihood":500,"day":2}`,
		`{"advisory_id":"AH-LOW","ecosystem":"heron","package":"libz","ranges":[{"introduced":"1.0","fixed":"1.5"}],"severity":40,"likelihood":100,"day":2}`,
		`{"advisory_id":"AP-MID","package":"libz","ranges":[{"introduced":"1.0.0","fixed":"1.2.0"}],"severity":70,"likelihood":200,"day":2}`,
	} {
		st, raw, _ := e.req("POST", "/advisories", "tok-feed", fmt.Sprintf("a-%d", i), adv)
		if st != 201 {
			t.Fatalf("advisory %d: %d %s", i, st, raw)
		}
	}

	// Duplicate ("plain", "libz") in one scan (one omitted ecosystem, one explicit "plain") -> 422
	st, _, p = e.req("POST", "/deployments/d1/scans", "tok-scanner", "s-dup",
		`{"day":2,"packages":[{"package":"libz","version":"1.0.0"},{"ecosystem":"plain","package":"libz","version":"1.0.0"}]}`)
	assertError(t, st, p, 422, "validation_failed")

	// Scan d2 (crit=5): heron libz "1.0.0" (written differently from released "1.0"!) + plain libz "1.0.0"
	st, raw, dep2Map := e.req("POST", "/deployments/d2/scans", "tok-scanner", "s-d2",
		`{"day":2,"packages":[{"package":"libz","version":"1.0.0"},{"ecosystem":"heron","package":"libz","version":"1.0.0"}]}`)
	if st != 200 {
		t.Fatalf("scan d2: %d %s", st, raw)
	}
	// Verify packages sorted by (ecosystem, package): heron before plain, and heron keeps "1.0.0" as scanned!
	d2Pkgs := dep2Map["deployment"].(map[string]any)["packages"].([]any)
	if d2Pkgs[0].(map[string]any)["ecosystem"] != "heron" || d2Pkgs[0].(map[string]any)["version"] != "1.0.0" {
		t.Fatalf("unexpected d2 packages order/version: %v", d2Pkgs)
	}

	// Scan d1 (crit=3): heron libz "1.2" -> wait: 1.2 is not released! Let's release "1.2" first to test AH-LOW only on d1!
	st, _, _ = e.req("POST", "/releases", "tok-feed", "r-h12",
		`{"ecosystem":"heron","package":"libz","version":"1.2","day":2}`)
	if st != 201 {
		t.Fatalf("release 1.2: %d", st)
	}
	// wait: d1 running 1.2 is inside AH-HIGH [1.0, 2.0) and AH-LOW [1.0, 1.5). Let's test d3 running 1.0, and freeze d1!
	st, _, _ = e.req("POST", "/deployments/d1/scans", "tok-scanner", "s-d1",
		`{"day":2,"packages":[{"ecosystem":"heron","package":"libz","version":"1.0"}]}`)
	if st != 200 {
		t.Fatalf("scan d1: %d", st)
	}
	st, _, _ = e.req("POST", "/deployments/d3/scans", "tok-scanner", "s-d3",
		`{"day":2,"packages":[{"ecosystem":"heron","package":"libz","version":"1.0"}]}`)
	if st != 200 {
		t.Fatalf("scan d3: %d", st)
	}

	// GET /exposures?ecosystem=heron vs invalid ecosystem
	st, _, p = e.req("GET", "/exposures?ecosystem=npm", "tok-ops", "", "")
	assertError(t, st, p, 422, "validation_failed")
	st, _, p = e.req("GET", "/exposures?ecosystem=", "tok-ops", "", "")
	assertError(t, st, p, 422, "validation_failed")
	st, _, heronExps := e.req("GET", "/exposures?ecosystem=heron", "tok-ops", "", "")
	if st != 200 || len(heronExps["exposures"].([]any)) != 6 {
		t.Fatalf("expected 6 heron exposures, got %d %v", st, heronExps)
	}

	// Yank heron libz "2.0.0" (released as "2.0"!) on day 2 -> echoes "2.0", so plans must upgrade to "2.1" instead!
	st, yankRaw, yankMap := e.req("POST", "/yanks", "tok-feed", "y-1",
		`{"ecosystem":"heron","package":"libz","version":"2.0.0","day":2}`)
	if st != 200 || yankMap["yank"].(map[string]any)["version"] != "2.0" {
		t.Fatalf("unexpected yank response: %d %s", st, yankRaw)
	}
	st, _, p = e.req("POST", "/yanks", "tok-feed", "y-1-dup",
		`{"ecosystem":"heron","package":"libz","version":"2.0","day":2}`)
	assertError(t, st, p, 409, "already_yanked")

	// Team t1 freezes d1 from day 3 until day 5 (submitted on day 2); trying to freeze t2's d2 returns 404!
	st, _, p = e.req("POST", "/freezes", "tok-t1", "f-other",
		`{"deployment_id":"d2","from":3,"until":5,"day":2}`)
	assertError(t, st, p, 404, "not_found")
	st, _, p = e.req("POST", "/freezes", "tok-t1", "f-bad-from",
		`{"deployment_id":"d1","from":1,"until":5,"day":2}`)
	assertError(t, st, p, 422, "validation_failed")

	st, frzRaw, _ := e.req("POST", "/freezes", "tok-t1", "f-d1",
		`{"deployment_id":"d1","from":3,"until":5,"day":2}`)
	if st != 201 {
		t.Fatalf("freeze d1: %d %s", st, frzRaw)
	}

	// Plan on day 3 (windows include d1, d2, d3, but d1 is FROZEN on day 3!) with slots=1:
	// - Highest weight is d2 AH-HIGH (5*90 = 450) -> upgrades d2 heron libz to "2.1" (since "2.0" is yanked!), taking 1 slot.
	// - Next is d2 AP-MID (5*70 = 350, plain) -> passed over because plain needs +1 slot (would take 2 > 1).
	// - Next is d3 AH-HIGH (2*90 = 180, heron) -> PIGGYBACKS onto shared slot (heron, libz, "2.1") at 0 extra slots!
	st, planRaw, planMap := e.req("POST", "/plans", "tok-ops", "plan-day3", `{"day":3,"slots":1}`)
	if st != 201 {
		t.Fatalf("plan day 3: %d %s", st, planRaw)
	}
	ups := planMap["plan"].(map[string]any)["upgrades"].([]any)
	if len(ups) != 2 {
		t.Fatalf("expected 2 upgrades sharing 1 slot (d2 and d3 -> heron libz 2.1), got %s", planRaw)
	}
	for _, u := range ups {
		um := u.(map[string]any)
		if um["deployment_id"] == "d1" {
			t.Fatalf("frozen deployment d1 must not be upgraded: %s", planRaw)
		}
		if um["ecosystem"] != "heron" || um["version"] != "2.1" {
			t.Fatalf("expected heron 2.1 upgrade, got %v", um)
		}
	}

	// Verify crash recovery (including partial uncommitted WAL tail) preserves yanks, freezes, and shared-slot plans
	wf, err := os.OpenFile(filepath.Join(e.dataDir, "wal.log"), os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatalf("open wal: %v", err)
	}
	_, _ = wf.Write([]byte("EXP2\x00\x00\x00\x30partial-crash-tail"))
	_ = wf.Close()
	e.restart()
	st, replayFrz, _ := e.req("POST", "/freezes", "tok-t1", "f-d1",
		`{"day":2,"until":5,"from":3,"deployment_id":"d1"}`)
	if st != 201 || replayFrz != frzRaw {
		t.Fatalf("freeze idempotency replay failed after restart: %d %s", st, replayFrz)
	}

	// Export Stage 2 -> pretty-print -> Import into fresh instance
	st, _, exp2Parsed := e.req("GET", "/_test/export", "", "", "")
	if st != 200 {
		t.Fatalf("stage-2 export failed: %d", st)
	}
	pretty2, _ := json.MarshalIndent(exp2Parsed, "", "  ")
	e2 := newTestEnv(t)
	st, impRaw, _ := e2.req("POST", "/_test/import", "", "", string(pretty2))
	if st != 204 {
		t.Fatalf("stage-2 import failed: %d %s", st, impRaw)
	}
	// d1 must still be frozen on day 5 in e2, and eligible again on day 7 (7%7 == 0 in d1 windows)!
	st, _, planDay7 := e2.req("POST", "/plans", "tok-ops", "p-7", `{"day":7,"slots":5}`)
	if st != 201 {
		t.Fatalf("plan day 7 after import: %d", st)
	}
	foundD1 := false
	for _, u := range planDay7["plan"].(map[string]any)["upgrades"].([]any) {
		if u.(map[string]any)["deployment_id"] == "d1" {
			foundD1 = true
		}
	}
	if !foundD1 {
		t.Fatalf("expected d1 to be unfrozen and upgraded on day 7")
	}
}

func TestStage1ExportImportUpgradeCompatibility(t *testing.T) {
	// Build a genuine Stage 1 export envelope ("exposure-stage-1-snapshot", format_version 1,
	// Stage 1 response body without "ecosystem" in idempotency_records) and import into Stage 2!
	s1IdempResp := `{"release":{"package":"libz","version":"1.0.0","day":1}}`
	s1Data := SnapshotData{
		Teams: []Team{{TeamID: "t1"}},
		ActiveTokens: []ActiveTokenEntry{
			{Token: "tok-feed", Kind: CallerFeed},
			{Token: "tok-ops", Kind: CallerOps},
			{Token: "tok-scan", Kind: CallerScanner},
			{Token: "tok-t1", Kind: CallerTeam, TeamID: "t1"},
		},
		UsedTokens: []string{"tok-feed", "tok-ops", "tok-scan", "tok-t1"},
		Deployments: []Deployment{
			{
				DeploymentID: "d1",
				TeamID:       "t1",
				Criticality:  4,
				Windows:      []int{0, 3},
				Packages:     []PackageVersion{{Ecosystem: EcoPlain, Package: "libz", Version: "1.0.0"}},
				LastScanDay:  ptrInt64(2),
			},
		},
		Releases: []Release{
			{Ecosystem: EcoPlain, Package: "libz", Version: "1.0.0", Day: 1},
			{Ecosystem: EcoPlain, Package: "libz", Version: "1.2.0", Day: 1},
		},
		Advisories: []Advisory{
			{
				AdvisoryID:   "A1",
				Ecosystem:    EcoPlain,
				Package:      "libz",
				Ranges:       []VersionRange{{Introduced: ptrStr("1.0.0"), Fixed: ptrStr("1.2.0")}},
				Severity:     80,
				Likelihood:   300,
				PublishedDay: 2,
			},
		},
		OpenExposures: []StoredExposure{
			{
				DeploymentID: "d1",
				AdvisoryID:   "A1",
				Ecosystem:    EcoPlain,
				Package:      "libz",
				Version:      "1.0.0",
				OpenedDay:    2,
				FixBy:        32,
			},
		},
		Plans: []Plan{
			{
				Day:   3,
				Slots: 2,
				Upgrades: []Upgrade{
					{DeploymentID: "d1", Ecosystem: EcoPlain, Package: "libz", Version: "1.2.0"},
				},
			},
		},
		HighestAcceptedDay: 3,
		IdempotencyRecords: []IdempotencyRecord{
			{
				CallerScope:   "role:feed",
				Key:           "s1-rel-key",
				Method:        "POST",
				Path:          "/releases",
				CanonicalBody: `{"day":1,"package":"libz","version":"1.0.0"}`,
				Status:        201,
				ResponseBody:  s1IdempResp,
			},
		},
	}

	s1Plans := []s1Plan{
		{
			Day:      3,
			Slots:    2,
			Upgrades: []s1Upgrade{{DeploymentID: "d1", Package: "libz", Version: "1.2.0"}},
		},
	}
	s1RawData, err := appendCanonicalStage1SnapshotData(s1Data, s1Plans)
	if err != nil {
		t.Fatalf("appendCanonicalStage1SnapshotData: %v", err)
	}
	h := sha256.New()
	_, _ = h.Write([]byte(exportChecksumPrefV1))
	_, _ = h.Write(s1RawData)
	s1Sha := hex.EncodeToString(h.Sum(nil))

	s1Doc := fmt.Sprintf(`{"format":%q,"format_version":1,"sha256":%q,"data":%s}`,
		exportFormatTagV1, s1Sha, string(s1RawData))

	// Pretty-print with sorted keys to verify format-invariant Stage 1 import!
	var generic map[string]any
	if err := json.Unmarshal([]byte(s1Doc), &generic); err != nil {
		t.Fatalf("unmarshal s1Doc: %v", err)
	}
	prettyS1, _ := json.MarshalIndent(generic, "", "  ")

	e := newTestEnv(t)
	st, raw, _ := e.req("POST", "/_test/import", "", "", string(prettyS1))
	if st != 204 {
		t.Fatalf("import Stage 1 doc failed: %d %s", st, raw)
	}

	// 1. Pre-export Stage 1 completed response MUST replay byte-for-byte as it was!
	st, replayRaw, _ := e.req("POST", "/releases", "tok-feed", "s1-rel-key",
		`{"package":"libz","version":"1.0.0","day":1}`)
	if st != 201 || replayRaw != s1IdempResp {
		t.Fatalf("Stage 1 idempotency replay altered response: got %q, want %q", replayRaw, s1IdempResp)
	}

	// 2. Imported exposures carry ecosystem "plain"
	st, _, expRes := e.req("GET", "/exposures?ecosystem=plain", "tok-ops", "", "")
	if st != 200 || len(expRes["exposures"].([]any)) != 1 {
		t.Fatalf("expected 1 plain exposure after Stage 1 import: %v", expRes)
	}
	e0 := expRes["exposures"].([]any)[0].(map[string]any)
	if e0["ecosystem"] != "plain" || int64(e0["fix_by"].(float64)) != 32 {
		t.Fatalf("unexpected upgraded exposure: %v", e0)
	}
}

func TestDashboardEndpointContract(t *testing.T) {
	e := newTestEnv(t)
	resp, err := http.Get(e.srv.URL + "/dashboard")
	if err != nil {
		t.Fatalf("GET /dashboard: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, _ := io.ReadAll(resp.Body)
	html := string(bodyBytes)

	if resp.StatusCode != 200 {
		t.Fatalf("GET /dashboard status = %d", resp.StatusCode)
	}
	if !strings.Contains(resp.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("unexpected Content-Type: %s", resp.Header.Get("Content-Type"))
	}
	if strings.Contains(html, "http://") || strings.Contains(html, "https://") {
		t.Fatalf("dashboard HTML must not load external hosts")
	}
	requiredTestIDs := []string{
		`data-testid="dashboard-token"`,
		`data-testid="dashboard-open"`,
		`data-testid="dashboard-refresh"`,
		`data-testid="dashboard-error"`,
		`data-testid="exposures-ecosystem"`,
		`data-testid="exposures"`,
		`summary-day`,
		`summary-open-exposures`,
		`summary-overdue`,
		`summary-exploited-open`,
		`summary-risk`,
	}
	for _, id := range requiredTestIDs {
		if !strings.Contains(html, id) {
			t.Fatalf("dashboard HTML missing %s", id)
		}
	}
}

func TestConcurrencyAndMaxScaleExportStage2(t *testing.T) {
	e := newTestEnv(t)
	seedStandardReset(t, e)

	// 50 concurrent workers across all 4 ecosystems
	ecos := []string{EcoPlain, EcoWren, EcoHeron, EcoCrane}
	vers := []string{"1.0.0", "1.0.0-rc.1+b7", "1!2.0rc1", "2:0.9~rc1-1"}
	var wg sync.WaitGroup
	errCh := make(chan error, 60)
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			eco := ecos[idx%4]
			ver := vers[idx%4]
			pkg := fmt.Sprintf("pkg-%02d", idx)
			body := fmt.Sprintf(`{"ecosystem":%q,"package":%q,"version":%q,"day":1}`, eco, pkg, ver)
			code, raw, _ := e.req("POST", "/releases", "tok-feed", fmt.Sprintf("c-%d", idx), body)
			if code != 201 {
				errCh <- fmt.Errorf("worker %d: %d %s", idx, code, raw)
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	// Populate 54,000 open exposures across all 4 ecosystems and verify GET /_test/export < 800ms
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
	advisories := make([]Advisory, 0, 600)
	for p := 0; p < 100; p++ {
		eco := ecos[p%4]
		pkg := fmt.Sprintf("pkg-%03d", p)
		for v := 0; v < 30; v++ {
			releases = append(releases, Release{
				Ecosystem: eco,
				Package:   pkg,
				Version:   fmt.Sprintf("1.%d.0", v),
				Day:       0,
			})
		}
		for a := 0; a < 6; a++ {
			advisories = append(advisories, Advisory{
				AdvisoryID:   fmt.Sprintf("ADV-%03d-%d", p, a),
				Ecosystem:    eco,
				Package:      pkg,
				Ranges:       []VersionRange{{Introduced: ptrStr("1.0.0"), Fixed: ptrStr("1.29.0")}},
				Severity:     75,
				Likelihood:   250,
				PublishedDay: 1,
			})
		}
	}

	deployments := make([]Deployment, 300)
	openExposures := make([]StoredExposure, 0, 54000)
	for d := 0; d < 300; d++ {
		did := fmt.Sprintf("dep-%03d", d)
		pkgs := make([]PackageVersion, 30)
		for j := 0; j < 30; j++ {
			pIdx := (d + j) % 100
			eco := ecos[pIdx%4]
			pkg := fmt.Sprintf("pkg-%03d", pIdx)
			pkgs[j] = PackageVersion{Ecosystem: eco, Package: pkg, Version: "1.0.0"}
			for a := 0; a < 6; a++ {
				openExposures = append(openExposures, StoredExposure{
					DeploymentID: did,
					AdvisoryID:   fmt.Sprintf("ADV-%03d-%d", pIdx, a),
					Ecosystem:    eco,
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
			LastScanDay:  ptrInt64(2),
		}
	}

	snap := SnapshotData{
		Teams:              teams,
		ActiveTokens:       activeTokens,
		UsedTokens:         usedTokens,
		Deployments:        deployments,
		Releases:           releases,
		Yanks:              []Yank{},
		Freezes:            []Freeze{},
		Advisories:         advisories,
		OpenExposures:      openExposures,
		Plans:              []Plan{},
		HighestAcceptedDay: 2,
		IdempotencyRecords: []IdempotencyRecord{},
	}
	upgradeImportedPreV3ToV3(&snap)
	st0, err := buildStateFromSnapshot(snap, 1, 0)
	if err != nil {
		t.Fatalf("buildStateFromSnapshot: %v", err)
	}
	e.store.mu.Lock()
	e.store.state = st0
	e.store.mu.Unlock()

	t0 := time.Now()
	resp, err := http.Get(e.srv.URL + "/_test/export")
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	exportBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	exportElapsed := time.Since(t0)
	if resp.StatusCode != 200 || exportElapsed >= 800*time.Millisecond {
		t.Fatalf("stage-2 max-scale export status=%d elapsed=%v", resp.StatusCode, exportElapsed)
	}
	t.Logf("stage-2 max-scale export (54,000 exposures, %d bytes) in %v", len(exportBytes), exportElapsed)
}

func ptrInt64(v int64) *int64 { return &v }
func ptrStr(s string) *string { return &s }
