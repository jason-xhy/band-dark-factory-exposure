package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestStage3ReleaseRequirementsValidationAndSerialization(t *testing.T) {
	e := newTestEnv(t)
	seedStandardReset(t, e)

	// 1. Omitted "requires" -> serialized as "requires": []
	st, raw, p := e.req("POST", "/releases", "tok-feed", "rel-no-req",
		`{"ecosystem":"wren","package":"base","version":"1.0.0","day":1}`)
	if st != 201 {
		t.Fatalf("expected 201, got %d %s", st, raw)
	}
	if !strings.Contains(raw, `"requires":[]`) {
		t.Fatalf("expected requires:[] in release record, got %s", raw)
	}
	relObj := p["release"].(map[string]any)
	if len(relObj["requires"].([]any)) != 0 {
		t.Fatalf("expected empty requires slice, got %v", relObj["requires"])
	}

	// 2. Explicit "requires": [] and requirement naming an unreleased package with exact range preservation
	st, raw, p = e.req("POST", "/releases", "tok-feed", "rel-with-req",
		`{"ecosystem":"wren","package":"app","version":"2.1.0+b4","day":2,"requires":[
			{"package":"future-pkg","range":{"introduced":"1.0.0-alpha.1","fixed":"1.0.0-1"}},
			{"package":"base","range":{"introduced":"1.0.0+meta","fixed":null}}
		]}`)
	if st != 201 {
		t.Fatalf("expected 201 for valid requires (including wren numeric > alpha range & unreleased pkg), got %d %s", st, raw)
	}
	reqsOut := p["release"].(map[string]any)["requires"].([]any)
	if len(reqsOut) != 2 {
		t.Fatalf("expected 2 requires, got %v", reqsOut)
	}
	r1Range := reqsOut[1].(map[string]any)["range"].(map[string]any)
	if r1Range["introduced"] != "1.0.0+meta" || r1Range["fixed"] != nil {
		t.Fatalf("expected exact range bound strings preserved, got %v", r1Range)
	}

	// 3. Up to 10 requirements allowed; 11 requirements -> 422 validation_failed
	var tenItems, elevenItems []string
	for i := 0; i < 11; i++ {
		item := fmt.Sprintf(`{"package":"dep-%02d","range":{"introduced":null,"fixed":null}}`, i)
		if i < 10 {
			tenItems = append(tenItems, item)
		}
		elevenItems = append(elevenItems, item)
	}
	st, raw, _ = e.req("POST", "/releases", "tok-feed", "rel-10-reqs",
		fmt.Sprintf(`{"package":"ten-ok","version":"1.0.0","day":2,"requires":[%s]}`, strings.Join(tenItems, ",")))
	if st != 201 {
		t.Fatalf("expected 10 requires to succeed: %d %s", st, raw)
	}

	badBodies := []string{
		// 11 items
		fmt.Sprintf(`{"package":"eleven-bad","version":"1.0.0","day":2,"requires":[%s]}`, strings.Join(elevenItems, ",")),
		// null requires
		`{"package":"null-req","version":"1.0.0","day":2,"requires":null}`,
		// non-array requires
		`{"package":"obj-req","version":"1.0.0","day":2,"requires":{}}`,
		// self-requirement
		`{"package":"self-pkg","version":"1.0.0","day":2,"requires":[{"package":"self-pkg","range":{"introduced":"1.0.0","fixed":null}}]}`,
		// duplicate required package
		`{"package":"dup-req","version":"1.0.0","day":2,"requires":[{"package":"base","range":{"introduced":null,"fixed":null}},{"package":"base","range":{"introduced":"1.0.0","fixed":null}}]}`,
		// invalid package name
		`{"package":"bad-name","version":"1.0.0","day":2,"requires":[{"package":" Upper","range":{"introduced":null,"fixed":null}}]}`,
		// introduced >= fixed in ecosystem order (wren: 1.0.0-1 > 1.0.0-alpha!)
		`{"ecosystem":"wren","package":"bad-order","version":"1.0.0","day":2,"requires":[{"package":"base","range":{"introduced":"1.0.0-1","fixed":"1.0.0-alpha"}}]}`,
		// invalid version for release's ecosystem (plain doesn't allow pre-release!)
		`{"package":"bad-eco-ver","version":"1.0.0","day":2,"requires":[{"package":"base","range":{"introduced":"1.0.0-rc.1","fixed":null}}]}`,
		// unknown field inside requirement
		`{"package":"extra-f","version":"1.0.0","day":2,"requires":[{"package":"base","range":{"introduced":null,"fixed":null},"optional":true}]}`,
		// missing fixed key in range
		`{"package":"missing-f","version":"1.0.0","day":2,"requires":[{"package":"base","range":{"introduced":"1.0.0"}}]}`,
	}
	for idx, body := range badBodies {
		st, _, errMap := e.req("POST", "/releases", "tok-feed", "reusable-422-key", body)
		assertError(t, st, errMap, 422, "validation_failed")
		_ = idx
	}
}

func TestStage3TopLevelViaGraphAndEndToEndPlans(t *testing.T) {
	e := newTestEnv(t)
	seedStandardReset(t, e)

	// Build rich dependency topologies in ecosystem "wren" and an independent package in "plain":
	// In "wren":
	//   - "worker" 1.0.0+b1 -> requires "libz" [null, 1.1.0), and requires "uninstalled" [1.0.0, null)
	//   - "api"    1.0.0    -> requires "mid"  [2.0.0, null) (NOTE: d1 runs mid 1.0.0, so range does NOT hold, yet api STILL requires mid!)
	//   - "mid"    1.0.0    -> requires "libz" [null, 1.1.0)
	//   - "libz"   1.0.0    -> requires nothing
	//   - "cyca"   1.0.0    -> requires "cycb" [1.0.0, null)
	//   - "cycb"   1.0.0    -> requires "cyca" [1.0.0, null)  (pure 2-cycle with NO top-level root -> via must be []!)
	// In "plain":
	//   - "libz"   1.0.0    -> requires nothing (must NOT be affected by wren packages requiring "libz"!)
	releases := []string{
		`{"ecosystem":"wren","package":"libz","version":"1.0.0","day":1}`,
		`{"ecosystem":"wren","package":"libz","version":"1.1.0","day":1}`,
		`{"ecosystem":"wren","package":"libz","version":"2.0.0","day":1}`,
		`{"ecosystem":"wren","package":"mid","version":"1.0.0","day":1,"requires":[{"package":"libz","range":{"introduced":null,"fixed":"1.1.0"}}]}`,
		`{"ecosystem":"wren","package":"mid","version":"2.0.0","day":1,"requires":[{"package":"libz","range":{"introduced":"1.1.0","fixed":"2.0.0"}}]}`,
		`{"ecosystem":"wren","package":"api","version":"1.0.0","day":1,"requires":[{"package":"mid","range":{"introduced":"2.0.0","fixed":null}}]}`,
		`{"ecosystem":"wren","package":"worker","version":"1.0.0+b1","day":1,"requires":[{"package":"libz","range":{"introduced":null,"fixed":"1.1.0"}},{"package":"uninstalled","range":{"introduced":"1.0.0","fixed":null}}]}`,
		`{"ecosystem":"wren","package":"worker","version":"2.0.0","day":1,"requires":[{"package":"libz","range":{"introduced":"1.1.0","fixed":null}}]}`,
		`{"ecosystem":"wren","package":"cyca","version":"1.0.0","day":1,"requires":[{"package":"cycb","range":{"introduced":"1.0.0","fixed":null}}]}`,
		`{"ecosystem":"wren","package":"cycb","version":"1.0.0","day":1,"requires":[{"package":"cyca","range":{"introduced":"1.0.0","fixed":null}}]}`,
		`{"package":"libz","version":"1.0.0","day":1}`,
	}
	for i, r := range releases {
		st, raw, _ := e.req("POST", "/releases", "tok-feed", fmt.Sprintf("r-%d", i), r)
		if st != 201 {
			t.Fatalf("release %d failed: %d %s", i, st, raw)
		}
	}

	// Yank worker 1.0.0+b1 BEFORE scanning (scans still allow yanked releases, and its requires must remain active!)
	st, raw, _ := e.req("POST", "/yanks", "tok-feed", "y-worker-1",
		`{"ecosystem":"wren","package":"worker","version":"1.0.0","day":1}`)
	if st != 200 {
		t.Fatalf("yank worker 1.0.0 failed: %d %s", st, raw)
	}

	// Publish advisories on wren libz, wren api, wren cyca, and plain libz
	advisories := []string{
		`{"advisory_id":"A-W-LIBZ","ecosystem":"wren","package":"libz","ranges":[{"introduced":null,"fixed":"1.1.0"}],"severity":95,"likelihood":600,"day":1}`,
		`{"advisory_id":"A-W-API","ecosystem":"wren","package":"api","ranges":[{"introduced":null,"fixed":"2.0.0"}],"severity":40,"likelihood":100,"day":1}`,
		`{"advisory_id":"A-W-CYC","ecosystem":"wren","package":"cyca","ranges":[{"introduced":null,"fixed":"2.0.0"}],"severity":40,"likelihood":100,"day":1}`,
		`{"advisory_id":"A-P-LIBZ","package":"libz","ranges":[{"introduced":null,"fixed":"2.0.0"}],"severity":40,"likelihood":100,"day":1}`,
	}
	for i, a := range advisories {
		st, raw, _ = e.req("POST", "/advisories", "tok-feed", fmt.Sprintf("a-%d", i), a)
		if st != 201 {
			t.Fatalf("advisory %d failed: %d %s", i, st, raw)
		}
	}

	// Scan d1 using semantic spelling "1.0.0+scan" for worker (matching released "1.0.0+b1")!
	st, raw, _ = e.req("POST", "/deployments/d1/scans", "tok-scanner", "scan-d1-1", `{
		"day": 2,
		"packages": [
			{"ecosystem":"wren","package":"libz","version":"1.0.0"},
			{"ecosystem":"wren","package":"mid","version":"1.0.0"},
			{"ecosystem":"wren","package":"api","version":"1.0.0"},
			{"ecosystem":"wren","package":"worker","version":"1.0.0+scan"},
			{"ecosystem":"wren","package":"cyca","version":"1.0.0"},
			{"ecosystem":"wren","package":"cycb","version":"1.0.0"},
			{"package":"libz","version":"1.0.0"}
		]
	}`)
	if st != 200 {
		t.Fatalf("scan d1 failed: %d %s", st, raw)
	}

	st, raw, expMap := e.req("GET", "/exposures", "tok-ops", "", "")
	if st != 200 {
		t.Fatalf("GET /exposures failed: %d %s", st, raw)
	}
	viaByAdv := make(map[string][]string)
	for _, item := range expMap["exposures"].([]any) {
		em := item.(map[string]any)
		rawVia, ok := em["via"].([]any)
		if !ok {
			t.Fatalf("exposure %v missing non-null via array in %s", em["advisory_id"], raw)
		}
		strs := make([]string, len(rawVia))
		for i, v := range rawVia {
			strs[i] = v.(string)
		}
		viaByAdv[em["advisory_id"].(string)] = strs
	}

	// Verify exact via lists:
	// - A-W-LIBZ: reachable from top-level "api" (api -> mid -> libz) and "worker" (worker -> libz) -> ["api", "worker"]
	if !slices.Equal(viaByAdv["A-W-LIBZ"], []string{"api", "worker"}) {
		t.Fatalf("A-W-LIBZ via = %v, want [api worker]", viaByAdv["A-W-LIBZ"])
	}
	// - A-W-API: "api" itself is top-level -> ["api"]
	if !slices.Equal(viaByAdv["A-W-API"], []string{"api"}) {
		t.Fatalf("A-W-API via = %v, want [api]", viaByAdv["A-W-API"])
	}
	// - A-W-CYC: pure cycle cyca <-> cycb has no top-level ancestor -> []
	if len(viaByAdv["A-W-CYC"]) != 0 {
		t.Fatalf("A-W-CYC via = %v, want []", viaByAdv["A-W-CYC"])
	}
	// - A-P-LIBZ: plain libz is top-level in plain ecosystem -> ["libz"]
	if !slices.Equal(viaByAdv["A-P-LIBZ"], []string{"libz"}) {
		t.Fatalf("A-P-LIBZ via = %v, want [libz]", viaByAdv["A-P-LIBZ"])
	}

	// Plan on day 3 (d1 has window 3!) with slots=2:
	// Closing A-W-LIBZ requires upgrading libz->1.1.0 + mid->2.0.0 + worker(->2.0.0? Wait: worker 1.0.0+scan lacks uninstalled, so worker MUST upgrade to 2.0.0 too = 3 slots!).
	// Thus with 2 slots, no valid set fits! With 3 slots, {libz->1.1.0, mid->2.0.0, worker->2.0.0} fits and satisfies api 1.0.0's req on mid >= 2.0.0 too!
	st, raw, p2 := e.req("POST", "/plans", "tok-ops", "plan-d3", `{"day":3,"slots":2}`)
	if st != 201 || len(p2["plan"].(map[string]any)["upgrades"].([]any)) != 0 {
		t.Fatalf("expected 0 upgrades on day 3 with 2 slots, got %d %s", st, raw)
	}
	st, raw, p6 := e.req("POST", "/plans", "tok-ops", "plan-d7", `{"day":7,"slots":3}`)
	if st != 201 || len(p6["plan"].(map[string]any)["upgrades"].([]any)) != 3 {
		t.Fatalf("expected 3 coupled upgrades on day 7 with 3 slots, got %d %s", st, raw)
	}
}

func TestStage3ReadingThePastAsOfAndUpgrades(t *testing.T) {
	e := newTestEnv(t)
	seedStandardReset(t, e)

	// 1. Immediately at day 0 after reset: as_of=0 works; invalid as_of values return 422!
	st, raw, dep0 := e.req("GET", "/deployments/d1?as_of=0", "tok-ops", "", "")
	if st != 200 {
		t.Fatalf("GET /deployments/d1?as_of=0 failed: %d %s", st, raw)
	}
	d0Map := dep0["deployment"].(map[string]any)
	if int(d0Map["criticality"].(float64)) != 3 || d0Map["last_scan_day"] != nil || len(d0Map["packages"].([]any)) != 0 {
		t.Fatalf("unexpected day-0 deployment: %v", d0Map)
	}
	st, _, sum0 := e.req("GET", "/summary?as_of=0", "tok-ops", "", "")
	if st != 200 || int64(sum0["day"].(float64)) != 0 || int(sum0["open_exposures"].(float64)) != 0 {
		t.Fatalf("unexpected day-0 summary: %v", sum0)
	}

	for _, badAsOf := range []string{"-1", "-0", "1", "00", "01", "", "abc", "+0", "1.0"} {
		st, _, errMap := e.req("GET", "/summary?as_of="+badAsOf, "tok-ops", "", "")
		assertError(t, st, errMap, 422, "validation_failed")
		st, _, errMap = e.req("GET", "/exposures?as_of="+badAsOf+"&deployment_id=unknown-dep", "tok-ops", "", "")
		assertError(t, st, errMap, 422, "validation_failed") // 422 as_of checked before 404 deployment_id!
		st, _, errMap = e.req("GET", "/deployments/d1?as_of="+badAsOf, "tok-ops", "", "")
		assertError(t, st, errMap, 422, "validation_failed")
		st, _, errMap = e.req("GET", "/deployments/unknown-dep?as_of="+badAsOf, "tok-ops", "", "")
		assertError(t, st, errMap, 404, "not_found") // path 404 precedes 422 query check!
	}

	// Build a multi-day timeline with gap days, same-day multiple edits, close & reopen, exploited & overdue!
	// Day 2: release app 1.0, app 2.0 (no req), lib 1.0, lib 1.1, lib 2.0; app 1.0 requires lib [1.0, 2.0)
	for i, r := range []string{
		`{"package":"lib","version":"1.0.0","day":2}`,
		`{"package":"lib","version":"1.1.0","day":2}`,
		`{"package":"lib","version":"2.0.0","day":2}`,
		`{"package":"app","version":"1.0.0","day":2,"requires":[{"package":"lib","range":{"introduced":"1.0.0","fixed":"2.0.0"}}]}`,
		`{"package":"app","version":"2.0.0","day":2}`,
	} {
		st, raw, _ = e.req("POST", "/releases", "tok-feed", fmt.Sprintf("tl-r-%d", i), r)
		if st != 201 {
			t.Fatalf("release %d: %d %s", i, st, raw)
		}
	}
	// Day 2: advisory A1 on lib < 2.0.0, severity=95 (SLA = 7 days)
	st, _, _ = e.req("POST", "/advisories", "tok-feed", "tl-a1",
		`{"advisory_id":"A1","package":"lib","ranges":[{"introduced":null,"fixed":"2.0.0"}],"severity":95,"likelihood":500,"day":2}`)
	if st != 201 {
		t.Fatalf("adv A1: %d", st)
	}

	// Day 4: scan d1 running app 1.0.0 + lib 1.0.0 -> A1 opens on day 4 (fix_by = 11, via = ["app"])
	// Also on Day 4: transient open+close on d3 (first scan lib 1.0.0, second scan on SAME day 4 lib 2.0.0 -> must NOT appear at as_of=4!)
	_, _, _ = e.req("POST", "/deployments/d1/scans", "tok-scanner", "tl-s-d1-4",
		`{"day":4,"packages":[{"package":"app","version":"1.0.0"},{"package":"lib","version":"1.0.0"}]}`)
	_, _, _ = e.req("POST", "/deployments/d3/scans", "tok-scanner", "tl-s-d3-4a",
		`{"day":4,"packages":[{"package":"lib","version":"1.0.0"}]}`)
	_, _, _ = e.req("POST", "/deployments/d3/scans", "tok-scanner", "tl-s-d3-4b",
		`{"day":4,"packages":[{"package":"lib","version":"2.0.0"}]}`)

	// Day 6: scan d1 running app 2.0.0 + lib 1.1.0 -> A1 STAYS open (opened_day=4, fix_by=11), version="1.1.0", via=["lib"]!
	// Also on Day 6: change d1 criticality twice on day 6 (first to 1, then to 5 -> end-of-day-6 criticality is 5!)
	_, _, _ = e.req("POST", "/deployments/d1/scans", "tok-scanner", "tl-s-d1-6",
		`{"day":6,"packages":[{"package":"app","version":"2.0.0"},{"package":"lib","version":"1.1.0"}]}`)
	_, _, _ = e.req("POST", "/deployments/d1/changes", "tok-ops", "tl-c-d1-6a",
		`{"day":6,"criticality":1}`)
	_, _, _ = e.req("POST", "/deployments/d1/changes", "tok-ops", "tl-c-d1-6b",
		`{"day":6,"criticality":5,"windows":[1,4]}`)

	// Day 8: flag A1 exploited on day 8!
	_, _, _ = e.req("POST", "/advisories/A1/exploited", "tok-feed", "tl-exp-8", `{"day":8}`)

	// Day 13: close A1 on d1 (scan lib 2.0.0)! Note on day 12 (gap day!), A1 was overdue (12 > 11) and exploited!
	_, _, _ = e.req("POST", "/deployments/d1/scans", "tok-scanner", "tl-s-d1-13",
		`{"day":13,"packages":[{"package":"app","version":"2.0.0"},{"package":"lib","version":"2.0.0"}]}`)

	// Day 15: reopen A1 on d1 (rollback to lib 1.0.0 -> new opened_day=15, fix_by=22, overdue=false on day 15!)
	_, _, _ = e.req("POST", "/deployments/d1/scans", "tok-scanner", "tl-s-d1-15",
		`{"day":15,"packages":[{"package":"app","version":"1.0.0"},{"package":"lib","version":"1.0.0"}]}`)

	// Restart server AND export/import into fresh Stage-3 instance to verify 100% persistence of as_of history!
	e.restart()
	st, expV3Raw, _ := e.req("GET", "/_test/export", "", "", "")
	if st != 200 {
		t.Fatalf("stage-3 export failed: %d", st)
	}
	e2 := newTestEnv(t)
	st, impRaw, _ := e2.req("POST", "/_test/import", "", "", expV3Raw)
	if st != 204 {
		t.Fatalf("stage-3 import failed: %d %s", st, impRaw)
	}

	// Verify historical snapshots across e2:
	// - Day 1 (gap day before any scan): 0 exposures, d1 crit=3, last_scan_day=null
	_, _, d1At1 := e2.req("GET", "/deployments/d1?as_of=1", "tok-t1", "", "")
	if int(d1At1["deployment"].(map[string]any)["criticality"].(float64)) != 3 || d1At1["deployment"].(map[string]any)["last_scan_day"] != nil {
		t.Fatalf("mismatch d1 as_of=1: %v", d1At1)
	}

	// - Day 5 (gap day after day 4): only d1 A1 open (d3 transient open+close on day 4 absent!),
	//   version="1.0.0", via=["app"], opened_day=4, fix_by=11, exploited=false, overdue=false, crit=3 -> risk = 3*95 = 285
	_, _, expsAt5 := e2.req("GET", "/exposures?as_of=5", "tok-ops", "", "")
	list5 := expsAt5["exposures"].([]any)
	if len(list5) != 1 {
		t.Fatalf("expected 1 exposure at as_of=5, got %v", list5)
	}
	eAt5 := list5[0].(map[string]any)
	if eAt5["version"] != "1.0.0" || eAt5["exploited"] != false || eAt5["overdue"] != false ||
		int64(eAt5["opened_day"].(float64)) != 4 || int64(eAt5["fix_by"].(float64)) != 11 ||
		eAt5["via"].([]any)[0] != "app" {
		t.Fatalf("unexpected exposure at as_of=5: %v", eAt5)
	}
	_, _, sumAt5 := e2.req("GET", "/summary?as_of=5", "tok-ops", "", "")
	if int64(sumAt5["day"].(float64)) != 5 || int64(sumAt5["risk"].(float64)) != 3*95 {
		t.Fatalf("unexpected summary at as_of=5: %v", sumAt5)
	}

	// - Day 7 (gap day after day 6): version="1.1.0", via=["lib"], exploited=false, overdue=false, crit=5 -> risk = 5*95 = 475
	_, _, expsAt7 := e2.req("GET", "/exposures?as_of=7", "tok-ops", "", "")
	eAt7 := expsAt7["exposures"].([]any)[0].(map[string]any)
	if eAt7["version"] != "1.1.0" || eAt7["via"].([]any)[0] != "lib" || eAt7["exploited"] != false {
		t.Fatalf("unexpected exposure at as_of=7: %v", eAt7)
	}
	_, _, d1At7 := e2.req("GET", "/deployments/d1?as_of=7", "tok-ops", "", "")
	if int(d1At7["deployment"].(map[string]any)["criticality"].(float64)) != 5 ||
		int64(d1At7["deployment"].(map[string]any)["last_scan_day"].(float64)) != 6 {
		t.Fatalf("unexpected d1 at as_of=7: %v", d1At7)
	}
	_, _, sumAt7 := e2.req("GET", "/summary?as_of=7", "tok-ops", "", "")
	if int64(sumAt7["risk"].(float64)) != 5*95 {
		t.Fatalf("unexpected summary at as_of=7: %v", sumAt7)
	}

	// - Day 12 (gap day: exploited_day=8 <= 12 AND 12 > fix_by=11): risk = 5 * 95 * 10 * 5 = 23750!
	_, _, sumAt12 := e2.req("GET", "/summary?as_of=12", "tok-ops", "", "")
	if int(sumAt12["overdue"].(float64)) != 1 || int(sumAt12["exploited_open"].(float64)) != 1 ||
		int64(sumAt12["risk"].(float64)) != 5*95*10*5 {
		t.Fatalf("unexpected summary at as_of=12: %v", sumAt12)
	}

	// - Day 14 (gap day while closed): 0 open exposures!
	_, _, sumAt14 := e2.req("GET", "/summary?as_of=14", "tok-ops", "", "")
	if int(sumAt14["open_exposures"].(float64)) != 0 || int64(sumAt14["risk"].(float64)) != 0 {
		t.Fatalf("unexpected summary at as_of=14: %v", sumAt14)
	}

	// - Day 15 (reopened!): opened_day=15, fix_by=22, overdue=false, exploited=true, via=["app"] -> risk = 5*95*10 = 4750!
	_, _, expsAt15 := e2.req("GET", "/exposures?as_of=15", "tok-ops", "", "")
	eAt15 := expsAt15["exposures"].([]any)[0].(map[string]any)
	if int64(eAt15["opened_day"].(float64)) != 15 || int64(eAt15["fix_by"].(float64)) != 22 ||
		eAt15["overdue"] != false || eAt15["exploited"] != true || eAt15["via"].([]any)[0] != "app" {
		t.Fatalf("unexpected reopened exposure at as_of=15: %v", eAt15)
	}

	// Verify Stage-2 -> Stage-3 Upgrade Import (minAsOfDay enforcement & byte-exact idempotency replay!)
	s2IdempResp := `{"release":{"ecosystem":"wren","package":"libz","version":"1.0.0","day":4}}`
	s2Snap := SnapshotData{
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
				Packages:     []PackageVersion{{Ecosystem: EcoWren, Package: "libz", Version: "1.0.0"}},
				LastScanDay:  ptrInt64(6),
			},
		},
		Releases: []Release{
			{Ecosystem: EcoWren, Package: "libz", Version: "1.0.0", Day: 4},
			{Ecosystem: EcoWren, Package: "libz", Version: "1.2.0", Day: 5},
		},
		Yanks:   []Yank{},
		Freezes: []Freeze{},
		Advisories: []Advisory{
			{
				AdvisoryID:   "A2",
				Ecosystem:    EcoWren,
				Package:      "libz",
				Ranges:       []VersionRange{{Introduced: ptrStr("1.0.0"), Fixed: ptrStr("1.2.0")}},
				Severity:     80,
				Likelihood:   300,
				PublishedDay: 5,
			},
		},
		OpenExposures: []StoredExposure{
			{
				DeploymentID: "d1",
				AdvisoryID:   "A2",
				Ecosystem:    EcoWren,
				Package:      "libz",
				Version:      "1.0.0",
				OpenedDay:    6,
				FixBy:        36,
			},
		},
		Plans:              []Plan{},
		HighestAcceptedDay: 10,
		IdempotencyRecords: []IdempotencyRecord{
			{
				CallerScope:   "role:feed",
				Key:           "s2-rel-key",
				Method:        "POST",
				Path:          "/releases",
				CanonicalBody: `{"day":4,"ecosystem":"wren","package":"libz","version":"1.0.0"}`,
				Status:        201,
				ResponseBody:  s2IdempResp,
			},
		},
	}
	s2RawData, err := appendCanonicalSnapshotDataV2(nil, s2Snap)
	if err != nil {
		t.Fatalf("appendCanonicalSnapshotDataV2: %v", err)
	}
	h := sha256.New()
	_, _ = h.Write([]byte(exportChecksumPrefV2))
	_, _ = h.Write(s2RawData)
	s2Sha := hex.EncodeToString(h.Sum(nil))
	s2Doc := fmt.Sprintf(`{"format":%q,"format_version":2,"sha256":%q,"data":%s}`,
		exportFormatTagV2, s2Sha, string(s2RawData))

	e3 := newTestEnv(t)
	st, raw, _ = e3.req("POST", "/_test/import", "", "", s2Doc)
	if st != 204 {
		t.Fatalf("import Stage 2 doc failed: %d %s", st, raw)
	}

	// Pre-export Stage-2 response must repeat byte-for-byte (without "requires")!
	st, replayS2, _ := e3.req("POST", "/releases", "tok-feed", "s2-rel-key",
		`{"ecosystem":"wren","package":"libz","version":"1.0.0","day":4}`)
	if st != 201 || replayS2 != s2IdempResp {
		t.Fatalf("Stage 2 idempotency replay mismatch: got %q, want %q", replayS2, s2IdempResp)
	}

	// as_of < 10 must return 422 validation_failed on all three endpoints!
	for _, ep := range []string{"/summary?as_of=9", "/exposures?as_of=9", "/deployments/d1?as_of=9"} {
		st, _, errMap := e3.req("GET", ep, "tok-ops", "", "")
		assertError(t, st, errMap, 422, "validation_failed")
	}

	// Advance quarter to day 12 and verify as_of=10 still works with last_scan_day=6 & opened_day=6, while as_of=9 remains 422!
	st, newRelRaw, _ := e3.req("POST", "/releases", "tok-feed", "s3-new-rel",
		`{"ecosystem":"wren","package":"libz","version":"1.3.0","day":12}`)
	if st != 201 || !strings.Contains(newRelRaw, `"requires":[]`) {
		t.Fatalf("expected new Stage-3 release to include requires:[], got %d %s", st, newRelRaw)
	}
	e3.restart()
	st, _, errMap9 := e3.req("GET", "/summary?as_of=9", "tok-ops", "", "")
	assertError(t, st, errMap9, 422, "validation_failed")
	st, _, depAt10 := e3.req("GET", "/deployments/d1?as_of=10", "tok-ops", "", "")
	if st != 200 || int64(depAt10["deployment"].(map[string]any)["last_scan_day"].(float64)) != 6 {
		t.Fatalf("expected d1 as_of=10 last_scan_day=6 after Stage-2 upgrade & restart, got %v", depAt10)
	}
	st, _, expAt11 := e3.req("GET", "/exposures?as_of=11", "tok-ops", "", "")
	if st != 200 || len(expAt11["exposures"].([]any)) != 1 {
		t.Fatalf("expected 1 exposure at gap day as_of=11, got %v", expAt11)
	}
}

func TestStage3MaxScaleHistoricalAndImportLatencies(t *testing.T) {
	e := newTestEnv(t)
	ecos := []string{EcoPlain, EcoWren, EcoHeron, EcoCrane}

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
		var reqs []Requirement
		if p >= 4 {
			// Chain dependencies within the same ecosystem (p -> p-4)!
			reqs = []Requirement{{
				Package: fmt.Sprintf("pkg-%03d", p-4),
				Range:   VersionRange{Introduced: ptrStr("1.0.0"), Fixed: nil},
			}}
		} else {
			reqs = []Requirement{}
		}
		for v := 0; v < 30; v++ {
			releases = append(releases, Release{
				Ecosystem: eco,
				Package:   pkg,
				Version:   fmt.Sprintf("1.%d.0", v),
				Day:       0,
				Requires:  reqs,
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
		sortDeploymentPackages(pkgs)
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
		HighestAcceptedDay: 10,
		IdempotencyRecords: []IdempotencyRecord{},
	}
	upgradeImportedPreV3ToV3(&snap)
	snap.MinAsOfDay = 0
	for i := range snap.DepHistories {
		snap.DepHistories[i].CurrentConfigDay = 0
	}

	st0, err := buildStateFromSnapshot(snap, 1, 0)
	if err != nil {
		t.Fatalf("buildStateFromSnapshot: %v", err)
	}
	e.store.mu.Lock()
	e.store.state = st0
	e.store.mu.Unlock()

	tSum := time.Now()
	st, _, sumRes := e.req("GET", "/summary?as_of=5", "tok-ops", "", "")
	sumDur := time.Since(tSum)
	if st != 200 || int(sumRes["open_exposures"].(float64)) != 54000 || sumDur >= 500*time.Millisecond {
		t.Fatalf("max-scale summary?as_of=5 status=%d dur=%v res=%v", st, sumDur, sumRes)
	}

	tExp := time.Now()
	st, _, expRes := e.req("GET", "/exposures?as_of=5&limit=500", "tok-ops", "", "")
	expDur := time.Since(tExp)
	if st != 200 || len(expRes["exposures"].([]any)) != 500 || expDur >= 500*time.Millisecond {
		t.Fatalf("max-scale exposures?as_of=5 status=%d dur=%v", st, expDur)
	}

	tExport := time.Now()
	resp, err := http.Get(e.srv.URL + "/_test/export")
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	exportBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	exportDur := time.Since(tExport)
	if resp.StatusCode != 200 || exportDur >= 800*time.Millisecond {
		t.Fatalf("stage-3 max-scale export status=%d dur=%v", resp.StatusCode, exportDur)
	}

	eImport := newTestEnv(t)
	tImport := time.Now()
	st, impRaw, _ := eImport.req("POST", "/_test/import", "", "", string(exportBytes))
	importDur := time.Since(tImport)
	if st != 204 || importDur >= 5*time.Second {
		t.Fatalf("stage-3 max-scale import status=%d dur=%v body=%s", st, importDur, impRaw)
	}

	tPlan := time.Now()
	st, planRaw, _ := eImport.req("POST", "/plans", "tok-ops", "max-plan-11", `{"day":11,"slots":1000}`)
	planDur := time.Since(tPlan)
	if st != 201 || planDur >= 800*time.Millisecond {
		t.Fatalf("stage-3 post-import 1000-slot plan status=%d dur=%v body=%s", st, planDur, planRaw)
	}

	t.Logf("Stage 3 max-scale timings: summary?as_of=%v, exposures?as_of=%v, export(%dB)=%v, import=%v, post_import_plan1000=%v",
		sumDur, expDur, len(exportBytes), exportDur, importDur, planDur)
}
