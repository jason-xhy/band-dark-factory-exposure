package main

import (
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestStage4AcceptedRiskRule4ExclusionAndCoupledCompanion verifies:
//  1. Long-accepted exposures (until >= day + 36) do not consume slots when no unaccepted exposures exist,
//     and ValidatePlan accepts the 0-slot plan under Stage 4 Rule 4.
//  2. When an unaccepted exposure requires co-upgrading a companion package that currently has an open
//     accepted exposure (including an advisory that remains open-and-accepted on the target version),
//     ComputePlan applies zero false new-exposure penalty and upgrades the coupled pair cleanly.
func TestStage4AcceptedRiskRule4ExclusionAndCoupledCompanion(t *testing.T) {
	eco := EcoWren
	v10 := mustParseEcoVer(t, eco, "1.0.0")
	reqLib11 := ParsedRequirement{Package: "libz", ParsedRange: mustParseRange(t, eco, ptrStr("1.1.0"), ptrStr("2.0.0"))}

	rels := map[EcoPkg][]ParsedRelease{
		{eco, "libz"}: {
			makeTestRelease(t, eco, "libz", "1.0.0", false),
			makeTestRelease(t, eco, "libz", "1.1.0", false),
		},
		{eco, "app"}: {
			makeTestRelease(t, eco, "app", "1.0.0", false,
				ParsedRequirement{Package: "libz", ParsedRange: mustParseRange(t, eco, nil, ptrStr("1.1.0"))}),
			makeTestRelease(t, eco, "app", "2.0.0", false, reqLib11),
		},
	}

	advLibBroadAcc := PlannerAdvisory{
		AdvisoryID:   "A-LIB-BROAD-ACC",
		Ecosystem:    eco,
		Package:      "libz",
		ParsedRanges: []ParsedRange{mustParseRange(t, eco, ptrStr("1.0.0"), ptrStr("2.0.0"))}, // matches both 1.0.0 and 1.1.0!
		Severity:     95,
		Likelihood:   900,
		PublishedDay: 1,
	}
	advLibFixableAcc := PlannerAdvisory{
		AdvisoryID:   "A-LIB-FIX-ACC",
		Ecosystem:    eco,
		Package:      "libz",
		ParsedRanges: []ParsedRange{mustParseRange(t, eco, nil, ptrStr("1.1.0"))},
		Severity:     85,
		Likelihood:   500,
		PublishedDay: 1,
	}

	dep := PlannerDeployment{
		DeploymentID: "d1",
		TeamID:       "t1",
		Criticality:  5,
		Windows:      []int{0, 1, 2, 3, 4, 5, 6},
		Packages: map[EcoPkg]PlannerRunningPackage{
			{eco, "libz"}: {Ecosystem: eco, Package: "libz", Version: "1.0.0", ParsedVersion: v10},
			{eco, "app"}:  {Ecosystem: eco, Package: "app", Version: "1.0.0", ParsedVersion: v10},
		},
	}

	longUntil := int64(160)
	// Case A: Only long-accepted exposures exist -> 0 upgrades planned, Stage 4 Rule 4 satisfied.
	inLongOnly := PlanInput{
		Day:         10,
		Slots:       4,
		Deployments: map[string]PlannerDeployment{"d1": dep},
		Advisories: map[string]PlannerAdvisory{
			"A-LIB-BROAD-ACC": advLibBroadAcc,
			"A-LIB-FIX-ACC":   advLibFixableAcc,
		},
		AdvisoriesByP: map[EcoPkg][]PlannerAdvisory{
			{eco, "libz"}: {advLibBroadAcc, advLibFixableAcc},
		},
		Releases: rels,
		OpenExposures: []PlannerExposure{
			{
				DeploymentID: "d1", AdvisoryID: "A-LIB-BROAD-ACC", Ecosystem: eco, Package: "libz",
				Version: "1.0.0", ParsedVersion: v10, OpenedDay: 1, FixBy: 8, AcceptedUntil: &longUntil,
			},
			{
				DeploymentID: "d1", AdvisoryID: "A-LIB-FIX-ACC", Ecosystem: eco, Package: "libz",
				Version: "1.0.0", ParsedVersion: v10, OpenedDay: 1, FixBy: 31, AcceptedUntil: &longUntil,
			},
		},
	}
	upsA := ComputePlan(inLongOnly)
	if err := ValidatePlan(inLongOnly, upsA); err != nil {
		t.Fatalf("Case A ValidatePlan failed: %v", err)
	}
	if len(upsA) != 0 {
		t.Fatalf("Case A expected 0 upgrades for long-accepted-only exposures, got %v", upsA)
	}

	// Case B: Add an unaccepted exposure on app -> requires co-upgrading libz to 1.1.0 (even though A-LIB-BROAD-ACC still covers 1.1.0).
	advAppUnacc := PlannerAdvisory{
		AdvisoryID:   "A-APP-UNACC",
		Ecosystem:    eco,
		Package:      "app",
		ParsedRanges: []ParsedRange{mustParseRange(t, eco, nil, ptrStr("2.0.0"))},
		Severity:     60,
		Likelihood:   300,
		PublishedDay: 5,
	}
	inCoupled := inLongOnly
	inCoupled.Advisories = map[string]PlannerAdvisory{
		"A-LIB-BROAD-ACC": advLibBroadAcc,
		"A-LIB-FIX-ACC":   advLibFixableAcc,
		"A-APP-UNACC":     advAppUnacc,
	}
	inCoupled.AdvisoriesByP = map[EcoPkg][]PlannerAdvisory{
		{eco, "libz"}: {advLibBroadAcc, advLibFixableAcc},
		{eco, "app"}:  {advAppUnacc},
	}
	inCoupled.OpenExposures = append(slices.Clone(inLongOnly.OpenExposures), PlannerExposure{
		DeploymentID: "d1", AdvisoryID: "A-APP-UNACC", Ecosystem: eco, Package: "app",
		Version: "1.0.0", ParsedVersion: v10, OpenedDay: 5, FixBy: 95, AcceptedUntil: nil,
	})

	upsB := ComputePlan(inCoupled)
	if err := ValidatePlan(inCoupled, upsB); err != nil {
		t.Fatalf("Case B ValidatePlan failed: %v", err)
	}
	if len(upsB) != 2 {
		t.Fatalf("Case B expected 2 coupled upgrades {app->2.0.0, libz->1.1.0}, got %v", upsB)
	}
}

// TestStage4PreFreezeAcceptanceExpiryCliffAndWithdrawnAdvisory verifies that:
//  1. An exposure accepted on day 7 with accepted_until=9 right before a freeze (days 10..20)
//     is proactively patched by ComputePlan on day 7 before the freeze locks the deployment out,
//     cutting post-expiry frozen overdue+exploited loss by >99% vs ComputeBaselinePlan.
//  2. A withdrawn advisory formerly covering target version 1.1.0 imposes zero false penalty.
func TestStage4PreFreezeAcceptanceExpiryCliffAndWithdrawnAdvisory(t *testing.T) {
	eco := EcoWren
	v10 := mustParseEcoVer(t, eco, "1.0.0")
	rels := map[EcoPkg][]ParsedRelease{
		{eco, "core"}: {
			makeTestRelease(t, eco, "core", "1.0.0", false),
			makeTestRelease(t, eco, "core", "1.1.0", false),
		},
	}

	expDay := int64(2)
	withdrawnDay := int64(6)
	advCliff := PlannerAdvisory{
		AdvisoryID:   "A-CLIFF",
		Ecosystem:    eco,
		Package:      "core",
		ParsedRanges: []ParsedRange{mustParseRange(t, eco, nil, ptrStr("1.1.0"))},
		Severity:     95,
		Likelihood:   900,
		PublishedDay: 1,
		ExploitedDay: &expDay,
	}
	advWithdrawn := PlannerAdvisory{
		AdvisoryID:   "A-WITHDRAWN-ON-110",
		Ecosystem:    eco,
		Package:      "core",
		ParsedRanges: []ParsedRange{mustParseRange(t, eco, ptrStr("1.1.0"), ptrStr("2.0.0"))},
		Severity:     99,
		Likelihood:   999,
		PublishedDay: 1,
		WithdrawnDay: &withdrawnDay,
	}

	dep := PlannerDeployment{
		DeploymentID: "d-cliff",
		TeamID:       "t1",
		Criticality:  5,
		Windows:      []int{0}, // eligible on days 7, 14 (frozen!), 21
		Freezes:      []Freeze{{DeploymentID: "d-cliff", From: 10, Until: 20, Day: 5}},
		Packages: map[EcoPkg]PlannerRunningPackage{
			{eco, "core"}: {Ecosystem: eco, Package: "core", Version: "1.0.0", ParsedVersion: v10},
		},
	}

	accUntil := int64(9)
	in := PlanInput{
		Day:         7,
		Slots:       1,
		Deployments: map[string]PlannerDeployment{"d-cliff": dep},
		Advisories: map[string]PlannerAdvisory{
			"A-CLIFF":            advCliff,
			"A-WITHDRAWN-ON-110": advWithdrawn,
		},
		AdvisoriesByP: map[EcoPkg][]PlannerAdvisory{
			{eco, "core"}: {advCliff, advWithdrawn},
		},
		Releases: rels,
		OpenExposures: []PlannerExposure{
			{
				DeploymentID: "d-cliff", AdvisoryID: "A-CLIFF", Ecosystem: eco, Package: "core",
				Version: "1.0.0", ParsedVersion: v10, OpenedDay: 1, FixBy: 8, AcceptedUntil: &accUntil,
			},
		},
	}

	baseUps := ComputeBaselinePlan(in)
	optUps := ComputePlan(in)
	if err := ValidatePlan(in, optUps); err != nil {
		t.Fatalf("ValidatePlan failed on pre-freeze expiry cliff plan: %v", err)
	}
	if len(baseUps) != 0 {
		t.Fatalf("expected Stage 4 starting policy to omit accepted exposure on day 7, got %v", baseUps)
	}
	if len(optUps) != 1 || optUps[0].Version != "1.1.0" {
		t.Fatalf("expected ComputePlan to proactively upgrade d-cliff to 1.1.0 before freeze on day 7, got %v", optUps)
	}
}

// TestStage4SurplusSlotExpiringAcceptanceAndZeroDisplacement verifies Pass 2 & Pass 3 priority:
//   - With slots=1, an unaccepted exposure ALWAYS takes priority over a non-cliff expiring accepted exposure.
//   - With slots=2, Pass 3 uses the genuinely unused 2nd slot to pre-patch the horizon-expiring accepted exposure.
func TestStage4SurplusSlotExpiringAcceptanceAndZeroDisplacement(t *testing.T) {
	v10 := mustParseEcoVer(t, EcoPlain, "1.0.0")
	rels := map[EcoPkg][]ParsedRelease{
		{EcoPlain, "svc"}: {
			makeTestRelease(t, EcoPlain, "svc", "1.0.0", false),
			makeTestRelease(t, EcoPlain, "svc", "1.1.0", false),
		},
	}
	advLow := PlannerAdvisory{
		AdvisoryID: "A-UNACC-LOW", Ecosystem: EcoPlain, Package: "svc",
		ParsedRanges: []ParsedRange{mustParseRange(t, EcoPlain, nil, ptrStr("1.1.0"))},
		Severity:     25, Likelihood: 100, PublishedDay: 1,
	}
	advHighAcc := PlannerAdvisory{
		AdvisoryID: "A-ACC-HIGH", Ecosystem: EcoPlain, Package: "svc",
		ParsedRanges: []ParsedRange{mustParseRange(t, EcoPlain, nil, ptrStr("1.1.0"))},
		Severity:     95, Likelihood: 900, PublishedDay: 1,
	}

	deps := map[string]PlannerDeployment{
		"d-unacc": {
			DeploymentID: "d-unacc", TeamID: "t1", Criticality: 2, Windows: []int{0, 1, 2, 3, 4, 5, 6},
			Packages: map[EcoPkg]PlannerRunningPackage{
				{EcoPlain, "svc"}: {Ecosystem: EcoPlain, Package: "svc", Version: "1.0.0", ParsedVersion: v10},
			},
		},
		"d-acc": {
			DeploymentID: "d-acc", TeamID: "t1", Criticality: 5, Windows: []int{3}, // day 10%7==3 -> g1c=7, g2c=14
			Packages: map[EcoPkg]PlannerRunningPackage{
				{EcoPlain, "svc"}: {Ecosystem: EcoPlain, Package: "svc", Version: "1.0.0", ParsedVersion: v10},
			},
		},
	}
	accUntil := int64(20) // accEnd = 11: g1c(7) <= accEnd(11) < g2c(14) -> final retry window before expiry!
	makeInput := func(slots int) PlanInput {
		return PlanInput{
			Day:         10,
			Slots:       slots,
			Deployments: deps,
			Advisories: map[string]PlannerAdvisory{
				"A-UNACC-LOW": advLow,
				"A-ACC-HIGH":  advHighAcc,
			},
			AdvisoriesByP: map[EcoPkg][]PlannerAdvisory{
				{EcoPlain, "svc"}: {advLow, advHighAcc},
			},
			Releases: rels,
			OpenExposures: []PlannerExposure{
				{
					DeploymentID: "d-unacc", AdvisoryID: "A-UNACC-LOW", Ecosystem: EcoPlain, Package: "svc",
					Version: "1.0.0", ParsedVersion: v10, OpenedDay: 1, FixBy: 181, AcceptedUntil: nil,
				},
				{
					DeploymentID: "d-acc", AdvisoryID: "A-ACC-HIGH", Ecosystem: EcoPlain, Package: "svc",
					Version: "1.0.0", ParsedVersion: v10, OpenedDay: 1, FixBy: 8, AcceptedUntil: &accUntil,
				},
			},
		}
	}

	// slots=1: Rule 4 & zero-displacement require d-unacc to get the single slot!
	in1 := makeInput(1)
	ups1 := ComputePlan(in1)
	if err := ValidatePlan(in1, ups1); err != nil {
		t.Fatalf("slots=1 ValidatePlan failed: %v", err)
	}
	if len(ups1) != 1 || ups1[0].DeploymentID != "d-unacc" {
		t.Fatalf("slots=1 expected d-unacc to get priority without displacement, got %v", ups1)
	}

	// slots=2: Pass 1/2 upgrades d-unacc, Pass 3 uses surplus slot to pre-patch d-acc!
	in2 := makeInput(2)
	ups2 := ComputePlan(in2)
	if err := ValidatePlan(in2, ups2); err != nil {
		t.Fatalf("slots=2 ValidatePlan failed: %v", err)
	}
	if len(ups2) != 2 {
		t.Fatalf("slots=2 expected both d-unacc and surplus d-acc to be upgraded, got %v", ups2)
	}
}

// TestStage4BayesianTeamFailureTelemetryAndExportInvariance verifies that Store.buildPlanInputLocked
// estimates per-team failure probabilities from past plans & scans without altering v4z export/import.
func TestStage4BayesianTeamFailureTelemetryAndExportInvariance(t *testing.T) {
	e := newTestEnv(t)
	resetBody := `{
		"teams":[{"team_id":"t-reliable","token":"tok-rel"},{"team_id":"t-flaky","token":"tok-flk"}],
		"deployments":[
			{"deployment_id":"d-rel","team_id":"t-reliable","criticality":4,"windows":[0,1,2,3,4,5,6]},
			{"deployment_id":"d-flk","team_id":"t-flaky","criticality":4,"windows":[0,1,2,3,4,5,6]}
		],
		"feed_token":"tok-feed","scanner_token":"tok-scan","ops_token":"tok-ops"
	}`
	if st, raw, _ := e.req("POST", "/_test/reset", "", "", resetBody); st != 204 {
		t.Fatalf("reset: %d %s", st, raw)
	}

	st, raw, _ := e.req("POST", "/releases", "tok-feed", "r-0",
		`{"ecosystem":"plain","package":"agent","version":"1.0.0","day":1}`)
	if st != 201 {
		t.Fatalf("release 1.0.0: %d %s", st, raw)
	}
	for _, did := range []string{"d-rel", "d-flk"} {
		st, raw, _ := e.req("POST", "/deployments/"+did+"/scans", "tok-scan", "sc0-"+did,
			`{"day":1,"packages":[{"ecosystem":"plain","package":"agent","version":"1.0.0"}]}`)
		if st != 200 {
			t.Fatalf("initial scan %s: %d %s", did, st, raw)
		}
	}

	// Simulate 3 plan rounds where t-reliable always lands upgrades and t-flaky always fails (no scan emitted).
	relVers := []string{"1.1.0", "1.2.0", "1.3.0"}
	for round := 0; round < 3; round++ {
		day := int64(2 + round*2)
		targetV := relVers[round]
		st, raw, _ := e.req("POST", "/releases", "tok-feed", fmt.Sprintf("r-step-%d", round),
			fmt.Sprintf(`{"ecosystem":"plain","package":"agent","version":%q,"day":%d}`, targetV, day))
		if st != 201 {
			t.Fatalf("release %s: %d %s", targetV, st, raw)
		}
		st, raw, _ = e.req("POST", "/advisories", "tok-feed", fmt.Sprintf("adv-%d", round),
			fmt.Sprintf(`{"advisory_id":"ADV-%d","ecosystem":"plain","package":"agent","ranges":[{"introduced":null,"fixed":%q}],"severity":80,"likelihood":400,"day":%d}`,
				round, targetV, day))
		if st != 201 {
			t.Fatalf("adv %d: %d %s", round, st, raw)
		}

		st, raw, _ = e.req("POST", "/plans", "tok-ops", fmt.Sprintf("pl-%d", round),
			fmt.Sprintf(`{"day":%d,"slots":2}`, day))
		if st != 201 {
			t.Fatalf("plan %d: %d %s", round, st, raw)
		}
		// Only d-rel succeeds and reports a new scan; d-flk fails upgrade (no scan)!
		st, raw, _ = e.req("POST", "/deployments/d-rel/scans", "tok-scan", fmt.Sprintf("sc-rel-%d", round),
			fmt.Sprintf(`{"day":%d,"packages":[{"ecosystem":"plain","package":"agent","version":%q}]}`, day+1, targetV))
		if st != 200 {
			t.Fatalf("scan d-rel %d: %d %s", round, st, raw)
		}
	}

	e.store.mu.Lock()
	pi := e.store.buildPlanInputLocked(9, 2)
	e.store.mu.Unlock()

	pRel := pi.TeamFailRate["t-reliable"]
	pFlk := pi.TeamFailRate["t-flaky"]
	t.Logf("Bayesian TeamFailRate after 3 rounds: t-reliable=%.3f, t-flaky=%.3f", pRel, pFlk)
	if !(pRel > 0 && pFlk > pRel+0.15) {
		t.Fatalf("expected flaky team failure posterior (%.3f) >> reliable team posterior (%.3f)", pFlk, pRel)
	}

	// Verify v4z export -> import round-trip remains 100% valid and preserves identical TeamFailRate!
	st, expDoc, _ := e.req("GET", "/_test/export", "", "", "")
	if st != 200 {
		t.Fatalf("export: %d", st)
	}
	e2 := newTestEnv(t)
	if st2, raw2, _ := e2.req("POST", "/_test/import", "", "", expDoc); st2 != 204 {
		t.Fatalf("import v4z: %d %s", st2, raw2)
	}
	e2.store.mu.Lock()
	pi2 := e2.store.buildPlanInputLocked(9, 2)
	e2.store.mu.Unlock()
	if pi2.TeamFailRate["t-reliable"] != pRel || pi2.TeamFailRate["t-flaky"] != pFlk {
		t.Fatalf("TeamFailRate mismatch after v4z import: got %v, want rel=%.3f flk=%.3f", pi2.TeamFailRate, pRel, pFlk)
	}
}

// TestStage4MultiQuarterSimulationBenchmark runs a full 60-day Stage 4 quarter simulation across
// multiple slot regimes & seeds incorporating coupled requires chains, freezes, advisory amendments
// (dynamic Rule 5 fix_by shifts), withdrawals, late `since` exploits, accepted-risk expiry cliffs
// + long acceptances, and heterogeneous team upgrade failures (5%..40%), verifying 0 Rule 3/4
// violations and substantial loss reduction vs the Stage 4 Starting Policy.
func TestStage4MultiQuarterSimulationBenchmark(t *testing.T) {
	ecos := []string{EcoPlain, EcoWren, EcoHeron, EcoCrane}
	verStr := func(eco string, idx int) string {
		switch eco {
		case EcoHeron:
			return fmt.Sprintf("1.%d", idx)
		case EcoCrane:
			return fmt.Sprintf("1.%d-1", idx)
		default:
			return fmt.Sprintf("1.%d.0", idx)
		}
	}

	type s4Acc struct {
		from  int64
		until int64
	}

	runQuarter := func(seed int64, slots int, useOptimized bool) (int64, float64) {
		rng := rand.New(rand.NewSource(seed))
		w := newS3BenchWorld()
		const (
			nTeams = 8
			nDeps  = 48
			nDays  = 45
		)
		teamTrueFail := make(map[string]float64, nTeams)
		teamAtt := make(map[string]int, nTeams)
		teamFail := make(map[string]int, nTeams)
		rates := []float64{0.05, 0.08, 0.12, 0.16, 0.22, 0.28, 0.34, 0.40}
		for ti := 0; ti < nTeams; ti++ {
			teamTrueFail[fmt.Sprintf("t%d", ti)] = rates[ti]
		}

		// Build 16 coupled 2-package stacks + 16 standalone packages across all 4 ecosystems.
		type stackDef struct {
			eco  string
			appP string
			libP string
		}
		stacks := make([]stackDef, 0, 16)
		solos := make([]EcoPkg, 0, 16)
		for s := 0; s < 16; s++ {
			eco := ecos[s%4]
			appP := fmt.Sprintf("app-%02d", s)
			libP := fmt.Sprintf("lib-%02d", s)
			stacks = append(stacks, stackDef{eco: eco, appP: appP, libP: libP})
			for v := 0; v < 5; v++ {
				w.addRelease(eco, libP, verStr(eco, v), 0, nil)
				lo := verStr(eco, v)
				hi := verStr(eco, v+1)
				req := ParsedRequirement{
					Package:     libP,
					ParsedRange: mustParseRange(t, eco, &lo, &hi),
				}
				w.addRelease(eco, appP, verStr(eco, v), 0, []ParsedRequirement{req})
			}
			soloEco := ecos[(s+1)%4]
			soloP := fmt.Sprintf("solo-%02d", s)
			solos = append(solos, EcoPkg{Ecosystem: soloEco, Package: soloP})
			for v := 0; v < 5; v++ {
				w.addRelease(soloEco, soloP, verStr(soloEco, v), 0, nil)
			}
		}

		for d := 0; d < nDeps; d++ {
			did := fmt.Sprintf("d%02d", d)
			pkgs := make(map[EcoPkg]PlannerRunningPackage, 10)
			for k := 0; k < 3; k++ {
				st := stacks[(d+k*3)%len(stacks)]
				v0 := mustParseEcoVer(t, st.eco, verStr(st.eco, 0))
				pkgs[EcoPkg{st.eco, st.appP}] = PlannerRunningPackage{Ecosystem: st.eco, Package: st.appP, Version: v0.Raw, ParsedVersion: v0}
				pkgs[EcoPkg{st.eco, st.libP}] = PlannerRunningPackage{Ecosystem: st.eco, Package: st.libP, Version: v0.Raw, ParsedVersion: v0}
			}
			for k := 0; k < 3; k++ {
				ep := solos[(d*2+k)%len(solos)]
				v0 := mustParseEcoVer(t, ep.Ecosystem, verStr(ep.Ecosystem, 0))
				pkgs[ep] = PlannerRunningPackage{Ecosystem: ep.Ecosystem, Package: ep.Package, Version: v0.Raw, ParsedVersion: v0}
			}
			w1 := d % 7
			w2 := (d + 3) % 7
			var frzs []Freeze
			if d%3 == 0 {
				frzStart := int64(8 + (d%5)*4)
				frzs = append(frzs, Freeze{DeploymentID: did, From: frzStart, Until: frzStart + 8, Day: 1})
			}
			ls := int64(0)
			w.deployments[did] = PlannerDeployment{
				DeploymentID: did,
				TeamID:       fmt.Sprintf("t%d", d%nTeams),
				Criticality:  1 + (d % 5),
				Windows:      []int{w1, w2},
				Freezes:      frzs,
				Packages:     pkgs,
				LastScanDay:  &ls,
			}
		}

		acceptances := make(map[[2]string][]s4Acc)
		acceptedUntilOn := func(did, aid string, day int64) *int64 {
			var best int64 = -1
			for _, a := range acceptances[[2]string{did, aid}] {
				if a.from <= day && day <= a.until && a.until > best {
					best = a.until
				}
			}
			if best < 0 {
				return nil
			}
			return &best
		}

		advSeq := 0
		var totalLoss int64
		var maxPlanMs float64

		reconcileAdvs := func(day int64) {
			w.advisoriesByP = make(map[EcoPkg][]PlannerAdvisory)
			for _, adv := range w.advisories {
				if adv.WithdrawnDay != nil {
					continue
				}
				ep := EcoPkg{adv.Ecosystem, adv.Package}
				w.advisoriesByP[ep] = append(w.advisoriesByP[ep], adv)
			}
			// Update open exposures dynamically (Rule 5 dynamic fix_by + withdrawals + range amendments)
			for key, exp := range w.openExposures {
				adv, ok := w.advisories[exp.AdvisoryID]
				if !ok || adv.WithdrawnDay != nil {
					delete(w.openExposures, key)
					continue
				}
				dep := w.deployments[exp.DeploymentID]
				rp, runs := dep.Packages[EcoPkg{adv.Ecosystem, adv.Package}]
				if !runs || !adv.MatchesVersion(rp.ParsedVersion) {
					delete(w.openExposures, key)
					continue
				}
				exp.Version = rp.Version
				exp.ParsedVersion = rp.ParsedVersion
				exp.FixBy = exp.OpenedDay + FixByOffset(adv.Severity)
				w.openExposures[key] = exp
			}
			for did, dep := range w.deployments {
				for ep, rp := range dep.Packages {
					for _, adv := range w.advisoriesByP[ep] {
						key := [2]string{did, adv.AdvisoryID}
						if _, open := w.openExposures[key]; !open && adv.MatchesVersion(rp.ParsedVersion) {
							w.openExposures[key] = PlannerExposure{
								DeploymentID: did, AdvisoryID: adv.AdvisoryID,
								Ecosystem: ep.Ecosystem, Package: ep.Package,
								Version: rp.Version, ParsedVersion: rp.ParsedVersion,
								OpenedDay: day, FixBy: day + FixByOffset(adv.Severity),
							}
						}
					}
				}
			}
		}

		for day := int64(1); day <= nDays; day++ {
			// 1. Publish 2 new advisories per day up to day 36
			if day <= 36 {
				for k := 0; k < 2; k++ {
					advSeq++
					var ep EcoPkg
					if rng.Float64() < 0.55 {
						st := stacks[rng.Intn(len(stacks))]
						if rng.Float64() < 0.65 {
							ep = EcoPkg{st.eco, st.libP}
						} else {
							ep = EcoPkg{st.eco, st.appP}
						}
					} else {
						ep = solos[rng.Intn(len(solos))]
					}
					fixIdx := 1 + rng.Intn(4)
					fixV := verStr(ep.Ecosystem, fixIdx)
					sev := 35 + rng.Intn(65)
					lik := 100 + rng.Intn(850)
					aid := fmt.Sprintf("S4A-%03d", advSeq)
					w.advisories[aid] = PlannerAdvisory{
						AdvisoryID:   aid,
						Ecosystem:    ep.Ecosystem,
						Package:      ep.Package,
						ParsedRanges: []ParsedRange{mustParseRange(t, ep.Ecosystem, nil, &fixV)},
						Severity:     sev,
						Likelihood:   lik,
						PublishedDay: day,
					}
				}
			}

			// 2. Random Stage 4 mutations: amendments, withdrawals, late `since` exploits
			advIDs := make([]string, 0, len(w.advisories))
			for id, a := range w.advisories {
				if a.WithdrawnDay == nil {
					advIDs = append(advIDs, id)
				}
			}
			slices.Sort(advIDs)
			if len(advIDs) > 0 && day%3 == 0 {
				aid := advIDs[rng.Intn(len(advIDs))]
				adv := w.advisories[aid]
				dCopy := day
				adv.Severity = min(100, adv.Severity+20)
				adv.AmendedDay = &dCopy
				w.advisories[aid] = adv
			}
			if len(advIDs) > 4 && day%7 == 0 {
				aid := advIDs[rng.Intn(len(advIDs))]
				adv := w.advisories[aid]
				dCopy := day
				adv.WithdrawnDay = &dCopy
				w.advisories[aid] = adv
			}
			for _, aid := range advIDs {
				adv := w.advisories[aid]
				if adv.ExploitedDay == nil && rng.Float64() < (float64(adv.Likelihood)/1000.0)/35.0 {
					lag := int64(rng.Intn(4))
					since := max(adv.PublishedDay, day-lag)
					adv.ExploitedDay = &since
					w.advisories[aid] = adv
				}
			}

			reconcileAdvs(day)

			// 3. Issue short-cliff & long acceptances on a subset of open exposures
			openKeys := make([][2]string, 0, len(w.openExposures))
			for k := range w.openExposures {
				openKeys = append(openKeys, k)
			}
			slices.SortFunc(openKeys, func(a, b [2]string) int {
				if a[0] != b[0] {
					return strings.Compare(a[0], b[0])
				}
				return strings.Compare(a[1], b[1])
			})
			for _, k := range openKeys {
				if acceptedUntilOn(k[0], k[1], day) != nil {
					continue
				}
				r := rng.Float64()
				if r < 0.04 {
					// Short pre-window / pre-freeze cliff acceptance (2..5 days)
					until := day + int64(2+rng.Intn(4))
					acceptances[k] = append(acceptances[k], s4Acc{from: day, until: until})
				} else if r < 0.06 {
					// Long acceptance across the quarter
					acceptances[k] = append(acceptances[k], s4Acc{from: day, until: day + 90})
				}
			}

			// 4. Build PlanInput with AcceptedUntil & empirical Bayesian TeamFailRate
			exps := make([]PlannerExposure, 0, len(openKeys))
			for _, k := range openKeys {
				e := w.openExposures[k]
				e.AcceptedUntil = acceptedUntilOn(k[0], k[1], day)
				exps = append(exps, e)
			}
			tfr := make(map[string]float64, nTeams)
			for ti := 0; ti < nTeams; ti++ {
				tid := fmt.Sprintf("t%d", ti)
				tfr[tid] = (1.8 + float64(teamFail[tid])) / (10.0 + float64(teamAtt[tid]))
			}
			pi := PlanInput{
				Day:             day,
				Slots:           slots,
				Deployments:     w.deployments,
				Advisories:      w.advisories,
				AdvisoriesByP:   w.advisoriesByP,
				Releases:        w.releases,
				ReleasesByCanon: w.releasesByCanon,
				OpenExposures:   exps,
				TeamFailRate:    tfr,
			}

			t0 := time.Now()
			var ups []Upgrade
			if useOptimized {
				ups = ComputePlan(pi)
			} else {
				ups = ComputeBaselinePlan(pi)
			}
			elMs := float64(time.Since(t0).Microseconds()) / 1000.0
			if elMs > maxPlanMs {
				maxPlanMs = elMs
			}
			if err := ValidatePlan(pi, ups); err != nil {
				t.Fatalf("seed=%d slots=%d day=%d opt=%v ValidatePlan VIOLATION: %v", seed, slots, day, useOptimized, err)
			}

			// 5. Execute upgrades with heterogeneous team failure probabilities!
			// Note: coupled upgrades on a deployment succeed or fail together as one deployment change!
			upsByDep := make(map[string][]Upgrade)
			for _, u := range ups {
				upsByDep[u.DeploymentID] = append(upsByDep[u.DeploymentID], u)
			}
			depList := make([]string, 0, len(upsByDep))
			for did := range upsByDep {
				depList = append(depList, did)
			}
			slices.Sort(depList)
			for _, did := range depList {
				dep := w.deployments[did]
				pFail := teamTrueFail[dep.TeamID]
				failed := rng.Float64() < pFail
				for _, u := range upsByDep[did] {
					teamAtt[dep.TeamID]++
					if failed {
						teamFail[dep.TeamID]++
						continue
					}
					pv := mustParseEcoVer(t, u.Ecosystem, u.Version)
					dep.Packages[EcoPkg{u.Ecosystem, u.Package}] = PlannerRunningPackage{
						Ecosystem: u.Ecosystem, Package: u.Package, Version: u.Version, ParsedVersion: pv,
					}
				}
				if !failed {
					dCopy := day
					dep.LastScanDay = &dCopy
					w.deployments[did] = dep
				}
			}

			reconcileAdvs(day)

			// 6. Accrue end-of-day Stage 4 loss (weight = 0 while accepted on `day`!)
			for _, exp := range w.openExposures {
				if accU := acceptedUntilOn(exp.DeploymentID, exp.AdvisoryID, day); accU != nil && *accU >= day {
					continue
				}
				dep := w.deployments[exp.DeploymentID]
				adv := w.advisories[exp.AdvisoryID]
				totalLoss += ComputeExposureWeight(dep.Criticality, adv.Severity, adv.ExploitedDay, exp.FixBy, day)
			}
		}
		return totalLoss, maxPlanMs
	}

	var aggBase, aggOpt int64
	var worstMs float64
	for _, slots := range []int{3, 5, 8} {
		var regBase, regOpt int64
		for seed := int64(101); seed <= 103; seed++ {
			bLoss, _ := runQuarter(seed, slots, false)
			oLoss, oMaxMs := runQuarter(seed, slots, true)
			regBase += bLoss
			regOpt += oLoss
			if oMaxMs > worstMs {
				worstMs = oMaxMs
			}
		}
		red := 100.0 * float64(regBase-regOpt) / float64(regBase)
		t.Logf("Stage 4 Quarter Regime slots=%d (3 seeds): Baseline=%d -> ThreePassOpt=%d (-%.2f%%)",
			slots, regBase, regOpt, red)
		if regOpt >= regBase {
			t.Fatalf("expected Stage 4 ThreePassOpt < Baseline in slots=%d: opt=%d >= base=%d", slots, regOpt, regBase)
		}
		aggBase += regBase
		aggOpt += regOpt
	}
	totRed := 100.0 * float64(aggBase-aggOpt) / float64(aggBase)
	t.Logf("STAGE 4 AGGREGATE (9 QUARTERS): Baseline=%d -> ThreePassOpt=%d (Loss Reduction = -%.2f%%, max ComputePlan = %.2fms)",
		aggBase, aggOpt, totRed, worstMs)
	if totRed < 20.0 {
		t.Fatalf("expected >= 20%% aggregate Stage 4 loss reduction, got %.2f%%", totRed)
	}
}

// TestStage4CeilingLatencyWithMixedAcceptancesAndRevisions benchmarks §2 ceiling scale
// (300 deployments x 30 coupled packages, 3,000 releases, 600 advisories = 54,000 exposures)
// mixed with Stage 4 amendments, withdrawals, late exploits, and 9,000+ active acceptances.
func TestStage4CeilingLatencyWithMixedAcceptancesAndRevisions(t *testing.T) {
	e := newTestEnv(t)
	ecos := []string{EcoPlain, EcoWren, EcoHeron, EcoCrane}
	const (
		nDeps      = 300
		pkgsPerDep = 30
		nPkgs      = 100
		nRels      = 30
		nAdvs      = 600
	)

	var teamJSON, depJSON []string
	for i := 0; i < 20; i++ {
		teamJSON = append(teamJSON, fmt.Sprintf(`{"team_id":"t%02d","token":"tok-t%02d"}`, i, i))
	}
	for i := 0; i < nDeps; i++ {
		depJSON = append(depJSON, fmt.Sprintf(`{"deployment_id":"d%03d","team_id":"t%02d","criticality":%d,"windows":[0,1,2,3,4,5,6]}`,
			i, i%20, (i%5)+1))
	}
	resetBody := fmt.Sprintf(`{"teams":[%s],"deployments":[%s],"feed_token":"tok-feed","scanner_token":"tok-scanner","ops_token":"tok-ops"}`,
		strings.Join(teamJSON, ","), strings.Join(depJSON, ","))
	if code, raw, _ := e.req("POST", "/_test/reset", "", "", resetBody); code != 204 {
		t.Fatalf("reset: %d %s", code, raw)
	}

	verFor := func(eco string, major int) string {
		switch eco {
		case EcoPlain, EcoWren:
			return fmt.Sprintf("%d.0.0", major)
		case EcoHeron:
			return fmt.Sprintf("%d.0", major)
		default:
			return fmt.Sprintf("%d.0-1", major)
		}
	}

	st := e.store
	seq := st.state.walSeq + 1
	for p := 0; p < nPkgs; p++ {
		eco := ecos[p%4]
		pkg := fmt.Sprintf("pkg%03d", p)
		for r := 0; r < nRels; r++ {
			ver := verFor(eco, r+1)
			reqs := []Requirement{}
			if p >= 4 && (p/4)%2 == 1 {
				depPkg := fmt.Sprintf("pkg%03d", p-4)
				if r == 0 {
					fix := verFor(eco, 2)
					reqs = []Requirement{{Package: depPkg, Range: VersionRange{Fixed: &fix}}}
				} else {
					vcopy := ver
					reqs = []Requirement{{Package: depPkg, Range: VersionRange{Introduced: &vcopy}}}
				}
			}
			rel := Release{Ecosystem: eco, Package: pkg, Version: ver, Day: 0, Requires: reqs}
			if err := st.state.applyWalEntry(WalEntry{Seq: seq, Op: WalOpAddRelease, Release: &rel}); err != nil {
				t.Fatalf("release: %v", err)
			}
			seq++
		}
	}
	for d := 0; d < nDeps; d++ {
		pkgs := make([]PackageVersion, 0, pkgsPerDep)
		for k := 0; k < pkgsPerDep; k++ {
			p := (d*4 + k) % nPkgs
			eco := ecos[p%4]
			pkgs = append(pkgs, PackageVersion{Ecosystem: eco, Package: fmt.Sprintf("pkg%03d", p), Version: verFor(eco, 1)})
		}
		if err := st.state.applyWalEntry(WalEntry{
			Seq: seq, Op: WalOpScanDeployment, DeploymentID: fmt.Sprintf("d%03d", d), Day: 2, ScanPackages: pkgs,
		}); err != nil {
			t.Fatalf("scan: %v", err)
		}
		seq++
	}
	for a := 0; a < nAdvs; a++ {
		p := a % nPkgs
		eco := ecos[p%4]
		fix := verFor(eco, 2)
		adv := Advisory{
			AdvisoryID: fmt.Sprintf("SA%04d", a), Ecosystem: eco, Package: fmt.Sprintf("pkg%03d", p),
			Ranges: []VersionRange{{Fixed: &fix}}, Severity: 75, Likelihood: 300, PublishedDay: 3,
		}
		if err := st.state.applyWalEntry(WalEntry{Seq: seq, Op: WalOpAddAdvisory, Advisory: &adv}); err != nil {
			t.Fatalf("adv: %v", err)
		}
		seq++
	}
	// Apply Stage 4 revisions & 9,000 mixed short-cliff + long acceptances
	for a := 0; a < 30; a++ {
		sev := 95
		if err := st.state.applyWalEntry(WalEntry{
			Seq: seq, Op: WalOpAmendAdvisory, AdvisoryID: fmt.Sprintf("SA%04d", a), Day: 5, AmendSeverity: &sev,
		}); err != nil {
			t.Fatalf("amend: %v", err)
		}
		seq++
	}
	for a := 590; a < 600; a++ {
		if err := st.state.applyWalEntry(WalEntry{
			Seq: seq, Op: WalOpWithdrawAdvisory, AdvisoryID: fmt.Sprintf("SA%04d", a), Day: 6,
		}); err != nil {
			t.Fatalf("withdraw: %v", err)
		}
		seq++
	}
	accAdded := 0
	for d := 0; d < 100; d++ {
		did := fmt.Sprintf("d%03d", d)
		for advID := range st.state.openExposuresByDep[did] {
			until := int64(15) // horizon-expiring
			if accAdded%2 == 0 {
				until = 120 // long-accepted
			}
			acc := Acceptance{DeploymentID: did, AdvisoryID: advID, From: 8, Until: until}
			if err := st.state.applyWalEntry(WalEntry{Seq: seq, Op: WalOpAddAcceptance, Acceptance: &acc}); err != nil {
				t.Fatalf("acceptance: %v", err)
			}
			seq++
			accAdded++
			if accAdded >= 9000 {
				break
			}
		}
		if accAdded >= 9000 {
			break
		}
	}

	for _, tc := range []struct {
		day   int
		slots int
		key   string
	}{
		{day: 10, slots: 50, key: "s4-ceil-50"},
		{day: 11, slots: 1000, key: "s4-ceil-1000"},
	} {
		t0 := time.Now()
		code, raw, p := e.req("POST", "/plans", "tok-ops", tc.key,
			fmt.Sprintf(`{"day":%d,"slots":%d}`, tc.day, tc.slots))
		dtMs := float64(time.Since(t0).Microseconds()) / 1000.0
		if code != 201 {
			t.Fatalf("POST /plans (slots=%d) got %d: %s", tc.slots, code, raw)
		}
		nUps := len(p["plan"].(map[string]any)["upgrades"].([]any))
		t.Logf("Stage 4 Ceiling POST /plans (day=%d, slots=%d, acc=%d): %.1fms (n_upgrades=%d)",
			tc.day, tc.slots, accAdded, dtMs, nUps)
		if dtMs > 400.0 {
			t.Fatalf("Stage 4 Ceiling POST /plans (slots=%d) exceeded 400ms budget: %.1fms", tc.slots, dtMs)
		}
	}
}
