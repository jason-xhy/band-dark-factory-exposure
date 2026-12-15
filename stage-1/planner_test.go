package main

import (
	"fmt"
	"math/rand"
	"reflect"
	"sort"
	"testing"
	"time"
)

func mustVer(s string) Version {
	v, err := ParseVersion(s)
	if err != nil {
		panic(err)
	}
	return v
}

func makeRange(intro, fixed string) ParsedRange {
	var vr VersionRange
	if intro != "" {
		s := intro
		vr.Introduced = &s
	}
	if fixed != "" {
		s := fixed
		vr.Fixed = &s
	}
	pr, err := ParseAndValidateRange(vr)
	if err != nil {
		panic(err)
	}
	return pr
}

func makeRels(pkg string, vers ...string) []ParsedRelease {
	out := make([]ParsedRelease, len(vers))
	for i, vs := range vers {
		out[i] = ParsedRelease{
			Release:       Release{Package: pkg, Version: vs, Day: 0},
			ParsedVersion: mustVer(vs),
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ParsedVersion.Compare(out[j].ParsedVersion) < 0
	})
	return out
}

func TestPlannerEdgeCasesRules3And4AndMultiWordBitmask(t *testing.T) {
	// 1. Trap avoidance under tight slots (slots=1) vs mandatory Rule 4 inclusion (slots=5)
	expZero := int64(0)
	inTrap := PlanInput{
		Day:   0,
		Slots: 1,
		Deployments: map[string]PlannerDeployment{
			"d_good": {
				DeploymentID: "d_good", TeamID: "t1", Criticality: 2, Windows: []int{0},
				Packages: map[string]PlannerRunningPackage{
					"p_good": {Package: "p_good", Version: "1.0.0", ParsedVersion: mustVer("1.0.0")},
				},
			},
			"d_trap": {
				DeploymentID: "d_trap", TeamID: "t1", Criticality: 5, Windows: []int{0},
				Packages: map[string]PlannerRunningPackage{
					"p_trap": {Package: "p_trap", Version: "1.0.0", ParsedVersion: mustVer("1.0.0")},
				},
			},
		},
		Advisories: map[string]PlannerAdvisory{
			"A_good": {
				AdvisoryID: "A_good", Package: "p_good",
				ParsedRanges: []ParsedRange{makeRange("1.0.0", "1.1.0")},
				Severity:     50, Likelihood: 100, PublishedDay: 0,
			},
			"A_trap_old": {
				AdvisoryID: "A_trap_old", Package: "p_trap",
				ParsedRanges: []ParsedRange{makeRange("1.0.0", "2.0.0")},
				Severity:     30, Likelihood: 0, PublishedDay: 0,
			},
			"A_trap_bomb": {
				AdvisoryID: "A_trap_bomb", Package: "p_trap",
				ParsedRanges: []ParsedRange{makeRange("2.0.0", "")},
				Severity:     100, Likelihood: 1000, PublishedDay: 0, ExploitedDay: &expZero,
			},
		},
		Releases: map[string][]ParsedRelease{
			"p_good": makeRels("p_good", "1.0.0", "1.1.0"),
			"p_trap": makeRels("p_trap", "1.0.0", "2.0.0"),
		},
		OpenExposures: []PlannerExposure{
			{DeploymentID: "d_good", AdvisoryID: "A_good", Package: "p_good", Version: "1.0.0", ParsedVersion: mustVer("1.0.0"), OpenedDay: 0, FixBy: 90},
			{DeploymentID: "d_trap", AdvisoryID: "A_trap_old", Package: "p_trap", Version: "1.0.0", ParsedVersion: mustVer("1.0.0"), OpenedDay: 0, FixBy: 180},
		},
	}
	inTrap.AdvisoriesByP = map[string][]PlannerAdvisory{
		"p_good": {inTrap.Advisories["A_good"]},
		"p_trap": {inTrap.Advisories["A_trap_old"], inTrap.Advisories["A_trap_bomb"]},
	}

	ups1 := ComputePlan(inTrap)
	if err := ValidatePlan(inTrap, ups1); err != nil {
		t.Fatalf("ValidatePlan(slots=1): %v", err)
	}
	if len(ups1) != 1 || ups1[0].DeploymentID != "d_good" {
		t.Fatalf("expected ComputePlan(slots=1) to avoid trap and pick d_good, got %+v", ups1)
	}

	inTrap.Slots = 5
	ups5 := ComputePlan(inTrap)
	if err := ValidatePlan(inTrap, ups5); err != nil {
		t.Fatalf("ValidatePlan(slots=5): %v", err)
	}
	if len(ups5) != 2 || ups5[0].DeploymentID != "d_good" || ups5[1].DeploymentID != "d_trap" {
		t.Fatalf("expected Rule 4 fill with d_good first and d_trap second, got %+v", ups5)
	}

	inTrap.Slots = 0
	if ups0 := ComputePlan(inTrap); len(ups0) != 0 {
		t.Fatalf("expected 0 upgrades for slots=0, got %+v", ups0)
	}

	// 2. Disjoint multi-range hole: 1.1.0 is clean between [1.0.0, 1.1.0) and [1.2.0, null)
	advHole := PlannerAdvisory{
		AdvisoryID: "A_hole", Package: "ph",
		ParsedRanges: []ParsedRange{makeRange("1.0.0", "1.1.0"), makeRange("1.2.0", "")},
		Severity:     85, Likelihood: 400, PublishedDay: 0,
	}
	inHole := PlanInput{
		Day:   0,
		Slots: 1,
		Deployments: map[string]PlannerDeployment{
			"dh": {
				DeploymentID: "dh", TeamID: "t1", Criticality: 4, Windows: []int{0},
				Packages: map[string]PlannerRunningPackage{
					"ph": {Package: "ph", Version: "1.0.0", ParsedVersion: mustVer("1.0.0")},
				},
			},
		},
		Advisories:    map[string]PlannerAdvisory{"A_hole": advHole},
		AdvisoriesByP: map[string][]PlannerAdvisory{"ph": {advHole}},
		Releases:      map[string][]ParsedRelease{"ph": makeRels("ph", "1.0.0", "1.1.0", "1.2.0")},
		OpenExposures: []PlannerExposure{
			{DeploymentID: "dh", AdvisoryID: "A_hole", Package: "ph", Version: "1.0.0", ParsedVersion: mustVer("1.0.0"), OpenedDay: 0, FixBy: 30},
		},
	}
	upsHole := ComputePlan(inHole)
	if err := ValidatePlan(inHole, upsHole); err != nil {
		t.Fatalf("ValidatePlan(hole): %v", err)
	}
	if len(upsHole) != 1 || upsHole[0].Version != "1.1.0" {
		t.Fatalf("expected clean hole version 1.1.0, got %+v", upsHole)
	}

	// 3. >64 advisories on a SINGLE package (150 advisories exercising multi-word advMask [16]uint64)
	advs150 := make(map[string]PlannerAdvisory, 150)
	advList150 := make([]PlannerAdvisory, 0, 150)
	exps150 := make([]PlannerExposure, 0, 150)
	for i := 0; i < 150; i++ {
		aid := fmt.Sprintf("ADV-MEGA-%03d", i)
		fixVer := "1.1.0"
		if i == 145 {
			// Advisory #145 (in uint64 word 2!) requires 1.2.0!
			fixVer = "1.2.0"
		}
		pa := PlannerAdvisory{
			AdvisoryID:   aid,
			Package:      "megapkg",
			ParsedRanges: []ParsedRange{makeRange("1.0.0", fixVer)},
			Severity:     60,
			Likelihood:   200,
			PublishedDay: 0,
		}
		advs150[aid] = pa
		advList150 = append(advList150, pa)
		exps150 = append(exps150, PlannerExposure{
			DeploymentID: "dm", AdvisoryID: aid, Package: "megapkg",
			Version: "1.0.0", ParsedVersion: mustVer("1.0.0"), OpenedDay: 0, FixBy: 90,
		})
	}
	inMega := PlanInput{
		Day:   0,
		Slots: 1,
		Deployments: map[string]PlannerDeployment{
			"dm": {
				DeploymentID: "dm", TeamID: "t1", Criticality: 5, Windows: []int{0},
				Packages: map[string]PlannerRunningPackage{
					"megapkg": {Package: "megapkg", Version: "1.0.0", ParsedVersion: mustVer("1.0.0")},
				},
			},
		},
		Advisories:    advs150,
		AdvisoriesByP: map[string][]PlannerAdvisory{"megapkg": advList150},
		Releases:      map[string][]ParsedRelease{"megapkg": makeRels("megapkg", "1.0.0", "1.1.0", "1.2.0")},
		OpenExposures: exps150,
	}
	upsMega := ComputePlan(inMega)
	if err := ValidatePlan(inMega, upsMega); err != nil {
		t.Fatalf("ValidatePlan(mega 150): %v", err)
	}
	if len(upsMega) != 1 || upsMega[0].Version != "1.2.0" {
		t.Fatalf("expected 1.2.0 closing all 150 advisories including word-2 bit #145, got %+v", upsMega)
	}

	// 4. Window-gap vs Congestion shadow-price regime switch!
	// Uncongested: weekly [0] (w=400/day -> 7*400=2800) beats daily [0..6] (w=1000/day -> 1*1000=1000).
	makeRegimeInput := func(backlogCount int) PlanInput {
		deps := map[string]PlannerDeployment{
			"d_daily": {
				DeploymentID: "d_daily", TeamID: "t1", Criticality: 5, Windows: []int{0, 1, 2, 3, 4, 5, 6},
				Packages: map[string]PlannerRunningPackage{"p": {Package: "p", Version: "1.0.0", ParsedVersion: mustVer("1.0.0")}},
			},
			"d_weekly": {
				DeploymentID: "d_weekly", TeamID: "t1", Criticality: 2, Windows: []int{0},
				Packages: map[string]PlannerRunningPackage{"p": {Package: "p", Version: "1.0.0", ParsedVersion: mustVer("1.0.0")}},
			},
		}
		advP := PlannerAdvisory{
			AdvisoryID: "A_p", Package: "p",
			ParsedRanges: []ParsedRange{makeRange("1.0.0", "1.1.0")},
			Severity:     40, Likelihood: 0, PublishedDay: 0,
		}
		// d_daily weight = 5*40 = 200/day; d_weekly weight = 2*40 = 80/day (7*80 = 560 > 1*200).
		exps := []PlannerExposure{
			{DeploymentID: "d_daily", AdvisoryID: "A_p", Package: "p", Version: "1.0.0", ParsedVersion: mustVer("1.0.0"), OpenedDay: 0, FixBy: 90},
			{DeploymentID: "d_weekly", AdvisoryID: "A_p", Package: "p", Version: "1.0.0", ParsedVersion: mustVer("1.0.0"), OpenedDay: 0, FixBy: 90},
		}
		for b := 0; b < backlogCount; b++ {
			id := fmt.Sprintf("d_back_%02d", b)
			// Off-window today (windows 1..6), high weight 4*40 = 160/day saturating future days 1..7!
			deps[id] = PlannerDeployment{
				DeploymentID: id, TeamID: "t1", Criticality: 4, Windows: []int{1, 2, 3, 4, 5, 6},
				Packages: map[string]PlannerRunningPackage{"p": {Package: "p", Version: "1.0.0", ParsedVersion: mustVer("1.0.0")}},
			}
			exps = append(exps, PlannerExposure{
				DeploymentID: id, AdvisoryID: "A_p", Package: "p", Version: "1.0.0", ParsedVersion: mustVer("1.0.0"), OpenedDay: 0, FixBy: 90,
			})
		}
		return PlanInput{
			Day:           0,
			Slots:         1,
			Deployments:   deps,
			Advisories:    map[string]PlannerAdvisory{"A_p": advP},
			AdvisoriesByP: map[string][]PlannerAdvisory{"p": {advP}},
			Releases:      map[string][]ParsedRelease{"p": makeRels("p", "1.0.0", "1.1.0")},
			OpenExposures: exps,
		}
	}

	uncongested := makeRegimeInput(0)
	uUncong := ComputePlan(uncongested)
	if len(uUncong) != 1 || uUncong[0].DeploymentID != "d_weekly" {
		t.Fatalf("expected uncongested planner to pick d_weekly (7-day lockout), got %+v", uUncong)
	}

	congested := makeRegimeInput(12)
	uCong := ComputePlan(congested)
	if len(uCong) != 1 || uCong[0].DeploymentID != "d_daily" {
		t.Fatalf("expected congested MCF planner to pick d_daily over d_weekly when future slots are saturated, got %+v", uCong)
	}
}

// SimWorld provides an in-memory quarter simulator strictly implementing Stage 1 §8-§11.
type simWorld struct {
	deployments   map[string]PlannerDeployment
	releases      map[string][]ParsedRelease
	advisories    map[string]PlannerAdvisory
	advisoriesByP map[string][]PlannerAdvisory
	openExposures map[expKey]PlannerExposure
}

func newSimWorld() *simWorld {
	return &simWorld{
		deployments:   make(map[string]PlannerDeployment),
		releases:      make(map[string][]ParsedRelease),
		advisories:    make(map[string]PlannerAdvisory),
		advisoriesByP: make(map[string][]PlannerAdvisory),
		openExposures: make(map[expKey]PlannerExposure),
	}
}

func (w *simWorld) clone() *simWorld {
	c := newSimWorld()
	for id, d := range w.deployments {
		pkgs := make(map[string]PlannerRunningPackage, len(d.Packages))
		for k, v := range d.Packages {
			pkgs[k] = v
		}
		wins := make([]int, len(d.Windows))
		copy(wins, d.Windows)
		c.deployments[id] = PlannerDeployment{
			DeploymentID: d.DeploymentID,
			TeamID:       d.TeamID,
			Criticality:  d.Criticality,
			Windows:      wins,
			Packages:     pkgs,
			LastScanDay:  d.LastScanDay,
		}
	}
	for p, r := range w.releases {
		cp := make([]ParsedRelease, len(r))
		copy(cp, r)
		c.releases[p] = cp
	}
	for id, a := range w.advisories {
		c.advisories[id] = a
		c.advisoriesByP[a.Package] = append(c.advisoriesByP[a.Package], a)
	}
	for k, e := range w.openExposures {
		c.openExposures[k] = e
	}
	return c
}

func (w *simWorld) addRelease(pkg, ver string, day int64) {
	pv := mustVer(ver)
	for _, r := range w.releases[pkg] {
		if r.ParsedVersion.Compare(pv) == 0 {
			return
		}
	}
	rels := append(w.releases[pkg], ParsedRelease{
		Release:       Release{Package: pkg, Version: ver, Day: day},
		ParsedVersion: pv,
	})
	sort.Slice(rels, func(i, j int) bool {
		return rels[i].ParsedVersion.Compare(rels[j].ParsedVersion) < 0
	})
	w.releases[pkg] = rels
}

func (w *simWorld) addAdvisory(adv PlannerAdvisory) {
	w.advisories[adv.AdvisoryID] = adv
	w.advisoriesByP[adv.Package] = append(w.advisoriesByP[adv.Package], adv)
	for did, dep := range w.deployments {
		rp, ok := dep.Packages[adv.Package]
		if ok && adv.MatchesVersion(rp.ParsedVersion) {
			ek := expKey{depID: did, advID: adv.AdvisoryID}
			if _, exists := w.openExposures[ek]; !exists {
				w.openExposures[ek] = PlannerExposure{
					DeploymentID:  did,
					AdvisoryID:    adv.AdvisoryID,
					Package:       adv.Package,
					Version:       rp.Version,
					ParsedVersion: rp.ParsedVersion,
					OpenedDay:     adv.PublishedDay,
					FixBy:         adv.PublishedDay + FixByOffset(adv.Severity),
				}
			}
		}
	}
}

func (w *simWorld) flagExploited(aid string, day int64) {
	if adv, ok := w.advisories[aid]; ok && adv.ExploitedDay == nil {
		d := day
		adv.ExploitedDay = &d
		w.advisories[aid] = adv
		list := w.advisoriesByP[adv.Package]
		for i := range list {
			if list[i].AdvisoryID == aid {
				list[i].ExploitedDay = &d
			}
		}
	}
}

func (w *simWorld) applyScan(did string, pkgs map[string]string, day int64) {
	dep := w.deployments[did]
	newMap := make(map[string]PlannerRunningPackage, len(pkgs))
	for p, vs := range pkgs {
		newMap[p] = PlannerRunningPackage{Package: p, Version: vs, ParsedVersion: mustVer(vs)}
	}
	dep.Packages = newMap
	d := day
	dep.LastScanDay = &d
	w.deployments[did] = dep

	for ek, exp := range w.openExposures {
		if ek.depID != did {
			continue
		}
		adv := w.advisories[ek.advID]
		if rp, runs := newMap[adv.Package]; runs && adv.MatchesVersion(rp.ParsedVersion) {
			exp.Version = rp.Version
			exp.ParsedVersion = rp.ParsedVersion
			w.openExposures[ek] = exp
		} else {
			delete(w.openExposures, ek)
		}
	}
	for pkg, rp := range newMap {
		for _, adv := range w.advisoriesByP[pkg] {
			ek := expKey{depID: did, advID: adv.AdvisoryID}
			if _, open := w.openExposures[ek]; !open && adv.MatchesVersion(rp.ParsedVersion) {
				w.openExposures[ek] = PlannerExposure{
					DeploymentID:  did,
					AdvisoryID:    adv.AdvisoryID,
					Package:       pkg,
					Version:       rp.Version,
					ParsedVersion: rp.ParsedVersion,
					OpenedDay:     day,
					FixBy:         day + FixByOffset(adv.Severity),
				}
			}
		}
	}
}

func (w *simWorld) toPlanInput(day int64, slots int) PlanInput {
	exps := make([]PlannerExposure, 0, len(w.openExposures))
	for _, e := range w.openExposures {
		exps = append(exps, e)
	}
	return PlanInput{
		Day:           day,
		Slots:         slots,
		Deployments:   w.deployments,
		Advisories:    w.advisories,
		AdvisoriesByP: w.advisoriesByP,
		Releases:      w.releases,
		OpenExposures: exps,
	}
}

func (w *simWorld) totalRisk(day int64) int64 {
	var total int64
	for _, e := range w.openExposures {
		dep := w.deployments[e.DeploymentID]
		adv := w.advisories[e.AdvisoryID]
		total += ComputeExposureWeight(dep.Criticality, adv.Severity, adv.ExploitedDay, e.FixBy, day)
	}
	return total
}

func buildMaxCeilingWorld(seed int64) *simWorld {
	rng := rand.New(rand.NewSource(seed))
	w := newSimWorld()
	pkgs := make([]string, 100)
	pkgVers := make([][]string, 100)
	for p := 0; p < 100; p++ {
		pkg := fmt.Sprintf("pkg-%03d", p)
		pkgs[p] = pkg
		vers := make([]string, 30)
		for r := 0; r < 30; r++ {
			vs := fmt.Sprintf("1.%d.%d", r/10, r%10)
			vers[r] = vs
			w.addRelease(pkg, vs, 0)
		}
		pkgVers[p] = vers
	}
	for d := 0; d < 300; d++ {
		did := fmt.Sprintf("dep-%03d", d)
		// All 300 deployments include window 0 (day 21 % 7 == 0) plus heterogeneous extra windows
		winSet := map[int]struct{}{0: {}}
		extra := rng.Intn(4)
		for k := 0; k < extra; k++ {
			winSet[rng.Intn(7)] = struct{}{}
		}
		wins := make([]int, 0, len(winSet))
		for wk := range winSet {
			wins = append(wins, wk)
		}
		sort.Ints(wins)
		w.deployments[did] = PlannerDeployment{
			DeploymentID: did,
			TeamID:       fmt.Sprintf("team-%02d", d%20),
			Criticality:  rng.Intn(5) + 1,
			Windows:      wins,
			Packages:     make(map[string]PlannerRunningPackage),
		}
		perm := rng.Perm(100)[:30]
		scan := make(map[string]string, 30)
		for _, pIdx := range perm {
			scan[pkgs[pIdx]] = pkgVers[pIdx][rng.Intn(13)]
		}
		w.applyScan(did, scan, 0)
	}
	for a := 0; a < 600; a++ {
		pIdx := a % 100
		vers := pkgVers[pIdx]
		nRanges := rng.Intn(4) + 1
		ranges := make([]ParsedRange, 0, nRanges)
		step := 28 / nRanges
		for ri := 0; ri < nRanges; ri++ {
			lo := ri * step
			hi := lo + 1 + rng.Intn(maxInt(1, step-1))
			if hi > 29 {
				hi = 29
			}
			if lo < hi {
				ranges = append(ranges, makeRange(vers[lo], vers[hi]))
			}
		}
		var expDay *int64
		if rng.Float64() < 0.15 {
			zero := int64(0)
			expDay = &zero
		}
		w.addAdvisory(PlannerAdvisory{
			AdvisoryID:   fmt.Sprintf("ADV-%04d", a),
			Package:      pkgs[pIdx],
			ParsedRanges: ranges,
			Severity:     10 + rng.Intn(91),
			Likelihood:   rng.Intn(1001),
			PublishedDay: int64(rng.Intn(20)),
			ExploitedDay: expDay,
		})
	}
	return w
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func TestPlannerDeterminismAcrossShuffledInputs(t *testing.T) {
	w := buildMaxCeilingWorld(4242)
	baseIn := w.toPlanInput(21, 25)
	ref := ComputePlan(baseIn)
	if err := ValidatePlan(baseIn, ref); err != nil {
		t.Fatalf("ValidatePlan(ref): %v", err)
	}

	rng := rand.New(rand.NewSource(9999))
	for trial := 0; trial < 30; trial++ {
		shufExps := make([]PlannerExposure, len(baseIn.OpenExposures))
		copy(shufExps, baseIn.OpenExposures)
		rng.Shuffle(len(shufExps), func(i, j int) {
			shufExps[i], shufExps[j] = shufExps[j], shufExps[i]
		})
		shufAdvsByP := make(map[string][]PlannerAdvisory, len(baseIn.AdvisoriesByP))
		for pkg, list := range baseIn.AdvisoriesByP {
			cp := make([]PlannerAdvisory, len(list))
			copy(cp, list)
			rng.Shuffle(len(cp), func(i, j int) {
				cp[i], cp[j] = cp[j], cp[i]
			})
			shufAdvsByP[pkg] = cp
		}
		inTrial := baseIn
		inTrial.OpenExposures = shufExps
		inTrial.AdvisoriesByP = shufAdvsByP

		got := ComputePlan(inTrial)
		if !reflect.DeepEqual(got, ref) {
			t.Fatalf("non-deterministic plan on trial %d: got %v vs ref %v", trial, got, ref)
		}
	}
}

func TestPlannerMaxCeilingWorstCaseLatency(t *testing.T) {
	w := buildMaxCeilingWorld(777)
	t.Logf("Max-ceiling world: deps=%d, open_exposures=%d", len(w.deployments), len(w.openExposures))
	// Warm up Go allocator once before timed runs
	_ = ComputePlan(w.toPlanInput(21, 10))
	for _, slots := range []int{1, 10, 25, 50, 150, 500, 1000} {
		in := w.toPlanInput(21, slots)
		t0 := time.Now()
		ups := ComputePlan(in)
		elapsed := time.Since(t0)
		if err := ValidatePlan(in, ups); err != nil {
			t.Fatalf("ValidatePlan(slots=%d): %v", slots, err)
		}
		if elapsed > 200*time.Millisecond {
			t.Fatalf("ComputePlan(slots=%d) took %v, expected < 200ms (5x under 1s budget)", slots, elapsed)
		}
		t.Logf("Max-ceiling Go latency (slots=%4d, upgrades=%4d): %v", slots, len(ups), elapsed)
	}
}

func TestPlannerQuarterLossBeatsBaselineAcrossRegimes(t *testing.T) {
	type simSpec struct {
		name       string
		seed       int64
		nDeps      int
		nPkgs      int
		pkgsPerDep int
		nDays      int
		nAdvs      int
		dailySlots int
		traps      bool
	}
	specs := []simSpec{
		{"Heterogeneous-Enterprise-90d", 101, 120, 35, 14, 90, 220, 12, false},
		{"MultiAdv-Traps-90d", 303, 100, 20, 15, 90, 280, 10, true},
		{"Chronic-Congestion-90d", 606, 150, 35, 15, 90, 250, 5, false},
		{"MaxScale-180d", 808, 300, 100, 30, 180, 600, 20, true},
	}

	var totalBaseLoss, totalOptLoss int64

	for _, sp := range specs {
		rng := rand.New(rand.NewSource(sp.seed))
		base := newSimWorld()
		pkgs := make([]string, sp.nPkgs)
		pkgVers := make(map[string][]string, sp.nPkgs)
		for i := 0; i < sp.nPkgs; i++ {
			p := fmt.Sprintf("pkg-%03d", i)
			pkgs[i] = p
			vers := make([]string, 20)
			for r := 0; r < 20; r++ {
				vs := fmt.Sprintf("1.%d.%d", r/5, r%5)
				vers[r] = vs
				base.addRelease(p, vs, 0)
			}
			pkgVers[p] = vers
		}
		for i := 0; i < sp.nDeps; i++ {
			did := fmt.Sprintf("dep-%03d", i)
			var wins []int
			switch i % 4 {
			case 0:
				wins = []int{rng.Intn(7)}
			case 1:
				w0 := rng.Intn(7)
				wins = []int{w0, (w0 + 3) % 7}
				sort.Ints(wins)
			case 2:
				wins = []int{0, 2, 4}
			default:
				wins = []int{0, 1, 2, 3, 4, 5, 6}
			}
			base.deployments[did] = PlannerDeployment{
				DeploymentID: did,
				TeamID:       fmt.Sprintf("team-%02d", i%20),
				Criticality:  rng.Intn(5) + 1,
				Windows:      wins,
				Packages:     make(map[string]PlannerRunningPackage),
			}
			perm := rng.Perm(sp.nPkgs)[:sp.pkgsPerDep]
			scan := make(map[string]string, sp.pkgsPerDep)
			for _, idx := range perm {
				p := pkgs[idx]
				scan[p] = pkgVers[p][rng.Intn(8)]
			}
			base.applyScan(did, scan, 0)
		}

		type relEv struct{ pkg, ver string }
		dailyRels := make([][]relEv, sp.nDays)
		dailyAdvs := make([][]PlannerAdvisory, sp.nDays)
		dailyExps := make([][]string, sp.nDays)

		for a := 0; a < sp.nAdvs; a++ {
			pub := rng.Intn(sp.nDays - 4)
			p := pkgs[rng.Intn(sp.nPkgs)]
			vlist := pkgVers[p]
			if rng.Float64() < 0.45 && len(vlist) < 30 {
				nv := fmt.Sprintf("2.0.%d", len(vlist))
				vlist = append(vlist, nv)
				pkgVers[p] = vlist
				dailyRels[pub] = append(dailyRels[pub], relEv{p, nv})
			}
			nv := len(vlist)
			var ranges []ParsedRange
			if sp.traps && rng.Float64() < 0.35 {
				i1 := nv - 1 - rng.Intn(2)
				ranges = []ParsedRange{makeRange(vlist[i1], "")}
			} else if rng.Float64() < 0.10 {
				ranges = []ParsedRange{makeRange(vlist[rng.Intn(nv)], "")}
			} else {
				iFix := nv/2 + rng.Intn(nv-nv/2)
				iIntro := rng.Intn(iFix)
				ranges = []ParsedRange{makeRange(vlist[iIntro], vlist[iFix])}
			}
			sev := rng.Intn(101)
			lik := rng.Intn(1001)
			aid := fmt.Sprintf("A-%04d", a)
			dailyAdvs[pub] = append(dailyAdvs[pub], PlannerAdvisory{
				AdvisoryID:   aid,
				Package:      p,
				ParsedRanges: ranges,
				Severity:     sev,
				Likelihood:   lik,
				PublishedDay: int64(pub),
			})
			pDay := (float64(lik) / 1000.0) / 45.0
			for d := pub; d < sp.nDays; d++ {
				if rng.Float64() < pDay {
					dailyExps[d] = append(dailyExps[d], aid)
					break
				}
			}
		}

		runSim := func(fn func(PlanInput) []Upgrade) (int64, time.Duration) {
			w := base.clone()
			var loss int64
			var maxDur time.Duration
			for d := 0; d < sp.nDays; d++ {
				day := int64(d)
				for _, r := range dailyRels[d] {
					w.addRelease(r.pkg, r.ver, day)
				}
				for _, adv := range dailyAdvs[d] {
					w.addAdvisory(adv)
				}
				for _, aid := range dailyExps[d] {
					w.flagExploited(aid, day)
				}
				in := w.toPlanInput(day, sp.dailySlots)
				t0 := time.Now()
				ups := fn(in)
				dur := time.Since(t0)
				if dur > maxDur {
					maxDur = dur
				}
				if err := ValidatePlan(in, ups); err != nil {
					t.Fatalf("%s day %d ValidatePlan: %v", sp.name, d, err)
				}
				byDep := make(map[string][]Upgrade)
				for _, u := range ups {
					byDep[u.DeploymentID] = append(byDep[u.DeploymentID], u)
				}
				for did, dups := range byDep {
					newScan := make(map[string]string, len(w.deployments[did].Packages))
					for k, rp := range w.deployments[did].Packages {
						newScan[k] = rp.Version
					}
					for _, u := range dups {
						newScan[u.Package] = u.Version
					}
					w.applyScan(did, newScan, day)
				}
				loss += w.totalRisk(day)
			}
			return loss, maxDur
		}

		baseLoss, baseMax := runSim(ComputeBaselinePlan)
		optLoss, optMax := runSim(ComputePlan)
		totalBaseLoss += baseLoss
		totalOptLoss += optLoss
		pct := float64(optLoss-baseLoss) / float64(baseLoss) * 100.0
		t.Logf("%-28s | baseline=%13d (max %7v) | opt=%13d (max %7v) | %+.2f%%",
			sp.name, baseLoss, baseMax, optLoss, optMax, pct)
		if optLoss >= baseLoss {
			t.Fatalf("%s: expected optLoss (%d) < baseLoss (%d)", sp.name, optLoss, baseLoss)
		}
	}

	aggPct := float64(totalOptLoss-totalBaseLoss) / float64(totalBaseLoss) * 100.0
	t.Logf("AGGREGATE QUARTER LOSS: baseline=%d vs opt=%d (%+.2f%%)", totalBaseLoss, totalOptLoss, aggPct)
	if aggPct > -18.0 {
		t.Fatalf("expected >= 18%% aggregate quarter loss reduction over §14 baseline, got %.2f%%", aggPct)
	}
}
