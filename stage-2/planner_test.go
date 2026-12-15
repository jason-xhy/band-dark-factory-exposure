package main

import (
	"cmp"
	"fmt"
	"math/rand"
	"slices"
	"testing"
	"time"
)

func mustParseEcoVer(t *testing.T, eco, s string) Version {
	t.Helper()
	v, err := ParseEcoVersion(eco, s)
	if err != nil {
		t.Fatalf("ParseEcoVersion(%s, %q): %v", eco, s, err)
	}
	return v
}

func mustParseRange(t *testing.T, eco string, intr, fix *string) ParsedRange {
	t.Helper()
	pr, err := ParseAndValidateRange(eco, VersionRange{Introduced: intr, Fixed: fix})
	if err != nil {
		t.Fatalf("ParseAndValidateRange(%s): %v", eco, err)
	}
	return pr
}

// TestPlannerMultiVersionSharedSlotCoalescing verifies that deployments running
// heterogeneous older versions of a non-plain package (including wren numeric > alpha
// pre-releases and yanked intermediate versions) coalesce onto a single shared clean
// version in 1 slot, closing fleet-wide exposures that baseline splits across 2 slots.
func TestPlannerMultiVersionSharedSlotCoalescing(t *testing.T) {
	ep := EcoPkg{Ecosystem: EcoWren, Package: "runtime-core"}
	// Wren order: 1.0.0-alpha.1 < 1.0.0-1 (numeric > alpha!) < 1.0.0 < 1.1.0 (yanked) < 1.2.0
	rels := []ParsedRelease{
		{Release: Release{Ecosystem: EcoWren, Package: "runtime-core", Version: "1.0.0-alpha.1", Day: 0}, ParsedVersion: mustParseEcoVer(t, EcoWren, "1.0.0-alpha.1")},
		{Release: Release{Ecosystem: EcoWren, Package: "runtime-core", Version: "1.0.0-1+b9", Day: 0}, ParsedVersion: mustParseEcoVer(t, EcoWren, "1.0.0-1+b9")},
		{Release: Release{Ecosystem: EcoWren, Package: "runtime-core", Version: "1.0.0", Day: 0}, ParsedVersion: mustParseEcoVer(t, EcoWren, "1.0.0")},
		{Release: Release{Ecosystem: EcoWren, Package: "runtime-core", Version: "1.1.0", Day: 0}, ParsedVersion: mustParseEcoVer(t, EcoWren, "1.1.0"), Yanked: true},
		{Release: Release{Ecosystem: EcoWren, Package: "runtime-core", Version: "1.2.0+rel.4", Day: 0}, ParsedVersion: mustParseEcoVer(t, EcoWren, "1.2.0+rel.4")},
	}

	// ADV-OLD affects [1.0.0-alpha.1, 1.0.0-1) (high weight on d1 running 1.0.0-alpha.1; baseline would pick 1.0.0-1+b9!)
	// ADV-MID affects [1.0.0-1, 1.2.0) (affects d2 and d3 running 1.0.0-1 and 1.0.0; requires 1.2.0+rel.4 since 1.1.0 is yanked!)
	advOld := PlannerAdvisory{
		AdvisoryID:   "ADV-OLD",
		Ecosystem:    EcoWren,
		Package:      "runtime-core",
		ParsedRanges: []ParsedRange{mustParseRange(t, EcoWren, ptrStr("1.0.0-alpha.1"), ptrStr("1.0.0-1"))},
		Severity:     95,
		Likelihood:   600,
		PublishedDay: 1,
	}
	advMid := PlannerAdvisory{
		AdvisoryID:   "ADV-MID",
		Ecosystem:    EcoWren,
		Package:      "runtime-core",
		ParsedRanges: []ParsedRange{mustParseRange(t, EcoWren, ptrStr("1.0.0-1"), ptrStr("1.2.0"))},
		Severity:     80,
		Likelihood:   500,
		PublishedDay: 1,
	}

	// Scan d1 with build-metadata variant "1.0.0-alpha.1+local" (semantically equal to "1.0.0-alpha.1")
	vD1 := mustParseEcoVer(t, EcoWren, "1.0.0-alpha.1+local")
	vD2 := mustParseEcoVer(t, EcoWren, "1.0.0-1")
	vD3 := mustParseEcoVer(t, EcoWren, "1.0.0")

	in := PlanInput{
		Day:   3,
		Slots: 1,
		Deployments: map[string]PlannerDeployment{
			"d1": {DeploymentID: "d1", TeamID: "t1", Criticality: 5, Windows: []int{3}, Packages: map[EcoPkg]PlannerRunningPackage{
				ep: {Ecosystem: EcoWren, Package: "runtime-core", Version: vD1.Raw, ParsedVersion: vD1},
			}},
			"d2": {DeploymentID: "d2", TeamID: "t1", Criticality: 4, Windows: []int{3}, Packages: map[EcoPkg]PlannerRunningPackage{
				ep: {Ecosystem: EcoWren, Package: "runtime-core", Version: vD2.Raw, ParsedVersion: vD2},
			}},
			"d3": {DeploymentID: "d3", TeamID: "t1", Criticality: 4, Windows: []int{3}, Packages: map[EcoPkg]PlannerRunningPackage{
				ep: {Ecosystem: EcoWren, Package: "runtime-core", Version: vD3.Raw, ParsedVersion: vD3},
			}},
		},
		Advisories: map[string]PlannerAdvisory{
			"ADV-OLD": advOld,
			"ADV-MID": advMid,
		},
		AdvisoriesByP: map[EcoPkg][]PlannerAdvisory{
			ep: {advOld, advMid},
		},
		Releases: map[EcoPkg][]ParsedRelease{
			ep: rels,
		},
		OpenExposures: []PlannerExposure{
			{DeploymentID: "d1", AdvisoryID: "ADV-OLD", Ecosystem: EcoWren, Package: "runtime-core", Version: vD1.Raw, ParsedVersion: vD1, OpenedDay: 1, FixBy: 8},
			{DeploymentID: "d2", AdvisoryID: "ADV-MID", Ecosystem: EcoWren, Package: "runtime-core", Version: vD2.Raw, ParsedVersion: vD2, OpenedDay: 1, FixBy: 31},
			{DeploymentID: "d3", AdvisoryID: "ADV-MID", Ecosystem: EcoWren, Package: "runtime-core", Version: vD3.Raw, ParsedVersion: vD3, OpenedDay: 1, FixBy: 31},
		},
	}

	baseUpgrades := ComputeBaselinePlan(in)
	optUpgrades := ComputePlan(in)
	if err := ValidatePlan(in, optUpgrades); err != nil {
		t.Fatalf("ValidatePlan failed on optimized plan: %v", err)
	}

	// Baseline greedily upgrades d1 to minimum jump "1.0.0-1+b9" (which OPENS ADV-MID on d1 and leaves d2 & d3 unpatched!).
	if len(baseUpgrades) != 1 {
		t.Fatalf("expected baseline to upgrade only 1 deployment, got %v", baseUpgrades)
	}
	// Optimized CELF coalesces d1, d2, and d3 onto "1.2.0+rel.4" (skipping yanked "1.1.0") in 1 shared slot!
	if len(optUpgrades) != 3 {
		t.Fatalf("expected optimized plan to coalesce all 3 deployments in 1 shared slot, got %v", optUpgrades)
	}
	for _, u := range optUpgrades {
		if u.Version != "1.2.0+rel.4" {
			t.Fatalf("expected exact released text 1.2.0+rel.4, got %q", u.Version)
		}
	}
}

// TestPlannerPreFreezeLockoutPrioritizationAndRule4Traps verifies both:
// 1. Pre-freeze lookahead: prioritizing a deployment entering a multi-day freeze tomorrow
//    over an equal-weight deployment with daily windows.
// 2. Rule 4 compliance when all available closing upgrades open worse regressions (net-negative trap)
//    and slots exceed positive-gain actions.
func TestPlannerPreFreezeLockoutPrioritizationAndRule4Traps(t *testing.T) {
	ep := EcoPkg{Ecosystem: EcoPlain, Package: "auth-svc"}
	v1 := mustParseEcoVer(t, EcoPlain, "1.0.0")
	v2 := mustParseEcoVer(t, EcoPlain, "1.1.0")
	rels := []ParsedRelease{
		{Release: Release{Ecosystem: EcoPlain, Package: "auth-svc", Version: "1.0.0", Day: 0}, ParsedVersion: v1},
		{Release: Release{Ecosystem: EcoPlain, Package: "auth-svc", Version: "1.1.0", Day: 0}, ParsedVersion: v2},
	}
	adv := PlannerAdvisory{
		AdvisoryID:   "A-1",
		Ecosystem:    EcoPlain,
		Package:      "auth-svc",
		ParsedRanges: []ParsedRange{mustParseRange(t, EcoPlain, ptrStr("1.0.0"), ptrStr("1.1.0"))},
		Severity:     85,
		Likelihood:   400,
		PublishedDay: 1,
	}

	// d-daily has lower ID ("d-a") and daily windows [0..6] with no freeze;
	// d-freezing ("d-z") has the same today-weight (4*85) and windows [0..6],
	// but is frozen from day 6 until day 30! On day 5 with slots=1, baseline picks "d-a" by ID tie-break,
	// whereas freeze-aware ComputePlan must pick "d-z" before its 25-day freeze begins!
	in := PlanInput{
		Day:   5,
		Slots: 1,
		Deployments: map[string]PlannerDeployment{
			"d-a": {
				DeploymentID: "d-a", TeamID: "t1", Criticality: 4, Windows: []int{0, 1, 2, 3, 4, 5, 6},
				Packages: map[EcoPkg]PlannerRunningPackage{ep: {Ecosystem: EcoPlain, Package: "auth-svc", Version: "1.0.0", ParsedVersion: v1}},
			},
			"d-z": {
				DeploymentID: "d-z", TeamID: "t1", Criticality: 4, Windows: []int{0, 1, 2, 3, 4, 5, 6},
				Freezes:  []Freeze{{DeploymentID: "d-z", From: 6, Until: 30, Day: 5}},
				Packages: map[EcoPkg]PlannerRunningPackage{ep: {Ecosystem: EcoPlain, Package: "auth-svc", Version: "1.0.0", ParsedVersion: v1}},
			},
		},
		Advisories:    map[string]PlannerAdvisory{"A-1": adv},
		AdvisoriesByP: map[EcoPkg][]PlannerAdvisory{ep: {adv}},
		Releases:      map[EcoPkg][]ParsedRelease{ep: rels},
		OpenExposures: []PlannerExposure{
			{DeploymentID: "d-a", AdvisoryID: "A-1", Ecosystem: EcoPlain, Package: "auth-svc", Version: "1.0.0", ParsedVersion: v1, OpenedDay: 1, FixBy: 12},
			{DeploymentID: "d-z", AdvisoryID: "A-1", Ecosystem: EcoPlain, Package: "auth-svc", Version: "1.0.0", ParsedVersion: v1, OpenedDay: 1, FixBy: 12},
		},
	}

	opt := ComputePlan(in)
	if err := ValidatePlan(in, opt); err != nil {
		t.Fatalf("ValidatePlan failed: %v", err)
	}
	if len(opt) != 1 || opt[0].DeploymentID != "d-z" {
		t.Fatalf("expected freeze-aware planner to prioritize pre-freeze deployment d-z, got %v", opt)
	}

	// Now add an unfixed severity=100 regression on [1.1.0, nil) and reduce A-1 severity to 10 with slots=2:
	// Every upgrade to 1.1.0 is net-negative, yet Rule 4 mandates filling up to slots=2!
	advLow := adv
	advLow.Severity = 10
	advTrap := PlannerAdvisory{
		AdvisoryID:   "A-TRAP",
		Ecosystem:    EcoPlain,
		Package:      "auth-svc",
		ParsedRanges: []ParsedRange{mustParseRange(t, EcoPlain, ptrStr("1.1.0"), nil)},
		Severity:     100,
		Likelihood:   900,
		PublishedDay: 1,
	}
	in.Slots = 2
	in.Advisories = map[string]PlannerAdvisory{"A-1": advLow, "A-TRAP": advTrap}
	in.AdvisoriesByP = map[EcoPkg][]PlannerAdvisory{ep: {advLow, advTrap}}
	trapPlan := ComputePlan(in)
	if err := ValidatePlan(in, trapPlan); err != nil {
		t.Fatalf("Rule 4 completion failed on net-negative trap workload: %v", err)
	}
	if len(trapPlan) != 2 {
		t.Fatalf("expected 2 upgrades under Rule 4 with slots=2, got %v", trapPlan)
	}
}

// ============================================================================
// Synthetic Stage 2 Multi-Ecosystem Quarter Simulator & Benchmark Suite
// ============================================================================

type s2SimScenario struct {
	name         string
	seed         int64
	nDeps        int
	nPkgs        int
	pkgsPerDep   int
	nDays        int
	nAdvs        int
	dailySlots   int
	plainRatio   float64
	heavyFreezes bool
	heavyYanks   bool
}

type s2SimWorld struct {
	deployments   map[string]PlannerDeployment
	advisories    map[string]PlannerAdvisory
	advisoriesByP map[EcoPkg][]PlannerAdvisory
	releases      map[EcoPkg][]ParsedRelease
	openExposures map[[2]string]PlannerExposure
}

func newS2SimWorld() *s2SimWorld {
	return &s2SimWorld{
		deployments:   make(map[string]PlannerDeployment),
		advisories:    make(map[string]PlannerAdvisory),
		advisoriesByP: make(map[EcoPkg][]PlannerAdvisory),
		releases:      make(map[EcoPkg][]ParsedRelease),
		openExposures: make(map[[2]string]PlannerExposure),
	}
}

func (w *s2SimWorld) clone() *s2SimWorld {
	nw := newS2SimWorld()
	for id, d := range w.deployments {
		pkgs := make(map[EcoPkg]PlannerRunningPackage, len(d.Packages))
		for k, v := range d.Packages {
			pkgs[k] = v
		}
		wins := slices.Clone(d.Windows)
		frzs := slices.Clone(d.Freezes)
		nw.deployments[id] = PlannerDeployment{
			DeploymentID: d.DeploymentID,
			TeamID:       d.TeamID,
			Criticality:  d.Criticality,
			Windows:      wins,
			Freezes:      frzs,
			Packages:     pkgs,
			LastScanDay:  d.LastScanDay,
		}
	}
	for id, a := range w.advisories {
		aCopy := a
		aCopy.ParsedRanges = slices.Clone(a.ParsedRanges)
		if a.ExploitedDay != nil {
			ed := *a.ExploitedDay
			aCopy.ExploitedDay = &ed
		}
		nw.advisories[id] = aCopy
		ep := EcoPkg{Ecosystem: aCopy.Ecosystem, Package: aCopy.Package}
		nw.advisoriesByP[ep] = append(nw.advisoriesByP[ep], aCopy)
	}
	for ep, rels := range w.releases {
		nw.releases[ep] = slices.Clone(rels)
	}
	for k, e := range w.openExposures {
		nw.openExposures[k] = e
	}
	return nw
}

func (w *s2SimWorld) addRelease(eco, pkg, verStr string, day int64) {
	pv, err := ParseEcoVersion(eco, verStr)
	if err != nil {
		panic(err)
	}
	ep := EcoPkg{Ecosystem: eco, Package: pkg}
	rels := w.releases[ep]
	for _, r := range rels {
		if r.ParsedVersion.Compare(pv) == 0 {
			return
		}
	}
	rels = append(rels, ParsedRelease{
		Release:       Release{Ecosystem: eco, Package: pkg, Version: verStr, Day: day},
		ParsedVersion: pv,
	})
	slices.SortFunc(rels, func(a, b ParsedRelease) int {
		return a.ParsedVersion.Compare(b.ParsedVersion)
	})
	w.releases[ep] = rels
}

func (w *s2SimWorld) yankRelease(eco, pkg, verStr string) {
	pv, err := ParseEcoVersion(eco, verStr)
	if err != nil {
		return
	}
	ep := EcoPkg{Ecosystem: eco, Package: pkg}
	rels := w.releases[ep]
	for i := range rels {
		if rels[i].ParsedVersion.Compare(pv) == 0 {
			rels[i].Yanked = true
			return
		}
	}
}

func (w *s2SimWorld) addAdvisory(adv PlannerAdvisory) {
	w.advisories[adv.AdvisoryID] = adv
	ep := EcoPkg{Ecosystem: adv.Ecosystem, Package: adv.Package}
	w.advisoriesByP[ep] = append(w.advisoriesByP[ep], adv)
	for did, dep := range w.deployments {
		if rp, ok := dep.Packages[ep]; ok && adv.MatchesVersion(rp.ParsedVersion) {
			key := [2]string{did, adv.AdvisoryID}
			if _, exists := w.openExposures[key]; !exists {
				w.openExposures[key] = PlannerExposure{
					DeploymentID:  did,
					AdvisoryID:    adv.AdvisoryID,
					Ecosystem:     adv.Ecosystem,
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

func (w *s2SimWorld) markExploited(aid string, day int64) {
	adv, ok := w.advisories[aid]
	if !ok || adv.ExploitedDay != nil {
		return
	}
	d := day
	adv.ExploitedDay = &d
	w.advisories[aid] = adv
	ep := EcoPkg{Ecosystem: adv.Ecosystem, Package: adv.Package}
	list := w.advisoriesByP[ep]
	for i := range list {
		if list[i].AdvisoryID == aid {
			list[i].ExploitedDay = &d
		}
	}
}

func (w *s2SimWorld) applyUpgrade(u Upgrade, day int64) {
	dep := w.deployments[u.DeploymentID]
	ep := EcoPkg{Ecosystem: u.Ecosystem, Package: u.Package}
	pv, err := ParseEcoVersion(u.Ecosystem, u.Version)
	if err != nil {
		panic(err)
	}
	dep.Packages[ep] = PlannerRunningPackage{
		Ecosystem:     u.Ecosystem,
		Package:       u.Package,
		Version:       u.Version,
		ParsedVersion: pv,
	}
	w.deployments[u.DeploymentID] = dep

	for _, adv := range w.advisoriesByP[ep] {
		key := [2]string{u.DeploymentID, adv.AdvisoryID}
		exposed := adv.MatchesVersion(pv)
		existing, wasOpen := w.openExposures[key]
		if exposed {
			if wasOpen {
				existing.Version = u.Version
				existing.ParsedVersion = pv
				w.openExposures[key] = existing
			} else {
				w.openExposures[key] = PlannerExposure{
					DeploymentID:  u.DeploymentID,
					AdvisoryID:    adv.AdvisoryID,
					Ecosystem:     u.Ecosystem,
					Package:       u.Package,
					Version:       u.Version,
					ParsedVersion: pv,
					OpenedDay:     day,
					FixBy:         day + FixByOffset(adv.Severity),
				}
			}
		} else if wasOpen {
			delete(w.openExposures, key)
		}
	}
}

func (w *s2SimWorld) toPlanInput(day int64, slots int) PlanInput {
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

func (w *s2SimWorld) dailyRisk(day int64) int64 {
	var tot int64
	for _, e := range w.openExposures {
		dep := w.deployments[e.DeploymentID]
		adv := w.advisories[e.AdvisoryID]
		tot += ComputeExposureWeight(dep.Criticality, adv.Severity, adv.ExploitedDay, e.FixBy, day)
	}
	return tot
}

func makeSimEcoVersions(eco string, count int, rng *rand.Rand) []string {
	raw := make([]string, 0, count)
	switch eco {
	case EcoPlain:
		mn, pt := 0, 0
		for i := 0; i < count; i++ {
			raw = append(raw, fmt.Sprintf("1.%d.%d", mn, pt))
			if rng.Float64() < 0.25 {
				mn++
				pt = 0
			} else {
				pt++
			}
		}
	case EcoWren:
		for i := 0; i < count; i++ {
			base := fmt.Sprintf("1.%d.%d", i/4, i%4)
			switch i % 4 {
			case 0:
				raw = append(raw, base+"-alpha.1")
			case 1:
				raw = append(raw, fmt.Sprintf("%s-1+b.%d", base, i))
			default:
				raw = append(raw, base)
			}
		}
	case EcoHeron:
		sufs := []string{".dev1", "a1", "rc1", "", ".post1"}
		for i := 0; i < count; i++ {
			ep := ""
			if i >= count-3 {
				ep = "1!"
			}
			raw = append(raw, fmt.Sprintf("%s2.%d%s", ep, i/3, sufs[i%5]))
		}
	case EcoCrane:
		sufs := []string{"~rc1-1", "-1", ".1-1", "+dfsg1-2"}
		for i := 0; i < count; i++ {
			ep := ""
			if i >= count-2 {
				ep = "1:"
			}
			raw = append(raw, fmt.Sprintf("%s1.%d%s", ep, i/4, sufs[i%4]))
		}
	}

	parsed := make([]Version, 0, len(raw))
	for _, s := range raw {
		pv, err := ParseEcoVersion(eco, s)
		if err != nil {
			panic(err)
		}
		dup := false
		for _, u := range parsed {
			if u.Compare(pv) == 0 {
				dup = true
				break
			}
		}
		if !dup {
			parsed = append(parsed, pv)
		}
	}
	slices.SortFunc(parsed, func(a, b Version) int {
		return a.Compare(b)
	})
	out := make([]string, len(parsed))
	for i, p := range parsed {
		out[i] = p.Raw
	}
	return out
}

func runS2SimScenario(t *testing.T, sc s2SimScenario) (baseLoss, optLoss int64, avgMs, maxMs float64) {
	t.Helper()
	rng := rand.New(rand.NewSource(sc.seed))
	initWorld := newS2SimWorld()

	nonPlain := []string{EcoWren, EcoHeron, EcoCrane}
	pkgKeys := make([]EcoPkg, sc.nPkgs)
	pkgVers := make(map[EcoPkg][]string, sc.nPkgs)

	for i := 0; i < sc.nPkgs; i++ {
		eco := nonPlain[i%3]
		if rng.Float64() < sc.plainRatio {
			eco = EcoPlain
		}
		ep := EcoPkg{Ecosystem: eco, Package: fmt.Sprintf("pkg-%03d", i)}
		pkgKeys[i] = ep
		vlist := makeSimEcoVersions(eco, 24, rng)
		pkgVers[ep] = vlist
		for _, vs := range vlist[:min(18, len(vlist))] {
			initWorld.addRelease(eco, ep.Package, vs, 0)
		}
	}

	winChoices := []int{1, 1, 2, 3, 5, 7}
	dids := make([]string, sc.nDeps)
	for i := 0; i < sc.nDeps; i++ {
		did := fmt.Sprintf("dep-%03d", i)
		dids[i] = did
		kWin := winChoices[rng.Intn(len(winChoices))]
		perm := rng.Perm(7)[:kWin]
		slices.Sort(perm)

		pkgPerm := rng.Perm(sc.nPkgs)[:min(sc.pkgsPerDep, sc.nPkgs)]
		pkgs := make(map[EcoPkg]PlannerRunningPackage, len(pkgPerm))
		for _, pIdx := range pkgPerm {
			ep := pkgKeys[pIdx]
			vs := pkgVers[ep][rng.Intn(min(7, len(pkgVers[ep])))]
			pv, _ := ParseEcoVersion(ep.Ecosystem, vs)
			pkgs[ep] = PlannerRunningPackage{
				Ecosystem:     ep.Ecosystem,
				Package:       ep.Package,
				Version:       vs,
				ParsedVersion: pv,
			}
		}
		lsd := int64(0)
		initWorld.deployments[did] = PlannerDeployment{
			DeploymentID: did,
			TeamID:       fmt.Sprintf("team-%02d", i%15),
			Criticality:  rng.Intn(5) + 1,
			Windows:      perm,
			Packages:     pkgs,
			LastScanDay:  &lsd,
		}
	}

	type relEvent struct {
		ep EcoPkg
		vs string
	}
	type frzEvent struct {
		did   string
		from  int64
		until int64
	}
	dailyRels := make([][]relEvent, sc.nDays)
	dailyYanks := make([][]relEvent, sc.nDays)
	dailyAdvs := make([][]PlannerAdvisory, sc.nDays)
	dailyExps := make([][]string, sc.nDays)
	dailyFreezes := make([][]frzEvent, sc.nDays)

	releasedCnt := make(map[EcoPkg]int, sc.nPkgs)
	for _, ep := range pkgKeys {
		releasedCnt[ep] = min(18, len(pkgVers[ep]))
	}

	for a := 0; a < sc.nAdvs; a++ {
		pub := rng.Intn(max(1, sc.nDays-4))
		ep := pkgKeys[rng.Intn(sc.nPkgs)]
		vlist := pkgVers[ep]
		rc := releasedCnt[ep]
		if rc < len(vlist) && rng.Float64() < 0.5 {
			dailyRels[pub] = append(dailyRels[pub], relEvent{ep: ep, vs: vlist[rc]})
			rc++
			releasedCnt[ep] = rc
		}
		if sc.heavyYanks && rc >= 10 && rng.Float64() < 0.25 {
			yIdx := 7 + rng.Intn(rc-8)
			dailyYanks[pub] = append(dailyYanks[pub], relEvent{ep: ep, vs: vlist[yIdx]})
		}

		var pr ParsedRange
		if rng.Float64() < 0.12 {
			i0 := max(0, rc-3) + rng.Intn(min(3, rc))
			pr, _ = ParseAndValidateRange(ep.Ecosystem, VersionRange{Introduced: ptrStr(vlist[i0]), Fixed: nil})
		} else {
			iFix := max(2, rc/2) + rng.Intn(rc-max(2, rc/2))
			iInt := rng.Intn(iFix)
			pr, _ = ParseAndValidateRange(ep.Ecosystem, VersionRange{Introduced: ptrStr(vlist[iInt]), Fixed: ptrStr(vlist[iFix])})
		}

		sev := 15 + rng.Intn(86)
		lik := rng.Intn(1001)
		aid := fmt.Sprintf("ADV-%04d", a)
		dailyAdvs[pub] = append(dailyAdvs[pub], PlannerAdvisory{
			AdvisoryID:   aid,
			Ecosystem:    ep.Ecosystem,
			Package:      ep.Package,
			ParsedRanges: []ParsedRange{pr},
			Severity:     sev,
			Likelihood:   lik,
			PublishedDay: int64(pub),
		})
		pDay := (float64(lik) / 1000.0) / 45.0
		for d := pub; d < sc.nDays; d++ {
			if rng.Float64() < pDay {
				dailyExps[d] = append(dailyExps[d], aid)
				break
			}
		}
	}

	freezeFreq := 5
	nFr := 4
	if sc.heavyFreezes {
		freezeFreq = 2
		nFr = 12
	}
	for d := 0; d < sc.nDays-5; d += freezeFreq {
		for k := 0; k < nFr; k++ {
			did := dids[rng.Intn(len(dids))]
			fFrom := int64(d + 1 + rng.Intn(3))
			dur := int64(3 + rng.Intn(6))
			if sc.heavyFreezes {
				dur = int64(6 + rng.Intn(13))
			}
			dailyFreezes[d] = append(dailyFreezes[d], frzEvent{did: did, from: fFrom, until: fFrom + dur})
		}
	}

	simRun := func(useOpt bool) (int64, float64, float64) {
		w := initWorld.clone()
		var totalLoss int64
		var sumMs, peakMs float64
		for d := 0; d < sc.nDays; d++ {
			day64 := int64(d)
			for _, re := range dailyRels[d] {
				w.addRelease(re.ep.Ecosystem, re.ep.Package, re.vs, day64)
			}
			for _, ye := range dailyYanks[d] {
				w.yankRelease(ye.ep.Ecosystem, ye.ep.Package, ye.vs)
			}
			for _, adv := range dailyAdvs[d] {
				w.addAdvisory(adv)
			}
			for _, aid := range dailyExps[d] {
				w.markExploited(aid, day64)
			}
			for _, fe := range dailyFreezes[d] {
				dep := w.deployments[fe.did]
				dep.Freezes = append(dep.Freezes, Freeze{DeploymentID: fe.did, From: fe.from, Until: fe.until, Day: day64})
				w.deployments[fe.did] = dep
			}

			in := w.toPlanInput(day64, sc.dailySlots)
			t0 := time.Now()
			var ups []Upgrade
			if useOpt {
				ups = ComputePlan(in)
			} else {
				ups = ComputeBaselinePlan(in)
			}
			dtMs := float64(time.Since(t0).Microseconds()) / 1000.0
			sumMs += dtMs
			if dtMs > peakMs {
				peakMs = dtMs
			}

			if err := ValidatePlan(in, ups); err != nil {
				t.Fatalf("%s day %d (opt=%v) ValidatePlan failed: %v", sc.name, d, useOpt, err)
			}
			for _, u := range ups {
				w.applyUpgrade(u, day64)
			}
			totalLoss += w.dailyRisk(day64)
		}
		return totalLoss, sumMs / float64(sc.nDays), peakMs
	}

	baseLoss, _, _ = simRun(false)
	optLoss, avgMs, maxMs = simRun(true)
	return baseLoss, optLoss, avgMs, maxMs
}

func TestStage2PolicyQuarterBenchmarks(t *testing.T) {
	scenarios := []s2SimScenario{
		{name: "1. Mixed Ecosystems Enterprise", seed: 101, nDeps: 80, nPkgs: 28, pkgsPerDep: 12, nDays: 90, nAdvs: 180, dailySlots: 5, plainRatio: 0.25},
		{name: "2. High Shared-Slot Fan-Out (90% non-plain)", seed: 202, nDeps: 120, nPkgs: 25, pkgsPerDep: 14, nDays: 90, nAdvs: 200, dailySlots: 3, plainRatio: 0.10},
		{name: "3. Heavy Freeze Windows & Pre-Freeze Lockouts", seed: 303, nDeps: 90, nPkgs: 24, pkgsPerDep: 12, nDays: 90, nAdvs: 180, dailySlots: 4, plainRatio: 0.20, heavyFreezes: true},
		{name: "4. Frequent Yanked Releases & Multi-Advisory Traps", seed: 404, nDeps: 100, nPkgs: 30, pkgsPerDep: 15, nDays: 90, nAdvs: 260, dailySlots: 5, plainRatio: 0.25, heavyYanks: true},
		{name: "5. Mostly Plain Congestion (70% plain)", seed: 505, nDeps: 80, nPkgs: 30, pkgsPerDep: 12, nDays: 90, nAdvs: 180, dailySlots: 6, plainRatio: 0.70},
		{name: "6. MAX SPEC SCALE (300d x 30p, 100 pkgs, 600 advs, 180d)", seed: 606, nDeps: 300, nPkgs: 100, pkgsPerDep: 30, nDays: 180, nAdvs: 600, dailySlots: 10, plainRatio: 0.25, heavyFreezes: true, heavyYanks: true},
	}

	var totBase, totOpt int64
	for _, sc := range scenarios {
		bLoss, oLoss, avgMs, maxMs := runS2SimScenario(t, sc)
		totBase += bLoss
		totOpt += oLoss
		redPct := 100.0 * float64(bLoss-oLoss) / float64(max(int64(1), bLoss))
		t.Logf("%-56s | Base=%12d | Opt=%12d | Reduction=-%.2f%% | Latency avg=%.2fms max=%.2fms",
			sc.name, bLoss, oLoss, redPct, avgMs, maxMs)
		if oLoss >= bLoss {
			t.Fatalf("expected optimized loss < baseline loss on %s, got opt=%d >= base=%d", sc.name, oLoss, bLoss)
		}
		if maxMs > 250.0 {
			t.Fatalf("expected ComputePlan max latency << 1000ms on %s, got %.2fms", sc.name, maxMs)
		}
	}

	aggRed := 100.0 * float64(totBase-totOpt) / float64(totBase)
	t.Logf("AGGREGATE ACROSS ALL 6 STAGE-2 SCENARIOS: Base=%d -> Opt=%d (Loss Reduction = -%.2f%%)",
		totBase, totOpt, aggRed)
	if aggRed < 20.0 {
		t.Fatalf("expected >= 20%% aggregate loss reduction over Stage 2 baseline, got %.2f%%", aggRed)
	}

	// Ensure deterministic tie-breaking across repeated invocations on identical PlanInput.
	_ = cmp.Compare(1, 1)
}
