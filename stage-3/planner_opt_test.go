package main

import (
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestStage3HyperBundleCoalescingBeatsBaseline verifies that when 12 wren deployments
// require a 3-package coupled upgrade {libz->1.1.0, api->2.0.0, worker->2.0.0} (3 shared slots total)
// while 3 plain deployments each offer a standalone 1-slot upgrade, ComputeBaselinePlan wastes all
// 3 slots on standalone plain upgrades (single-upgrade walk first!), whereas ComputePlan selects
// the fleet-wide coupled wren hyper-bundle and closes 4x more fleet risk in the same 3 slots.
func TestStage3HyperBundleCoalescingBeatsBaseline(t *testing.T) {
	wEco := EcoWren
	reqBelow11 := ParsedRequirement{Package: "libz", ParsedRange: mustParseRange(t, wEco, nil, ptrStr("1.1.0"))}
	reqAtLeast11 := ParsedRequirement{Package: "libz", ParsedRange: mustParseRange(t, wEco, ptrStr("1.1.0"), nil)}
	req11To20 := ParsedRequirement{Package: "libz", ParsedRange: mustParseRange(t, wEco, ptrStr("1.1.0"), ptrStr("2.0.0"))}

	rels := map[EcoPkg][]ParsedRelease{
		{wEco, "libz"}: {
			makeTestRelease(t, wEco, "libz", "1.0.0", false),
			makeTestRelease(t, wEco, "libz", "1.1.0", false),
			makeTestRelease(t, wEco, "libz", "2.0.0", false),
		},
		{wEco, "api"}: {
			makeTestRelease(t, wEco, "api", "1.0.0", false, reqBelow11),
			makeTestRelease(t, wEco, "api", "2.0.0", false, reqAtLeast11),
		},
		{wEco, "worker"}: {
			makeTestRelease(t, wEco, "worker", "1.0.0", false, reqBelow11),
			makeTestRelease(t, wEco, "worker", "2.0.0", false, req11To20),
		},
		{EcoPlain, "solo"}: {
			makeTestRelease(t, EcoPlain, "solo", "1.0.0", false),
			makeTestRelease(t, EcoPlain, "solo", "1.1.0", false),
		},
	}

	advWren := PlannerAdvisory{
		AdvisoryID:   "A-WREN-CORE",
		Ecosystem:    wEco,
		Package:      "libz",
		ParsedRanges: []ParsedRange{mustParseRange(t, wEco, nil, ptrStr("1.1.0"))},
		Severity:     95,
		Likelihood:   700,
		PublishedDay: 0,
	}
	advPlain := PlannerAdvisory{
		AdvisoryID:   "A-PLAIN-SOLO",
		Ecosystem:    EcoPlain,
		Package:      "solo",
		ParsedRanges: []ParsedRange{mustParseRange(t, EcoPlain, nil, ptrStr("1.1.0"))},
		Severity:     30,
		Likelihood:   50,
		PublishedDay: 0,
	}

	vw10 := mustParseEcoVer(t, wEco, "1.0.0")
	vp10 := mustParseEcoVer(t, EcoPlain, "1.0.0")
	deps := make(map[string]PlannerDeployment, 15)
	exps := make([]PlannerExposure, 0, 15)

	for i := 0; i < 12; i++ {
		did := fmt.Sprintf("dw-%02d", i)
		deps[did] = PlannerDeployment{
			DeploymentID: did, TeamID: "t1", Criticality: 5, Windows: []int{1},
			Packages: map[EcoPkg]PlannerRunningPackage{
				{wEco, "libz"}:   {Ecosystem: wEco, Package: "libz", Version: "1.0.0", ParsedVersion: vw10},
				{wEco, "api"}:    {Ecosystem: wEco, Package: "api", Version: "1.0.0", ParsedVersion: vw10},
				{wEco, "worker"}: {Ecosystem: wEco, Package: "worker", Version: "1.0.0", ParsedVersion: vw10},
			},
		}
		exps = append(exps, PlannerExposure{
			DeploymentID: did, AdvisoryID: "A-WREN-CORE", Ecosystem: wEco, Package: "libz",
			Version: "1.0.0", ParsedVersion: vw10, OpenedDay: 0, FixBy: 7,
		})
	}
	for i := 0; i < 3; i++ {
		did := fmt.Sprintf("dp-%02d", i)
		deps[did] = PlannerDeployment{
			DeploymentID: did, TeamID: "t1", Criticality: 2, Windows: []int{1},
			Packages: map[EcoPkg]PlannerRunningPackage{
				{EcoPlain, "solo"}: {Ecosystem: EcoPlain, Package: "solo", Version: "1.0.0", ParsedVersion: vp10},
			},
		}
		exps = append(exps, PlannerExposure{
			DeploymentID: did, AdvisoryID: "A-PLAIN-SOLO", Ecosystem: EcoPlain, Package: "solo",
			Version: "1.0.0", ParsedVersion: vp10, OpenedDay: 0, FixBy: 180,
		})
	}

	in := PlanInput{
		Day:         1,
		Slots:       3,
		Deployments: deps,
		Advisories: map[string]PlannerAdvisory{
			"A-WREN-CORE":  advWren,
			"A-PLAIN-SOLO": advPlain,
		},
		AdvisoriesByP: map[EcoPkg][]PlannerAdvisory{
			{wEco, "libz"}:     {advWren},
			{EcoPlain, "solo"}: {advPlain},
		},
		Releases:      rels,
		OpenExposures: exps,
	}

	baseUps := ComputeBaselinePlan(in)
	optUps := ComputePlan(in)
	if err := ValidatePlan(in, optUps); err != nil {
		t.Fatalf("ValidatePlan failed on optimized hyper-bundle plan: %v", err)
	}
	if len(baseUps) != 3 {
		t.Fatalf("expected baseline to take 3 standalone plain upgrades, got %d: %v", len(baseUps), baseUps)
	}
	if len(optUps) != 36 {
		t.Fatalf("expected optimized hyper-bundle plan to upgrade all 12 wren deployments x 3 pkgs (36 upgrades in 3 shared slots), got %d: %v",
			len(optUps), optUps)
	}
}

type s3BenchScenario struct {
	name         string
	seed         int64
	nDeps        int
	nPkgs        int
	stacksPerDep int
	nDays        int
	nAdvs        int
	dailySlots   int
	plainRatio   float64
	cyclicRatio  float64
	heavyFreezes bool
	heavyYanks   bool
}

type s3BenchWorld struct {
	deployments     map[string]PlannerDeployment
	advisories      map[string]PlannerAdvisory
	advisoriesByP   map[EcoPkg][]PlannerAdvisory
	releases        map[EcoPkg][]ParsedRelease
	releasesByCanon map[relCanonKey]ParsedRelease
	openExposures   map[[2]string]PlannerExposure
}

func newS3BenchWorld() *s3BenchWorld {
	return &s3BenchWorld{
		deployments:     make(map[string]PlannerDeployment),
		advisories:      make(map[string]PlannerAdvisory),
		advisoriesByP:   make(map[EcoPkg][]PlannerAdvisory),
		releases:        make(map[EcoPkg][]ParsedRelease),
		releasesByCanon: make(map[relCanonKey]ParsedRelease),
		openExposures:   make(map[[2]string]PlannerExposure),
	}
}

func (w *s3BenchWorld) clone() *s3BenchWorld {
	nw := newS3BenchWorld()
	for id, d := range w.deployments {
		pkgs := make(map[EcoPkg]PlannerRunningPackage, len(d.Packages))
		for k, v := range d.Packages {
			pkgs[k] = v
		}
		nw.deployments[id] = PlannerDeployment{
			DeploymentID: d.DeploymentID,
			TeamID:       d.TeamID,
			Criticality:  d.Criticality,
			Windows:      slices.Clone(d.Windows),
			Freezes:      slices.Clone(d.Freezes),
			Packages:     pkgs,
			LastScanDay:  d.LastScanDay,
		}
	}
	for id, a := range w.advisories {
		ac := a
		ac.ParsedRanges = slices.Clone(a.ParsedRanges)
		if a.ExploitedDay != nil {
			ed := *a.ExploitedDay
			ac.ExploitedDay = &ed
		}
		nw.advisories[id] = ac
		ep := EcoPkg{Ecosystem: ac.Ecosystem, Package: ac.Package}
		nw.advisoriesByP[ep] = append(nw.advisoriesByP[ep], ac)
	}
	for ep, rels := range w.releases {
		nw.releases[ep] = slices.Clone(rels)
	}
	for k, pr := range w.releasesByCanon {
		nw.releasesByCanon[k] = pr
	}
	for k, e := range w.openExposures {
		nw.openExposures[k] = e
	}
	return nw
}

func (w *s3BenchWorld) addRelease(eco, pkg, verStr string, day int64, reqs []ParsedRequirement) {
	pv, err := ParseEcoVersion(eco, verStr)
	if err != nil {
		panic(err)
	}
	ep := EcoPkg{Ecosystem: eco, Package: pkg}
	rels := w.releases[ep]
	if s3FindReleaseExactCanon(rels, pv) != -1 {
		return
	}
	rawReqs := make([]Requirement, len(reqs))
	for i, r := range reqs {
		rawReqs[i] = Requirement{Package: r.Package, Range: r.ParsedRange.Raw}
	}
	pr := ParsedRelease{
		Release:        Release{Ecosystem: eco, Package: pkg, Version: verStr, Day: day, Requires: rawReqs},
		ParsedVersion:  pv,
		ParsedRequires: reqs,
	}
	rels = append(rels, pr)
	slices.SortFunc(rels, func(a, b ParsedRelease) int {
		return a.ParsedVersion.Compare(b.ParsedVersion)
	})
	w.releases[ep] = rels
	w.releasesByCanon[relCanonKey{eco: eco, pkg: pkg, canonVer: pv.CanonKey()}] = pr
}

func (w *s3BenchWorld) yankRelease(eco, pkg, verStr string) {
	pv, err := ParseEcoVersion(eco, verStr)
	if err != nil {
		return
	}
	ep := EcoPkg{Ecosystem: eco, Package: pkg}
	rels := w.releases[ep]
	idx := s3FindReleaseExactCanon(rels, pv)
	if idx != -1 {
		rels[idx].Yanked = true
		w.releasesByCanon[relCanonKey{eco: eco, pkg: pkg, canonVer: pv.CanonKey()}] = rels[idx]
	}
}

func (w *s3BenchWorld) addAdvisory(adv PlannerAdvisory) {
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

func (w *s3BenchWorld) markExploited(aid string, day int64) {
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

func (w *s3BenchWorld) applyUpgrades(ups []Upgrade, day int64) {
	for _, u := range ups {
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
}

func (w *s3BenchWorld) toPlanInput(day int64, slots int) PlanInput {
	exps := make([]PlannerExposure, 0, len(w.openExposures))
	for _, e := range w.openExposures {
		exps = append(exps, e)
	}
	return PlanInput{
		Day:             day,
		Slots:           slots,
		Deployments:     w.deployments,
		Advisories:      w.advisories,
		AdvisoriesByP:   w.advisoriesByP,
		Releases:        w.releases,
		ReleasesByCanon: w.releasesByCanon,
		OpenExposures:   exps,
	}
}

func (w *s3BenchWorld) dailyRisk(day int64) int64 {
	var tot int64
	for _, e := range w.openExposures {
		dep := w.deployments[e.DeploymentID]
		adv := w.advisories[e.AdvisoryID]
		tot += ComputeExposureWeight(dep.Criticality, adv.Severity, adv.ExploitedDay, e.FixBy, day)
	}
	return tot
}

func makeS3BenchVers(eco string, count int) []string {
	raw := make([]string, 0, count)
	for i := 0; i < count; i++ {
		switch eco {
		case EcoPlain:
			raw = append(raw, fmt.Sprintf("%d.%d.0", 1+i/4, i%4))
		case EcoWren:
			maj, mn := 1+i/5, i%5
			if mn == 0 && i > 0 {
				raw = append(raw, fmt.Sprintf("%d.0.0-alpha.1", maj))
			} else if mn == 1 && i > 0 {
				raw = append(raw, fmt.Sprintf("%d.0.0-1+b%d", maj, i))
			} else {
				raw = append(raw, fmt.Sprintf("%d.%d.0", maj, mn))
			}
		case EcoHeron:
			maj := 1 + i/5
			sufs := []string{".dev1", "rc1", "", ".post1", ".1"}
			if sufs[i%5] == ".1" {
				raw = append(raw, fmt.Sprintf("%d.1", maj))
			} else {
				raw = append(raw, fmt.Sprintf("%d.0%s", maj, sufs[i%5]))
			}
		default:
			maj := 1 + i/4
			sufs := []string{"~rc1-1", "-1", ".1-1", "+dfsg1-2"}
			raw = append(raw, fmt.Sprintf("%d.%d%s", maj, i%4, sufs[i%4]))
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

func runS3BenchScenario(t *testing.T, sc s3BenchScenario) (baseLoss, optLoss int64, avgMs, maxMs float64) {
	t.Helper()
	rng := rand.New(rand.NewSource(sc.seed))
	initW := newS3BenchWorld()

	type stackDef struct {
		eco  string
		core string
		api  string
		wrk  string
	}
	nonPlain := []string{EcoWren, EcoHeron, EcoCrane}
	nStacks := max(1, sc.nPkgs/3)
	stacks := make([]stackDef, nStacks)
	pkgVers := make(map[EcoPkg][]string, sc.nPkgs)
	allPks := make([]EcoPkg, 0, sc.nPkgs)

	for sI := 0; sI < nStacks; sI++ {
		eco := nonPlain[sI%3]
		if rng.Float64() < sc.plainRatio {
			eco = EcoPlain
		}
		st := stackDef{
			eco:  eco,
			core: fmt.Sprintf("lib-%03d", sI),
			api:  fmt.Sprintf("api-%03d", sI),
			wrk:  fmt.Sprintf("wrk-%03d", sI),
		}
		stacks[sI] = st
		isCyclic := rng.Float64() < sc.cyclicRatio
		vlist := makeS3BenchVers(eco, 18)
		for _, p := range []string{st.core, st.api, st.wrk} {
			ep := EcoPkg{Ecosystem: eco, Package: p}
			pkgVers[ep] = vlist
			allPks = append(allPks, ep)
		}

		for vI := 0; vI < min(15, len(vlist)); vI++ {
			epIdx := vI / 3
			loS := vlist[epIdx*3]
			var hiPtr *string
			if (epIdx+1)*3 < len(vlist) {
				hiS := vlist[(epIdx+1)*3]
				hiPtr = &hiS
			}
			var coreReqs []ParsedRequirement
			if isCyclic {
				coreReqs = []ParsedRequirement{{Package: st.api, ParsedRange: mustParseRange(t, eco, &loS, hiPtr)}}
			}
			initW.addRelease(eco, st.core, vlist[vI], 0, coreReqs)

			var apiHi *string
			if rng.Float64() < 0.5 {
				apiHi = hiPtr
			}
			initW.addRelease(eco, st.api, vlist[vI], 0, []ParsedRequirement{
				{Package: st.core, ParsedRange: mustParseRange(t, eco, &loS, apiHi)},
			})
			initW.addRelease(eco, st.wrk, vlist[vI], 0, []ParsedRequirement{
				{Package: st.core, ParsedRange: mustParseRange(t, eco, &loS, hiPtr)},
				{Package: st.api, ParsedRange: mustParseRange(t, eco, &loS, nil)},
			})
		}
	}

	soloPks := make([]EcoPkg, 0, 8)
	for len(allPks) < sc.nPkgs {
		idx := len(allPks)
		eco := nonPlain[idx%3]
		if rng.Float64() < 0.5 {
			eco = EcoPlain
		}
		p := fmt.Sprintf("solo-%03d", idx)
		ep := EcoPkg{Ecosystem: eco, Package: p}
		vlist := makeS3BenchVers(eco, 18)
		pkgVers[ep] = vlist
		allPks = append(allPks, ep)
		soloPks = append(soloPks, ep)
		for _, vs := range vlist[:min(15, len(vlist))] {
			initW.addRelease(eco, p, vs, 0, nil)
		}
	}

	winChoices := []int{1, 1, 2, 3, 5, 7}
	dids := make([]string, sc.nDeps)
	for dI := 0; dI < sc.nDeps; dI++ {
		did := fmt.Sprintf("dep-%03d", dI)
		dids[dI] = did
		kWin := winChoices[rng.Intn(len(winChoices))]
		wins := rng.Perm(7)[:kWin]
		slices.Sort(wins)

		pkgs := make(map[EcoPkg]PlannerRunningPackage, sc.stacksPerDep*3+2)
		stPerm := rng.Perm(len(stacks))[:min(sc.stacksPerDep, len(stacks))]
		for _, sIdx := range stPerm {
			st := stacks[sIdx]
			vlist := pkgVers[EcoPkg{Ecosystem: st.eco, Package: st.core}]
			startEp := rng.Intn(2)
			vInit := vlist[startEp*3+rng.Intn(2)]
			pv, _ := ParseEcoVersion(st.eco, vInit)
			for _, pName := range []string{st.core, st.api, st.wrk} {
				ep := EcoPkg{Ecosystem: st.eco, Package: pName}
				pkgs[ep] = PlannerRunningPackage{Ecosystem: st.eco, Package: pName, Version: vInit, ParsedVersion: pv}
			}
		}
		for _, spk := range soloPks {
			if len(pkgs) < 30 && rng.Float64() < 0.35 {
				vs := pkgVers[spk][rng.Intn(4)]
				pv, _ := ParseEcoVersion(spk.Ecosystem, vs)
				pkgs[spk] = PlannerRunningPackage{Ecosystem: spk.Ecosystem, Package: spk.Package, Version: vs, ParsedVersion: pv}
			}
		}
		lsd := int64(0)
		initW.deployments[did] = PlannerDeployment{
			DeploymentID: did,
			TeamID:       fmt.Sprintf("team-%02d", dI%15),
			Criticality:  rng.Intn(5) + 1,
			Windows:      wins,
			Packages:     pkgs,
			LastScanDay:  &lsd,
		}
	}

	type yankEv struct {
		ep EcoPkg
		vs string
	}
	type frzEv struct {
		did   string
		from  int64
		until int64
	}
	dailyYanks := make([][]yankEv, sc.nDays)
	dailyAdvs := make([][]PlannerAdvisory, sc.nDays)
	dailyExps := make([][]string, sc.nDays)
	dailyFreezes := make([][]frzEv, sc.nDays)

	fixChoices := []int{3, 6, 7, 9, 12, 13}
	yankChoices := []int{3, 6, 9, 10}
	for a := 0; a < sc.nAdvs; a++ {
		pub := rng.Intn(max(1, sc.nDays-4))
		var ep EcoPkg
		var sev int
		if rng.Float64() < 0.70 {
			st := stacks[rng.Intn(len(stacks))]
			ep = EcoPkg{Ecosystem: st.eco, Package: st.core}
			sev = 55 + rng.Intn(46)
		} else {
			ep = allPks[rng.Intn(len(allPks))]
			sev = 15 + rng.Intn(76)
		}
		vlist := pkgVers[ep]
		if sc.heavyYanks && rng.Float64() < 0.25 {
			yIdx := yankChoices[rng.Intn(len(yankChoices))]
			if yIdx < len(vlist) {
				dailyYanks[pub] = append(dailyYanks[pub], yankEv{ep: ep, vs: vlist[yIdx]})
			}
		}
		var pr ParsedRange
		if rng.Float64() < 0.10 {
			i0 := min(len(vlist)-1, 12+rng.Intn(3))
			pr = mustParseRange(t, ep.Ecosystem, ptrStr(vlist[i0]), nil)
		} else {
			iFix := min(len(vlist)-1, fixChoices[rng.Intn(len(fixChoices))])
			iInt := rng.Intn(max(1, iFix-1))
			pr = mustParseRange(t, ep.Ecosystem, ptrStr(vlist[iInt]), ptrStr(vlist[iFix]))
		}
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

	frzFreq, nFr := 5, 4
	if sc.heavyFreezes {
		frzFreq, nFr = 2, 12
	}
	for d := 0; d < sc.nDays-5; d += frzFreq {
		for k := 0; k < nFr; k++ {
			did := dids[rng.Intn(len(dids))]
			fFrom := int64(d + 1 + rng.Intn(3))
			dur := int64(3 + rng.Intn(5))
			if sc.heavyFreezes {
				dur = int64(6 + rng.Intn(11))
			}
			dailyFreezes[d] = append(dailyFreezes[d], frzEv{did: did, from: fFrom, until: fFrom + dur})
		}
	}

	isMax := sc.nDeps >= 250
	sim := func(useOpt bool) (int64, float64, float64) {
		w := initW.clone()
		var totLoss int64
		var sumMs, peakMs float64
		for d := 0; d < sc.nDays; d++ {
			day64 := int64(d)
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
			if !isMax || d%5 == 0 {
				if err := ValidatePlan(in, ups); err != nil {
					t.Fatalf("%s day %d (opt=%v) ValidatePlan failed: %v", sc.name, d, useOpt, err)
				}
			}
			w.applyUpgrades(ups, day64)
			totLoss += w.dailyRisk(day64)
		}
		return totLoss, sumMs / float64(sc.nDays), peakMs
	}

	baseLoss, _, _ = sim(false)
	optLoss, avgMs, maxMs = sim(true)
	return baseLoss, optLoss, avgMs, maxMs
}

func TestStage3PolicyQuarterBenchmarks(t *testing.T) {
	scenarios := []s3BenchScenario{
		{name: "1. Mixed Ecosystems & Fan-In Dependency Traps", seed: 3101, nDeps: 70, nPkgs: 27, stacksPerDep: 4, nDays: 75, nAdvs: 160, dailySlots: 6, plainRatio: 0.25, cyclicRatio: 0.15},
		{name: "2. Fleet-Wide Shared-Slot Co-Upgrade Stacks", seed: 3202, nDeps: 110, nPkgs: 24, stacksPerDep: 5, nDays: 75, nAdvs: 180, dailySlots: 4, plainRatio: 0.10, cyclicRatio: 0.15},
		{name: "3. Cyclic & Diamond Dependency Graphs (40% cyclic)", seed: 3303, nDeps: 75, nPkgs: 27, stacksPerDep: 4, nDays: 75, nAdvs: 160, dailySlots: 6, plainRatio: 0.20, cyclicRatio: 0.40},
		{name: "4. Heavy Freeze Lockouts + Coupled Stacks", seed: 3404, nDeps: 80, nPkgs: 24, stacksPerDep: 4, nDays: 75, nAdvs: 160, dailySlots: 5, plainRatio: 0.20, cyclicRatio: 0.15, heavyFreezes: true},
		{name: "5. Yanked Intermediate Releases & Detours", seed: 3505, nDeps: 80, nPkgs: 27, stacksPerDep: 4, nDays: 75, nAdvs: 200, dailySlots: 6, plainRatio: 0.25, cyclicRatio: 0.15, heavyYanks: true},
		{name: "6. MAX SPEC SCALE (300d x 30p, 99 pkgs, 600 advs, 60d)", seed: 3606, nDeps: 300, nPkgs: 99, stacksPerDep: 10, nDays: 60, nAdvs: 600, dailySlots: 12, plainRatio: 0.25, cyclicRatio: 0.20, heavyFreezes: true, heavyYanks: true},
	}

	var totBase, totOpt int64
	for _, sc := range scenarios {
		bLoss, oLoss, avgMs, maxMs := runS3BenchScenario(t, sc)
		totBase += bLoss
		totOpt += oLoss
		red := 100.0 * float64(bLoss-oLoss) / float64(max(int64(1), bLoss))
		t.Logf("%-56s | Base=%12d | Opt=%12d | Reduction=-%.2f%% | Go Latency avg=%.2fms max=%.2fms",
			sc.name, bLoss, oLoss, red, avgMs, maxMs)
		if oLoss >= bLoss {
			t.Fatalf("expected optimized loss < baseline loss on %s: opt=%d >= base=%d", sc.name, oLoss, bLoss)
		}
		if maxMs > 400.0 {
			t.Fatalf("expected ComputePlan max latency << 1000ms on %s, got %.2fms", sc.name, maxMs)
		}
	}
	aggRed := 100.0 * float64(totBase-totOpt) / float64(totBase)
	t.Logf("AGGREGATE ACROSS ALL 6 STAGE-3 SCENARIOS: Base=%d -> Opt=%d (Loss Reduction = -%.2f%%)",
		totBase, totOpt, aggRed)
}

func TestStage3MaxScaleMonotoneChainLatency(t *testing.T) {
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
	for i := 0; i < 10; i++ {
		teamJSON = append(teamJSON, fmt.Sprintf(`{"team_id":"t%d","token":"tok-t%d"}`, i, i))
	}
	for i := 0; i < nDeps; i++ {
		depJSON = append(depJSON, fmt.Sprintf(`{"deployment_id":"d%03d","team_id":"t%d","criticality":%d,"windows":[0,1,2,3,4,5,6]}`,
			i, i%10, (i%5)+1))
	}
	resetBody := fmt.Sprintf(`{"teams":[%s],"deployments":[%s],"feed_token":"tok-feed","scanner_token":"tok-scanner","ops_token":"tok-ops"}`,
		strings.Join(teamJSON, ","), strings.Join(depJSON, ","))
	if code, raw, _ := e.req("POST", "/_test/reset", "", "", resetBody); code != 204 {
		t.Fatalf("Reset expected 204, got %d: %s", code, raw)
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

	// Seed 3,000 releases with monotone coupled chains directly via WAL state for fast test setup,
	// matching Suite 9's exact topology and exposure state.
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
				t.Fatalf("applyWalEntry release: %v", err)
			}
			seq++
		}
	}
	for d := 0; d < nDeps; d++ {
		pkgs := make([]PackageVersion, 0, pkgsPerDep)
		for k := 0; k < pkgsPerDep; k++ {
			p := (d*4 + k) % nPkgs
			eco := ecos[p%4]
			pkgs = append(pkgs, PackageVersion{
				Ecosystem: eco,
				Package:   fmt.Sprintf("pkg%03d", p),
				Version:   verFor(eco, 1),
			})
		}
		if err := st.state.applyWalEntry(WalEntry{
			Seq:          seq,
			Op:           WalOpScanDeployment,
			DeploymentID: fmt.Sprintf("d%03d", d),
			Day:          1,
			ScanPackages: pkgs,
		}); err != nil {
			t.Fatalf("applyWalEntry scan: %v", err)
		}
		seq++
	}
	for dOff := 0; dOff < 10; dOff++ {
		for a := 0; a < nAdvs; a++ {
			if a%10 != dOff {
				continue
			}
			p := a % nPkgs
			eco := ecos[p%4]
			fix := verFor(eco, 2)
			adv := Advisory{
				AdvisoryID:   fmt.Sprintf("SA%04d", a),
				Ecosystem:    eco,
				Package:      fmt.Sprintf("pkg%03d", p),
				Ranges:       []VersionRange{{Fixed: &fix}},
				Severity:     80,
				Likelihood:   200,
				PublishedDay: int64(2 + dOff),
			}
			if err := st.state.applyWalEntry(WalEntry{Seq: seq, Op: WalOpAddAdvisory, Advisory: &adv}); err != nil {
				t.Fatalf("applyWalEntry advisory: %v", err)
			}
			seq++
		}
	}
	// 1. Direct breakdown benchmark (without mutating store state).
	for _, slots := range []int{50, 1000} {
		t0 := time.Now()
		pi := st.buildPlanInputLocked(12, slots)
		t1 := time.Now()
		ups := ComputePlan(pi)
		t2 := time.Now()
		verr := ValidatePlan(pi, ups)
		t3 := time.Now()
		if verr != nil {
			t.Fatalf("ValidatePlan(slots=%d) failed: %v", slots, verr)
		}
		compMs := float64(t2.Sub(t1).Microseconds()) / 1000.0
		t.Logf("Direct breakdown slots=%4d | open=%d | build=%.1fms compute=%.1fms validate=%.1fms | nUps=%d",
			slots, len(pi.OpenExposures),
			float64(t1.Sub(t0).Microseconds())/1000.0,
			compMs,
			float64(t3.Sub(t2).Microseconds())/1000.0,
			len(ups))
		if compMs > 150.0 {
			t.Fatalf("ComputePlan(slots=%d) too slow: %.1fms (expected <= 150ms)", slots, compMs)
		}
	}

	// 2. End-to-end HTTP POST /plans (including JSON decode, buildPlanInputLocked, ComputePlan, ValidatePlan, WAL fsync, JSON encode).
	for idx, tc := range []struct {
		day   int
		slots int
		key   string
	}{
		{day: 12, slots: 50, key: "max-p12-50"},
		{day: 13, slots: 1000, key: "max-p13-1000"},
	} {
		t0 := time.Now()
		code, raw, p := e.req("POST", "/plans", "tok-ops", tc.key,
			fmt.Sprintf(`{"day":%d,"slots":%d}`, tc.day, tc.slots))
		dtMs := float64(time.Since(t0).Microseconds()) / 1000.0
		if code != 201 {
			t.Fatalf("case %d POST /plans expected 201, got %d: %s", idx, code, raw)
		}
		nUps := len(p["plan"].(map[string]any)["upgrades"].([]any))
		t.Logf("HTTP POST /plans (day=%d, slots=%d): %.1fms (n_upgrades=%d)", tc.day, tc.slots, dtMs, nUps)
		if dtMs > 450.0 {
			t.Fatalf("HTTP POST /plans (slots=%d) too slow: %.1fms (expected <= 450ms)", tc.slots, dtMs)
		}
	}
}

