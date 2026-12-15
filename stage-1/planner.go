package main

import (
	"container/heap"
	"fmt"
	"math"
	"math/bits"
	"sort"
)

// PlannerRunningPackage describes one currently running package on a deployment.
type PlannerRunningPackage struct {
	Package       string
	Version       string
	ParsedVersion Version
}

// PlannerDeployment is a read-only snapshot of a deployment passed to ComputePlan.
type PlannerDeployment struct {
	DeploymentID string
	TeamID       string
	Criticality  int
	Windows      []int
	Packages     map[string]PlannerRunningPackage
	LastScanDay  *int64
}

func (d *PlannerDeployment) HasWindow(day int64) bool {
	w := int(day % 7)
	for _, x := range d.Windows {
		if x == w {
			return true
		}
	}
	return false
}

func (d *PlannerDeployment) windowMask() uint8 {
	var m uint8
	for _, w := range d.Windows {
		if w >= 0 && w < 7 {
			m |= uint8(1) << uint(w)
		}
	}
	return m
}

// PlannerAdvisory is a read-only snapshot of an advisory passed to ComputePlan.
type PlannerAdvisory struct {
	AdvisoryID   string
	Package      string
	ParsedRanges []ParsedRange
	Severity     int
	Likelihood   int
	PublishedDay int64
	ExploitedDay *int64
}

func (a *PlannerAdvisory) MatchesVersion(v Version) bool {
	for _, r := range a.ParsedRanges {
		if r.Contains(v) {
			return true
		}
	}
	return false
}

// PlannerExposure is a read-only snapshot of an open exposure passed to ComputePlan.
type PlannerExposure struct {
	DeploymentID  string
	AdvisoryID    string
	Package       string
	Version       string
	ParsedVersion Version
	OpenedDay     int64
	FixBy         int64
}

// PlanInput contains a complete, read-only view of the fleet state for POST /plans.
type PlanInput struct {
	Day           int64
	Slots         int
	Deployments   map[string]PlannerDeployment
	Advisories    map[string]PlannerAdvisory
	AdvisoriesByP map[string][]PlannerAdvisory
	Releases      map[string][]ParsedRelease // sorted oldest to newest by ParsedVersion
	OpenExposures []PlannerExposure
}

// Planner tuning constants validated across 8 synthetic quarter regimes.
const (
	plannerSlotHorizon   = 8    // Covers today (d=0) + full mod-7 cycle including 1/wk next window (d=7)
	plannerEvalHorizon   = 16   // Multi-day trajectory evaluation horizon (days)
	plannerDiscountGamma = 0.98 // Mild rolling-horizon daily discount factor
	plannerLikelihoodTau = 45.0 // Per-mille daily exploitation hazard timescale
	plannerScaleInt      = 100  // Exact integer scaling factor for cycle-free MCF
	plannerNegInf        = -(int64(1) << 58)
	maxBitmaskWords      = 16
	maxBitmaskAdvisories = maxBitmaskWords * 64 // 1,024 advisories per single package (> 600 spec ceiling)
)

// advMask is a stack-allocated 1,024-bit bitmask supporting O(1) map keys and hardware TrailingZeros64.
type advMask [maxBitmaskWords]uint64

func (m *advMask) xorBit(j int) {
	m[j>>6] ^= uint64(1) << (uint(j) & 63)
}

func (m advMask) isZero(nWords int) bool {
	for i := 0; i < nWords; i++ {
		if m[i] != 0 {
			return false
		}
	}
	return true
}

func maskAndNot(a, b advMask, nWords int) (advMask, bool) {
	var out advMask
	nonZero := false
	for i := 0; i < nWords; i++ {
		w := a[i] &^ b[i]
		out[i] = w
		if w != 0 {
			nonZero = true
		}
	}
	return out, nonZero
}

type maskVerOption struct {
	mask   advMask
	verStr string
}

type idxInterval struct {
	lo int
	hi int
}

type fastPkgInfo struct {
	rels         []ParsedRelease
	verToIdx     map[string]int
	advisories   []PlannerAdvisory
	advIdxByID   map[string]int
	nWords       int
	exposedMasks []advMask
	cleanAfter   []string
	hasClean     []bool
	advSuffix    [][plannerEvalHorizon + 1]float64
	advSLA       []int
	maskCache    map[int][]maskVerOption
}

func buildFastPkgInfos(
	in *PlanInput,
	activePkgs map[string]struct{},
	gammas *[plannerEvalHorizon]float64,
) (map[string]*fastPkgInfo, bool) {
	out := make(map[string]*fastPkgInfo, len(activePkgs))
	for pkg := range activePkgs {
		rels := in.Releases[pkg]
		if len(rels) < 2 {
			continue
		}
		rawAdvs := in.AdvisoriesByP[pkg]
		if len(rawAdvs) == 0 {
			continue
		}
		if len(rawAdvs) > maxBitmaskAdvisories {
			return nil, false
		}

		// Sort advisories deterministically by AdvisoryID so bit assignments are 100% map-seed independent.
		advs := make([]PlannerAdvisory, len(rawAdvs))
		copy(advs, rawAdvs)
		sort.Slice(advs, func(i, j int) bool {
			return advs[i].AdvisoryID < advs[j].AdvisoryID
		})

		nRels := len(rels)
		nAdvs := len(advs)
		nWords := (nAdvs + 63) >> 6

		verToIdx := make(map[string]int, nRels)
		for idx, r := range rels {
			verToIdx[r.Version] = idx
		}

		diffXor := make([]advMask, nRels+1)
		advIdxByID := make(map[string]int, nAdvs)
		advSuffix := make([][plannerEvalHorizon + 1]float64, nAdvs)
		advSLA := make([]int, nAdvs)

		var intervalsBuf [12]idxInterval
		for j := 0; j < nAdvs; j++ {
			adv := &advs[j]
			advIdxByID[adv.AdvisoryID] = j
			advSLA[j] = int(FixByOffset(adv.Severity))

			ivSlice := intervalsBuf[:0]
			for _, rng := range adv.ParsedRanges {
				lo := 0
				if rng.HasIntroduced {
					intr := rng.Introduced
					lo = sort.Search(nRels, func(i int) bool {
						return rels[i].ParsedVersion.Compare(intr) >= 0
					})
				}
				hi := nRels
				if rng.HasFixed {
					fix := rng.Fixed
					hi = sort.Search(nRels, func(i int) bool {
						return rels[i].ParsedVersion.Compare(fix) >= 0
					})
				}
				if lo < hi {
					ivSlice = append(ivSlice, idxInterval{lo: lo, hi: hi})
				}
			}
			if len(ivSlice) > 0 {
				if len(ivSlice) > 1 {
					sort.Slice(ivSlice, func(a, b int) bool {
						if ivSlice[a].lo != ivSlice[b].lo {
							return ivSlice[a].lo < ivSlice[b].lo
						}
						return ivSlice[a].hi < ivSlice[b].hi
					})
					mergedLen := 1
					for k := 1; k < len(ivSlice); k++ {
						cur := ivSlice[k]
						prev := &ivSlice[mergedLen-1]
						if cur.lo <= prev.hi {
							if cur.hi > prev.hi {
								prev.hi = cur.hi
							}
						} else {
							ivSlice[mergedLen] = cur
							mergedLen++
						}
					}
					ivSlice = ivSlice[:mergedLen]
				}
				for _, iv := range ivSlice {
					diffXor[iv.lo].xorBit(j)
					diffXor[iv.hi].xorBit(j)
				}
			}

			var suf [plannerEvalHorizon + 1]float64
			if adv.Severity > 0 {
				sev := float64(adv.Severity)
				alreadyExp := adv.ExploitedDay != nil && *adv.ExploitedDay <= in.Day
				if alreadyExp {
					s10 := sev * 10.0
					for k := plannerEvalHorizon - 1; k >= 0; k-- {
						suf[k] = suf[k+1] + s10*gammas[k]
					}
				} else {
					h := (float64(adv.Likelihood) / 1000.0) / plannerLikelihoodTau
					var traj [plannerEvalHorizon]float64
					pNotExp := 1.0
					for k := 0; k < plannerEvalHorizon; k++ {
						if k > 0 {
							pNotExp *= (1.0 - h)
						}
						traj[k] = sev * (1.0 + 9.0*(1.0-pNotExp)) * gammas[k]
					}
					for k := plannerEvalHorizon - 1; k >= 0; k-- {
						suf[k] = suf[k+1] + traj[k]
					}
				}
			}
			advSuffix[j] = suf
		}

		exposedMasks := make([]advMask, nRels)
		var cur advMask
		for r := 0; r < nRels; r++ {
			for w := 0; w < nWords; w++ {
				cur[w] ^= diffXor[r][w]
			}
			exposedMasks[r] = cur
		}

		// Precompute oldest completely clean release (exposedMask == 0) strictly after index r:
		// closes 100% of open advisories on pkg in 1 slot while avoiding unnecessary jumps into
		// bleeding-edge releases that could harbor future undiscovered unfixed regressions.
		cleanAfter := make([]string, nRels)
		hasClean := make([]bool, nRels)
		nextClean := ""
		haveNextClean := false
		for r := nRels - 1; r >= 0; r-- {
			if haveNextClean {
				cleanAfter[r] = nextClean
				hasClean[r] = true
			}
			if exposedMasks[r].isZero(nWords) {
				nextClean = rels[r].Version
				haveNextClean = true
			}
		}

		out[pkg] = &fastPkgInfo{
			rels:         rels,
			verToIdx:     verToIdx,
			advisories:   advs,
			advIdxByID:   advIdxByID,
			nWords:       nWords,
			exposedMasks: exposedMasks,
			cleanAfter:   cleanAfter,
			hasClean:     hasClean,
			advSuffix:    advSuffix,
			advSLA:       advSLA,
			maskCache:    make(map[int][]maskVerOption),
		}
	}
	return out, true
}

func (pi *fastPkgInfo) distinctMasksAfter(cIdx int) []maskVerOption {
	if cached, ok := pi.maskCache[cIdx]; ok {
		return cached
	}
	seen := make(map[advMask]struct{}, 16)
	opts := make([]maskVerOption, 0, 16)
	// Iterate from oldest to newest (r > cIdx) so each distinct advisory-exposure equivalence class
	// uses its minimum-jump representative version, preserving forward headroom against future 0-days.
	for r := cIdx + 1; r < len(pi.rels); r++ {
		m := pi.exposedMasks[r]
		if _, dup := seen[m]; !dup {
			seen[m] = struct{}{}
			opts = append(opts, maskVerOption{
				mask:   m,
				verStr: pi.rels[r].Version,
			})
		}
	}
	pi.maskCache[cIdx] = opts
	return opts
}

type depPkgKey struct {
	dep string
	pkg string
}

type depPkgPair struct {
	did     string
	pkg     string
	winMask uint8
	crit    int
	runVer  string
	exps    []PlannerExposure
}

type firstCand struct {
	score    float64
	did      string
	pkg      string
	verStr   string
	isClean  bool
	closedM  advMask
	openedM  advMask
	pair     *depPkgPair
}

type mcfItem struct {
	did           string
	pkg           string
	verStr        string
	gains         [plannerSlotHorizon]int64
	validDays     [plannerSlotHorizon]int
	nValidDays    int
	maxGain       int64
	inWindowToday bool
}

type moveEdge struct {
	negDelta int64
	itemIdx  int
}

type moveHeap []moveEdge

func (h moveHeap) Len() int { return len(h) }
func (h moveHeap) Less(i, j int) bool {
	if h[i].negDelta != h[j].negDelta {
		return h[i].negDelta < h[j].negDelta
	}
	return h[i].itemIdx < h[j].itemIdx
}
func (h moveHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *moveHeap) Push(x any)   { *h = append(*h, x.(moveEdge)) }
func (h *moveHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	*h = old[:n-1]
	return item
}

// ComputePlan selects up to in.Slots upgrades for in.Day using an 8-day Rolling-Horizon
// Min-Cost Flow + Interval-Compressed Package Bitmask policy that jointly optimizes:
//   - Multi-advisory target version selection & regression/trap avoidance per (deployment, package),
//   - Maintenance window gap lookahead across the full mod-7 cycle (d = 0..7),
//   - Exact fix_by 5x overdue penalty cliffs over a 16-day evaluation horizon,
//   - Expected 10x exploitation risk from advisory Likelihood (per mille),
//   - Multi-day slot congestion shadow prices under tight slot budgets,
// while guaranteeing 100% deterministic output and §1 Rules 3 & 4 compliance.
func ComputePlan(in PlanInput) []Upgrade {
	if in.Slots <= 0 || len(in.OpenExposures) == 0 {
		return []Upgrade{}
	}

	// Pre-extract lightweight deployment metadata once (300 deployments vs 32,000 exposures)
	// and allocate depPkgPair structs from a contiguous arena to minimize GC pressure.
	type depMeta struct {
		winMask uint8
		crit    int
		pkgs    map[string]PlannerRunningPackage
	}
	depMetaMap := make(map[string]depMeta, len(in.Deployments))
	for id, dep := range in.Deployments {
		wm := dep.windowMask()
		if wm != 0 && len(dep.Packages) > 0 {
			depMetaMap[id] = depMeta{
				winMask: wm,
				crit:    dep.Criticality,
				pkgs:    dep.Packages,
			}
		}
	}

	estPairs := len(in.Deployments) * 30
	if len(in.OpenExposures) < estPairs {
		estPairs = len(in.OpenExposures)
	}
	pairArena := make([]depPkgPair, 0, estPairs)
	pairMap := make(map[depPkgKey]int, estPairs)
	for _, exp := range in.OpenExposures {
		key := depPkgKey{dep: exp.DeploymentID, pkg: exp.Package}
		idx, exists := pairMap[key]
		if !exists {
			dm, ok := depMetaMap[exp.DeploymentID]
			if !ok {
				continue
			}
			running, ok := dm.pkgs[exp.Package]
			if !ok {
				continue
			}
			idx = len(pairArena)
			pairArena = append(pairArena, depPkgPair{
				did:     exp.DeploymentID,
				pkg:     exp.Package,
				winMask: dm.winMask,
				crit:    dm.crit,
				runVer:  running.Version,
				exps:    make([]PlannerExposure, 0, 6),
			})
			pairMap[key] = idx
		}
		pairArena[idx].exps = append(pairArena[idx].exps, exp)
	}
	if len(pairArena) == 0 {
		return []Upgrade{}
	}

	// Sort pairs and per-pair exposures deterministically to eliminate all Go map ordering variance.
	allPairs := make([]*depPkgPair, len(pairArena))
	for i := range pairArena {
		p := &pairArena[i]
		if len(p.exps) > 1 {
			sort.Slice(p.exps, func(a, b int) bool {
				return p.exps[a].AdvisoryID < p.exps[b].AdvisoryID
			})
		}
		allPairs[i] = p
	}
	sort.Slice(allPairs, func(i, j int) bool {
		if allPairs[i].did != allPairs[j].did {
			return allPairs[i].did < allPairs[j].did
		}
		return allPairs[i].pkg < allPairs[j].pkg
	})

	wday := int(in.Day % 7)
	todayBit := uint8(1) << uint(wday)

	inWindowPairs := make([]*depPkgPair, 0, len(allPairs))
	offWindowPairs := make([]*depPkgPair, 0, len(allPairs))
	activePkgsToday := make(map[string]struct{})
	activePkgsAll := make(map[string]struct{})

	for _, p := range allPairs {
		if p.winMask == 0 {
			continue
		}
		activePkgsAll[p.pkg] = struct{}{}
		if (p.winMask & todayBit) != 0 {
			inWindowPairs = append(inWindowPairs, p)
			activePkgsToday[p.pkg] = struct{}{}
		} else {
			offWindowPairs = append(offWindowPairs, p)
		}
	}
	if len(inWindowPairs) == 0 {
		return []Upgrade{}
	}

	var gammas [plannerEvalHorizon]float64
	gPow := 1.0
	for k := 0; k < plannerEvalHorizon; k++ {
		gammas[k] = gPow
		gPow *= plannerDiscountGamma
	}

	needMCF := len(inWindowPairs) > in.Slots
	pkgsToAnalyze := activePkgsToday
	if needMCF {
		pkgsToAnalyze = activePkgsAll
	}

	infos, ok := buildFastPkgInfos(&in, pkgsToAnalyze, &gammas)
	if !ok {
		return ComputeBaselinePlan(in)
	}

	// Precompute valid days in 0..H-1 for all 128 7-bit window masks.
	var wmaskDays [128][plannerSlotHorizon]int
	var wmaskDayCount [128]int
	for wm := 1; wm < 128; wm++ {
		cnt := 0
		for d := 0; d < plannerSlotHorizon; d++ {
			bit := uint8(1) << uint((wday+d)%7)
			if (uint8(wm) & bit) != 0 {
				wmaskDays[wm][cnt] = d
				cnt++
			}
		}
		wmaskDayCount[wm] = cnt
	}

	scoreAndPickFirst := func(p *depPkgPair, dFirst int) (firstCand, bool) {
		pi, exists := infos[p.pkg]
		if !exists {
			return firstCand{}, false
		}
		cIdx, exists := pi.verToIdx[p.runVer]
		if !exists || cIdx >= len(pi.rels)-1 {
			return firstCand{}, false
		}
		crit := float64(p.crit)

		// O(1) Dominant fast path: newest clean version (exposedMask == 0) closes all open advisories and opens 0.
		if pi.hasClean[cIdx] {
			tot := 0.0
			for _, e := range p.exps {
				j, ok := pi.advIdxByID[e.AdvisoryID]
				if !ok {
					continue
				}
				suf := &pi.advSuffix[j]
				sp := int(e.FixBy - in.Day + 1)
				if sp < dFirst {
					sp = dFirst
				} else if sp > plannerEvalHorizon {
					sp = plannerEvalHorizon
				}
				tot += suf[dFirst] + 4.0*suf[sp]
			}
			return firstCand{
				score:   crit * tot,
				did:     p.did,
				pkg:     p.pkg,
				verStr:  pi.cleanAfter[cIdx],
				isClean: true,
				pair:    p,
			}, true
		}

		// General multi-advisory bitmask evaluation when every newer release still touches >=1 advisory.
		opts := pi.distinctMasksAfter(cIdx)
		currMask := pi.exposedMasks[cIdx]
		nWords := pi.nWords

		valByBit := make(map[int]float64, len(p.exps))
		for _, e := range p.exps {
			j, ok := pi.advIdxByID[e.AdvisoryID]
			if !ok {
				continue
			}
			suf := &pi.advSuffix[j]
			sp := int(e.FixBy - in.Day + 1)
			if sp < dFirst {
				sp = dFirst
			} else if sp > plannerEvalHorizon {
				sp = plannerEvalHorizon
			}
			valByBit[j] = crit * (suf[dFirst] + 4.0*suf[sp])
		}

		bestSc := -1e30
		bestVer := ""
		haveBest := false
		var bestCM, bestOM advMask

		for _, opt := range opts {
			cm, hasClosed := maskAndNot(currMask, opt.mask, nWords)
			if !hasClosed {
				continue // Rule 4: never consider a target version that closes 0 currently open exposures
			}
			om, hasOpened := maskAndNot(opt.mask, currMask, nWords)

			sc := 0.0
			for w := 0; w < nWords; w++ {
				word := cm[w]
				base := w << 6
				for word != 0 {
					tz := bits.TrailingZeros64(word)
					sc += valByBit[base+tz]
					word &= word - 1
				}
			}
			if hasOpened {
				for w := 0; w < nWords; w++ {
					word := om[w]
					base := w << 6
					for word != 0 {
						tz := bits.TrailingZeros64(word)
						j := base + tz
						suf := &pi.advSuffix[j]
						sp := dFirst + pi.advSLA[j] + 1
						if sp > plannerEvalHorizon {
							sp = plannerEvalHorizon
						}
						sc -= crit * (suf[dFirst] + 4.0*suf[sp])
						word &= word - 1
					}
				}
			}

			if !haveBest || sc > bestSc || (sc == bestSc && opt.verStr < bestVer) {
				haveBest = true
				bestSc = sc
				bestVer = opt.verStr
				bestCM = cm
				bestOM = om
			}
		}

		if !haveBest {
			return firstCand{}, false
		}
		return firstCand{
			score:   bestSc,
			did:     p.did,
			pkg:     p.pkg,
			verStr:  bestVer,
			isClean: false,
			closedM: bestCM,
			openedM: bestOM,
			pair:    p,
		}, true
	}

	sortFirstCands := func(cands []firstCand) {
		sort.Slice(cands, func(i, j int) bool {
			if cands[i].score != cands[j].score {
				return cands[i].score > cands[j].score
			}
			if cands[i].did != cands[j].did {
				return cands[i].did < cands[j].did
			}
			if cands[i].pkg != cands[j].pkg {
				return cands[i].pkg < cands[j].pkg
			}
			return cands[i].verStr < cands[j].verStr
		})
	}

	inCands := make([]firstCand, 0, len(inWindowPairs))
	for _, p := range inWindowPairs {
		if fc, ok := scoreAndPickFirst(p, 0); ok {
			inCands = append(inCands, fc)
		}
	}
	if len(inCands) == 0 {
		return []Upgrade{}
	}
	sortFirstCands(inCands)

	// Fast path: if all fixable in-window pairs fit in today's slots, Rule 4 mandates taking all of them!
	if len(inCands) <= in.Slots {
		upgrades := make([]Upgrade, len(inCands))
		for i, c := range inCands {
			upgrades[i] = Upgrade{
				DeploymentID: c.did,
				Package:      c.pkg,
				Version:      c.verStr,
			}
		}
		return upgrades
	}

	// ========================================================================
	// Slot-Constrained Regime: 8-Day Rolling-Horizon Min-Cost Flow
	// ========================================================================
	const H = plannerSlotHorizon
	slots := in.Slots
	stride := (slots + 63) / 64 // stride == 1 for slots <= 64 (exact unit-capacity MCF)

	inLimit := slots + H*slots
	if stride > 1 {
		inLimit = slots + 2*slots
	}
	if inLimit > len(inCands) {
		inLimit = len(inCands)
	}
	topInCands := inCands[:inLimit]
	overflowInCands := inCands[inLimit:]

	offCands := make([]firstCand, 0, len(offWindowPairs))
	for _, p := range offWindowPairs {
		if wmaskDayCount[p.winMask] == 0 {
			continue
		}
		dFirst := wmaskDays[p.winMask][0]
		if fc, ok := scoreAndPickFirst(p, dFirst); ok && fc.score > 0 {
			offCands = append(offCands, fc)
		}
	}
	sortFirstCands(offCands)
	offLimit := (H - 1) * slots
	if len(offCands) > offLimit {
		offCands = offCands[:offLimit]
	}
	if stride > 1 && len(offCands) > 0 {
		strided := make([]firstCand, 0, (len(offCands)+stride-1)/stride)
		for i := 0; i < len(offCands); i += stride {
			strided = append(strided, offCands[i])
		}
		offCands = strided
	}

	type sufSplit struct {
		suf *[plannerEvalHorizon + 1]float64
		sp  int
	}

	fleetItems := make([]mcfItem, 0, len(topInCands)+len(offCands))
	buildItem := func(fc *firstCand, inToday bool) {
		p := fc.pair
		pi := infos[p.pkg]
		nValid := wmaskDayCount[p.winMask]
		vdays := wmaskDays[p.winMask]
		crit := float64(p.crit)

		var item mcfItem
		item.did = fc.did
		item.pkg = fc.pkg
		item.verStr = fc.verStr
		item.validDays = vdays
		item.nValidDays = nValid
		item.inWindowToday = inToday
		for d := 0; d < H; d++ {
			item.gains[d] = plannerNegInf
		}
		maxG := plannerNegInf

		if fc.isClean {
			closedSufs := make([]sufSplit, 0, len(p.exps))
			for _, e := range p.exps {
				j, ok := pi.advIdxByID[e.AdvisoryID]
				if !ok {
					continue
				}
				sp := int(e.FixBy - in.Day + 1)
				if sp < 0 {
					sp = 0
				} else if sp > plannerEvalHorizon {
					sp = plannerEvalHorizon
				}
				closedSufs = append(closedSufs, sufSplit{suf: &pi.advSuffix[j], sp: sp})
			}
			for vi := 0; vi < nValid; vi++ {
				d := vdays[vi]
				tot := 0.0
				for _, cs := range closedSufs {
					spIdx := cs.sp
					if d > spIdx {
						spIdx = d
					}
					tot += cs.suf[d] + 4.0*cs.suf[spIdx]
				}
				gi := int64(math.Round(crit * tot * plannerScaleInt))
				item.gains[d] = gi
				if gi > maxG {
					maxG = gi
				}
			}
		} else {
			nWords := pi.nWords
			expByBit := make(map[int]sufSplit, len(p.exps))
			for _, e := range p.exps {
				j, ok := pi.advIdxByID[e.AdvisoryID]
				if !ok {
					continue
				}
				sp := int(e.FixBy - in.Day + 1)
				if sp < 0 {
					sp = 0
				} else if sp > plannerEvalHorizon {
					sp = plannerEvalHorizon
				}
				expByBit[j] = sufSplit{suf: &pi.advSuffix[j], sp: sp}
			}

			closedSufs := make([]sufSplit, 0, len(p.exps))
			for w := 0; w < nWords; w++ {
				word := fc.closedM[w]
				base := w << 6
				for word != 0 {
					tz := bits.TrailingZeros64(word)
					if cs, ok := expByBit[base+tz]; ok {
						closedSufs = append(closedSufs, cs)
					}
					word &= word - 1
				}
			}

			openedSufs := make([]sufSplit, 0, 4)
			for w := 0; w < nWords; w++ {
				word := fc.openedM[w]
				base := w << 6
				for word != 0 {
					tz := bits.TrailingZeros64(word)
					j := base + tz
					openedSufs = append(openedSufs, sufSplit{suf: &pi.advSuffix[j], sp: pi.advSLA[j]})
					word &= word - 1
				}
			}

			for vi := 0; vi < nValid; vi++ {
				d := vdays[vi]
				tot := 0.0
				for _, cs := range closedSufs {
					spIdx := cs.sp
					if d > spIdx {
						spIdx = d
					}
					tot += cs.suf[d] + 4.0*cs.suf[spIdx]
				}
				for _, os := range openedSufs {
					nsp := d + os.sp + 1
					if nsp > plannerEvalHorizon {
						nsp = plannerEvalHorizon
					}
					tot -= os.suf[d] + 4.0*os.suf[nsp]
				}
				gi := int64(math.Round(crit * tot * plannerScaleInt))
				item.gains[d] = gi
				if gi > maxG {
					maxG = gi
				}
			}
		}

		item.maxGain = maxG
		fleetItems = append(fleetItems, item)
	}

	for i := range topInCands {
		buildItem(&topInCands[i], true)
	}
	for i := range offCands {
		buildItem(&offCands[i], false)
	}

	const unassignedBucket = H
	var capByDay [H]int
	var order []int
	if stride == 1 {
		for d := 0; d < H; d++ {
			capByDay[d] = slots
		}
		order = make([]int, len(fleetItems))
		for i := range fleetItems {
			order[i] = i
		}
	} else {
		scaledCap := slots / stride
		if scaledCap < 1 {
			scaledCap = 1
		}
		for d := 0; d < H; d++ {
			capByDay[d] = scaledCap
		}
		order = make([]int, 0, len(topInCands)/stride+len(offCands)+2)
		inCount := len(topInCands)
		for i := 0; i < inCount; i += stride {
			order = append(order, i)
		}
		for i := inCount; i < len(fleetItems); i++ {
			order = append(order, i)
		}
	}

	sort.Slice(order, func(i, j int) bool {
		a := &fleetItems[order[i]]
		b := &fleetItems[order[j]]
		if a.maxGain != b.maxGain {
			return a.maxGain > b.maxGain
		}
		if a.did != b.did {
			return a.did < b.did
		}
		if a.pkg != b.pkg {
			return a.pkg < b.pkg
		}
		return a.verStr < b.verStr
	})

	assignedDay := make([]int, len(fleetItems))
	for i := range assignedDay {
		assignedDay[i] = unassignedBucket
	}
	var dayCounts [H]int
	var heaps [H][H + 1]moveHeap

	pushItemEdges := func(itemIdx int, a int) {
		it := &fleetItems[itemIdx]
		ga := it.gains[a]
		for vi := 0; vi < it.nValidDays; vi++ {
			b := it.validDays[vi]
			if b != a {
				heap.Push(&heaps[a][b], moveEdge{negDelta: ga - it.gains[b], itemIdx: itemIdx})
			}
		}
		heap.Push(&heaps[a][unassignedBucket], moveEdge{negDelta: ga, itemIdx: itemIdx})
	}

	topMove := func(a, b int) (int64, int) {
		hp := &heaps[a][b]
		for hp.Len() > 0 {
			top := (*hp)[0]
			if assignedDay[top.itemIdx] == a {
				return -top.negDelta, top.itemIdx
			}
			heap.Pop(hp)
		}
		return plannerNegInf, -1
	}

	treeDirty := false
	var maxTailGain [H]int64
	var nextHopDay [H]int
	var nextHopItem [H]int
	for d := 0; d < H; d++ {
		nextHopDay[d] = -1
		nextHopItem[d] = -1
	}

	rebuildSinkTree := func() {
		var val [H + 1]int64
		var nhDay [H + 1]int
		var nhItem [H + 1]int
		for d := 0; d <= H; d++ {
			val[d] = plannerNegInf
			nhDay[d] = -1
			nhItem[d] = -1
		}
		val[unassignedBucket] = 0
		for d := 0; d < H; d++ {
			if dayCounts[d] < capByDay[d] {
				val[d] = 0
			}
		}

		var ew [H][H + 1]int64
		var ei [H][H + 1]int
		var activeA [H]int
		nActive := 0
		for a := 0; a < H; a++ {
			for b := 0; b <= H; b++ {
				ew[a][b] = plannerNegInf
				ei[a][b] = -1
			}
			if dayCounts[a] > 0 {
				activeA[nActive] = a
				nActive++
				for b := 0; b <= H; b++ {
					if b != a {
						w, idx := topMove(a, b)
						ew[a][b] = w
						ei[a][b] = idx
					}
				}
			}
		}

		halfNeg := plannerNegInf / 2
		for pass := 0; pass < H; pass++ {
			changed := false
			for ai := 0; ai < nActive; ai++ {
				a := activeA[ai]
				bestV := val[a]
				bestB := nhDay[a]
				bestI := nhItem[a]
				for b := 0; b <= H; b++ {
					w := ew[a][b]
					if w > halfNeg && val[b] > halfNeg {
						cand := w + val[b]
						if cand > bestV {
							curChk := b
							cyc := false
							for steps := 0; curChk != -1 && curChk < H && steps <= H; steps++ {
								if curChk == a {
									cyc = true
									break
								}
								curChk = nhDay[curChk]
							}
							if !cyc {
								bestV = cand
								bestB = b
								bestI = ei[a][b]
								changed = true
							}
						}
					}
				}
				val[a] = bestV
				nhDay[a] = bestB
				nhItem[a] = bestI
			}
			if !changed {
				break
			}
		}

		for d := 0; d < H; d++ {
			maxTailGain[d] = val[d]
			nextHopDay[d] = nhDay[d]
			nextHopItem[d] = nhItem[d]
		}
		treeDirty = false
	}

	type pendingMove struct {
		itemIdx int
		targetD int
	}
	var movesBuf [H + 2]pendingMove
	halfNeg := plannerNegInf / 2

	for _, itemIdx := range order {
		it := &fleetItems[itemIdx]
		if treeDirty {
			rebuildSinkTree()
		}

		bestTotal := int64(0)
		bestStartD := -1
		for vi := 0; vi < it.nValidDays; vi++ {
			d := it.validDays[vi]
			tg := maxTailGain[d]
			if tg > halfNeg {
				tot := it.gains[d] + tg
				if tot > bestTotal {
					bestTotal = tot
					bestStartD = d
				}
			}
		}
		if bestStartD == -1 {
			continue
		}

		moves := movesBuf[:0]
		moves = append(moves, pendingMove{itemIdx: itemIdx, targetD: bestStartD})
		curD := bestStartD
		visitedMask := uint16(1) << uint(curD)
		for nextHopDay[curD] != -1 {
			nb := nextHopDay[curD]
			mvI := nextHopItem[curD]
			moves = append(moves, pendingMove{itemIdx: mvI, targetD: nb})
			if nb == unassignedBucket || (visitedMask&(uint16(1)<<uint(nb))) != 0 {
				curD = nb
				break
			}
			visitedMask |= uint16(1) << uint(nb)
			curD = nb
		}

		if curD != unassignedBucket {
			dayCounts[curD]++
		}
		for _, mv := range moves {
			assignedDay[mv.itemIdx] = mv.targetD
			if mv.targetD != unassignedBucket {
				pushItemEdges(mv.itemIdx, mv.targetD)
			}
		}
		if len(moves) > 1 || (curD != unassignedBucket && dayCounts[curD] >= capByDay[curD]) {
			treeDirty = true
		}
	}
	if treeDirty {
		rebuildSinkTree()
	}

	type rankedUpgrade struct {
		score  int64
		did    string
		pkg    string
		verStr string
	}
	sortRanked := func(list []rankedUpgrade) {
		sort.Slice(list, func(i, j int) bool {
			if list[i].score != list[j].score {
				return list[i].score > list[j].score
			}
			if list[i].did != list[j].did {
				return list[i].did < list[j].did
			}
			if list[i].pkg != list[j].pkg {
				return list[i].pkg < list[j].pkg
			}
			return list[i].verStr < list[j].verStr
		})
	}

	outRanked := make([]rankedUpgrade, 0, slots)
	selected := make([]bool, len(fleetItems))
	if stride == 1 {
		for idx := range fleetItems {
			if fleetItems[idx].inWindowToday && assignedDay[idx] == 0 {
				selected[idx] = true
				outRanked = append(outRanked, rankedUpgrade{
					score:  fleetItems[idx].gains[0],
					did:    fleetItems[idx].did,
					pkg:    fleetItems[idx].pkg,
					verStr: fleetItems[idx].verStr,
				})
			}
		}
	}

	// Rule 4 guarantee & strided marginal selection: score remaining in-window items using exact converged shadow prices.
	if len(outRanked) < slots {
		remaining := make([]rankedUpgrade, 0, len(topInCands))
		for idx := range fleetItems {
			it := &fleetItems[idx]
			if !it.inWindowToday || selected[idx] {
				continue
			}
			alt := int64(0)
			for vi := 0; vi < it.nValidDays; vi++ {
				d := it.validDays[vi]
				if d >= 1 && maxTailGain[d] > halfNeg {
					vAlt := it.gains[d] + maxTailGain[d]
					if vAlt > alt {
						alt = vAlt
					}
				}
			}
			remaining = append(remaining, rankedUpgrade{
				score:  it.gains[0] - alt,
				did:    it.did,
				pkg:    it.pkg,
				verStr: it.verStr,
			})
		}
		sortRanked(remaining)
		need := slots - len(outRanked)
		if need > len(remaining) {
			need = len(remaining)
		}
		outRanked = append(outRanked, remaining[:need]...)

		if len(outRanked) < slots && len(overflowInCands) > 0 {
			need2 := slots - len(outRanked)
			if need2 > len(overflowInCands) {
				need2 = len(overflowInCands)
			}
			for i := 0; i < need2; i++ {
				oc := &overflowInCands[i]
				outRanked = append(outRanked, rankedUpgrade{
					score:  int64(math.Round(oc.score * plannerScaleInt)),
					did:    oc.did,
					pkg:    oc.pkg,
					verStr: oc.verStr,
				})
			}
		}
	}

	sortRanked(outRanked)
	if len(outRanked) > slots {
		outRanked = outRanked[:slots]
	}
	upgrades := make([]Upgrade, len(outRanked))
	for i, r := range outRanked {
		upgrades[i] = Upgrade{
			DeploymentID: r.did,
			Package:      r.pkg,
			Version:      r.verStr,
		}
	}
	return upgrades
}

type baselineCandidate struct {
	deploymentID  string
	advisoryID    string
	pkg           string
	targetVersion string
	weight        int64
}

// ComputeBaselinePlan implements the exact §14 starting policy.
func ComputeBaselinePlan(in PlanInput) []Upgrade {
	if in.Slots <= 0 {
		return []Upgrade{}
	}

	candidates := make([]baselineCandidate, 0, len(in.OpenExposures))
	for _, exp := range in.OpenExposures {
		dep, ok := in.Deployments[exp.DeploymentID]
		if !ok || !dep.HasWindow(in.Day) {
			continue
		}
		adv, ok := in.Advisories[exp.AdvisoryID]
		if !ok {
			continue
		}
		running, ok := dep.Packages[exp.Package]
		if !ok {
			continue
		}
		rels := in.Releases[exp.Package]
		var targetVer string
		found := false
		for _, rel := range rels {
			if rel.ParsedVersion.Compare(running.ParsedVersion) <= 0 {
				continue
			}
			if !adv.MatchesVersion(rel.ParsedVersion) {
				targetVer = rel.Version
				found = true
				break
			}
		}
		if !found {
			continue
		}

		w := ComputeExposureWeight(dep.Criticality, adv.Severity, adv.ExploitedDay, exp.FixBy, in.Day)
		candidates = append(candidates, baselineCandidate{
			deploymentID:  exp.DeploymentID,
			advisoryID:    exp.AdvisoryID,
			pkg:           exp.Package,
			targetVersion: targetVer,
			weight:        w,
		})
	}

	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].weight != candidates[j].weight {
			return candidates[i].weight > candidates[j].weight
		}
		if candidates[i].deploymentID != candidates[j].deploymentID {
			return candidates[i].deploymentID < candidates[j].deploymentID
		}
		return candidates[i].advisoryID < candidates[j].advisoryID
	})

	seen := make(map[depPkgKey]struct{}, in.Slots)
	upgrades := make([]Upgrade, 0, minInt(in.Slots, len(candidates)))

	for _, c := range candidates {
		if len(upgrades) >= in.Slots {
			break
		}
		key := depPkgKey{dep: c.deploymentID, pkg: c.pkg}
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		upgrades = append(upgrades, Upgrade{
			DeploymentID: c.deploymentID,
			Package:      c.pkg,
			Version:      c.targetVersion,
		})
	}
	return upgrades
}

// ValidatePlan verifies §1 Rules 3 and 4 AND verifies every emitted upgrade closes >=1 open exposure.
func ValidatePlan(in PlanInput, upgrades []Upgrade) error {
	if len(upgrades) > in.Slots {
		return fmt.Errorf("plan has %d upgrades, exceeds slots %d", len(upgrades), in.Slots)
	}
	used := make(map[depPkgKey]Version, len(upgrades))
	for _, u := range upgrades {
		dep, ok := in.Deployments[u.DeploymentID]
		if !ok {
			return fmt.Errorf("unknown deployment %q in plan", u.DeploymentID)
		}
		if !dep.HasWindow(in.Day) {
			return fmt.Errorf("deployment %q window does not include day %d", u.DeploymentID, in.Day)
		}
		running, ok := dep.Packages[u.Package]
		if !ok {
			return fmt.Errorf("deployment %q does not run package %q", u.DeploymentID, u.Package)
		}
		key := depPkgKey{dep: u.DeploymentID, pkg: u.Package}
		if _, dup := used[key]; dup {
			return fmt.Errorf("duplicate upgrade for (%q, %q)", u.DeploymentID, u.Package)
		}
		var targetParsed Version
		released := false
		for _, rel := range in.Releases[u.Package] {
			if rel.Version == u.Version {
				targetParsed = rel.ParsedVersion
				released = true
				break
			}
		}
		if !released {
			return fmt.Errorf("upgrade target (%q, %q) is not released", u.Package, u.Version)
		}
		if targetParsed.Compare(running.ParsedVersion) <= 0 {
			return fmt.Errorf("upgrade target %s is not newer than running %s", u.Version, running.Version)
		}
		// Verify upgrade actually closes at least 1 currently open exposure on (DeploymentID, Package).
		closesAny := false
		for _, exp := range in.OpenExposures {
			if exp.DeploymentID == u.DeploymentID && exp.Package == u.Package {
				if adv, ok := in.Advisories[exp.AdvisoryID]; ok && !adv.MatchesVersion(targetParsed) {
					closesAny = true
					break
				}
			}
		}
		if !closesAny {
			return fmt.Errorf("upgrade (%s, %s -> %s) closes 0 open exposures", u.DeploymentID, u.Package, u.Version)
		}
		used[key] = targetParsed
	}

	// Rule 4: fewer than slots upgrades only when no further upgrade allowed by Rule 3
	// would close an open exposure.
	if len(upgrades) < in.Slots {
		for _, exp := range in.OpenExposures {
			key := depPkgKey{dep: exp.DeploymentID, pkg: exp.Package}
			if _, alreadyUpgraded := used[key]; alreadyUpgraded {
				continue
			}
			dep, ok := in.Deployments[exp.DeploymentID]
			if !ok || !dep.HasWindow(in.Day) {
				continue
			}
			adv, ok := in.Advisories[exp.AdvisoryID]
			if !ok {
				continue
			}
			running, ok := dep.Packages[exp.Package]
			if !ok {
				continue
			}
			for _, rel := range in.Releases[exp.Package] {
				if rel.ParsedVersion.Compare(running.ParsedVersion) > 0 && !adv.MatchesVersion(rel.ParsedVersion) {
					return fmt.Errorf("rule 4 violated: slot available and (%s, %s -> %s) would close %s",
						exp.DeploymentID, exp.Package, rel.Version, exp.AdvisoryID)
				}
			}
		}
	}
	return nil
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
