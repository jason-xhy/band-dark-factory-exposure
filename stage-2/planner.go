package main

import (
	"cmp"
	"container/heap"
	"fmt"
	"math"
	"math/bits"
	"slices"
	"sort"
)

// PlannerRunningPackage describes one currently running (ecosystem, package) on a deployment.
type PlannerRunningPackage struct {
	Ecosystem     string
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
	Freezes      []Freeze
	Packages     map[EcoPkg]PlannerRunningPackage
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

func (d *PlannerDeployment) IsFrozen(day int64) bool {
	for _, f := range d.Freezes {
		if f.From <= day && day <= f.Until {
			return true
		}
	}
	return false
}

func (d *PlannerDeployment) IsEligible(day int64) bool {
	return d.HasWindow(day) && !d.IsFrozen(day)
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

// freezeAwareGap computes the exact number of days until d's next patchable day
// (in window and not frozen) in [1, maxLook], using a single O(|Freezes|) bitmask pass.
func (d *PlannerDeployment) freezeAwareGap(day int64, maxLook int) int {
	wm := d.windowMask()
	if wm == 0 {
		return maxLook
	}
	var frozenMask uint64 // maxLook <= 36 <= 62
	limitDay := day + int64(maxLook)
	for _, f := range d.Freezes {
		if f.Until <= day || f.From > limitDay {
			continue
		}
		lo := int(max(int64(1), f.From-day))
		hi := int(min(int64(maxLook), f.Until-day))
		for k := lo; k <= hi; k++ {
			frozenMask |= uint64(1) << uint(k)
		}
	}
	for k := 1; k <= maxLook; k++ {
		w := uint((day + int64(k)) % 7)
		if (wm&(uint8(1)<<w)) != 0 && (frozenMask&(uint64(1)<<uint(k))) == 0 {
			return k
		}
	}
	return maxLook
}

// PlannerAdvisory is a read-only snapshot of an advisory passed to ComputePlan.
type PlannerAdvisory struct {
	AdvisoryID   string
	Ecosystem    string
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
	Ecosystem     string
	Package       string
	Version       string
	ParsedVersion Version
	OpenedDay     int64
	FixBy         int64
}

// PlanInput contains a complete, read-only view of the Stage 2 fleet state for POST /plans.
type PlanInput struct {
	Day           int64
	Slots         int
	Deployments   map[string]PlannerDeployment
	Advisories    map[string]PlannerAdvisory
	AdvisoriesByP map[EcoPkg][]PlannerAdvisory
	Releases      map[EcoPkg][]ParsedRelease // sorted oldest to newest by ParsedVersion
	OpenExposures []PlannerExposure
}

const (
	s2EvalHorizon          = 36    // Multi-day freeze-aware evaluation horizon (days)
	s2DiscountGamma        = 0.985 // Mild rolling-horizon daily discount factor
	s2LikelihoodTau        = 45.0  // Per-mille daily exploitation hazard timescale
	s2MaxBitmaskWords      = 16
	s2MaxBitmaskAdvisories = s2MaxBitmaskWords * 64 // 1,024 advisories per (ecosystem, package)
)

type s2AdvMask [s2MaxBitmaskWords]uint64

func (m *s2AdvMask) xorBit(j int) {
	m[j>>6] ^= uint64(1) << (uint(j) & 63)
}

func (m *s2AdvMask) setBit(j int) {
	m[j>>6] |= uint64(1) << (uint(j) & 63)
}

func (m s2AdvMask) isZero(nWords int) bool {
	for i := 0; i < nWords; i++ {
		if m[i] != 0 {
			return false
		}
	}
	return true
}

func s2MaskAndNot(a, b s2AdvMask, nWords int) (s2AdvMask, bool) {
	var out s2AdvMask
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

type depEcoPkg struct {
	dep string
	eco string
	pkg string
}

type sharedSlotKey struct {
	eco      string
	pkg      string
	canonVer string
}

type sharedIdxKey struct {
	eco     string
	pkg     string
	origIdx int
}

type s2IdxInterval struct {
	lo int
	hi int
}

type s2NYRelease struct {
	origIdx int
	rel     ParsedRelease
}

type s2EligDepMeta struct {
	dep PlannerDeployment
	gap int
}

type s2DepStartInfo struct {
	did   string
	exps  []PlannerExposure
	sIdx  int
	cMask s2AdvMask
}

type s2DepGain struct {
	did  string
	gain float64
}

type s2Bundle struct {
	verStr   string
	depGains []s2DepGain
}

type s2FallbackOpt struct {
	origIdx int
	verStr  string
	score   float64
}

type s2PlainAction struct {
	score   float64
	did     string
	ep      EcoPkg
	origIdx int
	verStr  string
}

type s2RemFallbackPair struct {
	bestScore float64
	dk        depEcoPkg
	fb        []s2FallbackOpt
}

type s2CELFItem struct {
	gain    float64
	tieType int // 0 = shared bundle, 1 = plain upgrade
	eco     string
	pkg     string
	did     string
	origIdx int
	verStr  string
	stamp   int
}

type s2CELFHeap []s2CELFItem

func (h s2CELFHeap) Len() int { return len(h) }

func (h s2CELFHeap) Less(i, j int) bool {
	a, b := h[i], h[j]
	if a.gain != b.gain {
		return a.gain > b.gain // Max-heap on marginal risk-reduction gain
	}
	if a.tieType != b.tieType {
		return a.tieType < b.tieType // Shared bundle (0) before plain single upgrade (1)
	}
	if a.eco != b.eco {
		return a.eco < b.eco
	}
	if a.pkg != b.pkg {
		return a.pkg < b.pkg
	}
	if a.did != b.did {
		return a.did < b.did
	}
	if a.origIdx != b.origIdx {
		return a.origIdx < b.origIdx // Prefer minimum-jump coalesced version on exact tie
	}
	return a.stamp > b.stamp
}

func (h s2CELFHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }

func (h *s2CELFHeap) Push(x any) {
	*h = append(*h, x.(s2CELFItem))
}

func (h *s2CELFHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	*h = old[:n-1]
	return item
}

func s2ClampSplit(fixBy, day int64) int {
	if fixBy < day {
		return 0
	}
	diff := fixBy - day + 1
	if diff > int64(s2EvalHorizon+1) {
		return s2EvalHorizon + 1
	}
	return int(diff)
}

func s2HorizonSum(suf *[s2EvalHorizon + 1]float64, gap, split int, alphaCong float64) float64 {
	g := min(s2EvalHorizon, gap)
	baseLock := suf[0] - suf[g]
	var overLock float64
	if split <= 0 {
		overLock = 4.0 * baseLock
	} else if split < g {
		overLock = 4.0 * (suf[split] - suf[g])
	}
	if alphaCong <= 0.0 || g >= s2EvalHorizon {
		return baseLock + overLock
	}
	baseTail := suf[g]
	spTail := max(g, min(s2EvalHorizon, split))
	overTail := 4.0 * suf[spTail]
	return (baseLock + overLock) + alphaCong*(baseTail+overTail)
}

// ComputePlan selects upgrades taking at most in.Slots slots for in.Day using a
// Freeze-Aware Lockout Horizon + Submodular CELF Shared-Bundle Policy:
//   - Precomputes each eligible deployment's exact next patchable day skipping [from, until]
//     freeze windows, integrating 1.0x unavoidable lockout risk over [0, gap-1] (including
//     exact 5x overdue jumps and 10x likelihood exploitation hazard via O(1) suffix sums)
//     plus congestion-adaptive tail risk over [gap, 36).
//   - For non-plain ecosystems (wren, heron, crane), evaluates minimum-jump candidate target
//     versions across heterogeneous running versions on eligible deployments so deployments
//     running different older versions coalesce onto a single jointly-clean shared version in
//     1 slot, selected via Cost-Effective Lazy Forward (CELF) submodular maximization with
//     free 0-slot ride-alongs and an exhaustive Stage 2 Rule 4 completion pass.
func ComputePlan(in PlanInput) []Upgrade {
	if in.Slots <= 0 || len(in.OpenExposures) == 0 {
		return []Upgrade{}
	}

	// 1. Precompute eligible deployments today and their freeze-aware lockout horizons.
	eligDeps := make(map[string]*s2EligDepMeta, len(in.Deployments))
	for id, dep := range in.Deployments {
		if dep.IsEligible(in.Day) {
			dCopy := dep
			eligDeps[id] = &s2EligDepMeta{
				dep: dCopy,
				gap: dCopy.freezeAwareGap(in.Day, s2EvalHorizon),
			}
		}
	}
	if len(eligDeps) == 0 {
		return []Upgrade{}
	}

	// 2. Group open exposures on eligible deployments by (ecosystem, package) and estimate
	//    fleet-wide weekly slot congestion ratio rho across all open exposures.
	seenPlainPairs := make(map[depEcoPkg]struct{}, min(len(in.OpenExposures), 2048))
	fleetSharedPkgs := make(map[EcoPkg]struct{}, 64)
	eligByPkg := make(map[EcoPkg]map[string][]PlannerExposure, 64)

	for _, exp := range in.OpenExposures {
		ep := EcoPkg{Ecosystem: exp.Ecosystem, Package: exp.Package}
		if exp.Ecosystem == EcoPlain {
			seenPlainPairs[depEcoPkg{dep: exp.DeploymentID, eco: exp.Ecosystem, pkg: exp.Package}] = struct{}{}
		} else {
			fleetSharedPkgs[ep] = struct{}{}
		}
		if meta, ok := eligDeps[exp.DeploymentID]; ok {
			if _, runs := meta.dep.Packages[ep]; runs {
				byDep, exists := eligByPkg[ep]
				if !exists {
					byDep = make(map[string][]PlannerExposure, 8)
					eligByPkg[ep] = byDep
				}
				byDep[exp.DeploymentID] = append(byDep[exp.DeploymentID], exp)
			}
		}
	}
	if len(eligByPkg) == 0 {
		return []Upgrade{}
	}

	estFleetSlots := float64(len(seenPlainPairs)) + 1.5*float64(len(fleetSharedPkgs))
	weeklyCap := 7.0 * float64(max(1, in.Slots))
	rho := estFleetSlots / weeklyCap
	alphaCong := 0.0
	if rho > 1.0 {
		alphaCong = min(0.80, max(0.0, 1.0-1.0/rho))
	}

	var gammas [s2EvalHorizon]float64
	gammas[0] = 1.0
	for k := 1; k < s2EvalHorizon; k++ {
		gammas[k] = gammas[k-1] * s2DiscountGamma
	}

	// Sort active (ecosystem, package) keys deterministically.
	activePkgs := make([]EcoPkg, 0, len(eligByPkg))
	for ep := range eligByPkg {
		activePkgs = append(activePkgs, ep)
	}
	slices.SortFunc(activePkgs, func(a, b EcoPkg) int {
		if c := cmp.Compare(a.Ecosystem, b.Ecosystem); c != 0 {
			return c
		}
		return cmp.Compare(a.Package, b.Package)
	})

	plainActions := make([]s2PlainAction, 0, 128)
	sharedBundles := make(map[EcoPkg]map[int]*s2Bundle, len(activePkgs))
	fallbackOptions := make(map[depEcoPkg][]s2FallbackOpt, 256)

	// 3. Per-(ecosystem, package) non-yanked interval bitmasks, suffix trajectories, and candidate scoring.
	var intervalsBuf [12]s2IdxInterval
	for _, ep := range activePkgs {
		allRels := in.Releases[ep]
		if len(allRels) == 0 {
			continue
		}
		nyRels := make([]s2NYRelease, 0, len(allRels))
		for origIdx, r := range allRels {
			if !r.Yanked {
				nyRels = append(nyRels, s2NYRelease{origIdx: origIdx, rel: r})
			}
		}
		nNY := len(nyRels)
		if nNY == 0 {
			continue
		}

		rawAdvs := in.AdvisoriesByP[ep]
		nAdvs := len(rawAdvs)
		if nAdvs == 0 {
			continue
		}
		if nAdvs > s2MaxBitmaskAdvisories {
			return ComputeBaselinePlan(in)
		}

		advs := make([]PlannerAdvisory, nAdvs)
		copy(advs, rawAdvs)
		slices.SortFunc(advs, func(a, b PlannerAdvisory) int {
			return cmp.Compare(a.AdvisoryID, b.AdvisoryID)
		})

		nWords := (nAdvs + 63) >> 6
		diffXor := make([]s2AdvMask, nNY+1)
		advIdxByID := make(map[string]int, nAdvs)
		advSuf := make([][s2EvalHorizon + 1]float64, nAdvs)
		advSLA := make([]int, nAdvs)

		for j := 0; j < nAdvs; j++ {
			adv := &advs[j]
			advIdxByID[adv.AdvisoryID] = j
			advSLA[j] = int(FixByOffset(adv.Severity))

			ivSlice := intervalsBuf[:0]
			for _, rng := range adv.ParsedRanges {
				lo := 0
				if rng.HasIntroduced {
					intr := rng.Introduced
					lo = sort.Search(nNY, func(i int) bool {
						return nyRels[i].rel.ParsedVersion.Compare(intr) >= 0
					})
				}
				hi := nNY
				if rng.HasFixed {
					fix := rng.Fixed
					hi = sort.Search(nNY, func(i int) bool {
						return nyRels[i].rel.ParsedVersion.Compare(fix) >= 0
					})
				}
				if lo < hi {
					ivSlice = append(ivSlice, s2IdxInterval{lo: lo, hi: hi})
				}
			}
			if len(ivSlice) > 0 {
				if len(ivSlice) > 1 {
					slices.SortFunc(ivSlice, func(a, b s2IdxInterval) int {
						if a.lo != b.lo {
							return cmp.Compare(a.lo, b.lo)
						}
						return cmp.Compare(a.hi, b.hi)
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

			var suf [s2EvalHorizon + 1]float64
			if adv.Severity > 0 {
				sev := float64(adv.Severity)
				alreadyExp := adv.ExploitedDay != nil && *adv.ExploitedDay <= in.Day
				if alreadyExp {
					for k := s2EvalHorizon - 1; k >= 0; k-- {
						suf[k] = suf[k+1] + sev*10.0*gammas[k]
					}
				} else {
					h := (float64(adv.Likelihood) / 1000.0) / s2LikelihoodTau
					var traj [s2EvalHorizon]float64
					pNot := 1.0
					for k := 0; k < s2EvalHorizon; k++ {
						if k > 0 {
							pNot *= (1.0 - h)
						}
						traj[k] = sev * (1.0 + 9.0*(1.0-pNot)) * gammas[k]
					}
					for k := s2EvalHorizon - 1; k >= 0; k-- {
						suf[k] = suf[k+1] + traj[k]
					}
				}
			}
			advSuf[j] = suf
		}

		exposedMasks := make([]s2AdvMask, nNY)
		var curMask s2AdvMask
		for rIdx := 0; rIdx < nNY; rIdx++ {
			for w := 0; w < nWords; w++ {
				curMask[w] ^= diffXor[rIdx][w]
			}
			exposedMasks[rIdx] = curMask
		}

		byDep := eligByPkg[ep]
		dids := make([]string, 0, len(byDep))
		for did := range byDep {
			dids = append(dids, did)
		}
		sort.Strings(dids)

		depStarts := make([]s2DepStartInfo, 0, len(dids))
		candNYFlags := make([]bool, nNY)
		hasAnyCand := false

		for _, did := range dids {
			meta := eligDeps[did]
			running := meta.dep.Packages[ep]
			// Strictly newer non-yanked releases in ecosystem total preorder.
			sIdx := sort.Search(nNY, func(i int) bool {
				return nyRels[i].rel.ParsedVersion.Compare(running.ParsedVersion) > 0
			})
			if sIdx >= nNY {
				continue
			}

			exps := byDep[did]
			var cMask s2AdvMask
			for _, e := range exps {
				if j, ok := advIdxByID[e.AdvisoryID]; ok {
					cMask.setBit(j)
				}
			}
			if cMask.isZero(nWords) {
				continue
			}
			depStarts = append(depStarts, s2DepStartInfo{
				did:   did,
				exps:  exps,
				sIdx:  sIdx,
				cMask: cMask,
			})

			seenM := make(map[s2AdvMask]struct{}, min(nNY-sIdx, 16))
			for rIdx := sIdx; rIdx < nNY; rIdx++ {
				m := exposedMasks[rIdx]
				if _, seen := seenM[m]; !seen {
					seenM[m] = struct{}{}
					if _, closesAny := s2MaskAndNot(cMask, m, nWords); closesAny {
						candNYFlags[rIdx] = true
						hasAnyCand = true
					}
				}
			}
		}

		if !hasAnyCand {
			continue
		}
		candNYIndices := make([]int, 0, nNY)
		for rIdx, flagged := range candNYFlags {
			if flagged {
				candNYIndices = append(candNYIndices, rIdx)
			}
		}

		valByBit := make([]float64, nAdvs)

		if ep.Ecosystem == EcoPlain {
			for _, ds := range depStarts {
				meta := eligDeps[ds.did]
				crit := float64(meta.dep.Criticality)
				gap := meta.gap
				clear(valByBit)
				for _, e := range ds.exps {
					if j, ok := advIdxByID[e.AdvisoryID]; ok {
						valByBit[j] = crit * s2HorizonSum(&advSuf[j], gap, s2ClampSplit(e.FixBy, in.Day), alphaCong)
					}
				}

				bestSc := -math.MaxFloat64
				bestOrigIdx := -1
				bestVerStr := ""
				fbList := make([]s2FallbackOpt, 0, len(candNYIndices))
				seenM := make(map[s2AdvMask]struct{}, len(candNYIndices))

				for _, rIdx := range candNYIndices {
					if rIdx < ds.sIdx {
						continue
					}
					m := exposedMasks[rIdx]
					if _, seen := seenM[m]; seen {
						continue
					}
					seenM[m] = struct{}{}

					cm, closesAny := s2MaskAndNot(ds.cMask, m, nWords)
					if !closesAny {
						continue
					}
					om, opensAny := s2MaskAndNot(m, ds.cMask, nWords)

					sc := 0.0
					for w := 0; w < nWords; w++ {
						word := cm[w]
						for word != 0 {
							tz := bits.TrailingZeros64(word)
							sc += valByBit[(w<<6)+tz]
							word &= word - 1
						}
					}
					if opensAny {
						penGap := max(gap, 14)
						for w := 0; w < nWords; w++ {
							word := om[w]
							for word != 0 {
								tz := bits.TrailingZeros64(word)
								bitIdx := (w << 6) + tz
								sc -= crit * s2HorizonSum(&advSuf[bitIdx], penGap, advSLA[bitIdx]+1, alphaCong)
								word &= word - 1
							}
						}
					}

					nyObj := nyRels[rIdx]
					fbList = append(fbList, s2FallbackOpt{
						origIdx: nyObj.origIdx,
						verStr:  nyObj.rel.Version,
						score:   sc,
					})
					if sc > bestSc {
						bestSc = sc
						bestOrigIdx = nyObj.origIdx
						bestVerStr = nyObj.rel.Version
					}
				}

				if bestOrigIdx != -1 {
					slices.SortFunc(fbList, func(a, b s2FallbackOpt) int {
						if a.score != b.score {
							return cmp.Compare(b.score, a.score)
						}
						return cmp.Compare(a.origIdx, b.origIdx)
					})
					fallbackOptions[depEcoPkg{dep: ds.did, eco: ep.Ecosystem, pkg: ep.Package}] = fbList
					if bestSc > 0.0 {
						plainActions = append(plainActions, s2PlainAction{
							score:   bestSc,
							did:     ds.did,
							ep:      ep,
							origIdx: bestOrigIdx,
							verStr:  bestVerStr,
						})
					}
				}
			}
		} else {
			// Shared-slot ecosystem (wren, heron, crane): evaluate every candidate release across
			// all eligible deployments on ep so heterogeneous running versions coalesce cleanly.
			pkgBundles := make(map[int]*s2Bundle, len(candNYIndices))

			for _, ds := range depStarts {
				meta := eligDeps[ds.did]
				crit := float64(meta.dep.Criticality)
				gap := meta.gap
				clear(valByBit)
				for _, e := range ds.exps {
					if j, ok := advIdxByID[e.AdvisoryID]; ok {
						valByBit[j] = crit * s2HorizonSum(&advSuf[j], gap, s2ClampSplit(e.FixBy, in.Day), alphaCong)
					}
				}

				fbList := make([]s2FallbackOpt, 0, len(candNYIndices))
				for _, rIdx := range candNYIndices {
					if rIdx < ds.sIdx {
						continue
					}
					m := exposedMasks[rIdx]
					cm, closesAny := s2MaskAndNot(ds.cMask, m, nWords)
					if !closesAny {
						continue
					}
					om, opensAny := s2MaskAndNot(m, ds.cMask, nWords)

					sc := 0.0
					for w := 0; w < nWords; w++ {
						word := cm[w]
						for word != 0 {
							tz := bits.TrailingZeros64(word)
							sc += valByBit[(w<<6)+tz]
							word &= word - 1
						}
					}
					if opensAny {
						penGap := max(gap, 14)
						for w := 0; w < nWords; w++ {
							word := om[w]
							for word != 0 {
								tz := bits.TrailingZeros64(word)
								bitIdx := (w << 6) + tz
								sc -= crit * s2HorizonSum(&advSuf[bitIdx], penGap, advSLA[bitIdx]+1, alphaCong)
								word &= word - 1
							}
						}
					}

					nyObj := nyRels[rIdx]
					fbList = append(fbList, s2FallbackOpt{
						origIdx: nyObj.origIdx,
						verStr:  nyObj.rel.Version,
						score:   sc,
					})
					if sc >= 0.0 {
						b, exists := pkgBundles[nyObj.origIdx]
						if !exists {
							b = &s2Bundle{
								verStr:   nyObj.rel.Version,
								depGains: make([]s2DepGain, 0, 8),
							}
							pkgBundles[nyObj.origIdx] = b
						}
						b.depGains = append(b.depGains, s2DepGain{did: ds.did, gain: sc})
					}
				}

				if len(fbList) > 0 {
					slices.SortFunc(fbList, func(a, b s2FallbackOpt) int {
						if a.score != b.score {
							return cmp.Compare(b.score, a.score)
						}
						return cmp.Compare(a.origIdx, b.origIdx)
					})
					fallbackOptions[depEcoPkg{dep: ds.did, eco: ep.Ecosystem, pkg: ep.Package}] = fbList
				}
			}

			if len(pkgBundles) > 0 {
				sharedBundles[ep] = pkgBundles
			}
		}
	}

	// 4. Submodular CELF Max-Heap Slot Selection (up to in.Slots slots).
	celfHeap := make(s2CELFHeap, 0, len(plainActions)+len(sharedBundles)*4)
	pkgAssignedGen := make(map[EcoPkg]int, len(sharedBundles))

	for _, pa := range plainActions {
		celfHeap = append(celfHeap, s2CELFItem{
			gain:    pa.score,
			tieType: 1,
			eco:     pa.ep.Ecosystem,
			pkg:     pa.ep.Package,
			did:     pa.did,
			origIdx: pa.origIdx,
			verStr:  pa.verStr,
			stamp:   0,
		})
	}

	for _, ep := range activePkgs {
		bmap, ok := sharedBundles[ep]
		if !ok {
			continue
		}
		pkgAssignedGen[ep] = 0
		origIndices := make([]int, 0, len(bmap))
		for origIdx := range bmap {
			origIndices = append(origIndices, origIdx)
		}
		sort.Ints(origIndices)
		for _, origIdx := range origIndices {
			b := bmap[origIdx]
			totGain := 0.0
			for _, dg := range b.depGains {
				if dg.gain > 0.0 {
					totGain += dg.gain
				}
			}
			if totGain > 0.0 {
				celfHeap = append(celfHeap, s2CELFItem{
					gain:    totGain,
					tieType: 0,
					eco:     ep.Ecosystem,
					pkg:     ep.Package,
					did:     "",
					origIdx: origIdx,
					verStr:  b.verStr,
					stamp:   0,
				})
			}
		}
	}
	heap.Init(&celfHeap)

	assignedDepPkg := make(map[depEcoPkg]struct{}, in.Slots*4)
	activeSharedSlots := make(map[sharedIdxKey]struct{}, in.Slots)
	slotsUsed := 0
	upgrades := make([]Upgrade, 0, in.Slots*2)

	for len(celfHeap) > 0 && slotsUsed < in.Slots {
		item := heap.Pop(&celfHeap).(s2CELFItem)
		if item.tieType == 1 {
			dk := depEcoPkg{dep: item.did, eco: item.eco, pkg: item.pkg}
			if _, already := assignedDepPkg[dk]; already {
				continue
			}
			assignedDepPkg[dk] = struct{}{}
			slotsUsed++
			upgrades = append(upgrades, Upgrade{
				DeploymentID: item.did,
				Ecosystem:    item.eco,
				Package:      item.pkg,
				Version:      item.verStr,
			})
		} else {
			ep := EcoPkg{Ecosystem: item.eco, Package: item.pkg}
			curGen := pkgAssignedGen[ep]
			b := sharedBundles[ep][item.origIdx]
			if item.stamp != curGen {
				newTot := 0.0
				for _, dg := range b.depGains {
					if dg.gain > 0.0 {
						dk := depEcoPkg{dep: dg.did, eco: item.eco, pkg: item.pkg}
						if _, already := assignedDepPkg[dk]; !already {
							newTot += dg.gain
						}
					}
				}
				if newTot > 0.0 {
					item.gain = newTot
					item.stamp = curGen
					heap.Push(&celfHeap, item)
				}
				continue
			}

			addedAny := false
			for _, dg := range b.depGains {
				dk := depEcoPkg{dep: dg.did, eco: item.eco, pkg: item.pkg}
				if _, already := assignedDepPkg[dk]; !already {
					assignedDepPkg[dk] = struct{}{}
					upgrades = append(upgrades, Upgrade{
						DeploymentID: dg.did,
						Ecosystem:    item.eco,
						Package:      item.pkg,
						Version:      item.verStr,
					})
					addedAny = true
				}
			}
			if addedAny {
				activeSharedSlots[sharedIdxKey{eco: item.eco, pkg: item.pkg, origIdx: item.origIdx}] = struct{}{}
				slotsUsed++
				pkgAssignedGen[ep] = curGen + 1
			}
		}
	}

	// 5. Stage 2 Rule 4 Exhaustive Completion Pass:
	//    Whenever slotsUsed < in.Slots (e.g. only zero-severity or net-negative regression trap
	//    upgrades remain), fill least-harmful valid closing upgrades until either slotsUsed == in.Slots
	//    or no further upgrade allowed by Rule 3 closes any open exposure.
	if slotsUsed < in.Slots && len(assignedDepPkg) < len(fallbackOptions) {
		remPairs := make([]s2RemFallbackPair, 0, len(fallbackOptions)-len(assignedDepPkg))
		for dk, fb := range fallbackOptions {
			if _, already := assignedDepPkg[dk]; !already && len(fb) > 0 {
				remPairs = append(remPairs, s2RemFallbackPair{
					bestScore: fb[0].score,
					dk:        dk,
					fb:        fb,
				})
			}
		}
		slices.SortFunc(remPairs, func(a, b s2RemFallbackPair) int {
			if a.bestScore != b.bestScore {
				return cmp.Compare(b.bestScore, a.bestScore)
			}
			if c := cmp.Compare(a.dk.dep, b.dk.dep); c != 0 {
				return c
			}
			if c := cmp.Compare(a.dk.eco, b.dk.eco); c != 0 {
				return c
			}
			return cmp.Compare(a.dk.pkg, b.dk.pkg)
		})

		for _, rp := range remPairs {
			if slotsUsed >= in.Slots {
				break
			}
			if _, already := assignedDepPkg[rp.dk]; already {
				continue
			}
			opt := rp.fb[0]
			addCost := 1
			var sk sharedIdxKey
			if rp.dk.eco != EcoPlain {
				sk = sharedIdxKey{eco: rp.dk.eco, pkg: rp.dk.pkg, origIdx: opt.origIdx}
				if _, shared := activeSharedSlots[sk]; shared {
					addCost = 0
				}
			}
			if slotsUsed+addCost <= in.Slots {
				assignedDepPkg[rp.dk] = struct{}{}
				if addCost > 0 {
					slotsUsed += addCost
					if rp.dk.eco != EcoPlain {
						activeSharedSlots[sk] = struct{}{}
					}
				}
				upgrades = append(upgrades, Upgrade{
					DeploymentID: rp.dk.dep,
					Ecosystem:    rp.dk.eco,
					Package:      rp.dk.pkg,
					Version:      opt.verStr,
				})
			}
		}
	}

	slices.SortFunc(upgrades, func(a, b Upgrade) int {
		if c := cmp.Compare(a.DeploymentID, b.DeploymentID); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Ecosystem, b.Ecosystem); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Package, b.Package); c != 0 {
			return c
		}
		return cmp.Compare(a.Version, b.Version)
	})
	return upgrades
}

type s2BaselineCandidate struct {
	deploymentID string
	advisoryID   string
	eco          string
	pkg          string
	runningVer   Version
	weight       int64
}

// ComputeBaselinePlan implements the exact Stage 2 starting policy:
//   - List each open exposure on an eligible deployment (in window and not frozen on in.Day)
//     that some non-yanked released version newer than running would close.
//   - Rank by weight on in.Day (highest first), tie-break by lower deployment_id, then advisory_id.
//   - Walk to the end of the list: if (deployment, ecosystem, package) has no upgrade yet,
//     pick the oldest non-yanked released version newer than running that closes the exposure
//     and leaves the plan's upgrades taking at most `slots` slots (where upgrades of one
//     wren/heron/crane package to the same version share 1 slot across deployments, and each
//     plain upgrade takes 1 slot of its own). Pass over exposures no such version can close.
//   - Name the release as it was released.
func ComputeBaselinePlan(in PlanInput) []Upgrade {
	if in.Slots <= 0 {
		return []Upgrade{}
	}

	candidates := make([]s2BaselineCandidate, 0, len(in.OpenExposures))
	for _, exp := range in.OpenExposures {
		dep, ok := in.Deployments[exp.DeploymentID]
		if !ok || !dep.IsEligible(in.Day) {
			continue
		}
		adv, ok := in.Advisories[exp.AdvisoryID]
		if !ok {
			continue
		}
		ep := EcoPkg{Ecosystem: exp.Ecosystem, Package: exp.Package}
		running, ok := dep.Packages[ep]
		if !ok {
			continue
		}
		rels := in.Releases[ep]
		closable := false
		for _, rel := range rels {
			if rel.Yanked {
				continue
			}
			if rel.ParsedVersion.Compare(running.ParsedVersion) <= 0 {
				continue
			}
			if !adv.MatchesVersion(rel.ParsedVersion) {
				closable = true
				break
			}
		}
		if !closable {
			continue
		}

		w := ComputeExposureWeight(dep.Criticality, adv.Severity, adv.ExploitedDay, exp.FixBy, in.Day)
		candidates = append(candidates, s2BaselineCandidate{
			deploymentID: exp.DeploymentID,
			advisoryID:   exp.AdvisoryID,
			eco:          exp.Ecosystem,
			pkg:          exp.Package,
			runningVer:   running.ParsedVersion,
			weight:       w,
		})
	}

	slices.SortFunc(candidates, func(a, b s2BaselineCandidate) int {
		if a.weight != b.weight {
			return cmp.Compare(b.weight, a.weight) // highest weight first
		}
		if c := cmp.Compare(a.deploymentID, b.deploymentID); c != 0 {
			return c
		}
		return cmp.Compare(a.advisoryID, b.advisoryID)
	})

	seenDepPkg := make(map[depEcoPkg]struct{}, len(candidates))
	sharedSlots := make(map[sharedSlotKey]struct{}, in.Slots)
	usedSlots := 0
	upgrades := make([]Upgrade, 0, in.Slots)

	for _, c := range candidates {
		dk := depEcoPkg{dep: c.deploymentID, eco: c.eco, pkg: c.pkg}
		if _, exists := seenDepPkg[dk]; exists {
			continue
		}
		if c.eco == EcoPlain && usedSlots >= in.Slots {
			continue
		}

		adv := in.Advisories[c.advisoryID]
		rels := in.Releases[EcoPkg{Ecosystem: c.eco, Package: c.pkg}]
		for _, rel := range rels {
			if rel.Yanked {
				continue
			}
			if rel.ParsedVersion.Compare(c.runningVer) <= 0 {
				continue
			}
			if adv.MatchesVersion(rel.ParsedVersion) {
				continue
			}

			addCost := 1
			var sk sharedSlotKey
			if c.eco != EcoPlain {
				sk = sharedSlotKey{eco: c.eco, pkg: c.pkg, canonVer: rel.ParsedVersion.CanonKey()}
				if _, shared := sharedSlots[sk]; shared {
					addCost = 0
				}
			}
			if usedSlots+addCost > in.Slots {
				continue
			}

			seenDepPkg[dk] = struct{}{}
			if c.eco != EcoPlain && addCost == 1 {
				sharedSlots[sk] = struct{}{}
			}
			usedSlots += addCost
			upgrades = append(upgrades, Upgrade{
				DeploymentID: c.deploymentID,
				Ecosystem:    c.eco,
				Package:      c.pkg,
				Version:      rel.Version,
			})
			break
		}
	}

	return upgrades
}

// ValidatePlan verifies Stage 2 Rules 3 and 4 (including freeze exclusions, yanked release
// exclusions, released version text fidelity, and shared-slot accounting) in O(N + R) time.
func ValidatePlan(in PlanInput, upgrades []Upgrade) error {
	usedDepPkg := make(map[depEcoPkg]Version, len(upgrades))
	sharedSlots := make(map[sharedSlotKey]struct{}, max(1, in.Slots))
	usedSlots := 0

	// Precompute deployment eligibility once across all <= 300 deployments.
	eligDeps := make(map[string]PlannerDeployment, len(in.Deployments))
	for id, dep := range in.Deployments {
		if dep.IsEligible(in.Day) {
			eligDeps[id] = dep
		}
	}

	// Lazily index releases by raw version text per EcoPkg when validating large upgrade lists.
	var relByText map[EcoPkg]map[string]ParsedRelease
	if len(upgrades) > 32 {
		relByText = make(map[EcoPkg]map[string]ParsedRelease, 32)
	}

	for _, u := range upgrades {
		if !IsValidEcosystem(u.Ecosystem) {
			return fmt.Errorf("invalid ecosystem %q in plan", u.Ecosystem)
		}
		dep, exists := in.Deployments[u.DeploymentID]
		if !exists {
			return fmt.Errorf("unknown deployment %q in plan", u.DeploymentID)
		}
		if _, okElig := eligDeps[u.DeploymentID]; !okElig {
			if !dep.HasWindow(in.Day) {
				return fmt.Errorf("deployment %q window does not include day %d", u.DeploymentID, in.Day)
			}
			return fmt.Errorf("deployment %q is frozen on day %d", u.DeploymentID, in.Day)
		}
		ep := EcoPkg{Ecosystem: u.Ecosystem, Package: u.Package}
		running, ok := dep.Packages[ep]
		if !ok {
			return fmt.Errorf("deployment %q does not run %s/%s", u.DeploymentID, u.Ecosystem, u.Package)
		}
		dk := depEcoPkg{dep: u.DeploymentID, eco: u.Ecosystem, pkg: u.Package}
		if _, dup := usedDepPkg[dk]; dup {
			return fmt.Errorf("duplicate upgrade for (%q, %s/%s)", u.DeploymentID, u.Ecosystem, u.Package)
		}

		var targetRel ParsedRelease
		foundRelease := false
		if relByText != nil {
			m, indexed := relByText[ep]
			if !indexed {
				rels := in.Releases[ep]
				m = make(map[string]ParsedRelease, len(rels))
				for _, rel := range rels {
					m[rel.Version] = rel
				}
				relByText[ep] = m
			}
			targetRel, foundRelease = m[u.Version]
		} else {
			for _, rel := range in.Releases[ep] {
				if rel.Version == u.Version {
					targetRel = rel
					foundRelease = true
					break
				}
			}
		}
		if !foundRelease {
			return fmt.Errorf("upgrade target %s/%s@%s is not an active released version text", u.Ecosystem, u.Package, u.Version)
		}
		if targetRel.Yanked {
			return fmt.Errorf("upgrade target %s/%s@%s is yanked", u.Ecosystem, u.Package, u.Version)
		}
		if targetRel.ParsedVersion.Compare(running.ParsedVersion) <= 0 {
			return fmt.Errorf("upgrade target %s is not newer than running %s", u.Version, running.Version)
		}

		if u.Ecosystem == EcoPlain {
			usedSlots++
		} else {
			sk := sharedSlotKey{eco: u.Ecosystem, pkg: u.Package, canonVer: targetRel.ParsedVersion.CanonKey()}
			if _, exists := sharedSlots[sk]; !exists {
				sharedSlots[sk] = struct{}{}
				usedSlots++
			}
		}
		usedDepPkg[dk] = targetRel.ParsedVersion
	}

	if usedSlots > in.Slots {
		return fmt.Errorf("plan uses %d slots, exceeds limit %d", usedSlots, in.Slots)
	}

	// Rule 4: fewer than `slots` slots used only when no further upgrade allowed by Rule 3
	// would close an open exposure.
	if usedSlots < in.Slots {
		for _, exp := range in.OpenExposures {
			dep, okElig := eligDeps[exp.DeploymentID]
			if !okElig {
				continue
			}
			dk := depEcoPkg{dep: exp.DeploymentID, eco: exp.Ecosystem, pkg: exp.Package}
			if _, alreadyUpgraded := usedDepPkg[dk]; alreadyUpgraded {
				continue
			}
			adv, ok := in.Advisories[exp.AdvisoryID]
			if !ok {
				continue
			}
			ep := EcoPkg{Ecosystem: exp.Ecosystem, Package: exp.Package}
			running, ok := dep.Packages[ep]
			if !ok {
				continue
			}
			rels := in.Releases[ep]
			sIdx := sort.Search(len(rels), func(i int) bool {
				return rels[i].ParsedVersion.Compare(running.ParsedVersion) > 0
			})
			for i := sIdx; i < len(rels); i++ {
				rel := rels[i]
				if rel.Yanked {
					continue
				}
				if !adv.MatchesVersion(rel.ParsedVersion) {
					return fmt.Errorf("rule 4 violated: %d/%d slots used and (%s, %s/%s -> %s) would close %s",
						usedSlots, in.Slots, exp.DeploymentID, exp.Ecosystem, exp.Package, rel.Version, exp.AdvisoryID)
				}
			}
		}
	}
	return nil
}
