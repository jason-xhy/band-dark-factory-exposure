package main

import (
	"cmp"
	"fmt"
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

// patchableGaps2 computes the exact offsets (gap1, gap2) in [1, maxLook] of d's next
// two patchable days (in window and not frozen) in O(|Freezes|) bitops + O(1) TrailingZeros64.
func (d *PlannerDeployment) patchableGaps2(day int64, maxLook int) (int, int) {
	wm := d.windowMask()
	if wm == 0 {
		return maxLook, maxLook
	}
	var frozenMask uint64 // maxLook <= 36 <= 62
	limitDay := day + int64(maxLook)
	for _, f := range d.Freezes {
		if f.Until <= day || f.From > limitDay {
			continue
		}
		lo := int(max(int64(1), f.From-day))
		hi := int(min(int64(maxLook), f.Until-day))
		if lo <= hi {
			frozenMask |= ((uint64(1) << uint(hi-lo+1)) - 1) << uint(lo)
		}
	}
	var winMask uint64
	cur := uint((day + 1) % 7)
	for w := uint(0); w < 7; w++ {
		if (wm & (uint8(1) << w)) == 0 {
			continue
		}
		first := int(1 + (w+7-cur)%7)
		for k := first; k <= maxLook; k += 7 {
			winMask |= uint64(1) << uint(k)
		}
	}
	pm := winMask &^ frozenMask
	if pm == 0 {
		return maxLook, maxLook
	}
	g1 := bits.TrailingZeros64(pm)
	pm2 := pm & (pm - 1)
	if pm2 == 0 {
		return g1, maxLook
	}
	return g1, bits.TrailingZeros64(pm2)
}

// PlannerAdvisory is a read-only snapshot of an active (non-withdrawn) advisory passed to ComputePlan.
type PlannerAdvisory struct {
	AdvisoryID   string
	Ecosystem    string
	Package      string
	ParsedRanges []ParsedRange
	Severity     int
	Likelihood   int
	PublishedDay int64
	ExploitedDay *int64
	AmendedDay   *int64
	WithdrawnDay *int64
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
// AcceptedUntil is non-nil (with *AcceptedUntil >= PlanInput.Day) when the exposure is
// accepted on PlanInput.Day; Wave 2 policies can inspect *AcceptedUntil to model expiry cliffs.
type PlannerExposure struct {
	DeploymentID  string
	AdvisoryID    string
	Ecosystem     string
	Package       string
	Version       string
	ParsedVersion Version
	OpenedDay     int64
	FixBy         int64
	AcceptedUntil *int64
}

// IsAccepted reports whether this exposure is accepted on `day` (Stage 4 Accepted risk).
func (e *PlannerExposure) IsAccepted(day int64) bool {
	return e.AcceptedUntil != nil && *e.AcceptedUntil >= day
}

// PlanInput contains a complete, read-only view of the Stage 4 fleet state for POST /plans.
type PlanInput struct {
	Day             int64
	Slots           int
	Deployments     map[string]PlannerDeployment
	Advisories      map[string]PlannerAdvisory
	AdvisoriesByP   map[EcoPkg][]PlannerAdvisory
	Releases        map[EcoPkg][]ParsedRelease    // sorted oldest to newest by ParsedVersion
	ReleasesByCanon map[relCanonKey]ParsedRelease // indexed by (eco, pkg, CanonKey) including yanked releases
	OpenExposures   []PlannerExposure
	TeamFailRate    map[string]float64 // optional empirical Bayesian failure rate per team_id
}

func (in *PlanInput) lookupReleaseByCanon(eco, pkg string, v Version) (ParsedRelease, bool) {
	canon := v.CanonKey()
	if in.ReleasesByCanon != nil {
		if pr, ok := in.ReleasesByCanon[relCanonKey{eco: eco, pkg: pkg, canonVer: canon}]; ok {
			return pr, true
		}
	}
	for _, pr := range in.Releases[EcoPkg{Ecosystem: eco, Package: pkg}] {
		if pr.ParsedVersion.CanonKey() == canon {
			return pr, true
		}
	}
	return ParsedRelease{}, false
}

type depEcoPkg struct {
	dep string
	eco string
	pkg string
}

type depEco struct {
	dep string
	eco string
}

type sharedSlotKey struct {
	eco      string
	pkg      string
	canonVer string
}

// ComputePlan is the clean planner seam invoked by POST /plans.
func ComputePlan(in PlanInput) []Upgrade {
	return computeOptimizedStage4Plan(in)
}

// CanAddSingleUpgradeRule3 checks whether adding the single upgrade (dep.DeploymentID, eco, pkg -> rel)
// to dep's existing planned upgrades satisfies Stage 3 Rule 3 dependency constraints.
func CanAddSingleUpgradeRule3(
	in *PlanInput,
	dep PlannerDeployment,
	eco, pkg string,
	rel ParsedRelease,
	plannedByDepPkg map[depEcoPkg]ParsedRelease,
) bool {
	// 1. Every requirement OF the upgraded package `pkg` at `rel` must hold.
	for _, req := range rel.ParsedRequires {
		qEP := EcoPkg{Ecosystem: eco, Package: req.Package}
		qRun, runs := dep.Packages[qEP]
		if !runs {
			return false
		}
		qVer := qRun.ParsedVersion
		if qPlan, isPlanned := plannedByDepPkg[depEcoPkg{dep: dep.DeploymentID, eco: eco, pkg: req.Package}]; isPlanned {
			qVer = qPlan.ParsedVersion
		}
		if !req.ParsedRange.Contains(qVer) {
			return false
		}
	}

	// 2. Every requirement ON the upgraded package `pkg` (from all other running packages in `eco`) must hold.
	for wEP, wRun := range dep.Packages {
		if wEP.Ecosystem != eco || wEP.Package == pkg {
			continue
		}
		var wReqs []ParsedRequirement
		if wPlan, isPlanned := plannedByDepPkg[depEcoPkg{dep: dep.DeploymentID, eco: eco, pkg: wEP.Package}]; isPlanned {
			wReqs = wPlan.ParsedRequires
		} else if wRel, ok := in.lookupReleaseByCanon(eco, wEP.Package, wRun.ParsedVersion); ok {
			wReqs = wRel.ParsedRequires
		}
		for _, req := range wReqs {
			if req.Package == pkg && !req.ParsedRange.Contains(rel.ParsedVersion) {
				return false
			}
		}
	}

	return true
}

// ============================================================================
// Exact Single-Deployment Coupled-Upgrade Solver (Stage 3 Rule 3 & Rule 4)
// ============================================================================

type localReq struct {
	targetIdx int
	rng       ParsedRange
}

type localInReq struct {
	fromIdx int
	rng     ParsedRange
}

type localCand struct {
	rel      ParsedRelease
	slotCost int
	reqs     []localReq // requirements on non-planned local packages
}

// depEcoSolver pre-indexes a single (deployment, ecosystem) subgraph relative to the
// already-committed plan state (`plannedByDepPkg` and `sharedSlots`) for microsecond
// minimum-upgrade coupled bundle search.
type depEcoSolver struct {
	depID           string
	eco             string
	pkgNames        []string
	idxByName       map[string]int
	alreadyPlanned  []bool
	runVer          []Version
	runReqs         [][]localReq   // running release requirements pointing to !alreadyPlanned packages
	inRunReqs       [][]localInReq // reverse of runReqs from !alreadyPlanned packages
	cands           [][]localCand
	minCandSlotCost []int
}

func buildDepEcoSolver(
	in *PlanInput,
	dep PlannerDeployment,
	eco string,
	plannedByDepPkg map[depEcoPkg]ParsedRelease,
	sharedSlots map[sharedSlotKey]struct{},
	remSlots int,
) *depEcoSolver {
	pkgNames := make([]string, 0, len(dep.Packages))
	for ep := range dep.Packages {
		if ep.Ecosystem == eco {
			pkgNames = append(pkgNames, ep.Package)
		}
	}
	slices.Sort(pkgNames)
	k := len(pkgNames)

	idxByName := make(map[string]int, k)
	for i, name := range pkgNames {
		idxByName[name] = i
	}

	alreadyPlanned := make([]bool, k)
	fixedVer := make([]Version, k)
	fixedReqsOnLocal := make([][]localReq, k)
	runVer := make([]Version, k)

	for i, name := range pkgNames {
		rp := dep.Packages[EcoPkg{Ecosystem: eco, Package: name}]
		runVer[i] = rp.ParsedVersion
		if pRel, ok := plannedByDepPkg[depEcoPkg{dep: dep.DeploymentID, eco: eco, pkg: name}]; ok {
			alreadyPlanned[i] = true
			fixedVer[i] = pRel.ParsedVersion
			for _, req := range pRel.ParsedRequires {
				if tIdx, runs := idxByName[req.Package]; runs {
					fixedReqsOnLocal[i] = append(fixedReqsOnLocal[i], localReq{
						targetIdx: tIdx,
						rng:       req.ParsedRange,
					})
				}
			}
		}
	}

	// Precompute fixed incoming constraints placed by alreadyPlanned packages on !alreadyPlanned packages.
	fixedInConstraints := make([][]ParsedRange, k)
	for u := 0; u < k; u++ {
		if !alreadyPlanned[u] {
			continue
		}
		for _, lr := range fixedReqsOnLocal[u] {
			if !alreadyPlanned[lr.targetIdx] {
				fixedInConstraints[lr.targetIdx] = append(fixedInConstraints[lr.targetIdx], lr.rng)
			}
		}
	}

	runReqs := make([][]localReq, k)
	inRunReqs := make([][]localInReq, k)
	for u := 0; u < k; u++ {
		if alreadyPlanned[u] {
			continue
		}
		if rRel, ok := in.lookupReleaseByCanon(eco, pkgNames[u], runVer[u]); ok {
			for _, req := range rRel.ParsedRequires {
				if tIdx, runs := idxByName[req.Package]; runs && !alreadyPlanned[tIdx] && tIdx != u {
					runReqs[u] = append(runReqs[u], localReq{targetIdx: tIdx, rng: req.ParsedRange})
					inRunReqs[tIdx] = append(inRunReqs[tIdx], localInReq{fromIdx: u, rng: req.ParsedRange})
				}
			}
		}
	}

	cands := make([][]localCand, k)
	minCandSlotCost := make([]int, k)
	for i := 0; i < k; i++ {
		minCandSlotCost[i] = 2 // > 1 sentinel when no candidate exists
		if alreadyPlanned[i] {
			continue
		}
		rels := in.Releases[EcoPkg{Ecosystem: eco, Package: pkgNames[i]}]
		sIdx := sort.Search(len(rels), func(idx int) bool {
			return rels[idx].ParsedVersion.Compare(runVer[i]) > 0
		})
		for idx := sIdx; idx < len(rels); idx++ {
			rel := rels[idx]
			if rel.Yanked {
				continue
			}

			slotCost := 1
			if eco != EcoPlain {
				sk := sharedSlotKey{eco: eco, pkg: pkgNames[i], canonVer: rel.ParsedVersion.CanonKey()}
				if _, shared := sharedSlots[sk]; shared {
					slotCost = 0
				}
			}
			if slotCost > remSlots {
				continue
			}

			// Must satisfy all constraints from already-planned packages on this deployment.
			okFixedIn := true
			for _, rng := range fixedInConstraints[i] {
				if !rng.Contains(rel.ParsedVersion) {
					okFixedIn = false
					break
				}
			}
			if !okFixedIn {
				continue
			}

			// Must only require packages running on this deployment, and satisfy already-planned targets.
			okForward := true
			var dynReqs []localReq
			for _, req := range rel.ParsedRequires {
				tIdx, runs := idxByName[req.Package]
				if !runs {
					okForward = false
					break
				}
				if alreadyPlanned[tIdx] {
					if !req.ParsedRange.Contains(fixedVer[tIdx]) {
						okForward = false
						break
					}
				} else {
					dynReqs = append(dynReqs, localReq{targetIdx: tIdx, rng: req.ParsedRange})
				}
			}
			if !okForward {
				continue
			}

			cands[i] = append(cands[i], localCand{
				rel:      rel,
				slotCost: slotCost,
				reqs:     dynReqs,
			})
			if slotCost < minCandSlotCost[i] {
				minCandSlotCost[i] = slotCost
			}
		}
	}

	return &depEcoSolver{
		depID:           dep.DeploymentID,
		eco:             eco,
		pkgNames:        pkgNames,
		idxByName:       idxByName,
		alreadyPlanned:  alreadyPlanned,
		runVer:          runVer,
		runReqs:         runReqs,
		inRunReqs:       inRunReqs,
		cands:           cands,
		minCandSlotCost: minCandSlotCost,
	}
}

// isCandidateCompatibleWithAssigned checks if assigning `pkgIdx -> c` is consistent with
// all ALREADY-assigned packages in `assigned` (where assigned[u] >= 0).
func (s *depEcoSolver) isCandidateCompatibleWithAssigned(pkgIdx int, c *localCand, assigned []int, assignedList []int) bool {
	// 1. Forward reqs of `c` pointing to already-assigned packages.
	for _, lr := range c.reqs {
		tAssign := assigned[lr.targetIdx]
		if tAssign >= 0 {
			if !lr.rng.Contains(s.cands[lr.targetIdx][tAssign].rel.ParsedVersion) {
				return false
			}
		}
	}
	// 2. Forward reqs of already-assigned packages pointing to `pkgIdx`.
	cVer := c.rel.ParsedVersion
	for _, u := range assignedList {
		uCand := &s.cands[u][assigned[u]]
		for _, lr := range uCand.reqs {
			if lr.targetIdx == pkgIdx && !lr.rng.Contains(cVer) {
				return false
			}
		}
	}
	return true
}

// findBundle finds a Rule-3-valid set of upgrades on (s.depID, s.eco) within `remSlots`
// that closes `adv` on `targetPkg`.
//   - When `stopAtFirst == false`, returns a valid set with the FEWEST upgrades (exact minimum |S|).
//   - When `stopAtFirst == true` (Rule 4 existence check), returns immediately on the first valid set found.
//   - `minPossibleSize` can be passed as 2 when single-upgrade solutions were already ruled out.
func (s *depEcoSolver) findBundle(targetPkg string, adv PlannerAdvisory, remSlots int, stopAtFirst bool, minPossibleSize int) []Upgrade {
	targetIdx, ok := s.idxByName[targetPkg]
	if !ok || s.alreadyPlanned[targetIdx] {
		return nil
	}
	targetCands := s.cands[targetIdx]
	if len(targetCands) == 0 {
		return nil
	}

	k := len(s.pkgNames)
	assigned := make([]int, k)
	for i := range assigned {
		assigned[i] = -1
	}
	assignedList := make([]int, 0, k)
	forcedMark := make([]int, k)
	markEpoch := 0

	bestSize := k + 1
	var bestAssign []Upgrade

	var dfs func(usedAddSlots int)
	dfs = func(usedAddSlots int) {
		if stopAtFirst && bestAssign != nil {
			return
		}
		numAssigned := len(assignedList)
		if numAssigned >= bestSize {
			return
		}

		// Collect all unassigned packages currently forced into the upgrade set by conflicts with `assigned`.
		markEpoch++
		epoch := markEpoch
		var forced []int
		minForcedSlots := 0

		for _, u := range assignedList {
			uCand := &s.cands[u][assigned[u]]
			uVer := uCand.rel.ParsedVersion

			// Type 1: uCand requires q, q is unassigned, and q's running version violates uCand's range.
			for _, lr := range uCand.reqs {
				q := lr.targetIdx
				if assigned[q] < 0 && forcedMark[q] != epoch {
					if !lr.rng.Contains(s.runVer[q]) {
						if len(s.cands[q]) == 0 {
							return // Dead end: forced package has 0 valid candidates!
						}
						forcedMark[q] = epoch
						forced = append(forced, q)
						minForcedSlots += s.minCandSlotCost[q]
					}
				}
			}

			// Type 2: unassigned q's running release requires u, and uVer violates q's running range.
			for _, ir := range s.inRunReqs[u] {
				q := ir.fromIdx
				if assigned[q] < 0 && forcedMark[q] != epoch {
					if !ir.rng.Contains(uVer) {
						if len(s.cands[q]) == 0 {
							return // Dead end!
						}
						forcedMark[q] = epoch
						forced = append(forced, q)
						minForcedSlots += s.minCandSlotCost[q]
					}
				}
			}
		}

		if len(forced) == 0 {
			// Zero conflicts remain and usedAddSlots <= remSlots -> complete valid bundle of size numAssigned!
			bestSize = numAssigned
			res := make([]Upgrade, numAssigned)
			for idx, u := range assignedList {
				res[idx] = Upgrade{
					DeploymentID: s.depID,
					Ecosystem:    s.eco,
					Package:      s.pkgNames[u],
					Version:      s.cands[u][assigned[u]].rel.Version,
				}
			}
			bestAssign = res
			return
		}

		// Exact lower-bound pruning on bundle cardinality and remaining slots.
		if numAssigned+len(forced) >= bestSize {
			return
		}
		if usedAddSlots+minForcedSlots > remSlots {
			return
		}

		// MRV variable selection: pick the forced package with the fewest compatible candidate releases.
		rem := remSlots - usedAddSlots
		bestQ := -1
		var bestQCompat []int

		for _, q := range forced {
			qCands := s.cands[q]
			var compat []int
			for cIdx := range qCands {
				c := &qCands[cIdx]
				if c.slotCost > rem {
					continue
				}
				if s.isCandidateCompatibleWithAssigned(q, c, assigned, assignedList) {
					compat = append(compat, cIdx)
				}
			}
			if len(compat) == 0 {
				return // Dead end: q is forced and has 0 compatible releases!
			}
			if bestQ == -1 || len(compat) < len(bestQCompat) {
				bestQ = q
				bestQCompat = compat
				if len(bestQCompat) == 1 {
					break // Cannot beat branching factor 1!
				}
			}
		}

		for _, cIdx := range bestQCompat {
			if (stopAtFirst && bestAssign != nil) || bestSize <= minPossibleSize || numAssigned+len(forced) >= bestSize {
				break
			}
			c := &s.cands[bestQ][cIdx]
			assigned[bestQ] = cIdx
			assignedList = append(assignedList, bestQ)

			dfs(usedAddSlots + c.slotCost)

			assignedList = assignedList[:numAssigned]
			assigned[bestQ] = -1
		}
	}

	// Root branch: try each candidate release of targetIdx that closes `adv` (oldest to newest).
	for cIdx := range targetCands {
		if (stopAtFirst && bestAssign != nil) || bestSize <= minPossibleSize {
			break
		}
		c := &targetCands[cIdx]
		if c.slotCost > remSlots {
			continue
		}
		if adv.MatchesVersion(c.rel.ParsedVersion) {
			continue
		}

		assigned[targetIdx] = cIdx
		assignedList = append(assignedList, targetIdx)

		dfs(c.slotCost)

		assignedList = assignedList[:0]
		assigned[targetIdx] = -1
	}

	return bestAssign
}

// ============================================================================
// Stage 3 Starting Policy (ComputeBaselinePlan)
// ============================================================================

type s3BaselineExposure struct {
	deploymentID string
	advisoryID   string
	eco          string
	pkg          string
	runningVer   Version
	weight       int64
}

// ComputeBaselinePlan implements the exact Stage 3 "A starting policy" specification:
//   - Order open exposures on eligible deployments (window on `day` and not frozen on `day`)
//     by weight descending, then deployment_id ascending, then advisory_id ascending.
//   - Single-upgrade walk: for each exposure whose (deployment, ecosystem, package) is not yet
//     in the plan, move to the oldest non-yanked released version newer than running that closes
//     the exposure and that Rule 3 allows to be added to the plan. Pass over exposures no such
//     single version closes.
//   - When a walk adds an upgrade, walk the list again.
//   - When a walk adds nothing, take the first exposure on the list that a set of upgrades of its
//     deployment, which Rule 3 allows to be added to the plan together, would close; add such a
//     set with the fewest upgrades and walk again. Stop when there is none.
func ComputeBaselinePlan(in PlanInput) []Upgrade {
	if in.Slots <= 0 || len(in.OpenExposures) == 0 {
		return []Upgrade{}
	}

	list := make([]s3BaselineExposure, 0, len(in.OpenExposures))
	for _, exp := range in.OpenExposures {
		if exp.IsAccepted(in.Day) {
			continue
		}
		dep, ok := in.Deployments[exp.DeploymentID]
		if !ok || !dep.IsEligible(in.Day) {
			continue
		}
		adv, ok := in.Advisories[exp.AdvisoryID]
		if !ok || adv.WithdrawnDay != nil {
			continue
		}
		ep := EcoPkg{Ecosystem: exp.Ecosystem, Package: exp.Package}
		running, ok := dep.Packages[ep]
		if !ok {
			continue
		}
		w := ComputeExposureWeight(dep.Criticality, adv.Severity, adv.ExploitedDay, exp.FixBy, in.Day)
		list = append(list, s3BaselineExposure{
			deploymentID: exp.DeploymentID,
			advisoryID:   exp.AdvisoryID,
			eco:          exp.Ecosystem,
			pkg:          exp.Package,
			runningVer:   running.ParsedVersion,
			weight:       w,
		})
	}
	if len(list) == 0 {
		return []Upgrade{}
	}

	slices.SortFunc(list, func(a, b s3BaselineExposure) int {
		if a.weight != b.weight {
			return cmp.Compare(b.weight, a.weight)
		}
		if c := cmp.Compare(a.deploymentID, b.deploymentID); c != 0 {
			return c
		}
		return cmp.Compare(a.advisoryID, b.advisoryID)
	})

	plannedByDepPkg := make(map[depEcoPkg]ParsedRelease, in.Slots)
	plannedByDepEco := make(map[depEco][]ParsedRelease, 64)
	sharedSlots := make(map[sharedSlotKey]struct{}, in.Slots)
	sharedEcoPkgs := make(map[EcoPkg]struct{}, in.Slots)
	usedSlots := 0
	upgrades := make([]Upgrade, 0, in.Slots)

	// Pre-index running incoming requirements once per eligible deployment so single-upgrade
	// Rule 3 checks are O(deg) instead of scanning all running packages on every candidate!
	type incomingEdge struct {
		fromPkg string
		rng     ParsedRange
	}
	inReqsByDepPkg := make(map[depEcoPkg][]incomingEdge, 256)
	indexedDep := make(map[string]struct{}, 128)
	for _, c := range list {
		if _, done := indexedDep[c.deploymentID]; done {
			continue
		}
		indexedDep[c.deploymentID] = struct{}{}
		dep := in.Deployments[c.deploymentID]
		for wEP, wRun := range dep.Packages {
			if wRel, ok := in.lookupReleaseByCanon(wEP.Ecosystem, wEP.Package, wRun.ParsedVersion); ok {
				for _, req := range wRel.ParsedRequires {
					if req.Package == wEP.Package {
						continue
					}
					if _, runsTarget := dep.Packages[EcoPkg{Ecosystem: wEP.Ecosystem, Package: req.Package}]; runsTarget {
						tk := depEcoPkg{dep: c.deploymentID, eco: wEP.Ecosystem, pkg: req.Package}
						inReqsByDepPkg[tk] = append(inReqsByDepPkg[tk], incomingEdge{
							fromPkg: wEP.Package,
							rng:     req.ParsedRange,
						})
					}
				}
			}
		}
	}

	canAddFast := func(dep PlannerDeployment, eco, pkg string, rel ParsedRelease) bool {
		// 1. Forward requirements OF `rel`
		for _, req := range rel.ParsedRequires {
			qEP := EcoPkg{Ecosystem: eco, Package: req.Package}
			qRun, runs := dep.Packages[qEP]
			if !runs {
				return false
			}
			qVer := qRun.ParsedVersion
			if qPlan, isPlanned := plannedByDepPkg[depEcoPkg{dep: dep.DeploymentID, eco: eco, pkg: req.Package}]; isPlanned {
				qVer = qPlan.ParsedVersion
			}
			if !req.ParsedRange.Contains(qVer) {
				return false
			}
		}
		// 2a. Incoming requirements from UNCHANGED running packages on (dep, eco, pkg)
		for _, edge := range inReqsByDepPkg[depEcoPkg{dep: dep.DeploymentID, eco: eco, pkg: pkg}] {
			if _, fromWasUpgraded := plannedByDepPkg[depEcoPkg{dep: dep.DeploymentID, eco: eco, pkg: edge.fromPkg}]; !fromWasUpgraded {
				if !edge.rng.Contains(rel.ParsedVersion) {
					return false
				}
			}
		}
		// 2b. Incoming requirements from ALREADY-PLANNED packages on (dep, eco)
		for _, pRel := range plannedByDepEco[depEco{dep: dep.DeploymentID, eco: eco}] {
			if pRel.Package == pkg {
				continue
			}
			for _, req := range pRel.ParsedRequires {
				if req.Package == pkg && !req.ParsedRange.Contains(rel.ParsedVersion) {
					return false
				}
			}
		}
		return true
	}

	applyUpgrade := func(u Upgrade, rel ParsedRelease) {
		dk := depEcoPkg{dep: u.DeploymentID, eco: u.Ecosystem, pkg: u.Package}
		plannedByDepPkg[dk] = rel
		de := depEco{dep: u.DeploymentID, eco: u.Ecosystem}
		plannedByDepEco[de] = append(plannedByDepEco[de], rel)
		if u.Ecosystem == EcoPlain {
			usedSlots++
		} else {
			sk := sharedSlotKey{eco: u.Ecosystem, pkg: u.Package, canonVer: rel.ParsedVersion.CanonKey()}
			if _, exists := sharedSlots[sk]; !exists {
				sharedSlots[sk] = struct{}{}
				sharedEcoPkgs[EcoPkg{Ecosystem: u.Ecosystem, Package: u.Package}] = struct{}{}
				usedSlots++
			}
		}
		upgrades = append(upgrades, u)
	}

	for {
		// Phase A: repeated single-upgrade walks.
		for {
			addedInWalk := false
			for _, c := range list {
				dk := depEcoPkg{dep: c.deploymentID, eco: c.eco, pkg: c.pkg}
				if _, already := plannedByDepPkg[dk]; already {
					continue
				}
				if usedSlots >= in.Slots {
					if c.eco == EcoPlain {
						continue
					}
					if _, hasShared := sharedEcoPkgs[EcoPkg{Ecosystem: c.eco, Package: c.pkg}]; !hasShared {
						continue
					}
				}

				dep := in.Deployments[c.deploymentID]
				adv := in.Advisories[c.advisoryID]
				rels := in.Releases[EcoPkg{Ecosystem: c.eco, Package: c.pkg}]
				sIdx := sort.Search(len(rels), func(i int) bool {
					return rels[i].ParsedVersion.Compare(c.runningVer) > 0
				})
				for i := sIdx; i < len(rels); i++ {
					rel := rels[i]
					if rel.Yanked {
						continue
					}
					if adv.MatchesVersion(rel.ParsedVersion) {
						continue
					}
					addCost := 1
					if c.eco != EcoPlain {
						sk := sharedSlotKey{eco: c.eco, pkg: c.pkg, canonVer: rel.ParsedVersion.CanonKey()}
						if _, shared := sharedSlots[sk]; shared {
							addCost = 0
						}
					}
					if usedSlots+addCost > in.Slots {
						continue
					}
					if !canAddFast(dep, c.eco, c.pkg, rel) {
						continue
					}

					applyUpgrade(Upgrade{
						DeploymentID: c.deploymentID,
						Ecosystem:    c.eco,
						Package:      c.pkg,
						Version:      rel.Version,
					}, rel)
					addedInWalk = true
					break
				}
			}
			if !addedInWalk {
				break
			}
		}

		// Phase B: walk added nothing -> find the first exposure on the list that a set of
		// upgrades of its deployment (allowed by Rule 3 together) would close, and add such
		// a set with the fewest upgrades.
		remSlots := in.Slots - usedSlots
		solvers := make(map[depEco]*depEcoSolver)
		addedBundle := false

		for _, c := range list {
			dk := depEcoPkg{dep: c.deploymentID, eco: c.eco, pkg: c.pkg}
			if _, already := plannedByDepPkg[dk]; already {
				continue
			}
			if remSlots <= 0 {
				if c.eco == EcoPlain {
					continue
				}
				if _, hasShared := sharedEcoPkgs[EcoPkg{Ecosystem: c.eco, Package: c.pkg}]; !hasShared {
					continue
				}
			}

			deKey := depEco{dep: c.deploymentID, eco: c.eco}
			solver, cached := solvers[deKey]
			if !cached {
				solver = buildDepEcoSolver(&in, in.Deployments[c.deploymentID], c.eco, plannedByDepPkg, sharedSlots, remSlots)
				solvers[deKey] = solver
			}

			adv := in.Advisories[c.advisoryID]
			// Since Phase A just checked all single upgrades and added none, any valid bundle here has size >= 2!
			bundle := solver.findBundle(c.pkg, adv, remSlots, false, 2)
			if len(bundle) > 0 {
				for _, u := range bundle {
					rels := in.Releases[EcoPkg{Ecosystem: u.Ecosystem, Package: u.Package}]
					var matchedRel ParsedRelease
					for _, r := range rels {
						if r.Version == u.Version {
							matchedRel = r
							break
						}
					}
					applyUpgrade(u, matchedRel)
				}
				addedBundle = true
				break
			}
		}

		if !addedBundle {
			break
		}
	}

	return upgrades
}

// ============================================================================
// Stage 3 Plan Validator (Rules 3 & 4)
// ============================================================================

// ValidatePlan verifies ALL Stage 1, Stage 2, and Stage 3 Rule 3 & Rule 4 invariants:
//   - Eligible deployments (maintenance window & not frozen), active non-yanked released versions
//     named as released and strictly newer than running, at most one upgrade per (dep, eco, pkg),
//     shared-slot count <= slots.
//   - After each deployment's upgrades are carried out together, every requirement OF every
//     upgraded package holds, and every requirement ON every upgraded package holds.
//   - Fewer than `slots` slots are taken only when no set of upgrades of one deployment, which
//     Rule 3 allows to be added to the plan together, would close an open exposure.
func ValidatePlan(in PlanInput, upgrades []Upgrade) error {
	plannedByDepPkg := make(map[depEcoPkg]ParsedRelease, len(upgrades))
	sharedSlots := make(map[sharedSlotKey]struct{}, max(1, in.Slots))
	upgradedDeps := make(map[string]struct{}, len(upgrades))
	usedSlots := 0

	eligDeps := make(map[string]PlannerDeployment, len(in.Deployments))
	for id, dep := range in.Deployments {
		if dep.IsEligible(in.Day) {
			eligDeps[id] = dep
		}
	}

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
		if _, dup := plannedByDepPkg[dk]; dup {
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
		plannedByDepPkg[dk] = targetRel
		upgradedDeps[u.DeploymentID] = struct{}{}
	}

	if usedSlots > in.Slots {
		return fmt.Errorf("plan uses %d slots, exceeds limit %d", usedSlots, in.Slots)
	}

	// Stage 3 Rule 3 sentence 3: check requirements OF and ON every upgraded package per upgraded deployment.
	for depID := range upgradedDeps {
		dep := in.Deployments[depID]
		for ep, runPkg := range dep.Packages {
			eco := ep.Ecosystem
			dk := depEcoPkg{dep: depID, eco: eco, pkg: ep.Package}
			if uRel, isUpgraded := plannedByDepPkg[dk]; isUpgraded {
				// Requirement OF an upgraded package must hold.
				for _, req := range uRel.ParsedRequires {
					qEP := EcoPkg{Ecosystem: eco, Package: req.Package}
					qRun, runs := dep.Packages[qEP]
					if !runs {
						return fmt.Errorf("rule 3 violated on %s: upgraded %s/%s@%s requires missing package %s",
							depID, eco, ep.Package, uRel.Version, req.Package)
					}
					qVer := qRun.ParsedVersion
					if qPlan, qUp := plannedByDepPkg[depEcoPkg{dep: depID, eco: eco, pkg: req.Package}]; qUp {
						qVer = qPlan.ParsedVersion
					}
					if !req.ParsedRange.Contains(qVer) {
						return fmt.Errorf("rule 3 violated on %s: upgraded %s/%s@%s requirement on %s (%s) fails",
							depID, eco, ep.Package, uRel.Version, req.Package, qVer.Raw)
					}
				}
			} else {
				// Unchanged running package: any requirement it places ON an upgraded package must hold.
				if curRel, ok := in.lookupReleaseByCanon(eco, ep.Package, runPkg.ParsedVersion); ok {
					for _, req := range curRel.ParsedRequires {
						if qPlan, qUp := plannedByDepPkg[depEcoPkg{dep: depID, eco: eco, pkg: req.Package}]; qUp {
							if !req.ParsedRange.Contains(qPlan.ParsedVersion) {
								return fmt.Errorf("rule 3 violated on %s: unchanged %s/%s@%s requirement on upgraded %s@%s fails",
									depID, eco, ep.Package, runPkg.Version, req.Package, qPlan.Version)
							}
						}
					}
				}
			}
		}
	}

	// Stage 3 & Stage 4 Rule 4: fewer than `slots` slots used only when no set of upgrades of one
	// deployment, which Rule 3 allows to be added to the plan together, would close an open
	// exposure that is NOT accepted on the plan's day.
	if usedSlots < in.Slots {
		remSlots := in.Slots - usedSlots
		solvers := make(map[depEco]*depEcoSolver)
		for _, exp := range in.OpenExposures {
			if exp.IsAccepted(in.Day) {
				continue
			}
			dep, okElig := eligDeps[exp.DeploymentID]
			if !okElig {
				continue
			}
			dk := depEcoPkg{dep: exp.DeploymentID, eco: exp.Ecosystem, pkg: exp.Package}
			if _, already := plannedByDepPkg[dk]; already {
				continue
			}
			adv, ok := in.Advisories[exp.AdvisoryID]
			if !ok || adv.WithdrawnDay != nil {
				continue
			}
			deKey := depEco{dep: exp.DeploymentID, eco: exp.Ecosystem}
			solver, cached := solvers[deKey]
			if !cached {
				solver = buildDepEcoSolver(&in, dep, exp.Ecosystem, plannedByDepPkg, sharedSlots, remSlots)
				solvers[deKey] = solver
			}
			if bundle := solver.findBundle(exp.Package, adv, remSlots, true, 1); len(bundle) > 0 {
				return fmt.Errorf("rule 4 violated: %d/%d slots used and deployment %s has valid %d-upgrade bundle closing %s",
					usedSlots, in.Slots, exp.DeploymentID, len(bundle), exp.AdvisoryID)
			}
		}
	}

	return nil
}
