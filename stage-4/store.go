package main

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"sort"
	"sync"
)

type expKey struct {
	depID string
	advID string
}

type idempKey struct {
	callerScope string
	key         string
}

type relCanonKey struct {
	eco      string
	pkg      string
	canonVer string
}

func parseReleaseToParsed(r Release) (ParsedRelease, error) {
	if !IsValidEcosystem(r.Ecosystem) {
		return ParsedRelease{}, fmt.Errorf("invalid release ecosystem %q", r.Ecosystem)
	}
	if !IsValidPackageName(r.Package) {
		return ParsedRelease{}, fmt.Errorf("invalid release package %q", r.Package)
	}
	pv, err := ParseEcoVersion(r.Ecosystem, r.Version)
	if err != nil {
		return ParsedRelease{}, err
	}
	if len(r.Requires) > 10 {
		return ParsedRelease{}, fmt.Errorf("release has %d requirements, max 10", len(r.Requires))
	}
	seenReq := make(map[string]struct{}, len(r.Requires))
	cleanReqs := make([]Requirement, 0, len(r.Requires))
	parsedReqs := make([]ParsedRequirement, 0, len(r.Requires))
	for _, req := range r.Requires {
		if !IsValidPackageName(req.Package) {
			return ParsedRelease{}, fmt.Errorf("invalid required package %q", req.Package)
		}
		if req.Package == r.Package {
			return ParsedRelease{}, fmt.Errorf("release %s/%s cannot require itself", r.Ecosystem, r.Package)
		}
		if _, dup := seenReq[req.Package]; dup {
			return ParsedRelease{}, fmt.Errorf("duplicate required package %q in release", req.Package)
		}
		seenReq[req.Package] = struct{}{}
		pr, err := ParseAndValidateRange(r.Ecosystem, req.Range)
		if err != nil {
			return ParsedRelease{}, err
		}
		cleanReqs = append(cleanReqs, req.Clone())
		parsedReqs = append(parsedReqs, ParsedRequirement{
			Package:     req.Package,
			ParsedRange: pr,
		})
	}
	relCopy := Release{
		Ecosystem: r.Ecosystem,
		Package:   r.Package,
		Version:   r.Version,
		Day:       r.Day,
		Requires:  cleanReqs,
	}
	return ParsedRelease{
		Release:        relCopy,
		ParsedVersion:  pv,
		ParsedRequires: parsedReqs,
		Yanked:         false,
	}, nil
}

// ensureIndexed computes and caches (version, via) per running (ecosystem, package)
// for a sorted deployment scan snapshot. Safe for concurrent readers via sync.Once.
func (scan *DepScanAtDay) ensureIndexed(releasesByCanon map[relCanonKey]ParsedRelease) {
	scan.idxOnce.Do(func() {
		n := len(scan.Packages)
		verMap := make(map[EcoPkg]string, n)
		parsedMap := make(map[EcoPkg]PlannerRunningPackage, n)
		viaMap := make(map[EcoPkg][]string, n)

		// scan.Packages is sorted by (Ecosystem, Package), so each ecosystem is a
		// contiguous run whose packages are already in strict ASCII package order.
		i := 0
		for i < n {
			eco := scan.Packages[i].Ecosystem
			j := i + 1
			for j < n && scan.Packages[j].Ecosystem == eco {
				j++
			}
			sub := scan.Packages[i:j]
			m := len(sub)

			idxByName := make(map[string]int, m)
			parsedSub := make([]Version, m)
			for u := 0; u < m; u++ {
				idxByName[sub[u].Package] = u
				pv, err := ParseEcoVersion(eco, sub[u].Version)
				if err == nil {
					parsedSub[u] = pv
				}
			}

			adj := make([][]int, m)
			inDeg := make([]int, m)
			for u := 0; u < m; u++ {
				pv := parsedSub[u]
				if pv.Raw == "" {
					continue
				}
				pr, ok := releasesByCanon[relCanonKey{
					eco:      eco,
					pkg:      sub[u].Package,
					canonVer: pv.CanonKey(),
				}]
				if !ok {
					continue
				}
				for _, req := range pr.ParsedRequires {
					if v, runs := idxByName[req.Package]; runs && v != u {
						adj[u] = append(adj[u], v)
						inDeg[v]++
					}
				}
			}

			viaLists := make([][]string, m)
			visitedMark := make([]int, m)
			for u := 0; u < m; u++ {
				visitedMark[u] = -1
			}
			queue := make([]int, 0, m)

			// Iterate top-level packages in ascending index order == ascending ASCII package order!
			for t := 0; t < m; t++ {
				if inDeg[t] != 0 {
					continue
				}
				topName := sub[t].Package
				queue = queue[:0]
				queue = append(queue, t)
				visitedMark[t] = t
				for head := 0; head < len(queue); head++ {
					curr := queue[head]
					viaLists[curr] = append(viaLists[curr], topName)
					for _, nxt := range adj[curr] {
						if visitedMark[nxt] != t {
							visitedMark[nxt] = t
							queue = append(queue, nxt)
						}
					}
				}
			}

			for u := 0; u < m; u++ {
				ep := EcoPkg{Ecosystem: eco, Package: sub[u].Package}
				verMap[ep] = sub[u].Version
				parsedMap[ep] = PlannerRunningPackage{
					Ecosystem:     eco,
					Package:       sub[u].Package,
					Version:       sub[u].Version,
					ParsedVersion: parsedSub[u],
				}
				if viaLists[u] == nil {
					viaMap[ep] = []string{}
				} else {
					viaMap[ep] = viaLists[u]
				}
			}

			i = j
		}

		scan.verByPkg = verMap
		scan.parsedByPkg = parsedMap
		scan.viaByPkg = viaMap
	})
}

type openExpEntry struct {
	exp       StoredExposure
	parsedVer Version
}

// StoreState holds all indexed in-memory state for O(1) / sub-millisecond operations,
// including Stage 4 bitemporal timelines, late scans, revisions, and accepted risk.
type StoreState struct {
	generation         uint64
	walSeq             uint64
	acceptSeq          uint64
	highestAcceptedDay int64
	minAsOfDay         int64
	importFloorDay     int64
	dayAdvanceLog      []DayAdvanceEntry

	preImportOpenByDep   map[string]map[string]int64
	preImportOpenCount   int
	preImportClosedByDep map[string]map[string][]ClosedExposureSpan
	preImportClosedCount int

	teams                map[string]Team
	activeTokens         map[string]Caller // token -> Caller
	tokenByScope         map[string]string // Caller.ScopeKey() -> current active token
	usedTokens           map[string]struct{}
	deployments          map[string]*Deployment
	sortedDepIDs         []string
	depConfigHist        map[string][]DepConfigAtDay // sorted ascending by (Day, AcceptSeq)
	depScanHist          map[string][]*DepScanAtDay  // sorted ascending by (Day, AcceptSeq)
	depCurrentScan       map[string]*DepScanAtDay
	freezesByDep         map[string][]Freeze
	allFreezes           []Freeze
	releasesByCanon      map[relCanonKey]ParsedRelease
	yankedByCanon        map[relCanonKey]Yank
	releasesByPkg        map[EcoPkg][]ParsedRelease // sorted oldest to newest by ParsedVersion
	advisories           map[string]*AdvisoryEntry
	advisoriesByPkg      map[EcoPkg][]*AdvisoryEntry
	acceptancesByDep     map[string]map[string][]StoredAcceptance
	allAcceptances       []StoredAcceptance
	openExposuresByDep   map[string]map[string]*openExpEntry
	openExposuresCount   int
	closedSpansByDep     map[string]map[string][]ClosedExposureSpan
	plansByDay           map[int64]Plan
	idempotency          map[idempKey]IdempotencyRecord
	cachedPlannerAdvs    map[string]PlannerAdvisory
	cachedPlannerAdvsByP map[EcoPkg][]PlannerAdvisory
}

func newEmptyState() *StoreState {
	return &StoreState{
		dayAdvanceLog:        make([]DayAdvanceEntry, 0),
		preImportOpenByDep:   make(map[string]map[string]int64),
		preImportClosedByDep: make(map[string]map[string][]ClosedExposureSpan),
		teams:                make(map[string]Team),
		activeTokens:         make(map[string]Caller),
		tokenByScope:         make(map[string]string),
		usedTokens:           make(map[string]struct{}),
		deployments:          make(map[string]*Deployment),
		sortedDepIDs:         make([]string, 0),
		depConfigHist:        make(map[string][]DepConfigAtDay),
		depScanHist:          make(map[string][]*DepScanAtDay),
		depCurrentScan:       make(map[string]*DepScanAtDay),
		freezesByDep:         make(map[string][]Freeze),
		allFreezes:           make([]Freeze, 0),
		releasesByCanon:      make(map[relCanonKey]ParsedRelease),
		yankedByCanon:        make(map[relCanonKey]Yank),
		releasesByPkg:        make(map[EcoPkg][]ParsedRelease),
		advisories:           make(map[string]*AdvisoryEntry),
		advisoriesByPkg:      make(map[EcoPkg][]*AdvisoryEntry),
		acceptancesByDep:     make(map[string]map[string][]StoredAcceptance),
		allAcceptances:       make([]StoredAcceptance, 0),
		openExposuresByDep:   make(map[string]map[string]*openExpEntry),
		closedSpansByDep:     make(map[string]map[string][]ClosedExposureSpan),
		plansByDay:           make(map[int64]Plan),
		idempotency:          make(map[idempKey]IdempotencyRecord),
	}
}

func (st *StoreState) ensureDepExpMap(depID string) map[string]*openExpEntry {
	m := st.openExposuresByDep[depID]
	if m == nil {
		m = make(map[string]*openExpEntry)
		st.openExposuresByDep[depID] = m
	}
	return m
}

func (st *StoreState) ensureDepClosedMap(depID string) map[string][]ClosedExposureSpan {
	m := st.closedSpansByDep[depID]
	if m == nil {
		m = make(map[string][]ClosedExposureSpan)
		st.closedSpansByDep[depID] = m
	}
	return m
}

func (st *StoreState) sortedDeploymentIDsLocked() []string {
	if len(st.sortedDepIDs) == len(st.deployments) {
		return st.sortedDepIDs
	}
	ids := make([]string, 0, len(st.deployments))
	for id := range st.deployments {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

func sortDeploymentPackages(pkgs []PackageVersion) {
	slices.SortFunc(pkgs, func(a, b PackageVersion) int {
		if c := cmp.Compare(a.Ecosystem, b.Ecosystem); c != 0 {
			return c
		}
		return cmp.Compare(a.Package, b.Package)
	})
}

func (st *StoreState) isDeploymentFrozen(depID string, day int64) bool {
	for _, f := range st.freezesByDep[depID] {
		if f.From <= day && day <= f.Until {
			return true
		}
	}
	return false
}

func (st *StoreState) minAllowedScanDayLocked() int64 {
	floor := st.highestAcceptedDay - 14
	if floor < 0 {
		floor = 0
	}
	if st.importFloorDay > floor {
		floor = st.importFloorDay
	}
	return floor
}

func (st *StoreState) nextAcceptSeqLocked(day int64) uint64 {
	st.acceptSeq++
	seq := st.acceptSeq
	if day > st.highestAcceptedDay {
		st.highestAcceptedDay = day
		st.dayAdvanceLog = append(st.dayAdvanceLog, DayAdvanceEntry{
			Day:      day,
			FirstSeq: seq,
		})
	}
	return seq
}

// cutoffSeqLocked returns the maximum acceptance sequence number accepted BEFORE the
// service first accepted any request with `day > knownDay` (Stage 4 "Reading what was known").
func (st *StoreState) cutoffSeqLocked(knownDay int64) uint64 {
	if knownDay >= st.highestAcceptedDay {
		return st.acceptSeq
	}
	idx := sort.Search(len(st.dayAdvanceLog), func(i int) bool {
		return st.dayAdvanceLog[i].Day > knownDay
	})
	if idx >= len(st.dayAdvanceLog) {
		return st.acceptSeq
	}
	firstGT := st.dayAdvanceLog[idx].FirstSeq
	if firstGT == 0 {
		return 0
	}
	return firstGT - 1
}

func (st *StoreState) configAtLocked(depID string, day int64, maxSeq uint64) (DepConfigAtDay, bool) {
	hist := st.depConfigHist[depID]
	if len(hist) == 0 {
		return DepConfigAtDay{}, false
	}
	gt := sort.Search(len(hist), func(i int) bool {
		return hist[i].Day > day
	})
	for i := gt - 1; i >= 0; i-- {
		if hist[i].AcceptSeq <= maxSeq {
			return hist[i], true
		}
	}
	return DepConfigAtDay{}, false
}

func (st *StoreState) configAsOfLocked(depID string, day int64) (DepConfigAtDay, bool) {
	return st.configAtLocked(depID, day, st.acceptSeq)
}

func (st *StoreState) scanAtLocked(depID string, day int64, maxSeq uint64) *DepScanAtDay {
	hist := st.depScanHist[depID]
	if len(hist) == 0 {
		return nil
	}
	gt := sort.Search(len(hist), func(i int) bool {
		return hist[i].Day > day
	})
	for i := gt - 1; i >= 0; i-- {
		if hist[i].AcceptSeq <= maxSeq {
			return hist[i]
		}
	}
	return nil
}

func (st *StoreState) scanAsOfLocked(depID string, day int64) *DepScanAtDay {
	return st.scanAtLocked(depID, day, st.acceptSeq)
}

func (st *StoreState) deploymentAsOfLocked(depID string, day int64) (Deployment, bool) {
	dep, exists := st.deployments[depID]
	if !exists {
		return Deployment{}, false
	}
	cfg, okCfg := st.configAsOfLocked(depID, day)
	if !okCfg {
		return Deployment{}, false
	}
	wins := make([]int, len(cfg.Windows))
	copy(wins, cfg.Windows)

	var pkgs []PackageVersion
	var lsd *int64
	if sc := st.scanAsOfLocked(depID, day); sc != nil {
		pkgs = make([]PackageVersion, len(sc.Packages))
		copy(pkgs, sc.Packages)
		d := sc.Day
		lsd = &d
	} else {
		pkgs = []PackageVersion{}
	}

	return Deployment{
		DeploymentID: dep.DeploymentID,
		TeamID:       dep.TeamID,
		Criticality:  cfg.Criticality,
		Windows:      wins,
		Packages:     pkgs,
		LastScanDay:  lsd,
	}, true
}

// acceptedUntilLocked returns the highest `until` among acceptances of (depID, advID)
// accepted within `maxSeq` that cover `day` (from <= day <= until), or nil if none.
func (st *StoreState) acceptedUntilLocked(depID, advID string, day int64, maxSeq uint64) *int64 {
	if len(st.allAcceptances) == 0 {
		return nil
	}
	depMap := st.acceptancesByDep[depID]
	if len(depMap) == 0 {
		return nil
	}
	list := depMap[advID]
	if len(list) == 0 {
		return nil
	}
	found := false
	var best int64
	for i := range list {
		acc := &list[i]
		if acc.AcceptSeq > maxSeq {
			continue
		}
		if acc.From <= day && day <= acc.Until {
			if !found || acc.Until > best {
				best = acc.Until
				found = true
			}
		}
	}
	if !found {
		return nil
	}
	return &best
}

// insertDepScanLocked inserts scanEntry into depScanHist[depID] in ascending (Day, AcceptSeq)
// order and synchronizes dep.Packages, dep.LastScanDay, and depCurrentScan[depID].
func (st *StoreState) insertDepScanLocked(depID string, scanEntry *DepScanAtDay) (wasLateOrSameDay bool) {
	scans := st.depScanHist[depID]
	if len(scans) == 0 {
		scans = []*DepScanAtDay{scanEntry}
	} else {
		last := scans[len(scans)-1]
		if last.Day < scanEntry.Day {
			scans = append(scans, scanEntry)
		} else if last.Day == scanEntry.Day && last.AcceptSeq <= scanEntry.AcceptSeq {
			scans = append(scans, scanEntry)
			wasLateOrSameDay = true
		} else {
			wasLateOrSameDay = true
			pos := sort.Search(len(scans), func(i int) bool {
				if scans[i].Day != scanEntry.Day {
					return scans[i].Day > scanEntry.Day
				}
				return scans[i].AcceptSeq > scanEntry.AcceptSeq
			})
			scans = append(scans, nil)
			copy(scans[pos+1:], scans[pos:])
			scans[pos] = scanEntry
		}
	}
	st.depScanHist[depID] = scans

	latest := scans[len(scans)-1]
	st.depCurrentScan[depID] = latest
	dep := st.deployments[depID]
	pkgsCopy := make([]PackageVersion, len(latest.Packages))
	copy(pkgsCopy, latest.Packages)
	dep.Packages = pkgsCopy
	lsd := latest.Day
	dep.LastScanDay = &lsd
	return wasLateOrSameDay
}

// evaluatePairTimelineUpToLocked evaluates the exact bitemporal moment history of (depID, adv)
// up to (Day <= asOfLimit, AcceptSeq <= maxSeq).
func (st *StoreState) evaluatePairTimelineUpToLocked(
	depID string,
	adv *AdvisoryEntry,
	asOfLimit int64,
	maxSeq uint64,
	recordClosed bool,
) (
	closed []ClosedExposureSpan,
	isOpen bool,
	openedDay int64,
	spanStartDay int64,
	openRawVer string,
	openParsedVer Version,
) {
	ep := EcoPkg{Ecosystem: adv.Ecosystem, Package: adv.Package}
	depPreClosed := st.preImportClosedByDep[depID]
	depPreOpen := st.preImportOpenByDep[depID]

	if asOfLimit < st.importFloorDay {
		for _, cs := range depPreClosed[adv.AdvisoryID] {
			if cs.StartDay <= asOfLimit && asOfLimit < cs.EndDay {
				if sc := st.scanAtLocked(depID, asOfLimit, 0); sc != nil {
					sc.ensureIndexed(st.releasesByCanon)
					if rp, runs := sc.parsedByPkg[ep]; runs {
						openRawVer = rp.Version
						openParsedVer = rp.ParsedVersion
					}
				}
				return nil, true, cs.OpenedDay, cs.StartDay, openRawVer, openParsedVer
			}
		}
		if preOpened, wasOpen := depPreOpen[adv.AdvisoryID]; wasOpen {
			sDay := preOpened
			if st.minAsOfDay > sDay {
				sDay = st.minAsOfDay
			}
			if sDay <= asOfLimit {
				if sc := st.scanAtLocked(depID, asOfLimit, 0); sc != nil {
					sc.ensureIndexed(st.releasesByCanon)
					if rp, runs := sc.parsedByPkg[ep]; runs {
						openRawVer = rp.Version
						openParsedVer = rp.ParsedVersion
					}
				}
				return nil, true, preOpened, sDay, openRawVer, openParsedVer
			}
		}
		return nil, false, 0, 0, "", Version{}
	}

	if recordClosed {
		if preClosed := depPreClosed[adv.AdvisoryID]; len(preClosed) > 0 {
			closed = make([]ClosedExposureSpan, len(preClosed))
			copy(closed, preClosed)
		}
	}

	scans := st.depScanHist[depID]
	var curScan *DepScanAtDay
	sIdx := 0
	for sIdx < len(scans) && scans[sIdx].AcceptSeq == 0 {
		curScan = scans[sIdx]
		sIdx++
	}

	revs := adv.Revisions
	var curRev *AdvRevision
	rIdx := 0
	for rIdx < len(revs) && revs[rIdx].AcceptSeq == 0 {
		curRev = &revs[rIdx]
		rIdx++
	}

	if preOpened, wasOpen := depPreOpen[adv.AdvisoryID]; wasOpen {
		isOpen = true
		openedDay = preOpened
		spanStartDay = preOpened
		if st.minAsOfDay > spanStartDay {
			spanStartDay = st.minAsOfDay
		}
		if curScan != nil {
			curScan.ensureIndexed(st.releasesByCanon)
			if rp, runs := curScan.parsedByPkg[ep]; runs {
				openRawVer = rp.Version
				openParsedVer = rp.ParsedVersion
			}
		}
	}

	for {
		for sIdx < len(scans) && scans[sIdx].AcceptSeq > maxSeq {
			sIdx++
		}
		for rIdx < len(revs) && revs[rIdx].AcceptSeq > maxSeq {
			rIdx++
		}
		hasS := sIdx < len(scans) && scans[sIdx].Day <= asOfLimit
		hasR := rIdx < len(revs) && revs[rIdx].Day <= asOfLimit
		if !hasS && !hasR {
			break
		}
		takeScan := false
		if hasS && !hasR {
			takeScan = true
		} else if hasS && hasR {
			sc := scans[sIdx]
			rv := &revs[rIdx]
			if sc.Day < rv.Day || (sc.Day == rv.Day && sc.AcceptSeq < rv.AcceptSeq) {
				takeScan = true
			}
		}

		var evDay int64
		if takeScan {
			curScan = scans[sIdx]
			evDay = curScan.Day
			sIdx++
		} else {
			curRev = &revs[rIdx]
			evDay = curRev.Day
			rIdx++
		}

		holds := false
		var matchedRaw string
		var matchedParsed Version
		if curScan != nil && curRev != nil && !curRev.Withdrawn {
			curScan.ensureIndexed(st.releasesByCanon)
			if rp, runs := curScan.parsedByPkg[ep]; runs && rp.ParsedVersion.Raw != "" && curRev.MatchesVersion(rp.ParsedVersion) {
				holds = true
				matchedRaw = rp.Version
				matchedParsed = rp.ParsedVersion
			}
		}

		if holds {
			openRawVer = matchedRaw
			openParsedVer = matchedParsed
			if !isOpen {
				isOpen = true
				openedDay = evDay
				spanStartDay = evDay
			}
		} else if isOpen {
			if recordClosed && spanStartDay < evDay {
				closed = append(closed, ClosedExposureSpan{
					DeploymentID: depID,
					AdvisoryID:   adv.AdvisoryID,
					StartDay:     spanStartDay,
					EndDay:       evDay,
					OpenedDay:    openedDay,
				})
			}
			isOpen = false
			openRawVer = ""
			openParsedVer = Version{}
		}
	}

	return closed, isOpen, openedDay, spanStartDay, openRawVer, openParsedVer
}

func (st *StoreState) recomputePairTimelineLocked(depID string, adv *AdvisoryEntry) {
	depExps := st.ensureDepExpMap(depID)
	if _, existed := depExps[adv.AdvisoryID]; existed {
		delete(depExps, adv.AdvisoryID)
		st.openExposuresCount--
	}
	depClosed := st.ensureDepClosedMap(depID)
	delete(depClosed, adv.AdvisoryID)

	closed, isOpen, openedDay, spanStartDay, openRawVer, openParsedVer := st.evaluatePairTimelineUpToLocked(
		depID, adv, math.MaxInt64, st.acceptSeq, true,
	)
	if len(closed) > 0 {
		depClosed[adv.AdvisoryID] = closed
	}
	if isOpen {
		depExps[adv.AdvisoryID] = &openExpEntry{
			exp: StoredExposure{
				DeploymentID: depID,
				AdvisoryID:   adv.AdvisoryID,
				Ecosystem:    adv.Ecosystem,
				Package:      adv.Package,
				Version:      openRawVer,
				OpenedDay:    openedDay,
				FixBy:        openedDay + FixByOffset(adv.Severity),
				startDay:     spanStartDay,
			},
			parsedVer: openParsedVer,
		}
		st.openExposuresCount++
	}
}

type epScanPoint struct {
	day       int64
	seq       uint64
	runs      bool
	rawVer    string
	parsedVer Version
}

// recomputeDeploymentExposuresLocked rebuilds all open exposures and closed spans for `depID`
// with zero inner-loop map lookups per advisory.
func (st *StoreState) recomputeDeploymentExposuresLocked(depID string) {
	if existing := st.openExposuresByDep[depID]; len(existing) > 0 {
		st.openExposuresCount -= len(existing)
	}
	depExps := make(map[string]*openExpEntry)
	st.openExposuresByDep[depID] = depExps
	depClosed := make(map[string][]ClosedExposureSpan)
	st.closedSpansByDep[depID] = depClosed

	scans := st.depScanHist[depID]
	touchedEPs := make(map[EcoPkg]struct{}, 32)
	for _, sc := range scans {
		sc.ensureIndexed(st.releasesByCanon)
		for ep := range sc.parsedByPkg {
			touchedEPs[ep] = struct{}{}
		}
	}

	// Include any pre-import advisories for depID even if depID has no scans of that package anymore.
	handledAdvs := make(map[string]struct{}, 128)
	var pts []epScanPoint
	for ep := range touchedEPs {
		advList := st.advisoriesByPkg[ep]
		if len(advList) == 0 {
			continue
		}
		pts = pts[:0]
		if cap(pts) < len(scans) {
			pts = make([]epScanPoint, 0, len(scans))
		}
		for _, sc := range scans {
			rp, runs := sc.parsedByPkg[ep]
			if runs && rp.ParsedVersion.Raw != "" {
				pts = append(pts, epScanPoint{
					day:       sc.Day,
					seq:       sc.AcceptSeq,
					runs:      true,
					rawVer:    rp.Version,
					parsedVer: rp.ParsedVersion,
				})
			} else {
				pts = append(pts, epScanPoint{
					day:  sc.Day,
					seq:  sc.AcceptSeq,
					runs: false,
				})
			}
		}

		for _, adv := range advList {
			handledAdvs[adv.AdvisoryID] = struct{}{}
			st.recomputePairWithPointsLocked(depID, adv, pts, depExps, depClosed)
		}
	}

	for advID, preList := range st.preImportClosedByDep[depID] {
		if _, done := handledAdvs[advID]; done {
			continue
		}
		if adv, ok := st.advisories[advID]; ok {
			handledAdvs[advID] = struct{}{}
			st.recomputePairTimelineLocked(depID, adv)
		} else if len(preList) > 0 {
			cp := make([]ClosedExposureSpan, len(preList))
			copy(cp, preList)
			depClosed[advID] = cp
		}
	}
	for advID := range st.preImportOpenByDep[depID] {
		if _, done := handledAdvs[advID]; done {
			continue
		}
		if adv, ok := st.advisories[advID]; ok {
			handledAdvs[advID] = struct{}{}
			st.recomputePairTimelineLocked(depID, adv)
		}
	}
}

func (st *StoreState) recomputePairWithPointsLocked(
	depID string,
	adv *AdvisoryEntry,
	pts []epScanPoint,
	depExps map[string]*openExpEntry,
	depClosed map[string][]ClosedExposureSpan,
) {
	var closed []ClosedExposureSpan
	if depPreC := st.preImportClosedByDep[depID]; depPreC != nil {
		if preClosed := depPreC[adv.AdvisoryID]; len(preClosed) > 0 {
			closed = make([]ClosedExposureSpan, len(preClosed))
			copy(closed, preClosed)
		}
	}

	var curPt *epScanPoint
	sIdx := 0
	for sIdx < len(pts) && pts[sIdx].seq == 0 {
		curPt = &pts[sIdx]
		sIdx++
	}

	revs := adv.Revisions
	var curRev *AdvRevision
	rIdx := 0
	for rIdx < len(revs) && revs[rIdx].AcceptSeq == 0 {
		curRev = &revs[rIdx]
		rIdx++
	}

	isOpen := false
	var openedDay, spanStartDay int64
	var openRawVer string
	var openParsedVer Version
	if depPreO := st.preImportOpenByDep[depID]; depPreO != nil {
		if preOpened, wasOpen := depPreO[adv.AdvisoryID]; wasOpen {
			isOpen = true
			openedDay = preOpened
			spanStartDay = preOpened
			if st.minAsOfDay > spanStartDay {
				spanStartDay = st.minAsOfDay
			}
			if curPt != nil && curPt.runs {
				openRawVer = curPt.rawVer
				openParsedVer = curPt.parsedVer
			}
		}
	}

	for {
		hasS := sIdx < len(pts)
		hasR := rIdx < len(revs)
		if !hasS && !hasR {
			break
		}
		takeScan := false
		if hasS && !hasR {
			takeScan = true
		} else if hasS && hasR {
			if pts[sIdx].day < revs[rIdx].Day || (pts[sIdx].day == revs[rIdx].Day && pts[sIdx].seq < revs[rIdx].AcceptSeq) {
				takeScan = true
			}
		}

		var evDay int64
		if takeScan {
			curPt = &pts[sIdx]
			evDay = curPt.day
			sIdx++
		} else {
			curRev = &revs[rIdx]
			evDay = curRev.Day
			rIdx++
		}

		holds := curPt != nil && curPt.runs && curRev != nil && !curRev.Withdrawn && curRev.MatchesVersion(curPt.parsedVer)
		if holds {
			openRawVer = curPt.rawVer
			openParsedVer = curPt.parsedVer
			if !isOpen {
				isOpen = true
				openedDay = evDay
				spanStartDay = evDay
			}
		} else if isOpen {
			if spanStartDay < evDay {
				closed = append(closed, ClosedExposureSpan{
					DeploymentID: depID,
					AdvisoryID:   adv.AdvisoryID,
					StartDay:     spanStartDay,
					EndDay:       evDay,
					OpenedDay:    openedDay,
				})
			}
			isOpen = false
			openRawVer = ""
			openParsedVer = Version{}
		}
	}

	if len(closed) > 0 {
		depClosed[adv.AdvisoryID] = closed
	}
	if isOpen {
		depExps[adv.AdvisoryID] = &openExpEntry{
			exp: StoredExposure{
				DeploymentID: depID,
				AdvisoryID:   adv.AdvisoryID,
				Ecosystem:    adv.Ecosystem,
				Package:      adv.Package,
				Version:      openRawVer,
				OpenedDay:    openedDay,
				FixBy:        openedDay + FixByOffset(adv.Severity),
				startDay:     spanStartDay,
			},
			parsedVer: openParsedVer,
		}
		st.openExposuresCount++
	}
}

func (st *StoreState) recomputeAdvisoryExposuresLocked(adv *AdvisoryEntry) {
	for _, depID := range st.sortedDeploymentIDsLocked() {
		if len(st.depScanHist[depID]) == 0 {
			_, hasPre := st.preImportClosedByDep[depID][adv.AdvisoryID]
			_, hasOpen := st.preImportOpenByDep[depID][adv.AdvisoryID]
			if !hasPre && !hasOpen {
				continue
			}
		}
		st.recomputePairTimelineLocked(depID, adv)
	}
}

// buildStateFromSnapshot validates referential integrity and builds indexed StoreState.
func buildStateFromSnapshot(data SnapshotData, generation uint64, walSeq uint64) (*StoreState, error) {
	if len(data.DepTimelines) == 0 && (len(data.DepHistories) > 0 || (len(data.Deployments) > 0 && len(data.AdvMeta) == 0)) {
		upgradeLegacySnapshotToV4InMemory(&data)
	}

	if data.MinAsOfDay < 0 || data.MinAsOfDay > data.HighestAcceptedDay {
		return nil, fmt.Errorf("invalid min_as_of_day %d (highest_accepted_day=%d)", data.MinAsOfDay, data.HighestAcceptedDay)
	}
	if data.ImportFloorDay < 0 || data.ImportFloorDay > data.HighestAcceptedDay {
		return nil, fmt.Errorf("invalid import_floor_day %d (highest_accepted_day=%d)", data.ImportFloorDay, data.HighestAcceptedDay)
	}
	if data.MinAsOfDay > data.ImportFloorDay && data.ImportFloorDay > 0 {
		return nil, fmt.Errorf("min_as_of_day %d > import_floor_day %d", data.MinAsOfDay, data.ImportFloorDay)
	}

	st := newEmptyState()
	st.generation = generation
	st.walSeq = walSeq
	st.acceptSeq = data.AcceptSeq
	st.highestAcceptedDay = data.HighestAcceptedDay
	st.minAsOfDay = data.MinAsOfDay
	st.importFloorDay = data.ImportFloorDay

	for i, da := range data.DayAdvanceLog {
		if da.Day <= 0 || da.Day > data.HighestAcceptedDay {
			return nil, fmt.Errorf("invalid day_advance_log day %d", da.Day)
		}
		if da.FirstSeq == 0 || da.FirstSeq > data.AcceptSeq {
			return nil, fmt.Errorf("invalid day_advance_log first_seq %d (accept_seq=%d)", da.FirstSeq, data.AcceptSeq)
		}
		if i > 0 {
			if da.Day <= data.DayAdvanceLog[i-1].Day || da.FirstSeq <= data.DayAdvanceLog[i-1].FirstSeq {
				return nil, fmt.Errorf("day_advance_log not strictly increasing")
			}
		}
		st.dayAdvanceLog = append(st.dayAdvanceLog, da)
	}

	for _, t := range data.Teams {
		if _, dup := st.teams[t.TeamID]; dup {
			return nil, fmt.Errorf("duplicate team_id %q", t.TeamID)
		}
		st.teams[t.TeamID] = t
	}

	for _, tok := range data.UsedTokens {
		if _, dup := st.usedTokens[tok]; dup {
			return nil, fmt.Errorf("duplicate used token")
		}
		st.usedTokens[tok] = struct{}{}
	}

	for _, at := range data.ActiveTokens {
		if _, wasUsed := st.usedTokens[at.Token]; !wasUsed {
			return nil, fmt.Errorf("active token missing from used_tokens")
		}
		if _, dup := st.activeTokens[at.Token]; dup {
			return nil, fmt.Errorf("duplicate active token")
		}
		if at.Kind == CallerTeam {
			if _, ok := st.teams[at.TeamID]; !ok {
				return nil, fmt.Errorf("active token references unknown team %q", at.TeamID)
			}
		}
		c := Caller{Kind: at.Kind, TeamID: at.TeamID}
		scope := c.ScopeKey()
		if _, dupScope := st.tokenByScope[scope]; dupScope {
			return nil, fmt.Errorf("multiple active tokens for scope %q", scope)
		}
		st.activeTokens[at.Token] = c
		st.tokenByScope[scope] = at.Token
	}

	for _, r := range data.Releases {
		if r.Day < 0 || r.Day > data.HighestAcceptedDay {
			return nil, fmt.Errorf("release day %d out of range", r.Day)
		}
		pr, err := parseReleaseToParsed(r)
		if err != nil {
			return nil, err
		}
		rk := relCanonKey{eco: pr.Ecosystem, pkg: pr.Package, canonVer: pr.ParsedVersion.CanonKey()}
		if _, dup := st.releasesByCanon[rk]; dup {
			return nil, fmt.Errorf("duplicate release %s/%s@%s", r.Ecosystem, r.Package, r.Version)
		}
		st.releasesByCanon[rk] = pr
		ep := EcoPkg{Ecosystem: pr.Ecosystem, Package: pr.Package}
		st.releasesByPkg[ep] = append(st.releasesByPkg[ep], pr)
	}

	for _, y := range data.Yanks {
		if y.Day < 0 || y.Day > data.HighestAcceptedDay {
			return nil, fmt.Errorf("yank day %d out of range", y.Day)
		}
		pv, err := ParseEcoVersion(y.Ecosystem, y.Version)
		if err != nil {
			return nil, err
		}
		rk := relCanonKey{eco: y.Ecosystem, pkg: y.Package, canonVer: pv.CanonKey()}
		rel, exists := st.releasesByCanon[rk]
		if !exists || rel.Version != y.Version {
			return nil, fmt.Errorf("yank references unknown release %s/%s@%s", y.Ecosystem, y.Package, y.Version)
		}
		if _, dup := st.yankedByCanon[rk]; dup {
			return nil, fmt.Errorf("duplicate yank %s/%s@%s", y.Ecosystem, y.Package, y.Version)
		}
		st.yankedByCanon[rk] = y
		rel.Yanked = true
		st.releasesByCanon[rk] = rel
	}

	for ep, rels := range st.releasesByPkg {
		for i := range rels {
			rk := relCanonKey{eco: ep.Ecosystem, pkg: ep.Package, canonVer: rels[i].ParsedVersion.CanonKey()}
			if _, yanked := st.yankedByCanon[rk]; yanked {
				rels[i].Yanked = true
			}
		}
		slices.SortFunc(rels, func(a, b ParsedRelease) int {
			return a.ParsedVersion.Compare(b.ParsedVersion)
		})
		st.releasesByPkg[ep] = rels
	}

	for _, d := range data.Deployments {
		if _, dup := st.deployments[d.DeploymentID]; dup {
			return nil, fmt.Errorf("duplicate deployment_id %q", d.DeploymentID)
		}
		if _, ok := st.teams[d.TeamID]; !ok {
			return nil, fmt.Errorf("deployment %q references unknown team %q", d.DeploymentID, d.TeamID)
		}
		if d.LastScanDay == nil && len(d.Packages) > 0 {
			return nil, fmt.Errorf("deployment %q has packages without scan", d.DeploymentID)
		}
		if d.LastScanDay != nil && (*d.LastScanDay < 0 || *d.LastScanDay > data.HighestAcceptedDay) {
			return nil, fmt.Errorf("deployment %q last_scan_day out of range", d.DeploymentID)
		}
		for _, pv := range d.Packages {
			parsedV, err := ParseEcoVersion(pv.Ecosystem, pv.Version)
			if err != nil {
				return nil, err
			}
			rk := relCanonKey{eco: pv.Ecosystem, pkg: pv.Package, canonVer: parsedV.CanonKey()}
			if _, ok := st.releasesByCanon[rk]; !ok {
				return nil, fmt.Errorf("deployment %q runs unknown release %s/%s@%s", d.DeploymentID, pv.Ecosystem, pv.Package, pv.Version)
			}
		}
		clone := d.Clone()
		sortDeploymentPackages(clone.Packages)
		st.deployments[clone.DeploymentID] = &clone
		st.sortedDepIDs = append(st.sortedDepIDs, clone.DeploymentID)
		st.openExposuresByDep[clone.DeploymentID] = make(map[string]*openExpEntry)
		st.closedSpansByDep[clone.DeploymentID] = make(map[string][]ClosedExposureSpan)
	}
	slices.Sort(st.sortedDepIDs)

	// Validate and load per-deployment bitemporal config & scan timelines.
	seenHistDep := make(map[string]struct{}, len(data.DepTimelines))
	for _, dt := range data.DepTimelines {
		dep, ok := st.deployments[dt.DeploymentID]
		if !ok {
			return nil, fmt.Errorf("dep_timelines references unknown deployment %q", dt.DeploymentID)
		}
		if _, dup := seenHistDep[dt.DeploymentID]; dup {
			return nil, fmt.Errorf("duplicate dep_timelines entry for %q", dt.DeploymentID)
		}
		seenHistDep[dt.DeploymentID] = struct{}{}

		if len(dt.Configs) == 0 {
			return nil, fmt.Errorf("deployment %q has empty config timeline", dt.DeploymentID)
		}
		cfgs := make([]DepConfigAtDay, 0, len(dt.Configs))
		for i, c := range dt.Configs {
			if c.Day < 0 || c.Day > data.HighestAcceptedDay {
				return nil, fmt.Errorf("deployment %q config day %d out of range", dt.DeploymentID, c.Day)
			}
			if c.AcceptSeq > data.AcceptSeq {
				return nil, fmt.Errorf("deployment %q config accept_seq %d > accept_seq %d", dt.DeploymentID, c.AcceptSeq, data.AcceptSeq)
			}
			if i > 0 {
				prev := dt.Configs[i-1]
				if c.Day < prev.Day || (c.Day == prev.Day && c.AcceptSeq <= prev.AcceptSeq) {
					return nil, fmt.Errorf("deployment %q config timeline not strictly ordered by (day, accept_seq)", dt.DeploymentID)
				}
			}
			cfgs = append(cfgs, c.Clone())
		}
		if cfgs[0].Day > data.MinAsOfDay {
			return nil, fmt.Errorf("deployment %q initial config day %d > min_as_of_day %d", dt.DeploymentID, cfgs[0].Day, data.MinAsOfDay)
		}
		lastCfg := cfgs[len(cfgs)-1]
		if lastCfg.Criticality != dep.Criticality || !slices.Equal(lastCfg.Windows, dep.Windows) {
			return nil, fmt.Errorf("deployment %q current config does not match last config timeline entry", dt.DeploymentID)
		}
		st.depConfigHist[dt.DeploymentID] = cfgs

		if dep.LastScanDay == nil {
			if len(dt.Scans) != 0 {
				return nil, fmt.Errorf("deployment %q has scans despite null last_scan_day", dt.DeploymentID)
			}
			st.depScanHist[dt.DeploymentID] = nil
		} else {
			if len(dt.Scans) == 0 {
				return nil, fmt.Errorf("deployment %q has last_scan_day %d with empty scan timeline", dt.DeploymentID, *dep.LastScanDay)
			}
			scans := make([]*DepScanAtDay, 0, len(dt.Scans))
			for i, sc := range dt.Scans {
				if sc.Day < 0 || sc.Day > data.HighestAcceptedDay {
					return nil, fmt.Errorf("deployment %q scan day %d out of range", dt.DeploymentID, sc.Day)
				}
				if sc.AcceptSeq > data.AcceptSeq {
					return nil, fmt.Errorf("deployment %q scan accept_seq %d > accept_seq %d", dt.DeploymentID, sc.AcceptSeq, data.AcceptSeq)
				}
				if sc.AcceptSeq > 0 && sc.Day < data.ImportFloorDay {
					return nil, fmt.Errorf("deployment %q post-import scan day %d < import_floor_day %d", dt.DeploymentID, sc.Day, data.ImportFloorDay)
				}
				if i > 0 {
					prev := dt.Scans[i-1]
					if sc.Day < prev.Day || (sc.Day == prev.Day && sc.AcceptSeq <= prev.AcceptSeq) {
						return nil, fmt.Errorf("deployment %q scan timeline not strictly ordered by (day, accept_seq)", dt.DeploymentID)
					}
				}
				for _, pv := range sc.Packages {
					parsedV, err := ParseEcoVersion(pv.Ecosystem, pv.Version)
					if err != nil {
						return nil, err
					}
					rk := relCanonKey{eco: pv.Ecosystem, pkg: pv.Package, canonVer: parsedV.CanonKey()}
					if _, ok := st.releasesByCanon[rk]; !ok {
						return nil, fmt.Errorf("scan on %q runs unknown release %s/%s@%s", dt.DeploymentID, pv.Ecosystem, pv.Package, pv.Version)
					}
				}
				sorted := make([]PackageVersion, len(sc.Packages))
				copy(sorted, sc.Packages)
				sortDeploymentPackages(sorted)
				scans = append(scans, newDepScanAtDay(sc.Day, sc.AcceptSeq, sorted))
			}
			lastSc := scans[len(scans)-1]
			if lastSc.Day != *dep.LastScanDay || !slices.Equal(lastSc.Packages, dep.Packages) {
				return nil, fmt.Errorf("deployment %q current packages/last_scan_day mismatch with latest scan", dt.DeploymentID)
			}
			lastSc.ensureIndexed(st.releasesByCanon)
			st.depCurrentScan[dt.DeploymentID] = lastSc
			st.depScanHist[dt.DeploymentID] = scans
		}
	}
	if len(seenHistDep) != len(st.deployments) {
		return nil, fmt.Errorf("dep_timelines count %d != deployments count %d", len(seenHistDep), len(st.deployments))
	}

	for _, f := range data.Freezes {
		if _, ok := st.deployments[f.DeploymentID]; !ok {
			return nil, fmt.Errorf("freeze references unknown deployment %q", f.DeploymentID)
		}
		if f.Day < 0 || f.Day > data.HighestAcceptedDay || f.From < f.Day || f.Until < f.From {
			return nil, fmt.Errorf("invalid freeze bounds %v", f)
		}
		st.freezesByDep[f.DeploymentID] = append(st.freezesByDep[f.DeploymentID], f)
		st.allFreezes = append(st.allFreezes, f)
	}

	metaByAdv := make(map[string]StoredAdvisoryMeta, len(data.AdvMeta))
	for _, m := range data.AdvMeta {
		if _, dup := metaByAdv[m.AdvisoryID]; dup {
			return nil, fmt.Errorf("duplicate adv_meta for %q", m.AdvisoryID)
		}
		metaByAdv[m.AdvisoryID] = m
	}
	if len(metaByAdv) != len(data.Advisories) {
		return nil, fmt.Errorf("adv_meta count %d != advisories count %d", len(metaByAdv), len(data.Advisories))
	}

	for _, a := range data.Advisories {
		if _, dup := st.advisories[a.AdvisoryID]; dup {
			return nil, fmt.Errorf("duplicate advisory_id %q", a.AdvisoryID)
		}
		meta, hasMeta := metaByAdv[a.AdvisoryID]
		if !hasMeta {
			return nil, fmt.Errorf("missing adv_meta for advisory %q", a.AdvisoryID)
		}
		if a.PublishedDay < 0 || a.PublishedDay > data.HighestAcceptedDay {
			return nil, fmt.Errorf("advisory %q published_day out of range", a.AdvisoryID)
		}
		if meta.PublishAcceptSeq > data.AcceptSeq {
			return nil, fmt.Errorf("advisory %q publish_accept_seq out of range", a.AdvisoryID)
		}
		if a.ExploitedDay != nil {
			if *a.ExploitedDay < a.PublishedDay || *a.ExploitedDay > data.HighestAcceptedDay {
				return nil, fmt.Errorf("advisory %q exploited_day out of range", a.AdvisoryID)
			}
			if meta.ExploitedAcceptSeq > data.AcceptSeq {
				return nil, fmt.Errorf("advisory %q exploited_accept_seq out of range", a.AdvisoryID)
			}
		} else if meta.ExploitedAcceptSeq != 0 {
			return nil, fmt.Errorf("advisory %q has non-zero exploited_accept_seq with null exploited_day", a.AdvisoryID)
		}
		if a.AmendedDay != nil && (*a.AmendedDay < a.PublishedDay || *a.AmendedDay > data.HighestAcceptedDay) {
			return nil, fmt.Errorf("advisory %q amended_day out of range", a.AdvisoryID)
		}
		if a.WithdrawnDay != nil && (*a.WithdrawnDay < a.PublishedDay || *a.WithdrawnDay > data.HighestAcceptedDay) {
			return nil, fmt.Errorf("advisory %q withdrawn_day out of range", a.AdvisoryID)
		}

		if len(meta.Revisions) == 0 {
			return nil, fmt.Errorf("advisory %q has empty revisions", a.AdvisoryID)
		}
		revs := make([]AdvRevision, 0, len(meta.Revisions))
		for i, rv := range meta.Revisions {
			if rv.Day < a.PublishedDay || rv.Day > data.HighestAcceptedDay {
				return nil, fmt.Errorf("advisory %q revision day %d out of range", a.AdvisoryID, rv.Day)
			}
			if rv.AcceptSeq > data.AcceptSeq {
				return nil, fmt.Errorf("advisory %q revision accept_seq out of range", a.AdvisoryID)
			}
			if i == 0 {
				if rv.Day != a.PublishedDay || rv.AcceptSeq != meta.PublishAcceptSeq || rv.Withdrawn {
					return nil, fmt.Errorf("advisory %q initial revision mismatch", a.AdvisoryID)
				}
			} else {
				prev := meta.Revisions[i-1]
				if prev.Withdrawn {
					return nil, fmt.Errorf("advisory %q has revision after withdrawal", a.AdvisoryID)
				}
				if rv.Day < prev.Day || (rv.Day == prev.Day && rv.AcceptSeq <= prev.AcceptSeq) {
					return nil, fmt.Errorf("advisory %q revisions not strictly ordered", a.AdvisoryID)
				}
			}
			if rv.Severity < 0 || rv.Severity > 100 || len(rv.Ranges) < 1 || len(rv.Ranges) > 10 {
				return nil, fmt.Errorf("advisory %q revision invalid severity or ranges", a.AdvisoryID)
			}
			prs := make([]ParsedRange, 0, len(rv.Ranges))
			for _, rng := range rv.Ranges {
				pr, err := ParseAndValidateRange(a.Ecosystem, rng)
				if err != nil {
					return nil, err
				}
				prs = append(prs, pr)
			}
			revs = append(revs, AdvRevision{
				Day:          rv.Day,
				AcceptSeq:    rv.AcceptSeq,
				Ranges:       cloneVersionRanges(rv.Ranges),
				ParsedRanges: prs,
				Severity:     rv.Severity,
				Withdrawn:    rv.Withdrawn,
			})
		}

		lastRev := revs[len(revs)-1]
		if lastRev.Severity != a.Severity || !equalVersionRanges(lastRev.Ranges, a.Ranges) {
			return nil, fmt.Errorf("advisory %q current ranges/severity mismatch with last revision", a.AdvisoryID)
		}
		if lastRev.Withdrawn != (a.WithdrawnDay != nil) {
			return nil, fmt.Errorf("advisory %q withdrawn state mismatch with last revision", a.AdvisoryID)
		}
		if a.WithdrawnDay != nil && *a.WithdrawnDay != lastRev.Day {
			return nil, fmt.Errorf("advisory %q withdrawn_day mismatch with withdrawal revision", a.AdvisoryID)
		}

		curParsed := make([]ParsedRange, len(lastRev.ParsedRanges))
		copy(curParsed, lastRev.ParsedRanges)
		ae := &AdvisoryEntry{
			Advisory:           a.Clone(),
			ParsedRanges:       curParsed,
			PublishAcceptSeq:   meta.PublishAcceptSeq,
			ExploitedAcceptSeq: meta.ExploitedAcceptSeq,
			Revisions:          revs,
		}
		st.advisories[a.AdvisoryID] = ae
		ep := EcoPkg{Ecosystem: a.Ecosystem, Package: a.Package}
		st.advisoriesByPkg[ep] = append(st.advisoriesByPkg[ep], ae)
	}

	// Validate pre-import exposure checkpoints (non-empty only when upgraded from Stage 1/2/3).
	for _, po := range data.PreImportOpen {
		if _, ok := st.deployments[po.DeploymentID]; !ok {
			return nil, fmt.Errorf("pre_import_open references unknown deployment %q", po.DeploymentID)
		}
		adv, ok := st.advisories[po.AdvisoryID]
		if !ok {
			return nil, fmt.Errorf("pre_import_open references unknown advisory %q", po.AdvisoryID)
		}
		maxPreDay := max(data.ImportFloorDay, data.HighestAcceptedDay)
		if po.OpenedDay < 0 || po.OpenedDay > maxPreDay {
			return nil, fmt.Errorf("pre_import_open opened_day %d out of range", po.OpenedDay)
		}
		depOpen := st.preImportOpenByDep[po.DeploymentID]
		if depOpen == nil {
			depOpen = make(map[string]int64)
			st.preImportOpenByDep[po.DeploymentID] = depOpen
		}
		if _, dup := depOpen[po.AdvisoryID]; dup {
			return nil, fmt.Errorf("duplicate pre_import_open for %s/%s", po.DeploymentID, po.AdvisoryID)
		}
		// Verify pre-import scan & pre-import advisory matched at import checkpoint.
		sc0 := st.scanAtLocked(po.DeploymentID, maxPreDay, 0)
		rev0 := adv.RevisionAt(maxPreDay, 0)
		if sc0 == nil || rev0 == nil || rev0.Withdrawn {
			return nil, fmt.Errorf("pre_import_open %s/%s missing matching pre-import scan/advisory", po.DeploymentID, po.AdvisoryID)
		}
		sc0.ensureIndexed(st.releasesByCanon)
		rp, runs := sc0.parsedByPkg[EcoPkg{Ecosystem: adv.Ecosystem, Package: adv.Package}]
		if !runs || rp.ParsedVersion.Raw == "" || !rev0.MatchesVersion(rp.ParsedVersion) {
			return nil, fmt.Errorf("pre_import_open %s/%s does not match pre-import version", po.DeploymentID, po.AdvisoryID)
		}
		depOpen[po.AdvisoryID] = po.OpenedDay
		st.preImportOpenCount++
	}

	for _, cs := range data.PreImportClosedSpans {
		if _, ok := st.deployments[cs.DeploymentID]; !ok {
			return nil, fmt.Errorf("pre_import_closed_spans references unknown deployment %q", cs.DeploymentID)
		}
		if _, ok := st.advisories[cs.AdvisoryID]; !ok {
			return nil, fmt.Errorf("pre_import_closed_spans references unknown advisory %q", cs.AdvisoryID)
		}
		maxPreCloseDay := max(data.ImportFloorDay, data.HighestAcceptedDay)
		if cs.StartDay < 0 || cs.EndDay <= cs.StartDay || cs.EndDay > maxPreCloseDay {
			return nil, fmt.Errorf("invalid pre_import_closed_spans bounds [%d, %d)", cs.StartDay, cs.EndDay)
		}
		if cs.OpenedDay < 0 || cs.OpenedDay > cs.StartDay {
			return nil, fmt.Errorf("pre_import_closed_spans opened_day %d > start_day %d", cs.OpenedDay, cs.StartDay)
		}
		depClosed := st.preImportClosedByDep[cs.DeploymentID]
		if depClosed == nil {
			depClosed = make(map[string][]ClosedExposureSpan)
			st.preImportClosedByDep[cs.DeploymentID] = depClosed
		}
		depClosed[cs.AdvisoryID] = append(depClosed[cs.AdvisoryID], cs)
		st.preImportClosedCount++
	}
	for depID, depClosed := range st.preImportClosedByDep {
		depOpen := st.preImportOpenByDep[depID]
		for advID, list := range depClosed {
			if len(list) > 1 {
				slices.SortFunc(list, func(a, b ClosedExposureSpan) int {
					return cmp.Compare(a.StartDay, b.StartDay)
				})
				for i := 1; i < len(list); i++ {
					if list[i-1].EndDay > list[i].StartDay {
						return nil, fmt.Errorf("overlapping pre_import_closed_spans for %s/%s", depID, advID)
					}
				}
				depClosed[advID] = list
			}
			if depOpen != nil {
				if preOpenDay, isOpen := depOpen[advID]; isOpen {
					sDay := max(preOpenDay, data.MinAsOfDay)
					if list[len(list)-1].EndDay > sDay {
						return nil, fmt.Errorf("pre_import_closed_spans overlaps pre_import_open for %s/%s", depID, advID)
					}
				}
			}
		}
	}

	// Reconstruct full openExposuresByDep and closedSpansByDep deterministically from timelines!
	for _, depID := range st.sortedDepIDs {
		st.recomputeDeploymentExposuresLocked(depID)
	}

	for i, acc := range data.Acceptances {
		if _, ok := st.deployments[acc.DeploymentID]; !ok {
			return nil, fmt.Errorf("acceptance references unknown deployment %q", acc.DeploymentID)
		}
		if _, ok := st.advisories[acc.AdvisoryID]; !ok {
			return nil, fmt.Errorf("acceptance references unknown advisory %q", acc.AdvisoryID)
		}
		if acc.From < 0 || acc.From > data.HighestAcceptedDay || acc.Until < acc.From {
			return nil, fmt.Errorf("invalid acceptance bounds [%d, %d]", acc.From, acc.Until)
		}
		if acc.AcceptSeq == 0 || acc.AcceptSeq > data.AcceptSeq {
			return nil, fmt.Errorf("invalid acceptance accept_seq %d", acc.AcceptSeq)
		}
		if i > 0 && acc.AcceptSeq <= data.Acceptances[i-1].AcceptSeq {
			return nil, fmt.Errorf("acceptances not strictly ordered by accept_seq")
		}
		depAcc := st.acceptancesByDep[acc.DeploymentID]
		if depAcc == nil {
			depAcc = make(map[string][]StoredAcceptance)
			st.acceptancesByDep[acc.DeploymentID] = depAcc
		}
		depAcc[acc.AdvisoryID] = append(depAcc[acc.AdvisoryID], acc)
		st.allAcceptances = append(st.allAcceptances, acc)
	}

	for _, pl := range data.Plans {
		if pl.Day < 0 || pl.Day > data.HighestAcceptedDay {
			return nil, fmt.Errorf("plan day %d out of range", pl.Day)
		}
		if _, dup := st.plansByDay[pl.Day]; dup {
			return nil, fmt.Errorf("duplicate plan for day %d", pl.Day)
		}
		st.plansByDay[pl.Day] = pl.Clone()
	}

	for _, rec := range data.IdempotencyRecords {
		ik := idempKey{callerScope: rec.CallerScope, key: rec.Key}
		if _, dup := st.idempotency[ik]; dup {
			return nil, fmt.Errorf("duplicate idempotency record")
		}
		st.idempotency[ik] = rec
	}

	return st, nil
}

func equalVersionRanges(a, b []VersionRange) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if (a[i].Introduced == nil) != (b[i].Introduced == nil) {
			return false
		}
		if a[i].Introduced != nil && *a[i].Introduced != *b[i].Introduced {
			return false
		}
		if (a[i].Fixed == nil) != (b[i].Fixed == nil) {
			return false
		}
		if a[i].Fixed != nil && *a[i].Fixed != *b[i].Fixed {
			return false
		}
	}
	return true
}

func (st *StoreState) toSnapshotData() SnapshotData {
	teams := make([]Team, 0, len(st.teams))
	for _, t := range st.teams {
		teams = append(teams, t)
	}
	slices.SortFunc(teams, func(a, b Team) int {
		return cmp.Compare(a.TeamID, b.TeamID)
	})

	activeTokens := make([]ActiveTokenEntry, 0, len(st.activeTokens))
	for tok, c := range st.activeTokens {
		activeTokens = append(activeTokens, ActiveTokenEntry{
			Token:  tok,
			Kind:   c.Kind,
			TeamID: c.TeamID,
		})
	}
	slices.SortFunc(activeTokens, func(a, b ActiveTokenEntry) int {
		return cmp.Compare(a.Token, b.Token)
	})

	usedTokens := make([]string, 0, len(st.usedTokens))
	for tok := range st.usedTokens {
		usedTokens = append(usedTokens, tok)
	}
	slices.Sort(usedTokens)

	deployments := make([]Deployment, 0, len(st.deployments))
	for _, d := range st.deployments {
		deployments = append(deployments, d.Clone())
	}
	slices.SortFunc(deployments, func(a, b Deployment) int {
		return cmp.Compare(a.DeploymentID, b.DeploymentID)
	})

	depTimelines := make([]DepHistoryRecord, 0, len(deployments))
	for _, d := range deployments {
		srcCfgs := st.depConfigHist[d.DeploymentID]
		cfgs := make([]DepConfigAtDay, len(srcCfgs))
		for i := range srcCfgs {
			cfgs[i] = srcCfgs[i].Clone()
		}
		srcScans := st.depScanHist[d.DeploymentID]
		scans := make([]DepScanRecord, len(srcScans))
		for i := range srcScans {
			scans[i] = srcScans[i].CloneData()
		}
		depTimelines = append(depTimelines, DepHistoryRecord{
			DeploymentID: d.DeploymentID,
			Configs:      cfgs,
			Scans:        scans,
		})
	}

	releases := make([]Release, 0, len(st.releasesByCanon))
	for _, pr := range st.releasesByCanon {
		releases = append(releases, pr.Release.Clone())
	}
	slices.SortFunc(releases, func(a, b Release) int {
		if c := cmp.Compare(a.Ecosystem, b.Ecosystem); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Package, b.Package); c != 0 {
			return c
		}
		return cmp.Compare(a.Version, b.Version)
	})

	yanks := make([]Yank, 0, len(st.yankedByCanon))
	for _, y := range st.yankedByCanon {
		yanks = append(yanks, y)
	}
	slices.SortFunc(yanks, func(a, b Yank) int {
		if c := cmp.Compare(a.Ecosystem, b.Ecosystem); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Package, b.Package); c != 0 {
			return c
		}
		return cmp.Compare(a.Version, b.Version)
	})

	freezes := make([]Freeze, len(st.allFreezes))
	copy(freezes, st.allFreezes)

	advPtrs := make([]*AdvisoryEntry, 0, len(st.advisories))
	for _, a := range st.advisories {
		advPtrs = append(advPtrs, a)
	}
	slices.SortFunc(advPtrs, func(a, b *AdvisoryEntry) int {
		return cmp.Compare(a.AdvisoryID, b.AdvisoryID)
	})

	advisories := make([]Advisory, 0, len(advPtrs))
	advMeta := make([]StoredAdvisoryMeta, 0, len(advPtrs))
	for _, ae := range advPtrs {
		advisories = append(advisories, ae.Advisory.Clone())
		revs := make([]AdvRevision, len(ae.Revisions))
		for i := range ae.Revisions {
			revs[i] = ae.Revisions[i].Clone()
		}
		advMeta = append(advMeta, StoredAdvisoryMeta{
			AdvisoryID:         ae.AdvisoryID,
			PublishAcceptSeq:   ae.PublishAcceptSeq,
			ExploitedAcceptSeq: ae.ExploitedAcceptSeq,
			Revisions:          revs,
		})
	}

	preOpen := make([]PreImportOpenRecord, 0, st.preImportOpenCount)
	for _, d := range deployments {
		depOpen := st.preImportOpenByDep[d.DeploymentID]
		if len(depOpen) == 0 {
			continue
		}
		startIdx := len(preOpen)
		for advID, od := range depOpen {
			preOpen = append(preOpen, PreImportOpenRecord{
				DeploymentID: d.DeploymentID,
				AdvisoryID:   advID,
				OpenedDay:    od,
			})
		}
		sub := preOpen[startIdx:]
		if len(sub) > 1 {
			slices.SortFunc(sub, func(a, b PreImportOpenRecord) int {
				return cmp.Compare(a.AdvisoryID, b.AdvisoryID)
			})
		}
	}

	preClosed := make([]ClosedExposureSpan, 0, st.preImportClosedCount)
	for _, d := range deployments {
		depClosed := st.preImportClosedByDep[d.DeploymentID]
		if len(depClosed) == 0 {
			continue
		}
		startIdx := len(preClosed)
		for _, list := range depClosed {
			for _, cs := range list {
				preClosed = append(preClosed, ClosedExposureSpan{
					DeploymentID: cs.DeploymentID,
					AdvisoryID:   cs.AdvisoryID,
					StartDay:     cs.StartDay,
					EndDay:       cs.EndDay,
					OpenedDay:    cs.OpenedDay,
				})
			}
		}
		sub := preClosed[startIdx:]
		if len(sub) > 1 {
			slices.SortFunc(sub, func(a, b ClosedExposureSpan) int {
				if c := cmp.Compare(a.AdvisoryID, b.AdvisoryID); c != 0 {
					return c
				}
				return cmp.Compare(a.StartDay, b.StartDay)
			})
		}
	}

	acceptances := make([]StoredAcceptance, len(st.allAcceptances))
	copy(acceptances, st.allAcceptances)

	dayAdv := make([]DayAdvanceEntry, len(st.dayAdvanceLog))
	copy(dayAdv, st.dayAdvanceLog)

	plans := make([]Plan, 0, len(st.plansByDay))
	for _, p := range st.plansByDay {
		plans = append(plans, p.Clone())
	}
	slices.SortFunc(plans, func(a, b Plan) int {
		return cmp.Compare(a.Day, b.Day)
	})

	idemp := make([]IdempotencyRecord, 0, len(st.idempotency))
	for _, r := range st.idempotency {
		idemp = append(idemp, r)
	}
	slices.SortFunc(idemp, func(a, b IdempotencyRecord) int {
		if c := cmp.Compare(a.CallerScope, b.CallerScope); c != 0 {
			return c
		}
		return cmp.Compare(a.Key, b.Key)
	})

	return SnapshotData{
		Teams:                teams,
		ActiveTokens:         activeTokens,
		UsedTokens:           usedTokens,
		Deployments:          deployments,
		DepTimelines:         depTimelines,
		Releases:             releases,
		Yanks:                yanks,
		Freezes:              freezes,
		Advisories:           advisories,
		AdvMeta:              advMeta,
		Acceptances:          acceptances,
		PreImportOpen:        preOpen,
		PreImportClosedSpans: preClosed,
		Plans:                plans,
		HighestAcceptedDay:   st.highestAcceptedDay,
		MinAsOfDay:           st.minAsOfDay,
		ImportFloorDay:       st.importFloorDay,
		AcceptSeq:            st.acceptSeq,
		DayAdvanceLog:        dayAdv,
		IdempotencyRecords:   idemp,
	}
}

func (st *StoreState) applyWalEntry(e WalEntry) error {
	switch e.Op {
	case WalOpIdempOnly:
		// Domain state untouched; only idempotency record added below.

	case WalOpRotateToken:
		_ = st.nextAcceptSeqLocked(e.Day)
		var target Caller
		if e.TeamID != "" {
			target = Caller{Kind: CallerTeam, TeamID: e.TeamID}
		} else {
			target = Caller{Kind: CallerKind(e.Role)}
		}
		scope := target.ScopeKey()
		if oldTok, ok := st.tokenByScope[scope]; ok {
			delete(st.activeTokens, oldTok)
		}
		st.activeTokens[e.NewToken] = target
		st.tokenByScope[scope] = e.NewToken
		st.usedTokens[e.NewToken] = struct{}{}

	case WalOpAddRelease:
		rel := *e.Release
		_ = st.nextAcceptSeqLocked(rel.Day)
		pr, err := parseReleaseToParsed(rel)
		if err != nil {
			return err
		}
		rk := relCanonKey{eco: pr.Ecosystem, pkg: pr.Package, canonVer: pr.ParsedVersion.CanonKey()}
		st.releasesByCanon[rk] = pr
		ep := EcoPkg{Ecosystem: pr.Ecosystem, Package: pr.Package}
		rels := append(st.releasesByPkg[ep], pr)
		slices.SortFunc(rels, func(a, b ParsedRelease) int {
			return a.ParsedVersion.Compare(b.ParsedVersion)
		})
		st.releasesByPkg[ep] = rels

	case WalOpYankRelease:
		ynk := *e.Yank
		_ = st.nextAcceptSeqLocked(ynk.Day)
		pv, err := ParseEcoVersion(ynk.Ecosystem, ynk.Version)
		if err != nil {
			return err
		}
		canon := pv.CanonKey()
		rk := relCanonKey{eco: ynk.Ecosystem, pkg: ynk.Package, canonVer: canon}
		st.yankedByCanon[rk] = ynk
		if rel, ok := st.releasesByCanon[rk]; ok {
			rel.Yanked = true
			st.releasesByCanon[rk] = rel
		}
		ep := EcoPkg{Ecosystem: ynk.Ecosystem, Package: ynk.Package}
		rels := st.releasesByPkg[ep]
		for i := range rels {
			if rels[i].ParsedVersion.CanonKey() == canon {
				rels[i].Yanked = true
				break
			}
		}

	case WalOpAddFreeze:
		frz := *e.Freeze
		_ = st.nextAcceptSeqLocked(frz.Day)
		st.freezesByDep[frz.DeploymentID] = append(st.freezesByDep[frz.DeploymentID], frz)
		st.allFreezes = append(st.allFreezes, frz)

	case WalOpAddAdvisory:
		adv := e.Advisory.Clone()
		seq := st.nextAcceptSeqLocked(adv.PublishedDay)
		parsedRanges := make([]ParsedRange, 0, len(adv.Ranges))
		for _, r := range adv.Ranges {
			pr, err := ParseAndValidateRange(adv.Ecosystem, r)
			if err != nil {
				return err
			}
			parsedRanges = append(parsedRanges, pr)
		}
		initRev := AdvRevision{
			Day:          adv.PublishedDay,
			AcceptSeq:    seq,
			Ranges:       cloneVersionRanges(adv.Ranges),
			ParsedRanges: parsedRanges,
			Severity:     adv.Severity,
			Withdrawn:    false,
		}
		curParsed := make([]ParsedRange, len(parsedRanges))
		copy(curParsed, parsedRanges)
		ae := &AdvisoryEntry{
			Advisory:         adv,
			ParsedRanges:     curParsed,
			PublishAcceptSeq: seq,
			Revisions:        []AdvRevision{initRev},
		}
		st.advisories[adv.AdvisoryID] = ae
		ep := EcoPkg{Ecosystem: adv.Ecosystem, Package: adv.Package}
		st.advisoriesByPkg[ep] = append(st.advisoriesByPkg[ep], ae)
		st.cachedPlannerAdvs = nil
		st.cachedPlannerAdvsByP = nil

		fixBy := adv.PublishedDay + FixByOffset(adv.Severity)
		for depID := range st.deployments {
			if sc := st.depCurrentScan[depID]; sc != nil {
				sc.ensureIndexed(st.releasesByCanon)
				if rp, runs := sc.parsedByPkg[ep]; runs && rp.ParsedVersion.Raw != "" && ae.MatchesVersion(rp.ParsedVersion) {
					depExps := st.ensureDepExpMap(depID)
					if _, exists := depExps[adv.AdvisoryID]; !exists {
						st.openExposuresCount++
					}
					depExps[adv.AdvisoryID] = &openExpEntry{
						exp: StoredExposure{
							DeploymentID: depID,
							AdvisoryID:   adv.AdvisoryID,
							Ecosystem:    adv.Ecosystem,
							Package:      adv.Package,
							Version:      rp.Version,
							OpenedDay:    adv.PublishedDay,
							FixBy:        fixBy,
							startDay:     adv.PublishedDay,
						},
						parsedVer: rp.ParsedVersion,
					}
				}
			}
		}

	case WalOpFlagExploited:
		seq := st.nextAcceptSeqLocked(e.Day)
		if adv, ok := st.advisories[e.AdvisoryID]; ok {
			effDay := e.Day
			if e.ExploitedSince != nil {
				effDay = *e.ExploitedSince
			}
			adv.ExploitedDay = &effDay
			adv.ExploitedAcceptSeq = seq
			st.cachedPlannerAdvs = nil
			st.cachedPlannerAdvsByP = nil
		}

	case WalOpAmendAdvisory:
		seq := st.nextAcceptSeqLocked(e.Day)
		adv, ok := st.advisories[e.AdvisoryID]
		if !ok {
			return fmt.Errorf("amend unknown advisory %q", e.AdvisoryID)
		}
		if e.AmendRanges != nil {
			prs := make([]ParsedRange, 0, len(*e.AmendRanges))
			for _, rng := range *e.AmendRanges {
				pr, err := ParseAndValidateRange(adv.Ecosystem, rng)
				if err != nil {
					return err
				}
				prs = append(prs, pr)
			}
			adv.Ranges = cloneVersionRanges(*e.AmendRanges)
			adv.ParsedRanges = prs
		}
		if e.AmendSeverity != nil {
			adv.Severity = *e.AmendSeverity
		}
		amdDay := e.Day
		adv.AmendedDay = &amdDay
		revParsed := make([]ParsedRange, len(adv.ParsedRanges))
		copy(revParsed, adv.ParsedRanges)
		adv.Revisions = append(adv.Revisions, AdvRevision{
			Day:          e.Day,
			AcceptSeq:    seq,
			Ranges:       cloneVersionRanges(adv.Ranges),
			ParsedRanges: revParsed,
			Severity:     adv.Severity,
			Withdrawn:    false,
		})
		st.cachedPlannerAdvs = nil
		st.cachedPlannerAdvsByP = nil
		st.recomputeAdvisoryExposuresLocked(adv)

	case WalOpWithdrawAdvisory:
		seq := st.nextAcceptSeqLocked(e.Day)
		adv, ok := st.advisories[e.AdvisoryID]
		if !ok {
			return fmt.Errorf("withdraw unknown advisory %q", e.AdvisoryID)
		}
		wdrDay := e.Day
		adv.WithdrawnDay = &wdrDay
		revParsed := make([]ParsedRange, len(adv.ParsedRanges))
		copy(revParsed, adv.ParsedRanges)
		adv.Revisions = append(adv.Revisions, AdvRevision{
			Day:          e.Day,
			AcceptSeq:    seq,
			Ranges:       cloneVersionRanges(adv.Ranges),
			ParsedRanges: revParsed,
			Severity:     adv.Severity,
			Withdrawn:    true,
		})
		st.cachedPlannerAdvs = nil
		st.cachedPlannerAdvsByP = nil
		st.recomputeAdvisoryExposuresLocked(adv)

	case WalOpScanDeployment:
		seq := st.nextAcceptSeqLocked(e.Day)
		pkgs := make([]PackageVersion, len(e.ScanPackages))
		copy(pkgs, e.ScanPackages)
		sortDeploymentPackages(pkgs)

		scanEntry := newDepScanAtDay(e.Day, seq, pkgs)
		scanEntry.ensureIndexed(st.releasesByCanon)
		wasLateOrSameDay := st.insertDepScanLocked(e.DeploymentID, scanEntry)

		if wasLateOrSameDay || e.Day < st.highestAcceptedDay {
			st.recomputeDeploymentExposuresLocked(e.DeploymentID)
		} else {
			// Fast O(|runningPkgs|) incremental path when scan.Day == highestAcceptedDay and > previous last_scan_day!
			scanDay := e.Day
			depExps := st.ensureDepExpMap(e.DeploymentID)
			depClosed := st.ensureDepClosedMap(e.DeploymentID)

			for advID, entry := range depExps {
				adv := st.advisories[advID]
				ep := EcoPkg{Ecosystem: adv.Ecosystem, Package: adv.Package}
				if rp, runs := scanEntry.parsedByPkg[ep]; runs && rp.ParsedVersion.Raw != "" && adv.MatchesVersion(rp.ParsedVersion) {
					entry.exp.Version = rp.Version
					entry.parsedVer = rp.ParsedVersion
				} else {
					delete(depExps, advID)
					st.openExposuresCount--
					if entry.exp.startDay < scanDay {
						depClosed[advID] = append(depClosed[advID], ClosedExposureSpan{
							DeploymentID: e.DeploymentID,
							AdvisoryID:   advID,
							StartDay:     entry.exp.startDay,
							EndDay:       scanDay,
							OpenedDay:    entry.exp.OpenedDay,
						})
					}
				}
			}

			for ep, rp := range scanEntry.parsedByPkg {
				if rp.ParsedVersion.Raw == "" {
					continue
				}
				for _, adv := range st.advisoriesByPkg[ep] {
					if _, alreadyOpen := depExps[adv.AdvisoryID]; alreadyOpen {
						continue
					}
					if adv.MatchesVersion(rp.ParsedVersion) {
						fixBy := scanDay + FixByOffset(adv.Severity)
						depExps[adv.AdvisoryID] = &openExpEntry{
							exp: StoredExposure{
								DeploymentID: e.DeploymentID,
								AdvisoryID:   adv.AdvisoryID,
								Ecosystem:    ep.Ecosystem,
								Package:      ep.Package,
								Version:      rp.Version,
								OpenedDay:    scanDay,
								FixBy:        fixBy,
								startDay:     scanDay,
							},
							parsedVer: rp.ParsedVersion,
						}
						st.openExposuresCount++
					}
				}
			}
		}

	case WalOpChangeDeployment:
		seq := st.nextAcceptSeqLocked(e.Day)
		dep := st.deployments[e.DeploymentID]
		if e.Criticality != nil {
			dep.Criticality = *e.Criticality
		}
		if e.Windows != nil {
			wins := make([]int, len(*e.Windows))
			copy(wins, *e.Windows)
			dep.Windows = wins
		}
		winsCopy := make([]int, len(dep.Windows))
		copy(winsCopy, dep.Windows)
		cfgEntry := DepConfigAtDay{
			Day:         e.Day,
			AcceptSeq:   seq,
			Criticality: dep.Criticality,
			Windows:     winsCopy,
		}
		st.depConfigHist[dep.DeploymentID] = append(st.depConfigHist[dep.DeploymentID], cfgEntry)

	case WalOpAddAcceptance:
		acc := *e.Acceptance
		seq := st.nextAcceptSeqLocked(acc.From)
		stored := StoredAcceptance{
			DeploymentID: acc.DeploymentID,
			AdvisoryID:   acc.AdvisoryID,
			From:         acc.From,
			Until:        acc.Until,
			AcceptSeq:    seq,
		}
		depAcc := st.acceptancesByDep[acc.DeploymentID]
		if depAcc == nil {
			depAcc = make(map[string][]StoredAcceptance)
			st.acceptancesByDep[acc.DeploymentID] = depAcc
		}
		depAcc[acc.AdvisoryID] = append(depAcc[acc.AdvisoryID], stored)
		st.allAcceptances = append(st.allAcceptances, stored)

	case WalOpAddPlan:
		pl := e.Plan.Clone()
		_ = st.nextAcceptSeqLocked(pl.Day)
		st.plansByDay[pl.Day] = pl

	default:
		return fmt.Errorf("unknown wal op %q", e.Op)
	}

	if e.Idemp != nil {
		ik := idempKey{callerScope: e.Idemp.CallerScope, key: e.Idemp.Key}
		st.idempotency[ik] = *e.Idemp
	}
	st.walSeq = e.Seq
	return nil
}

// Store wraps StoreState + PersistenceEngine with a read-write mutex.
type Store struct {
	mu      sync.RWMutex
	state   *StoreState
	persist *PersistenceEngine
}

func OpenStore(dataDir string) (*Store, error) {
	pe, err := NewPersistenceEngine(dataDir)
	if err != nil {
		return nil, err
	}
	snap, walEntries, err := pe.Recover()
	if err != nil {
		_ = pe.Close()
		return nil, err
	}

	var st *StoreState
	if snap != nil {
		st, err = buildStateFromSnapshot(snap.Data, snap.Generation, snap.WalSeq)
		if err != nil {
			_ = pe.Close()
			return nil, fmt.Errorf("rebuild snapshot state: %w", err)
		}
	} else {
		st = newEmptyState()
	}

	for _, entry := range walEntries {
		if entry.Seq != st.walSeq+1 {
			_ = pe.Close()
			return nil, fmt.Errorf("wal sequence gap: got %d, want %d", entry.Seq, st.walSeq+1)
		}
		if err := st.applyWalEntry(entry); err != nil {
			_ = pe.Close()
			return nil, fmt.Errorf("replay wal seq %d: %w", entry.Seq, err)
		}
	}

	return &Store{
		state:   st,
		persist: pe,
	}, nil
}

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.persist.Close()
}

func (s *Store) stageWalLocked(entry WalEntry) (*walTicket, error) {
	entry.Generation = s.state.generation
	entry.Seq = s.state.walSeq + 1

	frame, err := EncodeWalFrame(entry)
	if err != nil {
		return nil, err
	}
	if err := s.state.applyWalEntry(entry); err != nil {
		return nil, err
	}
	ticket := s.persist.EnqueueWal(entry.Generation, entry.Seq, frame)
	return ticket, nil
}

func (s *Store) flushStagedWal(ticket *walTicket) (bool, error) {
	return s.persist.FlushTicket(ticket)
}

func (s *Store) compactWalIfNeeded(ticketGen uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.generation == ticketGen && s.state.walSeq >= uint64(walCompactThreshold) {
		nextGen := s.state.generation + 1
		raw := marshalDiskSnapshotFromStateLocked(nextGen, 0, s.state)
		if err := s.persist.WriteRawSnapshot(nextGen, 0, raw); err == nil {
			s.state.generation = nextGen
			s.state.walSeq = 0
		}
	}
}

func (s *Store) ExportDocument() ([]byte, uint64, uint64) {
	doc, gen, seq, _ := s.ExportDocumentWithScratch(nil)
	return doc, gen, seq
}

func (s *Store) ExportDocumentWithScratch(scratch []byte) (doc []byte, waitGen, waitSeq uint64, newScratch []byte) {
	s.mu.RLock()
	canonicalBuf := buildCanonicalStateIntoLocked(scratch, s.state)
	waitGen, waitSeq = s.state.generation, s.state.walSeq
	s.mu.RUnlock()

	doc, _ = compressAndWrapExportV4(canonicalBuf)
	return doc, waitGen, waitSeq, canonicalBuf[:0]
}

// buildPlanInputLocked creates a read-only snapshot for Stage 4 ComputePlan under s.mu.Lock().
func (s *Store) buildPlanInputLocked(day int64, slots int) PlanInput {
	depIDs := s.state.sortedDeploymentIDsLocked()
	deps := make(map[string]PlannerDeployment, len(depIDs))
	for _, id := range depIDs {
		d := s.state.deployments[id]
		var pkgMap map[EcoPkg]PlannerRunningPackage
		if sc := s.state.depCurrentScan[id]; sc != nil {
			sc.ensureIndexed(s.state.releasesByCanon)
			pkgMap = sc.parsedByPkg
		} else {
			pkgMap = make(map[EcoPkg]PlannerRunningPackage)
		}
		deps[id] = PlannerDeployment{
			DeploymentID: d.DeploymentID,
			TeamID:       d.TeamID,
			Criticality:  d.Criticality,
			Windows:      d.Windows,
			Freezes:      s.state.freezesByDep[id],
			Packages:     pkgMap,
			LastScanDay:  d.LastScanDay,
		}
	}

	advs := s.state.cachedPlannerAdvs
	advsByPkg := s.state.cachedPlannerAdvsByP
	if advs == nil || advsByPkg == nil {
		advs = make(map[string]PlannerAdvisory, len(s.state.advisories))
		advsByPkg = make(map[EcoPkg][]PlannerAdvisory, len(s.state.advisoriesByPkg))
		for id, ae := range s.state.advisories {
			// Withdrawn advisories expose nothing from withdrawal onward.
			if ae.WithdrawnDay != nil {
				continue
			}
			pa := PlannerAdvisory{
				AdvisoryID:   ae.AdvisoryID,
				Ecosystem:    ae.Ecosystem,
				Package:      ae.Package,
				ParsedRanges: ae.ParsedRanges,
				Severity:     ae.Severity,
				Likelihood:   ae.Likelihood,
				PublishedDay: ae.PublishedDay,
				ExploitedDay: ae.ExploitedDay,
				AmendedDay:   ae.AmendedDay,
				WithdrawnDay: ae.WithdrawnDay,
			}
			advs[id] = pa
			ep := EcoPkg{Ecosystem: ae.Ecosystem, Package: ae.Package}
			advsByPkg[ep] = append(advsByPkg[ep], pa)
		}
		s.state.cachedPlannerAdvs = advs
		s.state.cachedPlannerAdvsByP = advsByPkg
	}

	hasAcc := len(s.state.allAcceptances) > 0
	exps := make([]PlannerExposure, 0, s.state.openExposuresCount)
	for _, depID := range depIDs {
		for _, entry := range s.state.openExposuresByDep[depID] {
			e := &entry.exp
			pv := entry.parsedVer
			if pv.Raw == "" {
				pv, _ = ParseEcoVersion(e.Ecosystem, e.Version)
			}
			var accUntil *int64
			if hasAcc {
				accUntil = s.state.acceptedUntilLocked(depID, e.AdvisoryID, day, s.state.acceptSeq)
			}
			exps = append(exps, PlannerExposure{
				DeploymentID:  e.DeploymentID,
				AdvisoryID:    e.AdvisoryID,
				Ecosystem:     e.Ecosystem,
				Package:       e.Package,
				Version:       e.Version,
				ParsedVersion: pv,
				OpenedDay:     e.OpenedDay,
				FixBy:         e.FixBy,
				AcceptedUntil: accUntil,
			})
		}
	}

	var teamFailRate map[string]float64
	if len(s.state.plansByDay) > 0 {
		type teamStat struct{ att, fail int }
		var stats map[string]teamStat
		inspected := 0
		for pDay := day - 1; pDay >= 0 && inspected < 30; pDay-- {
			pl, ok := s.state.plansByDay[pDay]
			if !ok || len(pl.Upgrades) == 0 {
				continue
			}
			inspected++
			if len(pl.Upgrades) > 512 {
				continue
			}
			nU := len(pl.Upgrades)
			landedFlags := make([]bool, nU)
			landedCnt := 0
			for i, u := range pl.Upgrades {
				scans := s.state.depScanHist[u.DeploymentID]
				if len(scans) == 0 {
					continue
				}
				ep := EcoPkg{Ecosystem: u.Ecosystem, Package: u.Package}
				var uPV Version
				uParsed := false
				for si := len(scans) - 1; si >= 0 && scans[si].Day >= pDay; si-- {
					sc := scans[si]
					sc.ensureIndexed(s.state.releasesByCanon)
					rp, runs := sc.parsedByPkg[ep]
					if !runs {
						continue
					}
					if rp.Version == u.Version {
						landedFlags[i] = true
						break
					}
					if !uParsed {
						uPV, _ = ParseEcoVersion(u.Ecosystem, u.Version)
						uParsed = true
					}
					if uPV.Raw != "" && rp.ParsedVersion.Raw != "" && rp.ParsedVersion.Compare(uPV) >= 0 {
						landedFlags[i] = true
						break
					}
				}
				if landedFlags[i] {
					landedCnt++
				}
			}
			hasPostPlanScan := false
			if landedCnt == 0 && day-pDay >= 2 {
				for _, u := range pl.Upgrades {
					if scans := s.state.depScanHist[u.DeploymentID]; len(scans) > 0 && scans[len(scans)-1].Day >= pDay {
						hasPostPlanScan = true
						break
					}
				}
			}
			if landedCnt*3 >= nU || (landedCnt > 0 && nU <= 2) || hasPostPlanScan {
				if stats == nil {
					stats = make(map[string]teamStat, len(s.state.teams))
				}
				for i, u := range pl.Upgrades {
					if d := s.state.deployments[u.DeploymentID]; d != nil {
						st := stats[d.TeamID]
						st.att++
						if !landedFlags[i] {
							st.fail++
						}
						stats[d.TeamID] = st
					}
				}
			}
		}
		if len(stats) > 0 {
			teamFailRate = make(map[string]float64, len(stats))
			for tid, st := range stats {
				p := (1.8 + float64(st.fail)) / (10.0 + float64(st.att))
				if p < 0.03 {
					p = 0.03
				} else if p > 0.65 {
					p = 0.65
				}
				teamFailRate[tid] = p
			}
		}
	}

	return PlanInput{
		Day:             day,
		Slots:           slots,
		Deployments:     deps,
		Advisories:      advs,
		AdvisoriesByP:   advsByPkg,
		Releases:        s.state.releasesByPkg,
		ReleasesByCanon: s.state.releasesByCanon,
		OpenExposures:   exps,
		TeamFailRate:    teamFailRate,
	}
}
