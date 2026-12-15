package main

import (
	"cmp"
	"fmt"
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

// StoreState holds all indexed in-memory state for O(1) / sub-millisecond operations.
type StoreState struct {
	generation         uint64
	walSeq             uint64
	highestAcceptedDay int64
	minAsOfDay         int64

	teams                map[string]Team
	activeTokens         map[string]Caller // token -> Caller
	tokenByScope         map[string]string // Caller.ScopeKey() -> current active token
	usedTokens           map[string]struct{}
	deployments          map[string]*Deployment
	sortedDepIDs         []string
	depConfigHist        map[string][]DepConfigAtDay
	depScanHist          map[string][]*DepScanAtDay
	depCurrentScan       map[string]*DepScanAtDay
	freezesByDep         map[string][]Freeze
	allFreezes           []Freeze
	releasesByCanon      map[relCanonKey]ParsedRelease
	yankedByCanon        map[relCanonKey]Yank
	releasesByPkg        map[EcoPkg][]ParsedRelease // sorted oldest to newest by ParsedVersion
	advisories           map[string]*AdvisoryEntry
	advisoriesByPkg      map[EcoPkg][]*AdvisoryEntry
	openExposuresByDep   map[string]map[string]*openExpEntry
	openExposuresCount   int
	closedSpans          []ClosedExposureSpan
	plansByDay           map[int64]Plan
	idempotency          map[idempKey]IdempotencyRecord
	cachedPlannerAdvs    map[string]PlannerAdvisory
	cachedPlannerAdvsByP map[EcoPkg][]PlannerAdvisory
}

func newEmptyState() *StoreState {
	return &StoreState{
		teams:              make(map[string]Team),
		activeTokens:       make(map[string]Caller),
		tokenByScope:       make(map[string]string),
		usedTokens:         make(map[string]struct{}),
		deployments:        make(map[string]*Deployment),
		sortedDepIDs:       make([]string, 0),
		depConfigHist:      make(map[string][]DepConfigAtDay),
		depScanHist:        make(map[string][]*DepScanAtDay),
		depCurrentScan:     make(map[string]*DepScanAtDay),
		freezesByDep:       make(map[string][]Freeze),
		allFreezes:         make([]Freeze, 0),
		releasesByCanon:    make(map[relCanonKey]ParsedRelease),
		yankedByCanon:      make(map[relCanonKey]Yank),
		releasesByPkg:      make(map[EcoPkg][]ParsedRelease),
		advisories:         make(map[string]*AdvisoryEntry),
		advisoriesByPkg:    make(map[EcoPkg][]*AdvisoryEntry),
		openExposuresByDep: make(map[string]map[string]*openExpEntry),
		closedSpans:        make([]ClosedExposureSpan, 0),
		plansByDay:         make(map[int64]Plan),
		idempotency:        make(map[idempKey]IdempotencyRecord),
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

func (st *StoreState) recordClosedSpanLocked(exp *StoredExposure, closeDay int64) {
	if exp.startDay >= closeDay {
		// Opened and closed on the exact same day -> never stood open at end-of-day.
		return
	}
	st.closedSpans = append(st.closedSpans, ClosedExposureSpan{
		DeploymentID: exp.DeploymentID,
		AdvisoryID:   exp.AdvisoryID,
		StartDay:     exp.startDay,
		EndDay:       closeDay,
		OpenedDay:    exp.OpenedDay,
		FixBy:        exp.FixBy,
	})
}

func (st *StoreState) configAsOfLocked(depID string, day int64) (DepConfigAtDay, bool) {
	hist := st.depConfigHist[depID]
	if len(hist) == 0 {
		return DepConfigAtDay{}, false
	}
	// Find first index with Day > day; answer is idx-1.
	gt := sort.Search(len(hist), func(i int) bool {
		return hist[i].Day > day
	})
	if gt == 0 {
		return DepConfigAtDay{}, false
	}
	return hist[gt-1], true
}

func (st *StoreState) scanAsOfLocked(depID string, day int64) *DepScanAtDay {
	hist := st.depScanHist[depID]
	if len(hist) == 0 {
		return nil
	}
	gt := sort.Search(len(hist), func(i int) bool {
		return hist[i].Day > day
	})
	if gt == 0 {
		return nil
	}
	return hist[gt-1]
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

// buildStateFromSnapshot validates referential integrity and builds indexed StoreState.
func buildStateFromSnapshot(data SnapshotData, generation uint64, walSeq uint64) (*StoreState, error) {
	if data.MinAsOfDay < 0 || data.MinAsOfDay > data.HighestAcceptedDay {
		return nil, fmt.Errorf("invalid min_as_of_day %d (highest_accepted_day=%d)", data.MinAsOfDay, data.HighestAcceptedDay)
	}

	st := newEmptyState()
	st.generation = generation
	st.walSeq = walSeq
	st.highestAcceptedDay = data.HighestAcceptedDay
	st.minAsOfDay = data.MinAsOfDay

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
	}
	slices.Sort(st.sortedDepIDs)

	// Validate and load per-deployment config & scan timelines.
	seenHistDep := make(map[string]struct{}, len(data.DepHistories))
	for _, dh := range data.DepHistories {
		dep, ok := st.deployments[dh.DeploymentID]
		if !ok {
			return nil, fmt.Errorf("dep_histories references unknown deployment %q", dh.DeploymentID)
		}
		if _, dup := seenHistDep[dh.DeploymentID]; dup {
			return nil, fmt.Errorf("duplicate dep_histories entry for %q", dh.DeploymentID)
		}
		seenHistDep[dh.DeploymentID] = struct{}{}

		if dh.CurrentConfigDay < 0 || dh.CurrentConfigDay > data.HighestAcceptedDay {
			return nil, fmt.Errorf("deployment %q current_config_day %d out of range", dh.DeploymentID, dh.CurrentConfigDay)
		}
		cfgs := make([]DepConfigAtDay, 0, len(dh.PriorConfigs)+1)
		for i, c := range dh.PriorConfigs {
			if c.Day < 0 || c.Day >= dh.CurrentConfigDay {
				return nil, fmt.Errorf("deployment %q prior config day %d >= current_config_day %d", dh.DeploymentID, c.Day, dh.CurrentConfigDay)
			}
			if i > 0 && c.Day <= dh.PriorConfigs[i-1].Day {
				return nil, fmt.Errorf("deployment %q prior config history not strictly increasing", dh.DeploymentID)
			}
			cfgs = append(cfgs, c.Clone())
		}
		winsCopy := make([]int, len(dep.Windows))
		copy(winsCopy, dep.Windows)
		cfgs = append(cfgs, DepConfigAtDay{
			Day:         dh.CurrentConfigDay,
			Criticality: dep.Criticality,
			Windows:     winsCopy,
		})
		if cfgs[0].Day > data.MinAsOfDay {
			return nil, fmt.Errorf("deployment %q initial config day %d > min_as_of_day %d", dh.DeploymentID, cfgs[0].Day, data.MinAsOfDay)
		}
		st.depConfigHist[dh.DeploymentID] = cfgs

		if dep.LastScanDay == nil {
			if len(dh.PriorScans) != 0 {
				return nil, fmt.Errorf("deployment %q has prior_scans despite null last_scan_day", dh.DeploymentID)
			}
			st.depScanHist[dh.DeploymentID] = nil
		} else {
			scans := make([]*DepScanAtDay, 0, len(dh.PriorScans)+1)
			for i, sc := range dh.PriorScans {
				if sc.Day < 0 || sc.Day >= *dep.LastScanDay {
					return nil, fmt.Errorf("deployment %q prior scan day %d >= last_scan_day %d", dh.DeploymentID, sc.Day, *dep.LastScanDay)
				}
				if i > 0 && sc.Day <= dh.PriorScans[i-1].Day {
					return nil, fmt.Errorf("deployment %q prior scan history not strictly increasing", dh.DeploymentID)
				}
				for _, pv := range sc.Packages {
					parsedV, err := ParseEcoVersion(pv.Ecosystem, pv.Version)
					if err != nil {
						return nil, err
					}
					rk := relCanonKey{eco: pv.Ecosystem, pkg: pv.Package, canonVer: parsedV.CanonKey()}
					if _, ok := st.releasesByCanon[rk]; !ok {
						return nil, fmt.Errorf("historical scan on %q runs unknown release %s/%s@%s", dh.DeploymentID, pv.Ecosystem, pv.Package, pv.Version)
					}
				}
				sorted := make([]PackageVersion, len(sc.Packages))
				copy(sorted, sc.Packages)
				sortDeploymentPackages(sorted)
				scans = append(scans, newDepScanAtDay(sc.Day, sorted))
			}
			curSc := newDepScanAtDay(*dep.LastScanDay, dep.Packages)
			curSc.ensureIndexed(st.releasesByCanon)
			scans = append(scans, curSc)
			st.depCurrentScan[dh.DeploymentID] = curSc
			st.depScanHist[dh.DeploymentID] = scans
		}
	}
	if len(seenHistDep) != len(st.deployments) {
		return nil, fmt.Errorf("dep_histories count %d != deployments count %d", len(seenHistDep), len(st.deployments))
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

	for _, a := range data.Advisories {
		if _, dup := st.advisories[a.AdvisoryID]; dup {
			return nil, fmt.Errorf("duplicate advisory_id %q", a.AdvisoryID)
		}
		if a.PublishedDay < 0 || a.PublishedDay > data.HighestAcceptedDay {
			return nil, fmt.Errorf("advisory %q published_day out of range", a.AdvisoryID)
		}
		if a.ExploitedDay != nil && (*a.ExploitedDay < a.PublishedDay || *a.ExploitedDay > data.HighestAcceptedDay) {
			return nil, fmt.Errorf("advisory %q exploited_day out of range", a.AdvisoryID)
		}
		parsedRanges := make([]ParsedRange, 0, len(a.Ranges))
		for _, r := range a.Ranges {
			pr, err := ParseAndValidateRange(a.Ecosystem, r)
			if err != nil {
				return nil, err
			}
			parsedRanges = append(parsedRanges, pr)
		}
		ae := &AdvisoryEntry{
			Advisory:     a.Clone(),
			ParsedRanges: parsedRanges,
		}
		st.advisories[a.AdvisoryID] = ae
		ep := EcoPkg{Ecosystem: a.Ecosystem, Package: a.Package}
		st.advisoriesByPkg[ep] = append(st.advisoriesByPkg[ep], ae)
	}

	for _, exp := range data.OpenExposures {
		if _, ok := st.deployments[exp.DeploymentID]; !ok {
			return nil, fmt.Errorf("exposure references unknown deployment %q", exp.DeploymentID)
		}
		adv, ok := st.advisories[exp.AdvisoryID]
		if !ok {
			return nil, fmt.Errorf("exposure references unknown advisory %q", exp.AdvisoryID)
		}
		if exp.Ecosystem != adv.Ecosystem || exp.Package != adv.Package {
			return nil, fmt.Errorf("exposure ecosystem/package mismatch")
		}
		if exp.OpenedDay < 0 || exp.OpenedDay > data.HighestAcceptedDay {
			return nil, fmt.Errorf("exposure opened_day out of range")
		}
		curSc := st.depCurrentScan[exp.DeploymentID]
		if curSc == nil {
			return nil, fmt.Errorf("exposure version mismatch with deployment scan")
		}
		curSc.ensureIndexed(st.releasesByCanon)
		rp, runs := curSc.parsedByPkg[EcoPkg{Ecosystem: exp.Ecosystem, Package: exp.Package}]
		if !runs || rp.Version != exp.Version {
			return nil, fmt.Errorf("exposure version mismatch with deployment scan")
		}
		parsedV := rp.ParsedVersion
		if parsedV.Raw == "" || !adv.MatchesVersion(parsedV) {
			return nil, fmt.Errorf("exposure version does not match advisory ranges")
		}
		depExps := st.ensureDepExpMap(exp.DeploymentID)
		if _, dup := depExps[exp.AdvisoryID]; dup {
			return nil, fmt.Errorf("duplicate open exposure %s/%s", exp.DeploymentID, exp.AdvisoryID)
		}
		eCopy := exp
		eCopy.startDay = exp.OpenedDay
		if data.MinAsOfDay > eCopy.startDay {
			eCopy.startDay = data.MinAsOfDay
		}
		depExps[exp.AdvisoryID] = &openExpEntry{
			exp:       eCopy,
			parsedVer: parsedV,
		}
		st.openExposuresCount++
	}

	// Validate and load ClosedSpans (disjoint from active OpenExposures and from each other).
	st.closedSpans = make([]ClosedExposureSpan, 0, len(data.ClosedSpans))
	closedByPair := make(map[expKey][]ClosedExposureSpan, len(data.ClosedSpans))

	for _, cs := range data.ClosedSpans {
		if _, ok := st.deployments[cs.DeploymentID]; !ok {
			return nil, fmt.Errorf("closed_span references unknown deployment %q", cs.DeploymentID)
		}
		if _, ok := st.advisories[cs.AdvisoryID]; !ok {
			return nil, fmt.Errorf("closed_span references unknown advisory %q", cs.AdvisoryID)
		}
		if cs.StartDay < 0 || cs.EndDay <= cs.StartDay || cs.EndDay > data.HighestAcceptedDay {
			return nil, fmt.Errorf("invalid closed_span bounds [%d, %d)", cs.StartDay, cs.EndDay)
		}
		if cs.OpenedDay < 0 || cs.OpenedDay > cs.StartDay {
			return nil, fmt.Errorf("closed_span opened_day %d > start_day %d", cs.OpenedDay, cs.StartDay)
		}
		st.closedSpans = append(st.closedSpans, cs)
		ek := expKey{depID: cs.DeploymentID, advID: cs.AdvisoryID}
		closedByPair[ek] = append(closedByPair[ek], cs)
	}

	for ek, list := range closedByPair {
		if len(list) > 1 {
			slices.SortFunc(list, func(a, b ClosedExposureSpan) int {
				return cmp.Compare(a.StartDay, b.StartDay)
			})
			for i := 1; i < len(list); i++ {
				if list[i-1].EndDay > list[i].StartDay {
					return nil, fmt.Errorf("overlapping closed_spans for %v", ek)
				}
			}
		}
		if depExps := st.openExposuresByDep[ek.depID]; depExps != nil {
			if openEntry, isOpen := depExps[ek.advID]; isOpen {
				if list[len(list)-1].EndDay > openEntry.exp.startDay {
					return nil, fmt.Errorf("closed_span overlaps active open_exposure for %v", ek)
				}
			}
		}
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

	depHistories := make([]DepHistoryRecord, 0, len(deployments))
	for _, d := range deployments {
		srcCfgs := st.depConfigHist[d.DeploymentID]
		var curCfgDay int64
		var priorCfgs []DepConfigAtDay
		if len(srcCfgs) > 0 {
			curCfgDay = srcCfgs[len(srcCfgs)-1].Day
			priorCfgs = make([]DepConfigAtDay, len(srcCfgs)-1)
			for i := 0; i < len(srcCfgs)-1; i++ {
				priorCfgs[i] = srcCfgs[i].Clone()
			}
		} else {
			priorCfgs = []DepConfigAtDay{}
		}
		srcScans := st.depScanHist[d.DeploymentID]
		var priorScans []DepScanRecord
		if len(srcScans) > 1 {
			priorScans = make([]DepScanRecord, len(srcScans)-1)
			for i := 0; i < len(srcScans)-1; i++ {
				priorScans[i] = srcScans[i].CloneData()
			}
		} else {
			priorScans = []DepScanRecord{}
		}
		depHistories = append(depHistories, DepHistoryRecord{
			DeploymentID:     d.DeploymentID,
			CurrentConfigDay: curCfgDay,
			PriorConfigs:     priorCfgs,
			PriorScans:       priorScans,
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

	advisories := make([]Advisory, 0, len(st.advisories))
	for _, a := range st.advisories {
		advisories = append(advisories, a.Advisory.Clone())
	}
	slices.SortFunc(advisories, func(a, b Advisory) int {
		return cmp.Compare(a.AdvisoryID, b.AdvisoryID)
	})

	openExposures := make([]StoredExposure, 0, st.openExposuresCount)
	expScratch := make([]*openExpEntry, 0, 256)
	for i := range deployments {
		depExps := st.openExposuresByDep[deployments[i].DeploymentID]
		if len(depExps) == 0 {
			continue
		}
		expScratch = expScratch[:0]
		for _, entry := range depExps {
			expScratch = append(expScratch, entry)
		}
		if len(expScratch) > 1 {
			slices.SortFunc(expScratch, func(a, b *openExpEntry) int {
				return cmp.Compare(a.exp.AdvisoryID, b.exp.AdvisoryID)
			})
		}
		for _, entry := range expScratch {
			openExposures = append(openExposures, entry.exp)
		}
	}

	closedSpans := make([]ClosedExposureSpan, len(st.closedSpans))
	copy(closedSpans, st.closedSpans)
	if len(closedSpans) > 1 {
		slices.SortFunc(closedSpans, func(a, b ClosedExposureSpan) int {
			if c := cmp.Compare(a.DeploymentID, b.DeploymentID); c != 0 {
				return c
			}
			if c := cmp.Compare(a.AdvisoryID, b.AdvisoryID); c != 0 {
				return c
			}
			return cmp.Compare(a.StartDay, b.StartDay)
		})
	}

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
		Teams:              teams,
		ActiveTokens:       activeTokens,
		UsedTokens:         usedTokens,
		Deployments:        deployments,
		DepHistories:       depHistories,
		Releases:           releases,
		Yanks:              yanks,
		Freezes:            freezes,
		Advisories:         advisories,
		OpenExposures:      openExposures,
		ClosedSpans:        closedSpans,
		Plans:              plans,
		HighestAcceptedDay: st.highestAcceptedDay,
		MinAsOfDay:         st.minAsOfDay,
		IdempotencyRecords: idemp,
	}
}

func (st *StoreState) applyWalEntry(e WalEntry) error {
	switch e.Op {
	case WalOpIdempOnly:
		// Domain state untouched; only idempotency record added below.

	case WalOpRotateToken:
		if e.Day > st.highestAcceptedDay {
			st.highestAcceptedDay = e.Day
		}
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
		if rel.Day > st.highestAcceptedDay {
			st.highestAcceptedDay = rel.Day
		}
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
		if ynk.Day > st.highestAcceptedDay {
			st.highestAcceptedDay = ynk.Day
		}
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
		if frz.Day > st.highestAcceptedDay {
			st.highestAcceptedDay = frz.Day
		}
		st.freezesByDep[frz.DeploymentID] = append(st.freezesByDep[frz.DeploymentID], frz)
		st.allFreezes = append(st.allFreezes, frz)

	case WalOpAddAdvisory:
		adv := e.Advisory.Clone()
		if adv.PublishedDay > st.highestAcceptedDay {
			st.highestAcceptedDay = adv.PublishedDay
		}
		parsedRanges := make([]ParsedRange, 0, len(adv.Ranges))
		for _, r := range adv.Ranges {
			pr, err := ParseAndValidateRange(adv.Ecosystem, r)
			if err != nil {
				return err
			}
			parsedRanges = append(parsedRanges, pr)
		}
		ae := &AdvisoryEntry{
			Advisory:     adv,
			ParsedRanges: parsedRanges,
		}
		st.advisories[adv.AdvisoryID] = ae
		ep := EcoPkg{Ecosystem: adv.Ecosystem, Package: adv.Package}
		st.advisoriesByPkg[ep] = append(st.advisoriesByPkg[ep], ae)
		st.cachedPlannerAdvs = nil
		st.cachedPlannerAdvsByP = nil

		fixBy := adv.PublishedDay + FixByOffset(adv.Severity)
		for depID, dep := range st.deployments {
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
				continue
			}
			for _, pv := range dep.Packages {
				if pv.Ecosystem != adv.Ecosystem || pv.Package != adv.Package {
					continue
				}
				parsedV, err := ParseEcoVersion(pv.Ecosystem, pv.Version)
				if err == nil && ae.MatchesVersion(parsedV) {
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
							Version:      pv.Version,
							OpenedDay:    adv.PublishedDay,
							FixBy:        fixBy,
							startDay:     adv.PublishedDay,
						},
						parsedVer: parsedV,
					}
				}
				break
			}
		}

	case WalOpFlagExploited:
		if e.Day > st.highestAcceptedDay {
			st.highestAcceptedDay = e.Day
		}
		if adv, ok := st.advisories[e.AdvisoryID]; ok {
			d := e.Day
			adv.ExploitedDay = &d
			st.cachedPlannerAdvs = nil
			st.cachedPlannerAdvsByP = nil
		}

	case WalOpScanDeployment:
		if e.Day > st.highestAcceptedDay {
			st.highestAcceptedDay = e.Day
		}
		dep := st.deployments[e.DeploymentID]
		pkgs := make([]PackageVersion, len(e.ScanPackages))
		copy(pkgs, e.ScanPackages)
		sortDeploymentPackages(pkgs)
		dep.Packages = pkgs
		scanDay := e.Day
		dep.LastScanDay = &scanDay

		scanEntry := newDepScanAtDay(scanDay, pkgs)
		scanEntry.ensureIndexed(st.releasesByCanon)
		st.depCurrentScan[dep.DeploymentID] = scanEntry
		scans := st.depScanHist[dep.DeploymentID]
		if len(scans) > 0 && scans[len(scans)-1].Day == scanDay {
			scans[len(scans)-1] = scanEntry
		} else {
			st.depScanHist[dep.DeploymentID] = append(scans, scanEntry)
		}

		newPkgs := make(map[EcoPkg]Version, len(pkgs))
		newPkgRaw := make(map[EcoPkg]string, len(pkgs))
		for _, pv := range pkgs {
			parsedV, err := ParseEcoVersion(pv.Ecosystem, pv.Version)
			if err != nil {
				return err
			}
			ep := EcoPkg{Ecosystem: pv.Ecosystem, Package: pv.Package}
			newPkgs[ep] = parsedV
			newPkgRaw[ep] = pv.Version
		}

		// 1. Update or close existing open exposures on this deployment.
		depExps := st.ensureDepExpMap(dep.DeploymentID)
		for advID, entry := range depExps {
			adv := st.advisories[advID]
			ep := EcoPkg{Ecosystem: adv.Ecosystem, Package: adv.Package}
			if parsedV, runs := newPkgs[ep]; runs && adv.MatchesVersion(parsedV) {
				entry.exp.Version = newPkgRaw[ep]
				entry.parsedVer = parsedV
			} else {
				delete(depExps, advID)
				st.openExposuresCount--
				st.recordClosedSpanLocked(&entry.exp, scanDay)
			}
		}

		// 2. Open newly matching exposures across running (ecosystem, package) pairs.
		for ep, parsedV := range newPkgs {
			rawVer := newPkgRaw[ep]
			for _, adv := range st.advisoriesByPkg[ep] {
				if _, alreadyOpen := depExps[adv.AdvisoryID]; alreadyOpen {
					continue
				}
				if adv.MatchesVersion(parsedV) {
					fixBy := scanDay + FixByOffset(adv.Severity)
					depExps[adv.AdvisoryID] = &openExpEntry{
						exp: StoredExposure{
							DeploymentID: dep.DeploymentID,
							AdvisoryID:   adv.AdvisoryID,
							Ecosystem:    ep.Ecosystem,
							Package:      ep.Package,
							Version:      rawVer,
							OpenedDay:    scanDay,
							FixBy:        fixBy,
							startDay:     scanDay,
						},
						parsedVer: parsedV,
					}
					st.openExposuresCount++
				}
			}
		}

	case WalOpChangeDeployment:
		if e.Day > st.highestAcceptedDay {
			st.highestAcceptedDay = e.Day
		}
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
			Criticality: dep.Criticality,
			Windows:     winsCopy,
		}
		cfgs := st.depConfigHist[dep.DeploymentID]
		if len(cfgs) > 0 && cfgs[len(cfgs)-1].Day == e.Day {
			cfgs[len(cfgs)-1] = cfgEntry
		} else {
			st.depConfigHist[dep.DeploymentID] = append(cfgs, cfgEntry)
		}

	case WalOpAddPlan:
		pl := e.Plan.Clone()
		if pl.Day > st.highestAcceptedDay {
			st.highestAcceptedDay = pl.Day
		}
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

	doc, _ = compressAndWrapExportV3(canonicalBuf)
	return doc, waitGen, waitSeq, canonicalBuf[:0]
}

// buildPlanInputLocked creates a read-only snapshot for Stage 3 ComputePlan under s.mu.Lock().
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
			pa := PlannerAdvisory{
				AdvisoryID:   ae.AdvisoryID,
				Ecosystem:    ae.Ecosystem,
				Package:      ae.Package,
				ParsedRanges: ae.ParsedRanges,
				Severity:     ae.Severity,
				Likelihood:   ae.Likelihood,
				PublishedDay: ae.PublishedDay,
				ExploitedDay: ae.ExploitedDay,
			}
			advs[id] = pa
			ep := EcoPkg{Ecosystem: ae.Ecosystem, Package: ae.Package}
			advsByPkg[ep] = append(advsByPkg[ep], pa)
		}
		s.state.cachedPlannerAdvs = advs
		s.state.cachedPlannerAdvsByP = advsByPkg
	}

	exps := make([]PlannerExposure, 0, s.state.openExposuresCount)
	for _, depID := range depIDs {
		for _, entry := range s.state.openExposuresByDep[depID] {
			e := &entry.exp
			pv := entry.parsedVer
			if pv.Raw == "" {
				pv, _ = ParseEcoVersion(e.Ecosystem, e.Version)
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
			})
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
	}
}
