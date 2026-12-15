package main

import (
	"fmt"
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

type relKey struct {
	pkg string
	ver string
}

// StoreState holds all indexed in-memory state for O(1) / sub-millisecond operations.
type StoreState struct {
	generation         uint64
	walSeq             uint64
	highestAcceptedDay int64

	teams           map[string]Team
	activeTokens    map[string]Caller // token -> Caller
	tokenByScope    map[string]string // Caller.ScopeKey() -> current active token
	usedTokens      map[string]struct{}
	deployments     map[string]*Deployment
	releasesSet     map[relKey]Release
	releasesByPkg   map[string][]ParsedRelease // sorted oldest to newest by ParsedVersion
	advisories      map[string]*AdvisoryEntry
	advisoriesByPkg map[string][]*AdvisoryEntry
	openExposures   map[expKey]*StoredExposure
	plansByDay      map[int64]Plan
	idempotency     map[idempKey]IdempotencyRecord
}

func newEmptyState() *StoreState {
	return &StoreState{
		teams:           make(map[string]Team),
		activeTokens:    make(map[string]Caller),
		tokenByScope:    make(map[string]string),
		usedTokens:      make(map[string]struct{}),
		deployments:     make(map[string]*Deployment),
		releasesSet:     make(map[relKey]Release),
		releasesByPkg:   make(map[string][]ParsedRelease),
		advisories:      make(map[string]*AdvisoryEntry),
		advisoriesByPkg: make(map[string][]*AdvisoryEntry),
		openExposures:   make(map[expKey]*StoredExposure),
		plansByDay:      make(map[int64]Plan),
		idempotency:     make(map[idempKey]IdempotencyRecord),
	}
}

// buildStateFromSnapshot validates referential integrity and builds indexed StoreState.
func buildStateFromSnapshot(data SnapshotData, generation uint64, walSeq uint64) (*StoreState, error) {
	st := newEmptyState()
	st.generation = generation
	st.walSeq = walSeq
	st.highestAcceptedDay = data.HighestAcceptedDay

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
		rk := relKey{pkg: r.Package, ver: r.Version}
		if _, dup := st.releasesSet[rk]; dup {
			return nil, fmt.Errorf("duplicate release %s@%s", r.Package, r.Version)
		}
		pv, err := ParseVersion(r.Version)
		if err != nil {
			return nil, err
		}
		st.releasesSet[rk] = r
		st.releasesByPkg[r.Package] = append(st.releasesByPkg[r.Package], ParsedRelease{
			Release:       r,
			ParsedVersion: pv,
		})
	}
	for pkg := range st.releasesByPkg {
		rels := st.releasesByPkg[pkg]
		sort.Slice(rels, func(i, j int) bool {
			return rels[i].ParsedVersion.Compare(rels[j].ParsedVersion) < 0
		})
		st.releasesByPkg[pkg] = rels
	}

	for _, d := range data.Deployments {
		if _, dup := st.deployments[d.DeploymentID]; dup {
			return nil, fmt.Errorf("duplicate deployment_id %q", d.DeploymentID)
		}
		if _, ok := st.teams[d.TeamID]; !ok {
			return nil, fmt.Errorf("deployment %q references unknown team %q", d.DeploymentID, d.TeamID)
		}
		// Ensure packages are valid released packages and sorted in package order.
		if d.LastScanDay == nil && len(d.Packages) > 0 {
			return nil, fmt.Errorf("deployment %q has packages without scan", d.DeploymentID)
		}
		for _, pv := range d.Packages {
			if _, ok := st.releasesSet[relKey{pkg: pv.Package, ver: pv.Version}]; !ok {
				return nil, fmt.Errorf("deployment %q runs unknown release %s@%s", d.DeploymentID, pv.Package, pv.Version)
			}
		}
		clone := d.Clone()
		sort.Slice(clone.Packages, func(i, j int) bool {
			return clone.Packages[i].Package < clone.Packages[j].Package
		})
		st.deployments[clone.DeploymentID] = &clone
	}

	for _, a := range data.Advisories {
		if _, dup := st.advisories[a.AdvisoryID]; dup {
			return nil, fmt.Errorf("duplicate advisory_id %q", a.AdvisoryID)
		}
		parsedRanges := make([]ParsedRange, 0, len(a.Ranges))
		for _, r := range a.Ranges {
			pr, err := ParseAndValidateRange(r)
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
		st.advisoriesByPkg[a.Package] = append(st.advisoriesByPkg[a.Package], ae)
	}

	for _, exp := range data.OpenExposures {
		dep, ok := st.deployments[exp.DeploymentID]
		if !ok {
			return nil, fmt.Errorf("exposure references unknown deployment %q", exp.DeploymentID)
		}
		adv, ok := st.advisories[exp.AdvisoryID]
		if !ok {
			return nil, fmt.Errorf("exposure references unknown advisory %q", exp.AdvisoryID)
		}
		if exp.Package != adv.Package {
			return nil, fmt.Errorf("exposure package mismatch")
		}
		// Verify deployment actually runs this package & version and matches advisory.
		runsVer := ""
		for _, pv := range dep.Packages {
			if pv.Package == exp.Package {
				runsVer = pv.Version
				break
			}
		}
		if runsVer == "" || runsVer != exp.Version {
			return nil, fmt.Errorf("exposure version mismatch with deployment scan")
		}
		parsedV, err := ParseVersion(exp.Version)
		if err != nil || !adv.MatchesVersion(parsedV) {
			return nil, fmt.Errorf("exposure version does not match advisory ranges")
		}
		ek := expKey{depID: exp.DeploymentID, advID: exp.AdvisoryID}
		if _, dup := st.openExposures[ek]; dup {
			return nil, fmt.Errorf("duplicate open exposure %v", ek)
		}
		eCopy := exp
		st.openExposures[ek] = &eCopy
	}

	for _, pl := range data.Plans {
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
	sort.Slice(teams, func(i, j int) bool {
		return teams[i].TeamID < teams[j].TeamID
	})

	activeTokens := make([]ActiveTokenEntry, 0, len(st.activeTokens))
	for tok, c := range st.activeTokens {
		activeTokens = append(activeTokens, ActiveTokenEntry{
			Token:  tok,
			Kind:   c.Kind,
			TeamID: c.TeamID,
		})
	}
	sort.Slice(activeTokens, func(i, j int) bool {
		return activeTokens[i].Token < activeTokens[j].Token
	})

	usedTokens := make([]string, 0, len(st.usedTokens))
	for tok := range st.usedTokens {
		usedTokens = append(usedTokens, tok)
	}
	sort.Strings(usedTokens)

	deployments := make([]Deployment, 0, len(st.deployments))
	for _, d := range st.deployments {
		deployments = append(deployments, d.Clone())
	}
	sort.Slice(deployments, func(i, j int) bool {
		return deployments[i].DeploymentID < deployments[j].DeploymentID
	})

	releases := make([]Release, 0, len(st.releasesSet))
	for _, r := range st.releasesSet {
		releases = append(releases, r)
	}
	sort.Slice(releases, func(i, j int) bool {
		if releases[i].Package != releases[j].Package {
			return releases[i].Package < releases[j].Package
		}
		return releases[i].Version < releases[j].Version
	})

	advisories := make([]Advisory, 0, len(st.advisories))
	for _, a := range st.advisories {
		advisories = append(advisories, a.Advisory.Clone())
	}
	sort.Slice(advisories, func(i, j int) bool {
		return advisories[i].AdvisoryID < advisories[j].AdvisoryID
	})

	openExposures := make([]StoredExposure, 0, len(st.openExposures))
	for _, e := range st.openExposures {
		openExposures = append(openExposures, *e)
	}
	sort.Slice(openExposures, func(i, j int) bool {
		if openExposures[i].DeploymentID != openExposures[j].DeploymentID {
			return openExposures[i].DeploymentID < openExposures[j].DeploymentID
		}
		return openExposures[i].AdvisoryID < openExposures[j].AdvisoryID
	})

	plans := make([]Plan, 0, len(st.plansByDay))
	for _, p := range st.plansByDay {
		plans = append(plans, p.Clone())
	}
	sort.Slice(plans, func(i, j int) bool {
		return plans[i].Day < plans[j].Day
	})

	idemp := make([]IdempotencyRecord, 0, len(st.idempotency))
	for _, r := range st.idempotency {
		idemp = append(idemp, r)
	}
	sort.Slice(idemp, func(i, j int) bool {
		if idemp[i].CallerScope != idemp[j].CallerScope {
			return idemp[i].CallerScope < idemp[j].CallerScope
		}
		return idemp[i].Key < idemp[j].Key
	})

	return SnapshotData{
		Teams:              teams,
		ActiveTokens:       activeTokens,
		UsedTokens:         usedTokens,
		Deployments:        deployments,
		Releases:           releases,
		Advisories:         advisories,
		OpenExposures:      openExposures,
		Plans:              plans,
		HighestAcceptedDay: st.highestAcceptedDay,
		IdempotencyRecords: idemp,
	}
}

// applyWalEntry mutates StoreState in-memory deterministically during live execution or crash recovery.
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
		pv, err := ParseVersion(rel.Version)
		if err != nil {
			return err
		}
		st.releasesSet[relKey{pkg: rel.Package, ver: rel.Version}] = rel
		rels := append(st.releasesByPkg[rel.Package], ParsedRelease{
			Release:       rel,
			ParsedVersion: pv,
		})
		sort.Slice(rels, func(i, j int) bool {
			return rels[i].ParsedVersion.Compare(rels[j].ParsedVersion) < 0
		})
		st.releasesByPkg[rel.Package] = rels

	case WalOpAddAdvisory:
		adv := e.Advisory.Clone()
		if adv.PublishedDay > st.highestAcceptedDay {
			st.highestAcceptedDay = adv.PublishedDay
		}
		parsedRanges := make([]ParsedRange, 0, len(adv.Ranges))
		for _, r := range adv.Ranges {
			pr, err := ParseAndValidateRange(r)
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
		st.advisoriesByPkg[adv.Package] = append(st.advisoriesByPkg[adv.Package], ae)

		// Open exposures on any deployment currently running adv.Package inside adv.Ranges (§9).
		fixBy := adv.PublishedDay + FixByOffset(adv.Severity)
		for _, dep := range st.deployments {
			for _, pv := range dep.Packages {
				if pv.Package != adv.Package {
					continue
				}
				parsedV, err := ParseVersion(pv.Version)
				if err == nil && ae.MatchesVersion(parsedV) {
					ek := expKey{depID: dep.DeploymentID, advID: adv.AdvisoryID}
					st.openExposures[ek] = &StoredExposure{
						DeploymentID: dep.DeploymentID,
						AdvisoryID:   adv.AdvisoryID,
						Package:      adv.Package,
						Version:      pv.Version,
						OpenedDay:    adv.PublishedDay,
						FixBy:        fixBy,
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
		}

	case WalOpScanDeployment:
		if e.Day > st.highestAcceptedDay {
			st.highestAcceptedDay = e.Day
		}
		dep := st.deployments[e.DeploymentID]
		pkgs := make([]PackageVersion, len(e.ScanPackages))
		copy(pkgs, e.ScanPackages)
		sort.Slice(pkgs, func(i, j int) bool {
			return pkgs[i].Package < pkgs[j].Package
		})
		dep.Packages = pkgs
		scanDay := e.Day
		dep.LastScanDay = &scanDay

		newPkgs := make(map[string]Version, len(pkgs))
		newPkgRaw := make(map[string]string, len(pkgs))
		for _, pv := range pkgs {
			parsedV, err := ParseVersion(pv.Version)
			if err != nil {
				return err
			}
			newPkgs[pv.Package] = parsedV
			newPkgRaw[pv.Package] = pv.Version
		}

		// 1. Check existing open exposures for this deployment: keep & update version if still
		//    matched; otherwise close (§9).
		for ek, exp := range st.openExposures {
			if ek.depID != dep.DeploymentID {
				continue
			}
			adv := st.advisories[ek.advID]
			if parsedV, runs := newPkgs[adv.Package]; runs && adv.MatchesVersion(parsedV) {
				exp.Version = newPkgRaw[adv.Package]
			} else {
				delete(st.openExposures, ek)
			}
		}

		// 2. Check all advisories for running packages to open newly matching exposures (§9).
		for pkg, parsedV := range newPkgs {
			rawVer := newPkgRaw[pkg]
			for _, adv := range st.advisoriesByPkg[pkg] {
				ek := expKey{depID: dep.DeploymentID, advID: adv.AdvisoryID}
				if _, alreadyOpen := st.openExposures[ek]; alreadyOpen {
					continue
				}
				if adv.MatchesVersion(parsedV) {
					st.openExposures[ek] = &StoredExposure{
						DeploymentID: dep.DeploymentID,
						AdvisoryID:   adv.AdvisoryID,
						Package:      pkg,
						Version:      rawVer,
						OpenedDay:    scanDay,
						FixBy:        scanDay + FixByOffset(adv.Severity),
					}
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

// Store wraps StoreState + PersistenceEngine with a read-write mutex for safe
// high-concurrency access (§2).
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

// stageWalLocked applies entry to in-memory state and enqueues its WAL frame in strict
// sequence order while Store.mu is held. Call flushStagedWal AFTER unlocking Store.mu.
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

// flushStagedWal waits for the group-commit fsync of ticket (called WITHOUT holding Store.mu)
// and triggers background/inline snapshot compaction when the WAL threshold is reached.
func (s *Store) flushStagedWal(ticket *walTicket) error {
	shouldCompact, err := s.persist.FlushTicket(ticket)
	if err != nil {
		return err
	}
	if shouldCompact {
		s.mu.Lock()
		// Re-check under lock so only one goroutine compacts.
		if s.state.generation == ticket.gen && s.state.walSeq >= uint64(walCompactThreshold) {
			nextGen := s.state.generation + 1
			snap := DiskSnapshot{
				Generation: nextGen,
				WalSeq:     0,
				Data:       s.state.toSnapshotData(),
			}
			if err := s.persist.WriteSnapshot(snap); err == nil {
				s.state.generation = nextGen
				s.state.walSeq = 0
			}
		}
		s.mu.Unlock()
	}
	return nil
}

// buildPlanInputLocked creates a deep read-only snapshot for ComputePlan.
func (s *Store) buildPlanInputLocked(day int64, slots int) PlanInput {
	deps := make(map[string]PlannerDeployment, len(s.state.deployments))
	for id, d := range s.state.deployments {
		pkgMap := make(map[string]PlannerRunningPackage, len(d.Packages))
		for _, pv := range d.Packages {
			parsedV, _ := ParseVersion(pv.Version)
			pkgMap[pv.Package] = PlannerRunningPackage{
				Package:       pv.Package,
				Version:       pv.Version,
				ParsedVersion: parsedV,
			}
		}
		wins := make([]int, len(d.Windows))
		copy(wins, d.Windows)
		var lsd *int64
		if d.LastScanDay != nil {
			v := *d.LastScanDay
			lsd = &v
		}
		deps[id] = PlannerDeployment{
			DeploymentID: d.DeploymentID,
			TeamID:       d.TeamID,
			Criticality:  d.Criticality,
			Windows:      wins,
			Packages:     pkgMap,
			LastScanDay:  lsd,
		}
	}

	advs := make(map[string]PlannerAdvisory, len(s.state.advisories))
	advsByPkg := make(map[string][]PlannerAdvisory, len(s.state.advisoriesByPkg))
	for id, ae := range s.state.advisories {
		prs := make([]ParsedRange, len(ae.ParsedRanges))
		copy(prs, ae.ParsedRanges)
		var expDay *int64
		if ae.ExploitedDay != nil {
			v := *ae.ExploitedDay
			expDay = &v
		}
		pa := PlannerAdvisory{
			AdvisoryID:   ae.AdvisoryID,
			Package:      ae.Package,
			ParsedRanges: prs,
			Severity:     ae.Severity,
			Likelihood:   ae.Likelihood,
			PublishedDay: ae.PublishedDay,
			ExploitedDay: expDay,
		}
		advs[id] = pa
		advsByPkg[ae.Package] = append(advsByPkg[ae.Package], pa)
	}

	rels := make(map[string][]ParsedRelease, len(s.state.releasesByPkg))
	for pkg, list := range s.state.releasesByPkg {
		cp := make([]ParsedRelease, len(list))
		copy(cp, list)
		rels[pkg] = cp
	}

	exps := make([]PlannerExposure, 0, len(s.state.openExposures))
	for _, e := range s.state.openExposures {
		parsedV, _ := ParseVersion(e.Version)
		exps = append(exps, PlannerExposure{
			DeploymentID:  e.DeploymentID,
			AdvisoryID:    e.AdvisoryID,
			Package:       e.Package,
			Version:       e.Version,
			ParsedVersion: parsedV,
			OpenedDay:     e.OpenedDay,
			FixBy:         e.FixBy,
		})
	}

	return PlanInput{
		Day:           day,
		Slots:         slots,
		Deployments:   deps,
		Advisories:    advs,
		AdvisoriesByP: advsByPkg,
		Releases:      rels,
		OpenExposures: exps,
	}
}
