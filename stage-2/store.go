package main

import (
	"cmp"
	"fmt"
	"slices"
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
	freezesByDep    map[string][]Freeze
	allFreezes      []Freeze
	releasesByCanon map[relCanonKey]Release
	yankedByCanon   map[relCanonKey]Yank
	releasesByPkg   map[EcoPkg][]ParsedRelease // sorted oldest to newest by ParsedVersion
	advisories      map[string]*AdvisoryEntry
	advisoriesByPkg map[EcoPkg][]*AdvisoryEntry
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
		freezesByDep:    make(map[string][]Freeze),
		allFreezes:      make([]Freeze, 0),
		releasesByCanon: make(map[relCanonKey]Release),
		yankedByCanon:   make(map[relCanonKey]Yank),
		releasesByPkg:   make(map[EcoPkg][]ParsedRelease),
		advisories:      make(map[string]*AdvisoryEntry),
		advisoriesByPkg: make(map[EcoPkg][]*AdvisoryEntry),
		openExposures:   make(map[expKey]*StoredExposure),
		plansByDay:      make(map[int64]Plan),
		idempotency:     make(map[idempKey]IdempotencyRecord),
	}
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
		pv, err := ParseEcoVersion(r.Ecosystem, r.Version)
		if err != nil {
			return nil, err
		}
		rk := relCanonKey{eco: r.Ecosystem, pkg: r.Package, canonVer: pv.CanonKey()}
		if _, dup := st.releasesByCanon[rk]; dup {
			return nil, fmt.Errorf("duplicate release %s/%s@%s", r.Ecosystem, r.Package, r.Version)
		}
		st.releasesByCanon[rk] = r
		ep := EcoPkg{Ecosystem: r.Ecosystem, Package: r.Package}
		st.releasesByPkg[ep] = append(st.releasesByPkg[ep], ParsedRelease{
			Release:       r,
			ParsedVersion: pv,
			Yanked:        false,
		})
	}

	for _, y := range data.Yanks {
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
	}

	for _, f := range data.Freezes {
		if _, ok := st.deployments[f.DeploymentID]; !ok {
			return nil, fmt.Errorf("freeze references unknown deployment %q", f.DeploymentID)
		}
		if f.Day < 0 || f.From < f.Day || f.Until < f.From {
			return nil, fmt.Errorf("invalid freeze bounds %v", f)
		}
		st.freezesByDep[f.DeploymentID] = append(st.freezesByDep[f.DeploymentID], f)
		st.allFreezes = append(st.allFreezes, f)
	}

	for _, a := range data.Advisories {
		if _, dup := st.advisories[a.AdvisoryID]; dup {
			return nil, fmt.Errorf("duplicate advisory_id %q", a.AdvisoryID)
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
		dep, ok := st.deployments[exp.DeploymentID]
		if !ok {
			return nil, fmt.Errorf("exposure references unknown deployment %q", exp.DeploymentID)
		}
		adv, ok := st.advisories[exp.AdvisoryID]
		if !ok {
			return nil, fmt.Errorf("exposure references unknown advisory %q", exp.AdvisoryID)
		}
		if exp.Ecosystem != adv.Ecosystem || exp.Package != adv.Package {
			return nil, fmt.Errorf("exposure ecosystem/package mismatch")
		}
		runsVer := ""
		for _, pv := range dep.Packages {
			if pv.Ecosystem == exp.Ecosystem && pv.Package == exp.Package {
				runsVer = pv.Version
				break
			}
		}
		if runsVer == "" || runsVer != exp.Version {
			return nil, fmt.Errorf("exposure version mismatch with deployment scan")
		}
		parsedV, err := ParseEcoVersion(exp.Ecosystem, exp.Version)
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

	releases := make([]Release, 0, len(st.releasesByCanon))
	for _, r := range st.releasesByCanon {
		releases = append(releases, r)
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

	expPtrs := make([]*StoredExposure, 0, len(st.openExposures))
	for _, e := range st.openExposures {
		expPtrs = append(expPtrs, e)
	}
	slices.SortFunc(expPtrs, func(a, b *StoredExposure) int {
		if c := cmp.Compare(a.DeploymentID, b.DeploymentID); c != 0 {
			return c
		}
		return cmp.Compare(a.AdvisoryID, b.AdvisoryID)
	})
	openExposures := make([]StoredExposure, len(expPtrs))
	for i, p := range expPtrs {
		openExposures[i] = *p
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
		Releases:           releases,
		Yanks:              yanks,
		Freezes:            freezes,
		Advisories:         advisories,
		OpenExposures:      openExposures,
		Plans:              plans,
		HighestAcceptedDay: st.highestAcceptedDay,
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
		pv, err := ParseEcoVersion(rel.Ecosystem, rel.Version)
		if err != nil {
			return err
		}
		rk := relCanonKey{eco: rel.Ecosystem, pkg: rel.Package, canonVer: pv.CanonKey()}
		st.releasesByCanon[rk] = rel
		ep := EcoPkg{Ecosystem: rel.Ecosystem, Package: rel.Package}
		rels := append(st.releasesByPkg[ep], ParsedRelease{
			Release:       rel,
			ParsedVersion: pv,
			Yanked:        false,
		})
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

		fixBy := adv.PublishedDay + FixByOffset(adv.Severity)
		for _, dep := range st.deployments {
			for _, pv := range dep.Packages {
				if pv.Ecosystem != adv.Ecosystem || pv.Package != adv.Package {
					continue
				}
				parsedV, err := ParseEcoVersion(pv.Ecosystem, pv.Version)
				if err == nil && ae.MatchesVersion(parsedV) {
					ek := expKey{depID: dep.DeploymentID, advID: adv.AdvisoryID}
					st.openExposures[ek] = &StoredExposure{
						DeploymentID: dep.DeploymentID,
						AdvisoryID:   adv.AdvisoryID,
						Ecosystem:    adv.Ecosystem,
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
		sortDeploymentPackages(pkgs)
		dep.Packages = pkgs
		scanDay := e.Day
		dep.LastScanDay = &scanDay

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
		for ek, exp := range st.openExposures {
			if ek.depID != dep.DeploymentID {
				continue
			}
			adv := st.advisories[ek.advID]
			ep := EcoPkg{Ecosystem: adv.Ecosystem, Package: adv.Package}
			if parsedV, runs := newPkgs[ep]; runs && adv.MatchesVersion(parsedV) {
				exp.Version = newPkgRaw[ep]
			} else {
				delete(st.openExposures, ek)
			}
		}

		// 2. Open newly matching exposures across running (ecosystem, package) pairs.
		for ep, parsedV := range newPkgs {
			rawVer := newPkgRaw[ep]
			for _, adv := range st.advisoriesByPkg[ep] {
				ek := expKey{depID: dep.DeploymentID, advID: adv.AdvisoryID}
				if _, alreadyOpen := st.openExposures[ek]; alreadyOpen {
					continue
				}
				if adv.MatchesVersion(parsedV) {
					st.openExposures[ek] = &StoredExposure{
						DeploymentID: dep.DeploymentID,
						AdvisoryID:   adv.AdvisoryID,
						Ecosystem:    ep.Ecosystem,
						Package:      ep.Package,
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

func (s *Store) flushStagedWal(ticket *walTicket) error {
	shouldCompact, err := s.persist.FlushTicket(ticket)
	if err != nil {
		return err
	}
	if shouldCompact {
		s.mu.Lock()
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

// buildPlanInputLocked creates a deep read-only snapshot for Stage 2 ComputePlan.
func (s *Store) buildPlanInputLocked(day int64, slots int) PlanInput {
	deps := make(map[string]PlannerDeployment, len(s.state.deployments))
	for id, d := range s.state.deployments {
		pkgMap := make(map[EcoPkg]PlannerRunningPackage, len(d.Packages))
		for _, pv := range d.Packages {
			parsedV, _ := ParseEcoVersion(pv.Ecosystem, pv.Version)
			ep := EcoPkg{Ecosystem: pv.Ecosystem, Package: pv.Package}
			pkgMap[ep] = PlannerRunningPackage{
				Ecosystem:     pv.Ecosystem,
				Package:       pv.Package,
				Version:       pv.Version,
				ParsedVersion: parsedV,
			}
		}
		wins := make([]int, len(d.Windows))
		copy(wins, d.Windows)
		frzSrc := s.state.freezesByDep[id]
		frzs := make([]Freeze, len(frzSrc))
		copy(frzs, frzSrc)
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
			Freezes:      frzs,
			Packages:     pkgMap,
			LastScanDay:  lsd,
		}
	}

	advs := make(map[string]PlannerAdvisory, len(s.state.advisories))
	advsByPkg := make(map[EcoPkg][]PlannerAdvisory, len(s.state.advisoriesByPkg))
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
			Ecosystem:    ae.Ecosystem,
			Package:      ae.Package,
			ParsedRanges: prs,
			Severity:     ae.Severity,
			Likelihood:   ae.Likelihood,
			PublishedDay: ae.PublishedDay,
			ExploitedDay: expDay,
		}
		advs[id] = pa
		ep := EcoPkg{Ecosystem: ae.Ecosystem, Package: ae.Package}
		advsByPkg[ep] = append(advsByPkg[ep], pa)
	}

	rels := make(map[EcoPkg][]ParsedRelease, len(s.state.releasesByPkg))
	for ep, list := range s.state.releasesByPkg {
		cp := make([]ParsedRelease, len(list))
		copy(cp, list)
		rels[ep] = cp
	}

	exps := make([]PlannerExposure, 0, len(s.state.openExposures))
	for _, e := range s.state.openExposures {
		var pv Version
		if dep, ok := deps[e.DeploymentID]; ok {
			if rp, okPkg := dep.Packages[EcoPkg{Ecosystem: e.Ecosystem, Package: e.Package}]; okPkg && rp.Version == e.Version {
				pv = rp.ParsedVersion
			} else {
				pv, _ = ParseEcoVersion(e.Ecosystem, e.Version)
			}
		} else {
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
