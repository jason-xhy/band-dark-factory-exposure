package main

import (
	"fmt"
	"sync"
)

// IsValidPackageName checks ^[a-z0-9][a-z0-9-]{0,63}$ (§3) without regex overhead.
func IsValidPackageName(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	c0 := s[0]
	if !((c0 >= 'a' && c0 <= 'z') || (c0 >= '0' && c0 <= '9')) {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
	}
	return true
}

// IsValidID checks ^[A-Za-z0-9_.:-]{1,64}$ (§3) without regex overhead.
func IsValidID(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '_' || c == '.' || c == ':' || c == '-') {
			return false
		}
	}
	return true
}

// EcoPkg uniquely identifies a package by (ecosystem, name) in Stage 2+.
type EcoPkg struct {
	Ecosystem string
	Package   string
}

// VersionRange is the JSON representation of an advisory or requirement range (§3, §7, Stage 3).
type VersionRange struct {
	Introduced *string `json:"introduced"`
	Fixed      *string `json:"fixed"`
}

func (vr VersionRange) Clone() VersionRange {
	var intr, fix *string
	if vr.Introduced != nil {
		s := *vr.Introduced
		intr = &s
	}
	if vr.Fixed != nil {
		s := *vr.Fixed
		fix = &s
	}
	return VersionRange{Introduced: intr, Fixed: fix}
}

func cloneVersionRanges(src []VersionRange) []VersionRange {
	out := make([]VersionRange, len(src))
	for i, r := range src {
		out[i] = r.Clone()
	}
	return out
}

// ParsedRange holds pre-parsed bounds in the package's ecosystem for fast version matching.
type ParsedRange struct {
	HasIntroduced bool
	Introduced    Version
	HasFixed      bool
	Fixed         Version
	Raw           VersionRange
}

// ParseAndValidateRange validates a VersionRange in the given ecosystem.
func ParseAndValidateRange(eco string, r VersionRange) (ParsedRange, error) {
	var pr ParsedRange
	pr.Raw = r.Clone()
	if r.Introduced != nil {
		v, err := ParseEcoVersion(eco, *r.Introduced)
		if err != nil {
			return ParsedRange{}, err
		}
		pr.HasIntroduced = true
		pr.Introduced = v
	}
	if r.Fixed != nil {
		v, err := ParseEcoVersion(eco, *r.Fixed)
		if err != nil {
			return ParsedRange{}, err
		}
		pr.HasFixed = true
		pr.Fixed = v
	}
	if pr.HasIntroduced && pr.HasFixed {
		if pr.Introduced.Compare(pr.Fixed) >= 0 {
			return ParsedRange{}, fmt.Errorf("introduced %s must be older than fixed %s in %s", pr.Introduced, pr.Fixed, eco)
		}
	}
	return pr, nil
}

// Contains reports whether v lies inside this range (§3):
// introduced is null or v >= introduced, AND fixed is null or v < fixed.
func (pr ParsedRange) Contains(v Version) bool {
	if pr.HasIntroduced && v.Compare(pr.Introduced) < 0 {
		return false
	}
	if pr.HasFixed && v.Compare(pr.Fixed) >= 0 {
		return false
	}
	return true
}

// Requirement is one entry in a release's "requires" list (Stage 3 Requirements).
type Requirement struct {
	Package string       `json:"package"`
	Range   VersionRange `json:"range"`
}

func (req Requirement) Clone() Requirement {
	return Requirement{
		Package: req.Package,
		Range:   req.Range.Clone(),
	}
}

// ParsedRequirement holds pre-parsed version bounds in the release's ecosystem.
type ParsedRequirement struct {
	Package     string
	ParsedRange ParsedRange
}

// CallerKind identifies the authenticated principal (§5).
type CallerKind string

const (
	CallerFeed    CallerKind = "feed"
	CallerScanner CallerKind = "scanner"
	CallerOps     CallerKind = "ops"
	CallerTeam    CallerKind = "team"
)

// Caller identifies the authenticated principal independent of token rotation (§5, §12).
type Caller struct {
	Kind   CallerKind `json:"kind"`
	TeamID string     `json:"team_id,omitempty"`
}

// ScopeKey returns the stable caller identifier for §12 idempotency scoping.
func (c Caller) ScopeKey() string {
	if c.Kind == CallerTeam {
		return "team:" + c.TeamID
	}
	return "role:" + string(c.Kind)
}

type Team struct {
	TeamID string `json:"team_id"`
}

type PackageVersion struct {
	Ecosystem string `json:"ecosystem"`
	Package   string `json:"package"`
	Version   string `json:"version"`
}

type Deployment struct {
	DeploymentID string           `json:"deployment_id"`
	TeamID       string           `json:"team_id"`
	Criticality  int              `json:"criticality"`
	Windows      []int            `json:"windows"`
	Packages     []PackageVersion `json:"packages"`
	LastScanDay  *int64           `json:"last_scan_day"`
}

func (d *Deployment) HasWindow(day int64) bool {
	w := int(day % 7)
	for _, x := range d.Windows {
		if x == w {
			return true
		}
	}
	return false
}

func (d *Deployment) Clone() Deployment {
	wins := make([]int, len(d.Windows))
	copy(wins, d.Windows)
	pkgs := make([]PackageVersion, len(d.Packages))
	copy(pkgs, d.Packages)
	var lsd *int64
	if d.LastScanDay != nil {
		v := *d.LastScanDay
		lsd = &v
	}
	return Deployment{
		DeploymentID: d.DeploymentID,
		TeamID:       d.TeamID,
		Criticality:  d.Criticality,
		Windows:      wins,
		Packages:     pkgs,
		LastScanDay:  lsd,
	}
}

// DayAdvanceEntry records the first acceptance sequence number at which highestAcceptedDay rose to Day.
type DayAdvanceEntry struct {
	Day      int64  `json:"day"`
	FirstSeq uint64 `json:"first_seq"`
}

// DepConfigAtDay records a deployment's criticality and windows at moment (Day, AcceptSeq).
type DepConfigAtDay struct {
	Day         int64  `json:"day"`
	AcceptSeq   uint64 `json:"accept_seq"`
	Criticality int    `json:"criticality"`
	Windows     []int  `json:"windows"`
}

func (c DepConfigAtDay) Clone() DepConfigAtDay {
	wins := make([]int, len(c.Windows))
	copy(wins, c.Windows)
	return DepConfigAtDay{
		Day:         c.Day,
		AcceptSeq:   c.AcceptSeq,
		Criticality: c.Criticality,
		Windows:     wins,
	}
}

// DepScanAtDay records one accepted deployment scan at moment (Day, AcceptSeq),
// along with a thread-safe lazy cache of package versions and top-level `via` lists.
type DepScanAtDay struct {
	Day       int64            `json:"day"`
	AcceptSeq uint64           `json:"accept_seq"`
	Packages  []PackageVersion `json:"packages"`

	idxOnce     sync.Once
	verByPkg    map[EcoPkg]string
	parsedByPkg map[EcoPkg]PlannerRunningPackage
	viaByPkg    map[EcoPkg][]string
}

func newDepScanAtDay(day int64, acceptSeq uint64, sortedPkgs []PackageVersion) *DepScanAtDay {
	cp := make([]PackageVersion, len(sortedPkgs))
	copy(cp, sortedPkgs)
	return &DepScanAtDay{
		Day:       day,
		AcceptSeq: acceptSeq,
		Packages:  cp,
	}
}

func (s *DepScanAtDay) CloneData() DepScanRecord {
	cp := make([]PackageVersion, len(s.Packages))
	copy(cp, s.Packages)
	return DepScanRecord{
		Day:       s.Day,
		AcceptSeq: s.AcceptSeq,
		Packages:  cp,
	}
}

// DepScanRecord is the plain serializable value form of DepScanAtDay (without sync.Once).
type DepScanRecord struct {
	Day       int64            `json:"day"`
	AcceptSeq uint64           `json:"accept_seq"`
	Packages  []PackageVersion `json:"packages"`
}

// DepHistoryRecord stores full bitemporal config and scan timelines for one deployment in Stage 4 SnapshotData.
type DepHistoryRecord struct {
	DeploymentID string           `json:"deployment_id"`
	Configs      []DepConfigAtDay `json:"configs"`
	Scans        []DepScanRecord  `json:"scans"`
}

// DepHistoryRecordV3 is the Stage 3 DepHistoryRecord layout kept for lossless Stage 3 import verification.
type DepHistoryRecordV3 struct {
	DeploymentID     string           `json:"deployment_id"`
	CurrentConfigDay int64            `json:"current_config_day"`
	PriorConfigs     []DepConfigAtDay `json:"prior_configs"`
	PriorScans       []DepScanRecord  `json:"prior_scans"`
}

// PreImportOpenRecord captures an exposure that was already open at the moment of a Stage 1/2/3 import.
type PreImportOpenRecord struct {
	DeploymentID string `json:"deployment_id"`
	AdvisoryID   string `json:"advisory_id"`
	OpenedDay    int64  `json:"opened_day"`
}

// ClosedExposureSpan records a closed half-open [StartDay, EndDay) interval during which
// (DeploymentID, AdvisoryID) stood open at end-of-day.
type ClosedExposureSpan struct {
	DeploymentID string `json:"deployment_id"`
	AdvisoryID   string `json:"advisory_id"`
	StartDay     int64  `json:"start_day"`
	EndDay       int64  `json:"end_day"`
	OpenedDay    int64  `json:"opened_day"`
	FixBy        int64  `json:"fix_by,omitempty"`
}

type Release struct {
	Ecosystem string        `json:"ecosystem"`
	Package   string        `json:"package"`
	Version   string        `json:"version"`
	Day       int64         `json:"day"`
	Requires  []Requirement `json:"requires"`
}

func (r Release) Clone() Release {
	reqs := make([]Requirement, len(r.Requires))
	for i, req := range r.Requires {
		reqs[i] = req.Clone()
	}
	return Release{
		Ecosystem: r.Ecosystem,
		Package:   r.Package,
		Version:   r.Version,
		Day:       r.Day,
		Requires:  reqs,
	}
}

type Yank struct {
	Ecosystem string `json:"ecosystem"`
	Package   string `json:"package"`
	Version   string `json:"version"`
	Day       int64  `json:"day"`
}

type Freeze struct {
	DeploymentID string `json:"deployment_id"`
	From         int64  `json:"from"`
	Until        int64  `json:"until"`
	Day          int64  `json:"day"`
}

type ParsedRelease struct {
	Release
	ParsedVersion  Version
	ParsedRequires []ParsedRequirement
	Yanked         bool
}

// Advisory is the external JSON representation of an advisory (§7 + Stage 2 ecosystem + Stage 4 revisions).
type Advisory struct {
	AdvisoryID   string         `json:"advisory_id"`
	Ecosystem    string         `json:"ecosystem"`
	Package      string         `json:"package"`
	Ranges       []VersionRange `json:"ranges"`
	Severity     int            `json:"severity"`
	Likelihood   int            `json:"likelihood"`
	PublishedDay int64          `json:"published_day"`
	ExploitedDay *int64         `json:"exploited_day"`
	AmendedDay   *int64         `json:"amended_day"`
	WithdrawnDay *int64         `json:"withdrawn_day"`
}

func (a *Advisory) Clone() Advisory {
	ranges := cloneVersionRanges(a.Ranges)
	var expDay, amdDay, wdrDay *int64
	if a.ExploitedDay != nil {
		v := *a.ExploitedDay
		expDay = &v
	}
	if a.AmendedDay != nil {
		v := *a.AmendedDay
		amdDay = &v
	}
	if a.WithdrawnDay != nil {
		v := *a.WithdrawnDay
		wdrDay = &v
	}
	return Advisory{
		AdvisoryID:   a.AdvisoryID,
		Ecosystem:    a.Ecosystem,
		Package:      a.Package,
		Ranges:       ranges,
		Severity:     a.Severity,
		Likelihood:   a.Likelihood,
		PublishedDay: a.PublishedDay,
		ExploitedDay: expDay,
		AmendedDay:   amdDay,
		WithdrawnDay: wdrDay,
	}
}

// AdvRevision records one moment (publication, amendment, or withdrawal) in an advisory's lifecycle.
type AdvRevision struct {
	Day          int64          `json:"day"`
	AcceptSeq    uint64         `json:"accept_seq"`
	Ranges       []VersionRange `json:"ranges"`
	ParsedRanges []ParsedRange  `json:"-"`
	Severity     int            `json:"severity"`
	Withdrawn    bool           `json:"withdrawn"`
}

func (rev *AdvRevision) Clone() AdvRevision {
	prs := make([]ParsedRange, len(rev.ParsedRanges))
	copy(prs, rev.ParsedRanges)
	return AdvRevision{
		Day:          rev.Day,
		AcceptSeq:    rev.AcceptSeq,
		Ranges:       cloneVersionRanges(rev.Ranges),
		ParsedRanges: prs,
		Severity:     rev.Severity,
		Withdrawn:    rev.Withdrawn,
	}
}

func (rev *AdvRevision) MatchesVersion(v Version) bool {
	if rev.Withdrawn {
		return false
	}
	for _, pr := range rev.ParsedRanges {
		if pr.Contains(v) {
			return true
		}
	}
	return false
}

// StoredAdvisory serializes full bitemporal advisory history in Stage 4 SnapshotData.
type StoredAdvisory struct {
	Advisory           Advisory      `json:"advisory"`
	PublishAcceptSeq   uint64        `json:"publish_accept_seq"`
	ExploitedAcceptSeq uint64        `json:"exploited_accept_seq"`
	Revisions          []AdvRevision `json:"revisions"`
}

type AdvisoryEntry struct {
	Advisory
	ParsedRanges       []ParsedRange
	PublishAcceptSeq   uint64
	ExploitedAcceptSeq uint64
	Revisions          []AdvRevision // sorted monotonically by (Day, AcceptSeq)
}

func (ae *AdvisoryEntry) MatchesVersion(v Version) bool {
	if ae.WithdrawnDay != nil {
		return false
	}
	for _, pr := range ae.ParsedRanges {
		if pr.Contains(v) {
			return true
		}
	}
	return false
}

// RevisionAt returns the advisory's active revision at the end of `day` under knowledge `maxSeq`,
// or nil if the advisory had not yet been published by (day, maxSeq).
func (ae *AdvisoryEntry) RevisionAt(day int64, maxSeq uint64) *AdvRevision {
	var best *AdvRevision
	for i := range ae.Revisions {
		rev := &ae.Revisions[i]
		if rev.Day > day {
			break
		}
		if rev.AcceptSeq <= maxSeq {
			best = rev
		}
	}
	return best
}

// SeverityAtCurrent returns the advisory's severity at the end of `day` under current knowledge.
func (ae *AdvisoryEntry) SeverityAtCurrent(day int64) int {
	if len(ae.Revisions) == 1 {
		return ae.Revisions[0].Severity
	}
	sev := ae.Severity
	for i := len(ae.Revisions) - 1; i >= 0; i-- {
		if ae.Revisions[i].Day <= day {
			return ae.Revisions[i].Severity
		}
	}
	return sev
}

// IsExploitedAt reports whether the advisory is known (within `maxSeq`) to be exploited on or before `day`.
func (ae *AdvisoryEntry) IsExploitedAt(day int64, maxSeq uint64) bool {
	return ae.ExploitedDay != nil && ae.ExploitedAcceptSeq <= maxSeq && *ae.ExploitedDay <= day
}

// Acceptance is the external JSON representation returned by POST /acceptances (Stage 4 Accepted risk).
type Acceptance struct {
	DeploymentID string `json:"deployment_id"`
	AdvisoryID   string `json:"advisory_id"`
	From         int64  `json:"from"`
	Until        int64  `json:"until"`
}

// StoredAcceptance persists an acceptance along with its monotonic acceptance sequence number.
type StoredAcceptance struct {
	DeploymentID string `json:"deployment_id"`
	AdvisoryID   string `json:"advisory_id"`
	From         int64  `json:"from"`
	Until        int64  `json:"until"`
	AcceptSeq    uint64 `json:"accept_seq"`
}

// StoredExposure tracks persistent live open exposure state.
type StoredExposure struct {
	DeploymentID string `json:"deployment_id"`
	AdvisoryID   string `json:"advisory_id"`
	Ecosystem    string `json:"ecosystem"`
	Package      string `json:"package"`
	Version      string `json:"version"`
	OpenedDay    int64  `json:"opened_day"`
	FixBy        int64  `json:"fix_by"`
	startDay     int64
}

// ExposureView is the external JSON representation returned by GET /exposures (§9 + Stage 3 via + Stage 4 accepted_until).
type ExposureView struct {
	DeploymentID  string   `json:"deployment_id"`
	AdvisoryID    string   `json:"advisory_id"`
	Ecosystem     string   `json:"ecosystem"`
	Package       string   `json:"package"`
	Version       string   `json:"version"`
	Via           []string `json:"via"`
	OpenedDay     int64    `json:"opened_day"`
	FixBy         int64    `json:"fix_by"`
	Exploited     bool     `json:"exploited"`
	Overdue       bool     `json:"overdue"`
	AcceptedUntil *int64   `json:"accepted_until"`
}

type Upgrade struct {
	DeploymentID string `json:"deployment_id"`
	Ecosystem    string `json:"ecosystem"`
	Package      string `json:"package"`
	Version      string `json:"version"`
}

type Plan struct {
	Day      int64     `json:"day"`
	Slots    int       `json:"slots"`
	Upgrades []Upgrade `json:"upgrades"`
}

func (p *Plan) Clone() Plan {
	ups := make([]Upgrade, len(p.Upgrades))
	copy(ups, p.Upgrades)
	return Plan{
		Day:      p.Day,
		Slots:    p.Slots,
		Upgrades: ups,
	}
}

type IdempotencyRecord struct {
	CallerScope   string `json:"caller_scope"`
	Key           string `json:"key"`
	Method        string `json:"method"`
	Path          string `json:"path"`
	CanonicalBody string `json:"canonical_body"`
	Status        int    `json:"status"`
	ResponseBody  string `json:"response_body"`
}

// FixByOffset returns the SLA offset in days for a given advisory severity (§9).
func FixByOffset(severity int) int64 {
	switch {
	case severity >= 90:
		return 7
	case severity >= 70:
		return 30
	case severity >= 40:
		return 90
	default:
		return 180
	}
}

// ComputeExposureWeight computes a non-accepted open exposure's weight on day d (§11):
// criticality * severity * (10 if exploited_day <= d else 1) * (5 if d > fix_by else 1).
func ComputeExposureWeight(criticality int, severity int, exploitedDay *int64, fixBy int64, day int64) int64 {
	w := int64(criticality) * int64(severity)
	if exploitedDay != nil && *exploitedDay <= day {
		w *= 10
	}
	if day > fixBy {
		w *= 5
	}
	return w
}

// ComputeExposureWeightAt computes an open exposure's weight on day d given isExploited and isAccepted (Stage 4):
// 0 when isAccepted is true; otherwise criticality * severity * (10 if isExploited else 1) * (5 if d > fixBy else 1).
func ComputeExposureWeightAt(criticality int, severity int, isExploited bool, isAccepted bool, fixBy int64, day int64) int64 {
	if isAccepted {
		return 0
	}
	w := int64(criticality) * int64(severity)
	if isExploited {
		w *= 10
	}
	if day > fixBy {
		w *= 5
	}
	return w
}
