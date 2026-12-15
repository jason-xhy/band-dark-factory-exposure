package main

import (
	"fmt"
	"strings"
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

func parseVersionComponent(s string) (int64, bool) {
	if len(s) < 1 || len(s) > 9 {
		return 0, false
	}
	if len(s) > 1 && s[0] == '0' {
		return 0, false
	}
	var n int64
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int64(c-'0')
	}
	return n, true
}

// Version represents MAJOR.MINOR.PATCH with numeric comparison (§3).
type Version struct {
	Major int64
	Minor int64
	Patch int64
	Raw   string
}

// ParseVersion strictly validates and parses MAJOR.MINOR.PATCH (§3).
// Each component is 0..999999999 with no leading zero (0 itself allowed).
func ParseVersion(s string) (Version, error) {
	first := strings.IndexByte(s, '.')
	if first <= 0 {
		return Version{}, fmt.Errorf("invalid version %q", s)
	}
	rest := s[first+1:]
	second := strings.IndexByte(rest, '.')
	if second <= 0 {
		return Version{}, fmt.Errorf("invalid version %q", s)
	}
	p1 := s[:first]
	p2 := rest[:second]
	p3 := rest[second+1:]
	if strings.IndexByte(p3, '.') >= 0 {
		return Version{}, fmt.Errorf("invalid version %q", s)
	}
	maj, ok1 := parseVersionComponent(p1)
	min, ok2 := parseVersionComponent(p2)
	pat, ok3 := parseVersionComponent(p3)
	if !ok1 || !ok2 || !ok3 {
		return Version{}, fmt.Errorf("invalid version %q", s)
	}
	return Version{Major: maj, Minor: min, Patch: pat, Raw: s}, nil
}

// Compare returns -1 if v < other, 0 if v == other, +1 if v > other.
func (v Version) Compare(other Version) int {
	if v.Major != other.Major {
		if v.Major < other.Major {
			return -1
		}
		return 1
	}
	if v.Minor != other.Minor {
		if v.Minor < other.Minor {
			return -1
		}
		return 1
	}
	if v.Patch != other.Patch {
		if v.Patch < other.Patch {
			return -1
		}
		return 1
	}
	return 0
}

func (v Version) String() string {
	if v.Raw != "" {
		return v.Raw
	}
	return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
}

// VersionRange is the JSON representation of an advisory range (§3, §7).
type VersionRange struct {
	Introduced *string `json:"introduced"`
	Fixed      *string `json:"fixed"`
}

// ParsedRange holds pre-parsed bounds for fast O(1) version matching.
type ParsedRange struct {
	HasIntroduced bool
	Introduced    Version
	HasFixed      bool
	Fixed         Version
	Raw           VersionRange
}

// ParseAndValidateRange validates a VersionRange (§3).
func ParseAndValidateRange(r VersionRange) (ParsedRange, error) {
	var pr ParsedRange
	pr.Raw = r
	if r.Introduced != nil {
		v, err := ParseVersion(*r.Introduced)
		if err != nil {
			return ParsedRange{}, err
		}
		pr.HasIntroduced = true
		pr.Introduced = v
	}
	if r.Fixed != nil {
		v, err := ParseVersion(*r.Fixed)
		if err != nil {
			return ParsedRange{}, err
		}
		pr.HasFixed = true
		pr.Fixed = v
	}
	if pr.HasIntroduced && pr.HasFixed {
		if pr.Introduced.Compare(pr.Fixed) >= 0 {
			return ParsedRange{}, fmt.Errorf("introduced %s must be older than fixed %s", pr.Introduced, pr.Fixed)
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
	Package string `json:"package"`
	Version string `json:"version"`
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

type Release struct {
	Package string `json:"package"`
	Version string `json:"version"`
	Day     int64  `json:"day"`
}

type ParsedRelease struct {
	Release
	ParsedVersion Version
}

type Advisory struct {
	AdvisoryID   string         `json:"advisory_id"`
	Package      string         `json:"package"`
	Ranges       []VersionRange `json:"ranges"`
	Severity     int            `json:"severity"`
	Likelihood   int            `json:"likelihood"`
	PublishedDay int64          `json:"published_day"`
	ExploitedDay *int64         `json:"exploited_day"`
}

func (a *Advisory) Clone() Advisory {
	ranges := make([]VersionRange, len(a.Ranges))
	for i, r := range a.Ranges {
		var intr, fix *string
		if r.Introduced != nil {
			s := *r.Introduced
			intr = &s
		}
		if r.Fixed != nil {
			s := *r.Fixed
			fix = &s
		}
		ranges[i] = VersionRange{Introduced: intr, Fixed: fix}
	}
	var expDay *int64
	if a.ExploitedDay != nil {
		v := *a.ExploitedDay
		expDay = &v
	}
	return Advisory{
		AdvisoryID:   a.AdvisoryID,
		Package:      a.Package,
		Ranges:       ranges,
		Severity:     a.Severity,
		Likelihood:   a.Likelihood,
		PublishedDay: a.PublishedDay,
		ExploitedDay: expDay,
	}
}

type AdvisoryEntry struct {
	Advisory
	ParsedRanges []ParsedRange
}

func (ae *AdvisoryEntry) MatchesVersion(v Version) bool {
	for _, pr := range ae.ParsedRanges {
		if pr.Contains(v) {
			return true
		}
	}
	return false
}

// StoredExposure tracks persistent open exposure state (§9).
type StoredExposure struct {
	DeploymentID string `json:"deployment_id"`
	AdvisoryID   string `json:"advisory_id"`
	Package      string `json:"package"`
	Version      string `json:"version"`
	OpenedDay    int64  `json:"opened_day"`
	FixBy        int64  `json:"fix_by"`
}

// ExposureView is the external JSON representation returned by GET /exposures (§9).
type ExposureView struct {
	DeploymentID string `json:"deployment_id"`
	AdvisoryID   string `json:"advisory_id"`
	Package      string `json:"package"`
	Version      string `json:"version"`
	OpenedDay    int64  `json:"opened_day"`
	FixBy        int64  `json:"fix_by"`
	Exploited    bool   `json:"exploited"`
	Overdue      bool   `json:"overdue"`
}

type Upgrade struct {
	DeploymentID string `json:"deployment_id"`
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

// ComputeExposureWeight computes an open exposure's weight on day d (§11):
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
