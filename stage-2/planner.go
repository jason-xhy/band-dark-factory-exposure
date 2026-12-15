package main

import (
	"cmp"
	"fmt"
	"slices"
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
// Optimizer UI (@optimizer-ui) can optimize ComputePlan freely using Deployments (with
// Windows and Freezes), Advisories (with Ecosystem, Severity, Likelihood, ExploitedDay,
// ParsedRanges), Releases (sorted ascending by ParsedVersion, with Yanked flag), and
// OpenExposures while ValidatePlan enforces Stage 2 shared-slot Rules 3 and 4.
type PlanInput struct {
	Day           int64
	Slots         int
	Deployments   map[string]PlannerDeployment
	Advisories    map[string]PlannerAdvisory
	AdvisoriesByP map[EcoPkg][]PlannerAdvisory
	Releases      map[EcoPkg][]ParsedRelease // sorted oldest to newest by ParsedVersion
	OpenExposures []PlannerExposure
}

// ComputePlan selects upgrades taking at most in.Slots slots for in.Day.
// Currently implements the Stage 2 baseline starting policy.
func ComputePlan(in PlanInput) []Upgrade {
	return ComputeBaselinePlan(in)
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
		// Fast skip: if plain and slots are already full, every plain upgrade needs +1 slot.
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
// exclusions, released version text fidelity, and shared-slot accounting).
func ValidatePlan(in PlanInput, upgrades []Upgrade) error {
	usedDepPkg := make(map[depEcoPkg]Version, len(upgrades))
	sharedSlots := make(map[sharedSlotKey]struct{}, in.Slots)
	usedSlots := 0

	for _, u := range upgrades {
		if !IsValidEcosystem(u.Ecosystem) {
			return fmt.Errorf("invalid ecosystem %q in plan", u.Ecosystem)
		}
		dep, ok := in.Deployments[u.DeploymentID]
		if !ok {
			return fmt.Errorf("unknown deployment %q in plan", u.DeploymentID)
		}
		if !dep.HasWindow(in.Day) {
			return fmt.Errorf("deployment %q window does not include day %d", u.DeploymentID, in.Day)
		}
		if dep.IsFrozen(in.Day) {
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

		var targetParsed Version
		foundRelease := false
		for _, rel := range in.Releases[ep] {
			if rel.Version == u.Version {
				if rel.Yanked {
					return fmt.Errorf("upgrade target %s/%s@%s is yanked", u.Ecosystem, u.Package, u.Version)
				}
				targetParsed = rel.ParsedVersion
				foundRelease = true
				break
			}
		}
		if !foundRelease {
			return fmt.Errorf("upgrade target %s/%s@%s is not an active released version text", u.Ecosystem, u.Package, u.Version)
		}
		if targetParsed.Compare(running.ParsedVersion) <= 0 {
			return fmt.Errorf("upgrade target %s is not newer than running %s", u.Version, running.Version)
		}

		if u.Ecosystem == EcoPlain {
			usedSlots++
		} else {
			sk := sharedSlotKey{eco: u.Ecosystem, pkg: u.Package, canonVer: targetParsed.CanonKey()}
			if _, exists := sharedSlots[sk]; !exists {
				sharedSlots[sk] = struct{}{}
				usedSlots++
			}
		}
		usedDepPkg[dk] = targetParsed
	}

	if usedSlots > in.Slots {
		return fmt.Errorf("plan uses %d slots, exceeds limit %d", usedSlots, in.Slots)
	}

	// Rule 4: fewer than `slots` slots used only when no further upgrade allowed by Rule 3
	// would close an open exposure.
	if usedSlots < in.Slots {
		for _, exp := range in.OpenExposures {
			dk := depEcoPkg{dep: exp.DeploymentID, eco: exp.Ecosystem, pkg: exp.Package}
			if _, alreadyUpgraded := usedDepPkg[dk]; alreadyUpgraded {
				continue
			}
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
			for _, rel := range in.Releases[ep] {
				if rel.Yanked {
					continue
				}
				if rel.ParsedVersion.Compare(running.ParsedVersion) > 0 && !adv.MatchesVersion(rel.ParsedVersion) {
					return fmt.Errorf("rule 4 violated: %d/%d slots used and (%s, %s/%s -> %s) would close %s",
						usedSlots, in.Slots, exp.DeploymentID, exp.Ecosystem, exp.Package, rel.Version, exp.AdvisoryID)
				}
			}
		}
	}
	return nil
}
