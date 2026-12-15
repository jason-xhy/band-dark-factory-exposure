package main

import (
	"fmt"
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
// Optimizer UI (@optimizer-ui) can optimize ComputePlan freely using Deployments,
// Advisories (including Likelihood, Severity, ExploitedDay, Ranges), Releases, and
// OpenExposures while ValidatePlan enforces §1 Rules 3 and 4 as a hard safety invariant.
type PlanInput struct {
	Day           int64
	Slots         int
	Deployments   map[string]PlannerDeployment
	Advisories    map[string]PlannerAdvisory
	AdvisoriesByP map[string][]PlannerAdvisory
	Releases      map[string][]ParsedRelease // sorted oldest to newest by ParsedVersion
	OpenExposures []PlannerExposure
}

// ComputePlan selects up to in.Slots upgrades for in.Day.
// Currently implements the §14 baseline starting policy.
func ComputePlan(in PlanInput) []Upgrade {
	return ComputeBaselinePlan(in)
}

type baselineCandidate struct {
	deploymentID  string
	advisoryID    string
	pkg           string
	targetVersion string
	weight        int64
}

// ComputeBaselinePlan implements the exact §14 starting policy:
//  1. List each open exposure on a deployment whose windows include the plan's day
//     and which some released version newer than the one the deployment runs would close.
//  2. Rank by weight on that day (highest first); tie-break by lower deployment_id,
//     then lower advisory_id.
//  3. Take in order: if the plan has no upgrade yet for (deployment, package), add one
//     to the oldest released version newer than the running version that lies outside
//     every range of that advisory.
//  4. Stop when the plan has `slots` upgrades or the list ends.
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
		// rels is sorted ascending (oldest to newest), so the first newer version
		// outside adv's ranges is the oldest closing version.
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

	type depPkg struct {
		dep string
		pkg string
	}
	seen := make(map[depPkg]struct{}, in.Slots)
	upgrades := make([]Upgrade, 0, minInt(in.Slots, len(candidates)))

	for _, c := range candidates {
		if len(upgrades) >= in.Slots {
			break
		}
		key := depPkg{dep: c.deploymentID, pkg: c.pkg}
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

// ValidatePlan verifies §1 Rules 3 and 4 so no planner optimization can ever return
// an illegal plan.
func ValidatePlan(in PlanInput, upgrades []Upgrade) error {
	if len(upgrades) > in.Slots {
		return fmt.Errorf("plan has %d upgrades, exceeds slots %d", len(upgrades), in.Slots)
	}
	type depPkg struct {
		dep string
		pkg string
	}
	used := make(map[depPkg]Version, len(upgrades))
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
		key := depPkg{dep: u.DeploymentID, pkg: u.Package}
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
		used[key] = targetParsed
	}

	// Rule 4: fewer than slots upgrades only when no further upgrade allowed by Rule 3
	// would close an open exposure.
	if len(upgrades) < in.Slots {
		for _, exp := range in.OpenExposures {
			key := depPkg{dep: exp.DeploymentID, pkg: exp.Package}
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
