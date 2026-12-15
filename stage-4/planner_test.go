package main

import (
	"slices"
	"testing"
)

func mustParseEcoVer(t *testing.T, eco, s string) Version {
	t.Helper()
	v, err := ParseEcoVersion(eco, s)
	if err != nil {
		t.Fatalf("ParseEcoVersion(%s, %q): %v", eco, s, err)
	}
	return v
}

func mustParseRange(t *testing.T, eco string, intr, fix *string) ParsedRange {
	t.Helper()
	pr, err := ParseAndValidateRange(eco, VersionRange{Introduced: intr, Fixed: fix})
	if err != nil {
		t.Fatalf("ParseAndValidateRange(%s): %v", eco, err)
	}
	return pr
}

func makeTestRelease(t *testing.T, eco, pkg, ver string, yanked bool, reqs ...ParsedRequirement) ParsedRelease {
	t.Helper()
	pv := mustParseEcoVer(t, eco, ver)
	rawReqs := make([]Requirement, len(reqs))
	for i, r := range reqs {
		rawReqs[i] = Requirement{Package: r.Package, Range: r.ParsedRange.Raw}
	}
	return ParsedRelease{
		Release: Release{
			Ecosystem: eco,
			Package:   pkg,
			Version:   ver,
			Day:       0,
			Requires:  rawReqs,
		},
		ParsedVersion:  pv,
		ParsedRequires: reqs,
		Yanked:         yanked,
	}
}

// TestStage3SpecExampleCoupledBundle verifies the verbatim example from stage-3.md:
// libz, api, worker at 1.0.0; api 1.0 & worker 1.0 require libz < 1.1.0; advisory covers libz < 1.1.0;
// api 2.0.0 requires libz >= 1.1.0; worker 2.0.0 requires libz [1.1.0, 2.0.0); libz has 1.1.0 and 2.0.0.
func TestStage3SpecExampleCoupledBundle(t *testing.T) {
	eco := EcoWren
	reqBelow11 := ParsedRequirement{Package: "libz", ParsedRange: mustParseRange(t, eco, nil, ptrStr("1.1.0"))}
	reqAtLeast11 := ParsedRequirement{Package: "libz", ParsedRange: mustParseRange(t, eco, ptrStr("1.1.0"), nil)}
	req11To20 := ParsedRequirement{Package: "libz", ParsedRange: mustParseRange(t, eco, ptrStr("1.1.0"), ptrStr("2.0.0"))}

	rels := map[EcoPkg][]ParsedRelease{
		{eco, "libz"}: {
			makeTestRelease(t, eco, "libz", "1.0.0", false),
			makeTestRelease(t, eco, "libz", "1.1.0", false),
			makeTestRelease(t, eco, "libz", "2.0.0", false),
		},
		{eco, "api"}: {
			makeTestRelease(t, eco, "api", "1.0.0", false, reqBelow11),
			makeTestRelease(t, eco, "api", "2.0.0", false, reqAtLeast11),
		},
		{eco, "worker"}: {
			makeTestRelease(t, eco, "worker", "1.0.0", false, reqBelow11),
			makeTestRelease(t, eco, "worker", "2.0.0", false, req11To20),
		},
	}

	v10 := mustParseEcoVer(t, eco, "1.0.0")
	// Use build-metadata spelling "1.0.0+local" in scan to also verify CanonKey lookup!
	v10Local := mustParseEcoVer(t, eco, "1.0.0+local")
	adv := PlannerAdvisory{
		AdvisoryID:   "A-LIBZ",
		Ecosystem:    eco,
		Package:      "libz",
		ParsedRanges: []ParsedRange{mustParseRange(t, eco, nil, ptrStr("1.1.0"))},
		Severity:     90,
		Likelihood:   500,
		PublishedDay: 1,
	}

	makeInput := func(slots int) PlanInput {
		return PlanInput{
			Day:   3,
			Slots: slots,
			Deployments: map[string]PlannerDeployment{
				"d1": {
					DeploymentID: "d1",
					TeamID:       "t1",
					Criticality:  4,
					Windows:      []int{3},
					Packages: map[EcoPkg]PlannerRunningPackage{
						{eco, "libz"}:   {Ecosystem: eco, Package: "libz", Version: "1.0.0", ParsedVersion: v10},
						{eco, "api"}:    {Ecosystem: eco, Package: "api", Version: "1.0.0+local", ParsedVersion: v10Local},
						{eco, "worker"}: {Ecosystem: eco, Package: "worker", Version: "1.0.0", ParsedVersion: v10},
					},
				},
			},
			Advisories:    map[string]PlannerAdvisory{"A-LIBZ": adv},
			AdvisoriesByP: map[EcoPkg][]PlannerAdvisory{{eco, "libz"}: {adv}},
			Releases:      rels,
			OpenExposures: []PlannerExposure{
				{DeploymentID: "d1", AdvisoryID: "A-LIBZ", Ecosystem: eco, Package: "libz", Version: "1.0.0", ParsedVersion: v10, OpenedDay: 1, FixBy: 8},
			},
		}
	}

	// With 2 slots: no valid set fits -> empty plan is valid under Rule 4.
	in2 := makeInput(2)
	ups2 := ComputePlan(in2)
	if len(ups2) != 0 {
		t.Fatalf("expected 0 upgrades with 2 slots, got %v", ups2)
	}
	if err := ValidatePlan(in2, ups2); err != nil {
		t.Fatalf("ValidatePlan(slots=2, []) failed: %v", err)
	}

	// With 3 slots: Rule 4 forbids empty plan, and requires {libz 1.1.0, api 2.0.0, worker 2.0.0}!
	in3 := makeInput(3)
	if err := ValidatePlan(in3, nil); err == nil {
		t.Fatalf("expected Rule 4 violation for empty plan when slots=3")
	}
	// Moving libz to 2.0.0 violates worker 2.0.0's requirement [1.1.0, 2.0.0)!
	badLibz20 := []Upgrade{
		{DeploymentID: "d1", Ecosystem: eco, Package: "libz", Version: "2.0.0"},
		{DeploymentID: "d1", Ecosystem: eco, Package: "api", Version: "2.0.0"},
		{DeploymentID: "d1", Ecosystem: eco, Package: "worker", Version: "2.0.0"},
	}
	if err := ValidatePlan(in3, badLibz20); err == nil {
		t.Fatalf("expected Rule 3 violation when libz moves to 2.0.0 breaking worker 2.0.0")
	}

	ups3 := ComputePlan(in3)
	if err := ValidatePlan(in3, ups3); err != nil {
		t.Fatalf("ValidatePlan failed on 3-slot coupled plan %v: %v", ups3, err)
	}
	if len(ups3) != 3 {
		t.Fatalf("expected 3 coupled upgrades, got %v", ups3)
	}
	got := make(map[string]string)
	for _, u := range ups3 {
		got[u.Package] = u.Version
	}
	if got["libz"] != "1.1.0" || got["api"] != "2.0.0" || got["worker"] != "2.0.0" {
		t.Fatalf("unexpected coupled bundle versions: %v", got)
	}
}

// TestStage3MultiWalkUnlockAndSharedSlotCompanion verifies:
// 1. Walk 1 adds a low-weight single upgrade (lib -> 2.0.0) on d1, and walking the list AGAIN
//    unlocks high-weight single upgrade (app -> 2.0.0) on d1 before falling back to multi-upgrade bundles!
// 2. Shared-slot discount allows a 3-upgrade coupled bundle on d2 to fit into 2 remaining slots
//    when one of its companion upgrades (api -> 2.0.0) is already planned on d0!
func TestStage3MultiWalkUnlockAndSharedSlotCompanion(t *testing.T) {
	eco := EcoWren
	v10 := mustParseEcoVer(t, eco, "1.0.0")

	// Part 1: Multi-walk unlock on d1
	rels1 := map[EcoPkg][]ParsedRelease{
		{eco, "app"}: {
			makeTestRelease(t, eco, "app", "1.0.0", false, ParsedRequirement{
				Package:     "lib",
				ParsedRange: mustParseRange(t, eco, ptrStr("1.0.0"), nil), // allows lib 2.0.0!
			}),
			makeTestRelease(t, eco, "app", "2.0.0", false, ParsedRequirement{
				Package:     "lib",
				ParsedRange: mustParseRange(t, eco, ptrStr("2.0.0"), nil), // needs lib >= 2.0.0!
			}),
		},
		{eco, "lib"}: {
			makeTestRelease(t, eco, "lib", "1.0.0", false),
			makeTestRelease(t, eco, "lib", "2.0.0", false),
		},
	}
	advApp := PlannerAdvisory{
		AdvisoryID: "A-APP", Ecosystem: eco, Package: "app",
		ParsedRanges: []ParsedRange{mustParseRange(t, eco, nil, ptrStr("2.0.0"))},
		Severity:     95, Likelihood: 500, PublishedDay: 1,
	}
	advLib := PlannerAdvisory{
		AdvisoryID: "A-LIB", Ecosystem: eco, Package: "lib",
		ParsedRanges: []ParsedRange{mustParseRange(t, eco, nil, ptrStr("2.0.0"))},
		Severity:     20, Likelihood: 100, PublishedDay: 1,
	}
	in1 := PlanInput{
		Day:   0,
		Slots: 2,
		Deployments: map[string]PlannerDeployment{
			"d1": {
				DeploymentID: "d1", TeamID: "t1", Criticality: 5, Windows: []int{0},
				Packages: map[EcoPkg]PlannerRunningPackage{
					{eco, "app"}: {Ecosystem: eco, Package: "app", Version: "1.0.0", ParsedVersion: v10},
					{eco, "lib"}: {Ecosystem: eco, Package: "lib", Version: "1.0.0", ParsedVersion: v10},
				},
			},
		},
		Advisories:    map[string]PlannerAdvisory{"A-APP": advApp, "A-LIB": advLib},
		AdvisoriesByP: map[EcoPkg][]PlannerAdvisory{{eco, "app"}: {advApp}, {eco, "lib"}: {advLib}},
		Releases:      rels1,
		OpenExposures: []PlannerExposure{
			{DeploymentID: "d1", AdvisoryID: "A-APP", Ecosystem: eco, Package: "app", Version: "1.0.0", ParsedVersion: v10, OpenedDay: 0, FixBy: 7},
			{DeploymentID: "d1", AdvisoryID: "A-LIB", Ecosystem: eco, Package: "lib", Version: "1.0.0", ParsedVersion: v10, OpenedDay: 0, FixBy: 180},
		},
	}
	ups1 := ComputeBaselinePlan(in1)
	if err := ValidatePlan(in1, ups1); err != nil {
		t.Fatalf("ValidatePlan failed on multi-walk unlock: %v", err)
	}
	if len(ups1) != 2 || ups1[0].Package != "lib" || ups1[1].Package != "app" {
		t.Fatalf("expected Walk 1 to upgrade lib then Walk 2 to upgrade app, got %v", ups1)
	}

	// Part 2: Shared-slot companion discount across d0 and d2 with total Slots = 3!
	// d0 upgrades api -> 2.0.0 (1 slot), leaving 2 slots; d2 needs {libz -> 1.1.0, api -> 2.0.0 (0 extra slots!), worker -> 2.0.0} = 2 extra slots!
	reqBelow11 := ParsedRequirement{Package: "libz", ParsedRange: mustParseRange(t, eco, nil, ptrStr("1.1.0"))}
	reqAtLeast11 := ParsedRequirement{Package: "libz", ParsedRange: mustParseRange(t, eco, ptrStr("1.1.0"), nil)}
	req11To20 := ParsedRequirement{Package: "libz", ParsedRange: mustParseRange(t, eco, ptrStr("1.1.0"), ptrStr("2.0.0"))}
	rels2 := map[EcoPkg][]ParsedRelease{
		{eco, "libz"}: {
			makeTestRelease(t, eco, "libz", "1.0.0", false),
			makeTestRelease(t, eco, "libz", "1.1.0", false),
		},
		{eco, "api"}: {
			makeTestRelease(t, eco, "api", "1.0.0", false, reqBelow11),
			makeTestRelease(t, eco, "api", "2.0.0", false, reqAtLeast11),
		},
		{eco, "worker"}: {
			makeTestRelease(t, eco, "worker", "1.0.0", false, reqBelow11),
			makeTestRelease(t, eco, "worker", "2.0.0", false, req11To20),
		},
	}
	advApi := PlannerAdvisory{
		AdvisoryID: "A-API", Ecosystem: eco, Package: "api",
		ParsedRanges: []ParsedRange{mustParseRange(t, eco, nil, ptrStr("2.0.0"))},
		Severity:     95, Likelihood: 500, PublishedDay: 1,
	}
	advLibz := PlannerAdvisory{
		AdvisoryID: "A-LIBZ", Ecosystem: eco, Package: "libz",
		ParsedRanges: []ParsedRange{mustParseRange(t, eco, nil, ptrStr("1.1.0"))},
		Severity:     60, Likelihood: 200, PublishedDay: 1,
	}
	v11 := mustParseEcoVer(t, eco, "1.1.0")
	in2 := PlanInput{
		Day:   0,
		Slots: 3,
		Deployments: map[string]PlannerDeployment{
			"d0": {
				DeploymentID: "d0", TeamID: "t1", Criticality: 5, Windows: []int{0},
				Packages: map[EcoPkg]PlannerRunningPackage{
					{eco, "api"}:  {Ecosystem: eco, Package: "api", Version: "1.0.0", ParsedVersion: v10},
					{eco, "libz"}: {Ecosystem: eco, Package: "libz", Version: "1.1.0", ParsedVersion: v11},
				},
			},
			"d2": {
				DeploymentID: "d2", TeamID: "t1", Criticality: 3, Windows: []int{0},
				Packages: map[EcoPkg]PlannerRunningPackage{
					{eco, "libz"}:   {Ecosystem: eco, Package: "libz", Version: "1.0.0", ParsedVersion: v10},
					{eco, "api"}:    {Ecosystem: eco, Package: "api", Version: "1.0.0", ParsedVersion: v10},
					{eco, "worker"}: {Ecosystem: eco, Package: "worker", Version: "1.0.0", ParsedVersion: v10},
				},
			},
		},
		Advisories:    map[string]PlannerAdvisory{"A-API": advApi, "A-LIBZ": advLibz},
		AdvisoriesByP: map[EcoPkg][]PlannerAdvisory{{eco, "api"}: {advApi}, {eco, "libz"}: {advLibz}},
		Releases:      rels2,
		OpenExposures: []PlannerExposure{
			{DeploymentID: "d0", AdvisoryID: "A-API", Ecosystem: eco, Package: "api", Version: "1.0.0", ParsedVersion: v10, OpenedDay: 0, FixBy: 7},
			{DeploymentID: "d2", AdvisoryID: "A-LIBZ", Ecosystem: eco, Package: "libz", Version: "1.0.0", ParsedVersion: v10, OpenedDay: 0, FixBy: 90},
		},
	}

	// Only upgrading d0 (1/3 slots used) MUST fail Rule 4 because d2's 3-upgrade bundle costs only 2 extra shared slots!
	if err := ValidatePlan(in2, []Upgrade{{DeploymentID: "d0", Ecosystem: eco, Package: "api", Version: "2.0.0"}}); err == nil {
		t.Fatalf("expected Rule 4 violation when shared-slot companion allows d2 bundle to fit in 2 remaining slots")
	}

	ups2 := ComputeBaselinePlan(in2)
	if err := ValidatePlan(in2, ups2); err != nil {
		t.Fatalf("ValidatePlan failed on shared-slot companion bundle: %v", err)
	}
	if len(ups2) != 4 {
		t.Fatalf("expected 4 total upgrades in 3 shared slots, got %v", ups2)
	}
}

// TestStage3FewestUpgradesCycleAndPreExistingBrokenReqs verifies:
// 1. Choosing a newer closing target version that needs FEWER companion upgrades (2 vs 3).
// 2. Solving a cyclic mutual dependency lock (a <-> b).
// 3. Ignoring pre-existing broken requirements between two unchanged packages while enforcing
//    requirements when one of them IS upgraded, and blocking upgrades requiring un-run packages.
func TestStage3FewestUpgradesCycleAndPreExistingBrokenReqs(t *testing.T) {
	eco := EcoPlain
	v10 := mustParseEcoVer(t, eco, "1.0.0")

	// 1. app 2.0.0 requires h1>=2.0.0 and h2>=2.0.0 (3 upgrades), while app 2.1.0 requires only h1>=2.0.0 (2 upgrades)!
	relsFewest := map[EcoPkg][]ParsedRelease{
		{eco, "app"}: {
			makeTestRelease(t, eco, "app", "1.0.0", false),
			makeTestRelease(t, eco, "app", "2.0.0", false,
				ParsedRequirement{Package: "h1", ParsedRange: mustParseRange(t, eco, ptrStr("2.0.0"), nil)},
				ParsedRequirement{Package: "h2", ParsedRange: mustParseRange(t, eco, ptrStr("2.0.0"), nil)},
			),
			makeTestRelease(t, eco, "app", "2.1.0", false,
				ParsedRequirement{Package: "h1", ParsedRange: mustParseRange(t, eco, ptrStr("2.0.0"), nil)},
			),
		},
		{eco, "h1"}: {
			makeTestRelease(t, eco, "h1", "1.0.0", false),
			makeTestRelease(t, eco, "h1", "2.0.0", false),
		},
		{eco, "h2"}: {
			makeTestRelease(t, eco, "h2", "1.0.0", false),
			makeTestRelease(t, eco, "h2", "2.0.0", false),
		},
	}
	advApp := PlannerAdvisory{
		AdvisoryID: "A-APP", Ecosystem: eco, Package: "app",
		ParsedRanges: []ParsedRange{mustParseRange(t, eco, nil, ptrStr("2.0.0"))},
		Severity:     80, Likelihood: 300, PublishedDay: 1,
	}
	inFew := PlanInput{
		Day:   0,
		Slots: 5,
		Deployments: map[string]PlannerDeployment{
			"d1": {
				DeploymentID: "d1", TeamID: "t1", Criticality: 3, Windows: []int{0},
				Packages: map[EcoPkg]PlannerRunningPackage{
					{eco, "app"}: {Ecosystem: eco, Package: "app", Version: "1.0.0", ParsedVersion: v10},
					{eco, "h1"}:  {Ecosystem: eco, Package: "h1", Version: "1.0.0", ParsedVersion: v10},
					{eco, "h2"}:  {Ecosystem: eco, Package: "h2", Version: "1.0.0", ParsedVersion: v10},
				},
			},
		},
		Advisories:    map[string]PlannerAdvisory{"A-APP": advApp},
		AdvisoriesByP: map[EcoPkg][]PlannerAdvisory{{eco, "app"}: {advApp}},
		Releases:      relsFewest,
		OpenExposures: []PlannerExposure{
			{DeploymentID: "d1", AdvisoryID: "A-APP", Ecosystem: eco, Package: "app", Version: "1.0.0", ParsedVersion: v10, OpenedDay: 0, FixBy: 30},
		},
	}
	upsFew := ComputeBaselinePlan(inFew)
	if err := ValidatePlan(inFew, upsFew); err != nil {
		t.Fatalf("ValidatePlan failed on fewest-upgrades test: %v", err)
	}
	if len(upsFew) != 2 {
		t.Fatalf("expected 2-upgrade bundle (app 2.1.0 + h1 2.0.0) over 3-upgrade bundle, got %v", upsFew)
	}
	if !slices.ContainsFunc(upsFew, func(u Upgrade) bool { return u.Package == "app" && u.Version == "2.1.0" }) {
		t.Fatalf("expected app -> 2.1.0 in %v", upsFew)
	}

	// 2. Mutual cycle + pre-existing broken requirement + un-run required package
	relsCyc := map[EcoPkg][]ParsedRelease{
		{eco, "ca"}: {
			makeTestRelease(t, eco, "ca", "1.0.0", false, ParsedRequirement{Package: "cb", ParsedRange: mustParseRange(t, eco, nil, ptrStr("2.0.0"))}),
			makeTestRelease(t, eco, "ca", "2.0.0", false, ParsedRequirement{Package: "cb", ParsedRange: mustParseRange(t, eco, ptrStr("2.0.0"), nil)}),
		},
		{eco, "cb"}: {
			makeTestRelease(t, eco, "cb", "1.0.0", false, ParsedRequirement{Package: "ca", ParsedRange: mustParseRange(t, eco, nil, ptrStr("2.0.0"))}),
			makeTestRelease(t, eco, "cb", "2.0.0", false, ParsedRequirement{Package: "ca", ParsedRange: mustParseRange(t, eco, ptrStr("2.0.0"), nil)}),
		},
		{eco, "broken-src"}: {
			makeTestRelease(t, eco, "broken-src", "1.0.0", false, ParsedRequirement{Package: "missing-pkg", ParsedRange: mustParseRange(t, eco, ptrStr("1.0.0"), nil)}),
		},
		{eco, "needs-missing"}: {
			makeTestRelease(t, eco, "needs-missing", "1.0.0", false),
			makeTestRelease(t, eco, "needs-missing", "2.0.0", false, ParsedRequirement{Package: "not-installed", ParsedRange: mustParseRange(t, eco, ptrStr("1.0.0"), nil)}),
		},
	}
	advCA := PlannerAdvisory{
		AdvisoryID: "A-CA", Ecosystem: eco, Package: "ca",
		ParsedRanges: []ParsedRange{mustParseRange(t, eco, nil, ptrStr("2.0.0"))},
		Severity:     90, Likelihood: 400, PublishedDay: 1,
	}
	advNM := PlannerAdvisory{
		AdvisoryID: "A-NM", Ecosystem: eco, Package: "needs-missing",
		ParsedRanges: []ParsedRange{mustParseRange(t, eco, nil, ptrStr("2.0.0"))},
		Severity:     50, Likelihood: 100, PublishedDay: 1,
	}
	inCyc := PlanInput{
		Day:   0,
		Slots: 4,
		Deployments: map[string]PlannerDeployment{
			"d1": {
				DeploymentID: "d1", TeamID: "t1", Criticality: 4, Windows: []int{0},
				Packages: map[EcoPkg]PlannerRunningPackage{
					{eco, "ca"}:            {Ecosystem: eco, Package: "ca", Version: "1.0.0", ParsedVersion: v10},
					{eco, "cb"}:            {Ecosystem: eco, Package: "cb", Version: "1.0.0", ParsedVersion: v10},
					{eco, "broken-src"}:    {Ecosystem: eco, Package: "broken-src", Version: "1.0.0", ParsedVersion: v10},
					{eco, "needs-missing"}: {Ecosystem: eco, Package: "needs-missing", Version: "1.0.0", ParsedVersion: v10},
				},
			},
		},
		Advisories:    map[string]PlannerAdvisory{"A-CA": advCA, "A-NM": advNM},
		AdvisoriesByP: map[EcoPkg][]PlannerAdvisory{{eco, "ca"}: {advCA}, {eco, "needs-missing"}: {advNM}},
		Releases:      relsCyc,
		OpenExposures: []PlannerExposure{
			{DeploymentID: "d1", AdvisoryID: "A-CA", Ecosystem: eco, Package: "ca", Version: "1.0.0", ParsedVersion: v10, OpenedDay: 0, FixBy: 7},
			{DeploymentID: "d1", AdvisoryID: "A-NM", Ecosystem: eco, Package: "needs-missing", Version: "1.0.0", ParsedVersion: v10, OpenedDay: 0, FixBy: 90},
		},
	}
	upsCyc := ComputeBaselinePlan(inCyc)
	if err := ValidatePlan(inCyc, upsCyc); err != nil {
		t.Fatalf("ValidatePlan failed on cycle + pre-existing broken req: %v", err)
	}
	if len(upsCyc) != 2 {
		t.Fatalf("expected ca+cb 2-upgrade cycle bundle (and needs-missing skipped), got %v", upsCyc)
	}
}
