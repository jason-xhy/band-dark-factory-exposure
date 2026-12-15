package main

import (
	"cmp"
	"container/heap"
	"fmt"
	"math"
	"math/bits"
	"slices"
	"sort"
	"strings"
)

const (
	s3EvalHorizon          = 36    // Freeze-aware multi-day evaluation horizon (days)
	s3DiscountGamma        = 0.985 // Rolling-horizon daily discount factor
	s3LikelihoodTau        = 45.0  // Per-mille daily exploitation hazard timescale
	s3MaxBitmaskWords      = 16
	s3MaxBitmaskAdvisories = s3MaxBitmaskWords * 64 // 1,024 advisories per (ecosystem, package)
)

type s3AdvMask [s3MaxBitmaskWords]uint64

func (m *s3AdvMask) xorBit(j int) {
	m[j>>6] ^= uint64(1) << (uint(j) & 63)
}

func (m *s3AdvMask) setBit(j int) {
	m[j>>6] |= uint64(1) << (uint(j) & 63)
}

func (m s3AdvMask) isZero(nWords int) bool {
	for i := 0; i < nWords; i++ {
		if m[i] != 0 {
			return false
		}
	}
	return true
}

func s3MaskAndNot(a, b s3AdvMask, nWords int) (s3AdvMask, bool) {
	var out s3AdvMask
	nonZero := false
	for i := 0; i < nWords; i++ {
		w := a[i] &^ b[i]
		out[i] = w
		if w != 0 {
			nonZero = true
		}
	}
	return out, nonZero
}

type s3SharedIdxKey struct {
	eco     string
	pkg     string
	origIdx int
}

type s3IdxInterval struct {
	lo int
	hi int
}

type s3NYRelease struct {
	origIdx int
	rel     ParsedRelease
}

type s3EligDepMeta struct {
	dep PlannerDeployment
	gap int
}

func s3ClampSplit(fixBy, day int64) int {
	if fixBy < day {
		return 0
	}
	diff := fixBy - day + 1
	if diff > int64(s3EvalHorizon+1) {
		return s3EvalHorizon + 1
	}
	return int(diff)
}

func s3HorizonSum(suf *[s3EvalHorizon + 1]float64, gap, split int, alphaCong float64) float64 {
	g := min(s3EvalHorizon, gap)
	baseLock := suf[0] - suf[g]
	var overLock float64
	if split <= 0 {
		overLock = 4.0 * baseLock
	} else if split < g {
		overLock = 4.0 * (suf[split] - suf[g])
	}
	if alphaCong <= 0.0 || g >= s3EvalHorizon {
		return baseLock + overLock
	}
	baseTail := suf[g]
	spTail := max(g, min(s3EvalHorizon, split))
	overTail := 4.0 * suf[spTail]
	return (baseLock + overLock) + alphaCong*(baseTail+overTail)
}

func s3CloneBits(src []uint64) []uint64 {
	dst := make([]uint64, len(src))
	copy(dst, src)
	return dst
}

func s3SetBit(b []uint64, idx int) {
	b[idx>>6] |= uint64(1) << (uint(idx) & 63)
}

func s3ClearBit(b []uint64, idx int) {
	b[idx>>6] &^= uint64(1) << (uint(idx) & 63)
}

func s3HasBit(b []uint64, idx int) bool {
	return (b[idx>>6] & (uint64(1) << (uint(idx) & 63))) != 0
}

func s3PopCount(b []uint64) int {
	n := 0
	for _, w := range b {
		n += bits.OnesCount64(w)
	}
	return n
}

func s3IsZero(b []uint64) bool {
	for _, w := range b {
		if w != 0 {
			return false
		}
	}
	return true
}

func s3HasIntersection(a, b []uint64) bool {
	for i := 0; i < len(a) && i < len(b); i++ {
		if (a[i] & b[i]) != 0 {
			return true
		}
	}
	return false
}

func s3FirstSetBit(b []uint64) int {
	for i, w := range b {
		if w != 0 {
			return (i << 6) + bits.TrailingZeros64(w)
		}
	}
	return -1
}

func s3MakeFullDom(nVals int) []uint64 {
	nWords := (nVals + 63) >> 6
	b := make([]uint64, nWords)
	for i := 0; i < nWords-1; i++ {
		b[i] = ^uint64(0)
	}
	rem := uint(nVals) & 63
	if rem == 0 && nVals > 0 {
		b[nWords-1] = ^uint64(0)
	} else if rem > 0 {
		b[nWords-1] = (uint64(1) << rem) - 1
	}
	return b
}

type s3GlobalReqEntry struct {
	dstPkg       string
	validRelBits []uint64
	rng          ParsedRange
}

type s3RelReqKey struct {
	eco    string
	pkg    string
	relIdx int
}

type s3GlobalReqIndex struct {
	reqEntries map[s3RelReqKey][]s3GlobalReqEntry
}

func buildS3GlobalReqIndex(
	releases map[EcoPkg][]ParsedRelease,
	activeEcos map[string]struct{},
) *s3GlobalReqIndex {
	idx := &s3GlobalReqIndex{
		reqEntries: make(map[s3RelReqKey][]s3GlobalReqEntry, 256),
	}
	for ep, rlist := range releases {
		if _, ok := activeEcos[ep.Ecosystem]; !ok {
			continue
		}
		for rIdx := range rlist {
			reqs := rlist[rIdx].ParsedRequires
			if len(reqs) == 0 {
				continue
			}
			entries := make([]s3GlobalReqEntry, 0, len(reqs))
			for _, req := range reqs {
				dstRels := releases[EcoPkg{Ecosystem: ep.Ecosystem, Package: req.Package}]
				nDst := len(dstRels)
				var bitsDst []uint64
				if nDst > 0 {
					bitsDst = make([]uint64, (nDst+63)>>6)
					lo := 0
					if req.ParsedRange.HasIntroduced {
						intr := req.ParsedRange.Introduced
						lo = sort.Search(nDst, func(i int) bool {
							return dstRels[i].ParsedVersion.Compare(intr) >= 0
						})
					}
					hi := nDst
					if req.ParsedRange.HasFixed {
						fix := req.ParsedRange.Fixed
						hi = sort.Search(nDst, func(i int) bool {
							return dstRels[i].ParsedVersion.Compare(fix) >= 0
						})
					}
					for k := lo; k < hi; k++ {
						s3SetBit(bitsDst, k)
					}
				}
				entries = append(entries, s3GlobalReqEntry{
					dstPkg:       req.Package,
					validRelBits: bitsDst,
					rng:          req.ParsedRange,
				})
			}
			idx.reqEntries[s3RelReqKey{eco: ep.Ecosystem, pkg: ep.Package, relIdx: rIdx}] = entries
		}
	}
	return idx
}

type s3ArcEdge struct {
	j       int
	supByVi [][]uint64
	sup64   []uint64 // Direct 1-word support table when canFast64 is true
}

type s3PkgMove struct {
	pkg     string
	origIdx int
	verStr  string
}

type s3DepEcoCSP struct {
	eco        string
	pkgs       []string
	pkgToVar   map[string]int
	m          int
	canFast64  bool
	valOrigIdx [][]int
	valVer     [][]Version
	valStr     [][]string
	fullDom    [][]uint64
	fullDom64  [32]uint64
	neighbors  [][]int
	edges      [][]s3ArcEdge
	compOf     [][]int
}

func (c *s3DepEcoCSP) domWords(i int) int {
	if c.canFast64 {
		return 1
	}
	return len(c.fullDom[i])
}

func s3FindReleaseExactCanon(rels []ParsedRelease, v Version) int {
	n := len(rels)
	idx := sort.Search(n, func(i int) bool {
		return rels[i].ParsedVersion.Compare(v) >= 0
	})
	if idx < n && rels[idx].ParsedVersion.Compare(v) == 0 {
		return idx
	}
	return -1
}

func newS3DepEcoCSP(
	dep *PlannerDeployment,
	eco string,
	releases map[EcoPkg][]ParsedRelease,
	gIdx *s3GlobalReqIndex,
) *s3DepEcoCSP {
	pkgs := make([]string, 0, len(dep.Packages))
	for ep := range dep.Packages {
		if ep.Ecosystem == eco {
			pkgs = append(pkgs, ep.Package)
		}
	}
	sort.Strings(pkgs)
	m := len(pkgs)
	pkgToVar := make(map[string]int, m)
	for i, p := range pkgs {
		pkgToVar[p] = i
	}

	type localReq struct {
		j            int
		validRelBits []uint64
		rng          ParsedRange
	}

	valOrigIdx := make([][]int, m)
	valVer := make([][]Version, m)
	valStr := make([][]string, m)
	valReqs := make([][][]localReq, m)
	runRelIndices := make([]int, m)
	canFast64 := (m <= 32)
	var adjMask [32]uint32
	var adjSets []map[int]struct{}
	if !canFast64 {
		adjSets = make([]map[int]struct{}, m)
		for i := 0; i < m; i++ {
			adjSets[i] = make(map[int]struct{})
		}
	}

	for i, p := range pkgs {
		ep := EcoPkg{Ecosystem: eco, Package: p}
		running := dep.Packages[ep]
		rels := releases[ep]
		runIdx := s3FindReleaseExactCanon(rels, running.ParsedVersion)
		runRelIndices[i] = runIdx

		origs := make([]int, 1, len(rels)+1)
		origs[0] = -1
		vers := make([]Version, 1, len(rels)+1)
		vers[0] = running.ParsedVersion
		strs := make([]string, 1, len(rels)+1)
		strs[0] = running.Version

		var stayReqs []localReq
		if runIdx != -1 {
			entries := gIdx.reqEntries[s3RelReqKey{eco: eco, pkg: p, relIdx: runIdx}]
			for _, ent := range entries {
				if j, ok := pkgToVar[ent.dstPkg]; ok {
					stayReqs = append(stayReqs, localReq{j: j, validRelBits: ent.validRelBits, rng: ent.rng})
					if adjSets != nil {
						adjSets[i][j] = struct{}{}
						adjSets[j][i] = struct{}{}
					} else {
						adjMask[i] |= uint32(1) << uint(j)
						adjMask[j] |= uint32(1) << uint(i)
					}
				}
			}
		}
		reqsList := make([][]localReq, 1, len(rels)+1)
		reqsList[0] = stayReqs

		sIdx := sort.Search(len(rels), func(idx int) bool {
			return rels[idx].ParsedVersion.Compare(running.ParsedVersion) > 0
		})
		for rIdx := sIdx; rIdx < len(rels); rIdx++ {
			rel := &rels[rIdx]
			if rel.Yanked {
				continue
			}
			okPresent := true
			var rmap []localReq
			if len(rel.ParsedRequires) > 0 {
				entries := gIdx.reqEntries[s3RelReqKey{eco: eco, pkg: p, relIdx: rIdx}]
				rmap = make([]localReq, 0, len(entries))
				for _, ent := range entries {
					j, ok := pkgToVar[ent.dstPkg]
					if !ok {
						okPresent = false
						break
					}
					rmap = append(rmap, localReq{j: j, validRelBits: ent.validRelBits, rng: ent.rng})
				}
			}
			if !okPresent {
				continue
			}
			origs = append(origs, rIdx)
			vers = append(vers, rel.ParsedVersion)
			strs = append(strs, rel.Version)
			reqsList = append(reqsList, rmap)
			for _, lr := range rmap {
				if adjSets != nil {
					adjSets[i][lr.j] = struct{}{}
					adjSets[lr.j][i] = struct{}{}
				} else {
					adjMask[i] |= uint32(1) << uint(lr.j)
					adjMask[lr.j] |= uint32(1) << uint(i)
				}
			}
		}

		if len(origs) > 64 {
			canFast64 = false
		}
		valOrigIdx[i] = origs
		valVer[i] = vers
		valStr[i] = strs
		valReqs[i] = reqsList
	}

	var fullDom64 [32]uint64
	var fullDom [][]uint64
	if canFast64 {
		for i := 0; i < m; i++ {
			nVals := len(valOrigIdx[i])
			if nVals == 64 {
				fullDom64[i] = ^uint64(0)
			} else if nVals > 0 {
				fullDom64[i] = (uint64(1) << uint(nVals)) - 1
			}
		}
	} else {
		fullDom = make([][]uint64, m)
		for i := 0; i < m; i++ {
			fullDom[i] = s3MakeFullDom(len(valOrigIdx[i]))
		}
	}

	neighbors := make([][]int, m)
	if adjSets != nil {
		for i := 0; i < m; i++ {
			if len(adjSets[i]) > 0 {
				nb := make([]int, 0, len(adjSets[i]))
				for j := range adjSets[i] {
					nb = append(nb, j)
				}
				sort.Ints(nb)
				neighbors[i] = nb
			}
		}
	} else {
		for i := 0; i < m; i++ {
			mask := adjMask[i]
			if mask != 0 {
				nb := make([]int, 0, bits.OnesCount32(mask))
				for tmp := mask; tmp != 0; tmp &= tmp - 1 {
					nb = append(nb, bits.TrailingZeros32(tmp))
				}
				neighbors[i] = nb
			}
		}
	}

	compOf := make([][]int, m)
	seenC := make([]bool, m)
	for start := 0; start < m; start++ {
		if seenC[start] {
			continue
		}
		comp := []int{start}
		seenC[start] = true
		for h := 0; h < len(comp); h++ {
			u := comp[h]
			for _, nb := range neighbors[u] {
				if !seenC[nb] {
					seenC[nb] = true
					comp = append(comp, nb)
				}
			}
		}
		sort.Ints(comp)
		for _, u := range comp {
			compOf[u] = comp
		}
	}

	edges := make([][]s3ArcEdge, m)
	if canFast64 {
		var edgeIdxArr [32][32]int
		for i := 0; i < m; i++ {
			if len(neighbors[i]) == 0 {
				continue
			}
			ni := len(valOrigIdx[i])
			eList := make([]s3ArcEdge, len(neighbors[i]))
			for eIdx, j := range neighbors[i] {
				s64 := make([]uint64, ni)
				dj := fullDom64[j]
				for vi := 0; vi < ni; vi++ {
					s64[vi] = dj
				}
				eList[eIdx] = s3ArcEdge{j: j, sup64: s64}
				edgeIdxArr[i][j] = eIdx
			}
			edges[i] = eList
		}

		gmaskToLocal64 := func(j int, gbits []uint64, rng ParsedRange) uint64 {
			origsJ := valOrigIdx[j]
			var out uint64
			rRunJ := runRelIndices[j]
			if rRunJ != -1 {
				if len(gbits) > 0 && s3HasBit(gbits, rRunJ) {
					out |= 1
				}
			} else if rng.Contains(valVer[j][0]) {
				out |= 1
			}
			if len(gbits) > 0 {
				for vj := 1; vj < len(origsJ); vj++ {
					if s3HasBit(gbits, origsJ[vj]) {
						out |= uint64(1) << uint(vj)
					}
				}
			}
			return out
		}

		for i := 0; i < m; i++ {
			if len(neighbors[i]) == 0 {
				continue
			}
			ni := len(valOrigIdx[i])
			for vi := 0; vi < ni; vi++ {
				for _, lr := range valReqs[i][vi] {
					j := lr.j
					validJ := gmaskToLocal64(j, lr.validRelBits, lr.rng)
					supIJ := edges[i][edgeIdxArr[i][j]].sup64
					revSupJI := edges[j][edgeIdxArr[j][i]].sup64
					nj := len(valOrigIdx[j])
					if vi == 0 {
						supIJ[0] &= (validJ | 1)
						notValidJ := ^validJ
						for vj := 1; vj < nj; vj++ {
							if (notValidJ & (uint64(1) << uint(vj))) != 0 {
								revSupJI[vj] &^= 1
							}
						}
					} else {
						supIJ[vi] &= validJ
						notValidJ := ^validJ
						bitVi := uint64(1) << uint(vi)
						for vj := 0; vj < nj; vj++ {
							if (notValidJ & (uint64(1) << uint(vj))) != 0 {
								revSupJI[vj] &^= bitVi
							}
						}
					}
				}
			}
		}
	} else {
		edgeIdxMap := make([]map[int]int, m)
		for i := 0; i < m; i++ {
			if len(neighbors[i]) == 0 {
				continue
			}
			ni := len(valOrigIdx[i])
			eList := make([]s3ArcEdge, len(neighbors[i]))
			eMap := make(map[int]int, len(neighbors[i]))
			for eIdx, j := range neighbors[i] {
				sup := make([][]uint64, ni)
				for vi := 0; vi < ni; vi++ {
					sup[vi] = s3CloneBits(fullDom[j])
				}
				eList[eIdx] = s3ArcEdge{j: j, supByVi: sup}
				eMap[j] = eIdx
			}
			edges[i] = eList
			edgeIdxMap[i] = eMap
		}

		gmaskToLocal := func(j int, gbits []uint64, rng ParsedRange) []uint64 {
			origsJ := valOrigIdx[j]
			out := make([]uint64, (len(origsJ)+63)>>6)
			rRunJ := runRelIndices[j]
			if rRunJ != -1 {
				if len(gbits) > 0 && s3HasBit(gbits, rRunJ) {
					s3SetBit(out, 0)
				}
			} else if rng.Contains(valVer[j][0]) {
				s3SetBit(out, 0)
			}
			if len(gbits) > 0 {
				for vj := 1; vj < len(origsJ); vj++ {
					if s3HasBit(gbits, origsJ[vj]) {
						s3SetBit(out, vj)
					}
				}
			}
			return out
		}

		for i := 0; i < m; i++ {
			if len(neighbors[i]) == 0 {
				continue
			}
			ni := len(valOrigIdx[i])
			for vi := 0; vi < ni; vi++ {
				for _, lr := range valReqs[i][vi] {
					j := lr.j
					validJ := gmaskToLocal(j, lr.validRelBits, lr.rng)
					supIJ := edges[i][edgeIdxMap[i][j]].supByVi[vi]
					revSupJI := edges[j][edgeIdxMap[j][i]].supByVi
					if vi == 0 {
						for w := range supIJ {
							mask := validJ[w]
							if w == 0 {
								mask |= 1
							}
							supIJ[w] &= mask
						}
						for vj := 1; vj < len(valOrigIdx[j]); vj++ {
							if !s3HasBit(validJ, vj) {
								s3ClearBit(revSupJI[vj], 0)
							}
						}
					} else {
						for w := range supIJ {
							supIJ[w] &= validJ[w]
						}
						for vj := 0; vj < len(valOrigIdx[j]); vj++ {
							if !s3HasBit(validJ, vj) {
								s3ClearBit(revSupJI[vj], vi)
							}
						}
					}
				}
			}
		}
	}

	return &s3DepEcoCSP{
		eco:        eco,
		pkgs:       pkgs,
		pkgToVar:   pkgToVar,
		m:          m,
		canFast64:  canFast64,
		valOrigIdx: valOrigIdx,
		valVer:     valVer,
		valStr:     valStr,
		fullDom:    fullDom,
		fullDom64:  fullDom64,
		neighbors:  neighbors,
		edges:      edges,
		compOf:     compOf,
	}
}

func (c *s3DepEcoCSP) checkAssignmentRule3(upgradedOrigByPkg map[string]int) bool {
	if len(upgradedOrigByPkg) == 0 {
		return true
	}
	var chosenBuf [32]int
	var chosen []int
	if c.m <= 32 {
		chosen = chosenBuf[:c.m]
	} else {
		chosen = make([]int, c.m)
	}
	for p, origIdx := range upgradedOrigByPkg {
		i, ok := c.pkgToVar[p]
		if !ok {
			return false
		}
		found := -1
		for vi := 1; vi < len(c.valOrigIdx[i]); vi++ {
			if c.valOrigIdx[i][vi] == origIdx {
				found = vi
				break
			}
		}
		if found == -1 {
			return false
		}
		chosen[i] = found
	}
	if c.canFast64 {
		for i := 0; i < c.m; i++ {
			vi := chosen[i]
			for _, ed := range c.edges[i] {
				if ed.j <= i {
					continue
				}
				vj := chosen[ed.j]
				if vi == 0 && vj == 0 {
					continue
				}
				if (ed.sup64[vi] & (uint64(1) << uint(vj))) == 0 {
					return false
				}
			}
		}
		return true
	}
	for i := 0; i < c.m; i++ {
		vi := chosen[i]
		for _, ed := range c.edges[i] {
			if ed.j <= i {
				continue
			}
			vj := chosen[ed.j]
			if vi == 0 && vj == 0 {
				continue
			}
			if !s3HasBit(ed.supByVi[vi], vj) {
				return false
			}
		}
	}
	return true
}

func (c *s3DepEcoCSP) ac3Propagate64(doms *[32]uint64, queueMask uint32) bool {
	for queueMask != 0 {
		i := bits.TrailingZeros32(queueMask)
		queueMask &^= uint32(1) << uint(i)
		di := doms[i]
		if di == 0 {
			return false
		}
		for _, ed := range c.edges[i] {
			var allowedJ uint64
			for tmp := di; tmp != 0; tmp &= tmp - 1 {
				allowedJ |= ed.sup64[bits.TrailingZeros64(tmp)]
			}
			j := ed.j
			oldDj := doms[j]
			newDj := oldDj & allowedJ
			if newDj != oldDj {
				if newDj == 0 {
					return false
				}
				doms[j] = newDj
				queueMask |= uint32(1) << uint(j)
			}
		}
	}
	return true
}

func (c *s3DepEcoCSP) ac3Propagate(doms [][]uint64, queue []int) bool {
	inQ := make([]bool, c.m)
	for _, v := range queue {
		inQ[v] = true
	}
	for head := 0; head < len(queue); head++ {
		i := queue[head]
		inQ[i] = false
		di := doms[i]
		if s3IsZero(di) {
			return false
		}
		for _, ed := range c.edges[i] {
			j := ed.j
			dj := doms[j]
			allowedJ := make([]uint64, len(dj))
			for wIdx, word := range di {
				tmp := word
				for tmp != 0 {
					tz := bits.TrailingZeros64(tmp)
					vi := (wIdx << 6) + tz
					sup := ed.supByVi[vi]
					for k := range allowedJ {
						allowedJ[k] |= sup[k]
					}
					tmp &= tmp - 1
				}
			}
			changed := false
			nonZero := false
			for k := range dj {
				nw := dj[k] & allowedJ[k]
				if nw != dj[k] {
					dj[k] = nw
					changed = true
				}
				if nw != 0 {
					nonZero = true
				}
			}
			if !nonZero {
				return false
			}
			if changed && !inQ[j] {
				queue = append(queue, j)
				inQ[j] = true
			}
		}
	}
	return true
}

type s3SolveMode int

const (
	s3ModeBestGain s3SolveMode = iota
	s3ModeFewestUpgrades
)

func (c *s3DepEcoCSP) solveCoUpgrade(
	lockedOrigByPkg map[string]int,
	rootVar int,
	allowedRootBits []uint64,
	activeSharedSlots map[s3SharedIdxKey]struct{},
	remSlots int,
	mode s3SolveMode,
	valGains [][]float64,
	maxNodes int,
) []s3PkgMove {
	if c.canFast64 {
		var rootMask64 uint64
		if len(allowedRootBits) > 0 {
			rootMask64 = allowedRootBits[0]
		}
		return c.solveCoUpgrade64(lockedOrigByPkg, rootVar, rootMask64, activeSharedSlots, remSlots, mode, valGains, maxNodes)
	}
	return c.solveCoUpgradeMulti(lockedOrigByPkg, rootVar, allowedRootBits, activeSharedSlots, remSlots, mode, valGains, maxNodes)
}

// solveCoUpgrade64 is a zero-heap-allocation stack-resident solver for m <= 32, nVals <= 64.
func (c *s3DepEcoCSP) solveCoUpgrade64(
	lockedOrigByPkg map[string]int,
	rootVar int,
	allowedRootMask uint64,
	activeSharedSlots map[s3SharedIdxKey]struct{},
	remSlots int,
	mode s3SolveMode,
	valGains [][]float64,
	maxNodes int,
) []s3PkgMove {
	comp := c.compOf[rootVar]
	doms := c.fullDom64
	var lockedMask uint32
	var initQ uint32

	for _, i := range comp {
		p := c.pkgs[i]
		origIdx, isLocked := lockedOrigByPkg[p]
		if !isLocked {
			continue
		}
		lockedMask |= uint32(1) << uint(i)
		found := -1
		for vi := 1; vi < len(c.valOrigIdx[i]); vi++ {
			if c.valOrigIdx[i][vi] == origIdx {
				found = vi
				break
			}
		}
		if found == -1 {
			return nil
		}
		doms[i] = uint64(1) << uint(found)
		initQ |= uint32(1) << uint(i)
	}
	if (lockedMask & (uint32(1) << uint(rootVar))) != 0 {
		return nil
	}

	doms[rootVar] &= (allowedRootMask &^ 1)
	if doms[rootVar] == 0 {
		return nil
	}
	initQ |= uint32(1) << uint(rootVar)

	if !c.ac3Propagate64(&doms, initQ) {
		return nil
	}

	var freeMasks [32]uint64
	if c.eco != EcoPlain && len(activeSharedSlots) > 0 {
		for _, i := range comp {
			p := c.pkgs[i]
			var fm uint64
			for vi := 1; vi < len(c.valOrigIdx[i]); vi++ {
				if _, ok := activeSharedSlots[s3SharedIdxKey{eco: c.eco, pkg: p, origIdx: c.valOrigIdx[i][vi]}]; ok {
					fm |= uint64(1) << uint(vi)
				}
			}
			freeMasks[i] = fm
		}
	}

	var bestSol []s3PkgMove
	bestA, bestB, bestC := -math.MaxFloat64, -math.MaxFloat64, -math.MaxInt
	nodesVisited := 0

	var dfs func(curDoms [32]uint64) bool
	dfs = func(curDoms [32]uint64) bool {
		nodesVisited++
		if nodesVisited > maxNodes {
			return true
		}

		minSlotsLB := 0
		forcedUpgradesLB := 0
		ubGain := 0.0
		branchVar := -1
		branchCnt := math.MaxInt

		for _, i := range comp {
			if (lockedMask & (uint32(1) << uint(i))) != 0 {
				continue
			}
			di := curDoms[i]
			if (di & 1) == 0 {
				forcedUpgradesLB++
				if (di & freeMasks[i]) == 0 {
					minSlotsLB++
				}
				cnt := bits.OnesCount64(di)
				if cnt > 1 && cnt < branchCnt {
					branchCnt = cnt
					branchVar = i
				}
				if valGains != nil {
					vgI := valGains[i]
					bestViG := -math.MaxFloat64
					for tmp := di; tmp != 0; tmp &= tmp - 1 {
						g := vgI[bits.TrailingZeros64(tmp)]
						if g > bestViG {
							bestViG = g
						}
					}
					ubGain += bestViG
				}
			} else if valGains != nil {
				remDi := di &^ 1
				if remDi != 0 {
					vgI := valGains[i]
					bestOptG := 0.0
					for tmp := remDi; tmp != 0; tmp &= tmp - 1 {
						g := vgI[bits.TrailingZeros64(tmp)]
						if g > bestOptG {
							bestOptG = g
						}
					}
					ubGain += bestOptG
				}
			}
		}

		if minSlotsLB > remSlots {
			return false
		}
		if bestSol != nil {
			if mode == s3ModeFewestUpgrades && -float64(forcedUpgradesLB) <= bestA {
				return false
			}
			if mode == s3ModeBestGain && valGains != nil {
				var ubEff float64
				if ubGain >= 0.0 {
					ubEff = ubGain / max(0.5, float64(minSlotsLB))
				} else {
					ubEff = ubGain / float64(max(1, remSlots))
				}
				if ubEff < bestA-1e-9 || (math.Abs(ubEff-bestA) <= 1e-9 && ubGain <= bestB+1e-9) {
					return false
				}
			}
		}

		if branchVar == -1 {
			sol := make([]s3PkgMove, 0, forcedUpgradesLB)
			totGain := 0.0
			usedIncSlots := 0
			firstOrig := 0
			for _, i := range comp {
				if (lockedMask & (uint32(1) << uint(i))) != 0 {
					continue
				}
				di := curDoms[i]
				if (di & 1) == 0 {
					vi := bits.TrailingZeros64(di)
					origIdx := c.valOrigIdx[i][vi]
					sol = append(sol, s3PkgMove{
						pkg:     c.pkgs[i],
						origIdx: origIdx,
						verStr:  c.valStr[i][vi],
					})
					if (freeMasks[i] & (uint64(1) << uint(vi))) == 0 {
						usedIncSlots++
					}
					if valGains != nil {
						totGain += valGains[i][vi]
					}
					if i == rootVar {
						firstOrig = origIdx
					}
				}
			}
			if usedIncSlots > remSlots {
				return false
			}
			if mode == s3ModeFewestUpgrades {
				a, b, cc := -float64(len(sol)), -float64(firstOrig), -usedIncSlots
				if bestSol == nil || a > bestA || (a == bestA && (b > bestB || (b == bestB && cc > bestC))) {
					bestA, bestB, bestC = a, b, cc
					bestSol = sol
				}
				return false
			}
			eff := totGain / max(0.5, float64(usedIncSlots))
			a, b, cc := eff, totGain, -firstOrig
			if bestSol == nil || a > bestA || (a == bestA && (b > bestB || (b == bestB && cc > bestC))) {
				bestA, bestB, bestC = a, b, cc
				bestSol = sol
			}
			return false
		}

		var candsBuf [64]int
		cands := candsBuf[:0]
		for tmp := curDoms[branchVar]; tmp != 0; tmp &= tmp - 1 {
			cands = append(cands, bits.TrailingZeros64(tmp))
		}
		if mode == s3ModeBestGain && valGains != nil {
			fm := freeMasks[branchVar]
			vg := valGains[branchVar]
			slices.SortFunc(cands, func(u, v int) int {
				fu, fv := 1, 1
				if (fm & (uint64(1) << uint(u))) != 0 {
					fu = 0
				}
				if (fm & (uint64(1) << uint(v))) != 0 {
					fv = 0
				}
				if fu != fv {
					return cmp.Compare(fu, fv)
				}
				if vg[u] != vg[v] {
					return cmp.Compare(vg[v], vg[u])
				}
				return cmp.Compare(u, v)
			})
		}

		for _, vi := range cands {
			nextDoms := curDoms
			nextDoms[branchVar] = uint64(1) << uint(vi)
			if c.ac3Propagate64(&nextDoms, uint32(1)<<uint(branchVar)) {
				if dfs(nextDoms) {
					return true
				}
			}
		}
		return false
	}

	dfs(doms)
	return bestSol
}

func (c *s3DepEcoCSP) solveCoUpgradeMulti(
	lockedOrigByPkg map[string]int,
	rootVar int,
	allowedRootBits []uint64,
	activeSharedSlots map[s3SharedIdxKey]struct{},
	remSlots int,
	mode s3SolveMode,
	valGains [][]float64,
	maxNodes int,
) []s3PkgMove {
	comp := c.compOf[rootVar]
	doms := make([][]uint64, c.m)
	for _, i := range comp {
		doms[i] = s3CloneBits(c.fullDom[i])
	}
	lockedVars := make([]bool, c.m)
	initQ := make([]int, 0, len(comp))

	for _, i := range comp {
		p := c.pkgs[i]
		origIdx, isLocked := lockedOrigByPkg[p]
		if !isLocked {
			continue
		}
		lockedVars[i] = true
		found := -1
		for vi := 1; vi < len(c.valOrigIdx[i]); vi++ {
			if c.valOrigIdx[i][vi] == origIdx {
				found = vi
				break
			}
		}
		if found == -1 {
			return nil
		}
		doms[i] = make([]uint64, len(c.fullDom[i]))
		s3SetBit(doms[i], found)
		initQ = append(initQ, i)
	}
	if lockedVars[rootVar] {
		return nil
	}

	for w := range doms[rootVar] {
		var mask uint64
		if w < len(allowedRootBits) {
			mask = allowedRootBits[w]
		}
		if w == 0 {
			mask &^= 1
		}
		doms[rootVar][w] &= mask
	}
	if s3IsZero(doms[rootVar]) {
		return nil
	}
	initQ = append(initQ, rootVar)

	if !c.ac3Propagate(doms, initQ) {
		return nil
	}

	freeBits := make([][]uint64, c.m)
	isPlain := (c.eco == EcoPlain)
	for _, i := range comp {
		p := c.pkgs[i]
		fb := make([]uint64, len(c.fullDom[i]))
		if !isPlain && len(activeSharedSlots) > 0 {
			for vi := 1; vi < len(c.valOrigIdx[i]); vi++ {
				if _, ok := activeSharedSlots[s3SharedIdxKey{eco: c.eco, pkg: p, origIdx: c.valOrigIdx[i][vi]}]; ok {
					s3SetBit(fb, vi)
				}
			}
		}
		freeBits[i] = fb
	}

	var bestSol []s3PkgMove
	bestA, bestB, bestC := -math.MaxFloat64, -math.MaxFloat64, -math.MaxInt
	nodesVisited := 0

	var dfs func(curDoms [][]uint64) bool
	dfs = func(curDoms [][]uint64) bool {
		nodesVisited++
		if nodesVisited > maxNodes {
			return true
		}

		minSlotsLB := 0
		forcedUpgradesLB := 0
		ubGain := 0.0
		branchVar := -1
		branchCnt := math.MaxInt

		for _, i := range comp {
			if lockedVars[i] {
				continue
			}
			di := curDoms[i]
			if (di[0] & 1) == 0 {
				forcedUpgradesLB++
				if !s3HasIntersection(di, freeBits[i]) {
					minSlotsLB++
				}
				cnt := s3PopCount(di)
				if cnt > 1 && cnt < branchCnt {
					branchCnt = cnt
					branchVar = i
				}
				if valGains != nil {
					vgI := valGains[i]
					bestViG := -math.MaxFloat64
					for wIdx, word := range di {
						for tmp := word; tmp != 0; tmp &= tmp - 1 {
							g := vgI[(wIdx<<6)+bits.TrailingZeros64(tmp)]
							if g > bestViG {
								bestViG = g
							}
						}
					}
					ubGain += bestViG
				}
			} else if valGains != nil {
				vgI := valGains[i]
				bestOptG := 0.0
				for wIdx, word := range di {
					tmp := word
					if wIdx == 0 {
						tmp &^= 1
					}
					for ; tmp != 0; tmp &= tmp - 1 {
						g := vgI[(wIdx<<6)+bits.TrailingZeros64(tmp)]
						if g > bestOptG {
							bestOptG = g
						}
					}
				}
				ubGain += bestOptG
			}
		}

		if minSlotsLB > remSlots {
			return false
		}
		if bestSol != nil {
			if mode == s3ModeFewestUpgrades && -float64(forcedUpgradesLB) <= bestA {
				return false
			}
			if mode == s3ModeBestGain && valGains != nil {
				var ubEff float64
				if ubGain >= 0.0 {
					ubEff = ubGain / max(0.5, float64(minSlotsLB))
				} else {
					ubEff = ubGain / float64(max(1, remSlots))
				}
				if ubEff < bestA-1e-9 || (math.Abs(ubEff-bestA) <= 1e-9 && ubGain <= bestB+1e-9) {
					return false
				}
			}
		}

		if branchVar == -1 {
			sol := make([]s3PkgMove, 0, forcedUpgradesLB)
			totGain := 0.0
			usedIncSlots := 0
			firstOrig := 0
			for _, i := range comp {
				if lockedVars[i] {
					continue
				}
				di := curDoms[i]
				if (di[0] & 1) == 0 {
					vi := s3FirstSetBit(di)
					origIdx := c.valOrigIdx[i][vi]
					sol = append(sol, s3PkgMove{
						pkg:     c.pkgs[i],
						origIdx: origIdx,
						verStr:  c.valStr[i][vi],
					})
					if !s3HasBit(freeBits[i], vi) {
						usedIncSlots++
					}
					if valGains != nil {
						totGain += valGains[i][vi]
					}
					if i == rootVar {
						firstOrig = origIdx
					}
				}
			}
			if usedIncSlots > remSlots {
				return false
			}
			if mode == s3ModeFewestUpgrades {
				a, b, cc := -float64(len(sol)), -float64(firstOrig), -usedIncSlots
				if bestSol == nil || a > bestA || (a == bestA && (b > bestB || (b == bestB && cc > bestC))) {
					bestA, bestB, bestC = a, b, cc
					bestSol = sol
				}
				return false
			}
			eff := totGain / max(0.5, float64(usedIncSlots))
			a, b, cc := eff, totGain, -firstOrig
			if bestSol == nil || a > bestA || (a == bestA && (b > bestB || (b == bestB && cc > bestC))) {
				bestA, bestB, bestC = a, b, cc
				bestSol = sol
			}
			return false
		}

		di := curDoms[branchVar]
		cands := make([]int, 0, branchCnt)
		for wIdx, word := range di {
			for tmp := word; tmp != 0; tmp &= tmp - 1 {
				cands = append(cands, (wIdx<<6)+bits.TrailingZeros64(tmp))
			}
		}
		if mode == s3ModeBestGain && valGains != nil {
			fb := freeBits[branchVar]
			vg := valGains[branchVar]
			slices.SortFunc(cands, func(u, v int) int {
				fu, fv := 1, 1
				if s3HasBit(fb, u) {
					fu = 0
				}
				if s3HasBit(fb, v) {
					fv = 0
				}
				if fu != fv {
					return cmp.Compare(fu, fv)
				}
				if vg[u] != vg[v] {
					return cmp.Compare(vg[v], vg[u])
				}
				return cmp.Compare(u, v)
			})
		}

		for _, vi := range cands {
			nextDoms := make([][]uint64, c.m)
			for _, k := range comp {
				if k == branchVar {
					nextDoms[k] = make([]uint64, len(curDoms[k]))
					s3SetBit(nextDoms[k], vi)
				} else {
					nextDoms[k] = s3CloneBits(curDoms[k])
				}
			}
			if c.ac3Propagate(nextDoms, []int{branchVar}) {
				if dfs(nextDoms) {
					return true
				}
			}
		}
		return false
	}

	dfs(doms)
	return bestSol
}

func formatS3MoveSig(eco string, moves []s3PkgMove) string {
	var sb strings.Builder
	sb.WriteString(eco)
	for _, m := range moves {
		sb.WriteByte('|')
		sb.WriteString(m.pkg)
		sb.WriteByte('@')
		sb.WriteString(fmt.Sprintf("%d", m.origIdx))
	}
	return sb.String()
}

func formatS3DepStateSig(csp *s3DepEcoCSP, dep *PlannerDeployment, locked map[string]int, pkgName string, closingBits []uint64, remSlots int) string {
	var sb strings.Builder
	sb.WriteString(csp.eco)
	sb.WriteByte('#')
	rVar := csp.pkgToVar[pkgName]
	for _, ci := range csp.compOf[rVar] {
		p := csp.pkgs[ci]
		sb.WriteString(p)
		sb.WriteByte('=')
		sb.WriteString(dep.Packages[EcoPkg{Ecosystem: csp.eco, Package: p}].Version)
		if locked != nil {
			if lv, ok := locked[p]; ok {
				sb.WriteByte('>')
				sb.WriteString(fmt.Sprintf("%d", lv))
			}
		}
		sb.WriteByte(';')
	}
	sb.WriteString(pkgName)
	sb.WriteByte(':')
	for _, w := range closingBits {
		sb.WriteString(fmt.Sprintf("%x,", w))
	}
	sb.WriteString(fmt.Sprintf("r=%d", remSlots))
	return sb.String()
}

type s3DepTransaction struct {
	did   string
	eco   string
	moves []s3PkgMove
	sig   string
	gain  float64
}

type s3HyperBundle struct {
	eco   string
	sig   string
	moves []s3PkgMove
	txs   []s3DepTransaction
}

type s3CELFItem struct {
	eff     float64
	totGain float64
	tieType int // 0 = shared hyper-bundle, 1 = plain transaction
	eco     string
	tieKey  string
	idx     int
	stamp   int
}

type s3CELFHeap []s3CELFItem

func (h s3CELFHeap) Len() int { return len(h) }
func (h s3CELFHeap) Less(i, j int) bool {
	a, b := h[i], h[j]
	if a.eff != b.eff {
		return a.eff > b.eff
	}
	if a.totGain != b.totGain {
		return a.totGain > b.totGain
	}
	if a.tieType != b.tieType {
		return a.tieType < b.tieType
	}
	if a.eco != b.eco {
		return a.eco < b.eco
	}
	if a.tieKey != b.tieKey {
		return a.tieKey < b.tieKey
	}
	return a.stamp > b.stamp
}
func (h s3CELFHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *s3CELFHeap) Push(x any)    { *h = append(*h, x.(s3CELFItem)) }
func (h *s3CELFHeap) Pop() any {
	old := *h
	n := len(old)
	it := old[n-1]
	*h = old[:n-1]
	return it
}

// computeOptimizedStage3Plan implements the Stage 3 Freeze-Aware Coupled Hyper-Bundle CELF Policy.
func computeOptimizedStage3Plan(in PlanInput) []Upgrade {
	if in.Slots <= 0 || len(in.OpenExposures) == 0 {
		return []Upgrade{}
	}

	// 1. Precompute eligible deployments and their freeze-aware lockout horizons.
	eligDeps := make(map[string]*s3EligDepMeta, len(in.Deployments))
	for id, dep := range in.Deployments {
		if dep.IsEligible(in.Day) {
			dCopy := dep
			eligDeps[id] = &s3EligDepMeta{
				dep: dCopy,
				gap: dCopy.freezeAwareGap(in.Day, s3EvalHorizon),
			}
		}
	}
	if len(eligDeps) == 0 {
		return []Upgrade{}
	}

	seenPlainPairs := make(map[depEcoPkg]struct{}, min(len(in.OpenExposures), 2048))
	fleetSharedPkgs := make(map[EcoPkg]struct{}, 64)
	eligDepEcosMap := make(map[depEco]struct{}, 128)
	openByDepPkg := make(map[depEcoPkg][]PlannerExposure, 256)
	activeEcos := make(map[string]struct{}, 4)
	activePkgsMap := make(map[EcoPkg]struct{}, 100)

	for _, exp := range in.OpenExposures {
		ep := EcoPkg{Ecosystem: exp.Ecosystem, Package: exp.Package}
		dk := depEcoPkg{dep: exp.DeploymentID, eco: exp.Ecosystem, pkg: exp.Package}
		if exp.Ecosystem == EcoPlain {
			seenPlainPairs[dk] = struct{}{}
		} else {
			fleetSharedPkgs[ep] = struct{}{}
		}
		if meta, ok := eligDeps[exp.DeploymentID]; ok {
			if _, runs := meta.dep.Packages[ep]; runs {
				openByDepPkg[dk] = append(openByDepPkg[dk], exp)
				eligDepEcosMap[depEco{dep: exp.DeploymentID, eco: exp.Ecosystem}] = struct{}{}
				activeEcos[exp.Ecosystem] = struct{}{}
			}
		}
	}
	if len(eligDepEcosMap) == 0 {
		return []Upgrade{}
	}

	eligDepEcos := make([]depEco, 0, len(eligDepEcosMap))
	for dek := range eligDepEcosMap {
		eligDepEcos = append(eligDepEcos, dek)
		dep := &eligDeps[dek.dep].dep
		for ep := range dep.Packages {
			if ep.Ecosystem == dek.eco {
				activePkgsMap[ep] = struct{}{}
			}
		}
	}
	slices.SortFunc(eligDepEcos, func(a, b depEco) int {
		if c := cmp.Compare(a.dep, b.dep); c != 0 {
			return c
		}
		return cmp.Compare(a.eco, b.eco)
	})

	estFleetSlots := float64(len(seenPlainPairs)) + 1.8*float64(len(fleetSharedPkgs))
	rho := estFleetSlots / (7.0 * float64(max(1, in.Slots)))
	alphaCong := 0.0
	if rho > 1.0 {
		alphaCong = min(0.80, max(0.0, 1.0-1.0/rho))
	}

	var gammas [s3EvalHorizon]float64
	gammas[0] = 1.0
	for k := 1; k < s3EvalHorizon; k++ {
		gammas[k] = gammas[k-1] * s3DiscountGamma
	}

	// 2. Per-package advisory bitmasks, trajectory suffix sums, and non-plain fleet anchors.
	type pkgEvalInfo struct {
		nWords          int
		nAdvs           int
		origToMask      map[int]s3AdvMask
		advIdxByID      map[string]int
		advSuf          [][s3EvalHorizon + 1]float64
		advSLA          []int
		fleetAnchorOrig map[int]struct{}
	}
	pkgInfos := make(map[EcoPkg]*pkgEvalInfo, len(activePkgsMap))
	var ivBuf [12]s3IdxInterval

	for ep := range activePkgsMap {
		allRels := in.Releases[ep]
		if len(allRels) == 0 {
			continue
		}
		nyRels := make([]s3NYRelease, 0, len(allRels))
		for origIdx, r := range allRels {
			if !r.Yanked {
				nyRels = append(nyRels, s3NYRelease{origIdx: origIdx, rel: r})
			}
		}
		nNY := len(nyRels)
		if nNY == 0 {
			continue
		}
		rawAdvs := in.AdvisoriesByP[ep]
		nAdvs := len(rawAdvs)
		if nAdvs > s3MaxBitmaskAdvisories {
			return ComputeBaselinePlan(in)
		}

		advs := make([]PlannerAdvisory, nAdvs)
		copy(advs, rawAdvs)
		slices.SortFunc(advs, func(a, b PlannerAdvisory) int {
			return cmp.Compare(a.AdvisoryID, b.AdvisoryID)
		})

		nWords := (nAdvs + 63) >> 6
		diffXor := make([]s3AdvMask, nNY+1)
		advIdxByID := make(map[string]int, nAdvs)
		advSuf := make([][s3EvalHorizon + 1]float64, nAdvs)
		advSLA := make([]int, nAdvs)

		for j := 0; j < nAdvs; j++ {
			adv := &advs[j]
			advIdxByID[adv.AdvisoryID] = j
			advSLA[j] = int(FixByOffset(adv.Severity))

			ivSlice := ivBuf[:0]
			for _, rng := range adv.ParsedRanges {
				lo := 0
				if rng.HasIntroduced {
					intr := rng.Introduced
					lo = sort.Search(nNY, func(i int) bool {
						return nyRels[i].rel.ParsedVersion.Compare(intr) >= 0
					})
				}
				hi := nNY
				if rng.HasFixed {
					fix := rng.Fixed
					hi = sort.Search(nNY, func(i int) bool {
						return nyRels[i].rel.ParsedVersion.Compare(fix) >= 0
					})
				}
				if lo < hi {
					ivSlice = append(ivSlice, s3IdxInterval{lo: lo, hi: hi})
				}
			}
			if len(ivSlice) > 0 {
				if len(ivSlice) > 1 {
					slices.SortFunc(ivSlice, func(a, b s3IdxInterval) int {
						if a.lo != b.lo {
							return cmp.Compare(a.lo, b.lo)
						}
						return cmp.Compare(a.hi, b.hi)
					})
					mLen := 1
					for k := 1; k < len(ivSlice); k++ {
						cur := ivSlice[k]
						prev := &ivSlice[mLen-1]
						if cur.lo <= prev.hi {
							if cur.hi > prev.hi {
								prev.hi = cur.hi
							}
						} else {
							ivSlice[mLen] = cur
							mLen++
						}
					}
					ivSlice = ivSlice[:mLen]
				}
				for _, iv := range ivSlice {
					diffXor[iv.lo].xorBit(j)
					diffXor[iv.hi].xorBit(j)
				}
			}

			var suf [s3EvalHorizon + 1]float64
			if adv.Severity > 0 {
				sev := float64(adv.Severity)
				if adv.ExploitedDay != nil && *adv.ExploitedDay <= in.Day {
					for k := s3EvalHorizon - 1; k >= 0; k-- {
						suf[k] = suf[k+1] + sev*10.0*gammas[k]
					}
				} else {
					h := (float64(adv.Likelihood) / 1000.0) / s3LikelihoodTau
					var traj [s3EvalHorizon]float64
					pNot := 1.0
					for k := 0; k < s3EvalHorizon; k++ {
						if k > 0 {
							pNot *= (1.0 - h)
						}
						traj[k] = sev * (1.0 + 9.0*(1.0-pNot)) * gammas[k]
					}
					for k := s3EvalHorizon - 1; k >= 0; k-- {
						suf[k] = suf[k+1] + traj[k]
					}
				}
			}
			advSuf[j] = suf
		}

		origToMask := make(map[int]s3AdvMask, nNY)
		var cur s3AdvMask
		for rIdx := 0; rIdx < nNY; rIdx++ {
			for w := 0; w < nWords; w++ {
				cur[w] ^= diffXor[rIdx][w]
			}
			origToMask[nyRels[rIdx].origIdx] = cur
		}

		var anchors map[int]struct{}
		if ep.Ecosystem != EcoPlain && nAdvs > 0 {
			hasMax := false
			var maxRun Version
			for _, dek := range eligDepEcos {
				if dek.eco != ep.Ecosystem {
					continue
				}
				if len(openByDepPkg[depEcoPkg{dep: dek.dep, eco: ep.Ecosystem, pkg: ep.Package}]) > 0 {
					rv := eligDeps[dek.dep].dep.Packages[ep].ParsedVersion
					if !hasMax || rv.Compare(maxRun) > 0 {
						maxRun = rv
						hasMax = true
					}
				}
			}
			if hasMax {
				sI := sort.Search(nNY, func(i int) bool {
					return nyRels[i].rel.ParsedVersion.Compare(maxRun) > 0
				})
				anchors = make(map[int]struct{}, 4)
				seenAM := make(map[s3AdvMask]struct{}, 4)
				for rIdx := sI; rIdx < nNY; rIdx++ {
					origIdx := nyRels[rIdx].origIdx
					m := origToMask[origIdx]
					if _, seen := seenAM[m]; !seen {
						seenAM[m] = struct{}{}
						anchors[origIdx] = struct{}{}
						if m.isZero(nWords) {
							break
						}
					}
				}
			}
		}

		pkgInfos[ep] = &pkgEvalInfo{
			nWords:          nWords,
			nAdvs:           nAdvs,
			origToMask:      origToMask,
			advIdxByID:      advIdxByID,
			advSuf:          advSuf,
			advSLA:          advSLA,
			fleetAnchorOrig: anchors,
		}
	}

	// 3. Build fleet-wide O(1) GlobalReqIndex and generate feasible co-upgrade transactions.
	gIdx := buildS3GlobalReqIndex(in.Releases, activeEcos)
	cspCache := make(map[depEco]*s3DepEcoCSP, len(eligDepEcos))
	plainTxs := make([]s3DepTransaction, 0, 128)
	hbBySig := make(map[string]*s3HyperBundle, 128)
	allDepTxs := make(map[depEco][]s3DepTransaction, len(eligDepEcos))

	for _, dek := range eligDepEcos {
		meta := eligDeps[dek.dep]
		csp := newS3DepEcoCSP(&meta.dep, dek.eco, in.Releases, gIdx)
		cspCache[dek] = csp
		crit := float64(meta.dep.Criticality)
		gap := meta.gap

		valGains := make([][]float64, csp.m)
		varCMasks := make([]s3AdvMask, csp.m)
		varHasOpen := make([]bool, csp.m)

		for i, pName := range csp.pkgs {
			nVals := len(csp.valOrigIdx[i])
			valGains[i] = make([]float64, nVals)
			ep := EcoPkg{Ecosystem: dek.eco, Package: pName}
			pInfo := pkgInfos[ep]
			if pInfo == nil || pInfo.nAdvs == 0 {
				continue
			}

			exps := openByDepPkg[depEcoPkg{dep: dek.dep, eco: dek.eco, pkg: pName}]
			var cMask s3AdvMask
			valByBit := make([]float64, pInfo.nAdvs)
			for _, e := range exps {
				if j, ok := pInfo.advIdxByID[e.AdvisoryID]; ok {
					cMask.setBit(j)
					valByBit[j] = crit * s3HorizonSum(&pInfo.advSuf[j], gap, s3ClampSplit(e.FixBy, in.Day), alphaCong)
				}
			}
			varCMasks[i] = cMask
			varHasOpen[i] = !cMask.isZero(pInfo.nWords)

			for vi := 1; vi < nVals; vi++ {
				origIdx := csp.valOrigIdx[i][vi]
				m := pInfo.origToMask[origIdx]
				cm, closesAny := s3MaskAndNot(cMask, m, pInfo.nWords)
				om, opensAny := s3MaskAndNot(m, cMask, pInfo.nWords)
				sc := 0.0
				if closesAny {
					for w := 0; w < pInfo.nWords; w++ {
						for word := cm[w]; word != 0; word &= word - 1 {
							sc += valByBit[(w<<6)+bits.TrailingZeros64(word)]
						}
					}
				}
				if opensAny {
					penGap := max(gap, 14)
					for w := 0; w < pInfo.nWords; w++ {
						for word := om[w]; word != 0; word &= word - 1 {
							bitIdx := (w << 6) + bits.TrailingZeros64(word)
							sc -= crit * s3HorizonSum(&pInfo.advSuf[bitIdx], penGap, pInfo.advSLA[bitIdx]+1, alphaCong)
						}
					}
				}
				valGains[i][vi] = sc
			}
		}

		seenSigsOnDep := make(map[string]struct{}, 16)
		for i, pName := range csp.pkgs {
			if !varHasOpen[i] {
				continue
			}
			ep := EcoPkg{Ecosystem: dek.eco, Package: pName}
			pInfo := pkgInfos[ep]
			cMask := varCMasks[i]
			nVals := len(csp.valOrigIdx[i])

			candVis := make([]int, 0, 8)
			seenM := make(map[s3AdvMask]struct{}, 8)
			allClosingBits := make([]uint64, csp.domWords(i))
			closingCount := 0

			for vi := 1; vi < nVals; vi++ {
				origIdx := csp.valOrigIdx[i][vi]
				m := pInfo.origToMask[origIdx]
				if _, closes := s3MaskAndNot(cMask, m, pInfo.nWords); closes {
					s3SetBit(allClosingBits, vi)
					closingCount++
					_, isAnchor := pInfo.fleetAnchorOrig[origIdx]
					if _, seen := seenM[m]; !seen || isAnchor {
						seenM[m] = struct{}{}
						candVis = append(candVis, vi)
					}
				}
			}
			if closingCount == 0 {
				continue
			}

			// Fast path for 0-edge standalone packages.
			if len(csp.neighbors[i]) == 0 {
				for _, vi := range candVis {
					sc := valGains[i][vi]
					if sc > 0.0 {
						moves := []s3PkgMove{{pkg: pName, origIdx: csp.valOrigIdx[i][vi], verStr: csp.valStr[i][vi]}}
						sig := formatS3MoveSig(dek.eco, moves)
						if _, dup := seenSigsOnDep[sig]; !dup {
							seenSigsOnDep[sig] = struct{}{}
							tx := s3DepTransaction{did: dek.dep, eco: dek.eco, moves: moves, sig: sig, gain: sc}
							allDepTxs[dek] = append(allDepTxs[dek], tx)
							if dek.eco == EcoPlain {
								plainTxs = append(plainTxs, tx)
							} else {
								hb, ok := hbBySig[sig]
								if !ok {
									hb = &s3HyperBundle{eco: dek.eco, sig: sig, moves: moves}
									hbBySig[sig] = hb
								}
								hb.txs = append(hb.txs, tx)
							}
						}
					}
				}
				continue
			}

			recordSol := func(sol []s3PkgMove) {
				if len(sol) == 0 {
					return
				}
				slices.SortFunc(sol, func(a, b s3PkgMove) int {
					return cmp.Compare(a.pkg, b.pkg)
				})
				sig := formatS3MoveSig(dek.eco, sol)
				if _, dup := seenSigsOnDep[sig]; dup {
					return
				}
				seenSigsOnDep[sig] = struct{}{}

				txGain := 0.0
				for _, mv := range sol {
					uVar := csp.pkgToVar[mv.pkg]
					for uVi := 1; uVi < len(csp.valOrigIdx[uVar]); uVi++ {
						if csp.valOrigIdx[uVar][uVi] == mv.origIdx {
							txGain += valGains[uVar][uVi]
							break
						}
					}
				}
				if txGain > 0.0 {
					tx := s3DepTransaction{did: dek.dep, eco: dek.eco, moves: sol, sig: sig, gain: txGain}
					allDepTxs[dek] = append(allDepTxs[dek], tx)
					if dek.eco == EcoPlain {
						plainTxs = append(plainTxs, tx)
					} else {
						hb, ok := hbBySig[sig]
						if !ok {
							hb = &s3HyperBundle{eco: dek.eco, sig: sig, moves: sol}
							hbBySig[sig] = hb
						}
						hb.txs = append(hb.txs, tx)
					}
				}
			}

			limitCand := min(4, len(candVis))
			if csp.canFast64 {
				for k := 0; k < limitCand; k++ {
					rMask := uint64(1) << uint(candVis[k])
					recordSol(csp.solveCoUpgrade64(nil, i, rMask, nil, in.Slots, s3ModeBestGain, valGains, 96))
				}
				if closingCount > 1 {
					recordSol(csp.solveCoUpgrade64(nil, i, allClosingBits[0], nil, in.Slots, s3ModeBestGain, valGains, 96))
				}
			} else {
				for k := 0; k < limitCand; k++ {
					b := make([]uint64, csp.domWords(i))
					s3SetBit(b, candVis[k])
					recordSol(csp.solveCoUpgrade(nil, i, b, nil, in.Slots, s3ModeBestGain, valGains, 96))
				}
				if closingCount > 1 {
					recordSol(csp.solveCoUpgrade(nil, i, allClosingBits, nil, in.Slots, s3ModeBestGain, valGains, 96))
				}
			}
		}
	}

	// 4. Dynamic Submodular CELF Max-Heap over Plain Transactions & Fleet Shared Hyper-Bundles.
	hbList := make([]*s3HyperBundle, 0, len(hbBySig))
	for _, hb := range hbBySig {
		hbList = append(hbList, hb)
	}
	slices.SortFunc(hbList, func(a, b *s3HyperBundle) int {
		return cmp.Compare(a.sig, b.sig)
	})

	celfHeap := make(s3CELFHeap, 0, len(plainTxs)+len(hbList))
	for idx, tx := range plainTxs {
		if len(tx.moves) <= in.Slots {
			eff := tx.gain / float64(len(tx.moves))
			celfHeap = append(celfHeap, s3CELFItem{
				eff:     eff,
				totGain: tx.gain,
				tieType: 1,
				eco:     tx.eco,
				tieKey:  tx.did + ":" + tx.sig,
				idx:     idx,
				stamp:   0,
			})
		}
	}
	for idx, hb := range hbList {
		if len(hb.moves) <= in.Slots {
			totG := 0.0
			for _, tx := range hb.txs {
				totG += tx.gain
			}
			eff := totG / float64(len(hb.moves))
			celfHeap = append(celfHeap, s3CELFItem{
				eff:     eff,
				totGain: totG,
				tieType: 0,
				eco:     hb.eco,
				tieKey:  hb.sig,
				idx:     idx,
				stamp:   0,
			})
		}
	}
	heap.Init(&celfHeap)

	lockedByDepEco := make(map[depEco]map[string]int, len(eligDepEcos))
	lockedViByDepEco := make(map[depEco]*[32]int, len(eligDepEcos))
	activeSharedSlots := make(map[s3SharedIdxKey]struct{}, in.Slots*2)
	plainSlots := 0
	upgrades := make([]Upgrade, 0, in.Slots*4)
	genByEco := make(map[string]int, 4)

	recordLockedMove := func(dek depEco, csp *s3DepEcoCSP, pkg string, origIdx int) {
		locked := lockedByDepEco[dek]
		if locked == nil {
			locked = make(map[string]int, 4)
			lockedByDepEco[dek] = locked
		}
		locked[pkg] = origIdx
		if csp.canFast64 {
			lvi := lockedViByDepEco[dek]
			if lvi == nil {
				lvi = &[32]int{}
				lockedViByDepEco[dek] = lvi
			}
			uVar := csp.pkgToVar[pkg]
			for vi := 1; vi < len(csp.valOrigIdx[uVar]); vi++ {
				if csp.valOrigIdx[uVar][vi] == origIdx {
					lvi[uVar] = vi
					break
				}
			}
		}
	}

	canApplyTx := func(tx *s3DepTransaction) bool {
		dek := depEco{dep: tx.did, eco: tx.eco}
		locked := lockedByDepEco[dek]
		if len(locked) == 0 {
			return true
		}
		csp := cspCache[dek]
		if csp.canFast64 {
			chosen := *lockedViByDepEco[dek]
			for _, mv := range tx.moves {
				uVar, ok := csp.pkgToVar[mv.pkg]
				if !ok || chosen[uVar] != 0 {
					return false
				}
				found := 0
				for vi := 1; vi < len(csp.valOrigIdx[uVar]); vi++ {
					if csp.valOrigIdx[uVar][vi] == mv.origIdx {
						found = vi
						break
					}
				}
				if found == 0 {
					return false
				}
				chosen[uVar] = found
			}
			for i := 0; i < csp.m; i++ {
				vi := chosen[i]
				for _, ed := range csp.edges[i] {
					if ed.j <= i {
						continue
					}
					vj := chosen[ed.j]
					if vi == 0 && vj == 0 {
						continue
					}
					if (ed.sup64[vi] & (uint64(1) << uint(vj))) == 0 {
						return false
					}
				}
			}
			return true
		}
		for _, mv := range tx.moves {
			if _, exists := locked[mv.pkg]; exists {
				return false
			}
		}
		trial := make(map[string]int, len(locked)+len(tx.moves))
		for k, v := range locked {
			trial[k] = v
		}
		for _, mv := range tx.moves {
			trial[mv.pkg] = mv.origIdx
		}
		return csp.checkAssignmentRule3(trial)
	}

	for len(celfHeap) > 0 {
		remSlots := in.Slots - (plainSlots + len(activeSharedSlots))
		if remSlots <= 0 {
			break
		}
		item := heap.Pop(&celfHeap).(s3CELFItem)
		if item.tieType == 1 {
			tx := &plainTxs[item.idx]
			if len(tx.moves) > remSlots || !canApplyTx(tx) {
				continue
			}
			dek := depEco{dep: tx.did, eco: tx.eco}
			csp := cspCache[dek]
			for _, mv := range tx.moves {
				recordLockedMove(dek, csp, mv.pkg, mv.origIdx)
				plainSlots++
				upgrades = append(upgrades, Upgrade{
					DeploymentID: tx.did,
					Ecosystem:    tx.eco,
					Package:      mv.pkg,
					Version:      mv.verStr,
				})
			}
		} else {
			hb := hbList[item.idx]
			incSlots := 0
			for _, mv := range hb.moves {
				if _, active := activeSharedSlots[s3SharedIdxKey{eco: hb.eco, pkg: mv.pkg, origIdx: mv.origIdx}]; !active {
					incSlots++
				}
			}
			if incSlots > remSlots {
				continue
			}
			ecoGen := genByEco[hb.eco]
			if item.stamp != ecoGen {
				validG := 0.0
				for i := range hb.txs {
					if canApplyTx(&hb.txs[i]) {
						validG += hb.txs[i].gain
					}
				}
				if validG <= 0.0 {
					continue
				}
				item.totGain = validG
				item.eff = validG / max(0.25, float64(incSlots))
				item.stamp = ecoGen
				heap.Push(&celfHeap, item)
				continue
			}

			addedAny := false
			for i := range hb.txs {
				tx := &hb.txs[i]
				if canApplyTx(tx) {
					dek := depEco{dep: tx.did, eco: hb.eco}
					csp := cspCache[dek]
					for _, mv := range hb.moves {
						recordLockedMove(dek, csp, mv.pkg, mv.origIdx)
						upgrades = append(upgrades, Upgrade{
							DeploymentID: tx.did,
							Ecosystem:    hb.eco,
							Package:      mv.pkg,
							Version:      mv.verStr,
						})
					}
					addedAny = true
				}
			}
			if addedAny {
				for _, mv := range hb.moves {
					activeSharedSlots[s3SharedIdxKey{eco: hb.eco, pkg: mv.pkg, origIdx: mv.origIdx}] = struct{}{}
				}
				genByEco[hb.eco] = ecoGen + 1
			}
		}
	}

	// 5. Free 0-Slot Ride-Along Pass.
	if len(activeSharedSlots) > 0 {
		for _, dek := range eligDepEcos {
			if dek.eco == EcoPlain {
				continue
			}
			txs := allDepTxs[dek]
			if len(txs) == 0 {
				continue
			}
			slices.SortFunc(txs, func(a, b s3DepTransaction) int {
				return cmp.Compare(b.gain, a.gain)
			})
			csp := cspCache[dek]
			for i := range txs {
				tx := &txs[i]
				allFree := true
				for _, mv := range tx.moves {
					if _, active := activeSharedSlots[s3SharedIdxKey{eco: dek.eco, pkg: mv.pkg, origIdx: mv.origIdx}]; !active {
						allFree = false
						break
					}
				}
				if allFree && canApplyTx(tx) {
					for _, mv := range tx.moves {
						recordLockedMove(dek, csp, mv.pkg, mv.origIdx)
						upgrades = append(upgrades, Upgrade{
							DeploymentID: dek.dep,
							Ecosystem:    dek.eco,
							Package:      mv.pkg,
							Version:      mv.verStr,
						})
					}
				}
			}
		}
	}

	// 6. Exhaustive Exact Stage 3 Rule 4 Completion Pass (over eligible openByDepPkg + component-memoized).
	type weightedDepPkg struct {
		maxWeight int64
		dk        depEcoPkg
		exps      []PlannerExposure
	}
	for (plainSlots + len(activeSharedSlots)) < in.Slots {
		remSlots := in.Slots - (plainSlots + len(activeSharedSlots))
		remPairs := make([]weightedDepPkg, 0, len(openByDepPkg))
		for dk, exps := range openByDepPkg {
			dek := depEco{dep: dk.dep, eco: dk.eco}
			if locked := lockedByDepEco[dek]; locked != nil {
				if _, upg := locked[dk.pkg]; upg {
					continue
				}
			}
			dep := &eligDeps[dk.dep].dep
			var maxW int64
			for _, e := range exps {
				adv := in.Advisories[e.AdvisoryID]
				w := ComputeExposureWeight(dep.Criticality, adv.Severity, adv.ExploitedDay, e.FixBy, in.Day)
				if w > maxW {
					maxW = w
				}
			}
			remPairs = append(remPairs, weightedDepPkg{maxWeight: maxW, dk: dk, exps: exps})
		}
		if len(remPairs) == 0 {
			break
		}
		slices.SortFunc(remPairs, func(a, b weightedDepPkg) int {
			if a.maxWeight != b.maxWeight {
				return cmp.Compare(b.maxWeight, a.maxWeight)
			}
			if c := cmp.Compare(a.dk.dep, b.dk.dep); c != 0 {
				return c
			}
			if c := cmp.Compare(a.dk.eco, b.dk.eco); c != 0 {
				return c
			}
			return cmp.Compare(a.dk.pkg, b.dk.pkg)
		})

		failedStep6Memo := make(map[string]struct{}, 64)
		progressed := false
		for _, wp := range remPairs {
			remSlots = in.Slots - (plainSlots + len(activeSharedSlots))
			if remSlots <= 0 {
				break
			}
			dk := wp.dk
			dek := depEco{dep: dk.dep, eco: dk.eco}
			locked := lockedByDepEco[dek]
			if locked != nil {
				if _, upg := locked[dk.pkg]; upg {
					continue
				}
			}
			depPtr := &eligDeps[dk.dep].dep
			csp := cspCache[dek]
			if csp == nil {
				csp = newS3DepEcoCSP(depPtr, dk.eco, in.Releases, gIdx)
				cspCache[dek] = csp
			}
			rVar, ok := csp.pkgToVar[dk.pkg]
			if !ok || len(csp.valVer[rVar]) <= 1 {
				continue
			}
			closingBits := make([]uint64, csp.domWords(rVar))
			hasClose := false
			for vi := 1; vi < len(csp.valVer[rVar]); vi++ {
				vCand := csp.valVer[rVar][vi]
				for _, e := range wp.exps {
					adv := in.Advisories[e.AdvisoryID]
					if !adv.MatchesVersion(vCand) {
						s3SetBit(closingBits, vi)
						hasClose = true
						break
					}
				}
			}
			if !hasClose {
				continue
			}

			mKey := formatS3DepStateSig(csp, depPtr, locked, dk.pkg, closingBits, remSlots)
			if _, seen := failedStep6Memo[mKey]; seen {
				continue
			}

			sol := csp.solveCoUpgrade(locked, rVar, closingBits, activeSharedSlots, remSlots, s3ModeFewestUpgrades, nil, 2048)
			if len(sol) > 0 {
				for _, mv := range sol {
					recordLockedMove(dek, csp, mv.pkg, mv.origIdx)
					if dk.eco == EcoPlain {
						plainSlots++
					} else {
						activeSharedSlots[s3SharedIdxKey{eco: dk.eco, pkg: mv.pkg, origIdx: mv.origIdx}] = struct{}{}
					}
					upgrades = append(upgrades, Upgrade{
						DeploymentID: dk.dep,
						Ecosystem:    dk.eco,
						Package:      mv.pkg,
						Version:      mv.verStr,
					})
				}
				progressed = true
				if (plainSlots + len(activeSharedSlots)) >= in.Slots {
					break
				}
			} else {
				failedStep6Memo[mKey] = struct{}{}
			}
		}
		if !progressed {
			break
		}
	}

	slices.SortFunc(upgrades, func(a, b Upgrade) int {
		if c := cmp.Compare(a.DeploymentID, b.DeploymentID); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Ecosystem, b.Ecosystem); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Package, b.Package); c != 0 {
			return c
		}
		return cmp.Compare(a.Version, b.Version)
	})
	return upgrades
}
