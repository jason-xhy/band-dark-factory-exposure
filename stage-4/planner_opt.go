package main

import (
	"cmp"
	"container/heap"
	"math"
	"math/bits"
	"slices"
	"sort"
	"strconv"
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

func (m *s3AdvMask) isZero(nWords int) bool {
	for i := 0; i < nWords; i++ {
		if m[i] != 0 {
			return false
		}
	}
	return true
}

func s3MaskEquals(a, b *s3AdvMask, nWords int) bool {
	for i := 0; i < nWords; i++ {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func s3MaskAndNotPtr(a, b, out *s3AdvMask, nWords int) bool {
	nonZero := false
	for i := 0; i < nWords; i++ {
		w := a[i] &^ b[i]
		out[i] = w
		if w != 0 {
			nonZero = true
		}
	}
	return nonZero
}

func s3HasAndNotPtr(a, b *s3AdvMask, nWords int) bool {
	for i := 0; i < nWords; i++ {
		if (a[i] &^ b[i]) != 0 {
			return true
		}
	}
	return false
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

type s3RunPkg struct {
	pkg    string
	pkgID  int
	verStr string
}

type s3EligDepMeta struct {
	depIdx  int
	did     string
	crit    int
	gap     int
	gap2    int
	pBucket int
	depPkgs map[EcoPkg]PlannerRunningPackage
	ecoPkgs [4][]s3RunPkg
}

func s3EcoIdx(eco string) int {
	switch eco {
	case EcoPlain:
		return 0
	case EcoWren:
		return 1
	case EcoHeron:
		return 2
	case EcoCrane:
		return 3
	default:
		return -1
	}
}

func s3EcoName(eIdx int) string {
	switch eIdx {
	case 0:
		return EcoPlain
	case 1:
		return EcoWren
	case 2:
		return EcoHeron
	default:
		return EcoCrane
	}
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

func s4ClampAccEnd(acceptedUntil *int64, day int64) uint8 {
	if acceptedUntil == nil || *acceptedUntil < day {
		return 0
	}
	diff := *acceptedUntil - day + 1
	if diff > int64(s3EvalHorizon+1) {
		return uint8(s3EvalHorizon + 1)
	}
	return uint8(diff)
}

func s4IntervalHorizonSum(suf *[s3EvalHorizon + 1]float64, lo, hi, split int) float64 {
	if lo >= hi || lo >= s3EvalHorizon {
		return 0.0
	}
	if hi > s3EvalHorizon {
		hi = s3EvalHorizon
	}
	base := suf[lo] - suf[hi]
	ovLo := max(lo, split)
	if ovLo < hi {
		return base + 4.0*(suf[ovLo]-suf[hi])
	}
	return base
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

func s3EqualAnd(a, b, dom []uint64) bool {
	for i := range dom {
		var wa, wb uint64
		if i < len(a) {
			wa = a[i]
		}
		if i < len(b) {
			wb = b[i]
		}
		if (wa & dom[i]) != (wb & dom[i]) {
			return false
		}
	}
	return true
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
	dstPkgID     int // -1 if target package has no releases and isn't installed on any eligible deployment
	dstPkg       string
	validRelBits []uint64
	rng          ParsedRange
}

// buildS3GlobalReqArray pre-indexes requirements by [pkgID][relIdx] with zero map lookups during CSP builds.
func buildS3GlobalReqArray(
	nAllPkgs int,
	epByPkgID []EcoPkg,
	pkgIDByEP map[EcoPkg]int,
	relsByPkgID [][]ParsedRelease,
	activeEcoMask uint8,
) [][][]s3GlobalReqEntry {
	out := make([][][]s3GlobalReqEntry, nAllPkgs)
	for pkgID := 0; pkgID < nAllPkgs; pkgID++ {
		ep := epByPkgID[pkgID]
		eIdx := s3EcoIdx(ep.Ecosystem)
		if eIdx < 0 || (activeEcoMask&(uint8(1)<<uint(eIdx))) == 0 {
			continue
		}
		rlist := relsByPkgID[pkgID]
		if len(rlist) == 0 {
			continue
		}
		var perRel [][]s3GlobalReqEntry
		for rIdx := range rlist {
			reqs := rlist[rIdx].ParsedRequires
			if len(reqs) == 0 {
				continue
			}
			if perRel == nil {
				perRel = make([][]s3GlobalReqEntry, len(rlist))
			}
			entries := make([]s3GlobalReqEntry, 0, len(reqs))
			for _, req := range reqs {
				dstID, okDst := pkgIDByEP[EcoPkg{Ecosystem: ep.Ecosystem, Package: req.Package}]
				var bitsDst []uint64
				if okDst {
					dstRels := relsByPkgID[dstID]
					nDst := len(dstRels)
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
				} else {
					dstID = -1
				}
				entries = append(entries, s3GlobalReqEntry{
					dstPkgID:     dstID,
					dstPkg:       req.Package,
					validRelBits: bitsDst,
					rng:          req.ParsedRange,
				})
			}
			perRel[rIdx] = entries
		}
		out[pkgID] = perRel
	}
	return out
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
	pkgIDs     []int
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
	compID     []int
	compPkgs   [][]int
	compMask32 []uint32
}

func (c *s3DepEcoCSP) domWords(i int) int {
	if c.canFast64 {
		return 1
	}
	return len(c.fullDom[i])
}

func (c *s3DepEcoCSP) findViByOrig(uVar, origIdx int) int {
	origs := c.valOrigIdx[uVar]
	n := len(origs) - 1
	if n <= 0 {
		return -1
	}
	pos := sort.SearchInts(origs[1:], origIdx)
	if pos < n && origs[1+pos] == origIdx {
		return 1 + pos
	}
	return -1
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

func appendS3RunPkgsCSPSig(buf []byte, eco string, runPkgs []s3RunPkg) []byte {
	b := append(buf[:0], eco...)
	b = append(b, '#')
	for i := range runPkgs {
		b = append(b, runPkgs[i].pkg...)
		b = append(b, '=')
		b = append(b, runPkgs[i].verStr...)
		b = append(b, ';')
	}
	return b
}

func newS3DepEcoCSPFromRunPkgs(
	eco string,
	runPkgs []s3RunPkg,
	depPkgs map[EcoPkg]PlannerRunningPackage,
	relsByPkgID [][]ParsedRelease,
	gReqArr [][][]s3GlobalReqEntry,
	varByPkgIDScratch []int, // length nAllPkgs, initialized to -1 and restored to -1 on exit
) *s3DepEcoCSP {
	m := len(runPkgs)
	pkgs := make([]string, m)
	pkgIDs := make([]int, m)
	pkgToVar := make(map[string]int, m)
	for i := range runPkgs {
		pkgs[i] = runPkgs[i].pkg
		pkgIDs[i] = runPkgs[i].pkgID
		pkgToVar[runPkgs[i].pkg] = i
		varByPkgIDScratch[runPkgs[i].pkgID] = i
	}
	defer func() {
		for _, pid := range pkgIDs {
			varByPkgIDScratch[pid] = -1
		}
	}()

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
	var contigStart [32]int
	canFast64 := (m <= 32)
	var adjMask [32]uint32
	var adjSets []map[int]struct{}
	if !canFast64 {
		adjSets = make([]map[int]struct{}, m)
		for i := 0; i < m; i++ {
			adjSets[i] = make(map[int]struct{})
		}
	}

	for i := range runPkgs {
		rp := &runPkgs[i]
		pid := rp.pkgID
		pVer := depPkgs[EcoPkg{Ecosystem: eco, Package: rp.pkg}].ParsedVersion
		rels := relsByPkgID[pid]
		perRelReqs := gReqArr[pid]
		runIdx := s3FindReleaseExactCanon(rels, pVer)
		runRelIndices[i] = runIdx

		origs := make([]int, 1, len(rels)+1)
		origs[0] = -1
		vers := make([]Version, 1, len(rels)+1)
		vers[0] = pVer
		strs := make([]string, 1, len(rels)+1)
		strs[0] = rp.verStr

		var stayReqs []localReq
		if runIdx != -1 && perRelReqs != nil {
			for _, ent := range perRelReqs[runIdx] {
				if ent.dstPkgID >= 0 {
					if j := varByPkgIDScratch[ent.dstPkgID]; j >= 0 {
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
		}
		reqsList := make([][]localReq, 1, len(rels)+1)
		reqsList[0] = stayReqs

		sIdx := sort.Search(len(rels), func(idx int) bool {
			return rels[idx].ParsedVersion.Compare(pVer) > 0
		})
		for rIdx := sIdx; rIdx < len(rels); rIdx++ {
			rel := &rels[rIdx]
			if rel.Yanked {
				continue
			}
			okPresent := true
			var rmap []localReq
			if len(rel.ParsedRequires) > 0 && perRelReqs != nil {
				entries := perRelReqs[rIdx]
				for _, ent := range entries {
					if ent.dstPkgID < 0 || varByPkgIDScratch[ent.dstPkgID] < 0 {
						okPresent = false
						break
					}
				}
				if okPresent {
					rmap = make([]localReq, len(entries))
					for k, ent := range entries {
						j := varByPkgIDScratch[ent.dstPkgID]
						rmap[k] = localReq{j: j, validRelBits: ent.validRelBits, rng: ent.rng}
					}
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
		if i < 32 {
			if len(rels) <= 64 && len(origs)-1 == len(rels)-sIdx {
				contigStart[i] = sIdx
			} else {
				contigStart[i] = -1
			}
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
	hasAnyEdge := false
	if adjSets != nil {
		for i := 0; i < m; i++ {
			if len(adjSets[i]) > 0 {
				hasAnyEdge = true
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
				hasAnyEdge = true
				nb := make([]int, 0, bits.OnesCount32(mask))
				for tmp := mask; tmp != 0; tmp &= tmp - 1 {
					nb = append(nb, bits.TrailingZeros32(tmp))
				}
				neighbors[i] = nb
			}
		}
	}

	compOf := make([][]int, m)
	compID := make([]int, m)
	compPkgs := make([][]int, 0, m)
	var compMask32 []uint32
	if canFast64 {
		compMask32 = make([]uint32, m)
	}
	if !hasAnyEdge {
		for i := 0; i < m; i++ {
			c := []int{i}
			compOf[i] = c
			compID[i] = i
			compPkgs = append(compPkgs, c)
			if canFast64 {
				compMask32[i] = uint32(1) << uint(i)
			}
		}
	} else {
		var seenBuf [32]bool
		var seenC []bool
		if m <= 32 {
			seenC = seenBuf[:m]
		} else {
			seenC = make([]bool, m)
		}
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
			if len(comp) > 1 {
				sort.Ints(comp)
			}
			cid := len(compPkgs)
			compPkgs = append(compPkgs, comp)
			var cm uint32
			if canFast64 {
				for _, u := range comp {
					cm |= uint32(1) << uint(u)
				}
			}
			for _, u := range comp {
				compOf[u] = comp
				compID[u] = cid
				if canFast64 {
					compMask32[u] = cm
				}
			}
		}
	}

	edges := make([][]s3ArcEdge, m)
	if hasAnyEdge {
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
					cs := contigStart[j]
					if cs >= 0 {
						out |= ((gbits[0] >> uint(cs)) << 1) & fullDom64[j]
					} else {
						origsJ := valOrigIdx[j]
						for vj := 1; vj < len(origsJ); vj++ {
							if s3HasBit(gbits, origsJ[vj]) {
								out |= uint64(1) << uint(vj)
							}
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
						if vi == 0 {
							supIJ[0] &= (validJ | 1)
							for bad := (fullDom64[j] &^ validJ) &^ 1; bad != 0; bad &= bad - 1 {
								revSupJI[bits.TrailingZeros64(bad)] &^= 1
							}
						} else {
							supIJ[vi] &= validJ
							bitVi := uint64(1) << uint(vi)
							for bad := fullDom64[j] &^ validJ; bad != 0; bad &= bad - 1 {
								revSupJI[bits.TrailingZeros64(bad)] &^= bitVi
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
	}

	return &s3DepEcoCSP{
		eco:        eco,
		pkgs:       pkgs,
		pkgIDs:     pkgIDs,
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
		compID:     compID,
		compPkgs:   compPkgs,
		compMask32: compMask32,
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
		found := c.findViByOrig(i, origIdx)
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

func s3CanBeatBestGain(forcedGain float64, minSlotsLB, remSlots int, optPaid []float64, bestA, bestB float64) bool {
	eval := func(g float64, s int) bool {
		var eff float64
		if g >= 0.0 {
			eff = g / max(0.5, float64(s))
		} else {
			eff = g / float64(max(1, remSlots))
		}
		return eff > bestA+1e-9 || (math.Abs(eff-bestA) <= 1e-9 && g > bestB+1e-9)
	}
	if eval(forcedGain, minSlotsLB) {
		return true
	}
	if len(optPaid) == 0 {
		return false
	}
	for i := 1; i < len(optPaid); i++ {
		v := optPaid[i]
		j := i - 1
		for j >= 0 && optPaid[j] < v {
			optPaid[j+1] = optPaid[j]
			j--
		}
		optPaid[j+1] = v
	}
	maxK := min(len(optPaid), remSlots-minSlotsLB)
	gSum := forcedGain
	for k := 1; k <= maxK; k++ {
		gSum += optPaid[k-1]
		if eval(gSum, minSlotsLB+k) {
			return true
		}
	}
	return false
}

func (c *s3DepEcoCSP) solveCoUpgrade64Fast(
	inLockedMask uint32,
	inLockedVi *[32]uint8,
	lockedOrigByPkg map[string]int,
	rootVar int,
	allowedRootMask uint64,
	activeSharedSlots map[s3SharedIdxKey]struct{},
	remSlots int,
	mode s3SolveMode,
	valGains [][]float64,
	maxNodes int,
	hasInitThresh bool,
	initThreshA float64,
	initThreshB float64,
) ([]s3PkgMove, float64, float64, bool) {
	comp := c.compOf[rootVar]
	doms := c.fullDom64
	var lockedMask uint32
	var initQ uint32

	if lockedOrigByPkg != nil {
		for _, i := range comp {
			p := c.pkgs[i]
			origIdx, isLocked := lockedOrigByPkg[p]
			if !isLocked {
				continue
			}
			lockedMask |= uint32(1) << uint(i)
			found := c.findViByOrig(i, origIdx)
			if found == -1 {
				return nil, 0, 0, false
			}
			doms[i] = uint64(1) << uint(found)
			initQ |= uint32(1) << uint(i)
		}
	} else if inLockedMask != 0 && inLockedVi != nil {
		lockedMask = inLockedMask & c.compMask32[rootVar]
		for tmp := lockedMask; tmp != 0; tmp &= tmp - 1 {
			i := bits.TrailingZeros32(tmp)
			vi := int(inLockedVi[i])
			if vi <= 0 || vi >= len(c.valOrigIdx[i]) {
				return nil, 0, 0, false
			}
			doms[i] = uint64(1) << uint(vi)
			initQ |= uint32(1) << uint(i)
		}
	}
	if (lockedMask & (uint32(1) << uint(rootVar))) != 0 {
		return nil, 0, 0, false
	}

	doms[rootVar] &= (allowedRootMask &^ 1)
	if doms[rootVar] == 0 {
		return nil, 0, 0, false
	}
	initQ |= uint32(1) << uint(rootVar)

	if !c.ac3Propagate64(&doms, initQ) {
		return nil, 0, 0, false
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
	hasBest := hasInitThresh
	bestA, bestB, bestC := -math.MaxFloat64, -math.MaxFloat64, -math.MaxInt
	if hasInitThresh {
		bestA, bestB = initThreshA, initThreshB
	}
	nodesVisited := 0
	hitLimit := false

	var dfs func(curDoms [32]uint64) bool
	dfs = func(curDoms [32]uint64) bool {
		nodesVisited++
		if nodesVisited > maxNodes {
			hitLimit = true
			return true
		}

		minSlotsLB := 0
		forcedUpgradesLB := 0
		forcedGain := 0.0
		var optPaidBuf [32]float64
		optPaid := optPaidBuf[:0]
		branchVar := -1
		branchCnt := math.MaxInt

		for _, i := range comp {
			if (lockedMask & (uint32(1) << uint(i))) != 0 {
				continue
			}
			di := curDoms[i]
			fm := freeMasks[i]
			if (di & 1) == 0 {
				forcedUpgradesLB++
				if (di & fm) == 0 {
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
					forcedGain += bestViG
				}
			} else if valGains != nil {
				remDi := di &^ 1
				if remDi != 0 {
					vgI := valGains[i]
					freeDi := remDi & fm
					paidDi := remDi &^ fm
					bestFreeG := 0.0
					if freeDi != 0 {
						for tmp := freeDi; tmp != 0; tmp &= tmp - 1 {
							g := vgI[bits.TrailingZeros64(tmp)]
							if g > bestFreeG {
								bestFreeG = g
							}
						}
						forcedGain += bestFreeG
					}
					if paidDi != 0 {
						bestPaidG := 0.0
						for tmp := paidDi; tmp != 0; tmp &= tmp - 1 {
							g := vgI[bits.TrailingZeros64(tmp)]
							if g > bestPaidG {
								bestPaidG = g
							}
						}
						if bestPaidG > bestFreeG {
							optPaid = append(optPaid, bestPaidG-bestFreeG)
						}
					}
				}
			}
		}

		if minSlotsLB > remSlots {
			return false
		}
		if hasBest {
			if mode == s3ModeFewestUpgrades {
				if -float64(forcedUpgradesLB) < bestA {
					return false
				}
				if -float64(forcedUpgradesLB) == bestA {
					minFirstOrig := c.valOrigIdx[rootVar][bits.TrailingZeros64(curDoms[rootVar])]
					if -float64(minFirstOrig) < bestB || (-float64(minFirstOrig) == bestB && -minSlotsLB <= bestC) {
						return false
					}
				}
			} else if mode == s3ModeBestGain && valGains != nil {
				if !s3CanBeatBestGain(forcedGain, minSlotsLB, remSlots, optPaid, bestA, bestB) {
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
				if !hasBest || a > bestA || (a == bestA && (b > bestB || (b == bestB && cc > bestC))) {
					hasBest = true
					bestA, bestB, bestC = a, b, cc
					bestSol = sol
				}
				return false
			}
			eff := totGain / max(0.5, float64(usedIncSlots))
			a, b, cc := eff, totGain, -firstOrig
			if !hasBest || a > bestA || (a == bestA && (b > bestB || (b == bestB && cc > bestC))) {
				hasBest = true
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
		fmB := freeMasks[branchVar]
		var vgB []float64
		if valGains != nil {
			vgB = valGains[branchVar]
		}
		if mode == s3ModeBestGain && vgB != nil {
			slices.SortFunc(cands, func(u, v int) int {
				fu, fv := 1, 1
				if (fmB & (uint64(1) << uint(u))) != 0 {
					fu = 0
				}
				if (fmB & (uint64(1) << uint(v))) != 0 {
					fv = 0
				}
				if fu != fv {
					return cmp.Compare(fu, fv)
				}
				if vgB[u] != vgB[v] {
					return cmp.Compare(vgB[v], vgB[u])
				}
				return cmp.Compare(u, v)
			})
		}

		edgesB := c.edges[branchVar]
		var accBuf [64]int
		accepted := accBuf[:0]

		for _, vi := range cands {
			if hasBest {
				if mode == s3ModeBestGain && valGains != nil {
					if !s3CanBeatBestGain(forcedGain, minSlotsLB, remSlots, optPaid, bestA, bestB) {
						break
					}
				} else if mode == s3ModeFewestUpgrades {
					if -float64(forcedUpgradesLB) < bestA {
						break
					}
					if -float64(forcedUpgradesLB) == bestA {
						minFirstOrig := c.valOrigIdx[rootVar][bits.TrailingZeros64(curDoms[rootVar])]
						if branchVar == rootVar {
							minFirstOrig = c.valOrigIdx[rootVar][vi]
						}
						if -float64(minFirstOrig) < bestB || (-float64(minFirstOrig) == bestB && -minSlotsLB <= bestC) {
							break
						}
					}
				}
			}

			fVi := (fmB & (uint64(1) << uint(vi))) != 0
			var gVi float64
			if mode == s3ModeBestGain && vgB != nil {
				gVi = vgB[vi]
			}
			dominated := false
			for aIdx := len(accepted) - 1; aIdx >= 0; aIdx-- {
				u := accepted[aIdx]
				fU := (fmB & (uint64(1) << uint(u))) != 0
				if fU != fVi {
					if mode == s3ModeBestGain && vgB != nil {
						break
					}
					continue
				}
				if mode == s3ModeBestGain && vgB != nil && vgB[u] != gVi {
					break
				}
				sameProj := true
				for _, ed := range edgesB {
					dj := curDoms[ed.j]
					if (ed.sup64[u] & dj) != (ed.sup64[vi] & dj) {
						sameProj = false
						break
					}
				}
				if sameProj {
					dominated = true
					break
				}
			}
			if dominated {
				continue
			}
			accepted = append(accepted, vi)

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
	return bestSol, bestA, bestB, hitLimit
}

func (c *s3DepEcoCSP) solveCoUpgradeMultiFast(
	lockedOrigByPkg map[string]int,
	rootVar int,
	allowedRootBits []uint64,
	activeSharedSlots map[s3SharedIdxKey]struct{},
	remSlots int,
	mode s3SolveMode,
	valGains [][]float64,
	maxNodes int,
	hasInitThresh bool,
	initThreshA float64,
	initThreshB float64,
) ([]s3PkgMove, float64, float64, bool) {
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
		found := c.findViByOrig(i, origIdx)
		if found == -1 {
			return nil, 0, 0, false
		}
		doms[i] = make([]uint64, len(c.fullDom[i]))
		s3SetBit(doms[i], found)
		initQ = append(initQ, i)
	}
	if lockedVars[rootVar] {
		return nil, 0, 0, false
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
		return nil, 0, 0, false
	}
	initQ = append(initQ, rootVar)

	if !c.ac3Propagate(doms, initQ) {
		return nil, 0, 0, false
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
	hasBest := hasInitThresh
	bestA, bestB, bestC := -math.MaxFloat64, -math.MaxFloat64, -math.MaxInt
	if hasInitThresh {
		bestA, bestB = initThreshA, initThreshB
	}
	nodesVisited := 0
	hitLimit := false

	var dfs func(curDoms [][]uint64) bool
	dfs = func(curDoms [][]uint64) bool {
		nodesVisited++
		if nodesVisited > maxNodes {
			hitLimit = true
			return true
		}

		minSlotsLB := 0
		forcedUpgradesLB := 0
		forcedGain := 0.0
		optPaid := make([]float64, 0, len(comp))
		branchVar := -1
		branchCnt := math.MaxInt

		for _, i := range comp {
			if lockedVars[i] {
				continue
			}
			di := curDoms[i]
			fb := freeBits[i]
			if (di[0] & 1) == 0 {
				forcedUpgradesLB++
				if !s3HasIntersection(di, fb) {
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
					forcedGain += bestViG
				}
			} else if valGains != nil {
				vgI := valGains[i]
				bestFreeG := 0.0
				bestPaidG := 0.0
				hasFree := false
				hasPaid := false
				for wIdx, word := range di {
					tmp := word
					if wIdx == 0 {
						tmp &^= 1
					}
					if tmp == 0 {
						continue
					}
					var fWord uint64
					if wIdx < len(fb) {
						fWord = fb[wIdx]
					}
					for ft := tmp & fWord; ft != 0; ft &= ft - 1 {
						hasFree = true
						g := vgI[(wIdx<<6)+bits.TrailingZeros64(ft)]
						if g > bestFreeG {
							bestFreeG = g
						}
					}
					for pt := tmp &^ fWord; pt != 0; pt &= pt - 1 {
						hasPaid = true
						g := vgI[(wIdx<<6)+bits.TrailingZeros64(pt)]
						if g > bestPaidG {
							bestPaidG = g
						}
					}
				}
				if hasFree {
					forcedGain += bestFreeG
				}
				if hasPaid && bestPaidG > bestFreeG {
					optPaid = append(optPaid, bestPaidG-bestFreeG)
				}
			}
		}

		if minSlotsLB > remSlots {
			return false
		}
		if hasBest {
			if mode == s3ModeFewestUpgrades {
				if -float64(forcedUpgradesLB) < bestA {
					return false
				}
				if -float64(forcedUpgradesLB) == bestA {
					minFirstOrig := c.valOrigIdx[rootVar][s3FirstSetBit(curDoms[rootVar])]
					if -float64(minFirstOrig) < bestB || (-float64(minFirstOrig) == bestB && -minSlotsLB <= bestC) {
						return false
					}
				}
			} else if mode == s3ModeBestGain && valGains != nil {
				if !s3CanBeatBestGain(forcedGain, minSlotsLB, remSlots, optPaid, bestA, bestB) {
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
				if !hasBest || a > bestA || (a == bestA && (b > bestB || (b == bestB && cc > bestC))) {
					hasBest = true
					bestA, bestB, bestC = a, b, cc
					bestSol = sol
				}
				return false
			}
			eff := totGain / max(0.5, float64(usedIncSlots))
			a, b, cc := eff, totGain, -firstOrig
			if !hasBest || a > bestA || (a == bestA && (b > bestB || (b == bestB && cc > bestC))) {
				hasBest = true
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
		fbB := freeBits[branchVar]
		var vgB []float64
		if valGains != nil {
			vgB = valGains[branchVar]
		}
		if mode == s3ModeBestGain && vgB != nil {
			slices.SortFunc(cands, func(u, v int) int {
				fu, fv := 1, 1
				if s3HasBit(fbB, u) {
					fu = 0
				}
				if s3HasBit(fbB, v) {
					fv = 0
				}
				if fu != fv {
					return cmp.Compare(fu, fv)
				}
				if vgB[u] != vgB[v] {
					return cmp.Compare(vgB[v], vgB[u])
				}
				return cmp.Compare(u, v)
			})
		}

		edgesB := c.edges[branchVar]
		accepted := make([]int, 0, len(cands))

		for _, vi := range cands {
			if hasBest {
				if mode == s3ModeBestGain && valGains != nil {
					if !s3CanBeatBestGain(forcedGain, minSlotsLB, remSlots, optPaid, bestA, bestB) {
						break
					}
				} else if mode == s3ModeFewestUpgrades {
					if -float64(forcedUpgradesLB) < bestA {
						break
					}
					if -float64(forcedUpgradesLB) == bestA {
						minFirstOrig := c.valOrigIdx[rootVar][s3FirstSetBit(curDoms[rootVar])]
						if branchVar == rootVar {
							minFirstOrig = c.valOrigIdx[rootVar][vi]
						}
						if -float64(minFirstOrig) < bestB || (-float64(minFirstOrig) == bestB && -minSlotsLB <= bestC) {
							break
						}
					}
				}
			}

			fVi := s3HasBit(fbB, vi)
			var gVi float64
			if mode == s3ModeBestGain && vgB != nil {
				gVi = vgB[vi]
			}
			dominated := false
			for aIdx := len(accepted) - 1; aIdx >= 0; aIdx-- {
				u := accepted[aIdx]
				fU := s3HasBit(fbB, u)
				if fU != fVi {
					if mode == s3ModeBestGain && vgB != nil {
						break
					}
					continue
				}
				if mode == s3ModeBestGain && vgB != nil && vgB[u] != gVi {
					break
				}
				sameProj := true
				for _, ed := range edgesB {
					if !s3EqualAnd(ed.supByVi[u], ed.supByVi[vi], curDoms[ed.j]) {
						sameProj = false
						break
					}
				}
				if sameProj {
					dominated = true
					break
				}
			}
			if dominated {
				continue
			}
			accepted = append(accepted, vi)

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
	return bestSol, bestA, bestB, hitLimit
}

func formatS3MoveSig(eco string, moves []s3PkgMove) string {
	var buf [128]byte
	b := append(buf[:0], eco...)
	for _, m := range moves {
		b = append(b, '|')
		b = append(b, m.pkg...)
		b = append(b, '@')
		b = strconv.AppendInt(b, int64(m.origIdx), 10)
	}
	return string(b)
}

func appendS3DepStateSigFast(
	buf []byte,
	csp *s3DepEcoCSP,
	rVar int,
	lockedMask64 uint32,
	lockedVi64 *[32]uint8,
	lockedMap map[string]int,
	closingBits []uint64,
	ecoSharedGen int,
) []byte {
	b := append(buf[:0], csp.eco...)
	b = append(b, '#')
	for _, ci := range csp.compOf[rVar] {
		p := csp.pkgs[ci]
		b = append(b, p...)
		b = append(b, '=')
		b = append(b, csp.valStr[ci][0]...)
		if csp.canFast64 {
			if (lockedMask64 & (uint32(1) << uint(ci))) != 0 {
				b = append(b, '>')
				b = strconv.AppendInt(b, int64(csp.valOrigIdx[ci][lockedVi64[ci]]), 10)
			}
		} else if lockedMap != nil {
			if lv, ok := lockedMap[p]; ok {
				b = append(b, '>')
				b = strconv.AppendInt(b, int64(lv), 10)
			}
		}
		b = append(b, ';')
	}
	b = append(b, csp.pkgs[rVar]...)
	b = append(b, ':')
	for _, w := range closingBits {
		b = strconv.AppendUint(b, w, 16)
		b = append(b, ',')
	}
	b = append(b, 'g')
	b = strconv.AppendInt(b, int64(ecoSharedGen), 10)
	return b
}

type s3CachedCompTx struct {
	moves       []s3PkgMove
	sig         string
	unitGain    float64
	hb          *s3HyperBundle
	surpHB      *s3HyperBundle
	srcCSP      *s3DepEcoCSP
	moveVars4   [4]uint8
	moveVis4    [4]uint8
	compMask32  uint32
	moveMask32  uint32
	isSurplus   bool
	zeroPenalty bool
}

type s3DepTransaction struct {
	did        string
	dekID      int
	eco        string
	moves      []s3PkgMove
	moveVars4  [4]uint8
	moveVis4   [4]uint8
	moveVars   []int // populated only when len(moves) > 4 or !canFast64
	moveVis    []int // populated only when len(moves) > 4 or !canFast64
	compMask32 uint32
	moveMask32 uint32
	sig        string
	gain       float64
}

func (tx *s3DepTransaction) varAt(idx int) int {
	if tx.moveVars != nil {
		return tx.moveVars[idx]
	}
	return int(tx.moveVars4[idx])
}

func (tx *s3DepTransaction) viAt(idx int) int {
	if tx.moveVis != nil {
		return tx.moveVis[idx]
	}
	return int(tx.moveVis4[idx])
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

// computeOptimizedStage3Plan is preserved as a backwards-compatible entry point forwarding to Stage 4.
func computeOptimizedStage3Plan(in PlanInput) []Upgrade {
	return computeOptimizedStage4Plan(in)
}

// computeOptimizedStage4Plan implements the Stage 4 Three-Pass Congestion-Adaptive Coupled Hyper-Bundle CELF Policy:
//   - Pass 1: Primary CELF over unaccepted exposures + headroom-gated pre-window/pre-freeze acceptance expiry cliffs,
//     pricing 2-window geometric retry insurance under Bayesian team failure rates and non-starving c*mu scaling,
//     followed by 0-slot shared ride-alongs for unaccepted exposures.
//   - Pass 2: Exhaustive exact Stage 4 Rule 4 saturation strictly over exposures NOT accepted on in.Day.
//   - Pass 3: Post-Rule-4 0-slot ride-alongs and surplus-slot CELF pre-patching of accepted exposures expiring
//     within the evaluation horizon, providing multi-window failure resilience with zero displacement of unaccepted exposures.
func computeOptimizedStage4Plan(in PlanInput) []Upgrade {
	if in.Slots <= 0 || len(in.OpenExposures) == 0 {
		return []Upgrade{}
	}

	// 1. Index packages with integer IDs (0..nAllPkgs-1) and pre-group eligible deployments in 1 pass!
	pkgIDByEP := make(map[EcoPkg]int, len(in.Releases)+16)
	epByPkgID := make([]EcoPkg, 0, len(in.Releases)+16)
	relsByPkgID := make([][]ParsedRelease, 0, len(in.Releases)+16)
	for ep, rels := range in.Releases {
		pkgIDByEP[ep] = len(epByPkgID)
		epByPkgID = append(epByPkgID, ep)
		relsByPkgID = append(relsByPkgID, rels)
	}

	eligList := make([]s3EligDepMeta, 0, len(in.Deployments))
	for id, dep := range in.Deployments {
		if dep.IsEligible(in.Day) {
			var ecoPkgs [4][]s3RunPkg
			for ep, rp := range dep.Packages {
				eIdx := s3EcoIdx(ep.Ecosystem)
				if eIdx < 0 {
					continue
				}
				pid, ok := pkgIDByEP[ep]
				if !ok {
					pid = len(epByPkgID)
					pkgIDByEP[ep] = pid
					epByPkgID = append(epByPkgID, ep)
					relsByPkgID = append(relsByPkgID, nil)
				}
				ecoPkgs[eIdx] = append(ecoPkgs[eIdx], s3RunPkg{
					pkg:    ep.Package,
					pkgID:  pid,
					verStr: rp.Version,
				})
			}
			for eIdx := 0; eIdx < 4; eIdx++ {
				if len(ecoPkgs[eIdx]) > 1 {
					slices.SortFunc(ecoPkgs[eIdx], func(a, b s3RunPkg) int {
						return cmp.Compare(a.pkg, b.pkg)
					})
				}
			}
			g1, g2 := dep.patchableGaps2(in.Day, s3EvalHorizon)
			pRaw := 0.18
			if in.TeamFailRate != nil {
				if p, okP := in.TeamFailRate[dep.TeamID]; okP {
					pRaw = p
				}
			}
			pBucket := int(math.Round(pRaw * 50.0))
			eligList = append(eligList, s3EligDepMeta{
				did:     id,
				crit:    dep.Criticality,
				gap:     g1,
				gap2:    g2,
				pBucket: pBucket,
				depPkgs: dep.Packages,
				ecoPkgs: ecoPkgs,
			})
		}
	}
	if len(eligList) == 0 {
		return []Upgrade{}
	}
	slices.SortFunc(eligList, func(a, b s3EligDepMeta) int {
		return cmp.Compare(a.did, b.did)
	})
	nElig := len(eligList)
	nAllPkgs := len(epByPkgID)
	eligIdxByID := make(map[string]int, nElig)

	// Flat L1-cache-friendly boolean matrix [depIdx * nAllPkgs + pkgID]: zero Version struct copies!
	runsFlat := make([]uint8, nElig*nAllPkgs)
	for dIdx := range eligList {
		eligList[dIdx].depIdx = dIdx
		eligIdxByID[eligList[dIdx].did] = dIdx
		base := dIdx * nAllPkgs
		for eIdx := 0; eIdx < 4; eIdx++ {
			for _, rp := range eligList[dIdx].ecoPkgs[eIdx] {
				runsFlat[base+rp.pkgID] = 1
			}
		}
	}

	const (
		s4FlagHasUnacc  uint8 = 1
		s4FlagHasExpAcc uint8 = 2
	)
	headFlat := make([]int32, nElig*nAllPkgs)
	depPkgFlagsFlat := make([]uint8, nElig*nAllPkgs)
	nextExp := make([]int32, len(in.OpenExposures))
	expSplit := make([]uint8, len(in.OpenExposures))
	expAccEnd := make([]uint8, len(in.OpenExposures))
	depActiveEcoMask := make([]uint8, nElig)
	var activeEcoMask uint8
	activePkgBool := make([]bool, nAllPkgs)
	unaccFleetSharedBool := make([]bool, nAllPkgs)
	unaccEligSharedBool := make([]bool, nAllPkgs)
	extraSharedPkgs := make(map[EcoPkg]struct{}, 16)
	hasMaxVulnVer := make([]bool, nAllPkgs)
	maxVulnVerStr := make([]string, nAllPkgs)
	maxVulnRunVer := make([]Version, nAllPkgs)
	nonEligPlainPairs := make(map[depEcoPkg]struct{}, 64)
	eligPlainPairCount := 0
	unaccFleetSharedCount := 0
	unaccEligSharedCount := 0
	totalUnaccOpen := 0
	eligDepEcoCount := 0
	hasAnyExpiringAcc := false

	lastDepID := ""
	lastDepIdx := -2
	var lastEP EcoPkg
	lastPkgID := -2

	for expIdx := len(in.OpenExposures) - 1; expIdx >= 0; expIdx-- {
		exp := &in.OpenExposures[expIdx]
		accEnd := uint8(0)
		if exp.AcceptedUntil != nil {
			accEnd = s4ClampAccEnd(exp.AcceptedUntil, in.Day)
			expAccEnd[expIdx] = accEnd
		}

		ep := EcoPkg{Ecosystem: exp.Ecosystem, Package: exp.Package}
		var pid int
		if ep == lastEP && lastPkgID != -2 {
			pid = lastPkgID
		} else {
			if pFound, okP := pkgIDByEP[ep]; okP {
				pid = pFound
			} else {
				pid = -1
			}
			lastEP = ep
			lastPkgID = pid
		}

		if accEnd == 0 {
			totalUnaccOpen++
			if exp.Ecosystem != EcoPlain {
				if pid >= 0 {
					if !unaccFleetSharedBool[pid] {
						unaccFleetSharedBool[pid] = true
						unaccFleetSharedCount++
					}
				} else {
					extraSharedPkgs[ep] = struct{}{}
				}
			}
		}

		var dIdx int
		if exp.DeploymentID == lastDepID && lastDepIdx != -2 {
			dIdx = lastDepIdx
		} else {
			if dFound, okD := eligIdxByID[exp.DeploymentID]; okD {
				dIdx = dFound
			} else {
				dIdx = -1
			}
			lastDepID = exp.DeploymentID
			lastDepIdx = dIdx
		}

		if dIdx >= 0 && pid >= 0 {
			flatIdx := dIdx*nAllPkgs + pid
			if runsFlat[flatIdx] != 0 {
				expSplit[expIdx] = uint8(s3ClampSplit(exp.FixBy, in.Day))
				nextExp[expIdx] = headFlat[flatIdx]
				headFlat[flatIdx] = int32(expIdx + 1)

				flags := depPkgFlagsFlat[flatIdx]
				eIdx := s3EcoIdx(exp.Ecosystem)
				if accEnd == 0 {
					if (flags & s4FlagHasUnacc) == 0 {
						depPkgFlagsFlat[flatIdx] = flags | s4FlagHasUnacc
						if eIdx == 0 {
							eligPlainPairCount++
						} else if eIdx > 0 && !unaccEligSharedBool[pid] {
							unaccEligSharedBool[pid] = true
							unaccEligSharedCount++
						}
					}
				} else if accEnd < uint8(s3EvalHorizon) {
					hasAnyExpiringAcc = true
					if (flags & s4FlagHasExpAcc) == 0 {
						depPkgFlagsFlat[flatIdx] = flags | s4FlagHasExpAcc
					}
				}

				if accEnd < uint8(s3EvalHorizon) && flags == 0 {
					if eIdx > 0 {
						if !hasMaxVulnVer[pid] {
							rp := eligList[dIdx].depPkgs[ep]
							hasMaxVulnVer[pid] = true
							maxVulnVerStr[pid] = rp.Version
							maxVulnRunVer[pid] = rp.ParsedVersion
						} else if exp.Version != maxVulnVerStr[pid] {
							rp := eligList[dIdx].depPkgs[ep]
							if rp.ParsedVersion.Compare(maxVulnRunVer[pid]) > 0 {
								maxVulnVerStr[pid] = rp.Version
								maxVulnRunVer[pid] = rp.ParsedVersion
							}
						}
					}
					if eIdx >= 0 {
						bit := uint8(1) << uint(eIdx)
						if (depActiveEcoMask[dIdx] & bit) == 0 {
							depActiveEcoMask[dIdx] |= bit
							activeEcoMask |= bit
							eligDepEcoCount++
						}
					}
				}
				continue
			}
		}
		if accEnd == 0 && exp.Ecosystem == EcoPlain {
			nonEligPlainPairs[depEcoPkg{dep: exp.DeploymentID, eco: exp.Ecosystem, pkg: exp.Package}] = struct{}{}
		}
	}
	if eligDepEcoCount == 0 {
		return []Upgrade{}
	}

	type eligDekEntry struct {
		depIdx int
		eIdx   int
		eco    string
	}
	// Ecosystem names sorted lexicographically: crane(3) < heron(2) < plain(0) < wren(1)
	sortedEIdxs := [4]int{3, 2, 0, 1}
	eligDepEcos := make([]eligDekEntry, 0, eligDepEcoCount)
	for dIdx := 0; dIdx < nElig; dIdx++ {
		dMask := depActiveEcoMask[dIdx]
		if dMask == 0 {
			continue
		}
		for _, eIdx := range sortedEIdxs {
			if (dMask & (uint8(1) << uint(eIdx))) != 0 {
				eligDepEcos = append(eligDepEcos, eligDekEntry{
					depIdx: dIdx,
					eIdx:   eIdx,
					eco:    s3EcoName(eIdx),
				})
				for _, rp := range eligList[dIdx].ecoPkgs[eIdx] {
					activePkgBool[rp.pkgID] = true
				}
			}
		}
	}

	totalPlainPairs := eligPlainPairCount + len(nonEligPlainPairs)
	totalSharedPkgs := unaccFleetSharedCount + len(extraSharedPkgs)
	estFleetSlots := float64(totalPlainPairs) + 1.8*float64(totalSharedPkgs)
	rho := estFleetSlots / (7.0 * float64(max(1, in.Slots)))
	alphaCong := 0.0
	if rho > 1.0 {
		alphaCong = min(0.80, max(0.0, 1.0-1.0/rho))
	}
	todayUnaccDemand := float64(eligPlainPairCount) + 1.3*float64(unaccEligSharedCount)
	hasTodayHeadroom := todayUnaccDemand < 1.15*float64(in.Slots)
	cmuGate := min(1.0, max(0.0, (1.75-rho)/0.55))

	var gammas [s3EvalHorizon]float64
	gammas[0] = 1.0
	for k := 1; k < s3EvalHorizon; k++ {
		gammas[k] = gammas[k-1] * s3DiscountGamma
	}

	// 2. Per-package advisory bitmasks (array-indexed by pkgID), suffix sums, and fleet anchors.
	type pkgEvalInfo struct {
		nWords        int
		nAdvs         int
		advIDs        []string
		advIdxByID    map[string]int
		origToMask    []s3AdvMask
		origToMask64  []uint64
		advSuf        [][s3EvalHorizon + 1]float64
		advSLA        []int
		isFleetAnchor []bool
	}
	pkgInfosByID := make([]*pkgEvalInfo, nAllPkgs)
	var ivBuf [12]s3IdxInterval

	lookupAdvBit := func(pInfo *pkgEvalInfo, advID string) (int, bool) {
		if pInfo.nAdvs <= 12 {
			for j, id := range pInfo.advIDs {
				if id == advID {
					return j, true
				}
			}
			return 0, false
		}
		j, ok := pInfo.advIdxByID[advID]
		return j, ok
	}

	for pid := 0; pid < nAllPkgs; pid++ {
		if !activePkgBool[pid] {
			continue
		}
		ep := epByPkgID[pid]
		allRels := relsByPkgID[pid]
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
		advs := make([]PlannerAdvisory, 0, len(rawAdvs))
		for _, ra := range rawAdvs {
			if ra.WithdrawnDay == nil {
				advs = append(advs, ra)
			}
		}
		nAdvs := len(advs)
		if nAdvs > s3MaxBitmaskAdvisories {
			return ComputeBaselinePlan(in)
		}
		slices.SortFunc(advs, func(a, b PlannerAdvisory) int {
			return cmp.Compare(a.AdvisoryID, b.AdvisoryID)
		})

		nWords := (nAdvs + 63) >> 6
		diffXor := make([]s3AdvMask, nNY+1)
		advIDs := make([]string, nAdvs)
		var advIdxByID map[string]int
		if nAdvs > 12 {
			advIdxByID = make(map[string]int, nAdvs)
		}
		advSuf := make([][s3EvalHorizon + 1]float64, nAdvs)
		advSLA := make([]int, nAdvs)

		for j := 0; j < nAdvs; j++ {
			adv := &advs[j]
			advIDs[j] = adv.AdvisoryID
			if advIdxByID != nil {
				advIdxByID[adv.AdvisoryID] = j
			}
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

		var origToMask []s3AdvMask
		var origToMask64 []uint64
		if nWords <= 1 {
			origToMask64 = make([]uint64, len(allRels))
			var cur64 uint64
			for rIdx := 0; rIdx < nNY; rIdx++ {
				cur64 ^= diffXor[rIdx][0]
				origToMask64[nyRels[rIdx].origIdx] = cur64
			}
		} else {
			origToMask = make([]s3AdvMask, len(allRels))
			var cur s3AdvMask
			for rIdx := 0; rIdx < nNY; rIdx++ {
				for w := 0; w < nWords; w++ {
					cur[w] ^= diffXor[rIdx][w]
				}
				origToMask[nyRels[rIdx].origIdx] = cur
			}
		}

		var isFleetAnchor []bool
		if ep.Ecosystem != EcoPlain && nAdvs > 0 && hasMaxVulnVer[pid] {
			maxRun := maxVulnRunVer[pid]
			sI := sort.Search(nNY, func(i int) bool {
				return nyRels[i].rel.ParsedVersion.Compare(maxRun) > 0
			})
			if sI < nNY {
				isFleetAnchor = make([]bool, len(allRels))
				if nWords <= 1 {
					var seen64Buf [8]uint64
					seen64 := seen64Buf[:0]
					for rIdx := sI; rIdx < nNY; rIdx++ {
						origIdx := nyRels[rIdx].origIdx
						m64 := origToMask64[origIdx]
						dup := false
						for _, prev := range seen64 {
							if prev == m64 {
								dup = true
								break
							}
						}
						if !dup {
							seen64 = append(seen64, m64)
							isFleetAnchor[origIdx] = true
							if m64 == 0 {
								break
							}
						}
					}
				} else {
					seenAM := make([]s3AdvMask, 0, 4)
					for rIdx := sI; rIdx < nNY; rIdx++ {
						origIdx := nyRels[rIdx].origIdx
						m := &origToMask[origIdx]
						dup := false
						for k := range seenAM {
							if s3MaskEquals(&seenAM[k], m, nWords) {
								dup = true
								break
							}
						}
						if !dup {
							seenAM = append(seenAM, *m)
							isFleetAnchor[origIdx] = true
							if m.isZero(nWords) {
								break
							}
						}
					}
				}
			}
		}

		pkgInfosByID[pid] = &pkgEvalInfo{
			nWords:        nWords,
			nAdvs:         nAdvs,
			advIDs:        advIDs,
			advIdxByID:    advIdxByID,
			origToMask:    origToMask,
			origToMask64:  origToMask64,
			advSuf:        advSuf,
			advSLA:        advSLA,
			isFleetAnchor: isFleetAnchor,
		}
	}

	evalUnitVerGain := func(
		pInfo *pkgEvalInfo,
		origIdx int,
		valMask64 uint64,
		valMask *s3AdvMask,
		openMask64 uint64,
		openMask *s3AdvMask,
		unitValByBit []float64,
		gap int,
	) (float64, bool) {
		penGap := max(gap, 14)
		sc := 0.0
		if pInfo.nWords <= 1 {
			m64 := pInfo.origToMask64[origIdx]
			for cm := valMask64 &^ m64; cm != 0; cm &= cm - 1 {
				sc += unitValByBit[bits.TrailingZeros64(cm)]
			}
			om64 := m64 &^ openMask64
			for om := om64; om != 0; om &= om - 1 {
				bitIdx := bits.TrailingZeros64(om)
				sc -= s3HorizonSum(&pInfo.advSuf[bitIdx], penGap, pInfo.advSLA[bitIdx]+1, alphaCong)
			}
			return sc, om64 != 0
		}
		m := &pInfo.origToMask[origIdx]
		var cm, om s3AdvMask
		if s3MaskAndNotPtr(valMask, m, &cm, pInfo.nWords) {
			for w := 0; w < pInfo.nWords; w++ {
				for word := cm[w]; word != 0; word &= word - 1 {
					sc += unitValByBit[(w<<6)+bits.TrailingZeros64(word)]
				}
			}
		}
		hasPen := s3MaskAndNotPtr(m, openMask, &om, pInfo.nWords)
		if hasPen {
			for w := 0; w < pInfo.nWords; w++ {
				for word := om[w]; word != 0; word &= word - 1 {
					bitIdx := (w << 6) + bits.TrailingZeros64(word)
					sc -= s3HorizonSum(&pInfo.advSuf[bitIdx], penGap, pInfo.advSLA[bitIdx]+1, alphaCong)
				}
			}
		}
		return sc, hasPen
	}

	// 3. Build array-indexed GlobalReqArray, deduplicate CSPs, and memoize component co-upgrades across deployments.
	gReqArr := buildS3GlobalReqArray(nAllPkgs, epByPkgID, pkgIDByEP, relsByPkgID, activeEcoMask)
	varByPkgIDScratch := make([]int, nAllPkgs)
	for i := range varByPkgIDScratch {
		varByPkgIDScratch[i] = -1
	}

	nDek := len(eligDepEcos)
	cspByDek := make([]*s3DepEcoCSP, nDek)
	dekIDFlat := make([]int, nElig*4)
	for i := range dekIDFlat {
		dekIDFlat[i] = -1
	}
	uniqueCSPs := make(map[string]*s3DepEcoCSP, min(nDek, 256))
	compTxMemo := make(map[string][]s3CachedCompTx, 256)

	plainTxs := make([]s3DepTransaction, 0, 512)
	hbBySig := make(map[string]*s3HyperBundle, 128)
	allDepTxs := make([][]s3DepTransaction, nDek)

	var surplusPlainTxs []s3DepTransaction
	var surplusHBBySig map[string]*s3HyperBundle
	var rideAlongAccTxs [][]s3DepTransaction
	if hasAnyExpiringAcc {
		surplusPlainTxs = make([]s3DepTransaction, 0, 64)
		surplusHBBySig = make(map[string]*s3HyperBundle, 32)
		rideAlongAccTxs = make([][]s3DepTransaction, nDek)
	}

	getOrCreateHB := func(hMap map[string]*s3HyperBundle, eco, sig string, moves []s3PkgMove) *s3HyperBundle {
		hb, ok := hMap[sig]
		if !ok {
			hb = &s3HyperBundle{eco: eco, sig: sig, moves: moves}
			hMap[sig] = hb
		}
		return hb
	}

	emitCachedTx := func(dekID int, did, eco string, csp *s3DepEcoCSP, cTx *s3CachedCompTx, gain float64) {
		tx := s3DepTransaction{
			did:   did,
			dekID: dekID,
			eco:   eco,
			moves: cTx.moves,
			sig:   cTx.sig,
			gain:  gain,
		}
		if csp == cTx.srcCSP && csp.canFast64 && len(cTx.moves) <= 4 {
			tx.moveVars4 = cTx.moveVars4
			tx.moveVis4 = cTx.moveVis4
			tx.compMask32 = cTx.compMask32
			tx.moveMask32 = cTx.moveMask32
		} else if csp.canFast64 && len(cTx.moves) <= 4 {
			for idx, mv := range cTx.moves {
				uVar := csp.pkgToVar[mv.pkg]
				uVi := csp.findViByOrig(uVar, mv.origIdx)
				tx.moveVars4[idx] = uint8(uVar)
				tx.moveVis4[idx] = uint8(uVi)
				tx.moveMask32 |= uint32(1) << uint(uVar)
				if idx == 0 {
					tx.compMask32 = csp.compMask32[uVar]
				}
			}
		} else {
			nMv := len(cTx.moves)
			tx.moveVars = make([]int, nMv)
			tx.moveVis = make([]int, nMv)
			for idx, mv := range cTx.moves {
				uVar := csp.pkgToVar[mv.pkg]
				uVi := csp.findViByOrig(uVar, mv.origIdx)
				tx.moveVars[idx] = uVar
				tx.moveVis[idx] = uVi
				if csp.canFast64 {
					tx.moveMask32 |= uint32(1) << uint(uVar)
					if idx == 0 {
						tx.compMask32 = csp.compMask32[uVar]
					}
				}
			}
		}
		if !cTx.isSurplus {
			if eco == EcoPlain {
				plainTxs = append(plainTxs, tx)
			} else {
				allDepTxs[dekID] = append(allDepTxs[dekID], tx)
				cTx.hb.txs = append(cTx.hb.txs, tx)
			}
		} else {
			if eco == EcoPlain {
				surplusPlainTxs = append(surplusPlainTxs, tx)
			} else {
				cTx.surpHB.txs = append(cTx.surpHB.txs, tx)
				if cTx.zeroPenalty {
					rideAlongAccTxs[dekID] = append(rideAlongAccTxs[dekID], tx)
				}
			}
		}
	}

	var sigBuf [512]byte
	var keyBuf [512]byte

	for dekID, dek := range eligDepEcos {
		dIdx := dek.depIdx
		eIdx := dek.eIdx
		dekIDFlat[dIdx*4+eIdx] = dekID
		meta := &eligList[dIdx]
		runPkgs := meta.ecoPkgs[eIdx]
		sb := appendS3RunPkgsCSPSig(sigBuf[:0], dek.eco, runPkgs)
		csp, ok := uniqueCSPs[string(sb)]
		if !ok {
			csp = newS3DepEcoCSPFromRunPkgs(dek.eco, runPkgs, meta.depPkgs, relsByPkgID, gReqArr, varByPkgIDScratch)
			uniqueCSPs[string(sb)] = csp
		}
		cspByDek[dekID] = csp
		crit := float64(meta.crit)
		g1c := min(s3EvalHorizon, meta.gap)
		g2c := min(s3EvalHorizon, max(g1c, meta.gap2))
		pRaw := float64(meta.pBucket) / 50.0
		pRetry := pRaw
		if cmuGate <= 0.0 {
			pRetry = min(0.08, 0.4*pRaw)
		}
		cmu := 1.0 - 0.50*cmuGate*pRaw
		w1 := pRetry + (1.0-pRetry)*alphaCong
		p2 := pRetry * pRetry
		w2 := p2 + (1.0-p2)*alphaCong
		depBase := dIdx * nAllPkgs

		for _, comp := range csp.compPkgs {
			compHasActionable := false
			for _, u := range comp {
				if depPkgFlagsFlat[depBase+csp.pkgIDs[u]] != 0 {
					compHasActionable = true
					break
				}
			}
			if !compHasActionable {
				continue
			}

			// Fast path for 1-package standalone components!
			if len(comp) == 1 {
				i := comp[0]
				nVals := len(csp.valOrigIdx[i])
				if nVals <= 1 {
					continue
				}
				pid := csp.pkgIDs[i]
				pInfo := pkgInfosByID[pid]
				if pInfo == nil || pInfo.nAdvs == 0 {
					continue
				}
				pName := csp.pkgs[i]
				hasExpAcc := (depPkgFlagsFlat[depBase+pid] & s4FlagHasExpAcc) != 0
				var valPrimBuf [64]float64
				var valSurpBuf [64]float64
				var unitValPrim []float64
				var unitValSurp []float64
				if pInfo.nAdvs <= 64 {
					unitValPrim = valPrimBuf[:pInfo.nAdvs]
					if hasExpAcc {
						unitValSurp = valSurpBuf[:pInfo.nAdvs]
					}
				} else {
					unitValPrim = make([]float64, pInfo.nAdvs)
					if hasExpAcc {
						unitValSurp = make([]float64, pInfo.nAdvs)
					}
				}
				var openMask64, primMask64, surpMask64 uint64
				var openMask, primMask, surpMask s3AdvMask
				for cur := headFlat[depBase+pid]; cur != 0; cur = nextExp[cur-1] {
					idxE := cur - 1
					j, okAdv := lookupAdvBit(pInfo, in.OpenExposures[idxE].AdvisoryID)
					if !okAdv {
						continue
					}
					if pInfo.nWords <= 1 {
						openMask64 |= uint64(1) << uint(j)
					} else {
						openMask.setBit(j)
					}
					split := int(expSplit[idxE])
					accEnd := int(expAccEnd[idxE])
					suf := &pInfo.advSuf[j]
					if accEnd == 0 {
						if pInfo.nWords <= 1 {
							primMask64 |= uint64(1) << uint(j)
						} else {
							primMask.setBit(j)
						}
						v0 := s4IntervalHorizonSum(suf, 0, g1c, split)
						v1 := w1 * s4IntervalHorizonSum(suf, g1c, g2c, split)
						v2 := w2 * s4IntervalHorizonSum(suf, g2c, s3EvalHorizon, split)
						unitValPrim[j] = cmu * (v0 + v1 + v2)
					} else if accEnd < g2c {
						if accEnd < g1c && (hasTodayHeadroom || (g1c-accEnd) >= 5) {
							if pInfo.nWords <= 1 {
								primMask64 |= uint64(1) << uint(j)
							} else {
								primMask.setBit(j)
							}
							v0 := s4IntervalHorizonSum(suf, accEnd, g1c, split)
							v1 := w1 * s4IntervalHorizonSum(suf, g1c, g2c, split)
							scale := 0.70
							if hasTodayHeadroom {
								scale = 1.0
							}
							unitValPrim[j] = cmu * scale * (v0 + v1)
						}
						if unitValSurp != nil && totalUnaccOpen > 0 {
							if pInfo.nWords <= 1 {
								surpMask64 |= uint64(1) << uint(j)
							} else {
								surpMask.setBit(j)
							}
							v0s := s4IntervalHorizonSum(suf, accEnd, g1c, split)
							v1s := w1 * s4IntervalHorizonSum(suf, max(accEnd, g1c), g2c, split)
							v2s := w2 * s4IntervalHorizonSum(suf, max(accEnd, g2c), s3EvalHorizon, split)
							unitValSurp[j] = cmu * (v0s + v1s + v2s)
						}
					}
				}
				emitSingle := func(vi, origIdx int, sc float64, isSurp, zeroPen bool) {
					moves := []s3PkgMove{{pkg: pName, origIdx: origIdx, verStr: csp.valStr[i][vi]}}
					sig := formatS3MoveSig(dek.eco, moves)
					var hb, surpHB *s3HyperBundle
					if dek.eco != EcoPlain {
						if !isSurp {
							hb = getOrCreateHB(hbBySig, dek.eco, sig, moves)
						} else {
							surpHB = getOrCreateHB(surplusHBBySig, dek.eco, sig, moves)
						}
					}
					cTx := s3CachedCompTx{
						moves:       moves,
						sig:         sig,
						unitGain:    sc / crit,
						hb:          hb,
						surpHB:      surpHB,
						srcCSP:      csp,
						isSurplus:   isSurp,
						zeroPenalty: zeroPen,
					}
					if csp.canFast64 {
						cTx.moveVars4[0] = uint8(i)
						cTx.moveVis4[0] = uint8(vi)
						cTx.compMask32 = csp.compMask32[i]
						cTx.moveMask32 = uint32(1) << uint(i)
					}
					emitCachedTx(dekID, meta.did, dek.eco, csp, &cTx, sc)
				}
				if pInfo.nWords <= 1 {
					var seen64Buf [16]uint64
					seen64 := seen64Buf[:0]
					for vi := 1; vi < nVals; vi++ {
						origIdx := csp.valOrigIdx[i][vi]
						m64 := pInfo.origToMask64[origIdx]
						closesPrim := (primMask64 &^ m64) != 0
						closesSurp := (surpMask64 &^ m64) != 0
						if !closesPrim && !closesSurp {
							continue
						}
						isAnchor := pInfo.isFleetAnchor != nil && pInfo.isFleetAnchor[origIdx]
						dup := false
						for _, prev := range seen64 {
							if prev == m64 {
								dup = true
								break
							}
						}
						if !dup || isAnchor {
							if !dup {
								seen64 = append(seen64, m64)
							}
							emittedPrim := false
							if closesPrim {
								ug, _ := evalUnitVerGain(pInfo, origIdx, primMask64, nil, openMask64, nil, unitValPrim, g1c)
								if ug > 0.0 {
									emitSingle(vi, origIdx, crit*ug, false, false)
									emittedPrim = true
								}
							}
							if !emittedPrim && closesSurp && unitValSurp != nil {
								ug, hasPen := evalUnitVerGain(pInfo, origIdx, surpMask64, nil, openMask64, nil, unitValSurp, g1c)
								if ug > 0.0 {
									emitSingle(vi, origIdx, crit*ug, true, !hasPen)
								}
							}
						}
					}
				} else {
					seenAM := make([]s3AdvMask, 0, 8)
					for vi := 1; vi < nVals; vi++ {
						origIdx := csp.valOrigIdx[i][vi]
						m := &pInfo.origToMask[origIdx]
						closesPrim := s3HasAndNotPtr(&primMask, m, pInfo.nWords)
						closesSurp := unitValSurp != nil && s3HasAndNotPtr(&surpMask, m, pInfo.nWords)
						if !closesPrim && !closesSurp {
							continue
						}
						isAnchor := pInfo.isFleetAnchor != nil && pInfo.isFleetAnchor[origIdx]
						dup := false
						for k := range seenAM {
							if s3MaskEquals(&seenAM[k], m, pInfo.nWords) {
								dup = true
								break
							}
						}
						if !dup || isAnchor {
							if !dup {
								seenAM = append(seenAM, *m)
							}
							emittedPrim := false
							if closesPrim {
								ug, _ := evalUnitVerGain(pInfo, origIdx, 0, &primMask, 0, &openMask, unitValPrim, g1c)
								if ug > 0.0 {
									emitSingle(vi, origIdx, crit*ug, false, false)
									emittedPrim = true
								}
							}
							if !emittedPrim && closesSurp {
								ug, hasPen := evalUnitVerGain(pInfo, origIdx, 0, &surpMask, 0, &openMask, unitValSurp, g1c)
								if ug > 0.0 {
									emitSingle(vi, origIdx, crit*ug, true, !hasPen)
								}
							}
						}
					}
				}
				continue
			}

			// Multi-package coupled component: collision-free cross-deployment memoization!
			kb := append(keyBuf[:0], dek.eco...)
			kb = append(kb, '#')
			kb = strconv.AppendInt(kb, int64(g1c), 10)
			kb = append(kb, ',')
			kb = strconv.AppendInt(kb, int64(g2c), 10)
			kb = append(kb, ',')
			kb = strconv.AppendInt(kb, int64(meta.pBucket), 10)
			kb = append(kb, '#')
			kb = strconv.AppendInt(kb, int64(min(len(comp), in.Slots)), 10)
			kb = append(kb, '#')
			for _, u := range comp {
				pid := csp.pkgIDs[u]
				kb = append(kb, csp.pkgs[u]...)
				kb = append(kb, '=')
				kb = append(kb, csp.valStr[u][0]...)
				kb = append(kb, ':')
				head := headFlat[depBase+pid]
				if head != 0 {
					pInfo := pkgInfosByID[pid]
					if pInfo != nil {
						var pairBuf [16]uint32
						pairs := pairBuf[:0]
						for cur := head; cur != 0; cur = nextExp[cur-1] {
							idxE := cur - 1
							if j, okAdv := lookupAdvBit(pInfo, in.OpenExposures[idxE].AdvisoryID); okAdv {
								// Collision-free 32-bit packing: (advBit << 14) | (expSplit << 7) | expAccEnd
								pairs = append(pairs, (uint32(j)<<14)|(uint32(expSplit[idxE])<<7)|uint32(expAccEnd[idxE]))
							}
						}
						if len(pairs) > 1 {
							slices.Sort(pairs)
						}
						for _, pr := range pairs {
							kb = append(kb, byte(pr>>24), byte(pr>>16), byte(pr>>8), byte(pr), ',')
						}
					}
				}
				kb = append(kb, ';')
			}

			cachedTxs, hit := compTxMemo[string(kb)]
			if !hit {
				unitValPrimGains := make([][]float64, csp.m)
				varPrimMasks := make([]s3AdvMask, csp.m)
				varPrimMasks64 := make([]uint64, csp.m)
				varHasPrim := make([]bool, csp.m)

				var unitValSurpGains [][]float64
				var varSurpMasks []s3AdvMask
				var varSurpMasks64 []uint64
				var varHasSurp []bool
				var varNoPen [][]bool
				compHasSurp := false
				for _, u := range comp {
					if (depPkgFlagsFlat[depBase+csp.pkgIDs[u]] & s4FlagHasExpAcc) != 0 {
						compHasSurp = true
						break
					}
				}
				if compHasSurp {
					unitValSurpGains = make([][]float64, csp.m)
					varSurpMasks = make([]s3AdvMask, csp.m)
					varSurpMasks64 = make([]uint64, csp.m)
					varHasSurp = make([]bool, csp.m)
					varNoPen = make([][]bool, csp.m)
				}

				for _, u := range comp {
					nVals := len(csp.valOrigIdx[u])
					unitValPrimGains[u] = make([]float64, nVals)
					if compHasSurp {
						unitValSurpGains[u] = make([]float64, nVals)
						varNoPen[u] = make([]bool, nVals)
						varNoPen[u][0] = true
					}
					pid := csp.pkgIDs[u]
					pInfo := pkgInfosByID[pid]
					if pInfo == nil || pInfo.nAdvs == 0 {
						if compHasSurp {
							for vi := 1; vi < nVals; vi++ {
								varNoPen[u][vi] = true
							}
						}
						continue
					}
					var valPrimBuf [64]float64
					var valSurpBuf [64]float64
					var unitValPrim []float64
					var unitValSurp []float64
					if pInfo.nAdvs <= 64 {
						unitValPrim = valPrimBuf[:pInfo.nAdvs]
						if compHasSurp {
							unitValSurp = valSurpBuf[:pInfo.nAdvs]
						}
					} else {
						unitValPrim = make([]float64, pInfo.nAdvs)
						if compHasSurp {
							unitValSurp = make([]float64, pInfo.nAdvs)
						}
					}
					var openMask64, primMask64, surpMask64 uint64
					var openMask, primMask, surpMask s3AdvMask
					for cur := headFlat[depBase+pid]; cur != 0; cur = nextExp[cur-1] {
						idxE := cur - 1
						if j, okAdv := lookupAdvBit(pInfo, in.OpenExposures[idxE].AdvisoryID); okAdv {
							if pInfo.nWords <= 1 {
								openMask64 |= uint64(1) << uint(j)
							} else {
								openMask.setBit(j)
							}
							split := int(expSplit[idxE])
							accEnd := int(expAccEnd[idxE])
							suf := &pInfo.advSuf[j]
							if accEnd == 0 {
								if pInfo.nWords <= 1 {
									primMask64 |= uint64(1) << uint(j)
								} else {
									primMask.setBit(j)
								}
								v0 := s4IntervalHorizonSum(suf, 0, g1c, split)
								v1 := w1 * s4IntervalHorizonSum(suf, g1c, g2c, split)
								v2 := w2 * s4IntervalHorizonSum(suf, g2c, s3EvalHorizon, split)
								unitValPrim[j] = cmu * (v0 + v1 + v2)
							} else if accEnd < g2c {
								if accEnd < g1c && (hasTodayHeadroom || (g1c-accEnd) >= 5) {
									if pInfo.nWords <= 1 {
										primMask64 |= uint64(1) << uint(j)
									} else {
										primMask.setBit(j)
									}
									v0 := s4IntervalHorizonSum(suf, accEnd, g1c, split)
									v1 := w1 * s4IntervalHorizonSum(suf, g1c, g2c, split)
									scale := 0.70
									if hasTodayHeadroom {
										scale = 1.0
									}
									unitValPrim[j] = cmu * scale * (v0 + v1)
								}
								if compHasSurp && totalUnaccOpen > 0 {
									if pInfo.nWords <= 1 {
										surpMask64 |= uint64(1) << uint(j)
									} else {
										surpMask.setBit(j)
									}
									v0s := s4IntervalHorizonSum(suf, accEnd, g1c, split)
									v1s := w1 * s4IntervalHorizonSum(suf, max(accEnd, g1c), g2c, split)
									v2s := w2 * s4IntervalHorizonSum(suf, max(accEnd, g2c), s3EvalHorizon, split)
									unitValSurp[j] = cmu * (v0s + v1s + v2s)
								}
							}
						}
					}
					if pInfo.nWords <= 1 {
						varPrimMasks64[u] = primMask64
						varHasPrim[u] = (primMask64 != 0)
						if compHasSurp {
							varSurpMasks64[u] = surpMask64
							varHasSurp[u] = (surpMask64 != 0)
						}
					} else {
						varPrimMasks[u] = primMask
						varHasPrim[u] = !primMask.isZero(pInfo.nWords)
						if compHasSurp {
							varSurpMasks[u] = surpMask
							varHasSurp[u] = !surpMask.isZero(pInfo.nWords)
						}
					}
					for vi := 1; vi < nVals; vi++ {
						origIdx := csp.valOrigIdx[u][vi]
						ugP, hasPen := evalUnitVerGain(pInfo, origIdx, primMask64, &primMask, openMask64, &openMask, unitValPrim, g1c)
						unitValPrimGains[u][vi] = ugP
						if compHasSurp {
							ugS, _ := evalUnitVerGain(pInfo, origIdx, surpMask64, &surpMask, openMask64, &openMask, unitValSurp, g1c)
							unitValSurpGains[u][vi] = ugS
							varNoPen[u][vi] = !hasPen
						}
					}
				}

				seenCompSigs := make(map[string]struct{}, 8)
				solveCompForMode := func(isSurp bool, varHas []bool, masks64 []uint64, masks []s3AdvMask, valGains [][]float64) {
					recordCompSol := func(sol []s3PkgMove) (float64, float64, bool) {
						if len(sol) == 0 {
							return 0, 0, false
						}
						slices.SortFunc(sol, func(a, b s3PkgMove) int {
							return cmp.Compare(a.pkg, b.pkg)
						})
						unitGain := 0.0
						zeroPen := true
						for _, mv := range sol {
							uVar := csp.pkgToVar[mv.pkg]
							uVi := csp.findViByOrig(uVar, mv.origIdx)
							if uVi > 0 {
								unitGain += valGains[uVar][uVi]
								if isSurp && !varNoPen[uVar][uVi] {
									zeroPen = false
								}
							}
						}
						if cmuGate > 0.0 && len(sol) > 1 {
							unitGain *= math.Pow(0.96, float64(len(sol)-1))
						}
						eff := unitGain / max(0.5, float64(len(sol)))
						if unitGain > 0.0 {
							sig := formatS3MoveSig(dek.eco, sol)
							if _, dup := seenCompSigs[sig]; !dup {
								seenCompSigs[sig] = struct{}{}
								var hb, surpHB *s3HyperBundle
								if dek.eco != EcoPlain {
									if !isSurp {
										hb = getOrCreateHB(hbBySig, dek.eco, sig, sol)
									} else {
										surpHB = getOrCreateHB(surplusHBBySig, dek.eco, sig, sol)
									}
								}
								cTx := s3CachedCompTx{
									moves:       sol,
									sig:         sig,
									unitGain:    unitGain,
									hb:          hb,
									surpHB:      surpHB,
									srcCSP:      csp,
									isSurplus:   isSurp,
									zeroPenalty: zeroPen,
								}
								if csp.canFast64 && len(sol) <= 4 {
									for idx, mv := range sol {
										uVar := csp.pkgToVar[mv.pkg]
										uVi := csp.findViByOrig(uVar, mv.origIdx)
										cTx.moveVars4[idx] = uint8(uVar)
										cTx.moveVis4[idx] = uint8(uVi)
										cTx.moveMask32 |= uint32(1) << uint(uVar)
										if idx == 0 {
											cTx.compMask32 = csp.compMask32[uVar]
										}
									}
								}
								cachedTxs = append(cachedTxs, cTx)
							}
						}
						return eff, unitGain, true
					}

					for _, i := range comp {
						if !varHas[i] {
							continue
						}
						pInfo := pkgInfosByID[csp.pkgIDs[i]]
						nVals := len(csp.valOrigIdx[i])

						var candBuf [16]int
						candVis := candBuf[:0]
						allClosingBits := make([]uint64, csp.domWords(i))
						closingCount := 0

						if pInfo.nWords <= 1 {
							cMask64 := masks64[i]
							var seen64Buf [16]uint64
							seen64 := seen64Buf[:0]
							for vi := 1; vi < nVals; vi++ {
								origIdx := csp.valOrigIdx[i][vi]
								m64 := pInfo.origToMask64[origIdx]
								if (cMask64 &^ m64) != 0 {
									s3SetBit(allClosingBits, vi)
									closingCount++
									isAnchor := pInfo.isFleetAnchor != nil && pInfo.isFleetAnchor[origIdx]
									dup := false
									for _, prev := range seen64 {
										if prev == m64 {
											dup = true
											break
										}
									}
									if !dup || isAnchor {
										if !dup {
											seen64 = append(seen64, m64)
										}
										candVis = append(candVis, vi)
									}
								}
							}
						} else {
							cMask := &masks[i]
							seenAM := make([]s3AdvMask, 0, 8)
							for vi := 1; vi < nVals; vi++ {
								origIdx := csp.valOrigIdx[i][vi]
								m := &pInfo.origToMask[origIdx]
								if s3HasAndNotPtr(cMask, m, pInfo.nWords) {
									s3SetBit(allClosingBits, vi)
									closingCount++
									isAnchor := pInfo.isFleetAnchor != nil && pInfo.isFleetAnchor[origIdx]
									dup := false
									for k := range seenAM {
										if s3MaskEquals(&seenAM[k], m, pInfo.nWords) {
											dup = true
											break
										}
									}
									if !dup || isAnchor {
										if !dup {
											seenAM = append(seenAM, *m)
										}
										candVis = append(candVis, vi)
									}
								}
							}
						}
						if closingCount == 0 {
							continue
						}

						limitCand := min(4, len(candVis))
						hasCandBest := false
						bestCandA, bestCandB := -math.MaxFloat64, -math.MaxFloat64
						if csp.canFast64 {
							var testedExact uint64
							for k := 0; k < limitCand; k++ {
								rMask := uint64(1) << uint(candVis[k])
								sol, _, _, hitLim := csp.solveCoUpgrade64Fast(0, nil, nil, i, rMask, nil, in.Slots, s3ModeBestGain, valGains, 96, false, 0, 0)
								if !hitLim {
									testedExact |= rMask
								}
								if eff, ug, okSol := recordCompSol(sol); okSol {
									if !hasCandBest || eff > bestCandA || (eff == bestCandA && ug > bestCandB) {
										hasCandBest = true
										bestCandA, bestCandB = eff, ug
									}
								}
							}
							remClosing := allClosingBits[0] &^ testedExact
							if remClosing != 0 {
								sol, _, _, _ := csp.solveCoUpgrade64Fast(0, nil, nil, i, remClosing, nil, in.Slots, s3ModeBestGain, valGains, 96, hasCandBest, bestCandA, bestCandB)
								recordCompSol(sol)
							}
						} else {
							remBits := s3CloneBits(allClosingBits)
							for k := 0; k < limitCand; k++ {
								b := make([]uint64, csp.domWords(i))
								s3SetBit(b, candVis[k])
								sol, _, _, hitLim := csp.solveCoUpgradeMultiFast(nil, i, b, nil, in.Slots, s3ModeBestGain, valGains, 96, false, 0, 0)
								if !hitLim {
									s3ClearBit(remBits, candVis[k])
								}
								if eff, ug, okSol := recordCompSol(sol); okSol {
									if !hasCandBest || eff > bestCandA || (eff == bestCandA && ug > bestCandB) {
										hasCandBest = true
										bestCandA, bestCandB = eff, ug
									}
								}
							}
							if !s3IsZero(remBits) {
								sol, _, _, _ := csp.solveCoUpgradeMultiFast(nil, i, remBits, nil, in.Slots, s3ModeBestGain, valGains, 96, hasCandBest, bestCandA, bestCandB)
								recordCompSol(sol)
							}
						}
					}
				}

				solveCompForMode(false, varHasPrim, varPrimMasks64, varPrimMasks, unitValPrimGains)
				if compHasSurp {
					solveCompForMode(true, varHasSurp, varSurpMasks64, varSurpMasks, unitValSurpGains)
				}
				compTxMemo[string(kb)] = cachedTxs
			}

			for idx := range cachedTxs {
				emitCachedTx(dekID, meta.did, dek.eco, csp, &cachedTxs[idx], cachedTxs[idx].unitGain*crit)
			}
		}
	}

	// 4. Shared state & dynamic Submodular CELF Max-Heap runner across Passes 1 & 3.
	lockedMask64ByDek := make([]uint32, nDek)
	lockedVi64ByDek := make([][32]uint8, nDek)
	lockedMapByDek := make([]map[string]int, nDek)
	activeSharedSlots := make(map[s3SharedIdxKey]struct{}, in.Slots*2)
	plainSlots := 0
	upgrades := make([]Upgrade, 0, in.Slots*4)
	genByEco := make(map[string]int, 4)

	recordLockedMove := func(dekID int, csp *s3DepEcoCSP, uVar, uVi int, pkg string, origIdx int) {
		if csp.canFast64 {
			lockedMask64ByDek[dekID] |= uint32(1) << uint(uVar)
			lockedVi64ByDek[dekID][uVar] = uint8(uVi)
			return
		}
		locked := lockedMapByDek[dekID]
		if locked == nil {
			locked = make(map[string]int, 4)
			lockedMapByDek[dekID] = locked
		}
		locked[pkg] = origIdx
	}

	canApplyTx := func(tx *s3DepTransaction) bool {
		dekID := tx.dekID
		csp := cspByDek[dekID]
		if csp.canFast64 {
			lMask := lockedMask64ByDek[dekID]
			if (lMask & tx.compMask32) == 0 {
				return true
			}
			if (lMask & tx.moveMask32) != 0 {
				return false
			}
			chosen := lockedVi64ByDek[dekID]
			for idx := range tx.moves {
				chosen[tx.varAt(idx)] = uint8(tx.viAt(idx))
			}
			comp := csp.compOf[tx.varAt(0)]
			for _, i := range comp {
				vi := int(chosen[i])
				for _, ed := range csp.edges[i] {
					if ed.j <= i {
						continue
					}
					vj := int(chosen[ed.j])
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
		locked := lockedMapByDek[dekID]
		if len(locked) == 0 {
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

	runCELFPool := func(pTxs []s3DepTransaction, hMap map[string]*s3HyperBundle) {
		if (plainSlots+len(activeSharedSlots)) >= in.Slots || (len(pTxs) == 0 && len(hMap) == 0) {
			return
		}
		hbList := make([]*s3HyperBundle, 0, len(hMap))
		for _, hb := range hMap {
			hbList = append(hbList, hb)
		}
		slices.SortFunc(hbList, func(a, b *s3HyperBundle) int {
			return cmp.Compare(a.sig, b.sig)
		})

		celfHeap := make(s3CELFHeap, 0, len(pTxs)+len(hbList))
		for idx, tx := range pTxs {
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
				for i := range hb.txs {
					if canApplyTx(&hb.txs[i]) {
						totG += hb.txs[i].gain
					}
				}
				if totG <= 0.0 {
					continue
				}
				incSlots := 0
				for _, mv := range hb.moves {
					if _, active := activeSharedSlots[s3SharedIdxKey{eco: hb.eco, pkg: mv.pkg, origIdx: mv.origIdx}]; !active {
						incSlots++
					}
				}
				eff := totG / max(0.25, float64(incSlots))
				celfHeap = append(celfHeap, s3CELFItem{
					eff:     eff,
					totGain: totG,
					tieType: 0,
					eco:     hb.eco,
					tieKey:  hb.sig,
					idx:     idx,
					stamp:   genByEco[hb.eco],
				})
			}
		}
		heap.Init(&celfHeap)

		for len(celfHeap) > 0 {
			remSlots := in.Slots - (plainSlots + len(activeSharedSlots))
			if remSlots <= 0 {
				break
			}
			item := heap.Pop(&celfHeap).(s3CELFItem)
			if item.tieType == 1 {
				tx := &pTxs[item.idx]
				if len(tx.moves) > remSlots || !canApplyTx(tx) {
					continue
				}
				csp := cspByDek[tx.dekID]
				for idx, mv := range tx.moves {
					recordLockedMove(tx.dekID, csp, tx.varAt(idx), tx.viAt(idx), mv.pkg, mv.origIdx)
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
						csp := cspByDek[tx.dekID]
						for idx, mv := range tx.moves {
							recordLockedMove(tx.dekID, csp, tx.varAt(idx), tx.viAt(idx), mv.pkg, mv.origIdx)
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
					newShared := false
					for _, mv := range hb.moves {
						sk := s3SharedIdxKey{eco: hb.eco, pkg: mv.pkg, origIdx: mv.origIdx}
						if _, existed := activeSharedSlots[sk]; !existed {
							activeSharedSlots[sk] = struct{}{}
							newShared = true
						}
					}
					if newShared {
						genByEco[hb.eco]++
					}
				}
			}
		}
	}

	runFreeRideAlongs := func(depTxsByDek [][]s3DepTransaction) {
		if len(activeSharedSlots) == 0 || len(depTxsByDek) == 0 {
			return
		}
		for dekID, dek := range eligDepEcos {
			if dek.eco == EcoPlain {
				continue
			}
			txs := depTxsByDek[dekID]
			if len(txs) == 0 {
				continue
			}
			slices.SortFunc(txs, func(a, b s3DepTransaction) int {
				if a.gain != b.gain {
					return cmp.Compare(b.gain, a.gain)
				}
				return cmp.Compare(a.sig, b.sig)
			})
			csp := cspByDek[dekID]
			did := eligList[dek.depIdx].did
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
					for idx, mv := range tx.moves {
						recordLockedMove(dekID, csp, tx.varAt(idx), tx.viAt(idx), mv.pkg, mv.origIdx)
						upgrades = append(upgrades, Upgrade{
							DeploymentID: did,
							Ecosystem:    dek.eco,
							Package:      mv.pkg,
							Version:      mv.verStr,
						})
					}
				}
			}
		}
	}

	// Pass 1: Primary CELF (Unaccepted + Imminent Pre-Window/Pre-Freeze Cliffs) & 0-Slot Shared Ride-Alongs.
	runCELFPool(plainTxs, hbBySig)
	runFreeRideAlongs(allDepTxs)

	// Pass 2: Exhaustive Exact Stage 4 Rule 4 Completion Pass (strictly over exposures NOT accepted on in.Day).
	if (plainSlots + len(activeSharedSlots)) < in.Slots {
		type weightedDepPkg struct {
			maxWeight   int64
			did         string
			eco         string
			pkg         string
			dekID       int
			rVar        int
			closingBits []uint64
		}

		isPkgLocked := func(dekID int, csp *s3DepEcoCSP, uVar int, pkg string) bool {
			if csp.canFast64 {
				return (lockedMask64ByDek[dekID] & (uint32(1) << uint(uVar))) != 0
			}
			if m := lockedMapByDek[dekID]; m != nil {
				_, ok := m[pkg]
				return ok
			}
			return false
		}

		remPairs := make([]weightedDepPkg, 0, 256)
		for dekID, dek := range eligDepEcos {
			csp := cspByDek[dekID]
			meta := &eligList[dek.depIdx]
			depBase := dek.depIdx * nAllPkgs
			for rVar, pid := range csp.pkgIDs {
				if (depPkgFlagsFlat[depBase+pid] & s4FlagHasUnacc) == 0 {
					continue
				}
				head := headFlat[depBase+pid]
				if head == 0 || len(csp.valOrigIdx[rVar]) <= 1 || isPkgLocked(dekID, csp, rVar, csp.pkgs[rVar]) {
					continue
				}
				pInfo := pkgInfosByID[pid]
				var maxW int64
				var cMask64 uint64
				var cMask s3AdvMask
				for cur := head; cur != 0; cur = nextExp[cur-1] {
					idxE := cur - 1
					if expAccEnd[idxE] != 0 {
						continue
					}
					e := &in.OpenExposures[idxE]
					adv, okAdv := in.Advisories[e.AdvisoryID]
					if !okAdv || adv.WithdrawnDay != nil {
						continue
					}
					w := ComputeExposureWeight(meta.crit, adv.Severity, adv.ExploitedDay, e.FixBy, in.Day)
					if w > maxW {
						maxW = w
					}
					if pInfo != nil {
						if j, okAdv := lookupAdvBit(pInfo, e.AdvisoryID); okAdv {
							if pInfo.nWords <= 1 {
								cMask64 |= uint64(1) << uint(j)
							} else {
								cMask.setBit(j)
							}
						}
					}
				}

				closingBits := make([]uint64, csp.domWords(rVar))
				hasClose := false
				nVals := len(csp.valOrigIdx[rVar])
				if pInfo != nil {
					if pInfo.nWords <= 1 {
						for vi := 1; vi < nVals; vi++ {
							if (cMask64 &^ pInfo.origToMask64[csp.valOrigIdx[rVar][vi]]) != 0 {
								s3SetBit(closingBits, vi)
								hasClose = true
							}
						}
					} else {
						for vi := 1; vi < nVals; vi++ {
							if s3HasAndNotPtr(&cMask, &pInfo.origToMask[csp.valOrigIdx[rVar][vi]], pInfo.nWords) {
								s3SetBit(closingBits, vi)
								hasClose = true
							}
						}
					}
				} else {
					for vi := 1; vi < nVals; vi++ {
						vCand := csp.valVer[rVar][vi]
						for cur := head; cur != 0; cur = nextExp[cur-1] {
							if expAccEnd[cur-1] != 0 {
								continue
							}
							e := &in.OpenExposures[cur-1]
							adv, okAdv := in.Advisories[e.AdvisoryID]
							if !okAdv || adv.WithdrawnDay != nil {
								continue
							}
							if !adv.MatchesVersion(vCand) {
								s3SetBit(closingBits, vi)
								hasClose = true
								break
							}
						}
					}
				}
				if !hasClose {
					continue
				}

				remPairs = append(remPairs, weightedDepPkg{
					maxWeight:   maxW,
					did:         meta.did,
					eco:         dek.eco,
					pkg:         csp.pkgs[rVar],
					dekID:       dekID,
					rVar:        rVar,
					closingBits: closingBits,
				})
			}
		}

		if len(remPairs) > 0 {
			slices.SortFunc(remPairs, func(a, b weightedDepPkg) int {
				if a.maxWeight != b.maxWeight {
					return cmp.Compare(b.maxWeight, a.maxWeight)
				}
				if c := cmp.Compare(a.did, b.did); c != 0 {
					return c
				}
				if c := cmp.Compare(a.eco, b.eco); c != 0 {
					return c
				}
				return cmp.Compare(a.pkg, b.pkg)
			})

			failedStep6MaxRem := make(map[string]int, 128)

			for (plainSlots + len(activeSharedSlots)) < in.Slots {
				progressed := false
				for idx := range remPairs {
					remSlots := in.Slots - (plainSlots + len(activeSharedSlots))
					if remSlots <= 0 {
						break
					}
					wp := &remPairs[idx]
					csp := cspByDek[wp.dekID]
					if isPkgLocked(wp.dekID, csp, wp.rVar, wp.pkg) {
						continue
					}

					ecoSGen := genByEco[wp.eco]
					mb := appendS3DepStateSigFast(
						keyBuf[:0],
						csp,
						wp.rVar,
						lockedMask64ByDek[wp.dekID],
						&lockedVi64ByDek[wp.dekID],
						lockedMapByDek[wp.dekID],
						wp.closingBits,
						ecoSGen,
					)
					if prevFailedRem, seen := failedStep6MaxRem[string(mb)]; seen && remSlots <= prevFailedRem {
						continue
					}

					var sol []s3PkgMove
					var hitLim bool
					if csp.canFast64 {
						sol, _, _, hitLim = csp.solveCoUpgrade64Fast(
							lockedMask64ByDek[wp.dekID],
							&lockedVi64ByDek[wp.dekID],
							nil,
							wp.rVar,
							wp.closingBits[0],
							activeSharedSlots,
							remSlots,
							s3ModeFewestUpgrades,
							nil,
							2048,
							false,
							0,
							0,
						)
					} else {
						sol, _, _, hitLim = csp.solveCoUpgradeMultiFast(
							lockedMapByDek[wp.dekID],
							wp.rVar,
							wp.closingBits,
							activeSharedSlots,
							remSlots,
							s3ModeFewestUpgrades,
							nil,
							2048,
							false,
							0,
							0,
						)
					}

					if len(sol) > 0 {
						for _, mv := range sol {
							uVar := csp.pkgToVar[mv.pkg]
							uVi := csp.findViByOrig(uVar, mv.origIdx)
							recordLockedMove(wp.dekID, csp, uVar, uVi, mv.pkg, mv.origIdx)
							if wp.eco == EcoPlain {
								plainSlots++
							} else {
								sk := s3SharedIdxKey{eco: wp.eco, pkg: mv.pkg, origIdx: mv.origIdx}
								if _, existed := activeSharedSlots[sk]; !existed {
									activeSharedSlots[sk] = struct{}{}
									genByEco[wp.eco]++
								}
							}
							upgrades = append(upgrades, Upgrade{
								DeploymentID: wp.did,
								Ecosystem:    wp.eco,
								Package:      mv.pkg,
								Version:      mv.verStr,
							})
						}
						progressed = true
						if (plainSlots + len(activeSharedSlots)) >= in.Slots {
							break
						}
					} else if !hitLim {
						failedStep6MaxRem[string(mb)] = remSlots
					}
				}
				if !progressed {
					break
				}
			}
		}
	}

	// Pass 3: Post-Rule-4 0-Slot Ride-Alongs & Surplus-Slot CELF Pre-Patching of Expiring Accepted Exposures.
	if hasAnyExpiringAcc {
		runFreeRideAlongs(rideAlongAccTxs)
		if (plainSlots + len(activeSharedSlots)) < in.Slots {
			runCELFPool(surplusPlainTxs, surplusHBBySig)
			runFreeRideAlongs(rideAlongAccTxs)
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
