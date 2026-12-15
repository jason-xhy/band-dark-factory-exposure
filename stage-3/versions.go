package main

import (
	"cmp"
	"fmt"
	"strconv"
	"strings"
)

const (
	EcoPlain = "plain"
	EcoWren  = "wren"
	EcoHeron = "heron"
	EcoCrane = "crane"

	maxVersionChars = 64
)

func IsValidEcosystem(s string) bool {
	return s == EcoPlain || s == EcoWren || s == EcoHeron || s == EcoCrane
}

type wrenIdent struct {
	isNumeric bool
	num       int64
	str       string
}

type craneRun struct {
	nonDigit string
	num      int64
}

// Version represents a parsed, validated version in one of the four Stage 2 ecosystems:
// plain, wren, heron, or crane.
type Version struct {
	Ecosystem string
	Raw       string
	canon     string

	// plain & wren core MAJOR.MINOR.PATCH; heron epoch & 5-part padded release; crane epoch
	epoch int64
	nums  [5]int64

	// wren pre-release
	hasPre bool
	wrenP  []wrenIdent

	// heron suffix: .dev (-4) < a (-3) < b (-2) < rc (-1) < none (0) < .post (+1)
	heronSuffixRank int
	heronSuffixNum  int64

	// crane parsed runs
	craneUp  []craneRun
	craneRev []craneRun
}

// CanonKey returns a canonical equivalence key within v.Ecosystem such that
// a.CanonKey() == b.CanonKey() if and only if a.Compare(b) == 0.
func (v Version) CanonKey() string {
	return v.canon
}

func (v Version) String() string {
	return v.Raw
}

// parseStrictNumber parses a Stage 2 "number": decimal non-negative integer,
// 1..9 digits, no leading zero except "0" itself.
func parseStrictNumber(s string) (int64, bool) {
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

// ParseVersion parses a plain version (kept as helper for Stage-1 import and plain defaults).
func ParseVersion(s string) (Version, error) {
	return ParseEcoVersion(EcoPlain, s)
}

// ParseEcoVersion strictly validates and parses version text s in the given ecosystem.
func ParseEcoVersion(eco, s string) (Version, error) {
	if len(s) == 0 || len(s) > maxVersionChars {
		return Version{}, fmt.Errorf("version length %d out of range 1..64", len(s))
	}
	switch eco {
	case EcoPlain:
		return parsePlainVersion(s)
	case EcoWren:
		return parseWrenVersion(s)
	case EcoHeron:
		return parseHeronVersion(s)
	case EcoCrane:
		return parseCraneVersion(s)
	default:
		return Version{}, fmt.Errorf("unknown ecosystem %q", eco)
	}
}

func parseThreeNumbers(s string) (int64, int64, int64, bool) {
	first := strings.IndexByte(s, '.')
	if first <= 0 {
		return 0, 0, 0, false
	}
	rest := s[first+1:]
	second := strings.IndexByte(rest, '.')
	if second <= 0 {
		return 0, 0, 0, false
	}
	p1 := s[:first]
	p2 := rest[:second]
	p3 := rest[second+1:]
	if strings.IndexByte(p3, '.') >= 0 {
		return 0, 0, 0, false
	}
	maj, ok1 := parseStrictNumber(p1)
	min, ok2 := parseStrictNumber(p2)
	pat, ok3 := parseStrictNumber(p3)
	if !ok1 || !ok2 || !ok3 {
		return 0, 0, 0, false
	}
	return maj, min, pat, true
}

func parsePlainVersion(s string) (Version, error) {
	maj, min, pat, ok := parseThreeNumbers(s)
	if !ok {
		return Version{}, fmt.Errorf("invalid plain version %q", s)
	}
	return Version{
		Ecosystem: EcoPlain,
		Raw:       s,
		canon:     s,
		nums:      [5]int64{maj, min, pat, 0, 0},
	}, nil
}

func isWrenIdentChar(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '-'
}

func isAllDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}

func parseWrenVersion(s string) (Version, error) {
	coreAndPre := s
	if plus := strings.IndexByte(s, '+'); plus >= 0 {
		coreAndPre = s[:plus]
		buildStr := s[plus+1:]
		if len(buildStr) == 0 {
			return Version{}, fmt.Errorf("empty build metadata in wren version %q", s)
		}
		// Validate dot-separated build identifiers ([0-9A-Za-z-]+ each).
		segStart := 0
		for i := 0; i <= len(buildStr); i++ {
			if i == len(buildStr) || buildStr[i] == '.' {
				seg := buildStr[segStart:i]
				if len(seg) == 0 {
					return Version{}, fmt.Errorf("empty build identifier in wren version %q", s)
				}
				for j := 0; j < len(seg); j++ {
					if !isWrenIdentChar(seg[j]) {
						return Version{}, fmt.Errorf("invalid build char in wren version %q", s)
					}
				}
				segStart = i + 1
			}
		}
	}

	coreStr := coreAndPre
	var hasPre bool
	var preIdents []wrenIdent
	if dash := strings.IndexByte(coreAndPre, '-'); dash >= 0 {
		coreStr = coreAndPre[:dash]
		preStr := coreAndPre[dash+1:]
		if len(preStr) == 0 {
			return Version{}, fmt.Errorf("empty pre-release in wren version %q", s)
		}
		hasPre = true
		segStart := 0
		for i := 0; i <= len(preStr); i++ {
			if i == len(preStr) || preStr[i] == '.' {
				seg := preStr[segStart:i]
				if len(seg) == 0 {
					return Version{}, fmt.Errorf("empty pre-release identifier in wren version %q", s)
				}
				for j := 0; j < len(seg); j++ {
					if !isWrenIdentChar(seg[j]) {
						return Version{}, fmt.Errorf("invalid pre-release char in wren version %q", s)
					}
				}
				if isAllDigits(seg) {
					num, ok := parseStrictNumber(seg)
					if !ok {
						return Version{}, fmt.Errorf("invalid numeric pre-release identifier %q in %q", seg, s)
					}
					preIdents = append(preIdents, wrenIdent{isNumeric: true, num: num})
				} else {
					preIdents = append(preIdents, wrenIdent{isNumeric: false, str: seg})
				}
				segStart = i + 1
			}
		}
	}

	maj, min, pat, ok := parseThreeNumbers(coreStr)
	if !ok {
		return Version{}, fmt.Errorf("invalid core in wren version %q", s)
	}

	return Version{
		Ecosystem: EcoWren,
		Raw:       s,
		canon:     coreAndPre,
		nums:      [5]int64{maj, min, pat, 0, 0},
		hasPre:    hasPre,
		wrenP:     preIdents,
	}, nil
}

func consumeHeronNumberPrefix(s string) (int64, int, bool) {
	k := 0
	for k < len(s) && s[k] >= '0' && s[k] <= '9' {
		k++
	}
	if k == 0 || k > 9 {
		return 0, 0, false
	}
	val, ok := parseStrictNumber(s[:k])
	if !ok {
		return 0, 0, false
	}
	return val, k, true
}

func parseHeronVersion(s string) (Version, error) {
	var epoch int64
	rest := s
	if bang := strings.IndexByte(s, '!'); bang >= 0 {
		ep, ok := parseStrictNumber(s[:bang])
		if !ok {
			return Version{}, fmt.Errorf("invalid epoch in heron version %q", s)
		}
		epoch = ep
		rest = s[bang+1:]
	}
	if len(rest) == 0 {
		return Version{}, fmt.Errorf("missing release in heron version %q", s)
	}

	var rel [5]int64
	v0, c0, ok := consumeHeronNumberPrefix(rest)
	if !ok {
		return Version{}, fmt.Errorf("invalid release start in heron version %q", s)
	}
	rel[0] = v0
	relCount := 1
	rem := rest[c0:]

	suffixRank := 0
	var suffixNum int64
	parsedSuffix := false

	for len(rem) > 0 && rem[0] == '.' {
		if strings.HasPrefix(rem, ".post") {
			n, ok := parseStrictNumber(rem[5:])
			if !ok {
				return Version{}, fmt.Errorf("invalid .post suffix in heron version %q", s)
			}
			suffixRank = 1
			suffixNum = n
			rem = ""
			parsedSuffix = true
			break
		}
		if strings.HasPrefix(rem, ".dev") {
			n, ok := parseStrictNumber(rem[4:])
			if !ok {
				return Version{}, fmt.Errorf("invalid .dev suffix in heron version %q", s)
			}
			suffixRank = -4
			suffixNum = n
			rem = ""
			parsedSuffix = true
			break
		}
		if relCount >= 5 {
			return Version{}, fmt.Errorf("more than 5 release segments in heron version %q", s)
		}
		rem = rem[1:]
		vi, ci, ok := consumeHeronNumberPrefix(rem)
		if !ok {
			return Version{}, fmt.Errorf("invalid release segment in heron version %q", s)
		}
		rel[relCount] = vi
		relCount++
		rem = rem[ci:]
	}

	if !parsedSuffix && len(rem) > 0 {
		switch {
		case strings.HasPrefix(rem, "rc"):
			n, ok := parseStrictNumber(rem[2:])
			if !ok {
				return Version{}, fmt.Errorf("invalid rc suffix in heron version %q", s)
			}
			suffixRank = -1
			suffixNum = n
		case rem[0] == 'a':
			n, ok := parseStrictNumber(rem[1:])
			if !ok {
				return Version{}, fmt.Errorf("invalid a suffix in heron version %q", s)
			}
			suffixRank = -3
			suffixNum = n
		case rem[0] == 'b':
			n, ok := parseStrictNumber(rem[1:])
			if !ok {
				return Version{}, fmt.Errorf("invalid b suffix in heron version %q", s)
			}
			suffixRank = -2
			suffixNum = n
		default:
			return Version{}, fmt.Errorf("invalid trailing text %q in heron version %q", rem, s)
		}
	}

	// Build compact canonical key without fmt.Sprintf overhead.
	cb := make([]byte, 0, 40)
	cb = strconv.AppendInt(cb, epoch, 10)
	cb = append(cb, '!')
	for i := 0; i < 5; i++ {
		if i > 0 {
			cb = append(cb, '.')
		}
		cb = strconv.AppendInt(cb, rel[i], 10)
	}
	cb = append(cb, ':')
	cb = strconv.AppendInt(cb, int64(suffixRank), 10)
	cb = append(cb, ':')
	cb = strconv.AppendInt(cb, suffixNum, 10)

	return Version{
		Ecosystem:       EcoHeron,
		Raw:             s,
		canon:           string(cb),
		epoch:           epoch,
		nums:            rel,
		heronSuffixRank: suffixRank,
		heronSuffixNum:  suffixNum,
	}, nil
}

func isValidCraneNonDigit(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '.' || c == '+' || c == '~'
}

func parseCraneRuns(part string) ([]craneRun, []byte, bool) {
	if len(part) == 0 {
		return nil, nil, false
	}
	runs := make([]craneRun, 0, 4)
	cb := make([]byte, 0, len(part)+4)
	i := 0
	for i < len(part) {
		ndStart := i
		for i < len(part) && (part[i] < '0' || part[i] > '9') {
			if !isValidCraneNonDigit(part[i]) {
				return nil, nil, false
			}
			i++
		}
		nd := part[ndStart:i]

		dStart := i
		for i < len(part) && part[i] >= '0' && part[i] <= '9' {
			i++
		}
		dLen := i - dStart
		if dLen > 9 {
			return nil, nil, false
		}
		var num int64
		for k := dStart; k < i; k++ {
			num = num*10 + int64(part[k]-'0')
		}

		runs = append(runs, craneRun{nonDigit: nd, num: num})
		cb = append(cb, nd...)
		cb = strconv.AppendInt(cb, num, 10)
	}
	return runs, cb, true
}

func parseCraneVersion(s string) (Version, error) {
	var epoch int64
	rest := s
	if colon := strings.IndexByte(s, ':'); colon >= 0 {
		ep, ok := parseStrictNumber(s[:colon])
		if !ok {
			return Version{}, fmt.Errorf("invalid epoch in crane version %q", s)
		}
		epoch = ep
		rest = s[colon+1:]
	}

	upStr := rest
	revStr := "0"
	if dash := strings.IndexByte(rest, '-'); dash >= 0 {
		upStr = rest[:dash]
		revStr = rest[dash+1:]
	}

	if len(upStr) == 0 || upStr[0] < '0' || upStr[0] > '9' {
		return Version{}, fmt.Errorf("crane upstream must start with digit in %q", s)
	}
	upRuns, upCanon, ok := parseCraneRuns(upStr)
	if !ok {
		return Version{}, fmt.Errorf("invalid crane upstream in %q", s)
	}
	revRuns, revCanon, ok := parseCraneRuns(revStr)
	if !ok {
		return Version{}, fmt.Errorf("invalid crane revision in %q", s)
	}

	cb := make([]byte, 0, 12+len(upCanon)+len(revCanon))
	cb = strconv.AppendInt(cb, epoch, 10)
	cb = append(cb, ':')
	cb = append(cb, upCanon...)
	cb = append(cb, '-')
	cb = append(cb, revCanon...)

	return Version{
		Ecosystem: EcoCrane,
		Raw:       s,
		canon:     string(cb),
		epoch:     epoch,
		craneUp:   upRuns,
		craneRev:  revRuns,
	}, nil
}

// Compare compares two parsed versions of the SAME ecosystem:
// -1 if v is older than other, 0 if v and other are the same version, +1 if v is newer.
func (v Version) Compare(other Version) int {
	switch v.Ecosystem {
	case EcoPlain:
		if v.nums[0] != other.nums[0] {
			return cmp.Compare(v.nums[0], other.nums[0])
		}
		if v.nums[1] != other.nums[1] {
			return cmp.Compare(v.nums[1], other.nums[1])
		}
		return cmp.Compare(v.nums[2], other.nums[2])

	case EcoWren:
		if v.nums[0] != other.nums[0] {
			return cmp.Compare(v.nums[0], other.nums[0])
		}
		if v.nums[1] != other.nums[1] {
			return cmp.Compare(v.nums[1], other.nums[1])
		}
		if v.nums[2] != other.nums[2] {
			return cmp.Compare(v.nums[2], other.nums[2])
		}
		if !v.hasPre && !other.hasPre {
			return 0
		}
		if !v.hasPre && other.hasPre {
			return 1
		}
		if v.hasPre && !other.hasPre {
			return -1
		}
		n := len(v.wrenP)
		if len(other.wrenP) < n {
			n = len(other.wrenP)
		}
		for i := 0; i < n; i++ {
			a, b := v.wrenP[i], other.wrenP[i]
			if a.isNumeric && b.isNumeric {
				if a.num != b.num {
					return cmp.Compare(a.num, b.num)
				}
			} else if !a.isNumeric && !b.isNumeric {
				if a.str != b.str {
					return cmp.Compare(a.str, b.str)
				}
			} else {
				// CRITICAL Stage 2 wren rule 3:
				// "a numeric identifier is newer than an alphanumeric one."
				if a.isNumeric {
					return 1
				}
				return -1
			}
		}
		return cmp.Compare(len(v.wrenP), len(other.wrenP))

	case EcoHeron:
		if v.epoch != other.epoch {
			return cmp.Compare(v.epoch, other.epoch)
		}
		for i := 0; i < 5; i++ {
			if v.nums[i] != other.nums[i] {
				return cmp.Compare(v.nums[i], other.nums[i])
			}
		}
		if v.heronSuffixRank != other.heronSuffixRank {
			return cmp.Compare(v.heronSuffixRank, other.heronSuffixRank)
		}
		return cmp.Compare(v.heronSuffixNum, other.heronSuffixNum)

	case EcoCrane:
		if v.epoch != other.epoch {
			return cmp.Compare(v.epoch, other.epoch)
		}
		if c := compareCraneRunSlices(v.craneUp, other.craneUp); c != 0 {
			return c
		}
		return compareCraneRunSlices(v.craneRev, other.craneRev)

	default:
		return cmp.Compare(v.Raw, other.Raw)
	}
}

func craneCharRank(s string, idx int) int {
	if idx >= len(s) {
		return 0 // end of run
	}
	c := s[idx]
	switch c {
	case '~':
		return -1
	case '.':
		return 200
	case '+':
		return 201
	default:
		return int(c) // ASCII letters: 'A'..'Z' (65..90) < 'a'..'z' (97..122)
	}
}

func compareCraneNonDigit(a, b string) int {
	maxLen := len(a)
	if len(b) > maxLen {
		maxLen = len(b)
	}
	for i := 0; i < maxLen; i++ {
		ra := craneCharRank(a, i)
		rb := craneCharRank(b, i)
		if ra != rb {
			return cmp.Compare(ra, rb)
		}
	}
	return 0
}

func compareCraneRunSlices(a, b []craneRun) int {
	maxLen := len(a)
	if len(b) > maxLen {
		maxLen = len(b)
	}
	for i := 0; i < maxLen; i++ {
		var ndA, ndB string
		var numA, numB int64
		if i < len(a) {
			ndA = a[i].nonDigit
			numA = a[i].num
		}
		if i < len(b) {
			ndB = b[i].nonDigit
			numB = b[i].num
		}
		if c := compareCraneNonDigit(ndA, ndB); c != 0 {
			return c
		}
		if numA != numB {
			return cmp.Compare(numA, numB)
		}
	}
	return 0
}
