package main

import (
	"bytes"
	"cmp"
	"compress/flate"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"unicode/utf8"
)

const (
	walMagic              uint32 = 0x45585034 // "EXP4"
	maxWalPayloadSize     uint32 = 64 * 1024 * 1024
	walCompactThreshold   int    = 2500
	exportFormatTagV4     string = "exposure-stage-4-snapshot"
	exportFormatVerV4     int64  = 4
	exportChecksumPrefV4Z string = "exposure-stage4-v4z:"

	exportFormatTagV3     string = "exposure-stage-3-snapshot"
	exportFormatVerV3     int64  = 3
	exportChecksumPrefV3  string = "exposure-stage3-v3:"
	exportChecksumPrefV3Z string = "exposure-stage3-v3z:"

	exportFormatTagV2    string = "exposure-stage-2-snapshot"
	exportFormatVerV2    int64  = 2
	exportChecksumPrefV2 string = "exposure-stage2-v2:"

	exportFormatTagV1    string = "exposure-stage-1-snapshot"
	exportFormatVerV1    int64  = 1
	exportChecksumPrefV1 string = "exposure-stage1-v1:"
)

// ActiveTokenEntry is a deterministic key-value pair for serializing active tokens.
type ActiveTokenEntry struct {
	Token  string     `json:"token"`
	Kind   CallerKind `json:"kind"`
	TeamID string     `json:"team_id,omitempty"`
}

// StoredAdvisoryMeta holds Stage 4 bitemporal revision & acceptance-sequence metadata for one advisory.
type StoredAdvisoryMeta struct {
	AdvisoryID         string        `json:"advisory_id"`
	PublishAcceptSeq   uint64        `json:"publish_accept_seq"`
	ExploitedAcceptSeq uint64        `json:"exploited_accept_seq"`
	Revisions          []AdvRevision `json:"revisions"`
}

// SnapshotData holds the complete logical state of the Exposure service across Stages 1-4.
type SnapshotData struct {
	Teams                []Team                `json:"teams"`
	ActiveTokens         []ActiveTokenEntry    `json:"active_tokens"`
	UsedTokens           []string              `json:"used_tokens"`
	Deployments          []Deployment          `json:"deployments"`
	DepTimelines         []DepHistoryRecord    `json:"dep_timelines,omitempty"`
	DepHistories         []DepHistoryRecordV3  `json:"dep_histories,omitempty"`
	Releases             []Release             `json:"releases"`
	Yanks                []Yank                `json:"yanks"`
	Freezes              []Freeze              `json:"freezes"`
	Advisories           []Advisory            `json:"advisories"`
	AdvMeta              []StoredAdvisoryMeta  `json:"adv_meta,omitempty"`
	Acceptances          []StoredAcceptance    `json:"acceptances,omitempty"`
	PreImportOpen        []PreImportOpenRecord `json:"pre_import_open,omitempty"`
	PreImportClosedSpans []ClosedExposureSpan  `json:"pre_import_closed_spans,omitempty"`
	OpenExposures        []StoredExposure      `json:"open_exposures,omitempty"`
	ClosedSpans          []ClosedExposureSpan  `json:"closed_spans,omitempty"`
	Plans                []Plan                `json:"plans"`
	HighestAcceptedDay   int64                 `json:"highest_accepted_day"`
	MinAsOfDay           int64                 `json:"min_as_of_day"`
	ImportFloorDay       int64                 `json:"import_floor_day,omitempty"`
	AcceptSeq            uint64                `json:"accept_seq,omitempty"`
	DayAdvanceLog        []DayAdvanceEntry     `json:"day_advance_log,omitempty"`
	IdempotencyRecords   []IdempotencyRecord   `json:"idempotency_records"`
}

// DiskSnapshot wraps SnapshotData with crash-recovery generation metadata.
type DiskSnapshot struct {
	Generation uint64       `json:"generation"`
	WalSeq     uint64       `json:"wal_seq"`
	Data       SnapshotData `json:"data"`
}

// WalOp enumerates incremental durable mutations recorded in wal.log.
type WalOp string

const (
	WalOpIdempOnly        WalOp = "idemp_only"
	WalOpRotateToken      WalOp = "rotate_token"
	WalOpAddRelease       WalOp = "add_release"
	WalOpYankRelease      WalOp = "yank_release"
	WalOpAddFreeze        WalOp = "add_freeze"
	WalOpAddAdvisory      WalOp = "add_advisory"
	WalOpFlagExploited    WalOp = "flag_exploited"
	WalOpAmendAdvisory    WalOp = "amend_advisory"
	WalOpWithdrawAdvisory WalOp = "withdraw_advisory"
	WalOpScanDeployment   WalOp = "scan_deployment"
	WalOpChangeDeployment WalOp = "change_deployment"
	WalOpAddAcceptance    WalOp = "add_acceptance"
	WalOpAddPlan          WalOp = "add_plan"
)

// WalEntry is one atomic durable mutation + idempotency record.
type WalEntry struct {
	Generation uint64             `json:"generation"`
	Seq        uint64             `json:"seq"`
	Op         WalOp              `json:"op"`
	Day        int64              `json:"day,omitempty"`
	Idemp      *IdempotencyRecord `json:"idemp,omitempty"`

	// WalOpRotateToken
	Role     string `json:"role,omitempty"`
	TeamID   string `json:"team_id,omitempty"`
	NewToken string `json:"new_token,omitempty"`

	// WalOpAddRelease
	Release *Release `json:"release,omitempty"`

	// WalOpYankRelease
	Yank *Yank `json:"yank,omitempty"`

	// WalOpAddFreeze
	Freeze *Freeze `json:"freeze,omitempty"`

	// WalOpAddAdvisory
	Advisory *Advisory `json:"advisory,omitempty"`

	// WalOpFlagExploited, WalOpAmendAdvisory & WalOpWithdrawAdvisory
	AdvisoryID     string          `json:"advisory_id,omitempty"`
	ExploitedSince *int64          `json:"exploited_since,omitempty"`
	AmendRanges    *[]VersionRange `json:"amend_ranges,omitempty"`
	AmendSeverity  *int            `json:"amend_severity,omitempty"`

	// WalOpScanDeployment & WalOpChangeDeployment
	DeploymentID string           `json:"deployment_id,omitempty"`
	ScanPackages []PackageVersion `json:"scan_packages,omitempty"`
	Criticality  *int             `json:"criticality,omitempty"`
	Windows      *[]int           `json:"windows,omitempty"`

	// WalOpAddAcceptance
	Acceptance *Acceptance `json:"acceptance,omitempty"`

	// WalOpAddPlan
	Plan *Plan `json:"plan,omitempty"`
}

type walTicket struct {
	gen      uint64
	seq      uint64
	frame    []byte
	finished bool
	err      error
}

// PersistenceEngine manages snapshot.json and wal.log with leader-follower
// group-commit fsync batching.
type PersistenceEngine struct {
	dir     string
	walFile *os.File

	syncMu    sync.Mutex
	syncCond  *sync.Cond
	pending   []*walTicket
	flushing  bool
	syncedGen uint64
	syncedSeq uint64
	walCount  int
}

func NewPersistenceEngine(dir string) (*PersistenceEngine, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("mkdir %s: %w", dir, err)
	}
	pe := &PersistenceEngine{dir: dir}
	pe.syncCond = sync.NewCond(&pe.syncMu)
	return pe, nil
}

func (p *PersistenceEngine) Close() error {
	_ = p.DrainAll()
	p.syncMu.Lock()
	defer p.syncMu.Unlock()
	if p.walFile != nil {
		err := p.walFile.Close()
		p.walFile = nil
		return err
	}
	return nil
}

func (p *PersistenceEngine) snapshotPath() string {
	return filepath.Join(p.dir, "snapshot.json")
}

func (p *PersistenceEngine) walPath() string {
	return filepath.Join(p.dir, "wal.log")
}

func (p *PersistenceEngine) Recover() (*DiskSnapshot, []WalEntry, error) {
	var snap *DiskSnapshot
	snapBytes, err := os.ReadFile(p.snapshotPath())
	if err != nil {
		if !os.IsNotExist(err) {
			return nil, nil, fmt.Errorf("read snapshot: %w", err)
		}
	} else {
		var loaded DiskSnapshot
		if err := json.Unmarshal(snapBytes, &loaded); err != nil {
			return nil, nil, fmt.Errorf("unmarshal snapshot: %w", err)
		}
		snap = &loaded
	}

	var entries []WalEntry
	needCleanWal := false

	wf, err := os.OpenFile(p.walPath(), os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return nil, nil, fmt.Errorf("open wal: %w", err)
	}

	var validOffset int64
	header := make([]byte, 12)
	for {
		_, err := io.ReadFull(wf, header)
		if err == io.EOF {
			break
		}
		if err == io.ErrUnexpectedEOF {
			if err := wf.Truncate(validOffset); err != nil {
				_ = wf.Close()
				return nil, nil, fmt.Errorf("truncate partial wal header: %w", err)
			}
			_ = wf.Sync()
			break
		}
		if err != nil {
			_ = wf.Close()
			return nil, nil, fmt.Errorf("read wal header: %w", err)
		}

		magic := binary.BigEndian.Uint32(header[0:4])
		length := binary.BigEndian.Uint32(header[4:8])
		expectedCRC := binary.BigEndian.Uint32(header[8:12])
		if magic != walMagic || length > maxWalPayloadSize {
			if err := wf.Truncate(validOffset); err != nil {
				_ = wf.Close()
				return nil, nil, fmt.Errorf("truncate corrupt wal frame: %w", err)
			}
			_ = wf.Sync()
			break
		}

		payload := make([]byte, length)
		if _, err := io.ReadFull(wf, payload); err != nil {
			if err := wf.Truncate(validOffset); err != nil {
				_ = wf.Close()
				return nil, nil, fmt.Errorf("truncate partial wal payload: %w", err)
			}
			_ = wf.Sync()
			break
		}

		if crc32.ChecksumIEEE(payload) != expectedCRC {
			if err := wf.Truncate(validOffset); err != nil {
				_ = wf.Close()
				return nil, nil, fmt.Errorf("truncate bad-crc wal payload: %w", err)
			}
			_ = wf.Sync()
			break
		}

		validOffset += 12 + int64(length)

		var entry WalEntry
		if err := json.Unmarshal(payload, &entry); err != nil {
			_ = wf.Close()
			return nil, nil, fmt.Errorf("unmarshal wal entry: %w", err)
		}
		if snap != nil && entry.Generation == snap.Generation {
			entries = append(entries, entry)
		} else if snap != nil && entry.Generation != snap.Generation {
			needCleanWal = true
		} else if snap == nil {
			entries = append(entries, entry)
		}
	}

	_ = wf.Close()

	if needCleanWal && len(entries) == 0 {
		if err := p.resetWalFileLocked(); err != nil {
			return nil, nil, err
		}
	} else {
		af, err := os.OpenFile(p.walPath(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return nil, nil, fmt.Errorf("reopen wal for append: %w", err)
		}
		p.walFile = af
		p.walCount = len(entries)
	}

	if snap != nil {
		p.syncedGen = snap.Generation
		p.syncedSeq = snap.WalSeq + uint64(len(entries))
	} else if len(entries) > 0 {
		last := entries[len(entries)-1]
		p.syncedGen = last.Generation
		p.syncedSeq = last.Seq
	}

	return snap, entries, nil
}

func EncodeWalFrame(entry WalEntry) ([]byte, error) {
	var (
		payload []byte
		err     error
	)
	if entry.Op == WalOpAddPlan && entry.Plan != nil &&
		entry.Day == 0 && entry.Role == "" && entry.TeamID == "" && entry.NewToken == "" &&
		entry.Release == nil && entry.Yank == nil && entry.Freeze == nil &&
		entry.Advisory == nil && entry.AdvisoryID == "" && entry.ExploitedSince == nil &&
		entry.AmendRanges == nil && entry.AmendSeverity == nil && entry.DeploymentID == "" &&
		len(entry.ScanPackages) == 0 && entry.Criticality == nil && entry.Windows == nil &&
		entry.Acceptance == nil {
		est := 128 + len(entry.Plan.Upgrades)*144
		if entry.Idemp != nil {
			est += 192 + len(entry.Idemp.Key)*2 + len(entry.Idemp.CanonicalBody)*2 + len(entry.Idemp.ResponseBody)*2
		}
		payload = make([]byte, 0, est)
		payload = append(payload, `{"generation":`...)
		payload = strconv.AppendUint(payload, entry.Generation, 10)
		payload = append(payload, `,"seq":`...)
		payload = strconv.AppendUint(payload, entry.Seq, 10)
		payload = append(payload, `,"op":"add_plan"`...)
		if entry.Idemp != nil {
			payload = append(payload, `,"idemp":`...)
			payload = appendIdempotencyRecordJSON(payload, entry.Idemp)
		}
		payload = append(payload, `,"plan":`...)
		payload = appendPlanJSON(payload, *entry.Plan)
		payload = append(payload, '}')
	} else {
		payload, err = json.Marshal(entry)
		if err != nil {
			return nil, fmt.Errorf("marshal wal entry: %w", err)
		}
	}
	frame := make([]byte, 12+len(payload))
	binary.BigEndian.PutUint32(frame[0:4], walMagic)
	binary.BigEndian.PutUint32(frame[4:8], uint32(len(payload)))
	binary.BigEndian.PutUint32(frame[8:12], crc32.ChecksumIEEE(payload))
	copy(frame[12:], payload)
	return frame, nil
}

func (p *PersistenceEngine) EnqueueWal(gen, seq uint64, frame []byte) *walTicket {
	t := &walTicket{
		gen:   gen,
		seq:   seq,
		frame: frame,
	}
	p.syncMu.Lock()
	p.pending = append(p.pending, t)
	p.syncMu.Unlock()
	return t
}

func (p *PersistenceEngine) FlushTicket(t *walTicket) (shouldCompact bool, err error) {
	p.syncMu.Lock()
	for {
		if t.finished {
			sc := p.walCount >= walCompactThreshold
			errOut := t.err
			p.syncMu.Unlock()
			return sc, errOut
		}
		if p.syncedGen > t.gen || (p.syncedGen == t.gen && p.syncedSeq >= t.seq) {
			sc := p.walCount >= walCompactThreshold
			p.syncMu.Unlock()
			return sc, nil
		}
		if !p.flushing && len(p.pending) > 0 {
			p.runLeaderFlushLocked()
			continue
		}
		p.syncCond.Wait()
	}
}

func (p *PersistenceEngine) WaitSynced(gen, seq uint64) error {
	if gen == 0 && seq == 0 {
		return nil
	}
	p.syncMu.Lock()
	for {
		if p.syncedGen > gen || (p.syncedGen == gen && p.syncedSeq >= seq) {
			p.syncMu.Unlock()
			return nil
		}
		if !p.flushing && len(p.pending) > 0 {
			err := p.runLeaderFlushLocked()
			if err != nil {
				p.syncMu.Unlock()
				return err
			}
			continue
		}
		if !p.flushing && len(p.pending) == 0 {
			p.syncMu.Unlock()
			return nil
		}
		p.syncCond.Wait()
	}
}

func (p *PersistenceEngine) DrainAll() error {
	p.syncMu.Lock()
	for {
		if !p.flushing && len(p.pending) == 0 {
			p.syncMu.Unlock()
			return nil
		}
		if !p.flushing && len(p.pending) > 0 {
			if err := p.runLeaderFlushLocked(); err != nil {
				p.syncMu.Unlock()
				return err
			}
			continue
		}
		p.syncCond.Wait()
	}
}

func (p *PersistenceEngine) runLeaderFlushLocked() error {
	p.flushing = true
	batch := p.pending
	p.pending = nil
	wf := p.walFile
	p.syncMu.Unlock()

	err := p.writeAndSyncBatch(wf, batch)

	p.syncMu.Lock()
	p.flushing = false
	if err == nil && len(batch) > 0 {
		p.walCount += len(batch)
		last := batch[len(batch)-1]
		if last.gen > p.syncedGen || (last.gen == p.syncedGen && last.seq > p.syncedSeq) {
			p.syncedGen = last.gen
			p.syncedSeq = last.seq
		}
	}
	for _, item := range batch {
		item.err = err
		item.finished = true
	}
	p.syncCond.Broadcast()
	return err
}

func (p *PersistenceEngine) writeAndSyncBatch(wf *os.File, batch []*walTicket) error {
	if len(batch) == 0 {
		return nil
	}
	if wf == nil {
		af, err := os.OpenFile(p.walPath(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return fmt.Errorf("open wal: %w", err)
		}
		p.syncMu.Lock()
		p.walFile = af
		p.syncMu.Unlock()
		wf = af
	}
	if len(batch) == 1 {
		if err := writeAll(wf, batch[0].frame); err != nil {
			return fmt.Errorf("write wal frame: %w", err)
		}
	} else {
		totalBytes := 0
		for _, item := range batch {
			totalBytes += len(item.frame)
		}
		var buf bytes.Buffer
		buf.Grow(totalBytes)
		for _, item := range batch {
			buf.Write(item.frame)
		}
		if err := writeAll(wf, buf.Bytes()); err != nil {
			return fmt.Errorf("write coalesced wal frames: %w", err)
		}
	}
	if err := wf.Sync(); err != nil {
		return fmt.Errorf("fsync wal: %w", err)
	}
	return nil
}

func (p *PersistenceEngine) WriteSnapshot(snap DiskSnapshot) error {
	raw, err := marshalDiskSnapshotV4(snap)
	if err != nil {
		return fmt.Errorf("marshal snapshot: %w", err)
	}
	return p.WriteRawSnapshot(snap.Generation, snap.WalSeq, raw)
}

func (p *PersistenceEngine) WriteRawSnapshot(generation, walSeq uint64, raw []byte) error {
	if err := p.DrainAll(); err != nil {
		return err
	}

	tmpPath := p.snapshotPath() + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return fmt.Errorf("open snapshot tmp: %w", err)
	}
	if err := writeAll(f, raw); err != nil {
		_ = f.Close()
		return fmt.Errorf("write snapshot tmp: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("fsync snapshot tmp: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close snapshot tmp: %w", err)
	}
	if err := os.Rename(tmpPath, p.snapshotPath()); err != nil {
		return fmt.Errorf("rename snapshot: %w", err)
	}
	if err := syncDir(p.dir); err != nil {
		return fmt.Errorf("fsync dir after snapshot: %w", err)
	}

	p.syncMu.Lock()
	defer p.syncMu.Unlock()
	if err := p.resetWalFileLocked(); err != nil {
		return err
	}
	p.syncedGen = generation
	p.syncedSeq = walSeq
	p.syncCond.Broadcast()
	return nil
}

func (p *PersistenceEngine) resetWalFileLocked() error {
	if p.walFile != nil {
		_ = p.walFile.Close()
		p.walFile = nil
	}
	tmpWal := p.walPath() + ".tmp"
	f, err := os.OpenFile(tmpWal, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return fmt.Errorf("open wal tmp: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("fsync wal tmp: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close wal tmp: %w", err)
	}
	if err := os.Rename(tmpWal, p.walPath()); err != nil {
		return fmt.Errorf("rename wal: %w", err)
	}
	if err := syncDir(p.dir); err != nil {
		return fmt.Errorf("fsync dir after wal reset: %w", err)
	}

	af, err := os.OpenFile(p.walPath(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return fmt.Errorf("open fresh wal: %w", err)
	}
	p.walFile = af
	p.walCount = 0
	return nil
}

func writeAll(f *os.File, b []byte) error {
	for len(b) > 0 {
		n, err := f.Write(b)
		if err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return nil
	}
	return closeErr
}

// ============================================================================
// Stage 3 Fast Zero-Copy Export & Stage 1 / Stage 2 / Stage 3 Import (§13 + Upgrades)
// ============================================================================

const maxSafeDay int64 = math.MaxInt64 - 10000

func appendRangeJSON(buf []byte, rng VersionRange) []byte {
	buf = append(buf, `{"introduced":`...)
	if rng.Introduced == nil {
		buf = append(buf, "null"...)
	} else {
		buf = append(buf, '"')
		buf = append(buf, *rng.Introduced...)
		buf = append(buf, '"')
	}
	buf = append(buf, `,"fixed":`...)
	if rng.Fixed == nil {
		buf = append(buf, "null}"...)
	} else {
		buf = append(buf, '"')
		buf = append(buf, *rng.Fixed...)
		buf = append(buf, `"}`...)
	}
	return buf
}

func appendPackagesV2JSON(buf []byte, pkgs []PackageVersion) []byte {
	buf = append(buf, '[')
	for j, pv := range pkgs {
		if j > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, `{"ecosystem":"`...)
		buf = append(buf, pv.Ecosystem...)
		buf = append(buf, `","package":"`...)
		buf = append(buf, pv.Package...)
		buf = append(buf, `","version":"`...)
		buf = append(buf, pv.Version...)
		buf = append(buf, `"}`...)
	}
	buf = append(buf, ']')
	return buf
}

const jsonHexDigits = "0123456789abcdef"

// appendJSONString writes an RFC 8259 JSON string matching Go's encoding/json.Marshal
// byte-for-byte (including HTML <, >, & and U+2028/U+2029 escaping) without reflection or allocations.
func appendJSONString(buf []byte, s string) []byte {
	buf = append(buf, '"')
	start := 0
	for i := 0; i < len(s); {
		b := s[i]
		if b < 0x80 {
			if b >= 0x20 && b != '"' && b != '\\' && b != '<' && b != '>' && b != '&' {
				i++
				continue
			}
			if start < i {
				buf = append(buf, s[start:i]...)
			}
			switch b {
			case '\\', '"':
				buf = append(buf, '\\', b)
			case '\b':
				buf = append(buf, '\\', 'b')
			case '\f':
				buf = append(buf, '\\', 'f')
			case '\n':
				buf = append(buf, '\\', 'n')
			case '\r':
				buf = append(buf, '\\', 'r')
			case '\t':
				buf = append(buf, '\\', 't')
			default:
				buf = append(buf, '\\', 'u', '0', '0', jsonHexDigits[b>>4], jsonHexDigits[b&0xf])
			}
			i++
			start = i
			continue
		}
		c, size := utf8.DecodeRuneInString(s[i:])
		if c == utf8.RuneError && size == 1 {
			if start < i {
				buf = append(buf, s[start:i]...)
			}
			buf = append(buf, `\ufffd`...)
			i += size
			start = i
			continue
		}
		if c == '\u2028' || c == '\u2029' {
			if start < i {
				buf = append(buf, s[start:i]...)
			}
			buf = append(buf, `\u202`...)
			buf = append(buf, jsonHexDigits[c&0xf])
			i += size
			start = i
			continue
		}
		i += size
	}
	if start < len(s) {
		buf = append(buf, s[start:]...)
	}
	buf = append(buf, '"')
	return buf
}

func appendActiveTokensJSON(buf []byte, tokens []ActiveTokenEntry) []byte {
	if tokens == nil {
		return append(buf, "null"...)
	}
	buf = append(buf, '[')
	for i := range tokens {
		at := &tokens[i]
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, `{"token":`...)
		buf = appendJSONString(buf, at.Token)
		buf = append(buf, `,"kind":`...)
		buf = appendJSONString(buf, string(at.Kind))
		if at.TeamID != "" {
			buf = append(buf, `,"team_id":`...)
			buf = appendJSONString(buf, at.TeamID)
		}
		buf = append(buf, '}')
	}
	buf = append(buf, ']')
	return buf
}

func appendUsedTokensJSON(buf []byte, tokens []string) []byte {
	if tokens == nil {
		return append(buf, "null"...)
	}
	buf = append(buf, '[')
	for i, tok := range tokens {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = appendJSONString(buf, tok)
	}
	buf = append(buf, ']')
	return buf
}

func appendPlanJSON(buf []byte, p Plan) []byte {
	buf = append(buf, `{"day":`...)
	buf = strconv.AppendInt(buf, p.Day, 10)
	buf = append(buf, `,"slots":`...)
	buf = strconv.AppendInt(buf, int64(p.Slots), 10)
	buf = append(buf, `,"upgrades":`...)
	if p.Upgrades == nil {
		return append(buf, "null}"...)
	}
	buf = append(buf, '[')
	for i := range p.Upgrades {
		u := &p.Upgrades[i]
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, `{"deployment_id":"`...)
		buf = append(buf, u.DeploymentID...)
		buf = append(buf, `","ecosystem":"`...)
		buf = append(buf, u.Ecosystem...)
		buf = append(buf, `","package":"`...)
		buf = append(buf, u.Package...)
		buf = append(buf, `","version":"`...)
		buf = append(buf, u.Version...)
		buf = append(buf, `"}`...)
	}
	buf = append(buf, "]}"...)
	return buf
}

func marshalPlanResponseJSON(p Plan) []byte {
	buf := make([]byte, 0, 64+len(p.Upgrades)*128)
	buf = append(buf, `{"plan":`...)
	buf = appendPlanJSON(buf, p)
	buf = append(buf, '}')
	return buf
}

func appendPlansJSON(buf []byte, plans []Plan) []byte {
	if plans == nil {
		return append(buf, "null"...)
	}
	buf = append(buf, '[')
	for i := range plans {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = appendPlanJSON(buf, plans[i])
	}
	buf = append(buf, ']')
	return buf
}

func appendIdempotencyRecordJSON(buf []byte, r *IdempotencyRecord) []byte {
	buf = append(buf, `{"caller_scope":`...)
	buf = appendJSONString(buf, r.CallerScope)
	buf = append(buf, `,"key":`...)
	buf = appendJSONString(buf, r.Key)
	buf = append(buf, `,"method":`...)
	buf = appendJSONString(buf, r.Method)
	buf = append(buf, `,"path":`...)
	buf = appendJSONString(buf, r.Path)
	buf = append(buf, `,"canonical_body":`...)
	buf = appendJSONString(buf, r.CanonicalBody)
	buf = append(buf, `,"status":`...)
	buf = strconv.AppendInt(buf, int64(r.Status), 10)
	buf = append(buf, `,"response_body":`...)
	buf = appendJSONString(buf, r.ResponseBody)
	buf = append(buf, '}')
	return buf
}

func appendIdempotencyRecordsJSON(buf []byte, recs []IdempotencyRecord) []byte {
	if recs == nil {
		return append(buf, "null"...)
	}
	buf = append(buf, '[')
	for i := range recs {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = appendIdempotencyRecordJSON(buf, &recs[i])
	}
	buf = append(buf, ']')
	return buf
}

func estimateSnapshotDataV3Size(data SnapshotData) int {
	n := 1024 + len(data.Teams)*96 + len(data.Yanks)*140 + len(data.Freezes)*120 +
		len(data.Advisories)*320 + len(data.OpenExposures)*200 + len(data.ClosedSpans)*180
	for i := range data.ActiveTokens {
		n += 64 + len(data.ActiveTokens[i].Token)*2 + len(data.ActiveTokens[i].TeamID)
	}
	for _, tok := range data.UsedTokens {
		n += 16 + len(tok)*2
	}
	for i := range data.Deployments {
		n += 160 + len(data.Deployments[i].Packages)*112
	}
	for i := range data.DepHistories {
		dh := &data.DepHistories[i]
		n += 128 + len(dh.PriorConfigs)*80
		for j := range dh.PriorScans {
			n += 64 + len(dh.PriorScans[j].Packages)*112
		}
	}
	for i := range data.Releases {
		n += 160 + len(data.Releases[i].Requires)*128
	}
	for i := range data.Plans {
		n += 64 + len(data.Plans[i].Upgrades)*144
	}
	for i := range data.IdempotencyRecords {
		r := &data.IdempotencyRecords[i]
		n += 160 + len(r.CallerScope) + len(r.Key)*2 + len(r.Path)*2 +
			len(r.CanonicalBody)*2 + len(r.ResponseBody)*2
	}
	return n
}

func appendDeploymentV3JSON(buf []byte, d *Deployment) []byte {
	buf = append(buf, `{"deployment_id":"`...)
	buf = append(buf, d.DeploymentID...)
	buf = append(buf, `","team_id":"`...)
	buf = append(buf, d.TeamID...)
	buf = append(buf, `","criticality":`...)
	buf = strconv.AppendInt(buf, int64(d.Criticality), 10)
	buf = append(buf, `,"windows":[`...)
	for j, w := range d.Windows {
		if j > 0 {
			buf = append(buf, ',')
		}
		buf = strconv.AppendInt(buf, int64(w), 10)
	}
	buf = append(buf, `],"packages":`...)
	buf = appendPackagesV2JSON(buf, d.Packages)
	buf = append(buf, `,"last_scan_day":`...)
	if d.LastScanDay == nil {
		buf = append(buf, "null}"...)
	} else {
		buf = strconv.AppendInt(buf, *d.LastScanDay, 10)
		buf = append(buf, '}')
	}
	return buf
}

func appendReleaseV3JSON(buf []byte, r *Release) []byte {
	buf = append(buf, `{"ecosystem":"`...)
	buf = append(buf, r.Ecosystem...)
	buf = append(buf, `","package":"`...)
	buf = append(buf, r.Package...)
	buf = append(buf, `","version":"`...)
	buf = append(buf, r.Version...)
	buf = append(buf, `","day":`...)
	buf = strconv.AppendInt(buf, r.Day, 10)
	buf = append(buf, `,"requires":[`...)
	for j := range r.Requires {
		req := &r.Requires[j]
		if j > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, `{"package":"`...)
		buf = append(buf, req.Package...)
		buf = append(buf, `","range":`...)
		buf = appendRangeJSON(buf, req.Range)
		buf = append(buf, '}')
	}
	buf = append(buf, "]}"...)
	return buf
}

func appendAdvisoryV3JSON(buf []byte, a *Advisory) []byte {
	buf = append(buf, `{"advisory_id":"`...)
	buf = append(buf, a.AdvisoryID...)
	buf = append(buf, `","ecosystem":"`...)
	buf = append(buf, a.Ecosystem...)
	buf = append(buf, `","package":"`...)
	buf = append(buf, a.Package...)
	buf = append(buf, `","ranges":[`...)
	for j, rng := range a.Ranges {
		if j > 0 {
			buf = append(buf, ',')
		}
		buf = appendRangeJSON(buf, rng)
	}
	buf = append(buf, `],"severity":`...)
	buf = strconv.AppendInt(buf, int64(a.Severity), 10)
	buf = append(buf, `,"likelihood":`...)
	buf = strconv.AppendInt(buf, int64(a.Likelihood), 10)
	buf = append(buf, `,"published_day":`...)
	buf = strconv.AppendInt(buf, a.PublishedDay, 10)
	buf = append(buf, `,"exploited_day":`...)
	if a.ExploitedDay == nil {
		buf = append(buf, "null}"...)
	} else {
		buf = strconv.AppendInt(buf, *a.ExploitedDay, 10)
		buf = append(buf, '}')
	}
	return buf
}

func appendStoredExposureV3JSON(buf []byte, e *StoredExposure) []byte {
	buf = append(buf, `{"deployment_id":"`...)
	buf = append(buf, e.DeploymentID...)
	buf = append(buf, `","advisory_id":"`...)
	buf = append(buf, e.AdvisoryID...)
	buf = append(buf, `","ecosystem":"`...)
	buf = append(buf, e.Ecosystem...)
	buf = append(buf, `","package":"`...)
	buf = append(buf, e.Package...)
	buf = append(buf, `","version":"`...)
	buf = append(buf, e.Version...)
	buf = append(buf, `","opened_day":`...)
	buf = strconv.AppendInt(buf, e.OpenedDay, 10)
	buf = append(buf, `,"fix_by":`...)
	buf = strconv.AppendInt(buf, e.FixBy, 10)
	buf = append(buf, '}')
	return buf
}

func appendClosedSpanV3JSON(buf []byte, cs *ClosedExposureSpan) []byte {
	buf = append(buf, `{"deployment_id":"`...)
	buf = append(buf, cs.DeploymentID...)
	buf = append(buf, `","advisory_id":"`...)
	buf = append(buf, cs.AdvisoryID...)
	buf = append(buf, `","start_day":`...)
	buf = strconv.AppendInt(buf, cs.StartDay, 10)
	buf = append(buf, `,"end_day":`...)
	buf = strconv.AppendInt(buf, cs.EndDay, 10)
	buf = append(buf, `,"opened_day":`...)
	buf = strconv.AppendInt(buf, cs.OpenedDay, 10)
	buf = append(buf, `,"fix_by":`...)
	buf = strconv.AppendInt(buf, cs.FixBy, 10)
	buf = append(buf, '}')
	return buf
}

func appendCanonicalSnapshotDataV3(dst []byte, data SnapshotData) ([]byte, error) {
	buf := dst

	// teams
	buf = append(buf, `{"teams":[`...)
	for i, t := range data.Teams {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, `{"team_id":"`...)
		buf = append(buf, t.TeamID...)
		buf = append(buf, `"}`...)
	}

	// active_tokens, used_tokens
	buf = append(buf, `],"active_tokens":`...)
	buf = appendActiveTokensJSON(buf, data.ActiveTokens)
	buf = append(buf, `,"used_tokens":`...)
	buf = appendUsedTokensJSON(buf, data.UsedTokens)

	// deployments
	buf = append(buf, `,"deployments":[`...)
	for i := range data.Deployments {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = appendDeploymentV3JSON(buf, &data.Deployments[i])
	}

	// dep_histories
	buf = append(buf, `],"dep_histories":[`...)
	for i := range data.DepHistories {
		dh := &data.DepHistories[i]
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, `{"deployment_id":"`...)
		buf = append(buf, dh.DeploymentID...)
		buf = append(buf, `","current_config_day":`...)
		buf = strconv.AppendInt(buf, dh.CurrentConfigDay, 10)
		buf = append(buf, `,"prior_configs":[`...)
		for j, c := range dh.PriorConfigs {
			if j > 0 {
				buf = append(buf, ',')
			}
			buf = append(buf, `{"day":`...)
			buf = strconv.AppendInt(buf, c.Day, 10)
			buf = append(buf, `,"criticality":`...)
			buf = strconv.AppendInt(buf, int64(c.Criticality), 10)
			buf = append(buf, `,"windows":[`...)
			for k, w := range c.Windows {
				if k > 0 {
					buf = append(buf, ',')
				}
				buf = strconv.AppendInt(buf, int64(w), 10)
			}
			buf = append(buf, "]}"...)
		}
		buf = append(buf, `],"prior_scans":[`...)
		for j := range dh.PriorScans {
			sc := &dh.PriorScans[j]
			if j > 0 {
				buf = append(buf, ',')
			}
			buf = append(buf, `{"day":`...)
			buf = strconv.AppendInt(buf, sc.Day, 10)
			buf = append(buf, `,"packages":`...)
			buf = appendPackagesV2JSON(buf, sc.Packages)
			buf = append(buf, '}')
		}
		buf = append(buf, "]}"...)
	}

	// releases (Stage 3: includes "requires")
	buf = append(buf, `],"releases":[`...)
	for i := range data.Releases {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = appendReleaseV3JSON(buf, &data.Releases[i])
	}

	// yanks
	buf = append(buf, `],"yanks":[`...)
	for i, y := range data.Yanks {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, `{"ecosystem":"`...)
		buf = append(buf, y.Ecosystem...)
		buf = append(buf, `","package":"`...)
		buf = append(buf, y.Package...)
		buf = append(buf, `","version":"`...)
		buf = append(buf, y.Version...)
		buf = append(buf, `","day":`...)
		buf = strconv.AppendInt(buf, y.Day, 10)
		buf = append(buf, '}')
	}

	// freezes
	buf = append(buf, `],"freezes":[`...)
	for i, f := range data.Freezes {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, `{"deployment_id":"`...)
		buf = append(buf, f.DeploymentID...)
		buf = append(buf, `","from":`...)
		buf = strconv.AppendInt(buf, f.From, 10)
		buf = append(buf, `,"until":`...)
		buf = strconv.AppendInt(buf, f.Until, 10)
		buf = append(buf, `,"day":`...)
		buf = strconv.AppendInt(buf, f.Day, 10)
		buf = append(buf, '}')
	}

	// advisories
	buf = append(buf, `],"advisories":[`...)
	for i := range data.Advisories {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = appendAdvisoryV3JSON(buf, &data.Advisories[i])
	}

	// open_exposures
	buf = append(buf, `],"open_exposures":[`...)
	for i := range data.OpenExposures {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = appendStoredExposureV3JSON(buf, &data.OpenExposures[i])
	}

	// closed_spans
	buf = append(buf, `],"closed_spans":[`...)
	for i := range data.ClosedSpans {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = appendClosedSpanV3JSON(buf, &data.ClosedSpans[i])
	}

	// plans, highest_accepted_day, min_as_of_day, idempotency_records
	buf = append(buf, `],"plans":`...)
	buf = appendPlansJSON(buf, data.Plans)
	buf = append(buf, `,"highest_accepted_day":`...)
	buf = strconv.AppendInt(buf, data.HighestAcceptedDay, 10)
	buf = append(buf, `,"min_as_of_day":`...)
	buf = strconv.AppendInt(buf, data.MinAsOfDay, 10)
	buf = append(buf, `,"idempotency_records":`...)
	buf = appendIdempotencyRecordsJSON(buf, data.IdempotencyRecords)
	buf = append(buf, '}')

	return buf, nil
}

func appendAdvisoryV4JSON(buf []byte, a *Advisory) []byte {
	buf = append(buf, `{"advisory_id":"`...)
	buf = append(buf, a.AdvisoryID...)
	buf = append(buf, `","ecosystem":"`...)
	buf = append(buf, a.Ecosystem...)
	buf = append(buf, `","package":"`...)
	buf = append(buf, a.Package...)
	buf = append(buf, `","ranges":[`...)
	for j, rng := range a.Ranges {
		if j > 0 {
			buf = append(buf, ',')
		}
		buf = appendRangeJSON(buf, rng)
	}
	buf = append(buf, `],"severity":`...)
	buf = strconv.AppendInt(buf, int64(a.Severity), 10)
	buf = append(buf, `,"likelihood":`...)
	buf = strconv.AppendInt(buf, int64(a.Likelihood), 10)
	buf = append(buf, `,"published_day":`...)
	buf = strconv.AppendInt(buf, a.PublishedDay, 10)
	buf = append(buf, `,"exploited_day":`...)
	if a.ExploitedDay == nil {
		buf = append(buf, "null"...)
	} else {
		buf = strconv.AppendInt(buf, *a.ExploitedDay, 10)
	}
	buf = append(buf, `,"amended_day":`...)
	if a.AmendedDay == nil {
		buf = append(buf, "null"...)
	} else {
		buf = strconv.AppendInt(buf, *a.AmendedDay, 10)
	}
	buf = append(buf, `,"withdrawn_day":`...)
	if a.WithdrawnDay == nil {
		buf = append(buf, "null}"...)
	} else {
		buf = strconv.AppendInt(buf, *a.WithdrawnDay, 10)
		buf = append(buf, '}')
	}
	return buf
}

func appendAdvRevisionsV4JSON(buf []byte, revs []AdvRevision) []byte {
	buf = append(buf, '[')
	for i := range revs {
		rv := &revs[i]
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, `{"day":`...)
		buf = strconv.AppendInt(buf, rv.Day, 10)
		buf = append(buf, `,"accept_seq":`...)
		buf = strconv.AppendUint(buf, rv.AcceptSeq, 10)
		buf = append(buf, `,"ranges":[`...)
		for j, rng := range rv.Ranges {
			if j > 0 {
				buf = append(buf, ',')
			}
			buf = appendRangeJSON(buf, rng)
		}
		buf = append(buf, `],"severity":`...)
		buf = strconv.AppendInt(buf, int64(rv.Severity), 10)
		buf = append(buf, `,"withdrawn":`...)
		if rv.Withdrawn {
			buf = append(buf, "true}"...)
		} else {
			buf = append(buf, "false}"...)
		}
	}
	buf = append(buf, ']')
	return buf
}

func appendPreImportClosedSpanV4JSON(buf []byte, cs *ClosedExposureSpan) []byte {
	buf = append(buf, `{"deployment_id":"`...)
	buf = append(buf, cs.DeploymentID...)
	buf = append(buf, `","advisory_id":"`...)
	buf = append(buf, cs.AdvisoryID...)
	buf = append(buf, `","start_day":`...)
	buf = strconv.AppendInt(buf, cs.StartDay, 10)
	buf = append(buf, `,"end_day":`...)
	buf = strconv.AppendInt(buf, cs.EndDay, 10)
	buf = append(buf, `,"opened_day":`...)
	buf = strconv.AppendInt(buf, cs.OpenedDay, 10)
	buf = append(buf, '}')
	return buf
}

func estimateSnapshotDataV4Size(data SnapshotData) int {
	n := 1024 + len(data.Teams)*96 + len(data.Yanks)*140 + len(data.Freezes)*120 +
		len(data.Advisories)*380 + len(data.AdvMeta)*240 + len(data.Acceptances)*140 +
		len(data.PreImportOpen)*120 + len(data.PreImportClosedSpans)*160 + len(data.DayAdvanceLog)*48
	for i := range data.ActiveTokens {
		n += 64 + len(data.ActiveTokens[i].Token)*2 + len(data.ActiveTokens[i].TeamID)
	}
	for _, tok := range data.UsedTokens {
		n += 16 + len(tok)*2
	}
	for i := range data.Deployments {
		n += 160 + len(data.Deployments[i].Packages)*112
	}
	for i := range data.DepTimelines {
		dt := &data.DepTimelines[i]
		n += 128 + len(dt.Configs)*96
		for j := range dt.Scans {
			n += 80 + len(dt.Scans[j].Packages)*112
		}
	}
	for i := range data.Releases {
		n += 160 + len(data.Releases[i].Requires)*128
	}
	for i := range data.Plans {
		n += 64 + len(data.Plans[i].Upgrades)*144
	}
	for i := range data.IdempotencyRecords {
		r := &data.IdempotencyRecords[i]
		n += 160 + len(r.CallerScope) + len(r.Key)*2 + len(r.Path)*2 +
			len(r.CanonicalBody)*2 + len(r.ResponseBody)*2
	}
	return n
}

func appendCanonicalSnapshotDataV4(dst []byte, data SnapshotData) ([]byte, error) {
	buf := dst

	// teams
	buf = append(buf, `{"teams":[`...)
	for i, t := range data.Teams {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, `{"team_id":"`...)
		buf = append(buf, t.TeamID...)
		buf = append(buf, `"}`...)
	}

	// active_tokens, used_tokens
	buf = append(buf, `],"active_tokens":`...)
	buf = appendActiveTokensJSON(buf, data.ActiveTokens)
	buf = append(buf, `,"used_tokens":`...)
	buf = appendUsedTokensJSON(buf, data.UsedTokens)

	// deployments
	buf = append(buf, `,"deployments":[`...)
	for i := range data.Deployments {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = appendDeploymentV3JSON(buf, &data.Deployments[i])
	}

	// dep_timelines
	buf = append(buf, `],"dep_timelines":[`...)
	for i := range data.DepTimelines {
		dt := &data.DepTimelines[i]
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, `{"deployment_id":"`...)
		buf = append(buf, dt.DeploymentID...)
		buf = append(buf, `","configs":[`...)
		for j := range dt.Configs {
			c := &dt.Configs[j]
			if j > 0 {
				buf = append(buf, ',')
			}
			buf = append(buf, `{"day":`...)
			buf = strconv.AppendInt(buf, c.Day, 10)
			buf = append(buf, `,"accept_seq":`...)
			buf = strconv.AppendUint(buf, c.AcceptSeq, 10)
			buf = append(buf, `,"criticality":`...)
			buf = strconv.AppendInt(buf, int64(c.Criticality), 10)
			buf = append(buf, `,"windows":[`...)
			for k, w := range c.Windows {
				if k > 0 {
					buf = append(buf, ',')
				}
				buf = strconv.AppendInt(buf, int64(w), 10)
			}
			buf = append(buf, "]}"...)
		}
		buf = append(buf, `],"scans":[`...)
		for j := range dt.Scans {
			sc := &dt.Scans[j]
			if j > 0 {
				buf = append(buf, ',')
			}
			buf = append(buf, `{"day":`...)
			buf = strconv.AppendInt(buf, sc.Day, 10)
			buf = append(buf, `,"accept_seq":`...)
			buf = strconv.AppendUint(buf, sc.AcceptSeq, 10)
			buf = append(buf, `,"packages":`...)
			buf = appendPackagesV2JSON(buf, sc.Packages)
			buf = append(buf, '}')
		}
		buf = append(buf, "]}"...)
	}

	// releases
	buf = append(buf, `],"releases":[`...)
	for i := range data.Releases {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = appendReleaseV3JSON(buf, &data.Releases[i])
	}

	// yanks
	buf = append(buf, `],"yanks":[`...)
	for i, y := range data.Yanks {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, `{"ecosystem":"`...)
		buf = append(buf, y.Ecosystem...)
		buf = append(buf, `","package":"`...)
		buf = append(buf, y.Package...)
		buf = append(buf, `","version":"`...)
		buf = append(buf, y.Version...)
		buf = append(buf, `","day":`...)
		buf = strconv.AppendInt(buf, y.Day, 10)
		buf = append(buf, '}')
	}

	// freezes
	buf = append(buf, `],"freezes":[`...)
	for i, f := range data.Freezes {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, `{"deployment_id":"`...)
		buf = append(buf, f.DeploymentID...)
		buf = append(buf, `","from":`...)
		buf = strconv.AppendInt(buf, f.From, 10)
		buf = append(buf, `,"until":`...)
		buf = strconv.AppendInt(buf, f.Until, 10)
		buf = append(buf, `,"day":`...)
		buf = strconv.AppendInt(buf, f.Day, 10)
		buf = append(buf, '}')
	}

	// advisories
	buf = append(buf, `],"advisories":[`...)
	for i := range data.Advisories {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = appendAdvisoryV4JSON(buf, &data.Advisories[i])
	}

	// adv_meta
	buf = append(buf, `],"adv_meta":[`...)
	for i := range data.AdvMeta {
		m := &data.AdvMeta[i]
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, `{"advisory_id":"`...)
		buf = append(buf, m.AdvisoryID...)
		buf = append(buf, `","publish_accept_seq":`...)
		buf = strconv.AppendUint(buf, m.PublishAcceptSeq, 10)
		buf = append(buf, `,"exploited_accept_seq":`...)
		buf = strconv.AppendUint(buf, m.ExploitedAcceptSeq, 10)
		buf = append(buf, `,"revisions":`...)
		buf = appendAdvRevisionsV4JSON(buf, m.Revisions)
		buf = append(buf, '}')
	}

	// acceptances
	buf = append(buf, `],"acceptances":[`...)
	for i := range data.Acceptances {
		acc := &data.Acceptances[i]
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, `{"deployment_id":"`...)
		buf = append(buf, acc.DeploymentID...)
		buf = append(buf, `","advisory_id":"`...)
		buf = append(buf, acc.AdvisoryID...)
		buf = append(buf, `","from":`...)
		buf = strconv.AppendInt(buf, acc.From, 10)
		buf = append(buf, `,"until":`...)
		buf = strconv.AppendInt(buf, acc.Until, 10)
		buf = append(buf, `,"accept_seq":`...)
		buf = strconv.AppendUint(buf, acc.AcceptSeq, 10)
		buf = append(buf, '}')
	}

	// pre_import_open
	buf = append(buf, `],"pre_import_open":[`...)
	for i := range data.PreImportOpen {
		po := &data.PreImportOpen[i]
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, `{"deployment_id":"`...)
		buf = append(buf, po.DeploymentID...)
		buf = append(buf, `","advisory_id":"`...)
		buf = append(buf, po.AdvisoryID...)
		buf = append(buf, `","opened_day":`...)
		buf = strconv.AppendInt(buf, po.OpenedDay, 10)
		buf = append(buf, '}')
	}

	// pre_import_closed_spans
	buf = append(buf, `],"pre_import_closed_spans":[`...)
	for i := range data.PreImportClosedSpans {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = appendPreImportClosedSpanV4JSON(buf, &data.PreImportClosedSpans[i])
	}

	// plans & temporal counters
	buf = append(buf, `],"plans":`...)
	buf = appendPlansJSON(buf, data.Plans)
	buf = append(buf, `,"highest_accepted_day":`...)
	buf = strconv.AppendInt(buf, data.HighestAcceptedDay, 10)
	buf = append(buf, `,"min_as_of_day":`...)
	buf = strconv.AppendInt(buf, data.MinAsOfDay, 10)
	buf = append(buf, `,"import_floor_day":`...)
	buf = strconv.AppendInt(buf, data.ImportFloorDay, 10)
	buf = append(buf, `,"accept_seq":`...)
	buf = strconv.AppendUint(buf, data.AcceptSeq, 10)
	buf = append(buf, `,"day_advance_log":[`...)
	for i, da := range data.DayAdvanceLog {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, `{"day":`...)
		buf = strconv.AppendInt(buf, da.Day, 10)
		buf = append(buf, `,"first_seq":`...)
		buf = strconv.AppendUint(buf, da.FirstSeq, 10)
		buf = append(buf, '}')
	}
	buf = append(buf, `],"idempotency_records":`...)
	buf = appendIdempotencyRecordsJSON(buf, data.IdempotencyRecords)
	buf = append(buf, '}')

	return buf, nil
}

func estimateStateV4SizeLocked(st *StoreState) int {
	n := 1024 + len(st.teams)*96 + len(st.yankedByCanon)*140 + len(st.allFreezes)*120 +
		len(st.advisories)*620 + len(st.allAcceptances)*140 + st.preImportOpenCount*120 +
		st.preImportClosedCount*160 + len(st.dayAdvanceLog)*48
	for tok, c := range st.activeTokens {
		n += 64 + len(tok)*2 + len(c.TeamID)
	}
	for tok := range st.usedTokens {
		n += 16 + len(tok)*2
	}
	for id, d := range st.deployments {
		n += 288 + len(d.Packages)*112 + len(st.depConfigHist[id])*96
		for _, sc := range st.depScanHist[id] {
			n += 80 + len(sc.Packages)*112
		}
	}
	for _, pr := range st.releasesByCanon {
		n += 160 + len(pr.Requires)*128
	}
	for _, p := range st.plansByDay {
		n += 64 + len(p.Upgrades)*144
	}
	for _, r := range st.idempotency {
		n += 160 + len(r.CallerScope) + len(r.Key)*2 + len(r.Path)*2 +
			len(r.CanonicalBody)*2 + len(r.ResponseBody)*2
	}
	return n
}

func appendCanonicalStateV4Locked(dst []byte, st *StoreState) []byte {
	buf := dst

	// teams
	teams := make([]Team, 0, len(st.teams))
	for _, t := range st.teams {
		teams = append(teams, t)
	}
	slices.SortFunc(teams, func(a, b Team) int {
		return cmp.Compare(a.TeamID, b.TeamID)
	})
	buf = append(buf, `{"teams":[`...)
	for i, t := range teams {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, `{"team_id":"`...)
		buf = append(buf, t.TeamID...)
		buf = append(buf, `"}`...)
	}

	// active_tokens, used_tokens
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

	buf = append(buf, `],"active_tokens":`...)
	buf = appendActiveTokensJSON(buf, activeTokens)
	buf = append(buf, `,"used_tokens":`...)
	buf = appendUsedTokensJSON(buf, usedTokens)

	depIDs := st.sortedDeploymentIDsLocked()

	// deployments
	buf = append(buf, `,"deployments":[`...)
	for i, depID := range depIDs {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = appendDeploymentV3JSON(buf, st.deployments[depID])
	}

	// dep_timelines
	buf = append(buf, `],"dep_timelines":[`...)
	for i, depID := range depIDs {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, `{"deployment_id":"`...)
		buf = append(buf, depID...)
		buf = append(buf, `","configs":[`...)
		srcCfgs := st.depConfigHist[depID]
		for j := range srcCfgs {
			c := &srcCfgs[j]
			if j > 0 {
				buf = append(buf, ',')
			}
			buf = append(buf, `{"day":`...)
			buf = strconv.AppendInt(buf, c.Day, 10)
			buf = append(buf, `,"accept_seq":`...)
			buf = strconv.AppendUint(buf, c.AcceptSeq, 10)
			buf = append(buf, `,"criticality":`...)
			buf = strconv.AppendInt(buf, int64(c.Criticality), 10)
			buf = append(buf, `,"windows":[`...)
			for k, w := range c.Windows {
				if k > 0 {
					buf = append(buf, ',')
				}
				buf = strconv.AppendInt(buf, int64(w), 10)
			}
			buf = append(buf, "]}"...)
		}
		buf = append(buf, `],"scans":[`...)
		srcScans := st.depScanHist[depID]
		for j, sc := range srcScans {
			if j > 0 {
				buf = append(buf, ',')
			}
			buf = append(buf, `{"day":`...)
			buf = strconv.AppendInt(buf, sc.Day, 10)
			buf = append(buf, `,"accept_seq":`...)
			buf = strconv.AppendUint(buf, sc.AcceptSeq, 10)
			buf = append(buf, `,"packages":`...)
			buf = appendPackagesV2JSON(buf, sc.Packages)
			buf = append(buf, '}')
		}
		buf = append(buf, "]}"...)
	}

	// releases
	releases := make([]Release, 0, len(st.releasesByCanon))
	for _, pr := range st.releasesByCanon {
		releases = append(releases, pr.Release)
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
	buf = append(buf, `],"releases":[`...)
	for i := range releases {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = appendReleaseV3JSON(buf, &releases[i])
	}

	// yanks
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
	buf = append(buf, `],"yanks":[`...)
	for i, y := range yanks {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, `{"ecosystem":"`...)
		buf = append(buf, y.Ecosystem...)
		buf = append(buf, `","package":"`...)
		buf = append(buf, y.Package...)
		buf = append(buf, `","version":"`...)
		buf = append(buf, y.Version...)
		buf = append(buf, `","day":`...)
		buf = strconv.AppendInt(buf, y.Day, 10)
		buf = append(buf, '}')
	}

	// freezes
	buf = append(buf, `],"freezes":[`...)
	for i, f := range st.allFreezes {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, `{"deployment_id":"`...)
		buf = append(buf, f.DeploymentID...)
		buf = append(buf, `","from":`...)
		buf = strconv.AppendInt(buf, f.From, 10)
		buf = append(buf, `,"until":`...)
		buf = strconv.AppendInt(buf, f.Until, 10)
		buf = append(buf, `,"day":`...)
		buf = strconv.AppendInt(buf, f.Day, 10)
		buf = append(buf, '}')
	}

	// advisories & adv_meta
	advPtrs := make([]*AdvisoryEntry, 0, len(st.advisories))
	for _, a := range st.advisories {
		advPtrs = append(advPtrs, a)
	}
	slices.SortFunc(advPtrs, func(a, b *AdvisoryEntry) int {
		return cmp.Compare(a.AdvisoryID, b.AdvisoryID)
	})
	buf = append(buf, `],"advisories":[`...)
	for i, a := range advPtrs {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = appendAdvisoryV4JSON(buf, &a.Advisory)
	}
	buf = append(buf, `],"adv_meta":[`...)
	for i, a := range advPtrs {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, `{"advisory_id":"`...)
		buf = append(buf, a.AdvisoryID...)
		buf = append(buf, `","publish_accept_seq":`...)
		buf = strconv.AppendUint(buf, a.PublishAcceptSeq, 10)
		buf = append(buf, `,"exploited_accept_seq":`...)
		buf = strconv.AppendUint(buf, a.ExploitedAcceptSeq, 10)
		buf = append(buf, `,"revisions":`...)
		buf = appendAdvRevisionsV4JSON(buf, a.Revisions)
		buf = append(buf, '}')
	}

	// acceptances
	buf = append(buf, `],"acceptances":[`...)
	for i := range st.allAcceptances {
		acc := &st.allAcceptances[i]
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, `{"deployment_id":"`...)
		buf = append(buf, acc.DeploymentID...)
		buf = append(buf, `","advisory_id":"`...)
		buf = append(buf, acc.AdvisoryID...)
		buf = append(buf, `","from":`...)
		buf = strconv.AppendInt(buf, acc.From, 10)
		buf = append(buf, `,"until":`...)
		buf = strconv.AppendInt(buf, acc.Until, 10)
		buf = append(buf, `,"accept_seq":`...)
		buf = strconv.AppendUint(buf, acc.AcceptSeq, 10)
		buf = append(buf, '}')
	}

	// pre_import_open
	buf = append(buf, `],"pre_import_open":[`...)
	if st.preImportOpenCount > 0 {
		openScratch := make([]PreImportOpenRecord, 0, 256)
		wroteOpen := false
		for _, depID := range depIDs {
			depOpen := st.preImportOpenByDep[depID]
			if len(depOpen) == 0 {
				continue
			}
			openScratch = openScratch[:0]
			for advID, od := range depOpen {
				openScratch = append(openScratch, PreImportOpenRecord{
					DeploymentID: depID,
					AdvisoryID:   advID,
					OpenedDay:    od,
				})
			}
			if len(openScratch) > 1 {
				slices.SortFunc(openScratch, func(a, b PreImportOpenRecord) int {
					return cmp.Compare(a.AdvisoryID, b.AdvisoryID)
				})
			}
			for i := range openScratch {
				po := &openScratch[i]
				if wroteOpen {
					buf = append(buf, ',')
				}
				wroteOpen = true
				buf = append(buf, `{"deployment_id":"`...)
				buf = append(buf, po.DeploymentID...)
				buf = append(buf, `","advisory_id":"`...)
				buf = append(buf, po.AdvisoryID...)
				buf = append(buf, `","opened_day":`...)
				buf = strconv.AppendInt(buf, po.OpenedDay, 10)
				buf = append(buf, '}')
			}
		}
	}

	// pre_import_closed_spans
	buf = append(buf, `],"pre_import_closed_spans":[`...)
	if st.preImportClosedCount > 0 {
		closedScratch := make([]ClosedExposureSpan, 0, 256)
		wroteClosed := false
		for _, depID := range depIDs {
			depClosed := st.preImportClosedByDep[depID]
			if len(depClosed) == 0 {
				continue
			}
			closedScratch = closedScratch[:0]
			for _, list := range depClosed {
				closedScratch = append(closedScratch, list...)
			}
			if len(closedScratch) > 1 {
				slices.SortFunc(closedScratch, func(a, b ClosedExposureSpan) int {
					if c := cmp.Compare(a.AdvisoryID, b.AdvisoryID); c != 0 {
						return c
					}
					return cmp.Compare(a.StartDay, b.StartDay)
				})
			}
			for i := range closedScratch {
				if wroteClosed {
					buf = append(buf, ',')
				}
				wroteClosed = true
				buf = appendPreImportClosedSpanV4JSON(buf, &closedScratch[i])
			}
		}
	}

	// plans
	planDays := make([]int64, 0, len(st.plansByDay))
	for d := range st.plansByDay {
		planDays = append(planDays, d)
	}
	slices.Sort(planDays)
	buf = append(buf, `],"plans":[`...)
	for i, d := range planDays {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = appendPlanJSON(buf, st.plansByDay[d])
	}

	buf = append(buf, `],"highest_accepted_day":`...)
	buf = strconv.AppendInt(buf, st.highestAcceptedDay, 10)
	buf = append(buf, `,"min_as_of_day":`...)
	buf = strconv.AppendInt(buf, st.minAsOfDay, 10)
	buf = append(buf, `,"import_floor_day":`...)
	buf = strconv.AppendInt(buf, st.importFloorDay, 10)
	buf = append(buf, `,"accept_seq":`...)
	buf = strconv.AppendUint(buf, st.acceptSeq, 10)
	buf = append(buf, `,"day_advance_log":[`...)
	for i, da := range st.dayAdvanceLog {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, `{"day":`...)
		buf = strconv.AppendInt(buf, da.Day, 10)
		buf = append(buf, `,"first_seq":`...)
		buf = strconv.AppendUint(buf, da.FirstSeq, 10)
		buf = append(buf, '}')
	}

	// idempotency_records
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
	buf = append(buf, `],"idempotency_records":`...)
	buf = appendIdempotencyRecordsJSON(buf, idemp)
	buf = append(buf, '}')

	return buf
}

func marshalDiskSnapshotV4(snap DiskSnapshot) ([]byte, error) {
	if len(snap.Data.DepTimelines) == 0 && (len(snap.Data.DepHistories) > 0 || (len(snap.Data.Deployments) > 0 && len(snap.Data.AdvMeta) == 0)) {
		upgradeLegacySnapshotToV4InMemory(&snap.Data)
	}
	buf := make([]byte, 0, 128+estimateSnapshotDataV4Size(snap.Data))
	buf = append(buf, `{"generation":`...)
	buf = strconv.AppendUint(buf, snap.Generation, 10)
	buf = append(buf, `,"wal_seq":`...)
	buf = strconv.AppendUint(buf, snap.WalSeq, 10)
	buf = append(buf, `,"data":`...)
	var err error
	buf, err = appendCanonicalSnapshotDataV4(buf, snap.Data)
	if err != nil {
		return nil, err
	}
	buf = append(buf, '}')
	return buf, nil
}

func marshalDiskSnapshotFromStateLocked(generation, walSeq uint64, st *StoreState) []byte {
	buf := make([]byte, 0, 128+estimateStateV4SizeLocked(st))
	buf = append(buf, `{"generation":`...)
	buf = strconv.AppendUint(buf, generation, 10)
	buf = append(buf, `,"wal_seq":`...)
	buf = strconv.AppendUint(buf, walSeq, 10)
	buf = append(buf, `,"data":`...)
	buf = appendCanonicalStateV4Locked(buf, st)
	buf = append(buf, '}')
	return buf
}

var flateBestSpeedPool = sync.Pool{
	New: func() any {
		w, _ := flate.NewWriter(nil, flate.BestSpeed)
		return w
	},
}

func deflateCanonicalExportV3(canonicalRaw []byte) ([]byte, error) {
	var zBuf bytes.Buffer
	zBuf.Grow(len(canonicalRaw)/8 + 512)
	fw := flateBestSpeedPool.Get().(*flate.Writer)
	fw.Reset(&zBuf)
	if _, err := fw.Write(canonicalRaw); err != nil {
		fw.Reset(io.Discard)
		flateBestSpeedPool.Put(fw)
		return nil, err
	}
	if err := fw.Close(); err != nil {
		fw.Reset(io.Discard)
		flateBestSpeedPool.Put(fw)
		return nil, err
	}
	fw.Reset(io.Discard)
	flateBestSpeedPool.Put(fw)
	return zBuf.Bytes(), nil
}

func compressAndWrapExportV3(canonicalRaw []byte) ([]byte, error) {
	compBytes, err := deflateCanonicalExportV3(canonicalRaw)
	if err != nil {
		return nil, err
	}

	h := sha256.New()
	_, _ = h.Write([]byte(exportChecksumPrefV3Z))
	_, _ = h.Write(compBytes)
	var sum [32]byte
	h.Sum(sum[:0])
	var hexSum [64]byte
	hex.Encode(hexSum[:], sum[:])

	b64Len := base64.StdEncoding.EncodedLen(len(compBytes))
	out := make([]byte, 0, 160+b64Len)
	out = append(out, `{"format":"`...)
	out = append(out, exportFormatTagV3...)
	out = append(out, `","format_version":`...)
	out = strconv.AppendInt(out, exportFormatVerV3, 10)
	out = append(out, `,"sha256":"`...)
	out = append(out, hexSum[:]...)
	out = append(out, `","payload_z":"`...)
	b64Off := len(out)
	out = out[:b64Off+b64Len]
	base64.StdEncoding.Encode(out[b64Off:b64Off+b64Len], compBytes)
	out = append(out, `"}`...)
	return out, nil
}

func compressAndWrapExportV4(canonicalRaw []byte) ([]byte, error) {
	compBytes, err := deflateCanonicalExportV3(canonicalRaw)
	if err != nil {
		return nil, err
	}

	h := sha256.New()
	_, _ = h.Write([]byte(exportChecksumPrefV4Z))
	_, _ = h.Write(compBytes)
	var sum [32]byte
	h.Sum(sum[:0])
	var hexSum [64]byte
	hex.Encode(hexSum[:], sum[:])

	b64Len := base64.StdEncoding.EncodedLen(len(compBytes))
	out := make([]byte, 0, 160+b64Len)
	out = append(out, `{"format":"`...)
	out = append(out, exportFormatTagV4...)
	out = append(out, `","format_version":`...)
	out = strconv.AppendInt(out, exportFormatVerV4, 10)
	out = append(out, `,"sha256":"`...)
	out = append(out, hexSum[:]...)
	out = append(out, `","payload_z":"`...)
	b64Off := len(out)
	out = out[:b64Off+b64Len]
	base64.StdEncoding.Encode(out[b64Off:b64Off+b64Len], compBytes)
	out = append(out, `"}`...)
	return out, nil
}

// MarshalExportDocument builds a signed/sealed Stage 4 ExportEnvelope in one compact JSON document.
func MarshalExportDocument(data SnapshotData) ([]byte, error) {
	if len(data.DepTimelines) == 0 && (len(data.DepHistories) > 0 || (len(data.Deployments) > 0 && len(data.AdvMeta) == 0)) {
		upgradeLegacySnapshotToV4InMemory(&data)
	}
	tmpState, err := buildStateFromSnapshot(data, 1, 0)
	if err != nil {
		return nil, err
	}
	estSize := estimateStateV4SizeLocked(tmpState)
	canonicalRaw := appendCanonicalStateV4Locked(make([]byte, 0, estSize), tmpState)
	return compressAndWrapExportV4(canonicalRaw)
}

func buildCanonicalStateIntoLocked(dst []byte, st *StoreState) []byte {
	estSize := estimateStateV4SizeLocked(st)
	var buf []byte
	if cap(dst) >= estSize {
		buf = dst[:0]
	} else {
		buf = make([]byte, 0, estSize)
	}
	return appendCanonicalStateV4Locked(buf, st)
}

// ParseAndVerifyImportDocument accepts Stage 4, Stage 3, Stage 2, and Stage 1 exports,
// enforcing §13 authenticity/canonicality and Stage 4 upgrade floor semantics.
func ParseAndVerifyImportDocument(raw []byte) (SnapshotData, error) {
	data, _, err := parseVerifyImportInternal(raw)
	return data, err
}

// ParseVerifyAndBuildImportState parses, authenticates, and constructs the indexed *StoreState
// in a single pass (avoiding redundant double rebuilds on Stage 4 v4z imports).
func ParseVerifyAndBuildImportState(raw []byte) (*StoreState, error) {
	data, prebuilt, err := parseVerifyImportInternal(raw)
	if err != nil {
		return nil, err
	}
	if prebuilt != nil {
		return prebuilt, nil
	}
	return buildStateFromSnapshot(data, 1, 0)
}

func parseVerifyImportInternal(raw []byte) (SnapshotData, *StoreState, error) {
	val, err := ParseStrictJSON(raw)
	if err != nil {
		return SnapshotData{}, nil, err
	}
	if val.Kind != JObject {
		return SnapshotData{}, nil, fmt.Errorf("expected JSON object")
	}
	if _, hasPayloadZ := val.Obj["payload_z"]; hasPayloadZ {
		obj, err := val.RequireObject("format", "format_version", "sha256", "payload_z")
		if err != nil {
			return SnapshotData{}, nil, err
		}
		format, err := GetRequiredString(obj, "format")
		if err != nil {
			return SnapshotData{}, nil, fmt.Errorf("invalid export format")
		}
		ver, err := GetRequiredInt64(obj, "format_version", 3, 4)
		if err != nil {
			return SnapshotData{}, nil, fmt.Errorf("invalid export format_version")
		}
		var checksumPref string
		switch {
		case format == exportFormatTagV4 && ver == exportFormatVerV4:
			checksumPref = exportChecksumPrefV4Z
		case format == exportFormatTagV3 && ver == exportFormatVerV3:
			checksumPref = exportChecksumPrefV3Z
		default:
			return SnapshotData{}, nil, fmt.Errorf("invalid export format/version pair")
		}

		gotSha, err := GetRequiredString(obj, "sha256")
		if err != nil || len(gotSha) != 64 {
			return SnapshotData{}, nil, fmt.Errorf("invalid export checksum")
		}
		payloadZ, err := GetRequiredString(obj, "payload_z")
		if err != nil || len(payloadZ) == 0 || len(payloadZ)%4 != 0 {
			return SnapshotData{}, nil, fmt.Errorf("invalid export payload_z")
		}
		compBytes, err := base64.StdEncoding.DecodeString(payloadZ)
		if err != nil || base64.StdEncoding.EncodeToString(compBytes) != payloadZ {
			return SnapshotData{}, nil, fmt.Errorf("invalid base64 in export payload_z")
		}
		h := sha256.New()
		_, _ = h.Write([]byte(checksumPref))
		_, _ = h.Write(compBytes)
		expectedSha := hex.EncodeToString(h.Sum(nil))
		if subtle.ConstantTimeCompare([]byte(gotSha), []byte(expectedSha)) != 1 {
			return SnapshotData{}, nil, fmt.Errorf("export checksum mismatch")
		}
		br := bytes.NewReader(compBytes)
		fr := flate.NewReader(br)
		canonicalRaw, readErr := io.ReadAll(io.LimitReader(fr, maxImportBodyBytes+1))
		closeErr := fr.Close()
		if readErr != nil || closeErr != nil || int64(len(canonicalRaw)) > maxImportBodyBytes || br.Len() != 0 {
			return SnapshotData{}, nil, fmt.Errorf("corrupt compressed export payload")
		}
		reCompBytes, err := deflateCanonicalExportV3(canonicalRaw)
		if err != nil || !bytes.Equal(reCompBytes, compBytes) {
			return SnapshotData{}, nil, fmt.Errorf("non-canonical compressed export payload")
		}

		var parsedData SnapshotData
		if err := json.Unmarshal(canonicalRaw, &parsedData); err != nil {
			return SnapshotData{}, nil, fmt.Errorf("invalid snapshot payload: %w", err)
		}

		if ver == exportFormatVerV4 {
			tmpState, err := buildStateFromSnapshot(parsedData, 1, 0)
			if err != nil {
				return SnapshotData{}, nil, fmt.Errorf("invalid stage-4 snapshot state: %w", err)
			}
			reCanonical := appendCanonicalStateV4Locked(make([]byte, 0, len(canonicalRaw)+64), tmpState)
			if !bytes.Equal(reCanonical, canonicalRaw) {
				return SnapshotData{}, nil, fmt.Errorf("non-canonical stage-4 snapshot payload")
			}
			return parsedData, tmpState, nil
		}

		// Stage 3 compact v3z payload upgrade -> Stage 4:
		reCanonical, err := appendCanonicalSnapshotDataV3(make([]byte, 0, len(canonicalRaw)+64), parsedData)
		if err != nil || !bytes.Equal(reCanonical, canonicalRaw) {
			return SnapshotData{}, nil, fmt.Errorf("non-canonical stage-3 snapshot payload")
		}
		if err := validateStage3SnapshotBeforeUpgrade(parsedData); err != nil {
			return SnapshotData{}, nil, err
		}
		upgradeImportedV3ToV4(&parsedData)
		return parsedData, nil, nil
	}

	obj, err := val.RequireObject("format", "format_version", "sha256", "data")
	if err != nil {
		return SnapshotData{}, nil, err
	}
	format, err := GetRequiredString(obj, "format")
	if err != nil {
		return SnapshotData{}, nil, fmt.Errorf("invalid export format")
	}
	ver, err := GetRequiredInt64(obj, "format_version", 1, 3)
	if err != nil {
		return SnapshotData{}, nil, fmt.Errorf("invalid export format_version")
	}
	gotSha, err := GetRequiredString(obj, "sha256")
	if err != nil || len(gotSha) != 64 {
		return SnapshotData{}, nil, fmt.Errorf("invalid export checksum")
	}
	dataVal, ok := obj["data"]
	if !ok || dataVal.Kind != JObject {
		return SnapshotData{}, nil, fmt.Errorf("missing data object")
	}

	switch {
	case format == exportFormatTagV3 && ver == exportFormatVerV3:
		parsedData, err := parseStrictSnapshotDataV3(dataVal)
		if err != nil {
			return SnapshotData{}, nil, err
		}
		estSize := estimateSnapshotDataV3Size(parsedData)
		canonicalRaw, err := appendCanonicalSnapshotDataV3(make([]byte, 0, estSize), parsedData)
		if err != nil {
			return SnapshotData{}, nil, err
		}
		h := sha256.New()
		_, _ = h.Write([]byte(exportChecksumPrefV3))
		_, _ = h.Write(canonicalRaw)
		expectedSha := hex.EncodeToString(h.Sum(nil))
		if subtle.ConstantTimeCompare([]byte(gotSha), []byte(expectedSha)) != 1 {
			return SnapshotData{}, nil, fmt.Errorf("stage-3 export checksum mismatch")
		}
		if err := validateStage3SnapshotBeforeUpgrade(parsedData); err != nil {
			return SnapshotData{}, nil, err
		}
		upgradeImportedV3ToV4(&parsedData)
		return parsedData, nil, nil

	case format == exportFormatTagV2 && ver == exportFormatVerV2:
		parsedData, err := parseStrictSnapshotDataV2(dataVal)
		if err != nil {
			return SnapshotData{}, nil, err
		}
		estSize := 512 + len(parsedData.Teams)*32 + len(parsedData.Deployments)*1500 +
			len(parsedData.Releases)*80 + len(parsedData.Advisories)*200 + len(parsedData.OpenExposures)*192
		canonicalRaw, err := appendCanonicalSnapshotDataV2(make([]byte, 0, estSize), parsedData)
		if err != nil {
			return SnapshotData{}, nil, err
		}
		h := sha256.New()
		_, _ = h.Write([]byte(exportChecksumPrefV2))
		_, _ = h.Write(canonicalRaw)
		expectedSha := hex.EncodeToString(h.Sum(nil))
		if subtle.ConstantTimeCompare([]byte(gotSha), []byte(expectedSha)) != 1 {
			return SnapshotData{}, nil, fmt.Errorf("stage-2 export checksum mismatch")
		}
		upgradeImportedPreV3ToV3(&parsedData)
		upgradeImportedV3ToV4(&parsedData)
		return parsedData, nil, nil

	case format == exportFormatTagV1 && ver == exportFormatVerV1:
		parsedData, err := parseAndVerifyStage1Import(dataVal, gotSha)
		if err != nil {
			return SnapshotData{}, nil, err
		}
		upgradeImportedPreV3ToV3(&parsedData)
		upgradeImportedV3ToV4(&parsedData)
		return parsedData, nil, nil

	default:
		return SnapshotData{}, nil, fmt.Errorf("unsupported export format %q v%d", format, ver)
	}
}

// upgradeImportedPreV3ToV3 populates Stage 3 fields after verifying a Stage 1 or Stage 2 export seal.
func upgradeImportedPreV3ToV3(data *SnapshotData) {
	// Record the highest day present anywhere in the imported document.
	maxDay := data.HighestAcceptedDay
	for _, r := range data.Releases {
		if r.Day > maxDay {
			maxDay = r.Day
		}
	}
	for _, y := range data.Yanks {
		if y.Day > maxDay {
			maxDay = y.Day
		}
	}
	for _, f := range data.Freezes {
		if f.Day > maxDay {
			maxDay = f.Day
		}
	}
	for _, a := range data.Advisories {
		if a.PublishedDay > maxDay {
			maxDay = a.PublishedDay
		}
		if a.ExploitedDay != nil && *a.ExploitedDay > maxDay {
			maxDay = *a.ExploitedDay
		}
	}
	for _, d := range data.Deployments {
		if d.LastScanDay != nil && *d.LastScanDay > maxDay {
			maxDay = *d.LastScanDay
		}
	}
	for _, e := range data.OpenExposures {
		if e.OpenedDay > maxDay {
			maxDay = e.OpenedDay
		}
	}
	for _, p := range data.Plans {
		if p.Day > maxDay {
			maxDay = p.Day
		}
	}
	data.HighestAcceptedDay = maxDay
	data.MinAsOfDay = maxDay

	for i := range data.Releases {
		if data.Releases[i].Requires == nil {
			data.Releases[i].Requires = []Requirement{}
		}
	}

	data.DepHistories = make([]DepHistoryRecordV3, 0, len(data.Deployments))
	for i := range data.Deployments {
		d := &data.Deployments[i]
		sortDeploymentPackages(d.Packages)
		data.DepHistories = append(data.DepHistories, DepHistoryRecordV3{
			DeploymentID:     d.DeploymentID,
			CurrentConfigDay: maxDay,
			PriorConfigs:     []DepConfigAtDay{},
			PriorScans:       []DepScanRecord{},
		})
	}

	data.ClosedSpans = []ClosedExposureSpan{}
}

func validateStage3SnapshotBeforeUpgrade(data SnapshotData) error {
	depMap := make(map[string]*Deployment, len(data.Deployments))
	for i := range data.Deployments {
		d := &data.Deployments[i]
		depMap[d.DeploymentID] = d
	}
	if len(data.DepHistories) != len(data.Deployments) {
		return fmt.Errorf("stage-3 dep_histories count %d != deployments count %d", len(data.DepHistories), len(data.Deployments))
	}
	seenDH := make(map[string]struct{}, len(data.DepHistories))
	for _, dh := range data.DepHistories {
		dep, ok := depMap[dh.DeploymentID]
		if !ok {
			return fmt.Errorf("stage-3 dep_histories unknown deployment %q", dh.DeploymentID)
		}
		if _, dup := seenDH[dh.DeploymentID]; dup {
			return fmt.Errorf("stage-3 duplicate dep_histories %q", dh.DeploymentID)
		}
		seenDH[dh.DeploymentID] = struct{}{}
		if dh.CurrentConfigDay < 0 || dh.CurrentConfigDay > data.HighestAcceptedDay {
			return fmt.Errorf("stage-3 current_config_day out of range")
		}
		for i, c := range dh.PriorConfigs {
			if c.Day < 0 || c.Day >= dh.CurrentConfigDay || (i > 0 && c.Day <= dh.PriorConfigs[i-1].Day) {
				return fmt.Errorf("stage-3 invalid prior_configs timeline")
			}
		}
		firstCfgDay := dh.CurrentConfigDay
		if len(dh.PriorConfigs) > 0 {
			firstCfgDay = dh.PriorConfigs[0].Day
		}
		if firstCfgDay > data.MinAsOfDay {
			return fmt.Errorf("stage-3 initial config day > min_as_of_day")
		}
		if dep.LastScanDay == nil {
			if len(dh.PriorScans) != 0 {
				return fmt.Errorf("stage-3 prior_scans present with null last_scan_day")
			}
		} else {
			for i, sc := range dh.PriorScans {
				if sc.Day < 0 || sc.Day >= *dep.LastScanDay || (i > 0 && sc.Day <= dh.PriorScans[i-1].Day) {
					return fmt.Errorf("stage-3 invalid prior_scans timeline")
				}
			}
		}
	}

	advMap := make(map[string]*Advisory, len(data.Advisories))
	for i := range data.Advisories {
		advMap[data.Advisories[i].AdvisoryID] = &data.Advisories[i]
	}
	seenOpen := make(map[expKey]int64, len(data.OpenExposures))
	for _, exp := range data.OpenExposures {
		dep, okD := depMap[exp.DeploymentID]
		adv, okA := advMap[exp.AdvisoryID]
		if !okD || !okA {
			return fmt.Errorf("stage-3 open_exposure unknown deployment or advisory")
		}
		if exp.Ecosystem != adv.Ecosystem || exp.Package != adv.Package {
			return fmt.Errorf("stage-3 open_exposure package mismatch")
		}
		if exp.OpenedDay < 0 || exp.OpenedDay > data.HighestAcceptedDay {
			return fmt.Errorf("stage-3 open_exposure opened_day out of range")
		}
		if exp.FixBy != exp.OpenedDay+FixByOffset(adv.Severity) {
			return fmt.Errorf("stage-3 open_exposure fix_by mismatch")
		}
		matchedPkg := false
		for _, pv := range dep.Packages {
			if pv.Ecosystem == exp.Ecosystem && pv.Package == exp.Package && pv.Version == exp.Version {
				matchedPkg = true
				break
			}
		}
		if !matchedPkg {
			return fmt.Errorf("stage-3 open_exposure version mismatch")
		}
		ek := expKey{depID: exp.DeploymentID, advID: exp.AdvisoryID}
		if _, dup := seenOpen[ek]; dup {
			return fmt.Errorf("stage-3 duplicate open_exposure")
		}
		seenOpen[ek] = max(exp.OpenedDay, data.MinAsOfDay)
	}

	for _, cs := range data.ClosedSpans {
		adv, okA := advMap[cs.AdvisoryID]
		if _, okD := depMap[cs.DeploymentID]; !okD || !okA {
			return fmt.Errorf("stage-3 closed_span unknown deployment or advisory")
		}
		if cs.FixBy != cs.OpenedDay+FixByOffset(adv.Severity) {
			return fmt.Errorf("stage-3 closed_span fix_by mismatch")
		}
	}
	return nil
}

// upgradeImportedV3ToV4 populates Stage 4 bitemporal timelines and floors from a verified Stage 3 snapshot.
func upgradeImportedV3ToV4(data *SnapshotData) {
	maxDay := data.HighestAcceptedDay
	for _, r := range data.Releases {
		if r.Day > maxDay {
			maxDay = r.Day
		}
	}
	for _, y := range data.Yanks {
		if y.Day > maxDay {
			maxDay = y.Day
		}
	}
	for _, f := range data.Freezes {
		if f.Day > maxDay {
			maxDay = f.Day
		}
	}
	for _, a := range data.Advisories {
		if a.PublishedDay > maxDay {
			maxDay = a.PublishedDay
		}
		if a.ExploitedDay != nil && *a.ExploitedDay > maxDay {
			maxDay = *a.ExploitedDay
		}
	}
	for _, d := range data.Deployments {
		if d.LastScanDay != nil && *d.LastScanDay > maxDay {
			maxDay = *d.LastScanDay
		}
	}
	for _, e := range data.OpenExposures {
		if e.OpenedDay > maxDay {
			maxDay = e.OpenedDay
		}
	}
	for _, cs := range data.ClosedSpans {
		if cs.EndDay > maxDay {
			maxDay = cs.EndDay
		}
	}
	for _, p := range data.Plans {
		if p.Day > maxDay {
			maxDay = p.Day
		}
	}
	data.HighestAcceptedDay = maxDay
	data.ImportFloorDay = maxDay
	data.AcceptSeq = 0
	data.DayAdvanceLog = []DayAdvanceEntry{}
	data.Acceptances = []StoredAcceptance{}

	convertV3FieldsToV4Timelines(data)
}

// upgradeLegacySnapshotToV4InMemory converts in-memory Stage 2/3 test SnapshotData literals into Stage 4 layout.
func upgradeLegacySnapshotToV4InMemory(data *SnapshotData) {
	if len(data.DepHistories) == 0 && len(data.Deployments) > 0 {
		upgradeImportedPreV3ToV3(data)
	}
	data.ImportFloorDay = data.MinAsOfDay
	data.AcceptSeq = 0
	data.DayAdvanceLog = []DayAdvanceEntry{}
	if data.Acceptances == nil {
		data.Acceptances = []StoredAcceptance{}
	}
	convertV3FieldsToV4Timelines(data)
}

func convertV3FieldsToV4Timelines(data *SnapshotData) {
	dhByDep := make(map[string]DepHistoryRecordV3, len(data.DepHistories))
	for _, dh := range data.DepHistories {
		dhByDep[dh.DeploymentID] = dh
	}

	data.DepTimelines = make([]DepHistoryRecord, 0, len(data.Deployments))
	for i := range data.Deployments {
		d := &data.Deployments[i]
		sortDeploymentPackages(d.Packages)
		dh, hasDH := dhByDep[d.DeploymentID]

		var cfgs []DepConfigAtDay
		if hasDH {
			cfgs = make([]DepConfigAtDay, 0, len(dh.PriorConfigs)+1)
			for _, pc := range dh.PriorConfigs {
				c := pc.Clone()
				c.AcceptSeq = 0
				cfgs = append(cfgs, c)
			}
			wins := make([]int, len(d.Windows))
			copy(wins, d.Windows)
			cfgs = append(cfgs, DepConfigAtDay{
				Day:         dh.CurrentConfigDay,
				AcceptSeq:   0,
				Criticality: d.Criticality,
				Windows:     wins,
			})
		} else {
			wins := make([]int, len(d.Windows))
			copy(wins, d.Windows)
			cfgs = []DepConfigAtDay{{
				Day:         data.MinAsOfDay,
				AcceptSeq:   0,
				Criticality: d.Criticality,
				Windows:     wins,
			}}
		}

		var scans []DepScanRecord
		if d.LastScanDay != nil {
			if hasDH {
				scans = make([]DepScanRecord, 0, len(dh.PriorScans)+1)
				for _, ps := range dh.PriorScans {
					pkgs := make([]PackageVersion, len(ps.Packages))
					copy(pkgs, ps.Packages)
					sortDeploymentPackages(pkgs)
					scans = append(scans, DepScanRecord{
						Day:       ps.Day,
						AcceptSeq: 0,
						Packages:  pkgs,
					})
				}
			}
			curPkgs := make([]PackageVersion, len(d.Packages))
			copy(curPkgs, d.Packages)
			scans = append(scans, DepScanRecord{
				Day:       *d.LastScanDay,
				AcceptSeq: 0,
				Packages:  curPkgs,
			})
		} else {
			scans = []DepScanRecord{}
		}

		data.DepTimelines = append(data.DepTimelines, DepHistoryRecord{
			DeploymentID: d.DeploymentID,
			Configs:      cfgs,
			Scans:        scans,
		})
	}

	data.AdvMeta = make([]StoredAdvisoryMeta, 0, len(data.Advisories))
	for i := range data.Advisories {
		a := &data.Advisories[i]
		a.AmendedDay = nil
		a.WithdrawnDay = nil
		data.AdvMeta = append(data.AdvMeta, StoredAdvisoryMeta{
			AdvisoryID:         a.AdvisoryID,
			PublishAcceptSeq:   0,
			ExploitedAcceptSeq: 0,
			Revisions: []AdvRevision{{
				Day:       a.PublishedDay,
				AcceptSeq: 0,
				Ranges:    cloneVersionRanges(a.Ranges),
				Severity:  a.Severity,
				Withdrawn: false,
			}},
		})
	}

	data.PreImportOpen = make([]PreImportOpenRecord, 0, len(data.OpenExposures))
	for _, exp := range data.OpenExposures {
		data.PreImportOpen = append(data.PreImportOpen, PreImportOpenRecord{
			DeploymentID: exp.DeploymentID,
			AdvisoryID:   exp.AdvisoryID,
			OpenedDay:    exp.OpenedDay,
		})
	}
	slices.SortFunc(data.PreImportOpen, func(a, b PreImportOpenRecord) int {
		if c := cmp.Compare(a.DeploymentID, b.DeploymentID); c != 0 {
			return c
		}
		return cmp.Compare(a.AdvisoryID, b.AdvisoryID)
	})

	data.PreImportClosedSpans = make([]ClosedExposureSpan, 0, len(data.ClosedSpans))
	for _, cs := range data.ClosedSpans {
		data.PreImportClosedSpans = append(data.PreImportClosedSpans, ClosedExposureSpan{
			DeploymentID: cs.DeploymentID,
			AdvisoryID:   cs.AdvisoryID,
			StartDay:     cs.StartDay,
			EndDay:       cs.EndDay,
			OpenedDay:    cs.OpenedDay,
		})
	}
	slices.SortFunc(data.PreImportClosedSpans, func(a, b ClosedExposureSpan) int {
		if c := cmp.Compare(a.DeploymentID, b.DeploymentID); c != 0 {
			return c
		}
		if c := cmp.Compare(a.AdvisoryID, b.AdvisoryID); c != 0 {
			return c
		}
		return cmp.Compare(a.StartDay, b.StartDay)
	})

	data.DepHistories = nil
	data.OpenExposures = nil
	data.ClosedSpans = nil
}

func parseStrictSnapshotDataV3(dataVal JValue) (SnapshotData, error) {
	obj, err := dataVal.RequireObject(
		"teams",
		"active_tokens",
		"used_tokens",
		"deployments",
		"dep_histories",
		"releases",
		"yanks",
		"freezes",
		"advisories",
		"open_exposures",
		"closed_spans",
		"plans",
		"highest_accepted_day",
		"min_as_of_day",
		"idempotency_records",
	)
	if err != nil {
		return SnapshotData{}, err
	}

	var out SnapshotData
	out.HighestAcceptedDay, err = GetRequiredInt64(obj, "highest_accepted_day", 0, maxSafeDay)
	if err != nil {
		return SnapshotData{}, err
	}
	out.MinAsOfDay, err = GetRequiredInt64(obj, "min_as_of_day", 0, out.HighestAcceptedDay)
	if err != nil {
		return SnapshotData{}, err
	}

	if out.Teams, out.UsedTokens, out.ActiveTokens, out.IdempotencyRecords, err = parseCommonSnapshotSections(obj); err != nil {
		return SnapshotData{}, err
	}

	if out.Deployments, err = parseStrictDeploymentsV2(obj); err != nil {
		return SnapshotData{}, err
	}

	// DepHistories
	dhArr, err := GetRequiredArray(obj, "dep_histories")
	if err != nil {
		return SnapshotData{}, err
	}
	out.DepHistories = make([]DepHistoryRecordV3, 0, len(dhArr))
	for _, dhv := range dhArr {
		dho, err := dhv.RequireObject("deployment_id", "current_config_day", "prior_configs", "prior_scans")
		if err != nil {
			return SnapshotData{}, err
		}
		did, err := GetRequiredString(dho, "deployment_id")
		if err != nil || !IsValidID(did) {
			return SnapshotData{}, fmt.Errorf("invalid dep_histories deployment_id")
		}
		curCfgDay, err := GetRequiredInt64(dho, "current_config_day", 0, maxSafeDay)
		if err != nil {
			return SnapshotData{}, err
		}
		cfgArr, err := GetRequiredArray(dho, "prior_configs")
		if err != nil {
			return SnapshotData{}, err
		}
		cfgs := make([]DepConfigAtDay, 0, len(cfgArr))
		for _, cv := range cfgArr {
			co, err := cv.RequireObject("day", "criticality", "windows")
			if err != nil {
				return SnapshotData{}, err
			}
			day, err := GetRequiredInt64(co, "day", 0, maxSafeDay)
			if err != nil {
				return SnapshotData{}, err
			}
			crit, err := GetRequiredInt64(co, "criticality", 1, 5)
			if err != nil {
				return SnapshotData{}, err
			}
			winsVal, err := GetRequiredArray(co, "windows")
			if err != nil {
				return SnapshotData{}, err
			}
			wins, err := parseWindowsArray(winsVal)
			if err != nil {
				return SnapshotData{}, err
			}
			cfgs = append(cfgs, DepConfigAtDay{
				Day:         day,
				Criticality: int(crit),
				Windows:     wins,
			})
		}
		scArr, err := GetRequiredArray(dho, "prior_scans")
		if err != nil {
			return SnapshotData{}, err
		}
		scans := make([]DepScanRecord, 0, len(scArr))
		for _, sv := range scArr {
			so, err := sv.RequireObject("day", "packages")
			if err != nil {
				return SnapshotData{}, err
			}
			day, err := GetRequiredInt64(so, "day", 0, maxSafeDay)
			if err != nil {
				return SnapshotData{}, err
			}
			pkgsVal, err := GetRequiredArray(so, "packages")
			if err != nil {
				return SnapshotData{}, err
			}
			pkgs, err := parseStrictSnapshotPackagesV2(pkgsVal)
			if err != nil {
				return SnapshotData{}, err
			}
			scans = append(scans, DepScanRecord{
				Day:      day,
				Packages: pkgs,
			})
		}
		out.DepHistories = append(out.DepHistories, DepHistoryRecordV3{
			DeploymentID:     did,
			CurrentConfigDay: curCfgDay,
			PriorConfigs:     cfgs,
			PriorScans:       scans,
		})
	}

	// Releases (v3: includes requires)
	relsArr, err := GetRequiredArray(obj, "releases")
	if err != nil {
		return SnapshotData{}, err
	}
	out.Releases = make([]Release, 0, len(relsArr))
	for _, rv := range relsArr {
		ro, err := rv.RequireObject("ecosystem", "package", "version", "day", "requires")
		if err != nil {
			return SnapshotData{}, err
		}
		eco, err := GetRequiredString(ro, "ecosystem")
		if err != nil || !IsValidEcosystem(eco) {
			return SnapshotData{}, fmt.Errorf("invalid release ecosystem")
		}
		pkg, err := GetRequiredString(ro, "package")
		if err != nil || !IsValidPackageName(pkg) {
			return SnapshotData{}, fmt.Errorf("invalid release package")
		}
		ver, err := GetRequiredString(ro, "version")
		if err != nil {
			return SnapshotData{}, err
		}
		if _, err := ParseEcoVersion(eco, ver); err != nil {
			return SnapshotData{}, err
		}
		day, err := GetRequiredInt64(ro, "day", 0, maxSafeDay)
		if err != nil {
			return SnapshotData{}, err
		}
		reqsArr, err := GetRequiredArray(ro, "requires")
		if err != nil {
			return SnapshotData{}, err
		}
		reqs, _, err := parseRequiresArray(eco, pkg, reqsArr)
		if err != nil {
			return SnapshotData{}, err
		}
		out.Releases = append(out.Releases, Release{
			Ecosystem: eco,
			Package:   pkg,
			Version:   ver,
			Day:       day,
			Requires:  reqs,
		})
	}

	if out.Yanks, out.Freezes, out.Advisories, out.OpenExposures, out.Plans, err = parseRemainingV2Sections(obj); err != nil {
		return SnapshotData{}, err
	}

	// ClosedSpans
	spArr, err := GetRequiredArray(obj, "closed_spans")
	if err != nil {
		return SnapshotData{}, err
	}
	out.ClosedSpans = make([]ClosedExposureSpan, 0, len(spArr))
	for _, spv := range spArr {
		spo, err := spv.RequireObject("deployment_id", "advisory_id", "start_day", "end_day", "opened_day", "fix_by")
		if err != nil {
			return SnapshotData{}, err
		}
		did, err := GetRequiredString(spo, "deployment_id")
		if err != nil || !IsValidID(did) {
			return SnapshotData{}, fmt.Errorf("invalid span deployment_id")
		}
		aid, err := GetRequiredString(spo, "advisory_id")
		if err != nil || !IsValidID(aid) {
			return SnapshotData{}, fmt.Errorf("invalid span advisory_id")
		}
		startDay, err := GetRequiredInt64(spo, "start_day", 0, maxSafeDay)
		if err != nil {
			return SnapshotData{}, err
		}
		endDay, err := GetRequiredInt64(spo, "end_day", 1, maxSafeDay)
		if err != nil {
			return SnapshotData{}, err
		}
		openedDay, err := GetRequiredInt64(spo, "opened_day", 0, maxSafeDay)
		if err != nil {
			return SnapshotData{}, err
		}
		fixBy, err := GetRequiredInt64(spo, "fix_by", 0, maxSafeDay+1000)
		if err != nil {
			return SnapshotData{}, err
		}
		out.ClosedSpans = append(out.ClosedSpans, ClosedExposureSpan{
			DeploymentID: did,
			AdvisoryID:   aid,
			StartDay:     startDay,
			EndDay:       endDay,
			OpenedDay:    openedDay,
			FixBy:        fixBy,
		})
	}

	return out, nil
}

// ============================================================================
// Stage 2 Export -> Stage 3 Import Upgrade Support
// ============================================================================

func appendCanonicalSnapshotDataV2(dst []byte, data SnapshotData) ([]byte, error) {
	activeRaw, err := json.Marshal(data.ActiveTokens)
	if err != nil {
		return nil, err
	}
	usedRaw, err := json.Marshal(data.UsedTokens)
	if err != nil {
		return nil, err
	}
	plansRaw, err := json.Marshal(data.Plans)
	if err != nil {
		return nil, err
	}
	idempRaw, err := json.Marshal(data.IdempotencyRecords)
	if err != nil {
		return nil, err
	}

	buf := dst

	buf = append(buf, `{"teams":[`...)
	for i, t := range data.Teams {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, `{"team_id":"`...)
		buf = append(buf, t.TeamID...)
		buf = append(buf, `"}`...)
	}

	buf = append(buf, `],"active_tokens":`...)
	buf = append(buf, activeRaw...)
	buf = append(buf, `,"used_tokens":`...)
	buf = append(buf, usedRaw...)

	buf = append(buf, `,"deployments":[`...)
	for i, d := range data.Deployments {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, `{"deployment_id":"`...)
		buf = append(buf, d.DeploymentID...)
		buf = append(buf, `","team_id":"`...)
		buf = append(buf, d.TeamID...)
		buf = append(buf, `","criticality":`...)
		buf = strconv.AppendInt(buf, int64(d.Criticality), 10)
		buf = append(buf, `,"windows":[`...)
		for j, w := range d.Windows {
			if j > 0 {
				buf = append(buf, ',')
			}
			buf = strconv.AppendInt(buf, int64(w), 10)
		}
		buf = append(buf, `],"packages":`...)
		buf = appendPackagesV2JSON(buf, d.Packages)
		buf = append(buf, `,"last_scan_day":`...)
		if d.LastScanDay == nil {
			buf = append(buf, "null}"...)
		} else {
			buf = strconv.AppendInt(buf, *d.LastScanDay, 10)
			buf = append(buf, '}')
		}
	}

	buf = append(buf, `],"releases":[`...)
	for i, r := range data.Releases {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, `{"ecosystem":"`...)
		buf = append(buf, r.Ecosystem...)
		buf = append(buf, `","package":"`...)
		buf = append(buf, r.Package...)
		buf = append(buf, `","version":"`...)
		buf = append(buf, r.Version...)
		buf = append(buf, `","day":`...)
		buf = strconv.AppendInt(buf, r.Day, 10)
		buf = append(buf, '}')
	}

	buf = append(buf, `],"yanks":[`...)
	for i, y := range data.Yanks {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, `{"ecosystem":"`...)
		buf = append(buf, y.Ecosystem...)
		buf = append(buf, `","package":"`...)
		buf = append(buf, y.Package...)
		buf = append(buf, `","version":"`...)
		buf = append(buf, y.Version...)
		buf = append(buf, `","day":`...)
		buf = strconv.AppendInt(buf, y.Day, 10)
		buf = append(buf, '}')
	}

	buf = append(buf, `],"freezes":[`...)
	for i, f := range data.Freezes {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, `{"deployment_id":"`...)
		buf = append(buf, f.DeploymentID...)
		buf = append(buf, `","from":`...)
		buf = strconv.AppendInt(buf, f.From, 10)
		buf = append(buf, `,"until":`...)
		buf = strconv.AppendInt(buf, f.Until, 10)
		buf = append(buf, `,"day":`...)
		buf = strconv.AppendInt(buf, f.Day, 10)
		buf = append(buf, '}')
	}

	buf = append(buf, `],"advisories":[`...)
	for i, a := range data.Advisories {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, `{"advisory_id":"`...)
		buf = append(buf, a.AdvisoryID...)
		buf = append(buf, `","ecosystem":"`...)
		buf = append(buf, a.Ecosystem...)
		buf = append(buf, `","package":"`...)
		buf = append(buf, a.Package...)
		buf = append(buf, `","ranges":[`...)
		for j, rng := range a.Ranges {
			if j > 0 {
				buf = append(buf, ',')
			}
			buf = appendRangeJSON(buf, rng)
		}
		buf = append(buf, `],"severity":`...)
		buf = strconv.AppendInt(buf, int64(a.Severity), 10)
		buf = append(buf, `,"likelihood":`...)
		buf = strconv.AppendInt(buf, int64(a.Likelihood), 10)
		buf = append(buf, `,"published_day":`...)
		buf = strconv.AppendInt(buf, a.PublishedDay, 10)
		buf = append(buf, `,"exploited_day":`...)
		if a.ExploitedDay == nil {
			buf = append(buf, "null}"...)
		} else {
			buf = strconv.AppendInt(buf, *a.ExploitedDay, 10)
			buf = append(buf, '}')
		}
	}

	buf = append(buf, `],"open_exposures":[`...)
	for i := range data.OpenExposures {
		e := &data.OpenExposures[i]
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, `{"deployment_id":"`...)
		buf = append(buf, e.DeploymentID...)
		buf = append(buf, `","advisory_id":"`...)
		buf = append(buf, e.AdvisoryID...)
		buf = append(buf, `","ecosystem":"`...)
		buf = append(buf, e.Ecosystem...)
		buf = append(buf, `","package":"`...)
		buf = append(buf, e.Package...)
		buf = append(buf, `","version":"`...)
		buf = append(buf, e.Version...)
		buf = append(buf, `","opened_day":`...)
		buf = strconv.AppendInt(buf, e.OpenedDay, 10)
		buf = append(buf, `,"fix_by":`...)
		buf = strconv.AppendInt(buf, e.FixBy, 10)
		buf = append(buf, '}')
	}

	buf = append(buf, `],"plans":`...)
	buf = append(buf, plansRaw...)
	buf = append(buf, `,"highest_accepted_day":`...)
	buf = strconv.AppendInt(buf, data.HighestAcceptedDay, 10)
	buf = append(buf, `,"idempotency_records":`...)
	buf = append(buf, idempRaw...)
	buf = append(buf, '}')

	return buf, nil
}

func parseStrictDeploymentsV2(obj map[string]JValue) ([]Deployment, error) {
	depsArr, err := GetRequiredArray(obj, "deployments")
	if err != nil {
		return nil, err
	}
	deps := make([]Deployment, 0, len(depsArr))
	for _, dv := range depsArr {
		do, err := dv.RequireObject("deployment_id", "team_id", "criticality", "windows", "packages", "last_scan_day")
		if err != nil {
			return nil, err
		}
		did, err := GetRequiredString(do, "deployment_id")
		if err != nil || !IsValidID(did) {
			return nil, fmt.Errorf("invalid deployment_id")
		}
		tid, err := GetRequiredString(do, "team_id")
		if err != nil || !IsValidID(tid) {
			return nil, fmt.Errorf("invalid deployment team_id")
		}
		crit, err := GetRequiredInt64(do, "criticality", 1, 5)
		if err != nil {
			return nil, err
		}
		winsVal, err := GetRequiredArray(do, "windows")
		if err != nil {
			return nil, err
		}
		wins, err := parseWindowsArray(winsVal)
		if err != nil {
			return nil, err
		}
		pkgsVal, err := GetRequiredArray(do, "packages")
		if err != nil {
			return nil, err
		}
		pkgs, err := parseStrictSnapshotPackagesV2(pkgsVal)
		if err != nil {
			return nil, err
		}
		lsd, err := GetRequiredNullableInt64(do, "last_scan_day", 0, maxSafeDay)
		if err != nil {
			return nil, err
		}
		deps = append(deps, Deployment{
			DeploymentID: did,
			TeamID:       tid,
			Criticality:  int(crit),
			Windows:      wins,
			Packages:     pkgs,
			LastScanDay:  lsd,
		})
	}
	return deps, nil
}

func parseRemainingV2Sections(obj map[string]JValue) ([]Yank, []Freeze, []Advisory, []StoredExposure, []Plan, error) {
	// Yanks
	yanksArr, err := GetRequiredArray(obj, "yanks")
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	yanks := make([]Yank, 0, len(yanksArr))
	for _, yv := range yanksArr {
		yo, err := yv.RequireObject("ecosystem", "package", "version", "day")
		if err != nil {
			return nil, nil, nil, nil, nil, err
		}
		eco, err := GetRequiredString(yo, "ecosystem")
		if err != nil || !IsValidEcosystem(eco) {
			return nil, nil, nil, nil, nil, fmt.Errorf("invalid yank ecosystem")
		}
		pkg, err := GetRequiredString(yo, "package")
		if err != nil || !IsValidPackageName(pkg) {
			return nil, nil, nil, nil, nil, fmt.Errorf("invalid yank package")
		}
		ver, err := GetRequiredString(yo, "version")
		if err != nil {
			return nil, nil, nil, nil, nil, err
		}
		if _, err := ParseEcoVersion(eco, ver); err != nil {
			return nil, nil, nil, nil, nil, err
		}
		day, err := GetRequiredInt64(yo, "day", 0, maxSafeDay)
		if err != nil {
			return nil, nil, nil, nil, nil, err
		}
		yanks = append(yanks, Yank{Ecosystem: eco, Package: pkg, Version: ver, Day: day})
	}

	// Freezes
	freezesArr, err := GetRequiredArray(obj, "freezes")
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	freezes := make([]Freeze, 0, len(freezesArr))
	for _, fv := range freezesArr {
		fo, err := fv.RequireObject("deployment_id", "from", "until", "day")
		if err != nil {
			return nil, nil, nil, nil, nil, err
		}
		did, err := GetRequiredString(fo, "deployment_id")
		if err != nil || !IsValidID(did) {
			return nil, nil, nil, nil, nil, fmt.Errorf("invalid freeze deployment_id")
		}
		day, err := GetRequiredInt64(fo, "day", 0, maxSafeDay)
		if err != nil {
			return nil, nil, nil, nil, nil, err
		}
		from, err := GetRequiredInt64(fo, "from", day, maxSafeDay)
		if err != nil {
			return nil, nil, nil, nil, nil, err
		}
		until, err := GetRequiredInt64(fo, "until", from, maxSafeDay)
		if err != nil {
			return nil, nil, nil, nil, nil, err
		}
		freezes = append(freezes, Freeze{DeploymentID: did, From: from, Until: until, Day: day})
	}

	// Advisories
	advsArr, err := GetRequiredArray(obj, "advisories")
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	advisories := make([]Advisory, 0, len(advsArr))
	for _, av := range advsArr {
		ao, err := av.RequireObject("advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood", "published_day", "exploited_day")
		if err != nil {
			return nil, nil, nil, nil, nil, err
		}
		aid, err := GetRequiredString(ao, "advisory_id")
		if err != nil || !IsValidID(aid) {
			return nil, nil, nil, nil, nil, fmt.Errorf("invalid advisory_id")
		}
		eco, err := GetRequiredString(ao, "ecosystem")
		if err != nil || !IsValidEcosystem(eco) {
			return nil, nil, nil, nil, nil, fmt.Errorf("invalid advisory ecosystem")
		}
		pkg, err := GetRequiredString(ao, "package")
		if err != nil || !IsValidPackageName(pkg) {
			return nil, nil, nil, nil, nil, fmt.Errorf("invalid advisory package")
		}
		rangesVal, err := GetRequiredArray(ao, "ranges")
		if err != nil {
			return nil, nil, nil, nil, nil, err
		}
		ranges, _, err := parseRangesArray(eco, rangesVal)
		if err != nil {
			return nil, nil, nil, nil, nil, err
		}
		sev, err := GetRequiredInt64(ao, "severity", 0, 100)
		if err != nil {
			return nil, nil, nil, nil, nil, err
		}
		lik, err := GetRequiredInt64(ao, "likelihood", 0, 1000)
		if err != nil {
			return nil, nil, nil, nil, nil, err
		}
		pubDay, err := GetRequiredInt64(ao, "published_day", 0, maxSafeDay)
		if err != nil {
			return nil, nil, nil, nil, nil, err
		}
		expDay, err := GetRequiredNullableInt64(ao, "exploited_day", 0, maxSafeDay)
		if err != nil {
			return nil, nil, nil, nil, nil, err
		}
		advisories = append(advisories, Advisory{
			AdvisoryID:   aid,
			Ecosystem:    eco,
			Package:      pkg,
			Ranges:       ranges,
			Severity:     int(sev),
			Likelihood:   int(lik),
			PublishedDay: pubDay,
			ExploitedDay: expDay,
		})
	}

	// OpenExposures
	expsArr, err := GetRequiredArray(obj, "open_exposures")
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	openExposures := make([]StoredExposure, 0, len(expsArr))
	for _, ev := range expsArr {
		eo, err := ev.RequireObject("deployment_id", "advisory_id", "ecosystem", "package", "version", "opened_day", "fix_by")
		if err != nil {
			return nil, nil, nil, nil, nil, err
		}
		did, err := GetRequiredString(eo, "deployment_id")
		if err != nil || !IsValidID(did) {
			return nil, nil, nil, nil, nil, fmt.Errorf("invalid exposure deployment_id")
		}
		aid, err := GetRequiredString(eo, "advisory_id")
		if err != nil || !IsValidID(aid) {
			return nil, nil, nil, nil, nil, fmt.Errorf("invalid exposure advisory_id")
		}
		eco, err := GetRequiredString(eo, "ecosystem")
		if err != nil || !IsValidEcosystem(eco) {
			return nil, nil, nil, nil, nil, fmt.Errorf("invalid exposure ecosystem")
		}
		pkg, err := GetRequiredString(eo, "package")
		if err != nil || !IsValidPackageName(pkg) {
			return nil, nil, nil, nil, nil, fmt.Errorf("invalid exposure package")
		}
		ver, err := GetRequiredString(eo, "version")
		if err != nil {
			return nil, nil, nil, nil, nil, err
		}
		if _, err := ParseEcoVersion(eco, ver); err != nil {
			return nil, nil, nil, nil, nil, err
		}
		openedDay, err := GetRequiredInt64(eo, "opened_day", 0, maxSafeDay)
		if err != nil {
			return nil, nil, nil, nil, nil, err
		}
		fixBy, err := GetRequiredInt64(eo, "fix_by", 0, maxSafeDay+1000)
		if err != nil {
			return nil, nil, nil, nil, nil, err
		}
		openExposures = append(openExposures, StoredExposure{
			DeploymentID: did,
			AdvisoryID:   aid,
			Ecosystem:    eco,
			Package:      pkg,
			Version:      ver,
			OpenedDay:    openedDay,
			FixBy:        fixBy,
		})
	}

	// Plans
	plansArr, err := GetRequiredArray(obj, "plans")
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	plans := make([]Plan, 0, len(plansArr))
	for _, pv := range plansArr {
		po, err := pv.RequireObject("day", "slots", "upgrades")
		if err != nil {
			return nil, nil, nil, nil, nil, err
		}
		day, err := GetRequiredInt64(po, "day", 0, maxSafeDay)
		if err != nil {
			return nil, nil, nil, nil, nil, err
		}
		slots, err := GetRequiredInt64(po, "slots", 0, 1000)
		if err != nil {
			return nil, nil, nil, nil, nil, err
		}
		upsArr, err := GetRequiredArray(po, "upgrades")
		if err != nil {
			return nil, nil, nil, nil, nil, err
		}
		ups := make([]Upgrade, 0, len(upsArr))
		for _, uv := range upsArr {
			uo, err := uv.RequireObject("deployment_id", "ecosystem", "package", "version")
			if err != nil {
				return nil, nil, nil, nil, nil, err
			}
			did, err := GetRequiredString(uo, "deployment_id")
			if err != nil || !IsValidID(did) {
				return nil, nil, nil, nil, nil, fmt.Errorf("invalid upgrade deployment_id")
			}
			eco, err := GetRequiredString(uo, "ecosystem")
			if err != nil || !IsValidEcosystem(eco) {
				return nil, nil, nil, nil, nil, fmt.Errorf("invalid upgrade ecosystem")
			}
			pkg, err := GetRequiredString(uo, "package")
			if err != nil || !IsValidPackageName(pkg) {
				return nil, nil, nil, nil, nil, fmt.Errorf("invalid upgrade package")
			}
			ver, err := GetRequiredString(uo, "version")
			if err != nil {
				return nil, nil, nil, nil, nil, err
			}
			if _, err := ParseEcoVersion(eco, ver); err != nil {
				return nil, nil, nil, nil, nil, err
			}
			ups = append(ups, Upgrade{DeploymentID: did, Ecosystem: eco, Package: pkg, Version: ver})
		}
		plans = append(plans, Plan{Day: day, Slots: int(slots), Upgrades: ups})
	}

	return yanks, freezes, advisories, openExposures, plans, nil
}

func parseStrictSnapshotDataV2(dataVal JValue) (SnapshotData, error) {
	obj, err := dataVal.RequireObject(
		"teams",
		"active_tokens",
		"used_tokens",
		"deployments",
		"releases",
		"yanks",
		"freezes",
		"advisories",
		"open_exposures",
		"plans",
		"highest_accepted_day",
		"idempotency_records",
	)
	if err != nil {
		return SnapshotData{}, err
	}

	var out SnapshotData
	out.HighestAcceptedDay, err = GetRequiredInt64(obj, "highest_accepted_day", 0, maxSafeDay)
	if err != nil {
		return SnapshotData{}, err
	}

	if out.Teams, out.UsedTokens, out.ActiveTokens, out.IdempotencyRecords, err = parseCommonSnapshotSections(obj); err != nil {
		return SnapshotData{}, err
	}

	if out.Deployments, err = parseStrictDeploymentsV2(obj); err != nil {
		return SnapshotData{}, err
	}

	// Stage 2 Releases (4 keys: ecosystem, package, version, day)
	relsArr, err := GetRequiredArray(obj, "releases")
	if err != nil {
		return SnapshotData{}, err
	}
	out.Releases = make([]Release, 0, len(relsArr))
	for _, rv := range relsArr {
		ro, err := rv.RequireObject("ecosystem", "package", "version", "day")
		if err != nil {
			return SnapshotData{}, err
		}
		eco, err := GetRequiredString(ro, "ecosystem")
		if err != nil || !IsValidEcosystem(eco) {
			return SnapshotData{}, fmt.Errorf("invalid release ecosystem")
		}
		pkg, err := GetRequiredString(ro, "package")
		if err != nil || !IsValidPackageName(pkg) {
			return SnapshotData{}, fmt.Errorf("invalid release package")
		}
		ver, err := GetRequiredString(ro, "version")
		if err != nil {
			return SnapshotData{}, err
		}
		if _, err := ParseEcoVersion(eco, ver); err != nil {
			return SnapshotData{}, err
		}
		day, err := GetRequiredInt64(ro, "day", 0, maxSafeDay)
		if err != nil {
			return SnapshotData{}, err
		}
		out.Releases = append(out.Releases, Release{
			Ecosystem: eco,
			Package:   pkg,
			Version:   ver,
			Day:       day,
			Requires:  []Requirement{},
		})
	}

	if out.Yanks, out.Freezes, out.Advisories, out.OpenExposures, out.Plans, err = parseRemainingV2Sections(obj); err != nil {
		return SnapshotData{}, err
	}

	return out, nil
}

func parseStrictSnapshotPackagesV2(arr []JValue) ([]PackageVersion, error) {
	seen := make(map[EcoPkg]struct{}, len(arr))
	pkgs := make([]PackageVersion, 0, len(arr))
	for _, elem := range arr {
		po, err := elem.RequireObject("ecosystem", "package", "version")
		if err != nil {
			return nil, err
		}
		eco, err := GetRequiredString(po, "ecosystem")
		if err != nil || !IsValidEcosystem(eco) {
			return nil, fmt.Errorf("invalid package ecosystem")
		}
		pkg, err := GetRequiredString(po, "package")
		if err != nil || !IsValidPackageName(pkg) {
			return nil, fmt.Errorf("invalid package name")
		}
		ep := EcoPkg{Ecosystem: eco, Package: pkg}
		if _, dup := seen[ep]; dup {
			return nil, fmt.Errorf("duplicate package %s/%s", eco, pkg)
		}
		ver, err := GetRequiredString(po, "version")
		if err != nil {
			return nil, fmt.Errorf("invalid version")
		}
		if _, err := ParseEcoVersion(eco, ver); err != nil {
			return nil, err
		}
		seen[ep] = struct{}{}
		pkgs = append(pkgs, PackageVersion{Ecosystem: eco, Package: pkg, Version: ver})
	}
	return pkgs, nil
}

// ============================================================================
// Stage 1 Export -> Stage 3 Import Upgrade Support
// ============================================================================

type s1Upgrade struct {
	DeploymentID string `json:"deployment_id"`
	Package      string `json:"package"`
	Version      string `json:"version"`
}

type s1Plan struct {
	Day      int64       `json:"day"`
	Slots    int         `json:"slots"`
	Upgrades []s1Upgrade `json:"upgrades"`
}

func parseAndVerifyStage1Import(dataVal JValue, gotSha string) (SnapshotData, error) {
	obj, err := dataVal.RequireObject(
		"teams",
		"active_tokens",
		"used_tokens",
		"deployments",
		"releases",
		"advisories",
		"open_exposures",
		"plans",
		"highest_accepted_day",
		"idempotency_records",
	)
	if err != nil {
		return SnapshotData{}, err
	}

	var out SnapshotData
	out.Yanks = []Yank{}
	out.Freezes = []Freeze{}
	out.HighestAcceptedDay, err = GetRequiredInt64(obj, "highest_accepted_day", 0, maxSafeDay)
	if err != nil {
		return SnapshotData{}, err
	}

	if out.Teams, out.UsedTokens, out.ActiveTokens, out.IdempotencyRecords, err = parseCommonSnapshotSections(obj); err != nil {
		return SnapshotData{}, err
	}

	depsArr, err := GetRequiredArray(obj, "deployments")
	if err != nil {
		return SnapshotData{}, err
	}
	out.Deployments = make([]Deployment, 0, len(depsArr))
	for _, dv := range depsArr {
		do, err := dv.RequireObject("deployment_id", "team_id", "criticality", "windows", "packages", "last_scan_day")
		if err != nil {
			return SnapshotData{}, err
		}
		did, err := GetRequiredString(do, "deployment_id")
		if err != nil || !IsValidID(did) {
			return SnapshotData{}, fmt.Errorf("invalid deployment_id")
		}
		tid, err := GetRequiredString(do, "team_id")
		if err != nil || !IsValidID(tid) {
			return SnapshotData{}, fmt.Errorf("invalid deployment team_id")
		}
		crit, err := GetRequiredInt64(do, "criticality", 1, 5)
		if err != nil {
			return SnapshotData{}, err
		}
		winsVal, err := GetRequiredArray(do, "windows")
		if err != nil {
			return SnapshotData{}, err
		}
		wins, err := parseWindowsArray(winsVal)
		if err != nil {
			return SnapshotData{}, err
		}
		pkgsVal, err := GetRequiredArray(do, "packages")
		if err != nil {
			return SnapshotData{}, err
		}
		seenPkg := make(map[string]struct{}, len(pkgsVal))
		pkgs := make([]PackageVersion, 0, len(pkgsVal))
		for _, elem := range pkgsVal {
			po, err := elem.RequireObject("package", "version")
			if err != nil {
				return SnapshotData{}, err
			}
			pkg, err := GetRequiredString(po, "package")
			if err != nil || !IsValidPackageName(pkg) {
				return SnapshotData{}, fmt.Errorf("invalid s1 package")
			}
			if _, dup := seenPkg[pkg]; dup {
				return SnapshotData{}, fmt.Errorf("duplicate s1 package")
			}
			ver, err := GetRequiredString(po, "version")
			if err != nil {
				return SnapshotData{}, err
			}
			if _, err := ParseEcoVersion(EcoPlain, ver); err != nil {
				return SnapshotData{}, err
			}
			seenPkg[pkg] = struct{}{}
			pkgs = append(pkgs, PackageVersion{Ecosystem: EcoPlain, Package: pkg, Version: ver})
		}
		lsd, err := GetRequiredNullableInt64(do, "last_scan_day", 0, maxSafeDay)
		if err != nil {
			return SnapshotData{}, err
		}
		out.Deployments = append(out.Deployments, Deployment{
			DeploymentID: did,
			TeamID:       tid,
			Criticality:  int(crit),
			Windows:      wins,
			Packages:     pkgs,
			LastScanDay:  lsd,
		})
	}

	relsArr, err := GetRequiredArray(obj, "releases")
	if err != nil {
		return SnapshotData{}, err
	}
	out.Releases = make([]Release, 0, len(relsArr))
	for _, rv := range relsArr {
		ro, err := rv.RequireObject("package", "version", "day")
		if err != nil {
			return SnapshotData{}, err
		}
		pkg, err := GetRequiredString(ro, "package")
		if err != nil || !IsValidPackageName(pkg) {
			return SnapshotData{}, fmt.Errorf("invalid release package")
		}
		ver, err := GetRequiredString(ro, "version")
		if err != nil {
			return SnapshotData{}, err
		}
		if _, err := ParseEcoVersion(EcoPlain, ver); err != nil {
			return SnapshotData{}, err
		}
		day, err := GetRequiredInt64(ro, "day", 0, maxSafeDay)
		if err != nil {
			return SnapshotData{}, err
		}
		out.Releases = append(out.Releases, Release{
			Ecosystem: EcoPlain,
			Package:   pkg,
			Version:   ver,
			Day:       day,
			Requires:  []Requirement{},
		})
	}

	advsArr, err := GetRequiredArray(obj, "advisories")
	if err != nil {
		return SnapshotData{}, err
	}
	out.Advisories = make([]Advisory, 0, len(advsArr))
	for _, av := range advsArr {
		ao, err := av.RequireObject("advisory_id", "package", "ranges", "severity", "likelihood", "published_day", "exploited_day")
		if err != nil {
			return SnapshotData{}, err
		}
		aid, err := GetRequiredString(ao, "advisory_id")
		if err != nil || !IsValidID(aid) {
			return SnapshotData{}, fmt.Errorf("invalid advisory_id")
		}
		pkg, err := GetRequiredString(ao, "package")
		if err != nil || !IsValidPackageName(pkg) {
			return SnapshotData{}, fmt.Errorf("invalid advisory package")
		}
		rangesVal, err := GetRequiredArray(ao, "ranges")
		if err != nil {
			return SnapshotData{}, err
		}
		ranges, _, err := parseRangesArray(EcoPlain, rangesVal)
		if err != nil {
			return SnapshotData{}, err
		}
		sev, err := GetRequiredInt64(ao, "severity", 0, 100)
		if err != nil {
			return SnapshotData{}, err
		}
		lik, err := GetRequiredInt64(ao, "likelihood", 0, 1000)
		if err != nil {
			return SnapshotData{}, err
		}
		pubDay, err := GetRequiredInt64(ao, "published_day", 0, maxSafeDay)
		if err != nil {
			return SnapshotData{}, err
		}
		expDay, err := GetRequiredNullableInt64(ao, "exploited_day", 0, maxSafeDay)
		if err != nil {
			return SnapshotData{}, err
		}
		out.Advisories = append(out.Advisories, Advisory{
			AdvisoryID:   aid,
			Ecosystem:    EcoPlain,
			Package:      pkg,
			Ranges:       ranges,
			Severity:     int(sev),
			Likelihood:   int(lik),
			PublishedDay: pubDay,
			ExploitedDay: expDay,
		})
	}

	expsArr, err := GetRequiredArray(obj, "open_exposures")
	if err != nil {
		return SnapshotData{}, err
	}
	out.OpenExposures = make([]StoredExposure, 0, len(expsArr))
	for _, ev := range expsArr {
		eo, err := ev.RequireObject("deployment_id", "advisory_id", "package", "version", "opened_day", "fix_by")
		if err != nil {
			return SnapshotData{}, err
		}
		did, err := GetRequiredString(eo, "deployment_id")
		if err != nil || !IsValidID(did) {
			return SnapshotData{}, fmt.Errorf("invalid exposure deployment_id")
		}
		aid, err := GetRequiredString(eo, "advisory_id")
		if err != nil || !IsValidID(aid) {
			return SnapshotData{}, fmt.Errorf("invalid exposure advisory_id")
		}
		pkg, err := GetRequiredString(eo, "package")
		if err != nil || !IsValidPackageName(pkg) {
			return SnapshotData{}, fmt.Errorf("invalid exposure package")
		}
		ver, err := GetRequiredString(eo, "version")
		if err != nil {
			return SnapshotData{}, err
		}
		if _, err := ParseEcoVersion(EcoPlain, ver); err != nil {
			return SnapshotData{}, err
		}
		openedDay, err := GetRequiredInt64(eo, "opened_day", 0, maxSafeDay)
		if err != nil {
			return SnapshotData{}, err
		}
		fixBy, err := GetRequiredInt64(eo, "fix_by", 0, maxSafeDay+1000)
		if err != nil {
			return SnapshotData{}, err
		}
		out.OpenExposures = append(out.OpenExposures, StoredExposure{
			DeploymentID: did,
			AdvisoryID:   aid,
			Ecosystem:    EcoPlain,
			Package:      pkg,
			Version:      ver,
			OpenedDay:    openedDay,
			FixBy:        fixBy,
		})
	}

	plansArr, err := GetRequiredArray(obj, "plans")
	if err != nil {
		return SnapshotData{}, err
	}
	out.Plans = make([]Plan, 0, len(plansArr))
	s1Plans := make([]s1Plan, 0, len(plansArr))
	for _, pv := range plansArr {
		po, err := pv.RequireObject("day", "slots", "upgrades")
		if err != nil {
			return SnapshotData{}, err
		}
		day, err := GetRequiredInt64(po, "day", 0, maxSafeDay)
		if err != nil {
			return SnapshotData{}, err
		}
		slots, err := GetRequiredInt64(po, "slots", 0, 1000)
		if err != nil {
			return SnapshotData{}, err
		}
		upsArr, err := GetRequiredArray(po, "upgrades")
		if err != nil {
			return SnapshotData{}, err
		}
		ups := make([]Upgrade, 0, len(upsArr))
		s1Ups := make([]s1Upgrade, 0, len(upsArr))
		for _, uv := range upsArr {
			uo, err := uv.RequireObject("deployment_id", "package", "version")
			if err != nil {
				return SnapshotData{}, err
			}
			did, err := GetRequiredString(uo, "deployment_id")
			if err != nil || !IsValidID(did) {
				return SnapshotData{}, fmt.Errorf("invalid upgrade deployment_id")
			}
			pkg, err := GetRequiredString(uo, "package")
			if err != nil || !IsValidPackageName(pkg) {
				return SnapshotData{}, fmt.Errorf("invalid upgrade package")
			}
			ver, err := GetRequiredString(uo, "version")
			if err != nil {
				return SnapshotData{}, err
			}
			if _, err := ParseEcoVersion(EcoPlain, ver); err != nil {
				return SnapshotData{}, err
			}
			ups = append(ups, Upgrade{DeploymentID: did, Ecosystem: EcoPlain, Package: pkg, Version: ver})
			s1Ups = append(s1Ups, s1Upgrade{DeploymentID: did, Package: pkg, Version: ver})
		}
		out.Plans = append(out.Plans, Plan{Day: day, Slots: int(slots), Upgrades: ups})
		s1Plans = append(s1Plans, s1Plan{Day: day, Slots: int(slots), Upgrades: s1Ups})
	}

	s1Raw, err := appendCanonicalStage1SnapshotData(out, s1Plans)
	if err != nil {
		return SnapshotData{}, err
	}
	h := sha256.New()
	_, _ = h.Write([]byte(exportChecksumPrefV1))
	_, _ = h.Write(s1Raw)
	expectedSha := hex.EncodeToString(h.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(gotSha), []byte(expectedSha)) != 1 {
		return SnapshotData{}, fmt.Errorf("stage-1 export checksum mismatch")
	}

	return out, nil
}

func appendCanonicalStage1SnapshotData(data SnapshotData, s1Plans []s1Plan) ([]byte, error) {
	activeRaw, err := json.Marshal(data.ActiveTokens)
	if err != nil {
		return nil, err
	}
	usedRaw, err := json.Marshal(data.UsedTokens)
	if err != nil {
		return nil, err
	}
	plansRaw, err := json.Marshal(s1Plans)
	if err != nil {
		return nil, err
	}
	idempRaw, err := json.Marshal(data.IdempotencyRecords)
	if err != nil {
		return nil, err
	}

	estSize := 512 + len(data.Teams)*32 + len(data.Deployments)*1200 +
		len(data.Releases)*64 + len(data.Advisories)*180 + len(data.OpenExposures)*168
	buf := make([]byte, 0, estSize)

	buf = append(buf, `{"teams":[`...)
	for i, t := range data.Teams {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, `{"team_id":"`...)
		buf = append(buf, t.TeamID...)
		buf = append(buf, `"}`...)
	}

	buf = append(buf, `],"active_tokens":`...)
	buf = append(buf, activeRaw...)
	buf = append(buf, `,"used_tokens":`...)
	buf = append(buf, usedRaw...)

	buf = append(buf, `,"deployments":[`...)
	for i, d := range data.Deployments {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, `{"deployment_id":"`...)
		buf = append(buf, d.DeploymentID...)
		buf = append(buf, `","team_id":"`...)
		buf = append(buf, d.TeamID...)
		buf = append(buf, `","criticality":`...)
		buf = strconv.AppendInt(buf, int64(d.Criticality), 10)
		buf = append(buf, `,"windows":[`...)
		for j, w := range d.Windows {
			if j > 0 {
				buf = append(buf, ',')
			}
			buf = strconv.AppendInt(buf, int64(w), 10)
		}
		buf = append(buf, `],"packages":[`...)
		for j, pv := range d.Packages {
			if j > 0 {
				buf = append(buf, ',')
			}
			buf = append(buf, `{"package":"`...)
			buf = append(buf, pv.Package...)
			buf = append(buf, `","version":"`...)
			buf = append(buf, pv.Version...)
			buf = append(buf, `"}`...)
		}
		buf = append(buf, `],"last_scan_day":`...)
		if d.LastScanDay == nil {
			buf = append(buf, "null}"...)
		} else {
			buf = strconv.AppendInt(buf, *d.LastScanDay, 10)
			buf = append(buf, '}')
		}
	}

	buf = append(buf, `],"releases":[`...)
	for i, r := range data.Releases {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, `{"package":"`...)
		buf = append(buf, r.Package...)
		buf = append(buf, `","version":"`...)
		buf = append(buf, r.Version...)
		buf = append(buf, `","day":`...)
		buf = strconv.AppendInt(buf, r.Day, 10)
		buf = append(buf, '}')
	}

	buf = append(buf, `],"advisories":[`...)
	for i, a := range data.Advisories {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, `{"advisory_id":"`...)
		buf = append(buf, a.AdvisoryID...)
		buf = append(buf, `","package":"`...)
		buf = append(buf, a.Package...)
		buf = append(buf, `","ranges":[`...)
		for j, rng := range a.Ranges {
			if j > 0 {
				buf = append(buf, ',')
			}
			buf = appendRangeJSON(buf, rng)
		}
		buf = append(buf, `],"severity":`...)
		buf = strconv.AppendInt(buf, int64(a.Severity), 10)
		buf = append(buf, `,"likelihood":`...)
		buf = strconv.AppendInt(buf, int64(a.Likelihood), 10)
		buf = append(buf, `,"published_day":`...)
		buf = strconv.AppendInt(buf, a.PublishedDay, 10)
		buf = append(buf, `,"exploited_day":`...)
		if a.ExploitedDay == nil {
			buf = append(buf, "null}"...)
		} else {
			buf = strconv.AppendInt(buf, *a.ExploitedDay, 10)
			buf = append(buf, '}')
		}
	}

	buf = append(buf, `],"open_exposures":[`...)
	for i, e := range data.OpenExposures {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, `{"deployment_id":"`...)
		buf = append(buf, e.DeploymentID...)
		buf = append(buf, `","advisory_id":"`...)
		buf = append(buf, e.AdvisoryID...)
		buf = append(buf, `","package":"`...)
		buf = append(buf, e.Package...)
		buf = append(buf, `","version":"`...)
		buf = append(buf, e.Version...)
		buf = append(buf, `","opened_day":`...)
		buf = strconv.AppendInt(buf, e.OpenedDay, 10)
		buf = append(buf, `,"fix_by":`...)
		buf = strconv.AppendInt(buf, e.FixBy, 10)
		buf = append(buf, '}')
	}

	buf = append(buf, `],"plans":`...)
	buf = append(buf, plansRaw...)
	buf = append(buf, `,"highest_accepted_day":`...)
	buf = strconv.AppendInt(buf, data.HighestAcceptedDay, 10)
	buf = append(buf, `,"idempotency_records":`...)
	buf = append(buf, idempRaw...)
	buf = append(buf, '}')

	return buf, nil
}

func parseCommonSnapshotSections(obj map[string]JValue) ([]Team, []string, []ActiveTokenEntry, []IdempotencyRecord, error) {
	teamsArr, err := GetRequiredArray(obj, "teams")
	if err != nil {
		return nil, nil, nil, nil, err
	}
	teams := make([]Team, 0, len(teamsArr))
	for _, tv := range teamsArr {
		to, err := tv.RequireObject("team_id")
		if err != nil {
			return nil, nil, nil, nil, err
		}
		tid, err := GetRequiredString(to, "team_id")
		if err != nil || !IsValidID(tid) {
			return nil, nil, nil, nil, fmt.Errorf("invalid team_id in snapshot")
		}
		teams = append(teams, Team{TeamID: tid})
	}

	usedArr, err := GetRequiredArray(obj, "used_tokens")
	if err != nil {
		return nil, nil, nil, nil, err
	}
	usedTokens := make([]string, 0, len(usedArr))
	for _, uv := range usedArr {
		if uv.Kind != JString || uv.Str == "" {
			return nil, nil, nil, nil, fmt.Errorf("invalid token in used_tokens")
		}
		usedTokens = append(usedTokens, uv.Str)
	}

	actArr, err := GetRequiredArray(obj, "active_tokens")
	if err != nil {
		return nil, nil, nil, nil, err
	}
	activeTokens := make([]ActiveTokenEntry, 0, len(actArr))
	for _, av := range actArr {
		ao, err := av.RequireObject("token", "kind", "team_id")
		if err != nil {
			return nil, nil, nil, nil, err
		}
		tok, err := GetRequiredString(ao, "token")
		if err != nil || tok == "" {
			return nil, nil, nil, nil, fmt.Errorf("invalid active token")
		}
		kindStr, err := GetRequiredString(ao, "kind")
		if err != nil {
			return nil, nil, nil, nil, err
		}
		tid, hasTid, err := GetOptionalString(ao, "team_id")
		if err != nil {
			return nil, nil, nil, nil, err
		}
		kind := CallerKind(kindStr)
		switch kind {
		case CallerFeed, CallerScanner, CallerOps:
			if hasTid && tid != "" {
				return nil, nil, nil, nil, fmt.Errorf("unexpected team_id for role token")
			}
		case CallerTeam:
			if !hasTid || !IsValidID(tid) {
				return nil, nil, nil, nil, fmt.Errorf("invalid team_id for team token")
			}
		default:
			return nil, nil, nil, nil, fmt.Errorf("invalid caller kind %q", kindStr)
		}
		activeTokens = append(activeTokens, ActiveTokenEntry{
			Token:  tok,
			Kind:   kind,
			TeamID: tid,
		})
	}

	idempArr, err := GetRequiredArray(obj, "idempotency_records")
	if err != nil {
		return nil, nil, nil, nil, err
	}
	idemp := make([]IdempotencyRecord, 0, len(idempArr))
	for _, iv := range idempArr {
		ioObj, err := iv.RequireObject("caller_scope", "key", "method", "path", "canonical_body", "status", "response_body")
		if err != nil {
			return nil, nil, nil, nil, err
		}
		cs, err := GetRequiredString(ioObj, "caller_scope")
		if err != nil || cs == "" {
			return nil, nil, nil, nil, fmt.Errorf("invalid caller_scope")
		}
		k, err := GetRequiredString(ioObj, "key")
		if err != nil || k == "" {
			return nil, nil, nil, nil, fmt.Errorf("invalid idempotency key")
		}
		m, err := GetRequiredString(ioObj, "method")
		if err != nil || m == "" {
			return nil, nil, nil, nil, fmt.Errorf("invalid method")
		}
		pth, err := GetRequiredString(ioObj, "path")
		if err != nil || pth == "" {
			return nil, nil, nil, nil, fmt.Errorf("invalid path")
		}
		cb, err := GetRequiredString(ioObj, "canonical_body")
		if err != nil {
			return nil, nil, nil, nil, err
		}
		st, err := GetRequiredInt64(ioObj, "status", 100, 599)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		rb, err := GetRequiredString(ioObj, "response_body")
		if err != nil {
			return nil, nil, nil, nil, err
		}
		idemp = append(idemp, IdempotencyRecord{
			CallerScope:   cs,
			Key:           k,
			Method:        m,
			Path:          pth,
			CanonicalBody: cb,
			Status:        int(st),
			ResponseBody:  rb,
		})
	}

	return teams, usedTokens, activeTokens, idemp, nil
}
