package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"sync"
)

const (
	walMagic             uint32 = 0x45585031 // "EXP1"
	maxWalPayloadSize    uint32 = 64 * 1024 * 1024
	walCompactThreshold  int    = 2500
	exportFormatTag      string = "exposure-stage-1-snapshot"
	exportFormatVersion  int64  = 1
	exportChecksumPrefix string = "exposure-stage1-v1:"
)

// ActiveTokenEntry is a deterministic key-value pair for serializing active tokens.
type ActiveTokenEntry struct {
	Token  string     `json:"token"`
	Kind   CallerKind `json:"kind"`
	TeamID string     `json:"team_id,omitempty"`
}

// SnapshotData holds the complete logical state of the Exposure service (§13).
type SnapshotData struct {
	Teams              []Team              `json:"teams"`
	ActiveTokens       []ActiveTokenEntry  `json:"active_tokens"`
	UsedTokens         []string            `json:"used_tokens"`
	Deployments        []Deployment        `json:"deployments"`
	Releases           []Release           `json:"releases"`
	Advisories         []Advisory          `json:"advisories"`
	OpenExposures      []StoredExposure    `json:"open_exposures"`
	Plans              []Plan              `json:"plans"`
	HighestAcceptedDay int64               `json:"highest_accepted_day"`
	IdempotencyRecords []IdempotencyRecord `json:"idempotency_records"`
}

// DiskSnapshot wraps SnapshotData with crash-recovery generation metadata.
type DiskSnapshot struct {
	Generation uint64       `json:"generation"`
	WalSeq     uint64       `json:"wal_seq"`
	Data       SnapshotData `json:"data"`
}

// ExportEnvelope is the JSON document produced by GET /_test/export and consumed
// by POST /_test/import (§13).
type ExportEnvelope struct {
	Format        string       `json:"format"`
	FormatVersion int64        `json:"format_version"`
	SHA256        string       `json:"sha256"`
	Data          SnapshotData `json:"data"`
}

// WalOp enumerates incremental durable mutations recorded in wal.log.
type WalOp string

const (
	WalOpIdempOnly        WalOp = "idemp_only"
	WalOpRotateToken      WalOp = "rotate_token"
	WalOpAddRelease       WalOp = "add_release"
	WalOpAddAdvisory      WalOp = "add_advisory"
	WalOpFlagExploited    WalOp = "flag_exploited"
	WalOpScanDeployment   WalOp = "scan_deployment"
	WalOpChangeDeployment WalOp = "change_deployment"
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

	// WalOpAddAdvisory
	Advisory *Advisory `json:"advisory,omitempty"`

	// WalOpFlagExploited
	AdvisoryID string `json:"advisory_id,omitempty"`

	// WalOpScanDeployment & WalOpChangeDeployment
	DeploymentID string           `json:"deployment_id,omitempty"`
	ScanPackages []PackageVersion `json:"scan_packages,omitempty"`
	Criticality  *int             `json:"criticality,omitempty"`
	Windows      *[]int           `json:"windows,omitempty"`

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
// group-commit fsync batching so 50 concurrent mutations coalesce into 1-2 fsyncs
// while guaranteeing every HTTP response (GET or POST) waits until its state is durable.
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

// Recover loads snapshot.json (if present) and replays all valid frames in wal.log
// matching snapshot.Generation.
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
	}

	return snap, entries, nil
}

// EncodeWalFrame serializes a WalEntry into a CRC32-protected binary WAL frame.
func EncodeWalFrame(entry WalEntry) ([]byte, error) {
	payload, err := json.Marshal(entry)
	if err != nil {
		return nil, fmt.Errorf("marshal wal entry: %w", err)
	}
	frame := make([]byte, 12+len(payload))
	binary.BigEndian.PutUint32(frame[0:4], walMagic)
	binary.BigEndian.PutUint32(frame[4:8], uint32(len(payload)))
	binary.BigEndian.PutUint32(frame[8:12], crc32.ChecksumIEEE(payload))
	copy(frame[12:], payload)
	return frame, nil
}

// EnqueueWal queues a WAL frame in strict sequence order (called while Store.mu is held).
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

// FlushTicket ensures t (and any earlier queued frames) is written and fsync'd to disk.
// Must be called AFTER releasing Store.mu so concurrent writers coalesce into one fsync.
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

// WaitSynced blocks until at least (gen, seq) has been fsync'd to disk.
// When already synced, returns immediately without any disk I/O.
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

// DrainAll flushes all pending and in-flight WAL batches (called under Store.mu before snapshot).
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

// runLeaderFlushLocked pops p.pending, unlocks p.syncMu during write+fsync, then updates state
// and re-acquires p.syncMu before returning.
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

// WriteSnapshot drains any in-flight WAL writes, atomically persists a full DiskSnapshot
// (fsync tmp -> rename -> fsync dir), and resets wal.log for the new generation.
// Must be called while holding Store.mu.Lock().
func (p *PersistenceEngine) WriteSnapshot(snap DiskSnapshot) error {
	if err := p.DrainAll(); err != nil {
		return err
	}

	raw, err := json.Marshal(snap)
	if err != nil {
		return fmt.Errorf("marshal snapshot: %w", err)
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
	p.syncedGen = snap.Generation
	p.syncedSeq = snap.WalSeq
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

// appendCanonicalSnapshotData appends deterministic SnapshotData JSON directly onto dst
// with zero reflection for all high-volume ASCII-validated entities (Teams, Deployments,
// Packages, Releases, Advisories, Ranges, and OpenExposures).
func appendCanonicalSnapshotData(dst []byte, data SnapshotData) ([]byte, error) {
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
	buf = append(buf, activeRaw...)
	buf = append(buf, `,"used_tokens":`...)
	buf = append(buf, usedRaw...)

	// deployments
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

	// releases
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

	// advisories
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

	// open_exposures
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

	// plans, highest_accepted_day, idempotency_records
	buf = append(buf, `],"plans":`...)
	buf = append(buf, plansRaw...)
	buf = append(buf, `,"highest_accepted_day":`...)
	buf = strconv.AppendInt(buf, data.HighestAcceptedDay, 10)
	buf = append(buf, `,"idempotency_records":`...)
	buf = append(buf, idempRaw...)
	buf = append(buf, '}')

	return buf, nil
}

// MarshalExportDocument builds a signed/sealed ExportEnvelope in a single zero-copy allocation (§13).
func MarshalExportDocument(data SnapshotData) ([]byte, error) {
	estSize := 512 + len(data.Teams)*32 + len(data.Deployments)*1200 +
		len(data.Releases)*64 + len(data.Advisories)*180 + len(data.OpenExposures)*168
	buf := make([]byte, 0, estSize)

	buf = append(buf, `{"format":"`...)
	buf = append(buf, exportFormatTag...)
	buf = append(buf, `","format_version":`...)
	buf = strconv.AppendInt(buf, exportFormatVersion, 10)
	buf = append(buf, `,"sha256":"`...)
	shaOffset := len(buf)
	buf = append(buf, "0000000000000000000000000000000000000000000000000000000000000000"...)
	buf = append(buf, `","data":`...)
	dataStart := len(buf)

	var err error
	buf, err = appendCanonicalSnapshotData(buf, data)
	if err != nil {
		return nil, err
	}
	dataEnd := len(buf)
	buf = append(buf, '}')

	h := sha256.New()
	_, _ = h.Write([]byte(exportChecksumPrefix))
	_, _ = h.Write(buf[dataStart:dataEnd])
	var sum [32]byte
	h.Sum(sum[:0])
	hex.Encode(buf[shaOffset:shaOffset+64], sum[:])

	return buf, nil
}

// ParseAndVerifyImportDocument strictly validates an ExportEnvelope JSON payload,
// rejecting any document not produced by this service or with tampered/invalid contents (§13).
func ParseAndVerifyImportDocument(raw []byte) (SnapshotData, error) {
	val, err := ParseStrictJSON(raw)
	if err != nil {
		return SnapshotData{}, err
	}
	obj, err := val.RequireObject("format", "format_version", "sha256", "data")
	if err != nil {
		return SnapshotData{}, err
	}
	format, err := GetRequiredString(obj, "format")
	if err != nil || format != exportFormatTag {
		return SnapshotData{}, fmt.Errorf("invalid export format")
	}
	ver, err := GetRequiredInt64(obj, "format_version", exportFormatVersion, exportFormatVersion)
	if err != nil || ver != exportFormatVersion {
		return SnapshotData{}, fmt.Errorf("invalid export format_version")
	}
	gotSha, err := GetRequiredString(obj, "sha256")
	if err != nil || len(gotSha) != 64 {
		return SnapshotData{}, fmt.Errorf("invalid export checksum")
	}
	dataVal, ok := obj["data"]
	if !ok || dataVal.Kind != JObject {
		return SnapshotData{}, fmt.Errorf("missing data object")
	}

	parsedData, err := parseStrictSnapshotData(dataVal)
	if err != nil {
		return SnapshotData{}, err
	}

	estSize := 512 + len(parsedData.Teams)*32 + len(parsedData.Deployments)*1200 +
		len(parsedData.Releases)*64 + len(parsedData.Advisories)*180 + len(parsedData.OpenExposures)*168
	canonicalDataRaw, err := appendCanonicalSnapshotData(make([]byte, 0, estSize), parsedData)
	if err != nil {
		return SnapshotData{}, err
	}
	h := sha256.New()
	_, _ = h.Write([]byte(exportChecksumPrefix))
	_, _ = h.Write(canonicalDataRaw)
	expectedSha := hex.EncodeToString(h.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(gotSha), []byte(expectedSha)) != 1 {
		return SnapshotData{}, fmt.Errorf("export checksum mismatch")
	}

	return parsedData, nil
}

const maxSafeDay int64 = math.MaxInt64 - 10000

func parseStrictSnapshotData(dataVal JValue) (SnapshotData, error) {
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

	highestDay, err := GetRequiredInt64(obj, "highest_accepted_day", 0, maxSafeDay)
	if err != nil {
		return SnapshotData{}, err
	}
	out.HighestAcceptedDay = highestDay

	// Teams
	teamsArr, err := GetRequiredArray(obj, "teams")
	if err != nil {
		return SnapshotData{}, err
	}
	out.Teams = make([]Team, 0, len(teamsArr))
	for _, tv := range teamsArr {
		to, err := tv.RequireObject("team_id")
		if err != nil {
			return SnapshotData{}, err
		}
		tid, err := GetRequiredString(to, "team_id")
		if err != nil || !IsValidID(tid) {
			return SnapshotData{}, fmt.Errorf("invalid team_id in snapshot")
		}
		out.Teams = append(out.Teams, Team{TeamID: tid})
	}

	// UsedTokens
	usedArr, err := GetRequiredArray(obj, "used_tokens")
	if err != nil {
		return SnapshotData{}, err
	}
	out.UsedTokens = make([]string, 0, len(usedArr))
	for _, uv := range usedArr {
		if uv.Kind != JString || uv.Str == "" {
			return SnapshotData{}, fmt.Errorf("invalid token in used_tokens")
		}
		out.UsedTokens = append(out.UsedTokens, uv.Str)
	}

	// ActiveTokens
	actArr, err := GetRequiredArray(obj, "active_tokens")
	if err != nil {
		return SnapshotData{}, err
	}
	out.ActiveTokens = make([]ActiveTokenEntry, 0, len(actArr))
	for _, av := range actArr {
		ao, err := av.RequireObject("token", "kind", "team_id")
		if err != nil {
			return SnapshotData{}, err
		}
		tok, err := GetRequiredString(ao, "token")
		if err != nil || tok == "" {
			return SnapshotData{}, fmt.Errorf("invalid active token")
		}
		kindStr, err := GetRequiredString(ao, "kind")
		if err != nil {
			return SnapshotData{}, err
		}
		tid, hasTid, err := GetOptionalString(ao, "team_id")
		if err != nil {
			return SnapshotData{}, err
		}
		kind := CallerKind(kindStr)
		switch kind {
		case CallerFeed, CallerScanner, CallerOps:
			if hasTid && tid != "" {
				return SnapshotData{}, fmt.Errorf("unexpected team_id for role token")
			}
		case CallerTeam:
			if !hasTid || !IsValidID(tid) {
				return SnapshotData{}, fmt.Errorf("invalid team_id for team token")
			}
		default:
			return SnapshotData{}, fmt.Errorf("invalid caller kind %q", kindStr)
		}
		out.ActiveTokens = append(out.ActiveTokens, ActiveTokenEntry{
			Token:  tok,
			Kind:   kind,
			TeamID: tid,
		})
	}

	// Deployments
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
		pkgs, err := parsePackageVersionsArray(pkgsVal)
		if err != nil {
			return SnapshotData{}, err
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

	// Releases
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
		if _, err := ParseVersion(ver); err != nil {
			return SnapshotData{}, err
		}
		day, err := GetRequiredInt64(ro, "day", 0, maxSafeDay)
		if err != nil {
			return SnapshotData{}, err
		}
		out.Releases = append(out.Releases, Release{Package: pkg, Version: ver, Day: day})
	}

	// Advisories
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
		ranges, _, err := parseRangesArray(rangesVal)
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
		if _, err := ParseVersion(ver); err != nil {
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
			Package:      pkg,
			Version:      ver,
			OpenedDay:    openedDay,
			FixBy:        fixBy,
		})
	}

	// Plans
	plansArr, err := GetRequiredArray(obj, "plans")
	if err != nil {
		return SnapshotData{}, err
	}
	out.Plans = make([]Plan, 0, len(plansArr))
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
			if _, err := ParseVersion(ver); err != nil {
				return SnapshotData{}, err
			}
			ups = append(ups, Upgrade{DeploymentID: did, Package: pkg, Version: ver})
		}
		out.Plans = append(out.Plans, Plan{Day: day, Slots: int(slots), Upgrades: ups})
	}

	// IdempotencyRecords
	idempArr, err := GetRequiredArray(obj, "idempotency_records")
	if err != nil {
		return SnapshotData{}, err
	}
	out.IdempotencyRecords = make([]IdempotencyRecord, 0, len(idempArr))
	for _, iv := range idempArr {
		ioObj, err := iv.RequireObject("caller_scope", "key", "method", "path", "canonical_body", "status", "response_body")
		if err != nil {
			return SnapshotData{}, err
		}
		cs, err := GetRequiredString(ioObj, "caller_scope")
		if err != nil || cs == "" {
			return SnapshotData{}, fmt.Errorf("invalid caller_scope")
		}
		k, err := GetRequiredString(ioObj, "key")
		if err != nil || k == "" {
			return SnapshotData{}, fmt.Errorf("invalid idempotency key")
		}
		m, err := GetRequiredString(ioObj, "method")
		if err != nil || m == "" {
			return SnapshotData{}, fmt.Errorf("invalid method")
		}
		pth, err := GetRequiredString(ioObj, "path")
		if err != nil || pth == "" {
			return SnapshotData{}, fmt.Errorf("invalid path")
		}
		cb, err := GetRequiredString(ioObj, "canonical_body")
		if err != nil {
			return SnapshotData{}, err
		}
		st, err := GetRequiredInt64(ioObj, "status", 100, 599)
		if err != nil {
			return SnapshotData{}, err
		}
		rb, err := GetRequiredString(ioObj, "response_body")
		if err != nil {
			return SnapshotData{}, err
		}
		out.IdempotencyRecords = append(out.IdempotencyRecords, IdempotencyRecord{
			CallerScope:   cs,
			Key:           k,
			Method:        m,
			Path:          pth,
			CanonicalBody: cb,
			Status:        int(st),
			ResponseBody:  rb,
		})
	}

	return out, nil
}
