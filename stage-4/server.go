package main

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
)

const (
	maxNormalBodyBytes = 8 * 1024 * 1024
	maxImportBodyBytes = 128 * 1024 * 1024
)

var digitsOnlyRe = regexp.MustCompile(`\A[0-9]{1,9}\z`)

// Server implements http.Handler for the Stage 3 Exposure API.
type Server struct {
	store     *Store
	exportMu  sync.Mutex
	exportBuf []byte
}

func NewServer(store *Store) *Server {
	return &Server{store: store}
}

type apiErrorBody struct {
	Error apiErrorDetail `json:"error"`
}

type apiErrorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func marshalErrorJSON(code, msg string) []byte {
	b, _ := json.Marshal(apiErrorBody{
		Error: apiErrorDetail{Code: code, Message: msg},
	})
	return b
}

func writeJSONBytes(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSONBytes(w, status, marshalErrorJSON(code, msg))
}

type txOutcome struct {
	status  int
	body    []byte
	ticket  *walTicket
	waitGen uint64
	waitSeq uint64
}

func (s *Server) finishTx(w http.ResponseWriter, out txOutcome) {
	var shouldCompact bool
	var compactGen uint64
	if out.ticket != nil {
		sc, err := s.store.flushStagedWal(out.ticket)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
			return
		}
		shouldCompact = sc
		compactGen = out.ticket.gen
	} else if out.waitGen > 0 || out.waitSeq > 0 {
		if err := s.store.persist.WaitSynced(out.waitGen, out.waitSeq); err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
			return
		}
	}
	writeJSONBytes(w, out.status, out.body)
	if shouldCompact {
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		s.store.compactWalIfNeeded(compactGen)
	}
}

func errOutcome(status int, code, msg string) txOutcome {
	return txOutcome{
		status: status,
		body:   marshalErrorJSON(code, msg),
	}
}

// ServeHTTP dispatches routes without http.ServeMux's automatic 301 path cleaning,
// strictly preserving §4's check ordering on every endpoint.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rawPath := r.URL.EscapedPath()
	if rawPath == "" {
		rawPath = r.URL.Path
	}

	// Unauthenticated endpoints (§4, §5, §13, Stage 2 Dashboard):
	if rawPath == "/health" && r.Method == http.MethodGet {
		writeJSONBytes(w, http.StatusOK, []byte(`{"status":"ok"}`))
		return
	}
	if rawPath == "/dashboard" && r.Method == http.MethodGet {
		s.handleGetDashboard(w, r)
		return
	}
	if rawPath == "/_test/reset" && r.Method == http.MethodPost {
		s.handleTestReset(w, r)
		return
	}
	if rawPath == "/_test/export" && r.Method == http.MethodGet {
		s.handleTestExport(w, r)
		return
	}
	if rawPath == "/_test/import" && r.Method == http.MethodPost {
		s.handleTestImport(w, r)
		return
	}

	// Authenticated endpoints (§5 + Stage 2 + Stage 3):
	switch {
	case rawPath == "/tokens" && r.Method == http.MethodPost:
		s.handlePostTokens(w, r)
		return
	case rawPath == "/releases" && r.Method == http.MethodPost:
		s.handlePostReleases(w, r)
		return
	case rawPath == "/yanks" && r.Method == http.MethodPost:
		s.handlePostYanks(w, r)
		return
	case rawPath == "/freezes" && r.Method == http.MethodPost:
		s.handlePostFreezes(w, r)
		return
	case rawPath == "/advisories" && r.Method == http.MethodPost:
		s.handlePostAdvisories(w, r)
		return
	case rawPath == "/acceptances" && r.Method == http.MethodPost:
		s.handlePostAcceptances(w, r)
		return
	case rawPath == "/exposures" && r.Method == http.MethodGet:
		s.handleGetExposures(w, r)
		return
	case rawPath == "/plans" && r.Method == http.MethodPost:
		s.handlePostPlans(w, r)
		return
	case rawPath == "/summary" && r.Method == http.MethodGet:
		s.handleGetSummary(w, r)
		return
	}

	if strings.HasPrefix(rawPath, "/advisories/") {
		rest := strings.TrimPrefix(rawPath, "/advisories/")
		parts := strings.Split(rest, "/")
		if len(parts) == 1 && r.Method == http.MethodGet {
			s.handleGetAdvisory(w, r, parts[0])
			return
		}
		if len(parts) == 2 && parts[1] == "exploited" && r.Method == http.MethodPost {
			s.handlePostAdvisoryExploited(w, r, parts[0])
			return
		}
		if len(parts) == 2 && parts[1] == "amendments" && r.Method == http.MethodPost {
			s.handlePostAdvisoryAmendments(w, r, parts[0])
			return
		}
		if len(parts) == 2 && parts[1] == "withdrawal" && r.Method == http.MethodPost {
			s.handlePostAdvisoryWithdrawal(w, r, parts[0])
			return
		}
	}

	if strings.HasPrefix(rawPath, "/deployments/") {
		rest := strings.TrimPrefix(rawPath, "/deployments/")
		parts := strings.Split(rest, "/")
		if len(parts) == 1 && r.Method == http.MethodGet {
			s.handleGetDeployment(w, r, parts[0])
			return
		}
		if len(parts) == 2 && parts[1] == "scans" && r.Method == http.MethodPost {
			s.handlePostDeploymentScans(w, r, parts[0])
			return
		}
		if len(parts) == 2 && parts[1] == "changes" && r.Method == http.MethodPost {
			s.handlePostDeploymentChanges(w, r, parts[0])
			return
		}
	}

	// Fallback for unknown endpoints: enforce Step 1 token check first (§5).
	s.store.mu.RLock()
	_, ok := s.authenticateLocked(r)
	s.store.mu.RUnlock()
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthenticated", "missing or unknown bearer token")
		return
	}
	writeError(w, http.StatusNotFound, "not_found", "endpoint not found")
}

func decodePathID(escapedSeg string) (string, bool) {
	if escapedSeg == "" {
		return "", false
	}
	unescaped, err := url.PathUnescape(escapedSeg)
	if err != nil || unescaped == "" || strings.ContainsRune(unescaped, '/') {
		return "", false
	}
	return unescaped, true
}

func (s *Server) authenticateLocked(r *http.Request) (Caller, bool) {
	vals := r.Header.Values("Authorization")
	if len(vals) != 1 {
		return Caller{}, false
	}
	auth := vals[0]
	if len(auth) <= 7 || !strings.EqualFold(auth[:7], "Bearer ") {
		return Caller{}, false
	}
	tok := auth[7:]
	if tok == "" {
		return Caller{}, false
	}
	c, ok := s.store.state.activeTokens[tok]
	return c, ok
}

func extractIdempotencyKey(r *http.Request) (string, error) {
	vals := r.Header.Values("Idempotency-Key")
	if len(vals) == 0 {
		return "", fmt.Errorf("missing Idempotency-Key header")
	}
	if len(vals) > 1 {
		return "", fmt.Errorf("multiple Idempotency-Key headers")
	}
	k := vals[0]
	if !utf8.ValidString(k) {
		return "", fmt.Errorf("invalid UTF-8 in Idempotency-Key")
	}
	n := utf8.RuneCountInString(k)
	if n < 1 || n > 200 {
		return "", fmt.Errorf("Idempotency-Key must be 1 to 200 characters")
	}
	return k, nil
}

func readBodyBytes(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	reader := http.MaxBytesReader(w, r.Body, limit)
	defer reader.Close()
	return io.ReadAll(reader)
}

func parseOptionalEcosystemField(obj map[string]JValue) (string, error) {
	eco, hasEco, err := GetOptionalString(obj, "ecosystem")
	if err != nil {
		return "", err
	}
	if !hasEco {
		return EcoPlain, nil
	}
	if !IsValidEcosystem(eco) {
		return "", fmt.Errorf("invalid ecosystem %q", eco)
	}
	return eco, nil
}

func parseStrictQuery(rawQuery string) (url.Values, error) {
	if strings.ContainsRune(rawQuery, ';') {
		return nil, fmt.Errorf("malformed query string")
	}
	return url.ParseQuery(rawQuery)
}

func parseAsOfParam(q url.Values, minDay, maxDay int64) (int64, bool, error) {
	vals, has := q["as_of"]
	if !has {
		return 0, false, nil
	}
	if len(vals) != 1 {
		return 0, true, fmt.Errorf("multiple as_of parameters")
	}
	raw := vals[0]
	if !isStrictIntString(raw) || raw[0] == '-' {
		return 0, true, fmt.Errorf("invalid as_of parameter %q", raw)
	}
	day, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || day < minDay || day > maxDay {
		return 0, true, fmt.Errorf("as_of %q out of range [%d, %d]", raw, minDay, maxDay)
	}
	return day, true, nil
}

func parseKnownParam(q url.Values, hasAsOf bool, asOfDay, importFloorDay, maxDay int64) (int64, bool, error) {
	vals, has := q["known"]
	if !has {
		return 0, false, nil
	}
	if !hasAsOf {
		return 0, true, fmt.Errorf("known requires as_of")
	}
	if len(vals) != 1 {
		return 0, true, fmt.Errorf("multiple known parameters")
	}
	raw := vals[0]
	if !isStrictIntString(raw) || raw[0] == '-' {
		return 0, true, fmt.Errorf("invalid known parameter %q", raw)
	}
	minKnown := asOfDay
	if importFloorDay > minKnown {
		minKnown = importFloorDay
	}
	day, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || day < minKnown || day > maxDay {
		return 0, true, fmt.Errorf("known %q out of range [%d, %d]", raw, minKnown, maxDay)
	}
	return day, true, nil
}

func (s *Server) checkIdempotencyLocked(caller Caller, key, method, path, canonicalBody string) (bool, txOutcome) {
	ik := idempKey{callerScope: caller.ScopeKey(), key: key}
	rec, exists := s.store.state.idempotency[ik]
	if !exists {
		return false, txOutcome{}
	}
	gen, seq := s.store.state.generation, s.store.state.walSeq
	if rec.Method == method && rec.Path == path && rec.CanonicalBody == canonicalBody {
		return true, txOutcome{
			status:  rec.Status,
			body:    []byte(rec.ResponseBody),
			waitGen: gen,
			waitSeq: seq,
		}
	}
	return true, txOutcome{
		status:  http.StatusConflict,
		body:    marshalErrorJSON("idempotency_key_reuse", "Idempotency-Key already used with different request"),
		waitGen: gen,
		waitSeq: seq,
	}
}

func (s *Server) stageRefusalLocked(caller Caller, key, method, path, canonicalBody string, status int, code, msg string) txOutcome {
	respBytes := marshalErrorJSON(code, msg)
	rec := IdempotencyRecord{
		CallerScope:   caller.ScopeKey(),
		Key:           key,
		Method:        method,
		Path:          path,
		CanonicalBody: canonicalBody,
		Status:        status,
		ResponseBody:  string(respBytes),
	}
	ticket, err := s.store.stageWalLocked(WalEntry{
		Op:    WalOpIdempOnly,
		Idemp: &rec,
	})
	if err != nil {
		return errOutcome(http.StatusInternalServerError, "internal_error", err.Error())
	}
	return txOutcome{
		status: status,
		body:   respBytes,
		ticket: ticket,
	}
}

// ============================================================================
// /_test/* Endpoints
// ============================================================================

func (s *Server) handleTestReset(w http.ResponseWriter, r *http.Request) {
	raw, err := readBodyBytes(w, r, maxNormalBodyBytes)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "failed to read request body")
		return
	}
	val, err := ParseStrictJSON(raw)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	obj, err := val.RequireObject("teams", "deployments", "feed_token", "scanner_token", "ops_token")
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}

	feedTok, err := GetRequiredString(obj, "feed_token")
	if err != nil || feedTok == "" {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "feed_token must be non-empty string")
		return
	}
	scannerTok, err := GetRequiredString(obj, "scanner_token")
	if err != nil || scannerTok == "" {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "scanner_token must be non-empty string")
		return
	}
	opsTok, err := GetRequiredString(obj, "ops_token")
	if err != nil || opsTok == "" {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "ops_token must be non-empty string")
		return
	}

	usedTokens := make(map[string]struct{})
	addUniqueToken := func(tok string) bool {
		if _, dup := usedTokens[tok]; dup {
			return false
		}
		usedTokens[tok] = struct{}{}
		return true
	}
	if !addUniqueToken(feedTok) || !addUniqueToken(scannerTok) || !addUniqueToken(opsTok) {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "tokens must be unique")
		return
	}

	teamsArr, err := GetRequiredArray(obj, "teams")
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	teams := make([]Team, 0, len(teamsArr))
	teamSet := make(map[string]struct{}, len(teamsArr))
	activeTokens := []ActiveTokenEntry{
		{Token: feedTok, Kind: CallerFeed},
		{Token: scannerTok, Kind: CallerScanner},
		{Token: opsTok, Kind: CallerOps},
	}

	for _, tv := range teamsArr {
		to, err := tv.RequireObject("team_id", "token")
		if err != nil {
			writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
			return
		}
		tid, err := GetRequiredString(to, "team_id")
		if err != nil || !IsValidID(tid) {
			writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid team_id")
			return
		}
		if _, dup := teamSet[tid]; dup {
			writeError(w, http.StatusUnprocessableEntity, "validation_failed", "duplicate team_id")
			return
		}
		ttok, err := GetRequiredString(to, "token")
		if err != nil || ttok == "" {
			writeError(w, http.StatusUnprocessableEntity, "validation_failed", "team token must be non-empty string")
			return
		}
		if !addUniqueToken(ttok) {
			writeError(w, http.StatusUnprocessableEntity, "validation_failed", "duplicate token")
			return
		}
		teamSet[tid] = struct{}{}
		teams = append(teams, Team{TeamID: tid})
		activeTokens = append(activeTokens, ActiveTokenEntry{
			Token:  ttok,
			Kind:   CallerTeam,
			TeamID: tid,
		})
	}

	depsArr, err := GetRequiredArray(obj, "deployments")
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	deployments := make([]Deployment, 0, len(depsArr))
	depTimelines := make([]DepHistoryRecord, 0, len(depsArr))
	depSet := make(map[string]struct{}, len(depsArr))

	for _, dv := range depsArr {
		do, err := dv.RequireObject("deployment_id", "team_id", "criticality", "windows")
		if err != nil {
			writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
			return
		}
		did, err := GetRequiredString(do, "deployment_id")
		if err != nil || !IsValidID(did) {
			writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid deployment_id")
			return
		}
		if _, dup := depSet[did]; dup {
			writeError(w, http.StatusUnprocessableEntity, "validation_failed", "duplicate deployment_id")
			return
		}
		tid, err := GetRequiredString(do, "team_id")
		if err != nil || !IsValidID(tid) {
			writeError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid deployment team_id")
			return
		}
		if _, exists := teamSet[tid]; !exists {
			writeError(w, http.StatusUnprocessableEntity, "validation_failed", "deployment team_id is not a listed team")
			return
		}
		crit, err := GetRequiredInt64(do, "criticality", 1, 5)
		if err != nil {
			writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
			return
		}
		winsArr, err := GetRequiredArray(do, "windows")
		if err != nil {
			writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
			return
		}
		wins, err := parseWindowsArray(winsArr)
		if err != nil {
			writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
			return
		}
		depSet[did] = struct{}{}
		deployments = append(deployments, Deployment{
			DeploymentID: did,
			TeamID:       tid,
			Criticality:  int(crit),
			Windows:      wins,
			Packages:     []PackageVersion{},
			LastScanDay:  nil,
		})
		winsInit := make([]int, len(wins))
		copy(winsInit, wins)
		depTimelines = append(depTimelines, DepHistoryRecord{
			DeploymentID: did,
			Configs: []DepConfigAtDay{{
				Day:         0,
				AcceptSeq:   0,
				Criticality: int(crit),
				Windows:     winsInit,
			}},
			Scans: []DepScanRecord{},
		})
	}

	usedList := make([]string, 0, len(usedTokens))
	for tok := range usedTokens {
		usedList = append(usedList, tok)
	}
	sort.Strings(usedList)

	snapData := SnapshotData{
		Teams:                teams,
		ActiveTokens:         activeTokens,
		UsedTokens:           usedList,
		Deployments:          deployments,
		DepTimelines:         depTimelines,
		Releases:             []Release{},
		Yanks:                []Yank{},
		Freezes:              []Freeze{},
		Advisories:           []Advisory{},
		AdvMeta:              []StoredAdvisoryMeta{},
		Acceptances:          []StoredAcceptance{},
		PreImportOpen:        []PreImportOpenRecord{},
		PreImportClosedSpans: []ClosedExposureSpan{},
		Plans:                []Plan{},
		HighestAcceptedDay:   0,
		MinAsOfDay:           0,
		ImportFloorDay:       0,
		AcceptSeq:            0,
		DayAdvanceLog:        []DayAdvanceEntry{},
		IdempotencyRecords:   []IdempotencyRecord{},
	}

	ok := func() bool {
		s.store.mu.Lock()
		defer s.store.mu.Unlock()

		nextGen := s.store.state.generation + 1
		newState, err := buildStateFromSnapshot(snapData, nextGen, 0)
		if err != nil {
			writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
			return false
		}
		rawSnap := marshalDiskSnapshotFromStateLocked(nextGen, 0, newState)
		if err := s.store.persist.WriteRawSnapshot(nextGen, 0, rawSnap); err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
			return false
		}
		s.store.state = newState
		return true
	}()
	if !ok {
		return
	}
	runtime.GC()
	if s.exportMu.TryLock() {
		if cap(s.exportBuf) < 24*1024*1024 {
			s.exportBuf = make([]byte, 0, 24*1024*1024)
		}
		s.exportMu.Unlock()
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleTestExport(w http.ResponseWriter, _ *http.Request) {
	var (
		doc              []byte
		waitGen, waitSeq uint64
	)
	if s.exportMu.TryLock() {
		doc, waitGen, waitSeq, s.exportBuf = s.store.ExportDocumentWithScratch(s.exportBuf)
		s.exportMu.Unlock()
	} else {
		doc, waitGen, waitSeq = s.store.ExportDocument()
	}
	if err := s.store.persist.WaitSynced(waitGen, waitSeq); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	writeJSONBytes(w, http.StatusOK, doc)
}

func (s *Server) handleTestImport(w http.ResponseWriter, r *http.Request) {
	raw, err := readBodyBytes(w, r, maxImportBodyBytes)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", "failed to read import body")
		return
	}
	builtState, err := ParseVerifyAndBuildImportState(raw)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}

	ok := func() bool {
		s.store.mu.Lock()
		defer s.store.mu.Unlock()

		nextGen := s.store.state.generation + 1
		builtState.generation = nextGen
		builtState.walSeq = 0
		rawSnap := marshalDiskSnapshotFromStateLocked(nextGen, 0, builtState)
		if err := s.store.persist.WriteRawSnapshot(nextGen, 0, rawSnap); err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
			return false
		}
		s.store.state = builtState
		return true
	}()
	if !ok {
		return
	}
	builtState = nil
	raw = nil
	runtime.GC()
	w.WriteHeader(http.StatusNoContent)
}

// ============================================================================
// Domain Endpoints
// ============================================================================

// POST /tokens (ops) (§5)
func (s *Server) handlePostTokens(w http.ResponseWriter, r *http.Request) {
	raw, rawErr := readBodyBytes(w, r, maxNormalBodyBytes)

	out := func() txOutcome {
		s.store.mu.Lock()
		defer s.store.mu.Unlock()

		caller, ok := s.authenticateLocked(r)
		if !ok {
			return errOutcome(http.StatusUnauthorized, "unauthenticated", "missing or unknown bearer token")
		}
		if caller.Kind != CallerOps {
			return errOutcome(http.StatusForbidden, "forbidden", "only ops may issue tokens")
		}
		idemKey, err := extractIdempotencyKey(r)
		if err != nil || rawErr != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", "invalid Idempotency-Key or body")
		}
		val, err := ParseStrictJSON(raw)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		obj, err := val.RequireObject("day", "token", "role", "team_id")
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		day, err := GetRequiredInt64(obj, "day", 0, maxSafeDay)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		newTok, err := GetRequiredString(obj, "token")
		if err != nil || newTok == "" {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", "token must be non-empty string")
		}
		_, hasRole := obj["role"]
		_, hasTeam := obj["team_id"]
		if hasRole == hasTeam {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", "must specify exactly one of role or team_id")
		}
		var role string
		var teamID string
		if hasRole {
			role, err = GetRequiredString(obj, "role")
			if err != nil || (role != "feed" && role != "scanner") {
				return errOutcome(http.StatusUnprocessableEntity, "validation_failed", "role must be feed or scanner")
			}
		} else {
			teamID, err = GetRequiredString(obj, "team_id")
			if err != nil || !IsValidID(teamID) {
				return errOutcome(http.StatusUnprocessableEntity, "validation_failed", "invalid team_id")
			}
		}

		canonBody := val.CanonicalJSON()
		if handled, res := s.checkIdempotencyLocked(caller, idemKey, http.MethodPost, "/tokens", canonBody); handled {
			return res
		}
		if day < s.store.state.highestAcceptedDay {
			return s.stageRefusalLocked(caller, idemKey, http.MethodPost, "/tokens", canonBody,
				http.StatusConflict, "stale_time", "day is older than highest accepted day")
		}
		if hasTeam {
			if _, exists := s.store.state.teams[teamID]; !exists {
				return s.stageRefusalLocked(caller, idemKey, http.MethodPost, "/tokens", canonBody,
					http.StatusNotFound, "not_found", "unknown team_id")
			}
		}
		if _, taken := s.store.state.usedTokens[newTok]; taken {
			return s.stageRefusalLocked(caller, idemKey, http.MethodPost, "/tokens", canonBody,
				http.StatusConflict, "token_taken", "token is currently held or was previously held")
		}

		var respBytes []byte
		if hasTeam {
			respBytes, _ = json.Marshal(struct {
				Token struct {
					TeamID string `json:"team_id"`
					Day    int64  `json:"day"`
				} `json:"token"`
			}{
				Token: struct {
					TeamID string `json:"team_id"`
					Day    int64  `json:"day"`
				}{TeamID: teamID, Day: day},
			})
		} else {
			respBytes, _ = json.Marshal(struct {
				Token struct {
					Role string `json:"role"`
					Day  int64  `json:"day"`
				} `json:"token"`
			}{
				Token: struct {
					Role string `json:"role"`
					Day  int64  `json:"day"`
				}{Role: role, Day: day},
			})
		}

		rec := IdempotencyRecord{
			CallerScope:   caller.ScopeKey(),
			Key:           idemKey,
			Method:        http.MethodPost,
			Path:          "/tokens",
			CanonicalBody: canonBody,
			Status:        http.StatusOK,
			ResponseBody:  string(respBytes),
		}
		ticket, err := s.store.stageWalLocked(WalEntry{
			Op:       WalOpRotateToken,
			Day:      day,
			Role:     role,
			TeamID:   teamID,
			NewToken: newTok,
			Idemp:    &rec,
		})
		if err != nil {
			return errOutcome(http.StatusInternalServerError, "internal_error", err.Error())
		}
		return txOutcome{status: http.StatusOK, body: respBytes, ticket: ticket}
	}()

	s.finishTx(w, out)
}

// POST /releases (feed) (§6 + Stage 2 ecosystems + Stage 3 requires)
func (s *Server) handlePostReleases(w http.ResponseWriter, r *http.Request) {
	raw, rawErr := readBodyBytes(w, r, maxNormalBodyBytes)

	out := func() txOutcome {
		s.store.mu.Lock()
		defer s.store.mu.Unlock()

		caller, ok := s.authenticateLocked(r)
		if !ok {
			return errOutcome(http.StatusUnauthorized, "unauthenticated", "missing or unknown bearer token")
		}
		if caller.Kind != CallerFeed {
			return errOutcome(http.StatusForbidden, "forbidden", "only feed may publish releases")
		}
		idemKey, err := extractIdempotencyKey(r)
		if err != nil || rawErr != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", "invalid Idempotency-Key or body")
		}
		val, err := ParseStrictJSON(raw)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		obj, err := val.RequireObject("ecosystem", "package", "version", "day", "requires")
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		eco, err := parseOptionalEcosystemField(obj)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		pkg, err := GetRequiredString(obj, "package")
		if err != nil || !IsValidPackageName(pkg) {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", "invalid package name")
		}
		ver, err := GetRequiredString(obj, "version")
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", "invalid version")
		}
		parsedV, err := ParseEcoVersion(eco, ver)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		day, err := GetRequiredInt64(obj, "day", 0, maxSafeDay)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		reqsArr, hasReqs, err := GetOptionalArray(obj, "requires")
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		reqs := []Requirement{}
		if hasReqs {
			reqs, _, err = parseRequiresArray(eco, pkg, reqsArr)
			if err != nil {
				return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
			}
		}

		canonBody := val.CanonicalJSON()
		if handled, res := s.checkIdempotencyLocked(caller, idemKey, http.MethodPost, "/releases", canonBody); handled {
			return res
		}
		if day < s.store.state.highestAcceptedDay {
			return s.stageRefusalLocked(caller, idemKey, http.MethodPost, "/releases", canonBody,
				http.StatusConflict, "stale_time", "day is older than highest accepted day")
		}
		rk := relCanonKey{eco: eco, pkg: pkg, canonVer: parsedV.CanonKey()}
		if _, exists := s.store.state.releasesByCanon[rk]; exists {
			return s.stageRefusalLocked(caller, idemKey, http.MethodPost, "/releases", canonBody,
				http.StatusConflict, "already_released", "package version already released")
		}

		rel := Release{
			Ecosystem: eco,
			Package:   pkg,
			Version:   ver,
			Day:       day,
			Requires:  reqs,
		}
		respBytes, _ := json.Marshal(struct {
			Release Release `json:"release"`
		}{Release: rel})

		rec := IdempotencyRecord{
			CallerScope:   caller.ScopeKey(),
			Key:           idemKey,
			Method:        http.MethodPost,
			Path:          "/releases",
			CanonicalBody: canonBody,
			Status:        http.StatusCreated,
			ResponseBody:  string(respBytes),
		}
		ticket, err := s.store.stageWalLocked(WalEntry{
			Op:      WalOpAddRelease,
			Release: &rel,
			Idemp:   &rec,
		})
		if err != nil {
			return errOutcome(http.StatusInternalServerError, "internal_error", err.Error())
		}
		return txOutcome{status: http.StatusCreated, body: respBytes, ticket: ticket}
	}()

	s.finishTx(w, out)
}

// POST /yanks (feed) (Stage 2 Yanked releases)
func (s *Server) handlePostYanks(w http.ResponseWriter, r *http.Request) {
	raw, rawErr := readBodyBytes(w, r, maxNormalBodyBytes)

	out := func() txOutcome {
		s.store.mu.Lock()
		defer s.store.mu.Unlock()

		caller, ok := s.authenticateLocked(r)
		if !ok {
			return errOutcome(http.StatusUnauthorized, "unauthenticated", "missing or unknown bearer token")
		}
		if caller.Kind != CallerFeed {
			return errOutcome(http.StatusForbidden, "forbidden", "only feed may yank releases")
		}
		idemKey, err := extractIdempotencyKey(r)
		if err != nil || rawErr != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", "invalid Idempotency-Key or body")
		}
		val, err := ParseStrictJSON(raw)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		obj, err := val.RequireObject("ecosystem", "package", "version", "day")
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		eco, err := parseOptionalEcosystemField(obj)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		pkg, err := GetRequiredString(obj, "package")
		if err != nil || !IsValidPackageName(pkg) {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", "invalid package name")
		}
		ver, err := GetRequiredString(obj, "version")
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", "invalid version")
		}
		parsedV, err := ParseEcoVersion(eco, ver)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		day, err := GetRequiredInt64(obj, "day", 0, maxSafeDay)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}

		canonBody := val.CanonicalJSON()
		if handled, res := s.checkIdempotencyLocked(caller, idemKey, http.MethodPost, "/yanks", canonBody); handled {
			return res
		}
		if day < s.store.state.highestAcceptedDay {
			return s.stageRefusalLocked(caller, idemKey, http.MethodPost, "/yanks", canonBody,
				http.StatusConflict, "stale_time", "day is older than highest accepted day")
		}

		rk := relCanonKey{eco: eco, pkg: pkg, canonVer: parsedV.CanonKey()}
		rel, exists := s.store.state.releasesByCanon[rk]
		if !exists {
			return s.stageRefusalLocked(caller, idemKey, http.MethodPost, "/yanks", canonBody,
				http.StatusConflict, "unknown_release", "release does not exist")
		}
		if _, alreadyYanked := s.store.state.yankedByCanon[rk]; alreadyYanked {
			return s.stageRefusalLocked(caller, idemKey, http.MethodPost, "/yanks", canonBody,
				http.StatusConflict, "already_yanked", "release is already yanked")
		}

		ynk := Yank{
			Ecosystem: eco,
			Package:   pkg,
			Version:   rel.Version,
			Day:       day,
		}
		respBytes, _ := json.Marshal(struct {
			Yank Yank `json:"yank"`
		}{Yank: ynk})

		rec := IdempotencyRecord{
			CallerScope:   caller.ScopeKey(),
			Key:           idemKey,
			Method:        http.MethodPost,
			Path:          "/yanks",
			CanonicalBody: canonBody,
			Status:        http.StatusOK,
			ResponseBody:  string(respBytes),
		}
		ticket, err := s.store.stageWalLocked(WalEntry{
			Op:    WalOpYankRelease,
			Yank:  &ynk,
			Idemp: &rec,
		})
		if err != nil {
			return errOutcome(http.StatusInternalServerError, "internal_error", err.Error())
		}
		return txOutcome{status: http.StatusOK, body: respBytes, ticket: ticket}
	}()

	s.finishTx(w, out)
}

// POST /freezes (team own deployments, ops) (Stage 2 Freezes)
func (s *Server) handlePostFreezes(w http.ResponseWriter, r *http.Request) {
	raw, rawErr := readBodyBytes(w, r, maxNormalBodyBytes)

	out := func() txOutcome {
		s.store.mu.Lock()
		defer s.store.mu.Unlock()

		caller, ok := s.authenticateLocked(r)
		if !ok {
			return errOutcome(http.StatusUnauthorized, "unauthenticated", "missing or unknown bearer token")
		}
		if caller.Kind != CallerOps && caller.Kind != CallerTeam {
			return errOutcome(http.StatusForbidden, "forbidden", "only ops or team may freeze deployments")
		}
		idemKey, err := extractIdempotencyKey(r)
		if err != nil || rawErr != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", "invalid Idempotency-Key or body")
		}
		val, err := ParseStrictJSON(raw)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		obj, err := val.RequireObject("deployment_id", "from", "until", "day")
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		depID, err := GetRequiredString(obj, "deployment_id")
		if err != nil || !IsValidID(depID) {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", "invalid deployment_id")
		}
		day, err := GetRequiredInt64(obj, "day", 0, maxSafeDay)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		from, err := GetRequiredInt64(obj, "from", day, maxSafeDay)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", "from must be at least day")
		}
		until, err := GetRequiredInt64(obj, "until", from, maxSafeDay)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", "until must be at least from")
		}

		canonBody := val.CanonicalJSON()
		if handled, res := s.checkIdempotencyLocked(caller, idemKey, http.MethodPost, "/freezes", canonBody); handled {
			return res
		}
		if day < s.store.state.highestAcceptedDay {
			return s.stageRefusalLocked(caller, idemKey, http.MethodPost, "/freezes", canonBody,
				http.StatusConflict, "stale_time", "day is older than highest accepted day")
		}

		dep, exists := s.store.state.deployments[depID]
		if !exists || (caller.Kind == CallerTeam && dep.TeamID != caller.TeamID) {
			return s.stageRefusalLocked(caller, idemKey, http.MethodPost, "/freezes", canonBody,
				http.StatusNotFound, "not_found", "unknown deployment_id")
		}

		frz := Freeze{
			DeploymentID: depID,
			From:         from,
			Until:        until,
			Day:          day,
		}
		respBytes, _ := json.Marshal(struct {
			Freeze Freeze `json:"freeze"`
		}{Freeze: frz})

		rec := IdempotencyRecord{
			CallerScope:   caller.ScopeKey(),
			Key:           idemKey,
			Method:        http.MethodPost,
			Path:          "/freezes",
			CanonicalBody: canonBody,
			Status:        http.StatusCreated,
			ResponseBody:  string(respBytes),
		}
		ticket, err := s.store.stageWalLocked(WalEntry{
			Op:     WalOpAddFreeze,
			Freeze: &frz,
			Idemp:  &rec,
		})
		if err != nil {
			return errOutcome(http.StatusInternalServerError, "internal_error", err.Error())
		}
		return txOutcome{status: http.StatusCreated, body: respBytes, ticket: ticket}
	}()

	s.finishTx(w, out)
}

// POST /advisories (feed) (§7 + Stage 2 ecosystems)
func (s *Server) handlePostAdvisories(w http.ResponseWriter, r *http.Request) {
	raw, rawErr := readBodyBytes(w, r, maxNormalBodyBytes)

	out := func() txOutcome {
		s.store.mu.Lock()
		defer s.store.mu.Unlock()

		caller, ok := s.authenticateLocked(r)
		if !ok {
			return errOutcome(http.StatusUnauthorized, "unauthenticated", "missing or unknown bearer token")
		}
		if caller.Kind != CallerFeed {
			return errOutcome(http.StatusForbidden, "forbidden", "only feed may publish advisories")
		}
		idemKey, err := extractIdempotencyKey(r)
		if err != nil || rawErr != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", "invalid Idempotency-Key or body")
		}
		val, err := ParseStrictJSON(raw)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		obj, err := val.RequireObject("advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood", "day")
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		advID, err := GetRequiredString(obj, "advisory_id")
		if err != nil || !IsValidID(advID) {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", "invalid advisory_id")
		}
		eco, err := parseOptionalEcosystemField(obj)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		pkg, err := GetRequiredString(obj, "package")
		if err != nil || !IsValidPackageName(pkg) {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", "invalid package name")
		}
		rangesArr, err := GetRequiredArray(obj, "ranges")
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		ranges, _, err := parseRangesArray(eco, rangesArr)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		sev, err := GetRequiredInt64(obj, "severity", 0, 100)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		lik, err := GetRequiredInt64(obj, "likelihood", 0, 1000)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		day, err := GetRequiredInt64(obj, "day", 0, maxSafeDay)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}

		canonBody := val.CanonicalJSON()
		if handled, res := s.checkIdempotencyLocked(caller, idemKey, http.MethodPost, "/advisories", canonBody); handled {
			return res
		}
		if day < s.store.state.highestAcceptedDay {
			return s.stageRefusalLocked(caller, idemKey, http.MethodPost, "/advisories", canonBody,
				http.StatusConflict, "stale_time", "day is older than highest accepted day")
		}
		if _, exists := s.store.state.advisories[advID]; exists {
			return s.stageRefusalLocked(caller, idemKey, http.MethodPost, "/advisories", canonBody,
				http.StatusConflict, "already_exists", "advisory_id already exists")
		}

		adv := Advisory{
			AdvisoryID:   advID,
			Ecosystem:    eco,
			Package:      pkg,
			Ranges:       ranges,
			Severity:     int(sev),
			Likelihood:   int(lik),
			PublishedDay: day,
			ExploitedDay: nil,
		}
		respBytes, _ := json.Marshal(struct {
			Advisory Advisory `json:"advisory"`
		}{Advisory: adv})

		rec := IdempotencyRecord{
			CallerScope:   caller.ScopeKey(),
			Key:           idemKey,
			Method:        http.MethodPost,
			Path:          "/advisories",
			CanonicalBody: canonBody,
			Status:        http.StatusCreated,
			ResponseBody:  string(respBytes),
		}
		ticket, err := s.store.stageWalLocked(WalEntry{
			Op:       WalOpAddAdvisory,
			Advisory: &adv,
			Idemp:    &rec,
		})
		if err != nil {
			return errOutcome(http.StatusInternalServerError, "internal_error", err.Error())
		}
		return txOutcome{status: http.StatusCreated, body: respBytes, ticket: ticket}
	}()

	s.finishTx(w, out)
}

// POST /advisories/{advisory_id}/exploited (feed) (§7 + Stage 4 late since & withdrawn)
func (s *Server) handlePostAdvisoryExploited(w http.ResponseWriter, r *http.Request, rawAdvSeg string) {
	raw, rawErr := readBodyBytes(w, r, maxNormalBodyBytes)

	out := func() txOutcome {
		s.store.mu.Lock()
		defer s.store.mu.Unlock()

		caller, ok := s.authenticateLocked(r)
		if !ok {
			return errOutcome(http.StatusUnauthorized, "unauthenticated", "missing or unknown bearer token")
		}
		if caller.Kind != CallerFeed {
			return errOutcome(http.StatusForbidden, "forbidden", "only feed may flag advisory exploited")
		}
		advID, okID := decodePathID(rawAdvSeg)
		if !okID {
			return errOutcome(http.StatusNotFound, "not_found", "unknown advisory_id")
		}
		advEntry, exists := s.store.state.advisories[advID]
		if !exists {
			return errOutcome(http.StatusNotFound, "not_found", "unknown advisory_id")
		}

		idemKey, err := extractIdempotencyKey(r)
		if err != nil || rawErr != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", "invalid Idempotency-Key or body")
		}
		val, err := ParseStrictJSON(raw)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		obj, err := val.RequireObject("day", "since")
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		day, err := GetRequiredInt64(obj, "day", 0, maxSafeDay)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		sinceVal, hasSince, err := GetOptionalInt64(obj, "since", 0, day)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		effSince := day
		if hasSince {
			effSince = sinceVal
		}

		reqPath := "/advisories/" + advID + "/exploited"
		canonBody := val.CanonicalJSON()
		if handled, res := s.checkIdempotencyLocked(caller, idemKey, http.MethodPost, reqPath, canonBody); handled {
			return res
		}
		if day < s.store.state.highestAcceptedDay {
			return s.stageRefusalLocked(caller, idemKey, http.MethodPost, reqPath, canonBody,
				http.StatusConflict, "stale_time", "day is older than highest accepted day")
		}
		if advEntry.WithdrawnDay != nil {
			return s.stageRefusalLocked(caller, idemKey, http.MethodPost, reqPath, canonBody,
				http.StatusConflict, "withdrawn", "advisory has been withdrawn")
		}
		if advEntry.ExploitedDay != nil {
			return s.stageRefusalLocked(caller, idemKey, http.MethodPost, reqPath, canonBody,
				http.StatusConflict, "already_exploited", "advisory is already flagged exploited")
		}
		if effSince < advEntry.PublishedDay {
			return s.stageRefusalLocked(caller, idemKey, http.MethodPost, reqPath, canonBody,
				http.StatusConflict, "before_publication", "since is earlier than advisory published_day")
		}

		updatedAdv := advEntry.Advisory.Clone()
		dCopy := effSince
		updatedAdv.ExploitedDay = &dCopy
		respBytes, _ := json.Marshal(struct {
			Advisory Advisory `json:"advisory"`
		}{Advisory: updatedAdv})

		rec := IdempotencyRecord{
			CallerScope:   caller.ScopeKey(),
			Key:           idemKey,
			Method:        http.MethodPost,
			Path:          reqPath,
			CanonicalBody: canonBody,
			Status:        http.StatusOK,
			ResponseBody:  string(respBytes),
		}
		sinceCopy := effSince
		ticket, err := s.store.stageWalLocked(WalEntry{
			Op:             WalOpFlagExploited,
			AdvisoryID:     advID,
			Day:            day,
			ExploitedSince: &sinceCopy,
			Idemp:          &rec,
		})
		if err != nil {
			return errOutcome(http.StatusInternalServerError, "internal_error", err.Error())
		}
		return txOutcome{status: http.StatusOK, body: respBytes, ticket: ticket}
	}()

	s.finishTx(w, out)
}

// POST /advisories/{advisory_id}/amendments (feed) (Stage 4 Amendments and withdrawals)
func (s *Server) handlePostAdvisoryAmendments(w http.ResponseWriter, r *http.Request, rawAdvSeg string) {
	raw, rawErr := readBodyBytes(w, r, maxNormalBodyBytes)

	out := func() txOutcome {
		s.store.mu.Lock()
		defer s.store.mu.Unlock()

		caller, ok := s.authenticateLocked(r)
		if !ok {
			return errOutcome(http.StatusUnauthorized, "unauthenticated", "missing or unknown bearer token")
		}
		if caller.Kind != CallerFeed {
			return errOutcome(http.StatusForbidden, "forbidden", "only feed may amend advisories")
		}
		advID, okID := decodePathID(rawAdvSeg)
		if !okID {
			return errOutcome(http.StatusNotFound, "not_found", "unknown advisory_id")
		}
		advEntry, exists := s.store.state.advisories[advID]
		if !exists {
			return errOutcome(http.StatusNotFound, "not_found", "unknown advisory_id")
		}

		idemKey, err := extractIdempotencyKey(r)
		if err != nil || rawErr != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", "invalid Idempotency-Key or body")
		}
		val, err := ParseStrictJSON(raw)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		obj, err := val.RequireObject("day", "ranges", "severity")
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		day, err := GetRequiredInt64(obj, "day", 0, maxSafeDay)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		rangesArr, hasRanges, err := GetOptionalArray(obj, "ranges")
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		var newRanges []VersionRange
		if hasRanges {
			newRanges, _, err = parseRangesArray(advEntry.Ecosystem, rangesArr)
			if err != nil {
				return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
			}
		}
		sevVal, hasSev, err := GetOptionalInt64(obj, "severity", 0, 100)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		if !hasRanges && !hasSev {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", "amendment requires at least one of ranges or severity")
		}

		reqPath := "/advisories/" + advID + "/amendments"
		canonBody := val.CanonicalJSON()
		if handled, res := s.checkIdempotencyLocked(caller, idemKey, http.MethodPost, reqPath, canonBody); handled {
			return res
		}
		if day < s.store.state.highestAcceptedDay {
			return s.stageRefusalLocked(caller, idemKey, http.MethodPost, reqPath, canonBody,
				http.StatusConflict, "stale_time", "day is older than highest accepted day")
		}
		if advEntry.WithdrawnDay != nil {
			return s.stageRefusalLocked(caller, idemKey, http.MethodPost, reqPath, canonBody,
				http.StatusConflict, "withdrawn", "advisory has been withdrawn")
		}

		updatedAdv := advEntry.Advisory.Clone()
		var rangesPtr *[]VersionRange
		if hasRanges {
			rc := cloneVersionRanges(newRanges)
			updatedAdv.Ranges = rc
			rcWal := cloneVersionRanges(newRanges)
			rangesPtr = &rcWal
		}
		var sevPtr *int
		if hasSev {
			sv := int(sevVal)
			updatedAdv.Severity = sv
			sevPtr = &sv
		}
		amdCopy := day
		updatedAdv.AmendedDay = &amdCopy

		respBytes, _ := json.Marshal(struct {
			Advisory Advisory `json:"advisory"`
		}{Advisory: updatedAdv})

		rec := IdempotencyRecord{
			CallerScope:   caller.ScopeKey(),
			Key:           idemKey,
			Method:        http.MethodPost,
			Path:          reqPath,
			CanonicalBody: canonBody,
			Status:        http.StatusOK,
			ResponseBody:  string(respBytes),
		}
		ticket, err := s.store.stageWalLocked(WalEntry{
			Op:            WalOpAmendAdvisory,
			AdvisoryID:    advID,
			Day:           day,
			AmendRanges:   rangesPtr,
			AmendSeverity: sevPtr,
			Idemp:         &rec,
		})
		if err != nil {
			return errOutcome(http.StatusInternalServerError, "internal_error", err.Error())
		}
		return txOutcome{status: http.StatusOK, body: respBytes, ticket: ticket}
	}()

	s.finishTx(w, out)
}

// POST /advisories/{advisory_id}/withdrawal (feed) (Stage 4 Amendments and withdrawals)
func (s *Server) handlePostAdvisoryWithdrawal(w http.ResponseWriter, r *http.Request, rawAdvSeg string) {
	raw, rawErr := readBodyBytes(w, r, maxNormalBodyBytes)

	out := func() txOutcome {
		s.store.mu.Lock()
		defer s.store.mu.Unlock()

		caller, ok := s.authenticateLocked(r)
		if !ok {
			return errOutcome(http.StatusUnauthorized, "unauthenticated", "missing or unknown bearer token")
		}
		if caller.Kind != CallerFeed {
			return errOutcome(http.StatusForbidden, "forbidden", "only feed may withdraw advisories")
		}
		advID, okID := decodePathID(rawAdvSeg)
		if !okID {
			return errOutcome(http.StatusNotFound, "not_found", "unknown advisory_id")
		}
		advEntry, exists := s.store.state.advisories[advID]
		if !exists {
			return errOutcome(http.StatusNotFound, "not_found", "unknown advisory_id")
		}

		idemKey, err := extractIdempotencyKey(r)
		if err != nil || rawErr != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", "invalid Idempotency-Key or body")
		}
		val, err := ParseStrictJSON(raw)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		obj, err := val.RequireObject("day")
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		day, err := GetRequiredInt64(obj, "day", 0, maxSafeDay)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}

		reqPath := "/advisories/" + advID + "/withdrawal"
		canonBody := val.CanonicalJSON()
		if handled, res := s.checkIdempotencyLocked(caller, idemKey, http.MethodPost, reqPath, canonBody); handled {
			return res
		}
		if day < s.store.state.highestAcceptedDay {
			return s.stageRefusalLocked(caller, idemKey, http.MethodPost, reqPath, canonBody,
				http.StatusConflict, "stale_time", "day is older than highest accepted day")
		}
		if advEntry.WithdrawnDay != nil {
			return s.stageRefusalLocked(caller, idemKey, http.MethodPost, reqPath, canonBody,
				http.StatusConflict, "withdrawn", "advisory is already withdrawn")
		}

		updatedAdv := advEntry.Advisory.Clone()
		wdrCopy := day
		updatedAdv.WithdrawnDay = &wdrCopy

		respBytes, _ := json.Marshal(struct {
			Advisory Advisory `json:"advisory"`
		}{Advisory: updatedAdv})

		rec := IdempotencyRecord{
			CallerScope:   caller.ScopeKey(),
			Key:           idemKey,
			Method:        http.MethodPost,
			Path:          reqPath,
			CanonicalBody: canonBody,
			Status:        http.StatusOK,
			ResponseBody:  string(respBytes),
		}
		ticket, err := s.store.stageWalLocked(WalEntry{
			Op:         WalOpWithdrawAdvisory,
			AdvisoryID: advID,
			Day:        day,
			Idemp:      &rec,
		})
		if err != nil {
			return errOutcome(http.StatusInternalServerError, "internal_error", err.Error())
		}
		return txOutcome{status: http.StatusOK, body: respBytes, ticket: ticket}
	}()

	s.finishTx(w, out)
}

// GET /advisories/{advisory_id} (ops) (§7)
func (s *Server) handleGetAdvisory(w http.ResponseWriter, r *http.Request, rawAdvSeg string) {
	out := func() txOutcome {
		s.store.mu.RLock()
		defer s.store.mu.RUnlock()

		caller, ok := s.authenticateLocked(r)
		if !ok {
			return errOutcome(http.StatusUnauthorized, "unauthenticated", "missing or unknown bearer token")
		}
		if caller.Kind != CallerOps {
			return errOutcome(http.StatusForbidden, "forbidden", "only ops may read advisories")
		}
		advID, okID := decodePathID(rawAdvSeg)
		if !okID {
			return errOutcome(http.StatusNotFound, "not_found", "unknown advisory_id")
		}
		advEntry, exists := s.store.state.advisories[advID]
		if !exists {
			return errOutcome(http.StatusNotFound, "not_found", "unknown advisory_id")
		}

		respBytes, _ := json.Marshal(struct {
			Advisory Advisory `json:"advisory"`
		}{Advisory: advEntry.Advisory.Clone()})
		return txOutcome{
			status:  http.StatusOK,
			body:    respBytes,
			waitGen: s.store.state.generation,
			waitSeq: s.store.state.walSeq,
		}
	}()

	s.finishTx(w, out)
}

// POST /deployments/{deployment_id}/scans (scanner) (§8 + Stage 2 ecosystems)
func (s *Server) handlePostDeploymentScans(w http.ResponseWriter, r *http.Request, rawDepSeg string) {
	raw, rawErr := readBodyBytes(w, r, maxNormalBodyBytes)

	out := func() txOutcome {
		s.store.mu.Lock()
		defer s.store.mu.Unlock()

		caller, ok := s.authenticateLocked(r)
		if !ok {
			return errOutcome(http.StatusUnauthorized, "unauthenticated", "missing or unknown bearer token")
		}
		if caller.Kind != CallerScanner {
			return errOutcome(http.StatusForbidden, "forbidden", "only scanner may report scans")
		}
		depID, okID := decodePathID(rawDepSeg)
		if !okID {
			return errOutcome(http.StatusNotFound, "not_found", "unknown deployment_id")
		}
		dep, exists := s.store.state.deployments[depID]
		if !exists {
			return errOutcome(http.StatusNotFound, "not_found", "unknown deployment_id")
		}

		idemKey, err := extractIdempotencyKey(r)
		if err != nil || rawErr != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", "invalid Idempotency-Key or body")
		}
		val, err := ParseStrictJSON(raw)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		obj, err := val.RequireObject("day", "packages")
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		day, err := GetRequiredInt64(obj, "day", 0, maxSafeDay)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		pkgsArr, err := GetRequiredArray(obj, "packages")
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		pkgs, parsedVers, err := parseScanPackagesArray(pkgsArr)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}

		reqPath := "/deployments/" + depID + "/scans"
		canonBody := val.CanonicalJSON()
		if handled, res := s.checkIdempotencyLocked(caller, idemKey, http.MethodPost, reqPath, canonBody); handled {
			return res
		}
		if day < s.store.state.minAllowedScanDayLocked() {
			return s.stageRefusalLocked(caller, idemKey, http.MethodPost, reqPath, canonBody,
				http.StatusConflict, "stale_time", "scan day precedes allowed late-scan window")
		}

		for i, pv := range pkgs {
			rk := relCanonKey{eco: pv.Ecosystem, pkg: pv.Package, canonVer: parsedVers[i].CanonKey()}
			if _, released := s.store.state.releasesByCanon[rk]; !released {
				return s.stageRefusalLocked(caller, idemKey, http.MethodPost, reqPath, canonBody,
					http.StatusConflict, "unknown_release", fmt.Sprintf("unreleased package %s/%s@%s", pv.Ecosystem, pv.Package, pv.Version))
			}
		}

		sortedPkgs := make([]PackageVersion, len(pkgs))
		copy(sortedPkgs, pkgs)
		sortDeploymentPackages(sortedPkgs)

		depView := dep.Clone()
		if dep.LastScanDay == nil || day >= *dep.LastScanDay {
			depView.Packages = sortedPkgs
			dCopy := day
			depView.LastScanDay = &dCopy
		}

		respBytes, _ := json.Marshal(struct {
			Deployment Deployment `json:"deployment"`
		}{Deployment: depView})

		rec := IdempotencyRecord{
			CallerScope:   caller.ScopeKey(),
			Key:           idemKey,
			Method:        http.MethodPost,
			Path:          reqPath,
			CanonicalBody: canonBody,
			Status:        http.StatusOK,
			ResponseBody:  string(respBytes),
		}
		ticket, err := s.store.stageWalLocked(WalEntry{
			Op:           WalOpScanDeployment,
			DeploymentID: depID,
			Day:          day,
			ScanPackages: sortedPkgs,
			Idemp:        &rec,
		})
		if err != nil {
			return errOutcome(http.StatusInternalServerError, "internal_error", err.Error())
		}
		return txOutcome{status: http.StatusOK, body: respBytes, ticket: ticket}
	}()

	s.finishTx(w, out)
}

// GET /deployments/{deployment_id} (team own, ops) (§8 + Stage 3 as_of)
func (s *Server) handleGetDeployment(w http.ResponseWriter, r *http.Request, rawDepSeg string) {
	out := func() txOutcome {
		s.store.mu.RLock()
		defer s.store.mu.RUnlock()

		caller, ok := s.authenticateLocked(r)
		if !ok {
			return errOutcome(http.StatusUnauthorized, "unauthenticated", "missing or unknown bearer token")
		}
		if caller.Kind != CallerOps && caller.Kind != CallerTeam {
			return errOutcome(http.StatusForbidden, "forbidden", "caller may not read deployments")
		}

		depID, okID := decodePathID(rawDepSeg)
		if !okID {
			return errOutcome(http.StatusNotFound, "not_found", "unknown deployment_id")
		}
		dep, exists := s.store.state.deployments[depID]
		if !exists || (caller.Kind == CallerTeam && dep.TeamID != caller.TeamID) {
			return errOutcome(http.StatusNotFound, "not_found", "unknown deployment_id")
		}

		q, err := parseStrictQuery(r.URL.RawQuery)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		asOfDay, hasAsOf, err := parseAsOfParam(q, s.store.state.minAsOfDay, s.store.state.highestAcceptedDay)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}

		var depView Deployment
		if hasAsOf {
			var okHist bool
			depView, okHist = s.store.state.deploymentAsOfLocked(depID, asOfDay)
			if !okHist {
				return errOutcome(http.StatusUnprocessableEntity, "validation_failed", "as_of precedes available history")
			}
		} else {
			depView = dep.Clone()
		}

		respBytes, _ := json.Marshal(struct {
			Deployment Deployment `json:"deployment"`
		}{Deployment: depView})
		return txOutcome{
			status:  http.StatusOK,
			body:    respBytes,
			waitGen: s.store.state.generation,
			waitSeq: s.store.state.walSeq,
		}
	}()

	s.finishTx(w, out)
}

// POST /deployments/{deployment_id}/changes (ops) (§8)
func (s *Server) handlePostDeploymentChanges(w http.ResponseWriter, r *http.Request, rawDepSeg string) {
	raw, rawErr := readBodyBytes(w, r, maxNormalBodyBytes)

	out := func() txOutcome {
		s.store.mu.Lock()
		defer s.store.mu.Unlock()

		caller, ok := s.authenticateLocked(r)
		if !ok {
			return errOutcome(http.StatusUnauthorized, "unauthenticated", "missing or unknown bearer token")
		}
		if caller.Kind != CallerOps {
			return errOutcome(http.StatusForbidden, "forbidden", "only ops may change deployments")
		}
		depID, okID := decodePathID(rawDepSeg)
		if !okID {
			return errOutcome(http.StatusNotFound, "not_found", "unknown deployment_id")
		}
		dep, exists := s.store.state.deployments[depID]
		if !exists {
			return errOutcome(http.StatusNotFound, "not_found", "unknown deployment_id")
		}

		idemKey, err := extractIdempotencyKey(r)
		if err != nil || rawErr != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", "invalid Idempotency-Key or body")
		}
		val, err := ParseStrictJSON(raw)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		obj, err := val.RequireObject("day", "criticality", "windows")
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		day, err := GetRequiredInt64(obj, "day", 0, maxSafeDay)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		critVal, hasCrit, err := GetOptionalInt64(obj, "criticality", 1, 5)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		winsArr, hasWins, err := GetOptionalArray(obj, "windows")
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		if !hasCrit && !hasWins {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", "changes requires at least one of criticality or windows")
		}
		var critPtr *int
		if hasCrit {
			c := int(critVal)
			critPtr = &c
		}
		var winsPtr *[]int
		if hasWins {
			wins, err := parseWindowsArray(winsArr)
			if err != nil {
				return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
			}
			winsPtr = &wins
		}

		reqPath := "/deployments/" + depID + "/changes"
		canonBody := val.CanonicalJSON()
		if handled, res := s.checkIdempotencyLocked(caller, idemKey, http.MethodPost, reqPath, canonBody); handled {
			return res
		}
		if day < s.store.state.highestAcceptedDay {
			return s.stageRefusalLocked(caller, idemKey, http.MethodPost, reqPath, canonBody,
				http.StatusConflict, "stale_time", "day is older than highest accepted day")
		}

		depView := dep.Clone()
		if critPtr != nil {
			depView.Criticality = *critPtr
		}
		if winsPtr != nil {
			winsCopy := make([]int, len(*winsPtr))
			copy(winsCopy, *winsPtr)
			depView.Windows = winsCopy
		}

		respBytes, _ := json.Marshal(struct {
			Deployment Deployment `json:"deployment"`
		}{Deployment: depView})

		rec := IdempotencyRecord{
			CallerScope:   caller.ScopeKey(),
			Key:           idemKey,
			Method:        http.MethodPost,
			Path:          reqPath,
			CanonicalBody: canonBody,
			Status:        http.StatusOK,
			ResponseBody:  string(respBytes),
		}
		ticket, err := s.store.stageWalLocked(WalEntry{
			Op:           WalOpChangeDeployment,
			DeploymentID: depID,
			Day:          day,
			Criticality:  critPtr,
			Windows:      winsPtr,
			Idemp:        &rec,
		})
		if err != nil {
			return errOutcome(http.StatusInternalServerError, "internal_error", err.Error())
		}
		return txOutcome{status: http.StatusOK, body: respBytes, ticket: ticket}
	}()

	s.finishTx(w, out)
}

// POST /acceptances (team own deployments, ops) (Stage 4 Accepted risk)
func (s *Server) handlePostAcceptances(w http.ResponseWriter, r *http.Request) {
	raw, rawErr := readBodyBytes(w, r, maxNormalBodyBytes)

	out := func() txOutcome {
		s.store.mu.Lock()
		defer s.store.mu.Unlock()

		caller, ok := s.authenticateLocked(r)
		if !ok {
			return errOutcome(http.StatusUnauthorized, "unauthenticated", "missing or unknown bearer token")
		}
		if caller.Kind != CallerOps && caller.Kind != CallerTeam {
			return errOutcome(http.StatusForbidden, "forbidden", "only ops or team may accept exposure risk")
		}
		idemKey, err := extractIdempotencyKey(r)
		if err != nil || rawErr != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", "invalid Idempotency-Key or body")
		}
		val, err := ParseStrictJSON(raw)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		obj, err := val.RequireObject("deployment_id", "advisory_id", "until", "day")
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		depID, err := GetRequiredString(obj, "deployment_id")
		if err != nil || !IsValidID(depID) {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", "invalid deployment_id")
		}
		advID, err := GetRequiredString(obj, "advisory_id")
		if err != nil || !IsValidID(advID) {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", "invalid advisory_id")
		}
		day, err := GetRequiredInt64(obj, "day", 0, maxSafeDay)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		until, err := GetRequiredInt64(obj, "until", day, maxSafeDay)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", "until must be at least day")
		}

		canonBody := val.CanonicalJSON()
		if handled, res := s.checkIdempotencyLocked(caller, idemKey, http.MethodPost, "/acceptances", canonBody); handled {
			return res
		}
		if day < s.store.state.highestAcceptedDay {
			return s.stageRefusalLocked(caller, idemKey, http.MethodPost, "/acceptances", canonBody,
				http.StatusConflict, "stale_time", "day is older than highest accepted day")
		}

		dep, exists := s.store.state.deployments[depID]
		if !exists || (caller.Kind == CallerTeam && dep.TeamID != caller.TeamID) {
			return s.stageRefusalLocked(caller, idemKey, http.MethodPost, "/acceptances", canonBody,
				http.StatusNotFound, "not_found", "unknown deployment_id")
		}
		depExps := s.store.state.openExposuresByDep[depID]
		if depExps == nil || depExps[advID] == nil {
			return s.stageRefusalLocked(caller, idemKey, http.MethodPost, "/acceptances", canonBody,
				http.StatusConflict, "not_exposed", "deployment has no open exposure to advisory")
		}

		acc := Acceptance{
			DeploymentID: depID,
			AdvisoryID:   advID,
			From:         day,
			Until:        until,
		}
		respBytes, _ := json.Marshal(struct {
			Acceptance Acceptance `json:"acceptance"`
		}{Acceptance: acc})

		rec := IdempotencyRecord{
			CallerScope:   caller.ScopeKey(),
			Key:           idemKey,
			Method:        http.MethodPost,
			Path:          "/acceptances",
			CanonicalBody: canonBody,
			Status:        http.StatusCreated,
			ResponseBody:  string(respBytes),
		}
		ticket, err := s.store.stageWalLocked(WalEntry{
			Op:         WalOpAddAcceptance,
			Acceptance: &acc,
			Idemp:      &rec,
		})
		if err != nil {
			return errOutcome(http.StatusInternalServerError, "internal_error", err.Error())
		}
		return txOutcome{status: http.StatusCreated, body: respBytes, ticket: ticket}
	}()

	s.finishTx(w, out)
}

// GET /exposures (team own, ops) (§9 + Stage 2 ecosystem + Stage 3 via & as_of + Stage 4 known & accepted_until)
func (s *Server) handleGetExposures(w http.ResponseWriter, r *http.Request) {
	out := func() txOutcome {
		s.store.mu.RLock()
		defer s.store.mu.RUnlock()

		caller, ok := s.authenticateLocked(r)
		if !ok {
			return errOutcome(http.StatusUnauthorized, "unauthenticated", "missing or unknown bearer token")
		}
		if caller.Kind != CallerOps && caller.Kind != CallerTeam {
			return errOutcome(http.StatusForbidden, "forbidden", "caller may not read exposures")
		}

		q, err := parseStrictQuery(r.URL.RawQuery)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}

		limit := 100
		if limVals, hasLim := q["limit"]; hasLim {
			if len(limVals) != 1 || !digitsOnlyRe.MatchString(limVals[0]) {
				return errOutcome(http.StatusUnprocessableEntity, "validation_failed", "invalid limit parameter")
			}
			v, err := strconv.Atoi(limVals[0])
			if err != nil || v < 1 || v > 500 {
				return errOutcome(http.StatusUnprocessableEntity, "validation_failed", "limit must be between 1 and 500")
			}
			limit = v
		}

		hasAfter := false
		var afterDep, afterAdv string
		if afterVals, okAfter := q["after"]; okAfter {
			if len(afterVals) != 1 {
				return errOutcome(http.StatusUnprocessableEntity, "validation_failed", "multiple after parameters")
			}
			parts := strings.Split(afterVals[0], "/")
			if len(parts) != 2 || !IsValidID(parts[0]) || !IsValidID(parts[1]) {
				return errOutcome(http.StatusUnprocessableEntity, "validation_failed", "after must be <deployment_id>/<advisory_id>")
			}
			hasAfter = true
			afterDep = parts[0]
			afterAdv = parts[1]
		}

		// Stage 3: as_of checked right after limit and after; Stage 4: known checked right after as_of!
		asOfDay, hasAsOf, err := parseAsOfParam(q, s.store.state.minAsOfDay, s.store.state.highestAcceptedDay)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		knownDay, hasKnown, err := parseKnownParam(q, hasAsOf, asOfDay, s.store.state.importFloorDay, s.store.state.highestAcceptedDay)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}

		hasEcoFilter := false
		var filterEco string
		if ecoVals, okEco := q["ecosystem"]; okEco {
			if len(ecoVals) != 1 || !IsValidEcosystem(ecoVals[0]) {
				return errOutcome(http.StatusUnprocessableEntity, "validation_failed", "invalid ecosystem parameter")
			}
			hasEcoFilter = true
			filterEco = ecoVals[0]
		}

		hasFilterDep := false
		var filterDepID string
		if depVals, okDep := q["deployment_id"]; okDep {
			if len(depVals) != 1 {
				return errOutcome(http.StatusUnprocessableEntity, "validation_failed", "multiple deployment_id parameters")
			}
			filterDepID = depVals[0]
			dep, exists := s.store.state.deployments[filterDepID]
			if !exists || (caller.Kind == CallerTeam && dep.TeamID != caller.TeamID) {
				return errOutcome(http.StatusNotFound, "not_found", "unknown deployment_id")
			}
			hasFilterDep = true
		}

		readDay := s.store.state.highestAcceptedDay
		if hasAsOf {
			readDay = asOfDay
		}
		maxSeq := s.store.state.acceptSeq
		if hasKnown {
			maxSeq = s.store.state.cutoffSeqLocked(knownDay)
		}

		type expMatch struct {
			depID     string
			advID     string
			openedDay int64
			fixBy     int64
			curVer    string
			scan      *DepScanAtDay
		}

		matches := make([]expMatch, 0, limit+16)
		var scanDepIDs []string
		if hasFilterDep {
			scanDepIDs = []string{filterDepID}
		} else {
			scanDepIDs = s.store.state.sortedDeploymentIDsLocked()
		}

		if !hasAsOf {
			for _, depID := range scanDepIDs {
				if hasAfter && depID < afterDep {
					continue
				}
				if !hasFilterDep && caller.Kind == CallerTeam {
					if dep := s.store.state.deployments[depID]; dep == nil || dep.TeamID != caller.TeamID {
						continue
					}
				}
				depExps := s.store.state.openExposuresByDep[depID]
				if len(depExps) == 0 {
					continue
				}
				startIdx := len(matches)
				for _, entry := range depExps {
					exp := &entry.exp
					if hasEcoFilter && exp.Ecosystem != filterEco {
						continue
					}
					if hasAfter && depID == afterDep && exp.AdvisoryID <= afterAdv {
						continue
					}
					matches = append(matches, expMatch{
						depID:     exp.DeploymentID,
						advID:     exp.AdvisoryID,
						openedDay: exp.OpenedDay,
						fixBy:     exp.FixBy,
						curVer:    exp.Version,
					})
				}
				depSlice := matches[startIdx:]
				if len(depSlice) > 1 {
					slices.SortFunc(depSlice, func(a, b expMatch) int {
						return cmp.Compare(a.advID, b.advID)
					})
				}
				if len(matches) > limit {
					break
				}
			}
		} else if maxSeq == s.store.state.acceptSeq {
			for _, depID := range scanDepIDs {
				if hasAfter && depID < afterDep {
					continue
				}
				if !hasFilterDep && caller.Kind == CallerTeam {
					if dep := s.store.state.deployments[depID]; dep == nil || dep.TeamID != caller.TeamID {
						continue
					}
				}
				startIdx := len(matches)
				if depClosed := s.store.state.closedSpansByDep[depID]; len(depClosed) > 0 {
					for advID, spanList := range depClosed {
						if hasAfter && depID == afterDep && advID <= afterAdv {
							continue
						}
						adv := s.store.state.advisories[advID]
						if hasEcoFilter && adv.Ecosystem != filterEco {
							continue
						}
						for i := range spanList {
							cs := &spanList[i]
							if cs.StartDay <= readDay && readDay < cs.EndDay {
								sev := adv.SeverityAtCurrent(readDay)
								matches = append(matches, expMatch{
									depID:     depID,
									advID:     advID,
									openedDay: cs.OpenedDay,
									fixBy:     cs.OpenedDay + FixByOffset(sev),
								})
								break
							}
						}
					}
				}
				for _, entry := range s.store.state.openExposuresByDep[depID] {
					exp := &entry.exp
					if exp.startDay > readDay {
						continue
					}
					if hasEcoFilter && exp.Ecosystem != filterEco {
						continue
					}
					if hasAfter && depID == afterDep && exp.AdvisoryID <= afterAdv {
						continue
					}
					adv := s.store.state.advisories[exp.AdvisoryID]
					sev := adv.SeverityAtCurrent(readDay)
					matches = append(matches, expMatch{
						depID:     exp.DeploymentID,
						advID:     exp.AdvisoryID,
						openedDay: exp.OpenedDay,
						fixBy:     exp.OpenedDay + FixByOffset(sev),
					})
				}
				depSlice := matches[startIdx:]
				if len(depSlice) > 1 {
					slices.SortFunc(depSlice, func(a, b expMatch) int {
						return cmp.Compare(a.advID, b.advID)
					})
				}
				if len(matches) > limit {
					break
				}
			}
		} else {
			for _, depID := range scanDepIDs {
				if hasAfter && depID < afterDep {
					continue
				}
				if !hasFilterDep && caller.Kind == CallerTeam {
					if dep := s.store.state.deployments[depID]; dep == nil || dep.TeamID != caller.TeamID {
						continue
					}
				}
				sc := s.store.state.scanAtLocked(depID, readDay, maxSeq)
				if sc == nil {
					continue
				}
				sc.ensureIndexed(s.store.state.releasesByCanon)
				startIdx := len(matches)
				for ep, rp := range sc.parsedByPkg {
					if hasEcoFilter && ep.Ecosystem != filterEco {
						continue
					}
					if rp.ParsedVersion.Raw == "" {
						continue
					}
					for _, adv := range s.store.state.advisoriesByPkg[ep] {
						if hasAfter && depID == afterDep && adv.AdvisoryID <= afterAdv {
							continue
						}
						rev := adv.RevisionAt(readDay, maxSeq)
						if rev == nil || rev.Withdrawn || !rev.MatchesVersion(rp.ParsedVersion) {
							continue
						}
						_, _, openedDay, _, _, _ := s.store.state.evaluatePairTimelineUpToLocked(depID, adv, readDay, maxSeq, false)
						matches = append(matches, expMatch{
							depID:     depID,
							advID:     adv.AdvisoryID,
							openedDay: openedDay,
							fixBy:     openedDay + FixByOffset(rev.Severity),
							curVer:    rp.Version,
							scan:      sc,
						})
					}
				}
				depSlice := matches[startIdx:]
				if len(depSlice) > 1 {
					slices.SortFunc(depSlice, func(a, b expMatch) int {
						return cmp.Compare(a.advID, b.advID)
					})
				}
				if len(matches) > limit {
					break
				}
			}
		}

		hasMore := false
		if len(matches) > limit {
			matches = matches[:limit]
			hasMore = true
		}

		views := make([]ExposureView, len(matches))
		scanCache := make(map[string]*DepScanAtDay, 16)
		for i, m := range matches {
			adv := s.store.state.advisories[m.advID]
			ep := EcoPkg{Ecosystem: adv.Ecosystem, Package: adv.Package}

			var sc *DepScanAtDay
			if m.scan != nil {
				sc = m.scan
			} else if !hasAsOf {
				sc = s.store.state.depCurrentScan[m.depID]
				if sc != nil {
					sc.ensureIndexed(s.store.state.releasesByCanon)
				}
			} else {
				var cached bool
				sc, cached = scanCache[m.depID]
				if !cached {
					sc = s.store.state.scanAtLocked(m.depID, readDay, maxSeq)
					if sc != nil {
						sc.ensureIndexed(s.store.state.releasesByCanon)
					}
					scanCache[m.depID] = sc
				}
			}

			ver := m.curVer
			via := []string{}
			if sc != nil {
				if ver == "" {
					ver = sc.verByPkg[ep]
				}
				if v, okVia := sc.viaByPkg[ep]; okVia {
					via = v
				}
			}

			accUntil := s.store.state.acceptedUntilLocked(m.depID, m.advID, readDay, maxSeq)
			isExploited := adv.IsExploitedAt(readDay, maxSeq)
			isOverdue := accUntil == nil && readDay > m.fixBy

			views[i] = ExposureView{
				DeploymentID:  m.depID,
				AdvisoryID:    m.advID,
				Ecosystem:     adv.Ecosystem,
				Package:       adv.Package,
				Version:       ver,
				Via:           via,
				OpenedDay:     m.openedDay,
				FixBy:         m.fixBy,
				Exploited:     isExploited,
				Overdue:       isOverdue,
				AcceptedUntil: accUntil,
			}
		}

		respBytes, _ := json.Marshal(struct {
			Exposures []ExposureView `json:"exposures"`
			HasMore   bool           `json:"has_more"`
		}{
			Exposures: views,
			HasMore:   hasMore,
		})
		return txOutcome{
			status:  http.StatusOK,
			body:    respBytes,
			waitGen: s.store.state.generation,
			waitSeq: s.store.state.walSeq,
		}
	}()

	s.finishTx(w, out)
}

// POST /plans (ops) (§10 + Stage 2 shared-slot + Stage 3 dependency-aware plans)
func (s *Server) handlePostPlans(w http.ResponseWriter, r *http.Request) {
	raw, rawErr := readBodyBytes(w, r, maxNormalBodyBytes)

	out := func() txOutcome {
		s.store.mu.Lock()
		defer s.store.mu.Unlock()

		caller, ok := s.authenticateLocked(r)
		if !ok {
			return errOutcome(http.StatusUnauthorized, "unauthenticated", "missing or unknown bearer token")
		}
		if caller.Kind != CallerOps {
			return errOutcome(http.StatusForbidden, "forbidden", "only ops may ask for plans")
		}
		idemKey, err := extractIdempotencyKey(r)
		if err != nil || rawErr != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", "invalid Idempotency-Key or body")
		}
		val, err := ParseStrictJSON(raw)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		obj, err := val.RequireObject("day", "slots")
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		day, err := GetRequiredInt64(obj, "day", 0, maxSafeDay)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		slots, err := GetRequiredInt64(obj, "slots", 0, 1000)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}

		canonBody := val.CanonicalJSON()
		if handled, res := s.checkIdempotencyLocked(caller, idemKey, http.MethodPost, "/plans", canonBody); handled {
			return res
		}
		if day < s.store.state.highestAcceptedDay {
			return s.stageRefusalLocked(caller, idemKey, http.MethodPost, "/plans", canonBody,
				http.StatusConflict, "stale_time", "day is older than highest accepted day")
		}
		if _, exists := s.store.state.plansByDay[day]; exists {
			return s.stageRefusalLocked(caller, idemKey, http.MethodPost, "/plans", canonBody,
				http.StatusConflict, "already_planned", "a plan already exists for this day")
		}

		planInput := s.store.buildPlanInputLocked(day, int(slots))
		upgrades := ComputePlan(planInput)
		if upgrades == nil {
			upgrades = []Upgrade{}
		}
		if err := ValidatePlan(planInput, upgrades); err != nil {
			upgrades = ComputeBaselinePlan(planInput)
		}

		plan := Plan{
			Day:      day,
			Slots:    int(slots),
			Upgrades: upgrades,
		}
		respBytes := marshalPlanResponseJSON(plan)

		rec := IdempotencyRecord{
			CallerScope:   caller.ScopeKey(),
			Key:           idemKey,
			Method:        http.MethodPost,
			Path:          "/plans",
			CanonicalBody: canonBody,
			Status:        http.StatusCreated,
			ResponseBody:  string(respBytes),
		}
		ticket, err := s.store.stageWalLocked(WalEntry{
			Op:    WalOpAddPlan,
			Plan:  &plan,
			Idemp: &rec,
		})
		if err != nil {
			return errOutcome(http.StatusInternalServerError, "internal_error", err.Error())
		}
		return txOutcome{status: http.StatusCreated, body: respBytes, ticket: ticket}
	}()

	s.finishTx(w, out)
}

// GET /summary (ops) (§11 + Stage 3 as_of + Stage 4 known & accepted risk)
func (s *Server) handleGetSummary(w http.ResponseWriter, r *http.Request) {
	out := func() txOutcome {
		s.store.mu.RLock()
		defer s.store.mu.RUnlock()

		caller, ok := s.authenticateLocked(r)
		if !ok {
			return errOutcome(http.StatusUnauthorized, "unauthenticated", "missing or unknown bearer token")
		}
		if caller.Kind != CallerOps {
			return errOutcome(http.StatusForbidden, "forbidden", "only ops may read summary")
		}

		q, err := parseStrictQuery(r.URL.RawQuery)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		asOfDay, hasAsOf, err := parseAsOfParam(q, s.store.state.minAsOfDay, s.store.state.highestAcceptedDay)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}
		knownDay, hasKnown, err := parseKnownParam(q, hasAsOf, asOfDay, s.store.state.importFloorDay, s.store.state.highestAcceptedDay)
		if err != nil {
			return errOutcome(http.StatusUnprocessableEntity, "validation_failed", err.Error())
		}

		var targetDay int64
		maxSeq := s.store.state.acceptSeq
		if hasKnown {
			maxSeq = s.store.state.cutoffSeqLocked(knownDay)
		}

		openCount := 0
		overdueCount := 0
		exploitedOpenCount := 0
		var totalRisk int64

		depIDs := s.store.state.sortedDeploymentIDsLocked()

		if !hasAsOf {
			targetDay = s.store.state.highestAcceptedDay
			for _, depID := range depIDs {
				depExps := s.store.state.openExposuresByDep[depID]
				if len(depExps) == 0 {
					continue
				}
				crit := s.store.state.deployments[depID].Criticality
				for _, entry := range depExps {
					exp := &entry.exp
					openCount++
					adv := s.store.state.advisories[exp.AdvisoryID]
					isAcc := s.store.state.acceptedUntilLocked(depID, exp.AdvisoryID, targetDay, maxSeq) != nil
					isExp := adv.IsExploitedAt(targetDay, maxSeq)
					if !isAcc && targetDay > exp.FixBy {
						overdueCount++
					}
					if isExp {
						exploitedOpenCount++
					}
					totalRisk += ComputeExposureWeightAt(crit, adv.Severity, isExp, isAcc, exp.FixBy, targetDay)
				}
			}
		} else if maxSeq == s.store.state.acceptSeq {
			targetDay = asOfDay
			for _, depID := range depIDs {
				var crit int
				if cfg, okCfg := s.store.state.configAsOfLocked(depID, targetDay); okCfg {
					crit = cfg.Criticality
				}
				if depClosed := s.store.state.closedSpansByDep[depID]; len(depClosed) > 0 {
					for advID, spanList := range depClosed {
						for i := range spanList {
							cs := &spanList[i]
							if cs.StartDay > targetDay || targetDay >= cs.EndDay {
								continue
							}
							openCount++
							adv := s.store.state.advisories[advID]
							sev := adv.SeverityAtCurrent(targetDay)
							fixBy := cs.OpenedDay + FixByOffset(sev)
							isAcc := s.store.state.acceptedUntilLocked(depID, advID, targetDay, maxSeq) != nil
							isExp := adv.IsExploitedAt(targetDay, maxSeq)
							if !isAcc && targetDay > fixBy {
								overdueCount++
							}
							if isExp {
								exploitedOpenCount++
							}
							totalRisk += ComputeExposureWeightAt(crit, sev, isExp, isAcc, fixBy, targetDay)
							break
						}
					}
				}
				for _, entry := range s.store.state.openExposuresByDep[depID] {
					exp := &entry.exp
					if exp.startDay > targetDay {
						continue
					}
					openCount++
					adv := s.store.state.advisories[exp.AdvisoryID]
					sev := adv.SeverityAtCurrent(targetDay)
					fixBy := exp.OpenedDay + FixByOffset(sev)
					isAcc := s.store.state.acceptedUntilLocked(depID, exp.AdvisoryID, targetDay, maxSeq) != nil
					isExp := adv.IsExploitedAt(targetDay, maxSeq)
					if !isAcc && targetDay > fixBy {
						overdueCount++
					}
					if isExp {
						exploitedOpenCount++
					}
					totalRisk += ComputeExposureWeightAt(crit, sev, isExp, isAcc, fixBy, targetDay)
				}
			}
		} else {
			targetDay = asOfDay
			for _, depID := range depIDs {
				sc := s.store.state.scanAtLocked(depID, targetDay, maxSeq)
				if sc == nil {
					continue
				}
				sc.ensureIndexed(s.store.state.releasesByCanon)
				var crit int
				if cfg, okCfg := s.store.state.configAtLocked(depID, targetDay, maxSeq); okCfg {
					crit = cfg.Criticality
				}
				for ep, rp := range sc.parsedByPkg {
					if rp.ParsedVersion.Raw == "" {
						continue
					}
					for _, adv := range s.store.state.advisoriesByPkg[ep] {
						rev := adv.RevisionAt(targetDay, maxSeq)
						if rev == nil || rev.Withdrawn || !rev.MatchesVersion(rp.ParsedVersion) {
							continue
						}
						_, _, openedDay, _, _, _ := s.store.state.evaluatePairTimelineUpToLocked(depID, adv, targetDay, maxSeq, false)
						openCount++
						sev := rev.Severity
						fixBy := openedDay + FixByOffset(sev)
						isAcc := s.store.state.acceptedUntilLocked(depID, adv.AdvisoryID, targetDay, maxSeq) != nil
						isExp := adv.IsExploitedAt(targetDay, maxSeq)
						if !isAcc && targetDay > fixBy {
							overdueCount++
						}
						if isExp {
							exploitedOpenCount++
						}
						totalRisk += ComputeExposureWeightAt(crit, sev, isExp, isAcc, fixBy, targetDay)
					}
				}
			}
		}

		respBytes, _ := json.Marshal(struct {
			Day           int64 `json:"day"`
			OpenExposures int   `json:"open_exposures"`
			Overdue       int   `json:"overdue"`
			ExploitedOpen int   `json:"exploited_open"`
			Risk          int64 `json:"risk"`
		}{
			Day:           targetDay,
			OpenExposures: openCount,
			Overdue:       overdueCount,
			ExploitedOpen: exploitedOpenCount,
			Risk:          totalRisk,
		})
		return txOutcome{
			status:  http.StatusOK,
			body:    respBytes,
			waitGen: s.store.state.generation,
			waitSeq: s.store.state.walSeq,
		}
	}()

	s.finishTx(w, out)
}

// ============================================================================
// Validation Helpers
// ============================================================================

func parseWindowsArray(arr []JValue) ([]int, error) {
	if len(arr) == 0 {
		return nil, fmt.Errorf("windows must be non-empty")
	}
	seen := make(map[int]struct{}, len(arr))
	wins := make([]int, 0, len(arr))
	for _, elem := range arr {
		v, err := parseStrictInt(elem, 0, 6)
		if err != nil {
			return nil, fmt.Errorf("invalid window value: %w", err)
		}
		iv := int(v)
		if _, dup := seen[iv]; dup {
			return nil, fmt.Errorf("duplicate window %d", iv)
		}
		seen[iv] = struct{}{}
		wins = append(wins, iv)
	}
	return wins, nil
}

func parseScanPackagesArray(arr []JValue) ([]PackageVersion, []Version, error) {
	seen := make(map[EcoPkg]struct{}, len(arr))
	pkgs := make([]PackageVersion, 0, len(arr))
	vers := make([]Version, 0, len(arr))
	for _, elem := range arr {
		po, err := elem.RequireObject("ecosystem", "package", "version")
		if err != nil {
			return nil, nil, err
		}
		eco, err := parseOptionalEcosystemField(po)
		if err != nil {
			return nil, nil, err
		}
		pkg, err := GetRequiredString(po, "package")
		if err != nil || !IsValidPackageName(pkg) {
			return nil, nil, fmt.Errorf("invalid package name")
		}
		ep := EcoPkg{Ecosystem: eco, Package: pkg}
		if _, dup := seen[ep]; dup {
			return nil, nil, fmt.Errorf("duplicate package %s/%s in scan", eco, pkg)
		}
		ver, err := GetRequiredString(po, "version")
		if err != nil {
			return nil, nil, fmt.Errorf("invalid version")
		}
		parsedV, err := ParseEcoVersion(eco, ver)
		if err != nil {
			return nil, nil, err
		}
		seen[ep] = struct{}{}
		pkgs = append(pkgs, PackageVersion{Ecosystem: eco, Package: pkg, Version: ver})
		vers = append(vers, parsedV)
	}
	return pkgs, vers, nil
}

func parseRangesArray(eco string, arr []JValue) ([]VersionRange, []ParsedRange, error) {
	if len(arr) < 1 || len(arr) > 10 {
		return nil, nil, fmt.Errorf("ranges must contain 1 to 10 elements")
	}
	rawRanges := make([]VersionRange, 0, len(arr))
	parsedRanges := make([]ParsedRange, 0, len(arr))
	for _, elem := range arr {
		ro, err := elem.RequireObject("introduced", "fixed")
		if err != nil {
			return nil, nil, err
		}
		intr, err := GetRequiredNullableString(ro, "introduced")
		if err != nil {
			return nil, nil, err
		}
		fix, err := GetRequiredNullableString(ro, "fixed")
		if err != nil {
			return nil, nil, err
		}
		vr := VersionRange{Introduced: intr, Fixed: fix}
		pr, err := ParseAndValidateRange(eco, vr)
		if err != nil {
			return nil, nil, err
		}
		rawRanges = append(rawRanges, vr)
		parsedRanges = append(parsedRanges, pr)
	}
	return rawRanges, parsedRanges, nil
}

func parseRequiresArray(eco, selfPkg string, arr []JValue) ([]Requirement, []ParsedRequirement, error) {
	if len(arr) > 10 {
		return nil, nil, fmt.Errorf("requires may contain at most 10 elements")
	}
	seen := make(map[string]struct{}, len(arr))
	reqs := make([]Requirement, 0, len(arr))
	parsedReqs := make([]ParsedRequirement, 0, len(arr))
	for _, elem := range arr {
		ro, err := elem.RequireObject("package", "range")
		if err != nil {
			return nil, nil, err
		}
		reqPkg, err := GetRequiredString(ro, "package")
		if err != nil || !IsValidPackageName(reqPkg) {
			return nil, nil, fmt.Errorf("invalid required package name")
		}
		if reqPkg == selfPkg {
			return nil, nil, fmt.Errorf("release cannot require itself (%q)", selfPkg)
		}
		if _, dup := seen[reqPkg]; dup {
			return nil, nil, fmt.Errorf("duplicate required package %q", reqPkg)
		}
		seen[reqPkg] = struct{}{}

		rngVal, ok := ro["range"]
		if !ok {
			return nil, nil, fmt.Errorf("missing required field \"range\"")
		}
		rngObj, err := rngVal.RequireObject("introduced", "fixed")
		if err != nil {
			return nil, nil, err
		}
		intr, err := GetRequiredNullableString(rngObj, "introduced")
		if err != nil {
			return nil, nil, err
		}
		fix, err := GetRequiredNullableString(rngObj, "fixed")
		if err != nil {
			return nil, nil, err
		}
		vr := VersionRange{Introduced: intr, Fixed: fix}
		pr, err := ParseAndValidateRange(eco, vr)
		if err != nil {
			return nil, nil, err
		}
		reqs = append(reqs, Requirement{Package: reqPkg, Range: vr})
		parsedReqs = append(parsedReqs, ParsedRequirement{Package: reqPkg, ParsedRange: pr})
	}
	return reqs, parsedReqs, nil
}
