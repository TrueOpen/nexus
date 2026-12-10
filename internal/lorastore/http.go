package lorastore

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/TrueOpen/wire/dispatch"
)

// The store's HTTP routes (http.ServeMux patterns), section 5.1 + ADR-0047 MediaCAS (/v1/cas/{kind}/{sha256} & /cas/{kind}/{sha256}).
const (
	RoutePut          = "PUT /v1/loras/{sha256}"
	RouteGet          = "GET /v1/loras/{sha256}"
	RouteMeta         = "GET /v1/loras/{sha256}/meta"
	RouteCASPut       = "PUT /v1/cas/{kind}/{sha256}"
	RouteCASGet       = "GET /v1/cas/{kind}/{sha256}"
	RouteCASMeta      = "GET /v1/cas/{kind}/{sha256}/meta"
	RouteCASAliasPut  = "PUT /cas/{kind}/{sha256}"
	RouteCASAliasGet  = "GET /cas/{kind}/{sha256}"
	RouteCASAliasMeta = "GET /cas/{kind}/{sha256}/meta"

	RouteVoicePut       = "PUT /v1/cas/voice/{sha256}"
	RouteVoiceGet       = "GET /v1/cas/voice/{sha256}"
	RouteVoiceMeta      = "GET /v1/cas/voice/{sha256}/meta"
	RouteVoiceAliasPut  = "PUT /cas/voice/{sha256}"
	RouteVoiceAliasGet  = "GET /cas/voice/{sha256}"
	RouteVoiceAliasMeta = "GET /cas/voice/{sha256}/meta"
)

// CheckedRegistrationsHeader names the registrations the uploader checked the file against.
const CheckedRegistrationsHeader = "X-Lora-Checked-Registrations"

// UploaderHeader names who the upload is for (the API's account); a new file counts against that
// uploader's quota. Absent: the empty uploader, which has a quota of its own.
const UploaderHeader = "X-Lora-Uploader"

// DownloadAuthorizer decides a GET of a stored file or its meta: the caller must prove, with a
// request signed by its Cortex service key (RequestAuthHeader), that it declared support as Worker
// or Auditor for a profile whose registration the file was checked against. It returns the
// requester's operator address.
type DownloadAuthorizer interface {
	AuthorizeDownload(r *http.Request, req DownloadRequest, meta Meta) (requester string, err error)
}

// Limits bounds what the store's routes take on. Zero fields take the defaults.
type Limits struct {
	// MaxConcurrentUploads and MaxConcurrentDownloads bound the transfers in flight on this
	// Builder; MaxDownloadsPerRequester those of one Cortex.
	MaxConcurrentUploads     int
	MaxConcurrentDownloads   int
	MaxDownloadsPerRequester int
	// ReservedDownloads of the MaxConcurrentDownloads slots serve only a participant
	// (Handlers.Participant): the Worker or a drawn panel member of a task naming the file. Other
	// Cortex nodes share the rest, so they cannot hold every slot with slow reads. Negative
	// reserves none; at most MaxConcurrentDownloads.
	ReservedDownloads int
	// UploaderMaxBytes and UploaderMaxFiles bound what the store holds for one uploader; a file
	// counts until it is deleted (after the last task naming it is final).
	UploaderMaxBytes int64
	UploaderMaxFiles int
	// UploadsPerUploaderPerHour bounds the uploads of one uploader, new files or not.
	UploadsPerUploaderPerHour int
	// MinTransferRate is the slowest an upload may go (bytes per second) before it is cut;
	// MinDownloadRate that of a download, which also bounds how long one download holds a slot
	// (a 384 MiB file at 2 MiB/s: 192 s). The Builder's timeout check assumes a Worker downloads
	// an order's LoRA files at MinDownloadRate. IdleTimeout is the longest a transfer may stall
	// between two reads or writes.
	MinTransferRate int64
	MinDownloadRate int64
	IdleTimeout     time.Duration
}

// The default Limits.
const (
	DefaultMaxConcurrentUploads      = 2
	DefaultMaxConcurrentDownloads    = 16
	DefaultMaxDownloadsPerRequester  = 2
	DefaultReservedDownloads         = 8
	DefaultUploaderMaxBytes          = 8 << 30
	DefaultUploaderMaxFiles          = 64
	DefaultUploadsPerUploaderPerHour = 30
	DefaultMinTransferRate           = 256 << 10
	DefaultMinDownloadRate           = 2 << 20
	DefaultIdleTimeout               = 30 * time.Second
)

func (l Limits) withDefaults() Limits {
	set := func(v *int, d int) {
		if *v <= 0 {
			*v = d
		}
	}
	set(&l.MaxConcurrentUploads, DefaultMaxConcurrentUploads)
	set(&l.MaxConcurrentDownloads, DefaultMaxConcurrentDownloads)
	set(&l.MaxDownloadsPerRequester, DefaultMaxDownloadsPerRequester)
	set(&l.UploaderMaxFiles, DefaultUploaderMaxFiles)
	set(&l.UploadsPerUploaderPerHour, DefaultUploadsPerUploaderPerHour)
	if l.UploaderMaxBytes <= 0 {
		l.UploaderMaxBytes = DefaultUploaderMaxBytes
	}
	if l.MinTransferRate <= 0 {
		l.MinTransferRate = DefaultMinTransferRate
	}
	if l.MinDownloadRate <= 0 {
		l.MinDownloadRate = DefaultMinDownloadRate
	}
	switch {
	case l.ReservedDownloads == 0:
		l.ReservedDownloads = min(DefaultReservedDownloads, l.MaxConcurrentDownloads/2)
	case l.ReservedDownloads < 0:
		l.ReservedDownloads = 0
	}
	l.ReservedDownloads = min(l.ReservedDownloads, l.MaxConcurrentDownloads)
	if l.IdleTimeout <= 0 {
		l.IdleTimeout = DefaultIdleTimeout
	}
	return l
}

// Handlers serves the store over HTTP. An upload needs the bearer token (an empty token refuses
// every upload); a download or a meta read needs the bearer token or a request DownloadAuth
// accepts (a nil DownloadAuth refuses every one without the token).
type Handlers struct {
	Store        *Store
	Token        string
	DownloadAuth DownloadAuthorizer
	// Participant reports whether requester works on one of refs, the tasks naming the file (its
	// Worker or a drawn panel member), as this Builder knows it; such a download may take a
	// reserved slot. Nil: every requester may (one shared pool). It may be set after Routes.
	Participant func(requester string, refs []Ref) bool
	// RequireParticipant enforces ADR-0047 Strict Task-Participant Capability Auth at the HTTP layer
	// (returning 403 Forbidden to any authenticated miner who is neither WinnerWorker nor drawn 3-Verifier).
	// Biometric cas/voice routes ALWAYS enforce strict participant auth whenever Participant is set.
	RequireParticipant bool
	Limits             Limits
	Log                *slog.Logger

	once      sync.Once
	limits    Limits
	uploads   chan struct{}
	downloads chan struct{}
	reserved  chan struct{}
	mu        sync.Mutex
	perCaller map[string]int
	uploadLog map[string][]time.Time
	// logSwept is when every uploader's expired uploads were last pruned from uploadLog.
	logSwept time.Time
	// quotaMu makes an uploader's quota check and its reservation one step: pending holds the
	// new files being uploaded, which count against the quota until they are stored.
	quotaMu sync.Mutex
	pending map[string]uploaderUsage
}

func (h *Handlers) init() {
	h.once.Do(func() {
		h.limits = h.Limits.withDefaults()
		h.uploads = make(chan struct{}, h.limits.MaxConcurrentUploads)
		h.downloads = make(chan struct{}, h.limits.MaxConcurrentDownloads-h.limits.ReservedDownloads)
		h.reserved = make(chan struct{}, h.limits.ReservedDownloads)
		h.perCaller = map[string]int{}
		h.uploadLog = map[string][]time.Time{}
		h.pending = map[string]uploaderUsage{}
	})
}

// Routes is every route of the store, pattern to handler (covering /v1/loras/{sha256} and
// unified MediaCAS /v1/cas/{kind}/{sha256} + /cas/{kind}/{sha256} for voice, lora, and audio-in).
func (h *Handlers) Routes() map[string]http.Handler {
	h.init()
	return map[string]http.Handler{
		RoutePut:          http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.putKind(w, r, AssetKindLoRA, true) }),
		RouteGet:          http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.getKind(w, r, AssetKindLoRA, RPCMethodGetLoraFile) }),
		RouteMeta:         http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.metaKind(w, r, AssetKindLoRA, RPCMethodGetLoraMeta) }),
		RouteCASPut:       http.HandlerFunc(h.handleCASPut),
		RouteCASGet:       http.HandlerFunc(h.handleCASGet),
		RouteCASMeta:      http.HandlerFunc(h.handleCASMeta),
		RouteCASAliasPut:  http.HandlerFunc(h.handleCASPut),
		RouteCASAliasGet:  http.HandlerFunc(h.handleCASGet),
		RouteCASAliasMeta: http.HandlerFunc(h.handleCASMeta),
	}
}

func (h *Handlers) resolvePathKind(w http.ResponseWriter, r *http.Request) (string, bool) {
	kind := strings.ToLower(strings.TrimSpace(r.PathValue("kind")))
	if !IsSupportedCASKind(kind) {
		httpError(w, http.StatusNotFound, "unsupported CAS kind")
		return "", false
	}
	return kind, true
}

func (h *Handlers) handleCASPut(w http.ResponseWriter, r *http.Request) {
	kind, ok := h.resolvePathKind(w, r)
	if !ok {
		return
	}
	h.putKind(w, r, kind, false)
}

func (h *Handlers) handleCASGet(w http.ResponseWriter, r *http.Request) {
	kind, ok := h.resolvePathKind(w, r)
	if !ok {
		return
	}
	fileRPC, _ := RPCMethodsForKind(kind)
	h.getKind(w, r, kind, fileRPC)
}

func (h *Handlers) handleCASMeta(w http.ResponseWriter, r *http.Request) {
	kind, ok := h.resolvePathKind(w, r)
	if !ok {
		return
	}
	_, metaRPC := RPCMethodsForKind(kind)
	h.metaKind(w, r, kind, metaRPC)
}

// takeUploadSlot reserves an upload of uploader within the hourly rate; false when over it.
func (h *Handlers) takeUploadSlot(uploader string, now time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	recent := h.uploadLog[uploader][:0]
	for _, t := range h.uploadLog[uploader] {
		if now.Sub(t) < time.Hour {
			recent = append(recent, t)
		}
	}
	if len(recent) >= h.limits.UploadsPerUploaderPerHour {
		h.uploadLog[uploader] = recent
		return false
	}
	h.uploadLog[uploader] = append(recent, now)
	if now.Sub(h.logSwept) >= time.Minute {
		// Every uploader's uploads older than an hour go, and with them the uploaders without a
		// recent one: the log holds the last hour's uploads only.
		h.logSwept = now
		for k, v := range h.uploadLog {
			kept := v[:0]
			for _, t := range v {
				if now.Sub(t) < time.Hour {
					kept = append(kept, t)
				}
			}
			if len(kept) == 0 {
				delete(h.uploadLog, k)
			} else {
				h.uploadLog[k] = kept
			}
		}
	}
	return true
}

// reserveQuota checks that a new file of size bytes fits uploader's quota, counting the files of
// the uploader being uploaded now, and reserves it; the returned release ends the reservation.
// It reports the usage it checked when the file does not fit.
func (h *Handlers) reserveQuota(uploader string, size int64) (release func(), used int64, files int, err error) {
	h.quotaMu.Lock()
	defer h.quotaMu.Unlock()
	used, files, err = h.Store.UploaderUsage(uploader)
	if err != nil {
		return nil, 0, 0, err
	}
	p := h.pending[uploader]
	used, files = used+p.bytes, files+p.files
	if files+1 > h.limits.UploaderMaxFiles || used+size > h.limits.UploaderMaxBytes {
		return nil, used, files, nil
	}
	p.bytes, p.files = p.bytes+size, p.files+1
	h.pending[uploader] = p
	return func() {
		h.quotaMu.Lock()
		defer h.quotaMu.Unlock()
		p := h.pending[uploader]
		p.bytes, p.files = p.bytes-size, p.files-1
		if p.files <= 0 {
			delete(h.pending, uploader)
		} else {
			h.pending[uploader] = p
		}
	}, used, files, nil
}

func (h *Handlers) takeCaller(requester string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.perCaller[requester] >= h.limits.MaxDownloadsPerRequester {
		return false
	}
	h.perCaller[requester]++
	return true
}

func (h *Handlers) releaseCaller(requester string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.perCaller[requester]--; h.perCaller[requester] <= 0 {
		delete(h.perCaller, requester)
	}
}

// transferDeadline is the whole-transfer bound for n bytes at rate bytes per second, plus the idle
// time.
func (h *Handlers) transferDeadline(n, rate int64) time.Time {
	return time.Now().Add(time.Duration(n/rate)*time.Second + h.limits.IdleTimeout)
}

// takeDownloadSlot takes a download slot: a participant one of the reserved slots first, then a
// shared one; anyone else a shared one only. It returns the slot's release, or nil when none is
// free.
func (h *Handlers) takeDownloadSlot(participant bool) func() {
	if participant {
		select {
		case h.reserved <- struct{}{}:
			return func() { <-h.reserved }
		default:
		}
	}
	select {
	case h.downloads <- struct{}{}:
		return func() { <-h.downloads }
	default:
		return nil
	}
}

func (h *Handlers) putKind(w http.ResponseWriter, r *http.Request, kind string, requireChecked bool) {
	h.init()
	if !h.authorized(r) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		httpError(w, http.StatusUnauthorized, "upload token required")
		return
	}
	sha := r.PathValue("sha256")
	if !ValidName(sha) {
		httpError(w, http.StatusBadRequest, "the path must be the file's SHA-256, 64 lowercase hex digits")
		return
	}
	if r.ContentLength > MaxFileBytes {
		httpError(w, http.StatusRequestEntityTooLarge, "LoRA file above 402653184 bytes")
		return
	}
	if r.ContentLength < 0 {
		httpError(w, http.StatusLengthRequired, "an upload states its Content-Length")
		return
	}
	uploader := strings.TrimSpace(r.Header.Get(UploaderHeader))
	if len(uploader) > 128 || strings.ContainsFunc(uploader, func(c rune) bool { return c < 0x21 || c > 0x7e }) {
		httpError(w, http.StatusBadRequest, UploaderHeader+" must be at most 128 printable ASCII characters")
		return
	}
	if !h.takeUploadSlot(uploader, time.Now()) {
		w.Header().Set("Retry-After", "600")
		httpError(w, http.StatusTooManyRequests, "too many uploads for this uploader in the last hour")
		return
	}
	select {
	case h.uploads <- struct{}{}:
		defer func() { <-h.uploads }()
	default:
		w.Header().Set("Retry-After", "30")
		httpError(w, http.StatusServiceUnavailable, "the store takes no more uploads right now")
		return
	}
	if _, err := h.Store.Meta(sha); errors.Is(err, ErrNotFound) {
		release, used, files, err := h.reserveQuota(uploader, r.ContentLength)
		if err != nil {
			httpError(w, http.StatusInternalServerError, "store failed")
			return
		}
		if release == nil {
			httpError(w, http.StatusInsufficientStorage, fmt.Sprintf("the uploader's quota (%d files, %d bytes) is used: %d files, %d bytes",
				h.limits.UploaderMaxFiles, h.limits.UploaderMaxBytes, files, used))
			return
		}
		// Released once the file is stored (and counted by the store) or refused.
		defer release()
	}
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(h.transferDeadline(r.ContentLength, h.limits.MinTransferRate))
	var checked []string
	for _, v := range r.Header.Values(CheckedRegistrationsHeader) {
		for _, part := range strings.Split(v, ",") {
			if part = strings.TrimSpace(part); part != "" {
				checked = append(checked, part)
			}
		}
	}
	if requireChecked && len(checked) == 0 {
		httpError(w, http.StatusBadRequest, CheckedRegistrationsHeader+" must name at least one registration hash")
		return
	}
	for _, c := range checked {
		if _, err := NormalizeRegistration(c); err != nil {
			httpError(w, http.StatusBadRequest, CheckedRegistrationsHeader+": "+err.Error())
			return
		}
	}
	meta, err := h.Store.PutKindAs(sha, kind, r.Body, checked, uploader)
	switch {
	case errors.Is(err, ErrTooLarge):
		httpError(w, http.StatusRequestEntityTooLarge, "LoRA file above 402653184 bytes")
		return
	case errors.Is(err, ErrBadHash):
		httpError(w, http.StatusBadRequest, "the body's SHA-256 is not the path")
		return
	case errors.Is(err, ErrKindConflict):
		httpError(w, http.StatusConflict, err.Error())
		return
	case errors.Is(err, ErrBadRegistration):
		httpError(w, http.StatusBadRequest, err.Error())
		return
	case err != nil:
		h.logger().Error("lora store upload", "sha256", sha, "err", err)
		httpError(w, http.StatusInternalServerError, "store failed")
		return
	}
	// If the gateway included a task binding header on upload, bind the task ref immediately.
	taskHdr := normalizeTaskIDFilter(r.Header.Get(dispatch.HeaderCASTaskID))
	if taskHdr == "" {
		taskHdr = normalizeTaskIDFilter(r.Header.Get(TaskIDHeader))
	}
	if taskHdr != "" {
		sessHdr := strings.TrimSpace(r.Header.Get(SessionIDHeader))
		if sessHdr == "" {
			sessHdr = "*"
		}
		_ = h.Store.AddRef(sha, sessHdr, taskHdr)
	}
	h.logger().Info("lora stored", "sha256", sha, "kind", EffectiveKind(meta), "size", meta.Size, "tvp1", meta.TVP1, "checked", meta.Checked)
	writeJSON(w, meta)
}

func (h *Handlers) authAlreadyVerifiedParticipant() bool {
	if sv, ok := h.DownloadAuth.(interface{ StrictParticipantVerified() bool }); ok && sv.StrictParticipantVerified() {
		return true
	}
	return false
}

func (h *Handlers) getKind(w http.ResponseWriter, r *http.Request, kind, rpcMethod string) {
	h.init()
	sha := r.PathValue("sha256")
	meta, err := h.Store.Meta(sha)
	if errors.Is(err, ErrNotFound) || EffectiveKind(meta) != kind {
		httpError(w, http.StatusNotFound, "no such file")
		return
	}
	if err != nil {
		h.logger().Error("lora store meta", "sha256", sha, "err", err)
		httpError(w, http.StatusInternalServerError, "read failed")
		return
	}
	requester, casVerified, ok := h.authorizeRead(w, r, sha, kind, rpcMethod, meta)
	if !ok {
		return
	}
	// The bearer token is this Builder's own operator (the API); a Cortex is a participant when it
	// works on a task the file is named by.
	strictVerified := casVerified || h.authAlreadyVerifiedParticipant()
	participant := requester == "" || strictVerified
	if !participant {
		if h.Participant != nil {
			if refs, err := h.Store.Refs(sha); err == nil {
				participant = h.Participant(requester, filterRefsByHeaders(r, refs))
			}
		} else if !h.RequireParticipant && kind == AssetKindLoRA {
			participant = true
		}
	}
	if requester != "" && !strictVerified && (h.RequireParticipant || kind != AssetKindLoRA) && h.Participant != nil && !participant {
		httpError(w, http.StatusForbidden, ErrNotTaskParticipant.Error())
		return
	}
	if requester != "" {
		if !h.takeCaller(requester) {
			w.Header().Set("Retry-After", "10")
			httpError(w, http.StatusTooManyRequests, "too many downloads in flight for this Cortex")
			return
		}
		defer h.releaseCaller(requester)
	}
	release := h.takeDownloadSlot(participant)
	if release == nil {
		w.Header().Set("Retry-After", "10")
		httpError(w, http.StatusServiceUnavailable, "the store serves no more downloads right now")
		return
	}
	defer release()
	f, meta, err := h.Store.OpenFile(sha)
	if errors.Is(err, ErrNotFound) {
		httpError(w, http.StatusNotFound, "no such LoRA")
		return
	}
	if err != nil {
		h.logger().Error("lora store read", "sha256", sha, "err", err)
		httpError(w, http.StatusInternalServerError, "read failed")
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("ETag", `"`+meta.SHA256+`"`)
	w.Header().Set("Cache-Control", "private, no-store")
	st, err := f.Stat()
	if err != nil {
		httpError(w, http.StatusInternalServerError, "read failed")
		return
	}
	// The whole body must go at MinDownloadRate or better, and no write may stall past
	// IdleTimeout: a slow reader cannot hold a download slot for long.
	rc := http.NewResponseController(w)
	deadline := h.transferDeadline(st.Size(), h.limits.MinDownloadRate)
	_ = rc.SetWriteDeadline(deadline)
	http.ServeContent(&idleWriter{ResponseWriter: w, rc: rc, idle: h.limits.IdleTimeout, until: deadline}, r, "", st.ModTime(), f)
}

// idleWriter moves the write deadline forward on every write, never past until.
type idleWriter struct {
	http.ResponseWriter
	rc    *http.ResponseController
	idle  time.Duration
	until time.Time
}

func (w *idleWriter) Write(p []byte) (int, error) {
	next := time.Now().Add(w.idle)
	if next.After(w.until) {
		next = w.until
	}
	_ = w.rc.SetWriteDeadline(next)
	return w.ResponseWriter.Write(p)
}

// authorizeRead admits the bearer token or a signed request (either standard TRUEOPEN_CAS_AUTH_V1
// or legacy X-Trueopen-Request-Auth), and writes the refusal otherwise. requester is "" for the token.
func (h *Handlers) authorizeRead(w http.ResponseWriter, r *http.Request, sha, kind, rpcMethod string, meta Meta) (string, bool, bool) {
	if h.authorized(r) {
		return "", false, true
	}
	if h.DownloadAuth == nil {
		httpError(w, http.StatusUnauthorized, "private MediaCAS files are served only to authorized task participants")
		return "", false, false
	}
	req, err := ParseCASOrLegacyDownloadRequest(sha, kind, rpcMethod, r.Header.Get)
	if err != nil {
		httpError(w, http.StatusUnauthorized, err.Error())
		return "", false, false
	}
	requester, err := h.DownloadAuth.AuthorizeDownload(r, req, meta)
	if err != nil {
		var unavailable interface{ Temporary() bool }
		if errors.As(err, &unavailable) && unavailable.Temporary() {
			w.Header().Set("Retry-After", "5")
			httpError(w, http.StatusServiceUnavailable, err.Error())
			return "", false, false
		}
		httpError(w, http.StatusForbidden, err.Error())
		return "", false, false
	}
	return requester, req.CASAuth != nil, true
}

func (h *Handlers) metaKind(w http.ResponseWriter, r *http.Request, kind, rpcMethod string) {
	h.init()
	sha := r.PathValue("sha256")
	meta, err := h.Store.Meta(sha)
	if errors.Is(err, ErrNotFound) || EffectiveKind(meta) != kind {
		httpError(w, http.StatusNotFound, "no such file")
		return
	}
	if err != nil {
		h.logger().Error("lora store meta", "sha256", sha, "err", err)
		httpError(w, http.StatusInternalServerError, "read failed")
		return
	}
	requester, casVerified, ok := h.authorizeRead(w, r, sha, kind, rpcMethod, meta)
	if !ok {
		return
	}
	strictVerified := casVerified || h.authAlreadyVerifiedParticipant()
	if requester != "" && !strictVerified && (h.RequireParticipant || kind != AssetKindLoRA) && h.Participant != nil {
		var participant bool
		if refs, rErr := h.Store.Refs(sha); rErr == nil {
			participant = h.Participant(requester, filterRefsByHeaders(r, refs))
		}
		if !participant {
			httpError(w, http.StatusForbidden, ErrNotTaskParticipant.Error())
			return
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	// Who uploaded the file, when, and which tasks named it are this Builder's own records.
	meta.Uploader, meta.UploadedUnix, meta.Refs = "", 0, nil
	writeJSON(w, meta)
}

func (h *Handlers) authorized(r *http.Request) bool {
	if h.Token == "" {
		return false
	}
	got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return ok && subtle.ConstantTimeCompare([]byte(strings.TrimSpace(got)), []byte(h.Token)) == 1
}

func (h *Handlers) logger() *slog.Logger {
	if h.Log != nil {
		return h.Log
	}
	return slog.Default()
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func httpError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
