package lorastore

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
)

// The store's HTTP routes (http.ServeMux patterns), section 5.1.
const (
	RoutePut  = "PUT /v1/loras/{sha256}"
	RouteGet  = "GET /v1/loras/{sha256}"
	RouteMeta = "GET /v1/loras/{sha256}/meta"
)

// CheckedRegistrationsHeader names the registrations the uploader checked the file against.
const CheckedRegistrationsHeader = "X-Lora-Checked-Registrations"

// Handlers serves the store over HTTP. Reads are public; an upload needs the bearer token (an
// empty token refuses every upload).
type Handlers struct {
	Store *Store
	Token string
	Log   *slog.Logger
}

// Routes is every route of the store, pattern to handler.
func (h *Handlers) Routes() map[string]http.Handler {
	return map[string]http.Handler{
		RoutePut:  http.HandlerFunc(h.put),
		RouteGet:  http.HandlerFunc(h.get),
		RouteMeta: http.HandlerFunc(h.meta),
	}
}

func (h *Handlers) put(w http.ResponseWriter, r *http.Request) {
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
	var checked []string
	for _, v := range r.Header.Values(CheckedRegistrationsHeader) {
		for _, part := range strings.Split(v, ",") {
			if part = strings.TrimSpace(part); part != "" {
				checked = append(checked, part)
			}
		}
	}
	if len(checked) == 0 {
		httpError(w, http.StatusBadRequest, CheckedRegistrationsHeader+" must name at least one registration hash")
		return
	}
	for _, c := range checked {
		if _, err := NormalizeRegistration(c); err != nil {
			httpError(w, http.StatusBadRequest, CheckedRegistrationsHeader+": "+err.Error())
			return
		}
	}
	meta, err := h.Store.Put(sha, r.Body, checked)
	switch {
	case errors.Is(err, ErrTooLarge):
		httpError(w, http.StatusRequestEntityTooLarge, "LoRA file above 402653184 bytes")
		return
	case errors.Is(err, ErrBadHash):
		httpError(w, http.StatusBadRequest, "the body's SHA-256 is not the path")
		return
	case errors.Is(err, ErrBadRegistration):
		httpError(w, http.StatusBadRequest, err.Error())
		return
	case err != nil:
		h.logger().Error("lora store upload", "sha256", sha, "err", err)
		httpError(w, http.StatusInternalServerError, "store failed")
		return
	}
	h.logger().Info("lora stored", "sha256", sha, "size", meta.Size, "checked", meta.Checked)
	writeJSON(w, meta)
}

func (h *Handlers) get(w http.ResponseWriter, r *http.Request) {
	f, meta, err := h.Store.OpenFile(r.PathValue("sha256"))
	if errors.Is(err, ErrNotFound) {
		httpError(w, http.StatusNotFound, "no such LoRA")
		return
	}
	if err != nil {
		h.logger().Error("lora store read", "sha256", r.PathValue("sha256"), "err", err)
		httpError(w, http.StatusInternalServerError, "read failed")
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("ETag", `"`+meta.SHA256+`"`)
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	st, err := f.Stat()
	if err != nil {
		httpError(w, http.StatusInternalServerError, "read failed")
		return
	}
	http.ServeContent(w, r, "", st.ModTime(), f)
}

func (h *Handlers) meta(w http.ResponseWriter, r *http.Request) {
	meta, err := h.Store.Meta(r.PathValue("sha256"))
	if errors.Is(err, ErrNotFound) {
		httpError(w, http.StatusNotFound, "no such LoRA")
		return
	}
	if err != nil {
		h.logger().Error("lora store meta", "sha256", r.PathValue("sha256"), "err", err)
		httpError(w, http.StatusInternalServerError, "read failed")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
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
