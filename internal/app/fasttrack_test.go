package app

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/fasttrack"
	"github.com/TrueOpen/nexus/internal/ingress"
	"github.com/TrueOpen/nexus/internal/ingresstls"
)

func TestFastTrackDisabledLeavesIngressRoutesUnmounted(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	opts, h, err := newFastTrack(log, config.Load().FastTrack, "trueopen1builder0")
	if err != nil {
		t.Fatalf("newFastTrack disabled: %v", err)
	}
	if len(opts) != 0 || h != nil {
		t.Fatalf("expected nil handler and empty opts when disabled, got opts=%d h=%v", len(opts), h)
	}

	srv, err := ingress.New(log, config.IngressConfig{ListenAddr: "127.0.0.1:0"}, ingress.AuthParams{}, nil, opts...)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop(context.Background()) }()

	for _, path := range []string{"/v1/models", "/v1/fast-track/stats"} {
		resp, getErr := http.Get("http://" + srv.Addr() + path)
		if getErr != nil {
			t.Fatal(getErr)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("disabled fast_track %s status = %d, want 404", path, resp.StatusCode)
		}
	}
}

func TestFastTrackMountedOnTLSAndPlainIngressWithGracefulDrain(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	allowSecond := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/models":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"Qwen/Qwen3.8-27B-FP8"}]}`))
		case "/v1/chat/completions":
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			flusher := w.(http.Flusher)
			_, _ = io.WriteString(w, `data: {"id":"1","choices":[{"delta":{"content":"First"}}]}`+"\n\n")
			flusher.Flush()
			select {
			case <-allowSecond:
			case <-r.Context().Done():
				return
			}
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
			flusher.Flush()
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	ftCfg := config.FastTrackConfig{
		Enabled:                true,
		UpstreamURL:            upstream.URL + "/v1",
		ClientAPIKey:           "ingress-fasttrack-bearer",
		DefaultDisableThinking: true,
		StripLogprobs:          true,
		MaxConcurrent:          32,
		RequestTimeoutMs:       30_000,
	}
	opts, ftHandler, err := newFastTrack(log, ftCfg, "trueopen1devnetbuilder1")
	if err != nil {
		t.Fatalf("newFastTrack: %v", err)
	}
	defer ftHandler.Close()

	// Mount on a TLS-enabled Nexus ingress server with strict Connect API keys + SDK envelope required,
	// matching Devnet Builder configuration (https://217.15.167.12:8080..8082).
	material, err := ingresstls.LoadOrCreate(config.IngressTLSConfig{Enabled: true}, t.TempDir(), []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	opts = append(opts, ingress.WithTLS(material.Certificate))

	srv, err := ingress.New(
		log,
		config.IngressConfig{
			ListenAddr:         "127.0.0.1:0",
			APIKeys:            []string{"connect-only-key"},
			RequireSDKEnvelope: true,
		},
		ingress.AuthParams{RequireEnvelope: true},
		nil,
		opts...,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	httpsClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			ForceAttemptHTTP2:  true,
			DisableCompression: true,
			TLSClientConfig:    &tls.Config{InsecureSkipVerify: true},
		},
	}
	baseURL := "https://" + srv.Addr()

	// /healthz still works alongside fast-track routes WITHOUT fast-track Bearer auth!
	healthResp, err := httpsClient.Get(baseURL + "/healthz")
	if err != nil {
		t.Fatal(healthResp, err)
	}
	_ = healthResp.Body.Close()
	if healthResp.StatusCode != http.StatusOK {
		t.Fatalf("/healthz status = %d", healthResp.StatusCode)
	}

	// Unauthenticated GET /v1/models returns 401 when client_api_key is configured.
	unauthModelsResp, err := httpsClient.Get(baseURL + "/v1/models")
	if err != nil {
		t.Fatal(err)
	}
	_ = unauthModelsResp.Body.Close()
	if unauthModelsResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /v1/models = %d, want 401", unauthModelsResp.StatusCode)
	}

	// Authenticated GET /v1/models works over HTTP/2 TLS without Connect API key or SDK envelope.
	modelsReq, _ := http.NewRequest(http.MethodGet, baseURL+"/v1/models", nil)
	modelsReq.Header.Set("Authorization", "Bearer ingress-fasttrack-bearer")
	modelsResp, err := httpsClient.Do(modelsReq)
	if err != nil {
		t.Fatal(err)
	}
	modelsBody, _ := io.ReadAll(modelsResp.Body)
	_ = modelsResp.Body.Close()
	if modelsResp.StatusCode != http.StatusOK ||
		modelsResp.Header.Get(fasttrack.HeaderExecutionMode) != "fast-track" ||
		modelsResp.Header.Get(fasttrack.HeaderChainVerified) != "false" {
		t.Fatalf("GET /v1/models = %d %s (headers=%v)", modelsResp.StatusCode, string(modelsBody), modelsResp.Header)
	}

	// Start streaming POST /v1/chat/completions over HTTP/2 TLS and verify first chunk flushes immediately.
	streamReq, _ := http.NewRequest(
		http.MethodPost,
		baseURL+"/v1/chat/completions",
		strings.NewReader(`{"model":"Qwen/Qwen3.8-27B-FP8","stream":true,"messages":[{"role":"user","content":"hi"}]}`),
	)
	streamReq.Header.Set("Authorization", "Bearer ingress-fasttrack-bearer")
	streamReq.Header.Set("Content-Type", "application/json")
	streamResp, err := httpsClient.Do(streamReq)
	if err != nil {
		t.Fatal(err)
	}
	defer streamResp.Body.Close()
	if streamResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /v1/chat/completions status = %d", streamResp.StatusCode)
	}
	if streamResp.Header.Get(fasttrack.HeaderBuilder) != "trueopen1devnetbuilder1" {
		t.Fatalf("builder header = %q", streamResp.Header.Get(fasttrack.HeaderBuilder))
	}

	reader := bufio.NewReader(streamResp.Body)
	line, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(line, `"First"`) {
		t.Fatalf("expected immediate first SSE line over TLS ingress, got %q (err=%v)", line, err)
	}

	// Unauthenticated GET /v1/fast-track/stats MUST return 401 Unauthorized (N-S6)!
	unauthStatsResp, err := httpsClient.Get(baseURL + "/v1/fast-track/stats")
	if err != nil {
		t.Fatal(err)
	}
	_ = unauthStatsResp.Body.Close()
	if unauthStatsResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /v1/fast-track/stats = %d, want 401 (N-S6)", unauthStatsResp.StatusCode)
	}

	// Authenticated GET /v1/fast-track/stats succeeds mid-stream.
	statsReq, _ := http.NewRequest(http.MethodGet, baseURL+"/v1/fast-track/stats", nil)
	statsReq.Header.Set("Authorization", "Bearer ingress-fasttrack-bearer")
	statsResp, err := httpsClient.Do(statsReq)
	if err != nil {
		t.Fatal(err)
	}
	if statsResp.StatusCode != http.StatusOK {
		t.Fatalf("authenticated GET /v1/fast-track/stats = %d, want 200", statsResp.StatusCode)
	}
	var st fasttrack.Stats
	_ = json.NewDecoder(statsResp.Body).Decode(&st)
	_ = statsResp.Body.Close()
	if !st.Enabled || st.RequestsInflight != 1 || st.BuilderAddress != "trueopen1devnetbuilder1" {
		t.Fatalf("unexpected mid-stream stats over ingress: %+v", st)
	}

	// Verify BeginStop wakes the active stream so srv.Stop completes promptly without hanging!
	stopStart := time.Now()
	ftHandler.BeginStop()
	stopCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := srv.Stop(stopCtx); err != nil {
		t.Fatalf("ingress Stop with active fast-track SSE stream failed: %v", err)
	}
	if elapsed := time.Since(stopStart); elapsed > 1500*time.Millisecond {
		t.Fatalf("ingress Stop took %s; BeginStop should wake active SSE streams promptly", elapsed)
	}
	close(allowSecond)
}
