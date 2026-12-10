package fasttrack

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"
)

const (
	// DefaultSSERingBufferBytes is the 256 KiB bounded downstream SSE circular buffer size.
	DefaultSSERingBufferBytes = 256 << 10
	// DefaultSlowClientZeroWindowTimeout is the 15s zero-consumption / full-buffer stall breaker.
	DefaultSlowClientZeroWindowTimeout = 15 * time.Second
	// sseDrainChunkBytes sizes the per-iteration scratch slice copied out of the ring before socket I/O.
	sseDrainChunkBytes = 32 << 10
)

// PartialSettlementReason classifies why a stream terminated prior to full delivery.
type PartialSettlementReason string

const (
	PartialSettlementCompleted        PartialSettlementReason = "COMPLETED"
	PartialSettlementSlowClient15s    PartialSettlementReason = "SLOW_CLIENT_ZERO_WINDOW_15S"
	PartialSettlementClientDisconnect PartialSettlementReason = "CLIENT_DISCONNECT"
	PartialSettlementUpstreamAborted  PartialSettlementReason = "UPSTREAM_ABORTED"
)

// ErrSlowClientZeroWindowTimeout is returned when the 256 KiB downstream SSE ring buffer stays
// full with zero client consumption (or stalled TCP write) for >= SlowClientTimeout (15s).
var ErrSlowClientZeroWindowTimeout = errors.New("fasttrack: slow client zero-window timeout (15s full 256KB ring buffer)")

// PartialSettlementReceipt records exact downstream-consumed token/byte accounting when a stream
// finishes or is severed early by the 15s slow-client circuit breaker or TCP RST.
type PartialSettlementReceipt struct {
	RequestID            string                  `json:"request_id"`
	Model                string                  `json:"model"`
	WorkerID             string                  `json:"worker_id"`
	Reason               PartialSettlementReason `json:"reason"`
	PromptTokens         uint64                  `json:"prompt_tokens"`
	ConsumedOutputTokens uint64                  `json:"consumed_output_tokens"`
	ConsumedSSEChunks    uint64                  `json:"consumed_sse_chunks"`
	ConsumedBytes        uint64                  `json:"consumed_bytes"`
	DroppedBufferedBytes uint64                  `json:"dropped_buffered_bytes"`
	PricePerTokenMicro   uint64                  `json:"price_per_token_micro"`
	PromptFeeMicro       uint64                  `json:"prompt_fee_micro"`
	SettledFeeMicro      uint64                  `json:"settled_fee_micro"`
	Aborted              bool                    `json:"aborted"`
}

// BoundedSSERingConfig configures a BoundedSSERingWriter.
type BoundedSSERingConfig struct {
	RequestID          string
	Model              string
	WorkerID           string
	CapacityBytes      int
	SlowClientTimeout  time.Duration
	PromptTokens       uint64
	PromptFeeMicro     uint64
	PricePerTokenMicro uint64
	CancelUpstream     func()
	OnPartialSettle    func(PartialSettlementReceipt)
}

// BoundedSSERingWriter decouples upstream GPU token streaming from slow mobile/WAN clients via a
// fixed 256 KiB circular ring buffer.
//
//   - While buffered bytes < 256 KiB, upstream Write() returns immediately in memory without
//     waiting for downstream TCP acknowledgements.
//   - If the 256 KiB ring fills up and downstream makes zero consumption progress continuously for
//     SlowClientTimeout (default 15s) — or a downstream socket write stalls for 15s — the writer
//     immediately trips the slow-client circuit breaker, forces the downstream write deadline to
//     expire, invokes CancelUpstream() (<50ms RST_STREAM), and emits a PartialSettlementReceipt
//     strictly for tokens actually consumed by downstream.
type BoundedSSERingWriter struct {
	w          http.ResponseWriter
	rc         *http.ResponseController
	flusher    http.Flusher
	cfg        BoundedSSERingConfig
	cap        int
	timeout    time.Duration
	cancelOnce sync.Once

	mu           sync.Mutex
	notEmpty     *sync.Cond
	notFull      *sync.Cond
	ring         []byte
	head         int
	tail         int
	buffered     int
	producerDone bool
	aborted      bool
	abortErr     error
	abortReason  PartialSettlementReason

	consumedBytes   uint64
	consumedScanner sseLineScanner
	consumedTokens  uint64
	drainCarry      []byte

	drainDone   chan struct{}
	receiptOnce sync.Once
	finalRec    PartialSettlementReceipt
}

// NewBoundedSSERingWriter starts a 256 KiB circular ring writer and background downstream flusher.
func NewBoundedSSERingWriter(w http.ResponseWriter, cfg BoundedSSERingConfig) *BoundedSSERingWriter {
	capBytes := cfg.CapacityBytes
	if capBytes <= 0 {
		capBytes = DefaultSSERingBufferBytes
	}
	timeout := cfg.SlowClientTimeout
	if timeout == 0 {
		timeout = DefaultSlowClientZeroWindowTimeout
	}
	flusher, _ := w.(http.Flusher)
	bw := &BoundedSSERingWriter{
		w:         w,
		rc:        http.NewResponseController(w),
		flusher:   flusher,
		cfg:       cfg,
		cap:       capBytes,
		timeout:   timeout,
		ring:      make([]byte, capBytes),
		drainDone: make(chan struct{}),
	}
	bw.notEmpty = sync.NewCond(&bw.mu)
	bw.notFull = sync.NewCond(&bw.mu)
	go bw.drainLoop()
	return bw
}

func (bw *BoundedSSERingWriter) triggerUpstreamCancel() {
	bw.cancelOnce.Do(func() {
		if bw.cfg.CancelUpstream != nil {
			bw.cfg.CancelUpstream()
		}
	})
}

func (bw *BoundedSSERingWriter) tripAbortLocked(err error, reason PartialSettlementReason) {
	if bw.aborted {
		return
	}
	bw.aborted = true
	bw.abortErr = err
	bw.abortReason = reason
	// Force any blocked downstream TCP socket write to unblock immediately.
	_ = bw.rc.SetWriteDeadline(time.Now())
	bw.notEmpty.Broadcast()
	bw.notFull.Broadcast()
	go bw.triggerUpstreamCancel()
}

// Write copies upstream SSE bytes into the 256 KiB circular ring buffer without waiting on
// downstream socket I/O unless the 256 KiB buffer is full. When full, it trips
// ErrSlowClientZeroWindowTimeout if zero bytes are consumed for SlowClientTimeout (15s).
func (bw *BoundedSSERingWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	totalWritten := 0

	bw.mu.Lock()
	defer bw.mu.Unlock()

	for len(p) > 0 {
		for bw.buffered == bw.cap && !bw.aborted && !bw.producerDone {
			if bw.timeout <= 0 {
				bw.notFull.Wait()
				continue
			}
			// Buffer is 100% full (256 KiB): start zero-consumption stall timer.
			startConsumed := bw.consumedBytes
			stallDeadline := time.Now().Add(bw.timeout)
			for bw.buffered == bw.cap && !bw.aborted && !bw.producerDone {
				if bw.consumedBytes != startConsumed {
					// Downstream consumed bytes -> reset zero-consumption timer!
					startConsumed = bw.consumedBytes
					stallDeadline = time.Now().Add(bw.timeout)
				}
				rem := time.Until(stallDeadline)
				if rem <= 0 {
					bw.tripAbortLocked(ErrSlowClientZeroWindowTimeout, PartialSettlementSlowClient15s)
					err := bw.abortErr
					bw.mu.Unlock()
					bw.triggerUpstreamCancel()
					bw.mu.Lock()
					return totalWritten, err
				}
				timer := time.AfterFunc(rem, func() {
					bw.mu.Lock()
					bw.notFull.Broadcast()
					bw.mu.Unlock()
				})
				bw.notFull.Wait()
				timer.Stop()
			}
		}

		if bw.aborted {
			err := bw.abortErr
			bw.mu.Unlock()
			bw.triggerUpstreamCancel()
			bw.mu.Lock()
			return totalWritten, err
		}
		if bw.producerDone {
			return totalWritten, io.ErrClosedPipe
		}

		free := bw.cap - bw.buffered
		n := len(p)
		if n > free {
			n = free
		}

		firstPart := bw.cap - bw.tail
		if firstPart > n {
			firstPart = n
		}
		copy(bw.ring[bw.tail:bw.tail+firstPart], p[:firstPart])
		if rem := n - firstPart; rem > 0 {
			copy(bw.ring[0:rem], p[firstPart:n])
		}
		bw.tail = (bw.tail + n) % bw.cap
		bw.buffered += n
		totalWritten += n
		p = p[n:]
		bw.notEmpty.Signal()
	}

	return totalWritten, nil
}

func (bw *BoundedSSERingWriter) drainLoop() {
	defer close(bw.drainDone)
	scratch := make([]byte, sseDrainChunkBytes)

	for {
		bw.mu.Lock()
		for bw.buffered == 0 && !bw.producerDone && !bw.aborted {
			bw.notEmpty.Wait()
		}
		if bw.aborted || (bw.buffered == 0 && bw.producerDone) {
			bw.mu.Unlock()
			return
		}

		toCopy := bw.buffered
		if toCopy > len(scratch) {
			toCopy = len(scratch)
		}
		firstPart := bw.cap - bw.head
		if firstPart > toCopy {
			firstPart = toCopy
		}
		copy(scratch[:firstPart], bw.ring[bw.head:bw.head+firstPart])
		if rem := toCopy - firstPart; rem > 0 {
			copy(scratch[firstPart:toCopy], bw.ring[0:rem])
		}
		bw.head = (bw.head + toCopy) % bw.cap
		bw.buffered -= toCopy
		bw.notFull.Broadcast()
		bw.mu.Unlock()

		// Perform downstream TCP write + flush OUTSIDE bw.mu so upstream GPU keeps streaming freely!
		if bw.timeout > 0 {
			_ = bw.rc.SetWriteDeadline(time.Now().Add(bw.timeout))
		}
		written, writeErr := bw.w.Write(scratch[:toCopy])
		if written > 0 {
			if bw.flusher != nil {
				bw.flusher.Flush()
			} else {
				_ = bw.rc.Flush()
			}
		}

		bw.mu.Lock()
		if written > 0 {
			flushed := scratch[:written]
			bw.consumedBytes += uint64(written)
			bw.consumedScanner.feed(flushed)
			bw.accountFlushedTokensLocked(flushed)
			bw.notFull.Broadcast()
		}
		if writeErr != nil {
			unwritten := uint64(toCopy - written)
			// Restore unwritten count into buffered accounting so DroppedBufferedBytes is exact.
			bw.buffered += int(unwritten)
			if isTimeoutError(writeErr) {
				bw.tripAbortLocked(ErrSlowClientZeroWindowTimeout, PartialSettlementSlowClient15s)
			} else {
				bw.tripAbortLocked(writeErr, PartialSettlementClientDisconnect)
			}
			bw.mu.Unlock()
			return
		}
		bw.mu.Unlock()
	}
}

func isTimeoutError(err error) bool {
	var netErr interface{ Timeout() bool }
	return errors.As(err, &netErr) && netErr.Timeout()
}

// accountFlushedTokensLocked counts actual downstream-consumed token deltas across SSE lines.
func (bw *BoundedSSERingWriter) accountFlushedTokensLocked(chunk []byte) {
	data := chunk
	if len(bw.drainCarry) > 0 {
		bw.drainCarry = append(bw.drainCarry, chunk...)
		data = bw.drainCarry
	}
	start := 0
	for i := 0; i < len(data); i++ {
		if data[i] == '\n' {
			line := data[start:i]
			if len(line) > 0 && line[len(line)-1] == '\r' {
				line = line[:len(line)-1]
			}
			bw.inspectConsumedSSELineLocked(line)
			start = i + 1
		}
	}
	rem := data[start:]
	if len(rem) == 0 {
		if len(bw.drainCarry) > 0 {
			bw.drainCarry = bw.drainCarry[:0]
		}
		return
	}
	if len(rem) > maxScannerLineBytes {
		bw.drainCarry = bw.drainCarry[:0]
		return
	}
	if start > 0 || len(bw.drainCarry) == 0 {
		bw.drainCarry = append(bw.drainCarry[:0], rem...)
	}
}

func extractSSEDataPayload(line []byte) ([]byte, bool) {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) < 5 || !bytes.HasPrefix(trimmed, []byte("data:")) {
		return nil, false
	}
	return bytes.TrimSpace(trimmed[5:]), true
}

func (bw *BoundedSSERingWriter) inspectConsumedSSELineLocked(line []byte) {
	payload, ok := extractSSEDataPayload(line)
	if !ok || len(payload) == 0 || bytes.Equal(payload, []byte("[DONE]")) || payload[0] != '{' {
		return
	}
	// Count non-empty token delta chunks (delta.content / delta.reasoning_content / response.output_text.delta).
	if bytes.Contains(payload, []byte(`"delta"`)) {
		if !bytes.Contains(payload, []byte(`"delta":{}`)) {
			bw.consumedTokens++
		}
	}
}

// AbortUpstream marks that the upstream stream failed mid-flight so any buffered bytes still drain
// and a partial settlement receipt is generated for what was delivered.
func (bw *BoundedSSERingWriter) AbortUpstream(err error) {
	bw.mu.Lock()
	bw.producerDone = true
	if !bw.aborted && err != nil {
		bw.abortReason = PartialSettlementUpstreamAborted
	}
	bw.notEmpty.Broadcast()
	bw.mu.Unlock()
}

// Close signals end-of-upstream, waits for the background flusher to finish draining (or abort),
// clears the write deadline, and emits & returns the final PartialSettlementReceipt.
func (bw *BoundedSSERingWriter) Close() (PartialSettlementReceipt, error) {
	bw.mu.Lock()
	bw.producerDone = true
	bw.notEmpty.Broadcast()
	bw.mu.Unlock()

	<-bw.drainDone
	_ = bw.rc.SetWriteDeadline(time.Time{})

	bw.mu.Lock()
	wasAborted := bw.aborted
	bw.mu.Unlock()
	if wasAborted {
		bw.triggerUpstreamCancel()
	}

	bw.receiptOnce.Do(func() {
		bw.mu.Lock()
		if len(bw.drainCarry) > 0 {
			bw.inspectConsumedSSELineLocked(bw.drainCarry)
			bw.drainCarry = bw.drainCarry[:0]
		}
		bw.consumedScanner.finish()

		promptToks := bw.cfg.PromptTokens
		outputToks := bw.consumedTokens
		if len(bw.consumedScanner.usagePayload) > 0 {
			var parsed struct {
				Usage *struct {
					PromptTokens     uint64 `json:"prompt_tokens"`
					CompletionTokens uint64 `json:"completion_tokens"`
				} `json:"usage"`
			}
			if json.Unmarshal(bw.consumedScanner.usagePayload, &parsed) == nil && parsed.Usage != nil {
				if parsed.Usage.PromptTokens > 0 {
					promptToks = parsed.Usage.PromptTokens
				}
				if !bw.aborted && parsed.Usage.CompletionTokens > 0 {
					outputToks = parsed.Usage.CompletionTokens
				}
			}
		}
		if outputToks == 0 && bw.consumedScanner.chunks > 0 {
			outputToks = bw.consumedScanner.chunks
		}

		reason := bw.abortReason
		if reason == "" {
			reason = PartialSettlementCompleted
		}
		var dropped uint64
		if bw.buffered > 0 {
			dropped = uint64(bw.buffered)
		}
		settledFee := bw.cfg.PromptFeeMicro + outputToks*bw.cfg.PricePerTokenMicro

		bw.finalRec = PartialSettlementReceipt{
			RequestID:            bw.cfg.RequestID,
			Model:                bw.cfg.Model,
			WorkerID:             bw.cfg.WorkerID,
			Reason:               reason,
			PromptTokens:         promptToks,
			ConsumedOutputTokens: outputToks,
			ConsumedSSEChunks:    bw.consumedScanner.chunks,
			ConsumedBytes:        bw.consumedBytes,
			DroppedBufferedBytes: dropped,
			PricePerTokenMicro:   bw.cfg.PricePerTokenMicro,
			PromptFeeMicro:       bw.cfg.PromptFeeMicro,
			SettledFeeMicro:      settledFee,
			Aborted:              bw.aborted,
		}
		rec := bw.finalRec
		aborted := bw.aborted
		bw.mu.Unlock()

		if (aborted || rec.Reason != PartialSettlementCompleted) && bw.cfg.OnPartialSettle != nil {
			bw.cfg.OnPartialSettle(rec)
		}
	})

	bw.mu.Lock()
	rec := bw.finalRec
	err := bw.abortErr
	bw.mu.Unlock()
	return rec, err
}

// ConsumedScannerSnapshot returns the flushed SSE chunks and usage payload observed by downstream.
func (bw *BoundedSSERingWriter) ConsumedScannerSnapshot() (chunks uint64, usagePayload []byte) {
	bw.mu.Lock()
	defer bw.mu.Unlock()
	return bw.consumedScanner.chunks, bw.consumedScanner.usagePayload
}
