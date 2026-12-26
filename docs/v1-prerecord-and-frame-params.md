# TrueOpen V1 Pre-Record Output Cap & Stream Frame Floor Parameter Alignment

## 1. Summary of Parameter Changes ("Change Values, Keep Rules")

Per TrueOpen V1 Section 3.3 / 3.4 and Task D2 (`TASKS.md:27`), the gateway (formerly nexus) keeps the wire validation and pre-record token gating rules intact (`withinPrerecordCap` in `internal/ingress/outputsubscribe.go` and `LastFrameShort` in `internal/taskdata/outputstream.go`), while aligning the two chain parameters required to remove pre-record streaming stalls and first-token frame buffering:

| Parameter | Chain Location (`node`) | Previous Default | V1 Target Value | Mutation Path |
| --- | --- | --- | --- | --- |
| `dispatch.max_prerecord_output_tokens` | `x/task/types/dispatch_params.go:32` (`maxMaxPrerecordOutputTokens = 131072`) | `32` | `131072` | Live governance (`MsgUpdateTaskParams`) |
| `evidence.min_output_stream_frame_bytes` | `x/task/types/params.go:191` (`min >= 1`) | `256` | `1` ("emit as soon as non-empty") | Genesis / upgrade handler (`RuntimeImmutableTaskParamsChanged`) |

Corresponding gateway local defaults:
- `attempt.DefaultMaxPrerecordOutputTokens = 0` (`internal/attempt/attempt.go`): **fails closed** before chain dispatch parameters are loaded (`0` pre-record tokens forwarded until `QueryDispatchParams` succeeds). Once `orderDispatch` loads `dispatch.max_prerecord_output_tokens` from the chain (and refreshes every minute), `Attempts.SetMaxPrerecordTokens` follows the chain parameter 100% faithfully with no local floor override — so an emergency governance reduction (back to `32` or `0`) takes effect immediately on every node.
- `taskdata.DefaultMinOutputStreamFrameBytes = 1` (`internal/taskdata/outputstream.go`), overridden by `taskChain.QueryOutputStreamLimits` at startup unless pinned in `task_data.output_stream.min_frame_bytes` to match the chain value.

See `configs/v1-chain-params-governance.json` for the machine-readable governance & genesis parameter bundle.

---

## 2. `dispatch.max_prerecord_output_tokens` (`32 -> 131072`)

### What `32` Originally Defended Against
In an open, untrusted third-party Builder setting where `Recorder` waited for `EventNewBlock` (~1–2s block interval) to pack `MsgRecordDispatch`:
1. **Uncompensated worker compute exposure before on-chain escrow lock**: A malicious or insolvent untrusted Builder could hand an order to a Worker and stream hundreds or thousands of generated tokens to a colluding user without ever submitting (or while failing to land) `MsgRecordDispatch`. Limiting pre-record forwarding to `32` tokens capped how much plaintext output the user could receive before the chain locked the session's `MaxFee` escrow and committed the dispatch record.
2. **Pre-record session overdraft race**: If a faulty/malicious Builder double-promised the same session balance across concurrent orders before `MsgRecordDispatch` serialized them on chain, holding output at `32` tokens limited unpaid output leakage on the losing order that later received `RECORD_REJECTED`.

### Why `32` Caused Bottleneck 13
At modern LLM decode speeds (80–150+ tok/s, or speculative/MTP burst decoding), 32 tokens are generated in **200–400ms** — well before a 1–2s block confirms `MsgRecordDispatch`. Once `CumulativeGeneratedTokens > 32`, `outputDelivery.offer` set `d.held = true` (`internal/ingress/outputsubscribe.go:356-359`), freezing the user's SSE/Connect stream mid-sentence for 0.8–1.8s until the block confirmed `MsgRecordDispatch`.

### What Defends Against Those Risks After Raising to `131072` in V1
1. **Trusted Hosted Builder in V1**: In V1 (`TrueOpen_V1协议与性能方案_整合版V1.6` §3.1, §4.4), gateway Builders are protocol-operated trusted scheduling nodes; Builder-user collusion to steal free unrecorded inference is outside the V1 threat model, while Builder service keys and `BuilderCompensationAccount` remain active on chain.
2. **Single-Builder Session Binding + Full `MaxFee` Atomic In-Memory Precheck Ledger**: Every session is bound on chain to a single active Builder (`SessionBuilder` / `Takeover`), and `inflight.Prechecker` (`internal/inflight/precheck.go`) atomically reserves **100% of each admitted order's full `MaxFee`** (and `dispatcher` reserves **100% of full `OrderValue`** against Worker period quota) under mutex before accepting `OpenTask`, matching on-chain `dispatch_record_admission.go` full `MaxFee` freezing (`dispatch.quota_estimate.enabled` defaults to `false` and must remain off until on-chain task `C7` aligns chain escrow/quota rules).
3. **200ms Proactive Timer Batching + `RecordDeadlineBlocks` + `RECORD_REJECTED` Hard Cutoff**: `Recorder` flushes `MsgRecordDispatch` every `200ms` (instead of waiting for `EventNewBlock`), shrinking the pre-record window to ~200ms + 1 block. If a record ever fails on chain, `Attempts.Rejected` immediately pushes a signed `REJECTED` header and terminates `SubscribeOutput` with `RECORD_REJECTED`, while `withinPrerecordCap` still enforces non-zero token accounting (`c.CumulativeGeneratedTokens == 0 && len(c.Text) > 0` remains blocked) and `0` remains a live governance emergency brake.

---

## 3. `evidence.min_output_stream_frame_bytes` (`256 -> 1`)

### What `256` Originally Defended Against
1. **Tiny-frame storage, KV, and MMR proof amplification**: Every streamed `OutputChunkV1` appends one leaf to the output MMR (`DomainOutputMMRV1`), writes one `NSTaskDataOutputFrame` KV record, signs one 64-byte worker frame signature, and updates `outputStreamRecord`. Requiring `>= 256` bytes on every non-final frame prevented a noisy or abusive Worker from emitting thousands of 1-byte frames per KiB of text to bloat Pebble KV entries, fsync IOPS, and on-chain fraud/challenge MMR proof sizes.

### Why `256` Caused Bottleneck 7
Because `OutputStream.Append` (`internal/taskdata/outputstream.go:490-491, 540`) marks any chunk with `len(chunk.Text) < MinFrameBytes` as `LastFrameShort = true` and **rejects any subsequent non-`Fin` chunk**, the GPU node (formerly cortex; `cortex/internal/streamupload/uploader.go:30-31`) was forced to buffer decoded tokens locally until accumulated UTF-8 bytes reached `>= 256` bytes (~50–80 English tokens or ~85 CJK characters) before flushing the **very first frame**. That added **500ms–1,500ms of artificial TTFT delay** even after the GPU had already emitted token #1.

### What Defends Against Frame Amplification After Lowering to `1` in V1
1. **Hard Frame Count Ceiling (`max_output_mmr_leaves`)**: `OutputStream.Append` strictly enforces `st.record.LeafCount >= st.cfg.MaxLeaves` (`internal/taskdata/outputstream.go:501-502`, default `4096` leaves). Even at `min_output_stream_frame_bytes = 1`, total KV records per task are bounded by `MaxLeaves` (4,096) and MMR peak count is bounded by `ceil(log2(4096)) = 12` hashes (`<= 800` bytes in `outputStreamRecord`).
2. **Non-Empty Non-Final Frame Invariant (`1` byte, not `0`)**: Setting `min_output_stream_frame_bytes = 1` means `0`-byte empty frames still trigger `LastFrameShort = true` (`len == 0 < 1`), preventing zero-payload frame spam that carries no output progress.
3. **Authorized Single-Winner Stream + Disk/Spool Watermarks**: Only the Builder-selected winning Worker holding a valid Builder-signed `DispatchTicketV1` and current service key can open `UploadTaskOutputStream` (`AuthorizeOutputStream`), and `admitStreamLocked` enforces `MaxBlobBytes`, `SpoolReservationBytes`, and `DiskAcceptWatermarkPercent`.
4. **GPU Node Natural Coalescing Under Load**: The GPU node flushes token #1 immediately once `min_frame_bytes = 1` (eliminating TTFT buffering), and naturally coalesces subsequent tokens generated while the previous gRPC frame send/fsync is in flight.
