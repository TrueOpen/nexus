// Package billingcheck implements the V1 C6 off-chain billing quantity checker,
// canonical TRUEOPEN_BILLING_ATTEST_V2 content digest builder (ruling N-11),
// inline and >8 MiB/>2 MiB audio header/frame duration scanner (ruling N-12),
// and exact binomial worker anomaly-rate priority demotion with model-level
// rule circuit breaking (C6 §3.2 & §3.3).
package billingcheck

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/TrueOpen/wire/dispatch"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
)

// DomainBillingAttestV2 is the registered H_FIELDS_V1 domain of a V2 billing
// attestation digest (aligned byte-for-byte with wire/billingattest and node).
const DomainBillingAttestV2 = "TRUEOPEN_BILLING_ATTEST_V2"

// DomainGeneratedTokenIDsV1 is the registered H_V1 domain of WorkerTokenCommitmentV1.generated_token_ids_hash.
const DomainGeneratedTokenIDsV1 = "TRUEOPEN_GENERATED_TOKEN_IDS_V1"

// BillingUnitKind identifies the modality billing unit family in TRUEOPEN_BILLING_ATTEST_V2.
type BillingUnitKind uint32

const (
	UnitKindUnspecified        BillingUnitKind = 0
	UnitKindTextOutputTokens   BillingUnitKind = 1
	UnitKindAudioDurationUnits BillingUnitKind = 2
	UnitKindMediaSpecUnits     BillingUnitKind = 3
)

func (k BillingUnitKind) Valid() bool {
	switch k {
	case UnitKindTextOutputTokens, UnitKindAudioDurationUnits, UnitKindMediaSpecUnits:
		return true
	default:
		return false
	}
}

// ToolCallContent holds one canonical tool call's function name and raw UTF-8 arguments.
type ToolCallContent struct {
	Name             []byte
	RawArgumentsUTF8 []byte
}

var (
	ErrEmptyChainID    = errors.New("billingcheck: chain_id is empty")
	ErrZeroTaskID      = errors.New("billingcheck: task_id is all zero")
	ErrInvalidUnitKind = errors.New("billingcheck: invalid unit_kind")
)

// CanonicalToolCallsBytesV2 frames (name, raw_arguments_utf8) pairs with u64 big-endian lengths.
func CanonicalToolCallsBytesV2(calls []ToolCallContent) []byte {
	if len(calls) == 0 {
		return nil
	}
	parts := make([][]byte, 0, 2*len(calls))
	for _, call := range calls {
		parts = append(parts, call.Name, call.RawArgumentsUTF8)
	}
	return dispatch.FieldFrame(parts...)
}

// CanonicalTextContentHashV2 computes canonical_content_sha256 for text (unit_kind == 1):
//
//	SHA-256(FieldFrame(canonical_visible_utf8, canonical_reasoning_utf8, canonical_tool_calls_utf8))
func CanonicalTextContentHashV2(visibleUTF8, reasoningUTF8 []byte, toolCalls []ToolCallContent) [32]byte {
	return sha256.Sum256(dispatch.FieldFrame(visibleUTF8, reasoningUTF8, CanonicalToolCallsBytesV2(toolCalls)))
}

// CanonicalMediaContentHashV2 computes canonical_content_sha256 for audio and media (unit_kind == 2 or 3).
func CanonicalMediaContentHashV2(rawBytes []byte) [32]byte {
	return sha256.Sum256(rawBytes)
}

// ComputeBillingAttestDigestV2 computes the 32-byte attested_billing_digest:
//
//	H_FIELDS_V1("TRUEOPEN_BILLING_ATTEST_V2",
//	  chain_id, task_id, u32(unit_kind), u64(attested_billing_units),
//	  canonical_content_sha256, u32(billing_rule_version))
func ComputeBillingAttestDigestV2(
	chainID string,
	taskID [32]byte,
	unitKind BillingUnitKind,
	attestedBillingUnits uint64,
	canonicalContentSHA256 [32]byte,
	billingRuleVersion uint32,
) ([32]byte, error) {
	if chainID == "" {
		return [32]byte{}, ErrEmptyChainID
	}
	var zero [32]byte
	if taskID == zero {
		return [32]byte{}, ErrZeroTaskID
	}
	if !unitKind.Valid() {
		return [32]byte{}, fmt.Errorf("%w: %d", ErrInvalidUnitKind, uint32(unitKind))
	}
	return dispatch.HashFields(
		DomainBillingAttestV2,
		[]byte(chainID),
		taskID[:],
		dispatch.Uint32(uint32(unitKind)),
		dispatch.Uint64(attestedBillingUnits),
		canonicalContentSHA256[:],
		dispatch.Uint32(billingRuleVersion),
	), nil
}

// GeneratedTokenIDsHashV1 computes H_V1("TRUEOPEN_GENERATED_TOKEN_IDS_V1", u32_be(len(ids)) || repeated u32_be(id)),
// matching WorkerTokenCommitmentV1.generated_token_ids_hash (tag 14).
func GeneratedTokenIDsHashV1(ids []uint32) [32]byte {
	payload := make([]byte, 4+4*len(ids))
	binary.BigEndian.PutUint32(payload[:4], uint32(len(ids)))
	for i, id := range ids {
		binary.BigEndian.PutUint32(payload[4+4*i:8+4*i], id)
	}
	var frame []byte
	frame = append(frame, []byte("TRUEOPEN_FRAME_V1")...)
	frame = binary.BigEndian.AppendUint32(frame, uint32(len(DomainGeneratedTokenIDsV1)))
	frame = append(frame, []byte(DomainGeneratedTokenIDsV1)...)
	frame = binary.BigEndian.AppendUint64(frame, uint64(len(payload)))
	frame = append(frame, payload...)
	return sha256.Sum256(frame)
}

// StripDanglingTrailingUTF8 removes 1..3 legal incomplete trailing UTF-8 bytes
// produced when max_output_tokens cuts a multi-byte UTF-8 character (C6 §2.2 ②).
func StripDanglingTrailingUTF8(raw []byte) (clean []byte, stripped int) {
	n := len(raw)
	if n == 0 || utf8.Valid(raw) {
		return raw, 0
	}
	maxCheck := 3
	if n < maxCheck {
		maxCheck = n
	}
	for k := 1; k <= maxCheck; k++ {
		prefix := raw[:n-k]
		tail := raw[n-k:]
		if !utf8.Valid(prefix) {
			continue
		}
		if isIncompleteUTF8Prefix(tail) {
			return prefix, k
		}
	}
	return raw, 0
}

func isIncompleteUTF8Prefix(tail []byte) bool {
	if len(tail) == 0 || len(tail) > 3 {
		return false
	}
	b0 := tail[0]
	var expectedLen int
	switch {
	case b0 >= 0xC2 && b0 <= 0xDF:
		expectedLen = 2
	case b0 >= 0xE0 && b0 <= 0xEF:
		expectedLen = 3
	case b0 >= 0xF0 && b0 <= 0xF4:
		expectedLen = 4
	default:
		return false
	}
	if len(tail) >= expectedLen {
		return false
	}
	for i := 1; i < len(tail); i++ {
		bi := tail[i]
		if bi < 0x80 || bi > 0xBF {
			return false
		}
		if i == 1 {
			switch b0 {
			case 0xE0:
				if bi < 0xA0 {
					return false
				}
			case 0xED:
				if bi > 0x9F {
					return false
				}
			case 0xF0:
				if bi < 0x90 {
					return false
				}
			case 0xF4:
				if bi > 0x8F {
					return false
				}
			}
		}
	}
	return true
}

type sseChunkEnvelope struct {
	Choices []struct {
		Delta struct {
			Content          string `json:"content"`
			ReasoningContent string `json:"reasoning_content"`
			ToolCalls        []struct {
				Index    int `json:"index"`
				Function struct {
					Name      string `json:"name"`
					Arguments string `json:"arguments"`
				} `json:"function"`
			} `json:"tool_calls"`
		} `json:"delta"`
	} `json:"choices"`
}

// ExtractCanonicalSSEContentV2 strips SSE `data:` framing, chunk boundaries,
// JSON key ordering and server timestamps from a forwarded SSE stream (C6 §2.1 / N-11).
func ExtractCanonicalSSEContentV2(sseStream []byte) (visibleUTF8, reasoningUTF8 []byte, calls []ToolCallContent, err error) {
	var visible, reasoning bytes.Buffer
	type toolAcc struct {
		name bytes.Buffer
		args bytes.Buffer
	}
	byIdx := make(map[int]*toolAcc)

	scanner := bufio.NewScanner(bytes.NewReader(sseStream))
	scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r")
		if line == "" || strings.HasPrefix(line, ":") || strings.HasPrefix(line, "event:") ||
			strings.HasPrefix(line, "id:") || strings.HasPrefix(line, "retry:") {
			continue
		}
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "" || payload == "[DONE]" {
			continue
		}
		var env sseChunkEnvelope
		if err := json.Unmarshal([]byte(payload), &env); err != nil {
			return nil, nil, nil, fmt.Errorf("billingcheck: parse SSE JSON: %w", err)
		}
		if len(env.Choices) == 0 {
			continue
		}
		d := env.Choices[0].Delta
		if d.Content != "" {
			visible.WriteString(d.Content)
		}
		if d.ReasoningContent != "" {
			reasoning.WriteString(d.ReasoningContent)
		}
		for _, tc := range d.ToolCalls {
			acc := byIdx[tc.Index]
			if acc == nil {
				acc = &toolAcc{}
				byIdx[tc.Index] = acc
			}
			if tc.Function.Name != "" {
				acc.name.WriteString(tc.Function.Name)
			}
			if tc.Function.Arguments != "" {
				acc.args.WriteString(tc.Function.Arguments)
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, nil, nil, fmt.Errorf("billingcheck: scan SSE stream: %w", err)
	}
	if len(byIdx) > 0 {
		indices := make([]int, 0, len(byIdx))
		for idx := range byIdx {
			indices = append(indices, idx)
		}
		sort.Ints(indices)
		calls = make([]ToolCallContent, 0, len(indices))
		for _, idx := range indices {
			acc := byIdx[idx]
			calls = append(calls, ToolCallContent{
				Name:             append([]byte(nil), acc.name.Bytes()...),
				RawArgumentsUTF8: append([]byte(nil), acc.args.Bytes()...),
			})
		}
	}
	return visible.Bytes(), reasoning.Bytes(), calls, nil
}

// CheckOutcome is the Task Builder's C6 billing check result ready to populate
// BatchReceiptEntryV1 (tags 3..6) or SlowReceiptAttestationV1 (tags 2, 4, 10, 11).
type CheckOutcome struct {
	Status                taskv1.BillingCheckStatusV1
	AttestedBillingUnits  uint64
	AttestedBillingDigest []byte
	AnomalyClass          taskv1.BillingAnomalyClassV1
	Reason                string
}

// ApplyToBatchEntry populates C1/C6 billing check fields on a BatchReceiptEntryV1.
func (o CheckOutcome) ApplyToBatchEntry(receipt *taskv1.InferReceiptV3, opsForceAudit bool) *taskv1.BatchReceiptEntryV1 {
	return &taskv1.BatchReceiptEntryV1{
		Receipt:               receipt,
		OpsForceAudit:         opsForceAudit,
		BillingStatus:         o.Status,
		AttestedBillingUnits:  o.AttestedBillingUnits,
		AttestedBillingDigest: append([]byte(nil), o.AttestedBillingDigest...),
		BillingAnomalyClass:   o.AnomalyClass,
	}
}

// ApplyToSlowAttestation populates C1/C6 billing check fields on a SlowReceiptAttestationV1.
func (o CheckOutcome) ApplyToSlowAttestation(taskID []byte, opsForceAudit bool) *taskv1.SlowReceiptAttestationV1 {
	return &taskv1.SlowReceiptAttestationV1{
		TaskId:                append([]byte(nil), taskID...),
		BillingStatus:         o.Status,
		OpsForceAudit:         opsForceAudit,
		AttestedBillingUnits:  o.AttestedBillingUnits,
		AttestedBillingDigest: append([]byte(nil), o.AttestedBillingDigest...),
		BillingAnomalyClass:   o.AnomalyClass,
	}
}

// TextTemplateSpecV1 corresponds to a profile's locked billing_template_spec.v1.json (C6 §2.2).
type TextTemplateSpecV1 struct {
	RuleVersion          uint32
	VocabRawBytes        [][]byte
	ThinkStartTokenID    *uint32
	ThinkEndTokenID      *uint32
	StopTokenIDs         map[uint32]bool
	EmptySpecialTokenIDs map[uint32]bool
	MaxEdgeSpecialTokens uint32
	StopSequences        [][]byte
	PromptOverheadTokens uint64
}

// TextReceiptCheckInput supplies off-chain inputs for CheckTextReceiptBilling.
type TextReceiptCheckInput struct {
	ChainID               string
	TaskID                [32]byte
	ReceiptGeneratedUnits uint64
	MaxOutputTokens       uint64
	ExpectedTokenIDsHash  [32]byte
	TokenIDs              []uint32
	ForwardedContentHash  [32]byte
	MinerInputTokens      uint64
	PromptUTF8Bytes       uint64
	ModelBreakerOpen      bool
}

// CheckTextReceiptBilling verifies a text receipt's token IDs, multi-byte UTF-8
// raw byte concatenation, half-character max_output_tokens truncation, stop
// tokens/sequences and prompt token upper bound (C6 §2.2 & §3.2).
func CheckTextReceiptBilling(spec *TextTemplateSpecV1, in TextReceiptCheckInput) (CheckOutcome, error) {
	ruleVer := uint32(1)
	if spec != nil && spec.RuleVersion != 0 {
		ruleVer = spec.RuleVersion
	}
	suspect := func(units uint64, reason string) (CheckOutcome, error) {
		if in.ModelBreakerOpen || spec == nil {
			// Model circuit breaker open or template unregistered -> RULE_UNCOVERED (0 digest, 0 demotion).
			return CheckOutcome{
				Status:               taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_PENDING,
				AttestedBillingUnits: units,
				AnomalyClass:         taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_RULE_UNCOVERED,
				Reason:               reason,
			}, nil
		}
		digest, err := ComputeBillingAttestDigestV2(
			in.ChainID, in.TaskID, UnitKindTextOutputTokens, units, in.ForwardedContentHash, ruleVer,
		)
		if err != nil {
			return CheckOutcome{}, err
		}
		return CheckOutcome{
			Status:                taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_PENDING,
			AttestedBillingUnits:  units,
			AttestedBillingDigest: digest[:],
			AnomalyClass:          taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_SUSPECTED_MISMATCH,
			Reason:                reason,
		}, nil
	}

	if spec == nil {
		return CheckOutcome{
			Status:               taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_PENDING,
			AttestedBillingUnits: in.ReceiptGeneratedUnits,
			AnomalyClass:         taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_RULE_UNCOVERED,
			Reason:               "missing billing_template_spec.v1.json",
		}, nil
	}

	// 1. Prompt input-token upper-bound coarse check (C6 §3.2 / C6-03): N_in <= utf8_bytes + template_overhead.
	if in.PromptUTF8Bytes > 0 && in.MinerInputTokens > in.PromptUTF8Bytes+spec.PromptOverheadTokens {
		return suspect(in.ReceiptGeneratedUnits, "input prompt tokens exceed byte upper bound")
	}

	// 2. Verify token ID commitment and length against receipt.generated_token_count.
	if uint64(len(in.TokenIDs)) != in.ReceiptGeneratedUnits {
		return suspect(uint64(len(in.TokenIDs)), "token ID slice length disagrees with generated_token_count")
	}
	var zero [32]byte
	if in.ExpectedTokenIDsHash != zero && GeneratedTokenIDsHashV1(in.TokenIDs) != in.ExpectedTokenIDsHash {
		return suspect(0, "generated_token_ids_hash commitment mismatch")
	}

	// 3. Zero-copy raw vocabulary concatenation with thinking/stop/special token state machine (C6 §2.2).
	var visibleRaw, reasoningRaw []byte
	inThinking := false
	stopSeenAt := -1
	var emptySpecialCount uint32

	for idx, id := range in.TokenIDs {
		if int(id) >= len(spec.VocabRawBytes) {
			return CheckOutcome{
				Status:               taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_PENDING,
				AttestedBillingUnits: in.ReceiptGeneratedUnits,
				AnomalyClass:         taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_RULE_UNCOVERED,
				Reason:               "token ID out of registered vocabulary table",
			}, nil
		}
		if stopSeenAt >= 0 {
			// Trailing garbage tokens after a stop token are strictly forbidden (C6 §2.2 ③).
			return suspect(uint64(stopSeenAt+1), "trailing tokens after stop token")
		}
		if spec.StopTokenIDs[id] {
			stopSeenAt = idx
			continue
		}
		if spec.ThinkStartTokenID != nil && id == *spec.ThinkStartTokenID && !inThinking {
			inThinking = true
			continue
		}
		if spec.ThinkEndTokenID != nil && id == *spec.ThinkEndTokenID && inThinking {
			inThinking = false
			continue
		}
		if spec.EmptySpecialTokenIDs[id] {
			emptySpecialCount++
			atEdge := idx == 0 || idx == len(in.TokenIDs)-1
			if !atEdge || emptySpecialCount > spec.MaxEdgeSpecialTokens {
				return suspect(uint64(len(in.TokenIDs))-uint64(emptySpecialCount), "illegal empty special token padding")
			}
			continue
		}
		rawTok := spec.VocabRawBytes[id]
		if inThinking {
			reasoningRaw = append(reasoningRaw, rawTok...)
		} else {
			visibleRaw = append(visibleRaw, rawTok...)
		}
	}

	// Strip protocol-agreed stop_sequences suffix (<= 16 tokens) from visible stream if matched (C6 §2.2 ③).
	for _, stopSeq := range spec.StopSequences {
		if len(stopSeq) > 0 && bytes.HasSuffix(visibleRaw, stopSeq) {
			visibleRaw = visibleRaw[:len(visibleRaw)-len(stopSeq)]
			break
		}
	}

	// When finish_reason == LENGTH (len(ids) == max_output_tokens), allow 1..3 dangling UTF-8 bytes at tail (C6 §2.2 ②).
	atLengthLimit := in.MaxOutputTokens > 0 && uint64(len(in.TokenIDs)) == in.MaxOutputTokens
	if atLengthLimit {
		visibleRaw, _ = StripDanglingTrailingUTF8(visibleRaw)
		reasoningRaw, _ = StripDanglingTrailingUTF8(reasoningRaw)
	}
	if !utf8.Valid(visibleRaw) || !utf8.Valid(reasoningRaw) {
		return CheckOutcome{
			Status:               taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_PENDING,
			AttestedBillingUnits: in.ReceiptGeneratedUnits,
			AnomalyClass:         taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_RULE_UNCOVERED,
			Reason:               "non-UTF8 byte boundary uncovered by template rule",
		}, nil
	}

	recomputedHash := CanonicalTextContentHashV2(visibleRaw, reasoningRaw, nil)
	if recomputedHash != in.ForwardedContentHash {
		return suspect(in.ReceiptGeneratedUnits, "canonical content SHA-256 differs from forwarded stream")
	}

	return CheckOutcome{
		Status:               taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_VERIFIED,
		AttestedBillingUnits: in.ReceiptGeneratedUnits,
		AnomalyClass:         taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_UNSPECIFIED,
	}, nil
}
