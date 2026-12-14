package probe

// The features a Worker sees of an order (C5 §2.2 第 3 条, 64 dimensions in
// five groups) and how the probe generator covers each one. Coverage is one
// of:
//
//	FromReal    the probe value is drawn from the model's real orders
//	Structural  the probe takes the same value as every real order of its kind
//	            by construction (ticket shape, root cadence, empty roots)
//	Fresh       the probe value is new each time by construction (system
//	            prompt, salt), measured only by the blind test
//	Offline     only the pre-launch / weekly canary blind test can measure it
//	            (content embeddings, perplexity, history linkage)
//	Residual    a known gap, listed in C5 §2.3 and reported as untested
//
// The blind-test gate (|AUC - 0.5| <= 0.03, PSI < 0.05 per feature) is run
// on the canary Worker, never on customer traffic; FeatureCoverage is what
// the generator promises, the gate is what proves it.

type Coverage uint8

const (
	FromReal Coverage = iota + 1
	Structural
	Fresh
	Offline
	Residual
)

// Feature is one row of the coverage table.
type Feature struct {
	Group    string
	Name     string
	Coverage Coverage
	How      string
}

// FeatureCoverage is the table, every group of C5 §2.2 第 3 条.
var FeatureCoverage = []Feature{
	{"A", "max_lcp_ratio_public_convictions", Fresh, "system prompt written fresh per chain; convicted seeds and families retired"},
	{"A", "max_cos_sim_public_convictions", Offline, "content embedding, blind test"},
	{"A", "char_5gram_jaccard_public_convictions", Offline, "blind test"},
	{"A", "decoding_params_conviction_llr", FromReal, "generation parameters drawn as tuples from real orders"},
	{"B", "prefix_order_count", Fresh, "a template probe's prefix is new to the Worker (MinerUsedFilter)"},
	{"B", "never_revealed_streak", Residual, "long-lived prefixes are real customers: residual 3 while prefix clones are off"},
	{"B", "seen_in_own_prior_revealed_probes", Fresh, "prefixes never repeat"},
	{"B", "prefix_forced_ratio", Residual, "a probe is a forced audit; the Worker recomputes the natural draw: residual 5"},
	{"B", "prefix_session_entropy", FromReal, "gateway and direct sessions mixed by the real share"},
	{"B", "prefix_iat_cv", FromReal, "inter-turn gaps drawn from real gaps"},
	{"C", "has_probe_root_between_turns", Structural, "a root every <= 5 blocks, empty roots blinded; gaps under 2.5 s are residual 2"},
	{"C", "root_commits_between_turns", Structural, "constant cadence"},
	{"C", "inter_turn_gap_blocks", FromReal, "gaps drawn from real gaps"},
	{"C", "prefix_cache_hit_tokens", FromReal, "the chain continues on the Worker's own output, so later turns hit its cache like a real chat"},
	{"C", "prefix_cache_hit_ratio", FromReal, "as above; the first turn of a template probe misses like a new customer"},
	{"C", "turn_index", FromReal, "depth drawn from real depths, 2..8 (deeper is residual 4)"},
	{"C", "assistant_output_share", FromReal, "history is the Worker's real outputs"},
	{"C", "same_input_hash_recent", FromReal, "about 2% retries with a fresh salt"},
	{"D", "embedding_pca32", Offline, "private parametric generators, no public corpora"},
	{"D", "reference_perplexity", Offline, "blind test"},
	{"D", "utf8_length", FromReal, "input length drawn with the parameter tuple"},
	{"D", "schema_tool_ast_depth", Offline, "blind test"},
	{"D", "enterprise_prompt_cluster", Offline, "blind test"},
	{"E", "is_isolated_eoa_session", FromReal, "session pool picked by the real gateway/direct share"},
	{"E", "sticky_applied", Structural, "probe orders go through the normal dispatch path"},
	{"E", "sticky_run_count", Structural, "as above"},
	{"E", "max_output_tokens", FromReal, "tuple from real orders"},
	{"E", "max_fee", FromReal, "priced by the same quote as real orders"},
	{"E", "temperature_milli", FromReal, "tuple from real orders"},
	{"E", "top_p_ppm", FromReal, "tuple from real orders"},
	{"E", "earliest_submit_height_lead", Structural, "signed at issue with the current height, like gateway orders"},
	{"E", "delta_h_root", Structural, "issue height uniform over the 5-block slot"},
	{"E", "session_recharge_frequency", FromReal, "relay top-ups at random amounts and times"},
	{"E", "dispatch_rank", Residual, "probe tickets are round 0 rank 0; backup tickets carry no probe: residual 1"},
}

// IssueOffset draws the block inside the root slot the order is issued in,
// uniform over [0, cadence), so delta_h_root of probes is uniform like that of
// real orders (C5 §2.2 group E).
func IssueOffset(cadence uint64, random interface{ Read([]byte) (int, error) }) uint64 {
	if cadence <= 1 {
		return 0
	}
	return randomBelow(random, cadence)
}
