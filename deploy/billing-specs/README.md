# Billing check template specs

Per-model vocabulary and template specs for the Builder's off-chain billing check
(`internal/billingcheck`, loaded with `dispatch.LoadBillingTemplateSpecsFromDirWithOptions` from wire).

The tokenizer files are **not** in the repository. Each spec pins its tokenizer by sha256; the files
are downloaded at deploy time and checked against that sha256 (twice: by the fetch script and again
by the Builder when it loads the specs).

> Merge note: this directory held the tokenizer files (about 57 MB) in earlier commits of the D5
> branch `feat/v1-D5-billing-check-inline-media`. Merge that branch into main with **squash** so
> they never enter main's history.

## Deploy

1. Put this directory on the Builder host (e.g. `/opt/nexus/deploy/billing-specs`).
2. Fetch the tokenizers next to the specs:

   ```sh
   deploy/billing-specs/fetch-tokenizers.sh                # into this directory
   HF_ENDPOINT=https://hf-mirror.example deploy/billing-specs/fetch-tokenizers.sh   # via a mirror
   deploy/billing-specs/fetch-tokenizers.sh -s SOURCES.tsv /some/other/dir          # elsewhere
   ```

   It downloads every `SOURCES.tsv` row from `$HF_ENDPOINT/<hf_repo>/resolve/<hf_commit>/<upstream_file>`
   (default `https://huggingface.co`; `HF_TOKEN` is sent as a bearer token when set), writes it to
   `<dest>/<local_file>` only when its sha256 equals the row's, keeps an existing file that already
   matches, and exits 1 if any row fails. The mirror is not trusted; the sha256 is.
3. Configure the Builder:

   ```yaml
   billing_check:
     enabled: true
     spec_dir: /opt/nexus/deploy/billing-specs   # or NEXUS_BILLING_SPEC_DIR
     hf_hub_cache: /root/.cache/huggingface/hub  # optional, or NEXUS_BILLING_HF_HUB_CACHE
   ```

   Instead of step 2, a host that already has the models in a Hugging Face hub cache can set
   `hf_hub_cache`: a profile whose tokenizer is not in `spec_dir` is read from
   `<hf_hub_cache>/models--<owner>--<name>/snapshots/<hf_revision>/tokenizer.json` (and
   `tokenizer_config.json`), the copy `huggingface_hub` / vLLM download. Only a copy that hashes to the
   spec's pin is used.
4. Check the startup log: `loaded billing template specs` with `count` (6 profiles here: 5 launch
   profiles; `unregistered/` is not loaded) and `skipped` 0. Every skipped profile is logged as a
   warning `billingcheck: skipped billing template spec` with the reason (`missing`,
   `sha256 mismatch (file sha256:...)`). A skipped profile has no spec: its orders are
   RULE_UNCOVERED, never accused.

## Loading rules

- Only `*.spec.json` files directly in `spec_dir` are loaded. Subdirectories, tokenizer files, this
  README, `SOURCES.tsv` and the fetch script are not read as specs.
- A spec file that fails to load is skipped with a warning; the Builder still starts.
- Every profile carries its `model_id`. A profile without `model_id` is skipped unless it is marked
  `"default": true`; none of the files here is a default.
- `unregistered/` holds the Qwen3.5-9B-FP8 spec, whose `model_id` is a placeholder. Once the model is
  registered, set the real `model_id`, move the spec (and its two fetched files) up, and move its
  rows in `SOURCES.tsv` to the new paths.
- Paths in a spec (`tokenizer_json_path`, `tokenizer_config_path`) are relative to the spec file's
  directory.
- A profile that sets `tokenizer_sha256` loads only a tokenizer.json whose bytes hash to it, from its
  `tokenizer_json_path` or else the hub cache snapshot of `hf_repo` @ `hf_revision` (a 40-hex commit).
  A missing file or a different hash skips the profile. A pinned profile loads a tokenizer_config.json
  only when it pins one with `tokenizer_config_sha256` (a `tokenizer_config_path` without it skips the
  profile); an unpinned sibling `tokenizer_config.json` is never picked up.

## Profiles

| Spec | Profiles (`model_id@profile_version`) | `prompt_template_overhead_tokens` |
|---|---|---:|
| `qwen3-8b.spec.json` | Qwen3-8B `0xa641d6e4…5c63@1` | 64 |
| `qwen3.8-27b-fp8.spec.json` | Qwen3.8-27B-FP8 `0x758471e7…2e12@1`, `0xf5977e82…99e1@2`; Huihui-Qwen3.8-27B-abliterated-FP8 `0xc5bc2c53…c8ea@2` | 160 |
| `qwen3.5-4b-fp8-dynamic.spec.json` | Qwen3.5-4B-FP8-dynamic `0x7fbc9b67…bc45@1` | 120 |
| `unregistered/qwen3.5-9b-fp8-dynamic.spec.json` | placeholder `UNREGISTERED-RedHatAI/Qwen3.5-9B-FP8-dynamic@1` | 120 |

### Prompt-token allowance (operators read this)

The prompt-token upper bound is `input bytes + allowance + image allowance`. The allowance used for a
profile is **the larger of** the spec's `prompt_template_overhead_tokens` and the Builder's
`billing_check.prompt_template_overhead_tokens` (default 64). So the spec can only raise it, and
**raising the Builder-wide value widens the bound of every profile**, including those whose spec sets
less (e.g. setting 200 makes Qwen3-8B's allowance 200 instead of 64). Leave the Builder-wide value at
its default unless every profile needs more.

Measured need (TOKSPEC, 2026-12-14): Qwen3.8 up to 136 tokens over the payload bytes for one minimal
tool (its template also inserts a ~45-token reasoning-effort system prompt), Qwen3.5 up to 98.

Requests with tool definitions or tool-call history: tool rendering grows with the request (about 3
tokens per tool-call argument in the history), so the input side of such a request is checked against
a loose hard bound instead of the byte bound:
`upper bound + tool JSON bytes + 256` (tool JSON bytes: the raw byte length of the tool definitions,
tool calls, tool-role messages and Responses function-call items in the order input; for an input
over 2 MiB, which the Builder only scans, the whole input's byte length; 256: the template's fixed
tool preamble, `dispatch.ToolHardBoundPreambleTokens`). Within the hard bound the input side is
VERIFIED (the order is VERIFIED when its output side verifies too); above it the report is
SUSPECTED_MISMATCH (`prompt_tokens_exceeds_tool_hard_bound`). Over-reporting inside the hard bound is
accepted on purpose: prompt tokens are not priced, and under V1 a RULE_UNCOVERED order is billing
pending with a mandatory audit, which common tool requests must not all consume. Measured
2026-12-14: one parameterless tool (`{"type":"function","function":{"name":"f"}}`) puts Qwen3.8 167
tokens over the payload bytes (above its 160 allowance, well within the hard bound) and Qwen3.5 129
(above 120).

Stop tokens equal the manifest's `eos_token_ids`; reasoning and tool parsers equal the manifest's
(`qwen3@1` + `hermes@1` for Qwen3-8B, `qwen3@1` + `qwen3_coder@1` with `starts_in_reasoning_block` for
Qwen3.5/3.8). Note: the Qwen3.5-4B manifest lists only 248044 as EOS (not `<|im_end|>` 248046); the
spec follows the manifest and must change with it.

## Sources and hashes

`SOURCES.tsv` has one row per file to fetch (`local_file`, `hf_repo`, `hf_commit`, `upstream_file`,
`sha256`, `manifest_pinned_sha256`, `spec_file`, `profiles`). The spec files pin the same values
(`tokenizer_sha256`, `tokenizer_config_sha256`, `hf_repo`, `hf_revision`);
`internal/billingcheck` `TestDeployedBillingSpecsLoad` checks that they agree on every test run, and
with `NEXUS_BILLING_TOKENIZER_DIR=<dir with the fetched files>` also loads the specs against them.

| local_file | Upstream (repo @ commit, file) | Size (bytes) | sha256 | Pinned by |
|---|---|---:|---|---|
| `qwen3-8b.tokenizer.json` | Qwen/Qwen3-8B @ b968826d9c46dd6066d109eabc6255188de91218 `tokenizer.json` | 11,422,654 | aeb13307a71acd8fe81861d94ad54ab689df773318809eed3cbe794b4492dae4 | manifest |
| `qwen3.8-27b-fp8.tokenizer.json` | Qwen/Qwen3.8-27B-FP8 @ 017b9c7af6b5689d5dd426a76e0bc077eb5ca20a `tokenizer.json` | 12,809,320 | 0997f410c57a1f4e53b09e4be8f4a172d90edd9564368fb0847030937229b9f3 | manifest |
| `qwen3.5-4b-fp8-dynamic.tokenizer.json` | RedHatAI/Qwen3.5-4B-FP8-dynamic @ 397b7ba47a99b3221ebfc0cfc5a279118cb733ad `tokenizer.json` | 19,989,343 | 87a7830d63fcf43bf241c3c5242e96e62dd3fdc29224ca26fed8ea333db72de4 | manifest |
| `unregistered/qwen3.5-9b-fp8-dynamic.tokenizer.json` | RedHatAI/Qwen3.5-9B-FP8-dynamic @ b7b02b9b0e128b5961be3226ce85d71cd52a94a7 `tokenizer.json` | 12,807,982 | 5f9e4d4901a92b997e463c1f46055088b6cca5ca61a6522d1b9f64c4bb81cb42 | SOURCES (no manifest) |
| `unregistered/qwen3.5-9b-fp8-dynamic.tokenizer_config.json` | RedHatAI/Qwen3.5-9B-FP8-dynamic @ b7b02b9b0e128b5961be3226ce85d71cd52a94a7 `tokenizer_config.json` | 16,710 | 316230d6a809701f4db5ea8f8fc862bc3a6f3229c937c174e674ff3ca0a64ac8 | SOURCES (no manifest) |

The registered models' tokenizer.json hashes equal the hashes their manifests pin. The 9B model is
not registered, so nothing on chain pins its files: its two hashes are the ones recorded from the
upstream repository at that commit (TOKSPEC, 2026-12-14). Its `tokenizer_config.json` is pinned
because it lists seven audio special tokens (248070-248076) that its tokenizer.json lacks; the
launch specs do not use a tokenizer_config.json (their two files list the same added tokens).

Huihui-Qwen3.8-27B-abliterated-FP8's manifest pins the same tokenizer.json (and chat template) as
Qwen3.8-27B-FP8, so its profile is fetched from `Qwen/Qwen3.8-27B-FP8` (its own Hugging Face repo was
not reachable); the sha256 is what binds it.

The other upstream files (tokenizer_config, chat template, generation_config, config) of each model
are recorded by sha256 in each spec's `_source`. The spec files are authored here (from TOKSPEC
`specs/`, plus `prompt_template_overhead_tokens`, the pins and, for the 9B, `tokenizer_config_path`).
