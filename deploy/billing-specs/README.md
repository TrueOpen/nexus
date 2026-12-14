# Billing check template specs

Per-model vocabulary and template specs for the Builder's off-chain billing check
(`internal/billingcheck`, loaded with `dispatch.LoadBillingTemplateSpecsFromDir` from wire).

## Use

```yaml
billing_check:
  enabled: true
  spec_dir: /opt/nexus/deploy/billing-specs   # or NEXUS_BILLING_SPEC_DIR
```

- Only `*.spec.json` files directly in `spec_dir` are loaded. Subdirectories, `*.tokenizer.json`,
  `*.tokenizer_config.json`, this README and `SOURCES.tsv` are not read as specs.
- A spec file that fails to load is skipped with a warning (`billingcheck: skipped billing template
  spec`); the Builder still starts and that file's profiles are RULE_UNCOVERED. The startup log line
  `loaded billing template specs` reports `count` and `skipped`.
- Every profile carries its `model_id`. A profile without `model_id` is skipped unless it is marked
  `"default": true`; none of the files here is a default.
- `unregistered/` is not loaded: it holds the Qwen3.5-9B-FP8 spec, whose `model_id` is a
  placeholder. Once the model is registered, set the real `model_id` and move its three files up.
- Paths in a spec (`tokenizer_json_path`, `tokenizer_config_path`) are relative to the spec file's
  directory.

## Profiles

| Spec | Profiles (`model_id@profile_version`) | `prompt_template_overhead_tokens` |
|---|---|---:|
| `qwen3-8b.spec.json` | Qwen3-8B `0xa641d6e4…5c63@1` | 64 |
| `qwen3.8-27b-fp8.spec.json` | Qwen3.8-27B-FP8 `0x758471e7…2e12@1`, `0xf5977e82…99e1@2`; Huihui-Qwen3.8-27B-abliterated-FP8 `0xc5bc2c53…c8ea@2` | 160 |
| `qwen3.5-4b-fp8-dynamic.spec.json` | Qwen3.5-4B-FP8-dynamic `0x7fbc9b67…bc45@1` | 120 |
| `unregistered/qwen3.5-9b-fp8-dynamic.spec.json` | placeholder `UNREGISTERED-RedHatAI/Qwen3.5-9B-FP8-dynamic@1` | 120 |

`prompt_template_overhead_tokens` replaces the Builder's 64-token default chat-template allowance in
the prompt-token upper bound (a larger `billing_check.prompt_template_overhead_tokens` still wins).
Measured need (TOKSPEC, 2026-12-14): Qwen3.8 up to 136 tokens over the payload bytes for one minimal
tool (its template also inserts a ~45-token reasoning-effort system prompt), Qwen3.5 up to 98.
Tool rendering grows with the request (about 3 tokens per tool-call argument in the history), so a
request carrying tool definitions or tool-call history whose prompt_tokens still exceed the bound is
RULE_UNCOVERED (`prompt_tokens_over_bound_with_tools`), never SUSPECTED_MISMATCH.

Stop tokens equal the manifest's `eos_token_ids`; reasoning and tool parsers equal the manifest's
(`qwen3@1` + `hermes@1` for Qwen3-8B, `qwen3@1` + `qwen3_coder@1` with `starts_in_reasoning_block` for
Qwen3.5/3.8). Note: the Qwen3.5-4B manifest lists only 248044 as EOS (not `<|im_end|>` 248046); the
spec follows the manifest and must change with it.

## Sources

Each `*.tokenizer.json` / `*.tokenizer_config.json` is the upstream file byte for byte. The other
upstream files (tokenizer_config, chat template, generation_config, config) are pinned by sha256 in
each spec's `_source` and in `SOURCES.tsv`.

| File | Upstream (repo @ commit) | Size (bytes) | sha256 |
|---|---|---:|---|
| `qwen3-8b.tokenizer.json` | Qwen/Qwen3-8B @ b968826d9c46dd6066d109eabc6255188de91218 `tokenizer.json` | 11,422,654 | aeb13307a71acd8fe81861d94ad54ab689df773318809eed3cbe794b4492dae4 |
| `qwen3.8-27b-fp8.tokenizer.json` | Qwen/Qwen3.8-27B-FP8 @ 017b9c7af6b5689d5dd426a76e0bc077eb5ca20a `tokenizer.json` | 12,809,320 | 0997f410c57a1f4e53b09e4be8f4a172d90edd9564368fb0847030937229b9f3 |
| `qwen3.5-4b-fp8-dynamic.tokenizer.json` | RedHatAI/Qwen3.5-4B-FP8-dynamic @ 397b7ba47a99b3221ebfc0cfc5a279118cb733ad `tokenizer.json` | 19,989,343 | 87a7830d63fcf43bf241c3c5242e96e62dd3fdc29224ca26fed8ea333db72de4 |
| `unregistered/qwen3.5-9b-fp8-dynamic.tokenizer.json` | RedHatAI/Qwen3.5-9B-FP8-dynamic @ b7b02b9b0e128b5961be3226ce85d71cd52a94a7 `tokenizer.json` | 12,807,982 | 5f9e4d4901a92b997e463c1f46055088b6cca5ca61a6522d1b9f64c4bb81cb42 |
| `unregistered/qwen3.5-9b-fp8-dynamic.tokenizer_config.json` | RedHatAI/Qwen3.5-9B-FP8-dynamic @ b7b02b9b0e128b5961be3226ce85d71cd52a94a7 `tokenizer_config.json` | 16,710 | 316230d6a809701f4db5ea8f8fc862bc3a6f3229c937c174e674ff3ca0a64ac8 |

The registered models' tokenizer.json hashes equal the hashes their manifests pin. Huihui-Qwen3.8's
manifest pins the same tokenizer.json and chat template as Qwen3.8-27B-FP8 (its Hugging Face repo was
not reachable). RedHatAI/Qwen3.5-9B-FP8-dynamic lists seven audio special tokens (248070-248076)
only in `tokenizer_config.json` (`added_tokens_decoder`), so its spec names that file
(`tokenizer_config_path`); for the other models the two files list the same added tokens.

The spec files are authored here (from TOKSPEC `specs/`, plus `prompt_template_overhead_tokens` and,
for the 9B, `tokenizer_config_path`); their sha256 at the time of writing:

| Spec | sha256 |
|---|---|
| `qwen3-8b.spec.json` | 2072f93f23d1a2d80e4b60ffbf3093ace500c3dedd520f3d67ec054a659b1cad |
| `qwen3.8-27b-fp8.spec.json` | 85687caac78fd1a9d7666251998064712bd80ae508431c9c335c960b08c6fd1c |
| `qwen3.5-4b-fp8-dynamic.spec.json` | 5abf220e24948602cc66fa970f9283a75e6421a1fd578948d18885116232a183 |
| `unregistered/qwen3.5-9b-fp8-dynamic.spec.json` | 81c4ffe8e8cc8c78d5e7da69529bcf968ac81c91f4029914e511adeecc705b2b |

`internal/billingcheck` `TestDeployedBillingSpecsLoad` loads this directory with the real loader on
every test run.
