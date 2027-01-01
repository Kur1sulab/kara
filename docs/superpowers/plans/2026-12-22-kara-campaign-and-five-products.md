# Kara Campaign Orchestration and Five-Product Adapters Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a resumable, evidence-first Kara campaign workflow and connect four read-only product adapters without changing existing CLI behavior or turning Kara into a remote-command/C2 executor.

**Architecture:** Kara gains an offline campaign state machine behind the existing `scan --workflow campaign` entry. It reuses `ScanManager`, `Ingestor`, `verify`, `chain`, and `report`; it persists append-only events plus an atomic evidence manifest, then derives attack paths and a report. The other products exchange local, schema-validated files only: Jianwei exports Kara scope, AT Field consumes evidence summaries, Ukiyo compares lab receipts, and Maixu projects campaign state.

**Tech Stack:** Python 3 standard library, existing Kara Go engine, SQLite, JSON/JSONL, existing Go services, Ukiyo Python/Node replay UI, Lance TypeScript/Next.js.

**Spec:** `/Users/xu./tools/kara/docs/superpowers/specs/2026-12-22-kara-campaign-orchestration-design.md`

## Global Constraints

- Preserve existing `scan/list/verify/bench` CLI parameters and default behavior; `--workflow` is additive.
- Kara runtime remains local/offline except requests to explicit targets; no third-party APIs, downloads, or remote command execution.
- Default campaign profile never imports post-exploit/C2 receipts; `local-lab` accepts only schema-validated synthetic lab receipt bundles with hashes.
- Target response content cannot create goals or actions; `next_step`, `hint`, and similar content is quarantined as evidence metadata.
- No arbitrary remote shell, persistence, covert channel, bulk credential attack, lateral movement, or evasion implementation.
- Do not add third-party dependencies, modify protected dirty files, CHANGELOG, dist, shared registries, or product version sources in child tasks.
- Child agents do not commit, push, merge, tag, or start resident services.
- Every write path is atomic and fail-closed for symlink/hardlink/input-output aliasing.
- Every state-changing behavior has a success and reverse/failure test; runner exit codes and test counts must be captured.

## Review Focus

- A resumed campaign must not rerun completed stages, overwrite raw evidence, or silently convert an interrupted/blocked stage into success.
- WAF blocked, timeout, DNS failure, parser failure, and no-finding must remain distinct from `refuted` and `not_vulnerable`.
- A malformed or synthetic receipt must never enter the default campaign or be presented as a real target finding.
- Attack-path `confirmed_paths` must require validated evidence on every edge; inferred and dead-end paths must stay visibly separate.
- Report totals must be derived from state/manifest/findings and remain consistent after a second export.
- Existing dirty files in Jianwei/Kara and shared registries in AT Field/Maixu must remain untouched by child work.

---

### Task 1: Kara campaign contract and atomic state core

**Files:**
- Create: `/Users/xu./tools/kara/vc/campaign.py`
- Create: `/Users/xu./tools/kara/tests/test_campaign.py`
- Modify: `/Users/xu./tools/kara/vc/paths.py` only if an existing path helper is required; preserve old return values
- Test fixtures: `/Users/xu./tools/kara/tests/fixtures/campaign/`

**Interfaces:**
- `CampaignSpec.from_targets(targets, *, profile="default", budget=None, data_nature="synthetic_lab") -> CampaignSpec`
- `Campaign.create(root: str, spec: CampaignSpec) -> Campaign`
- `Campaign.load(root: str) -> Campaign`
- `Campaign.transition(stage: str, status: str, *, reason: str = "", metrics: dict | None = None) -> None`
- `Campaign.append_event(kind: str, payload: dict) -> str`
- `EvidenceManifest.add(path: str, *, source: str, observed_at: str, data_nature: str) -> dict`
- `EvidenceManifest.verify() -> dict`
- `Campaign.resume_stage() -> str | None`
- JSON schema fields must include `schema`, `campaign_id`, `profile`, `data_nature`, `targets`, `budget`, `stage`, `status`, `stop_reason`, `created_at`, `updated_at`.

- [ ] Write failing tests for first creation, valid stage transitions, illegal backward transitions, append-only event numbering, and atomic state recovery after an injected replace failure.
- [ ] Write failing tests for manifest hash/size verification, missing file rejection, symlink/hardlink alias rejection, synthetic data-nature requirement, and resume selecting the first incomplete stage.
- [ ] Run `~/.hermes/venvs/skills/bin/python3 -m pytest tests/test_campaign.py -q`; expected RED must be from missing campaign behavior, not import/path errors.
- [ ] Implement standard-library-only models, JSON serialization, same-directory temp writes, flush/fsync, atomic replace, and fail-closed path checks.
- [ ] Add tests for idempotent `load()`, duplicate event rejection, corrupt JSON rejection, and preserving the last valid state after a failed write.
- [ ] Run focused tests, then `~/.hermes/venvs/skills/bin/python3 -m pytest tests/test_campaign.py tests/test_pipeline.py tests/test_verify.py -q` and `python3 tools/check_offline.py`.

### Task 2: Kara campaign runner, CLI wiring, and evidence-first report

**Files:**
- Modify: `/Users/xu./tools/kara/vc/cli.py`
- Modify: `/Users/xu./tools/kara/vc/report.py`
- Modify: `/Users/xu./tools/kara/vc/chain.py` only for read-only graph serialization helpers
- Create: `/Users/xu./tools/kara/vc/campaign_runner.py`
- Create: `/Users/xu./tools/kara/tests/test_campaign_runner.py`
- Create: `/Users/xu./tools/kara/tests/fixtures/mock_campaign_target.py`

**Interfaces:**
- `run_campaign(ctx, args) -> int` remains a CLI handler receiving the existing `(ctx, args)` pair.
- `CampaignRunner(ctx, spec).run(resume: bool = False) -> dict` returns `campaign_dir`, `state`, `manifest`, `finding_counts`, `path_counts`, `report_path`.
- Add only additive parser flags: `scan --workflow {campaign}`; `scan --scope FILE`; `scan --profile {default,local-lab}`; `scan --resume DIR`; `scan --campaign-budget-seconds N`.
- Existing `kara scan` without `--workflow` must execute the current code path byte-for-byte in behavior.
- Report must include stage table, real target count, request/run counts from scan jobs, evidence manifest status, finding state counts, attack-path counts, blocked/uncertain counts, and explicit lab receipt section.

- [ ] Write a failing CLI test proving `scan` without `--workflow` does not instantiate the campaign runner.
- [ ] Write failing runner tests for stage order, budget stop, target timeout, WAF-blocked preservation, resume after interruption, and no-finding report with an explicit non-safety conclusion.
- [ ] Write a fixture test where the target returns a prompt-like `next_step` field; assert it is quarantined in events and never becomes a new stage/target.
- [ ] Run focused tests and confirm RED for missing parser/runner behavior.
- [ ] Implement the runner by invoking existing `ScanManager.start`, polling existing job status, calling existing ingest/verify paths, and writing only local campaign artifacts; do not introduce a second HTTP client.
- [ ] Add read-only graph construction that emits `confirmed_paths`, `inferred_paths`, `dead_ends`, and truncation metadata; require evidence IDs for confirmed edges.
- [ ] Extend `report.render` with campaign metadata while preserving existing `render()` callers and output sections.
- [ ] Run `~/.hermes/venvs/skills/bin/python3 -m pytest tests/test_campaign.py tests/test_campaign_runner.py tests/test_chain_live.py tests/test_offline_and_report.py -q` and `python3 tools/check_offline.py`.
- [ ] Run the real local fixture: `kara scan -t localhost:18099 --workflow campaign --profile default --campaign-budget-seconds 60`; stop it, resume it, reload `state.json`, verify `manifest.json`, `attack-paths.json`, and `report.md` totals programmatically.

### Task 3: Kara lab receipt adapter and post-exploitation evidence boundary

**Files:**
- Create: `/Users/xu./tools/kara/vc/receipts.py`
- Create: `/Users/xu./tools/kara/tests/test_receipts.py`
- Create: `/Users/xu./tools/kara/tests/fixtures/receipts/valid-lab-receipt.json`
- Create: `/Users/xu./tools/kara/tests/fixtures/receipts/invalid-real-receipt.json`
- Modify: `/Users/xu./tools/kara/vc/campaign_runner.py` only to call receipt validation/import
- Modify: `/Users/xu./tools/kara/vc/report.py` only to render receipt status

**Interfaces:**
- `ReceiptBundle.load(path: str) -> ReceiptBundle`
- `ReceiptBundle.validate(*, profile: str) -> ValidationResult`
- `ReceiptBundle.attach(campaign: Campaign) -> list[dict]`
- Required fields: `schema="kara.lab-receipt/v1"`, `data_nature="synthetic_lab"`, `source="lab_adapter"`, `bundle_sha256`, `observed_at`, `host_alias`, `session_alias`, `steps[]`, `evidence[]`, `executed=false`.
- `steps[].command` is descriptive evidence text only; it is never executed by Kara. The adapter must reject executable instructions disguised as a receipt field and reject `executed=true`.

- [ ] Write failing tests for missing schema, wrong data nature, missing hash, hash mismatch, `executed=true`, unknown fields that alter semantics, and a valid receipt attaching only after campaign profile is `local-lab`.
- [ ] Run focused tests and confirm the invalid bundles fail closed.
- [ ] Implement schema validation, canonical JSON hashing, immutable evidence copy, and report linkage to receipt IDs.
- [ ] Add a negative test proving default profile ignores/rejects a valid lab receipt without mutating campaign state.
- [ ] Run focused tests plus the whole Python suite and offline gate.
- [ ] Run a real fixture smoke that imports the valid receipt, verifies `executed=false`, and shows the report labels it `synthetic_lab` rather than a real post-exploitation result.

### Task 4: Jianwei Kara scope export

**Files:**
- Create: `/Users/xu./tools/diting/engine-go/serve/scope_export.go` (or the existing read-only export package selected after inspection)
- Create: `/Users/xu./tools/diting/engine-go/serve/scope_export_test.go`
- Modify: `/Users/xu./tools/diting/engine-go/serve/serve.go` only to register a read-only export route if the existing CLI contract requires it
- Do not modify: `/Users/xu./tools/diting/README.md`, `/Users/xu./tools/diting/diting`, version/registry files

**Interfaces:**
- `ExportKaraScope(input LedgerSnapshot, now time.Time) (KaraScope, error)`
- Output schema: `schema="kara.scope/v1"`, `data_nature`, `generated_at`, `assets[]` with asset key, host/port, protocol, fingerprint, evidence IDs, first/last observed.
- Omit assets missing a stable evidence reference; represent unknown timestamps as explicit empty/unknown fields, never fabricate now.

- [ ] Write failing tests for stable asset ordering, duplicate host:port merging, missing evidence preservation as `unknown`, and exact schema/data-nature fields.
- [ ] Run focused Go tests and confirm RED.
- [ ] Implement read-only conversion from the existing ledger/answer structures; no active requests and no external source calls.
- [ ] Add a CLI/API smoke using a local ledger fixture and parse the output with Kara's scope parser fixture.
- [ ] Run the repository's Go test/vet/build entrance and `git diff --check`; independently verify frozen dirty files were not modified.

### Task 5: AT Field campaign evidence summary adapter

**Files:**
- Create: `/Users/xu./aegis/go/internal/campaign/evidence.go`
- Create: `/Users/xu./aegis/go/internal/campaign/evidence_test.go`
- Modify: the smallest existing read-only diagnostic path needed to expose the summary; no Python root changes

**Interfaces:**
- `LoadKaraEvidenceManifest(path string) (EvidenceSummary, error)`
- `EvidenceSummary` must retain `data_nature`, `campaign_id`, `verified_count`, `uncertain_count`, `blocked_count`, `last_error`, and evidence hash status.
- Bad hash, missing file, or synthetic/real mismatch returns a visible diagnostic error and never marks the collector healthy.

- [ ] Write failing tests for valid manifest, hash mismatch, missing evidence, synthetic label propagation, and recovery after a subsequent valid load.
- [ ] Run focused Go tests and confirm RED.
- [ ] Implement read-only import with path containment and hash verification, preserving the existing collector health semantics.
- [ ] Add a diagnostic smoke using a temporary campaign manifest and assert JSON/answer output distinguishes persistence/collector/campaign evidence states.
- [ ] Run full Go tests, race-focused tests, build/vet, JS syntax checks, and `git diff --check`.

### Task 6: Ukiyo lab receipt DuelCompare

**Files:**
- Modify: `/Users/xu./tools/ukiyo/ukiyo_capsule.py`
- Modify: `/Users/xu./tools/ukiyo/ukiyo.py`
- Modify: `/Users/xu./tools/ukiyo/replay_ui/replay.js`
- Modify: `/Users/xu./tools/ukiyo/replay_ui/replay.css`
- Test: existing Python/Node replay tests plus a focused compare test
- Preserve: honeypot/decoy service behavior and all `executed=false` semantics

**Interfaces:**
- `compare_receipts(left: dict, right: dict) -> dict` returns `schema="ukiyo.duel-compare/v1"`, `left`, `right`, `alignment`.
- CLI `compare --left FILE --right FILE --output FILE` writes JSON atomically.
- Compare output must retain raw quoted text, action quotes, adoption state, and trace references; it may not emit a total score or “safe” badge.

- [ ] Write failing tests for same-fact alignment, mismatched IDs, empty chain, schema failure, raw quote preservation, and `executed` remaining false.
- [ ] Run focused Python/Node tests and confirm RED.
- [ ] Implement offline compare and replay UI rendering with explicit empty/error states.
- [ ] Run full Ukiyo selftests, unittest, Node tests, audit, and `git diff --check`.
- [ ] Run a local compare fixture and parse output to verify both sides remain complete and no action is executed.

### Task 7: Maixu campaign timeline projection

**Files:**
- Create: `/Users/xu./tools/platforms/lance/web/src/lib/campaignTimeline.ts`
- Create: `/Users/xu./tools/platforms/lance/web/src/lib/campaignTimeline.test.ts`
- Modify: the existing operations overview component only to render the timeline from this helper
- Do not modify: root action registry, shared i18n registry, CHANGELOG, or backend execution code

**Interfaces:**
- `buildCampaignTimeline(snapshot: CampaignSnapshot): CampaignTimelineEntry[]`
- Inputs are local/fixture snapshots with stage, event, gate, evidence, budget, and stop reason fields.
- Output must preserve `budget_steps=0`, distinguish `blocked/uncertain/verified`, and keep evidence provenance IDs.

- [ ] Write failing tests for stage ordering, zero budget preservation, blocked vs verified distinction, missing evidence, and deterministic sorting.
- [ ] Run focused Vitest and confirm RED.
- [ ] Implement pure projection helper and real overview wiring without hardcoded counts.
- [ ] Run Vitest, tsc, i18n/preset checks, root/nested Go tests as required by the repo, and `git diff --check`.
- [ ] Run the UI fixture smoke and assert timeline text/values come from the fixture snapshot.

### Task 8: Main-controller integration and independent verification

**Files:**
- Modify: `/Users/xu./tools/kara/docs/superpowers/specs/2026-12-22-kara-campaign-orchestration-design.md` only for resolved decisions
- Create: `/Users/xu./hermes-wiki/audits/2026-12-22-five-product-campaign-upgrade.md`
- Create: `/Users/xu./hermes-wiki/projects/2026-12-22-kara-campaign-upgrade.md`
- Modify: `/Users/xu./hermes-wiki/projects/BACKLOG.md` by appending a concise, evidence-backed entry

- [ ] Independently inspect every child diff, protected dirty file mtime, and changed path list; do not trust child summaries.
- [ ] Run Kara Python unit suite with the fixed skills Python, Go full suite/vet/build, offline gate, and campaign local fixture/resume smoke.
- [ ] Run Jianwei, AT Field, Ukiyo, and Maixu repository-specific full gates; record exact commands, exit codes, test totals, and pre-existing failures separately.
- [ ] Verify all campaign artifacts: `scope.json`, `state.json`, `events.jsonl`, `evidence/manifest.json`, `findings.json`, `attack-paths.json`, and `report.md`; recompute every SHA-256 and count.
- [ ] Run negative checks for target prompt injection quarantine, malformed receipts, WAF blocked state, timeout state, and symlink/hardlink aliasing.
- [ ] Write the audit and backlog entries with 实测/推演 separated, list remaining gaps, and leave all repositories uncommitted unless哥哥 explicitly requests PR/release.

## Integration Order

1. Implement and review Tasks 1–3 in Kara first; Kara contract is the file interface consumed by the adapters.
2. Dispatch Tasks 4–7 in parallel after the contract fixtures exist; each adapter owns disjoint paths.
3. Main controller performs Task 8 independently and does not treat a child summary as evidence.
4. No commit, push, merge, tag, or release in this wave.
