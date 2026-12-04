# CVE detection rules for AI inference stacks

Static-analysis rules for sixteen already-patched CVEs in fast-moving AI infrastructure projects: C++ (llama.cpp / ggml), Go (Ollama, LocalAI) and Python (vLLM, SGLang, LMDeploy, LiteLLM). Each rule is tested against the pre-patch commit (the fix's parent) and the post-patch commit (the fix). It must fire on the first and stay silent on the second. This is defensive detection research on public, fixed bugs. There is no exploit code.

| CVE | Project | Lang | Class | Tool | Fix confirmed by advisory |
|---|---|---|---|---|---|
| CVE-2025-52566 | llama.cpp | C++ | int32 overflow of tokenizer result size | Semgrep | yes |
| CVE-2025-49847 | llama.cpp | C++ | size_t to int32 truncation in token_to_piece | Semgrep | yes |
| CVE-2025-53630 | llama.cpp | C++ | unchecked size_t accumulation in GGUF parser | Semgrep | yes |
| CVE-2024-37032 | Ollama | Go | path traversal via digest (taint, single function) | Semgrep | no |
| CVE-2024-45436 | Ollama | Go | zip slip | Semgrep | no |
| CVE-2025-24357 | vLLM | Python | torch.load without weights_only | Semgrep | no |
| CVE-2026-3989 | SGLang | Python | pickle.load of untrusted file | Semgrep and CodeQL | no |
| CVE-2024-2029 | LocalAI | Go | OS command injection via sh -c with file names | Semgrep | yes |
| CVE-2024-5182 | LocalAI | Go | path traversal via unvalidated model/backend fields | Semgrep | yes |
| CVE-2024-42479 | llama.cpp | C++ | RPC arbitrary memory write (set_tensor, no bounds check) | Semgrep | yes |
| CVE-2024-42478 | llama.cpp | C++ | RPC arbitrary memory read (get_tensor, no bounds check; same rule as CVE-2024-42479, not independent evidence) | Semgrep | yes |
| CVE-2026-27940 | llama.cpp | C++ | integer overflow in GGUF mem_size (bypass of CVE-2025-53630) | Semgrep | yes |
| CVE-2026-21869 | llama.cpp | C++ | negative client integer in context-shift loop | Semgrep | yes |
| CVE-2025-62164 | vLLM | Python | torch.load of prompt embeds without opt-in gate | Semgrep | yes |
| CVE-2025-66455 | LMDeploy | Python | pickle deserialization of ZMQ messages | Semgrep | yes |
| CVE-2026-59820 | LiteLLM | Python | zip entry path traversal in skill extraction | Semgrep | yes |

See [RESULTS.md](RESULTS.md) for the latest run and `cves/<CVE-ID>/README.md` for the advisory, SHAs and root cause of each.

## Layout

- `cves.json`: manifest (repo, pre/post SHAs, advisory and fix URLs, target files, tool).
- `cves/<CVE-ID>/`: `rule.yaml` (Semgrep), `query.ql` + `qlpack.yml` (CodeQL, CVE-2026-3989 only), `test.sh`, `README.md`.
- `scripts/fetch_sources.sh`: downloads pre/post tarballs from codeload.github.com into `work/<CVE-ID>/{pre,post}`.
- `scripts/run_tests.py`: runs all rules, asserts the pre/post expectation, writes `RESULTS.md`.
- `work/`, `.venv/`, `tools/` are git-ignored.

## Setup and run

```sh
python3 -m venv .venv && .venv/bin/pip install semgrep
# optional, for the CodeQL row: unpack the CodeQL CLI bundle into tools/codeql
bash scripts/fetch_sources.sh
python3 scripts/run_tests.py        # exit 0 only if every row passes; writes RESULTS.md
bash cves/CVE-2024-45436/test.sh    # a single CVE
```

The first CodeQL run builds Python databases of the SGLang trees (about 1.5 minutes each, cached in `work/codeql-db`). The harness sets a writable `HOME` for Semgrep (override with `TEST_HOME`).

## What a pass means

A CVE passes when its rule has at least one finding in the CVE's target files on the pre-patch tree and none there on the post-patch tree, and Semgrep reports no partial-parse error overlapping the fix site (`fix_regions` in `cves.json`, C++ rows; regions may be per variant and cover whole target functions). Rules run over the whole tree; findings in other files are reported as noise in `RESULTS.md` and do not affect pass/fail, so "silent on post-patch" means silent at the fixed sites, not across the whole tree. The `post_known_residual` exemption is pinned to a file, line number and full source line.

## Limitations

- The rules are tuned to the fixed pattern. They encode the guard that the fix added (for example the `INT32_MAX` check, the digest regex, the `HasPrefix` check, `weights_only=True`) and are silent once it appears. They are variant detectors for these bugs, not general scanners, and several are tied to specific function names (`GetBlobsPath`, `llama_vocab::tokenize`).
- Rule shapes: CVE-2025-53630 matches `ctx->size += ...` unless a preceding `SIZE_MAX - ctx->size < x` guard exists (a fix recognizer for that accumulation, it does not reason about other overflow sites). CVE-2024-45436 is a structural pattern: `os.Create`/`os.OpenFile` on `filepath.Join(base, f.Name)` inside a `range r.File` loop, silenced only by `strings.HasPrefix` on the same joined variable and base. CVE-2024-37032 is a taint rule bound to the single function `GetBlobsPath`, silenced only by `re.MatchString(digest)` on its parameter. CVE-2025-49847 is pinned to the `[=] (const char *, size_t) -> int32_t` lambda in `_try_copy` and will not match the same truncation in a normal function. CVE-2025-24357 flags `torch.load` unless `weights_only=True`, so an explicit `weights_only=False` is reported.
- Silence on the post-patch tree shows the rule recognizes the fix. It does not prove the rule finds unseen bugs.
- Tool coverage: CodeQL was used for one CVE (Python). CodeQL C++ and Go were not attempted because they need a compilable build and module downloads. No Clang Static Analyzer checker was written: the sandbox has clang 15 and clang-tidy but no `scan-build` or clang development headers needed for plugin checkers.
- Semgrep's C++ parser reports partial syntax errors on some llama.cpp files (for example raw strings). The harness fails a row if a parse error overlaps the declared fix region; parse errors elsewhere in a target file (for example raw strings at `llama-vocab.cpp` 300-620) are tolerated, so a rule could still miss code there.
- CVE-2025-24357: the fix commit left one `torch.load` call in `vllm/lora/models.py` unpatched. The rule flags it on the post-patch tree. It is recorded as a known residual (`post_known_residual` in `cves.json`) and shown separately in `RESULTS.md`, so that row is "0 findings at fixed sites, 1 genuine unpatched site", not a literal 0.
- Whole-tree noise on post-patch: CVE-2025-52566 flags 1 sibling unguarded copy in `tools/mtmd/mtmd.cpp`; the SGLang `pickle.load` rules flag 8 (Semgrep) and 11 (CodeQL) other sites, mostly trusted local files. These are leads, not confirmed vulnerabilities.
- Fix-commit attribution: for llama.cpp the GitHub advisories link the fix commits. The advisories for Ollama (CVE-2024-37032, CVE-2024-45436), vLLM (CVE-2025-24357) and SGLang (CVE-2026-3989) did not link commits. Those pairs were chosen by matching the diff against the advisory description and should be treated as high-confidence but not advisory-confirmed.

## Synthetic samples and manifest fields

Each Semgrep rule directory may ship `rule.<ext>` next to `rule.yaml`, annotated with `ruleid:` / `ok:` comments. `scripts/run_tests.py` runs `semgrep --test` on them and fails the run if any rule fails; `RESULTS.md` has a Synthetic column. Every sample set includes a vulnerable case, a guard on an unrelated variable (must still fire) and a correctly guarded case (must stay silent). Limits: the CVE-2024-37032 rule is bound to the function name `GetBlobsPath`, CVE-2025-49847 to the `_try_copy` lambda signature, and CVE-2025-52566 to `llama_vocab::tokenize`, so their samples reuse those shapes.

`cves.json` entries accept optional `fix_confirmed_by_advisory` (bool, false when the fix commit was matched by diff instead of linked by the advisory) and `noise_notes` (string, whole-tree noise), both shown in `RESULTS.md`.

## Batch 2 notes

- Added nine CVEs: LocalAI (CVE-2024-2029, CVE-2024-5182), llama.cpp (CVE-2024-42479, CVE-2024-42478, CVE-2026-27940, CVE-2026-21869), vLLM (CVE-2025-62164), LMDeploy (CVE-2025-66455) and LiteLLM (CVE-2026-59820). All use Semgrep. CVE-2024-42478 and CVE-2024-42479 share one fix commit (b72942fa) and the same rule logic; the rows differ by advisory.
- Substitutions: LocalAI, LMDeploy and LiteLLM stand in for the Ollama and SGLang CVEs originally suggested, because they had advisories with linkable fix commits. `git clone` of upstream is blocked in the sandbox, so sources come from codeload tarballs.
- Whole-tree noise: rules run over the entire tree, so findings outside the fixed files appear as noise in `RESULTS.md` and per-CVE `noise_notes`. They are leads, not confirmed bugs, and do not affect pass/fail.
- Caveats: CVE-2024-5182's advisory-named commit is titled "bump grpcio" but contains the Validate() change. CVE-2024-2029's post-patch still passes file names as ffmpeg argv elements (option injection), which the rule does not cover. CVE-2025-62164's rule flags `torch.load` in functions that never check an opt-in flag, so it is a fix recognizer.
- Clang Static Analyzer checkers were not built: the sandbox has no clang development headers or `scan-build`. CodeQL is used only for CVE-2026-3989.
