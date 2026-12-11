# AGENTS.md — operational knowledge for agent sessions

## Machine constraints (this dev box)
- **No local MSVC/clang toolchain** — C++ cannot be compiled locally. All compile
  verification happens in CI. Write code carefully and expect the CI compiler to be
  the first real check.
- Python 3 with `nacl` (PyNaCl) and `cryptography` available locally.
- `gh` CLI authenticated as `alesanfe`; git pushes need the token-in-URL form:
  `git push "https://x-access-token:$(gh auth token)@github.com/alesanfe/BetterSteamTools.git" main`

## Remotes
- `origin` = madoiscool/BetterSteamTools (upstream, read-only for us)
- `fork`  = alesanfe/BetterSteamTools — all work lands here on `main`

## CI quirks — read before debugging "CI didn't run"
- **Fork-level Actions suspension RESOLVED (2026-12-04)**: issue #2's root cause was
  GitHub's automatic fork suspension ("Workflows are not currently being run on this
  fork due to the scale of GitHub Actions usage") — not token/YAML/triggers. Re-enabled
  via the banner button (manual maintainer action required; no API exists). If CI
  silently stops again, check the repo Actions page for that banner FIRST.
  GitHub may re-suspend if usage scale stays high — static analysis (sequential
  clang-tidy, 15-20 min) is the expensive leg. Fallback remains:
  `gh workflow run ci.yml --repo alesanfe/BetterSteamTools` after pushing.
- Dispatching a new run CANCELS any in-progress run of the same workflow
  (concurrency cancel-in-progress — intended, CI-004).
- Runs take 5-25 min; Static analysis (sequential clang-tidy) is the long leg.
- Secrets: `RELEASE_PAT` exists (broad personal token — rotation to fine-grained
  pending, REL-007). `MANIFEST_SIGNING_KEY` does NOT exist yet — release falls back
  to unsigned manifest with a warning until it does (issue #4).

## Quality system (as of 2026-12-03)
- `.quality-baselines.json` — per-suite coverage floors (measured minus 2pt margin).
  The ratchet gate compares like-for-like; do not "fix" denominators without
  re-recording baselines in the same commit.
- Coverage XMLs include CRT/system headers in the denominator — known noise,
  stable over time, acceptable for a ratchet.
- clang-tidy: `CMAKE_CXX_CLANG_TIDY` must be set BEFORE any add_library or it
  silently applies only to later targets (issue #3 root cause — fixed).
  CI analyzes only `src/` TUs via compile_commands; `.deps` third-party excluded.
- Release reproducibility: `/Brepro` — artifact-vs-zip hashes verified bit-exact
  for v1.1.1-fork.2. Note this proves packaging integrity of ONE build; true
  independent-rebuild reproducibility has not been tested.

## Verification loop for code changes
1. push → 2. `gh workflow run ci.yml` → 3. wait 5-25 min →
4. `gh run view <id> --json jobs` → 5. artifacts: coverage-baseline, clang-tidy-report

## Update channel anatomy
- `updates` orphan branch holds `opensteamtool/latest.toml` (pointer) + versioned DLLs
- Mirror chain: raw.githubusercontent → jsDelivr → lua.tools (Mirror.cpp)
- latest.toml is mutable → jsDelivr cache purge step exists in main.yml
- Manifest signing: scripts/sign-manifest.py — verify mode tests against shared
  vectors at LuaTools repo `contracts/examples/manifest-signatures.json`

## Hook-adaptation commit discipline (convention, adopted from ZSteamTool's model)
Steam client updates WILL break hook signatures eventually. ZSteamTool survives this
by treating every adaptation as auditable history; we adopt the same convention:
- Every commit that re-adapts a hook/signature to a new Steam client build MUST say
  in its body: which component (steamclient/steamui/steam.exe), which signature or
  pattern changed, the evidence (old vs new bytes/disassembly reference), and the
  Steam client version it was adapted against.
- Signature-table updates record the client DLL SHA-256 they apply to — same model
  as our update-channel manifest hashes.
- A hook that cannot be located at runtime must fail loudly in logs, never silently
  no-op (silent no-ops masquerade as "feature broken" weeks later).
- When queueing/batching work against Steam-internal tables (appinfo, license updates),
  never discard entries on a null lookup — Steam builds those tables asynchronously
  after injection. Grace-period + bounded retry is the correct pattern; dropping is
  a data-loss bug (ZSteamTool v1.2.x timing issue: 160 queued ids discarded when
  injected at t+5s before steamui built CSteamApp). See docs/INJECTION-TIMING.md.

## Handoff state (2026-12-03 late)

Run 47168194050 in flight — validates: (1) fuzz_pattern_parser first-ever compile+run
(OPENSTEAMTOOL_BUILD_FUZZ, clang-cl -fsanitize=fuzzer,address — syntax UNVERIFIED, expect
possible link/flag failures; job is continue-on-error informative), (2) ratchet re-measure
after own-warning fixes in BootWatchdog + misc-include-cleaner.IgnoreHeaders for the Win32
umbrella (option semantics unverified — if warnings still >7820, either the IgnoreHeaders
key is wrong or remaining hits need NOLINT; check the lint log for exact lines),
(3) strict-signing updater compiling. If green: consider ratcheting baseline DOWN to the
new lower number (paydown is welcome). SEC-002 signing CLOSED (fork.3 published signed,
verified Valid). REL-004/005/008 implemented+compile-verified. User pending: REL-007
fine-grained PAT rotation (docs/rotate-release-pat.md, 2 min). Next big item: SEC-030
single-JSON-serialization refactor — deserves a dedicated session.
