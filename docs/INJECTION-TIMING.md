# Injection timing: grace + retry, never drop

Class of bug documented publicly by ZSteamTool's v1.2.x changelog (adapted here, not copied —
their code is GPL-3.0): the injector runs seconds after Steam starts, but Steam builds its
internal tables (appinfo cache, license state, steamui CSteamApp map) **asynchronously**. Any
hook batch that looks up entries in those tables and treats a null result as final will
silently discard real work. Their incident: injection at t+5s, 160 queued appids, every
`GetAppByID` returned null because steamui had not built the table yet — the batch was dropped
whole and never retried.

**The correct pattern is grace-period + bounded retry. Dropping on a null lookup is a data-loss
bug, because null here means "not yet", not "does not exist".**

## Where BST already applies it

`PendingAPICalls` (Hooks_IPC_ISteamUser/ISteamUtils): an encrypted-ticket async call that
completes before its correlation data is ready gets **re-pended** (`RecordEncryptedTicket`
after a failed `Take`) instead of dropped — the retry rides Steam's own callback redelivery.

## Known open site — license updates blocked on unresolved appinfo

`Hooks_Misc.cpp` `GetOrAddAppData` hook documents it: depot ids injected by Lua config often
have only placeholder appinfo, and `CClientAppManager_ProcessPendingLicenseUpdates` waits for
every AppIdVec entry to resolve before completing. The existing mitigation (force `skip_flag`)
is a workaround — it tells Steam to treat the id as known-unknown, i.e. it *abandons* resolution
rather than awaiting it. The hook is currently **disabled** (`// INSTALL_HOOK_C(GetOrAddAppData);`)
and alesanfe/BetterSteamTools#1 tracks the robust replacement.

The ZSteamTool-class replacement design, when someone implements it:

1. Hook the pending-license-update entry point rather than the appinfo getter.
2. When an injected id's appinfo is unresolved, **re-queue the update** with a bounded retry
   budget (e.g. exponential backoff 2s→30s, cap ~2 minutes — long enough for offline-mode
   placeholder resolution, short enough to not pin the client forever).
3. Only after the budget expires fall back to the skip_flag semantics — and log it loudly
   (a budget-expired drop is a real failure the user should see, unlike the silent table-race).
4. Success-path invariant: once appinfo resolves, exactly one license update completes —
   retry must be idempotent (Steam's own redelivery is, per the PendingAPICalls precedent).

## Implementation status (2026-12) — implemented, pending runtime verification

Implemented as designed, with one deliberate deviation:

- **Driver thread instead of hooking the entry point.** `LicenseRetryDriver`
  (Hooks_Package.cpp) re-triggers `MarkLicenseAsChanged`+`ProcessPendingLicenseUpdates`
  from a detached thread: backoff 2s→30s doubling, budget 2min, generation-counter
  supersede (same debounce pattern as Hooks_Manifest). Hooking
  `CClientAppManager_ProcessPendingLicenseUpdates` itself turned out unnecessary —
  re-triggering is externally driven and idempotent, so a new hook would only add
  surface. The appinfo getter hook is NOT the mechanism, satisfying the design's core point.
- **skip_flag fallback armed, not default.** `GetOrAddAppData` is installed again, but the
  layout-dependent write only happens after the budget expires — ids that resolve in time
  (the common case) never touch it. First skip per id logs WARN loudly.
- **No per-id completion detection** — impossible from outside; expiry is time-based.
  Documented in the driver comment.
- **Off-thread invocation risk acknowledged**: `ProcessPendingLicenseUpdates` now runs on
  our detached thread, not a Steam thread. Steamclient internals are globally locked in
  practice (the PendingAPICalls machinery already crosses threads), but this is exactly
  what the manual protocol must validate.

## Verification constraint (honest)

This cannot be compile-verified locally (no MSVC on the dev box) and cannot be runtime-tested
in CI at all — injection correctness requires a real Steam client. The implementation above is
therefore gated behind: (a) CI compile + clang-tidy, (b) manual test protocol against a real
Steam install with a debug build watching `ProcessPendingLicenseUpdates` logs. Do not merge an
implementation that only satisfies (a).
