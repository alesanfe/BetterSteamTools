#pragma once

// REL-008: boot-time rollback watchdog — see issue #5 for the full design.
//
// The updater (REL-004) guarantees staged bytes are intact, but an intact DLL can
// still be semantically broken and crash Steam during init. The watchdog detects
// that crash on the NEXT boot and restores the previous DLL before anything else
// runs:
//
//   boot:    marker exists → previous init died → rollback (.old → canonical)
//   init:    write marker
//   commit:  init completes → delete marker, consume backup and stray files
//
// Accepted limits (documented, not silently ignored): a DLL that cannot be loaded
// at all never runs this code; a crash in static initializers before the worker
// thread starts is likewise outside reach. Both are minimized by design — all
// risky work already runs on the worker thread where the watchdog lives.

#include <string>

namespace BootWatchdog {

// If the init-pending marker exists, the previous session died mid-init.
// Restores the .old backup into the canonical path when available and consumes
// the marker either way — the rollback fires at most once per backup, never loops.
void RollbackIfPreviousInitCrashed(const std::string& selfDllPath);

// Marks init as in-progress. Written AFTER the rollback check, deleted only by
// CommitInitComplete — its mere presence at boot is the crash signal.
void MarkInitPending(const std::string& selfDllPath);

// Init aborted cleanly (no crash — error path). Clears only the marker: a clean
// failure is not a crash and must not trigger rollback next boot. The backup is
// deliberately preserved — it is consumed only by a fully successful init.
void ClearInitPending(const std::string& selfDllPath);

// Init completed: the running DLL is proven good for this boot. Deletes the
// marker, consumes the backup (.old), drops stray staged (.new) and parked (.bad)
// files. This is the commit point of the transactional update — backups must
// survive until here, never deleted earlier.
void CommitInitComplete(const std::string& selfDllPath);

} // namespace BootWatchdog
