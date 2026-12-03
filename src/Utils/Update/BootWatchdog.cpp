#include "BootWatchdog.h"

#include "Utils/Logging/Log.h"

#include <windows.h>

#include <filesystem>
#include <fstream>
#include <ios>
#include <string>
#include <system_error>

namespace BootWatchdog {

namespace {

std::string MarkerPath(const std::string& selfDllPath) { return selfDllPath + ".initpending"; }
std::string BackupPath(const std::string& selfDllPath) { return selfDllPath + ".old"; }
std::string ParkedPath(const std::string& selfDllPath) { return selfDllPath + ".bad"; }
std::string StagedPath(const std::string& selfDllPath) { return selfDllPath + ".new"; }

bool Exists(const std::string& path)
{
    std::error_code errorCode;
    return std::filesystem::exists(path, errorCode);
}

void RemoveQuietly(const std::string& path)
{
    if (Exists(path) && DeleteFileA(path.c_str()) != 0) {
        LOG_INFO("BootWatchdog: removed {}", path);
    }
}

} // namespace

void RollbackIfPreviousInitCrashed(const std::string& selfDllPath)
{
    const std::string marker = MarkerPath(selfDllPath);
    if (!Exists(marker)) {
        return;
    }

    LOG_WARN("BootWatchdog: init-pending marker present — previous session died during init");
    const std::string backup = BackupPath(selfDllPath);
    if (!Exists(backup)) {
        LOG_ERROR("BootWatchdog: crash detected but no backup available; cannot roll back");
        RemoveQuietly(marker);
        return;
    }

    // Park the crashing DLL, restore the backup. Both renames are single metadata
    // operations (NTFS) — they complete or not at all. The currently running code is
    // still the broken build for this session; the NEXT start uses the restored one.
    const std::string parked = ParkedPath(selfDllPath);
    if (MoveFileExA(selfDllPath.c_str(), parked.c_str(), MOVEFILE_REPLACE_EXISTING) == 0) {
        LOG_ERROR("BootWatchdog: could not park broken DLL (error={}); rollback aborted", GetLastError());
        RemoveQuietly(marker);
        return;
    }
    if (MoveFileExA(backup.c_str(), selfDllPath.c_str(), MOVEFILE_REPLACE_EXISTING) == 0) {
        LOG_ERROR("BootWatchdog: could not restore backup (error={}); unparking", GetLastError());
        MoveFileExA(parked.c_str(), selfDllPath.c_str(), MOVEFILE_REPLACE_EXISTING);
        RemoveQuietly(marker);
        return;
    }

    LOG_WARN("BootWatchdog: ROLLBACK complete — previous version restored, applies next start");
    RemoveQuietly(marker);
}

void MarkInitPending(const std::string& selfDllPath)
{
    const std::string marker = MarkerPath(selfDllPath);
    std::ofstream ofs(marker, std::ios::trunc);
    if (!ofs) {
        LOG_WARN("BootWatchdog: could not write init-pending marker — crash detection disabled this boot");
        return;
    }
    // Content is diagnostic-only; presence is the signal.
    ofs << "init in progress — if this file exists at boot, the previous session died mid-init\n";
    ofs.flush();
}

void ClearInitPending(const std::string& selfDllPath)
{
    RemoveQuietly(MarkerPath(selfDllPath));
}

void CommitInitComplete(const std::string& selfDllPath)
{
    RemoveQuietly(MarkerPath(selfDllPath));
    RemoveQuietly(BackupPath(selfDllPath));
    RemoveQuietly(StagedPath(selfDllPath));
    RemoveQuietly(ParkedPath(selfDllPath));
}

} // namespace BootWatchdog
