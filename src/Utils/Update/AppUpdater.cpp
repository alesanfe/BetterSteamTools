#include "AppUpdater.h"

#include "ManifestSignature.h"
#include "VersionCompare.h"
#include "OpenSteamToolBuildInfo.h"
#include "OSTPlatform/include/DynamicLibrary.h"
#include "OSTPlatform/include/Hash.h"
#include "OSTPlatform/include/Process.h"
#include "Utils/Logging/Log.h"
#include "Utils/SteamMetadata/Mirror.h"

#include <toml++/toml.hpp>

#include <windows.h>

#include <cctype>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>

namespace AppUpdater {

namespace {
    // Bounds for a sane framework DLL payload — guards against a truncated or hostile
    // response being written to disk. OpenSteamTool.dll is ~1 MB.
    constexpr size_t kMinDllBytes = 200 * 1024;
    constexpr size_t kMaxDllBytes = 8 * 1024 * 1024;

    constexpr const char* kPointerPath = "opensteamtool/latest.toml";

    bool EqualsIgnoreCase(std::string_view a, std::string_view b)
    {
        if (a.size() != b.size()) return false;
        for (size_t i = 0; i < a.size(); ++i) {
            if (std::tolower(static_cast<unsigned char>(a[i])) !=
                std::tolower(static_cast<unsigned char>(b[i])))
                return false;
        }
        return true;
    }

    std::string EscapeForPowerShellSingleQuoted(std::string s)
    {
        // Inside a PowerShell single-quoted string, ' is escaped by doubling it.
        for (size_t p = s.find('\''); p != std::string::npos; p = s.find('\'', p + 2))
            s.insert(p, 1, '\'');
        return s;
    }
} // namespace

CheckResult Check()
{
    CheckResult r;
    r.oldVersion = OPENSTEAMTOOL_VERSION;

    std::optional<std::string> body = Mirror::Fetch(kPointerPath);
    if (!body) {
        LOG_WARN("AppUpdater: {} unavailable from all mirrors", kPointerPath);
        return r;
    }

    toml::table tbl;
    try {
        tbl = toml::parse(*body);
    } catch (const toml::parse_error& e) {
        LOG_WARN("AppUpdater: latest.toml parse error: {}", e.description());
        return r;
    }

    const auto version = tbl["version"].value<std::string>();
    const auto path    = tbl["path"].value<std::string>();
    const auto sha     = tbl["sha256"].value<std::string>();
    if (!version || !path || !sha || version->empty() || path->empty() || sha->empty()) {
        LOG_WARN("AppUpdater: latest.toml missing version/path/sha256");
        return r;
    }

    // SEC-002: the manifest's own sha256 is self-referential — a compromised mirror could
    // serve both a fake DLL and its hash. The Ed25519 signature anchors trust in a public
    // key compiled into this DLL. Signing is live in the release pipeline since
    // v1.1.1-fork.3 — unsigned manifests are now rejected exactly like invalid ones.
    std::string minBstVersion;  // INT-002: hoisted out of the verification scope — the compat gate below needs it after the block closes
    {
        static std::once_flag selfTestOnce;
        std::call_once(selfTestOnce, [] { ManifestSignature::RunSharedVectorSelfTest(); });

        ManifestSignature::Fields mf;
        mf.schemaVersion = tbl["schemaVersion"].value<std::string>().value_or("");
        mf.version       = *version;
        mf.path          = *path;
        mf.sha256        = *sha;
        mf.keyId         = tbl["keyId"].value<std::string>().value_or("");
        mf.generatedAt   = tbl["generatedAt"].value<std::string>().value_or("");
        mf.expiresAt     = tbl["expiresAt"].value<std::string>().value_or("");
        mf.signature     = tbl["signature"].value<std::string>().value_or("");
        mf.minLuaToolsVersion = tbl["minLuaToolsVersion"].value<std::string>().value_or("");
        mf.minBstVersion      = tbl["minBstVersion"].value<std::string>().value_or("");
        minBstVersion         = mf.minBstVersion;

        const auto sigStatus = ManifestSignature::Verify(mf);
        if (sigStatus != ManifestSignature::Status::Valid) {
            LOG_WARN("AppUpdater: latest.toml rejected — signature {}",
                     ManifestSignature::ToString(sigStatus));
            return r;
        }
        if (sigStatus == ManifestSignature::Status::Valid)
            LOG_INFO("AppUpdater: manifest signature OK (keyId={})", mf.keyId);
    }

    r.newVersion = *version;
    r.dllRelPath = *path;
    r.sha256     = *sha;

    // INT-002 compat gate: never self-update into a build that declares it needs a
    // newer running component than this one. The field is inside the signed payload,
    // so a compromised mirror cannot strip it. Fails closed like the anti-downgrade
    // check: when either tag carries no ordering information we skip rather than guess —
    // same fallback policy as REL-005 below.
    if (!minBstVersion.empty()) {
        if (const auto cmp = VersionCompare::Compare(r.oldVersion, minBstVersion)) {
            if (*cmp < 0) {
                LOG_WARN("AppUpdater: update {} requires component >= {}, running {} — rejected",
                         r.newVersion, minBstVersion, r.oldVersion);
                return r;
            }
        }
    }

    if (r.newVersion == r.oldVersion) {
        LOG_INFO("AppUpdater: up to date (version {})", r.oldVersion);
        return r;
    }

    // REL-005 anti-downgrade: the running version is the anchor — anything that is
    // numerically older (or equal-but-differently-spelled) must not be staged, even
    // if validly signed and unexpired; a replayed old manifest is thereby useless.
    // Unparseable tags carry no ordering information — fall back to the legacy
    // "any difference means update" behavior rather than guess.
    if (const auto cmp = VersionCompare::Compare(r.newVersion, r.oldVersion)) {
        if (*cmp < 0) {
            LOG_WARN("AppUpdater: downgrade rejected ({} -> {})", r.oldVersion, r.newVersion);
            return r;
        }
        if (*cmp == 0) {
            LOG_INFO("AppUpdater: {} is numerically equal to running {}; skipping",
                     r.newVersion, r.oldVersion);
            return r;
        }
    }

    LOG_INFO("AppUpdater: update available {} -> {}", r.oldVersion, r.newVersion);
    r.updateAvailable = true;
    return r;
}

bool DownloadAndStage(const CheckResult& result, const std::string& selfDllPath)
{
    std::optional<std::string> download = Mirror::Fetch(result.dllRelPath);
    if (!download) {
        LOG_WARN("AppUpdater: DLL download failed for {}", result.dllRelPath);
        return false;
    }
    const std::string& body = *download;

    if (body.size() < kMinDllBytes || body.size() > kMaxDllBytes) {
        LOG_WARN("AppUpdater: rejected DLL (suspicious size {} bytes)", body.size());
        return false;
    }
    if (body.size() < 2 || body[0] != 'M' || body[1] != 'Z') {
        LOG_WARN("AppUpdater: rejected DLL (missing MZ header)");
        return false;
    }

    const std::string actual = OSTPlatform::Hash::Sha256OfBuffer(body.data(), body.size());
    if (actual.empty() || !EqualsIgnoreCase(actual, result.sha256)) {
        LOG_WARN("AppUpdater: SHA-256 mismatch (expected {}, got {})", result.sha256, actual);
        return false;
    }

    // Transactional staging (REL-004): the new DLL is written to a side file first,
    // flushed, and re-verified on disk BEFORE anything touches the canonical path.
    // A crash or power loss at any point before the final rename leaves the running
    // installation untouched — the canonical path never holds partial bytes.
    const std::string staged = selfDllPath + ".new";
    {
        std::ofstream ofs(staged, std::ios::binary | std::ios::trunc);
        if (!ofs) {
            LOG_WARN("AppUpdater: could not open {} for writing", staged);
            return false;
        }
        ofs.write(body.data(), static_cast<std::streamsize>(body.size()));
        ofs.flush();
        if (!ofs) {
            LOG_WARN("AppUpdater: write failed for {}", staged);
            ofs.close();
            DeleteFileA(staged.c_str());
            return false;
        }
    }

    // Verify what actually landed on disk — the in-memory buffer proves nothing
    // about the bytes NTFS persisted.
    {
        std::ifstream ifs(staged, std::ios::binary);
        std::string onDisk((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
        const std::string diskHash = OSTPlatform::Hash::Sha256OfBuffer(onDisk.data(), onDisk.size());
        if (!ifs || onDisk.size() != body.size() ||
            !EqualsIgnoreCase(diskHash, result.sha256)) {
            LOG_WARN("AppUpdater: staged file failed on-disk verification; aborting before swap");
            ifs.close();
            DeleteFileA(staged.c_str());
            return false;
        }
    }

    // The running DLL is write-locked while mapped, but NTFS allows renaming a loaded
    // image. Both renames below are single metadata operations: they either happen
    // completely or not at all, so no crash can produce a half-written canonical DLL.
    const std::string backup = selfDllPath + ".old";
    if (!MoveFileExA(selfDllPath.c_str(), backup.c_str(), MOVEFILE_REPLACE_EXISTING)) {
        LOG_WARN("AppUpdater: could not rename current DLL to backup (error={})", GetLastError());
        DeleteFileA(staged.c_str());
        return false;
    }

    if (!MoveFileExA(staged.c_str(), selfDllPath.c_str(), MOVEFILE_REPLACE_EXISTING)) {
        LOG_WARN("AppUpdater: could not move staged DLL into place (error={}); restoring backup",
                 GetLastError());
        MoveFileExA(backup.c_str(), selfDllPath.c_str(), MOVEFILE_REPLACE_EXISTING);
        DeleteFileA(staged.c_str());
        return false;
    }

    LOG_INFO("AppUpdater: staged {} ({} bytes); applies on next Steam start",
             selfDllPath, body.size());
    return true;
}

void RestartSteam()
{
    const std::filesystem::path steamExe = OSTPlatform::DynamicLibrary::GetMainExecutablePath();
    if (steamExe.empty()) {
        LOG_WARN("AppUpdater: steam.exe path unknown; cannot auto-restart");
        return;
    }

    const std::string exe = EscapeForPowerShellSingleQuoted(steamExe.string());
    // Detached, hidden PowerShell: graceful -shutdown, wait for every steam process to
    // exit (covers steamwebhelper), then relaunch.
    const std::string command =
        "powershell -NoProfile -WindowStyle Hidden -Command "
        "\"& '" + exe + "' -shutdown; "
        "Wait-Process -Name steam -Timeout 30 -ErrorAction SilentlyContinue; "
        "Start-Process '" + exe + "'\"";

    if (OSTPlatform::Process::LaunchDetachedHidden(command))
        LOG_INFO("AppUpdater: restart helper launched");
    else
        LOG_WARN("AppUpdater: restart helper failed to launch; "
                 "update applies on next manual Steam start");
}

} // namespace AppUpdater
