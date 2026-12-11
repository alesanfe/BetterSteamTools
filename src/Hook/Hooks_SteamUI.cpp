#include "Hooks_SteamUI.h"
#include "Hooks_Package.h"
#include "HookManager.h"
#include "HookMacros.h"
#include "dllmain.h"
#include "steam_messages.pb.h"
#include "Utils/HookSupport/VehCommon.h"
#include "Utils/SteamMetadata/PatternLoader.h"
#include "Utils/SteamMetadata/SteamDiagnostics.h"
#include "OSTPlatform/include/Detour.h"
#include "Steam/Enums.h"
#include "Steam/Structs.h"
#include "Steam/Types.h"
#include "Utils/Config/LuaConfig.h"
#include "Utils/Logging/Log.h"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <mutex>
#include <set>
#include <string.h>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <wchar.h>
#include <windows.h>

namespace
{
    using namespace std::chrono_literals;
    constexpr int  kMaxRetry      = 500;
    constexpr auto kRetryInterval = 10ms;

    static std::string_view ExtractFileName(std::string_view path) {
        const size_t pos = path.find_last_of("\\/");
        return (pos == std::string_view::npos) ? path : path.substr(pos + 1);
    }

    static std::wstring_view ExtractFileNameW(std::wstring_view path) {
        const size_t pos = path.find_last_of(L"\\/");
        return (pos == std::wstring_view::npos) ? path : path.substr(pos + 1);
    }

    static bool IsSteamClientPath(const char* path) {
        if (!path) {
            return false;
        }
        std::string_view fn = ExtractFileName(path);
        switch (fn.size()) {
        case 17: return _strnicmp(fn.data(), "steamclient64.dll", 17) == 0;
        case 15: return _strnicmp(fn.data(), "steamclient.dll", 15) == 0;
        case 13: return _strnicmp(fn.data(), "steamclient64", 13) == 0;
        case 11: return _strnicmp(fn.data(), "steamclient", 11) == 0;
        default: return false;
        }
    }

    static bool IsSteamClientPathW(const wchar_t* path) {
        if (!path) {
            return false;
        }
        std::wstring_view fn = ExtractFileNameW(path);
        switch (fn.size()) {
        case 17: return _wcsnicmp(fn.data(), L"steamclient64.dll", 17) == 0;
        case 15: return _wcsnicmp(fn.data(), L"steamclient.dll", 15) == 0;
        case 13: return _wcsnicmp(fn.data(), L"steamclient64", 13) == 0;
        case 11: return _wcsnicmp(fn.data(), L"steamclient", 11) == 0;
        default: return false;
        }
    }

    // Original pointers for system module lookup APIs. While the diversion
    // module is active, callers asking for "steamclient64.dll" are handed the
    // loaded copy (client_hModule) instead of the untouched original.
    static decltype(&GetModuleHandleA)   oGetModuleHandleA   = &GetModuleHandleA;
    static decltype(&GetModuleHandleW)   oGetModuleHandleW   = &GetModuleHandleW;
    static decltype(&GetModuleHandleExA) oGetModuleHandleExA = &GetModuleHandleExA;
    static decltype(&GetModuleHandleExW) oGetModuleHandleExW = &GetModuleHandleExW;

    HMODULE WINAPI hkGetModuleHandleA(LPCSTR lpModuleName)
    {
        if (client_hModule && IsSteamClientPath(lpModuleName)) {
            return reinterpret_cast<HMODULE>(client_hModule);
        }
        return oGetModuleHandleA(lpModuleName);
    }

    HMODULE WINAPI hkGetModuleHandleW(LPCWSTR lpModuleName)
    {
        if (client_hModule && IsSteamClientPathW(lpModuleName)) {
            return reinterpret_cast<HMODULE>(client_hModule);
        }
        return oGetModuleHandleW(lpModuleName);
    }

    BOOL WINAPI hkGetModuleHandleExA(DWORD dwFlags, LPCSTR lpModuleName, HMODULE* phModule)
    {
        if (client_hModule && !(dwFlags & GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS) &&
            IsSteamClientPath(lpModuleName))
        {
            if (!phModule) {
                SetLastError(ERROR_INVALID_PARAMETER);
                return FALSE;
            }
            if ((dwFlags & GET_MODULE_HANDLE_EX_FLAG_PIN) &&
                (dwFlags & GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT))
            {
                SetLastError(ERROR_INVALID_PARAMETER);
                return FALSE;
            }
            if (!(dwFlags & GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT)) {
                HMODULE dummy = nullptr;
                if (!oGetModuleHandleExA((dwFlags & GET_MODULE_HANDLE_EX_FLAG_PIN) | GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                                         reinterpret_cast<LPCSTR>(client_hModule), &dummy))
                {
                    *phModule = nullptr;
                    return FALSE;
                }
            }
            *phModule = reinterpret_cast<HMODULE>(client_hModule);
            return TRUE;
        }
        return oGetModuleHandleExA(dwFlags, lpModuleName, phModule);
    }

    BOOL WINAPI hkGetModuleHandleExW(DWORD dwFlags, LPCWSTR lpModuleName, HMODULE* phModule)
    {
        if (client_hModule && !(dwFlags & GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS) &&
            IsSteamClientPathW(lpModuleName))
        {
            if (!phModule) {
                SetLastError(ERROR_INVALID_PARAMETER);
                return FALSE;
            }
            if ((dwFlags & GET_MODULE_HANDLE_EX_FLAG_PIN) &&
                (dwFlags & GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT))
            {
                SetLastError(ERROR_INVALID_PARAMETER);
                return FALSE;
            }
            if (!(dwFlags & GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT)) {
                HMODULE dummy = nullptr;
                if (!oGetModuleHandleExW((dwFlags & GET_MODULE_HANDLE_EX_FLAG_PIN) | GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                                         reinterpret_cast<LPCWSTR>(client_hModule), &dummy))
                {
                    *phModule = nullptr;
                    return FALSE;
                }
            }
            *phModule = reinterpret_cast<HMODULE>(client_hModule);
            return TRUE;
        }
        return oGetModuleHandleExW(dwFlags, lpModuleName, phModule);
    }

    // SteamUI loads its client module through this function. While the
    // diversion module is active the load is answered with the already-loaded
    // copy, so SteamUI and the hook shim agree on one client module. Waits
    // (bounded) for hook installation so this can never race the init thread.
    HOOK_FUNC(LoadModuleWithPath, void*, const char* path, bool flags)
    {
        LOG_STEAMUI_INFO("LoadModuleWithPath called with path: {}, flags: {}",
                         path ? path : "(null)", flags);

        const bool isSteamClient = IsSteamClientPath(path);

        if (isSteamClient) {
            bool logged = false;
            for (int i = 0; i < kMaxRetry && !g_HooksInstalled.load(std::memory_order_acquire); ++i) {
                if (!logged) {
                    LOG_STEAMUI_DEBUG("LoadModuleWithPath: waiting for hooks to be installed...");
                    logged = true;
                }
                std::this_thread::sleep_for(kRetryInterval);
            }
        }

        void* h = oLoadModuleWithPath(path, flags);

        if (isSteamClient) {
            if (!g_HooksInstalled.load(std::memory_order_acquire)) {
                LOG_STEAMUI_WARN("LoadModuleWithPath: hooks initialization timed out after {} ms, aborting diversion",
                                 kMaxRetry * static_cast<int>(kRetryInterval.count()));
                return h;
            }

            if (client_hModule) {
                if (g_IsDiversionActive.load(std::memory_order_acquire)) {
                    LOG_STEAMUI_INFO("LoadModuleWithPath: diverted {} (original {:p}) -> diversion {:p}",
                                     path ? path : "steamclient64.dll", h, static_cast<void*>(client_hModule));
                } else {
                    LOG_STEAMUI_INFO("LoadModuleWithPath: returned fallback steamclient64.dll ({:p})",
                                     static_cast<void*>(client_hModule));
                }
                return client_hModule;
            }
        }

        return h;
    }

    RESOLVE_FUNC(RepeatedFieldUint32_Add, void, void* field, const uint32* value);

    CAPTURE_THIS_FUNC(GetAppByID, CSteamApp*, g_pController,void* pThis, AppId_t appId, bool bCreate);
    CAPTURE_THIS_FUNC(MarkAppChange,void*,g_pAppChangeSource,void* pThis,AppId_t appId, EAppChangeFlags changeFlags);

    // Make a CSteamApp look owned. Library visibility is driven by
    // OwnershipFlags: the removal path clears it to drop an app, so the
    // addition path must set it or uninstalled lua apps never appear.
    constexpr uint32 kActiveLicenseMask =
        k_EAppOwnershipFlags_OwnsLicense |
        k_EAppOwnershipFlags_FreeLicense |
        k_EAppOwnershipFlags_SharedLicense;

    inline void ApplyFakeOwnership(CSteamApp* pApp, AppId_t appId)
    {
        if ((pApp->OwnershipFlags & k_EAppOwnershipFlags_LicenseLocked) != 0)
        {
            pApp->OwnershipFlags = static_cast<EAppOwnershipFlags>(
                pApp->OwnershipFlags & ~k_EAppOwnershipFlags_LicenseLocked);
        }
        if ((pApp->OwnershipFlags & kActiveLicenseMask) == 0)
        {
            pApp->OwnershipFlags = static_cast<EAppOwnershipFlags>(
                pApp->OwnershipFlags |
                k_EAppOwnershipFlags_OwnsLicense |
                k_EAppOwnershipFlags_LicensePermanent);
        }
        const uint32_t purchaseTime = LuaConfig::GetPurchaseTime(appId);
        if (purchaseTime != 0) {
            pApp->PurchasedTime = purchaseTime;
        }
    }

    // Apps currently downloading/updating (AppStateFlags UpdateRunning/Started).
    // Maintained here on the UI thread; read from other threads under the lock.
    std::mutex g_activeDlMutex;
    std::unordered_set<AppId_t> g_activeDl;

    HOOK_FUNC(FillInAppOverview, void *, void *pThis, void *pAppOverview, CSteamApp *pApp)
    {
        if (pApp)
        {
            // Track whether this app is actively downloading, so the manifest
            // path can tell a real user download from a background scheduled
            // update. UpdateRunning|UpdateStarted = a download is actually going.
            const bool active = (pApp->AppStateFlags &
                (k_EAppStateUpdateRunning | k_EAppStateUpdateStarted)) != 0;
            {
                const std::scoped_lock<std::mutex> lock{g_activeDlMutex};
                if (active) {
                    g_activeDl.insert(pApp->nAppID);
                }
                else {
                    g_activeDl.erase(pApp->nAppID);
                }
            }

            if (LuaConfig::HasDepot(pApp->nAppID, false))
            {
                ApplyFakeOwnership(pApp, pApp->nAppID);
                LOG_STEAMUI_TRACE("FillInAppOverview: forced ownership for appId={} flags=0x{:X} purchased={}",
                                  pApp->nAppID, static_cast<uint32>(pApp->OwnershipFlags), pApp->PurchasedTime);
            }
        }
        return oFillInAppOverview(pThis, pAppOverview, pApp);
    }

    // Apps to drop from the library: queued off-thread, marked on the UI thread.
    // g_hasPendingRemovals lets the per-frame hook skip the lock when idle.
    std::mutex g_removalMutex;
    std::atomic<bool> g_hasPendingRemovals{false};
    std::vector<AppId_t> g_pendingRemovals;
    std::unordered_set<AppId_t> g_removedAppIds;

    // Additions are queued off-thread (license injection runs on a Steam
    // thread) and applied on the UI thread. appinfo builds CSteamApp entries
    // asynchronously after injection, so an app that is missing from that table
    // is re-queued for a bounded grace period instead of being dropped.
    std::atomic<bool> g_hasPendingAdditions{false};
    std::vector<AppId_t> g_pendingAdditions;
    std::unordered_map<AppId_t, std::chrono::steady_clock::time_point> g_additionFirstSeen;
    constexpr auto kAdditionGracePeriod = std::chrono::seconds(30);
    // At most this many additions are pushed per frame so a large lua set does
    // not stall the UI thread.
    constexpr size_t kMaxAdditionsPerFrame = 64;

    // ── Depot-config re-eval (instant-complete self-heal) ──────────────────────
    // When BuildDepotDependency hands Steam an unusable config (empty or all
    // zero-gid), its guard fails the call and queues the app here. On the UI
    // thread we fire MarkAppChange(AppInfoOrConfig) so Steam rebuilds the config
    // once appinfo has settled — automating the manual "retry download" that
    // fixes it. Throttled + capped so a persistently-unbuildable app (manifest
    // genuinely missing) can't spin forever; it then just stays uninstalled, the
    // same as today's fallback.
    std::mutex                        g_reevalMutex;
    std::set<AppId_t>                 g_pendingReeval;
    std::unordered_map<AppId_t, int>  g_reevalAttempts;
    std::chrono::steady_clock::time_point g_lastReeval{};
    constexpr int  kMaxReeval      = 8;
    constexpr auto kReevalInterval = std::chrono::seconds(3);

    void DrainAdditions()
    {
        std::vector<AppId_t> batch;
        {
            const std::scoped_lock<std::mutex> lock{g_removalMutex};
            if (g_pendingAdditions.empty()) {
                g_hasPendingAdditions.store(false, std::memory_order_release);
                return;
            }
            const size_t batchSize = (std::min)(g_pendingAdditions.size(), kMaxAdditionsPerFrame);
            const auto batchEnd = std::next(g_pendingAdditions.begin(), static_cast<std::ptrdiff_t>(batchSize));
            batch.assign(g_pendingAdditions.begin(), batchEnd);
            g_pendingAdditions.erase(g_pendingAdditions.begin(), batchEnd);
        }

        const auto now = std::chrono::steady_clock::now();
        size_t pushed = 0;
        size_t retry = 0;
        size_t gaveUp = 0;
        for (AppId_t appId : batch)
        {
            // Only touch apps steamui already knows (its CSteamApp table is
            // built from appinfo). Never bCreate: that creates empty entries
            // without appinfo and was the crash source this channel avoids.
            CSteamApp* steamApp = oGetAppByID(g_pController, appId, false);
            if (steamApp == nullptr)
            {
                const std::scoped_lock<std::mutex> lock{g_removalMutex};
                const auto firstSeen = g_additionFirstSeen.find(appId);
                if (firstSeen == g_additionFirstSeen.end())
                {
                    g_additionFirstSeen.emplace(appId, now);
                    g_pendingAdditions.push_back(appId);
                    ++retry;
                }
                else if (now - firstSeen->second < kAdditionGracePeriod)
                {
                    g_pendingAdditions.push_back(appId);
                    ++retry;
                }
                else
                {
                    LOG_STEAMUI_WARN("RunFrame: appId {} still not in appinfo after {}s, giving up "
                                     "(not an app id, or appinfo never loaded it)",
                                     appId,
                                     std::chrono::duration_cast<std::chrono::seconds>(
                                         now - firstSeen->second).count());
                    g_additionFirstSeen.erase(firstSeen);
                    ++gaveUp;
                }
                continue;
            }

            {
                const std::scoped_lock<std::mutex> lock{g_removalMutex};
                g_additionFirstSeen.erase(appId);
            }
            ApplyFakeOwnership(steamApp, appId);
            // AddedOrCreated is "this app just appeared"; AppInfoOrConfig only
            // updates an existing entry and leaves newly added uninstalled apps
            // invisible.
            oMarkAppChange(g_pAppChangeSource, appId, EAppChangeFlags::AddedOrCreated);
            ++pushed;
        }

        size_t remaining = 0;
        {
            // Keep the atomic in the same critical section: QueueAdditions can
            // race this drain from the file-watcher thread.
            const std::scoped_lock<std::mutex> lock{g_removalMutex};
            remaining = g_pendingAdditions.size();
            g_hasPendingAdditions.store(remaining != 0, std::memory_order_release);
        }

        if (pushed != 0 || gaveUp != 0) {
            LOG_STEAMUI_INFO("RunFrame: pushed {} app(s) into the library overview "
                             "({} queued for retry, {} gave up, {} pending)",
                             pushed, retry, gaveUp, remaining);
        } else if (retry != 0) {
            LOG_STEAMUI_DEBUG("RunFrame: appinfo not ready, {} app(s) queued for retry ({} pending)",
                              retry, remaining);
        }
    }

    // A full rebuild never lists removed_appid for apps still in the map
    // so re-assert our set after the snapshot is built.
    HOOK_FUNC(BuildCompleteAppOverviewChange, void, void *pController,
              CAppOverview_Change *pChange, void *optionalCallbackSlot)
    {
        oBuildCompleteAppOverviewChange(pController, pChange, optionalCallbackSlot);
        const std::scoped_lock<std::mutex> lock{g_removalMutex};
        if (g_removedAppIds.empty()) {
            return;
        }

        // Clear only after this batch was actually appended. Keeping removed
        // ids forever makes every later full rebuild carry a removal marker,
        // which causes Steam to ignore additions in the same change set.
        if (pChange != nullptr && oRepeatedFieldUint32_Add != nullptr)
        {
            auto* field = pChange->mutable_removed_appid();
            for (AppId_t appId : g_removedAppIds) {
                oRepeatedFieldUint32_Add(field, &appId);
            }
            LOG_STEAMUI_DEBUG("BuildCompleteAppOverviewChange: appended and cleared {} removed_appid entries",
                              g_removedAppIds.size());
            g_removedAppIds.clear();
        }
    }

    // Clearing ownership makes ShouldShowAppInLibrary() false (delta drops it,
    // the full snapshot skips it); MarkAppChange triggers the flush.
    HOOK_FUNC(CSteamUIAppControllerRunFrame, void *, void *pController)
    {
        if (CAPTURE_READY(GetAppByID) && CAPTURE_READY(MarkAppChange))
        {
            if (g_hasPendingAdditions.load(std::memory_order_acquire)) {
                DrainAdditions();
            }

            if (g_hasPendingRemovals.load(std::memory_order_acquire))
            {
                std::vector<AppId_t> draining;
                {
                    const std::scoped_lock<std::mutex> lock{g_removalMutex};
                    draining.swap(g_pendingRemovals);
                    g_hasPendingRemovals.store(false, std::memory_order_release);
                }
                if (!draining.empty())
                {
                    std::vector<AppId_t> uninstalledAppIds;
                    for (AppId_t appId : draining)
                    {
                        if (LuaConfig::IsOwned(appId) || Hooks_Package::HasValidLicense(appId))
                        {
                            LOG_STEAMUI_DEBUG("RunFrame: appId {} still has a real license, skipping removal", appId);
                            continue;
                        }
                        CSteamApp* steamApp = oGetAppByID(g_pController, appId, false);
                        if (steamApp != nullptr)
                        {
                            // Only remove from the library if it's not already uninstalled
                            steamApp->OwnershipFlags = k_EAppOwnershipFlags_None;
                            if (steamApp->AppStateFlags == k_EAppStateUninstalled) {
                                uninstalledAppIds.push_back(appId);
                            }

                            // MarkAppChange must only run after pApp is known:
                            // notifying for an app still absent from CSteamApp
                            // can hit steamui's uninitialized-entry assert.
                            oMarkAppChange(g_pAppChangeSource, appId, EAppChangeFlags::AppInfoOrConfig);
                        }
                    }
                    if (!uninstalledAppIds.empty()) {
                        const std::scoped_lock<std::mutex> lock{g_removalMutex};
                        for (AppId_t appId : uninstalledAppIds) {
                            g_removedAppIds.insert(appId);
                        }
                    }
                }
            }

            // Self-heal: re-eval apps whose depot config came back unusable.
            // Throttled so each MarkAppChange has a few seconds to let appinfo
            // settle before the guard can re-queue the app.
            const auto now = std::chrono::steady_clock::now();
            if (now - g_lastReeval >= kReevalInterval)
            {
                std::vector<AppId_t> reeval;
                {
                    const std::scoped_lock<std::mutex> lock{g_reevalMutex};
                    for (AppId_t appId : g_pendingReeval) {
                        if (g_reevalAttempts[appId] < kMaxReeval) {
                            reeval.push_back(appId);
                        }
                    }
                    // Clear the queue; a still-bad app is re-queued by the guard,
                    // a capped-out one is intentionally dropped.
                    g_pendingReeval.clear();
                }
                for (AppId_t appId : reeval)
                {
                    int attempt;
                    {
                        const std::scoped_lock<std::mutex> lock{g_reevalMutex};
                        attempt = ++g_reevalAttempts[appId];
                    }
                    oMarkAppChange(g_pAppChangeSource, appId, EAppChangeFlags::AppInfoOrConfig);
                    LOG_STEAMUI_DEBUG("[reeval] MarkAppChange app {} (attempt {}/{})",
                                      appId, attempt, kMaxReeval);
                }
                if (!reeval.empty()) {
                    g_lastReeval = now;
                }
            }
        }
        return oCSteamUIAppControllerRunFrame(pController);
    }
}

namespace Hooks_SteamUI
{
    static bool g_systemHooksAttached = false;

    void Install()
    {
        ARM_CAPTURE_U(GetAppByID);
        ARM_CAPTURE_U(MarkAppChange);

        RESOLVE_U(RepeatedFieldUint32_Add);

        // These functions have different signatures and must never share a hook
        // target. Bad metadata has mapped FillInAppOverview to the full-snapshot
        // builder, which passes a different third argument (not a CSteamApp).
        void* fillOverview = PatternLoader::FindPattern(ui_hModule, "FillInAppOverview");
        void* buildOverview = PatternLoader::FindPattern(ui_hModule, "BuildCompleteAppOverviewChange");
        const bool conflictingOverviewHooks = fillOverview != nullptr && fillOverview == buildOverview;
        if (conflictingOverviewHooks) {
            LOG_WARN("SteamUI: FillInAppOverview and BuildCompleteAppOverviewChange resolve to the same address; skipping the date-added hook");
            SteamDiagnostics::ShowWarning(
                "OpenSteamTool - Conflicting SteamUI Patterns",
                "FillInAppOverview and BuildCompleteAppOverviewChange resolve to the same address.\n\n"
                "The date-added hook is disabled for this session. Update the steamui patterns and restart Steam.\n\n"
                "Please report this at:\nhttps://github.com/madoiscool/BetterSteamTools/issues");
        }

        bool sysAttached = false;
        HOOK_BEGIN();
        INSTALL_HOOK_U(LoadModuleWithPath);
        if (!conflictingOverviewHooks) {
            INSTALL_HOOK_U(FillInAppOverview);
        }
        INSTALL_HOOK_U(BuildCompleteAppOverviewChange);
        INSTALL_HOOK_U(CSteamUIAppControllerRunFrame);

        // System module handle redirection for the diversion shadow module.
        // These are plain system detours, attached once and idempotently.
        if (!g_systemHooksAttached) {
            bool ok = true;
            if (!OSTPlatform::Detour::Attach(reinterpret_cast<void**>(&oGetModuleHandleA), reinterpret_cast<void*>(hkGetModuleHandleA))) {
                ok = false;
            }
            if (!OSTPlatform::Detour::Attach(reinterpret_cast<void**>(&oGetModuleHandleW), reinterpret_cast<void*>(hkGetModuleHandleW))) {
                ok = false;
            }
            if (!OSTPlatform::Detour::Attach(reinterpret_cast<void**>(&oGetModuleHandleExA), reinterpret_cast<void*>(hkGetModuleHandleExA))) {
                ok = false;
            }
            if (!OSTPlatform::Detour::Attach(reinterpret_cast<void**>(&oGetModuleHandleExW), reinterpret_cast<void*>(hkGetModuleHandleExW))) {
                ok = false;
            }
            if (ok) {
                sysAttached = true;
            } else {
                _ost_detour_transaction_ok_ = false;
            }
        }

        HOOK_END();
        if (sysAttached) {
            g_systemHooksAttached = true;
        }
    }

    void Uninstall()
    {
        // Queued additions/removals only make sense while this hook instance is
        // driving the UI thread; do not leak them into a hot-reloaded install.
        {
            const std::scoped_lock<std::mutex> lock{g_removalMutex};
            g_pendingAdditions.clear();
            g_additionFirstSeen.clear();
            g_pendingRemovals.clear();
            g_removedAppIds.clear();
        }
        g_hasPendingAdditions.store(false, std::memory_order_release);
        g_hasPendingRemovals.store(false, std::memory_order_release);

        bool sysDetached = false;
        UNHOOK_BEGIN();
        if (g_systemHooksAttached) {
            bool ok = true;
            if (!OSTPlatform::Detour::Detach(reinterpret_cast<void**>(&oGetModuleHandleA), reinterpret_cast<void*>(hkGetModuleHandleA))) {
                ok = false;
            }
            if (!OSTPlatform::Detour::Detach(reinterpret_cast<void**>(&oGetModuleHandleW), reinterpret_cast<void*>(hkGetModuleHandleW))) {
                ok = false;
            }
            if (!OSTPlatform::Detour::Detach(reinterpret_cast<void**>(&oGetModuleHandleExA), reinterpret_cast<void*>(hkGetModuleHandleExA))) {
                ok = false;
            }
            if (!OSTPlatform::Detour::Detach(reinterpret_cast<void**>(&oGetModuleHandleExW), reinterpret_cast<void*>(hkGetModuleHandleExW))) {
                ok = false;
            }
            if (ok) {
                sysDetached = true;
            } else {
                _ost_detour_transaction_ok_ = false;
            }
        }

        UNINSTALL_HOOK(LoadModuleWithPath);
        UNINSTALL_HOOK(FillInAppOverview);
        UNINSTALL_HOOK(BuildCompleteAppOverviewChange);
        UNINSTALL_HOOK(CSteamUIAppControllerRunFrame);
        UNHOOK_END();
        if (sysDetached) {
            g_systemHooksAttached = false;
        }
    }

    void QueueRemoval(AppId_t appId)
    {
        const std::scoped_lock<std::mutex> lock{g_removalMutex};
        // A lua removal also cancels a still-pending library addition.
        std::erase(g_pendingAdditions, appId);
        g_additionFirstSeen.erase(appId);
        g_hasPendingAdditions.store(!g_pendingAdditions.empty(), std::memory_order_release);
        g_pendingRemovals.push_back(appId);
        g_hasPendingRemovals.store(true, std::memory_order_release);
    }

    void CancelRemoval(AppId_t appId)
    {
        const std::scoped_lock<std::mutex> lock{g_removalMutex};
        std::erase(g_pendingRemovals, appId);
        g_removedAppIds.erase(appId);
        if (g_pendingRemovals.empty()) {
            g_hasPendingRemovals.store(false, std::memory_order_release);
        }
    }

    void QueueAdditions(const std::vector<AppId_t>& appIds)
    {
        if (appIds.empty()) {
            return;
        }
        const std::scoped_lock<std::mutex> lock{g_removalMutex};
        for (const AppId_t appId : appIds)
        {
            if (std::ranges::find(g_pendingAdditions, appId) == g_pendingAdditions.end()) {
                g_pendingAdditions.push_back(appId);
            }
            // Re-queueing restarts the appinfo grace window.
            g_additionFirstSeen.erase(appId);
            // An app queued for removal and added again is no longer a removal.
            std::erase(g_pendingRemovals, appId);
            g_removedAppIds.erase(appId);
        }
        g_hasPendingAdditions.store(true, std::memory_order_release);
        g_hasPendingRemovals.store(!g_pendingRemovals.empty(), std::memory_order_release);
        LOG_STEAMUI_INFO("QueueAdditions: {} id(s) queued, {} pending",
                         appIds.size(), g_pendingAdditions.size());
    }

    void QueueReeval(AppId_t appId)
    {
        const std::scoped_lock<std::mutex> lock{g_reevalMutex};
        g_pendingReeval.insert(appId);
    }

    size_t ActiveDownloadCount()
    {
        const std::scoped_lock<std::mutex> lock{g_activeDlMutex};
        return g_activeDl.size();
    }
}
