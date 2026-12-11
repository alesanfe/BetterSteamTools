#include "Hooks_Package.h"
#include "HookMacros.h"
#include "Hooks_SteamUI.h"
#include "dllmain.h"
#include "Utils/HookSupport/VehCommon.h"
#include "Utils/SteamMetadata/PatternLoader.h"
#include "OSTPlatform/include/Detour.h"
#include "OSTPlatform/include/Memory.h"
#include "OSTPlatform/include/Thread.h"
#include "Steam/Structs.h"
#include "Steam/Types.h"
#include "Utils/Config/LuaConfig.h"
#include "Utils/Logging/Log.h"
#include <windows.h>
#include <atomic>
#include <chrono>
#include <thread>
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <span>
#include <string>
#include <unordered_set>
#include <vector>

namespace {
    RESOLVE_FUNC(CUtlMemoryGrow,               void*, CUtlVector<AppId_t>*, int);
    RESOLVE_FUNC(MarkLicenseAsChanged,         int64, void*, uint32, bool);
    RESOLVE_FUNC(ProcessPendingLicenseUpdates, bool,  void*);

    CAPTURE_THIS_FUNC(GetPackageInfo, PackageInfo*,g_pCPackageInfo,void* pThis, uint32 packageId, uint64 accessToken);
    
    void* g_pCUser = nullptr;
    PackageInfo* g_pInjectedPackageInfo = nullptr;
    bool  g_licenseInitialized = false;
    bool  g_licenseRefreshPending = false;

    // App ids for which the last CheckAppOwnership result came from a real
    // package, not only from the injected package-0 license. CheckAppOwnership
    // runs on a Steam thread while ticket capture is queried from the network
    // thread, so the set is mutex-guarded.
    std::mutex g_validLicenseMutex;
    std::unordered_set<AppId_t> g_validLicenseApps;

    constexpr PackageId_t kInjectedPackageId = 0;
    constexpr uint64_t kInjectedPkgAccessToken = 10660652434190618804ull;
    constexpr uint32_t kDepotLicenseGateLogFirst = 5;
    constexpr uint32_t kDepotLicenseGateLogEvery = 100;

    HOOK_FUNC(DepotLicenseGate, bool, void* pUser, AppId_t depotId, AppId_t appId) { // NOLINT(cppcoreguidelines-avoid-non-const-global-variables)
        // Lua-configured ids include depot ids as well as app ids. Steam asks
        // this gate before some depot lists have been materialized, so letting
        // configured depots through here avoids rejecting them during that
        // startup window. Unconfigured ids keep Steam's original answer.
        if (LuaConfig::HasDepot(depotId, false)) {
            static std::atomic<uint32_t> logged{0};
            const uint32_t logCount = logged.fetch_add(1, std::memory_order_relaxed);
            if (logCount < kDepotLicenseGateLogFirst || logCount % kDepotLicenseGateLogEvery == 0) {
                LOG_PACKAGE_DEBUG("DepotLicenseGate: lua depot {} granted (app {})", depotId, appId);
            }
            return true;
        }
        return oDepotLicenseGate(pUser, depotId, appId);
    }

    // Resolve and validate DepotLicenseGate before hooking it. Unlike ordinary
    // hooks this symbol is optional: the default steam-monitor tables do not
    // currently publish it, while enriched third-party tables do. A bad or
    // absent entry must leave the feature disabled without producing the global
    // missing-signature popup.
    void* ResolveDepotLicenseGate() {
        void* address = PatternLoader::FindPattern(client_hModule, "DepotLicenseGate", false);
        if (address == nullptr) {
            LOG_PACKAGE_INFO("DepotLicenseGate: signature table has no entry; optional hook disabled");
            return nullptr;
        }

        const auto image = OSTPlatform::Memory::GetModuleImage(client_hModule);
        if (!image.has_value() || image->base == nullptr || image->size == 0) {
            LOG_PACKAGE_ERROR("DepotLicenseGate: GetModuleImage failed; optional hook disabled");
            return nullptr;
        }

        uint8_t* base = image->base;
        const size_t imageSize = image->size;
        const auto addressValue = reinterpret_cast<uintptr_t>(address); // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
        const auto baseValue = reinterpret_cast<uintptr_t>(base); // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
        if (addressValue < baseValue || addressValue - baseValue >= imageSize) {
            LOG_PACKAGE_ERROR("DepotLicenseGate: resolved address {} outside module image [{}..+0x{:X}]; optional hook disabled",
                              address, static_cast<const void*>(base), imageSize);
            return nullptr;
        }

        if (imageSize < sizeof(IMAGE_DOS_HEADER)) {
            LOG_PACKAGE_ERROR("DepotLicenseGate: module image too small for DOS header; optional hook disabled");
            return nullptr;
        }
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base); // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
            LOG_PACKAGE_ERROR("DepotLicenseGate: bad DOS signature; optional hook disabled");
            return nullptr;
        }

        const size_t ntOffset = static_cast<size_t>(dos->e_lfanew);
        if (ntOffset > imageSize || imageSize - ntOffset < sizeof(IMAGE_NT_HEADERS64)) {
            LOG_PACKAGE_ERROR("DepotLicenseGate: NT header outside module image; optional hook disabled");
            return nullptr;
        }
        const std::span<const uint8_t> imageBytes{base, imageSize};
        const auto* ntHeaders = reinterpret_cast<const IMAGE_NT_HEADERS64*>( // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
            imageBytes.subspan(ntOffset).data());
        if (ntHeaders->Signature != IMAGE_NT_SIGNATURE ||
            ntHeaders->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
            ntHeaders->OptionalHeader.SizeOfImage > imageSize) {
            LOG_PACKAGE_ERROR("DepotLicenseGate: malformed NT headers; optional hook disabled");
            return nullptr;
        }

        // Signature-table corruption or a stale RVA can land inside a random
        // byte sequence. RtlLookupFunctionEntry proves that the byte is exactly
        // a function entry in the module's unwind data; it is a cheap sanity
        // check before giving Detours an executable target.
        DWORD64 unwindImageBase = 0;
        PRUNTIME_FUNCTION runtimeFunction = RtlLookupFunctionEntry(
            static_cast<DWORD64>(addressValue), &unwindImageBase, nullptr);
        if (runtimeFunction == nullptr) {
            LOG_PACKAGE_ERROR("DepotLicenseGate: no unwind metadata at {}; optional hook disabled", address);
            return nullptr;
        }
        if (unwindImageBase != static_cast<DWORD64>(baseValue)) {
            LOG_PACKAGE_ERROR("DepotLicenseGate: unwind image base 0x{:X} != module base 0x{:X}; optional hook disabled",
                              static_cast<uint64_t>(unwindImageBase), static_cast<uint64_t>(baseValue));
            return nullptr;
        }
        if (runtimeFunction->BeginAddress >= imageSize ||
            addressValue != baseValue + runtimeFunction->BeginAddress) {
            LOG_PACKAGE_ERROR("DepotLicenseGate: resolved address is not an exact function entry "
                              "(begin RVA=0x{:X}); optional hook disabled",
                              runtimeFunction->BeginAddress);
            return nullptr;
        }

        MEMORY_BASIC_INFORMATION memoryInfo{};
        if (VirtualQuery(address, &memoryInfo, sizeof(memoryInfo)) == 0) {
            LOG_PACKAGE_ERROR("DepotLicenseGate: VirtualQuery failed (error={}); optional hook disabled", GetLastError());
            return nullptr;
        }
        const DWORD protect = memoryInfo.Protect & 0xFF;
        const bool executable = memoryInfo.State == MEM_COMMIT &&
            (protect == PAGE_EXECUTE || protect == PAGE_EXECUTE_READ ||
             protect == PAGE_EXECUTE_READWRITE || protect == PAGE_EXECUTE_WRITECOPY);
        if (!executable) {
            LOG_PACKAGE_ERROR("DepotLicenseGate: target memory not executable (state=0x{:X} protect=0x{:X}); optional hook disabled",
                              memoryInfo.State, memoryInfo.Protect);
            return nullptr;
        }

        LOG_PACKAGE_INFO("DepotLicenseGate: resolved at {} in steamclient image base {}",
                         address, static_cast<const void*>(base));
        return address;
    }

    bool MarkLicenseAsChangedAndProcessUpdates() {
        if (!g_pCUser || !oMarkLicenseAsChanged || !oProcessPendingLicenseUpdates) {
            LOG_PACKAGE_WARN("MarkLicenseAsChangedAndProcessUpdates: dependencies not ready, skipping");
            return false;
        }
        oMarkLicenseAsChanged(g_pCUser, kInjectedPackageId, true);
        oProcessPendingLicenseUpdates(g_pCUser);
        LOG_PACKAGE_DEBUG("MarkLicenseAsChangedAndProcessUpdates: marked package {} as changed and processed updates", kInjectedPackageId);
        return true;
    }

    void TryProcessPendingLicenseRefresh() {
        if (!g_licenseRefreshPending)
            return;
        if (MarkLicenseAsChangedAndProcessUpdates())
            g_licenseRefreshPending = false;
    }

    // ── License-retry driver (issue #1, docs/INJECTION-TIMING.md) ─────────────────────────
    //
    // ProcessPendingLicenseUpdates does not complete for injected ids whose appinfo is still
    // a placeholder — in offline mode that resolution is asynchronous, so the FIRST trigger
    // almost always lands too early. Null/unresolved here means "not yet", never "never":
    // the correct pattern is bounded grace+retry, relying on the processing being idempotent
    // (same invariant as the PendingAPICalls re-pend precedent). Only when the budget expires
    // does the layout-dependent skip_flag fallback arm — as a loud last resort, not the default.
    std::atomic<uint64_t> g_licenseRetryGen{0};
    std::atomic<bool>     g_licenseRetryExpired{false};

    constexpr auto kLicenseRetryInitial   = std::chrono::seconds(2);
    constexpr auto kLicenseRetryMax       = std::chrono::seconds(30);
    constexpr auto kLicenseRetryBudget    = std::chrono::minutes(2);

    void LicenseRetryDriver(uint64_t gen) {
        const auto deadline = std::chrono::steady_clock::now() + kLicenseRetryBudget;
        auto delay = kLicenseRetryInitial;
        while (std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(delay);
            // A newer injection window started meanwhile — its own waiter owns the retry now.
            if (g_licenseRetryGen.load(std::memory_order_acquire) != gen) {
                return;
            }
            if (MarkLicenseAsChangedAndProcessUpdates())
                LOG_PACKAGE_DEBUG("LicenseRetryDriver: re-triggered license processing (gen={})", gen);
            delay = (std::min)(delay * 2, kLicenseRetryMax);
        }
        if (g_licenseRetryGen.load(std::memory_order_acquire) != gen) {
            return;
        }

        // Budget expired. We cannot observe per-id completion from outside, so this does not
        // distinguish "resolved long ago" from "never resolvable" — but the fallback only
        // affects ids STILL unresolved when Steam consults them, which is exactly the blocked set.
        g_licenseRetryExpired.store(true, std::memory_order_release);
        LOG_PACKAGE_WARN(
            "LicenseRetryDriver: retry budget ({}min) expired — some injected ids never resolved appinfo. "
            "skip_flag fallback is now armed for those ids; if licenses still don't apply, "
            "the Steam client layout may have changed (report with the client version)",
            kLicenseRetryBudget.count());
    }

    void StartLicenseRetryWindow() {
        const uint64_t gen = g_licenseRetryGen.fetch_add(1, std::memory_order_acq_rel) + 1;
        g_licenseRetryExpired.store(false, std::memory_order_release);
        OSTPlatform::Thread::StartDetached([gen]() -> uint32_t {
            LicenseRetryDriver(gen);
            return 0;
        });
    }

    bool CUtlMemoryGrowWrap(CUtlVector<AppId_t>* pVec, int grow_size) {
        if (!oCUtlMemoryGrow) {
            LOG_PACKAGE_WARN("CUtlMemoryGrow: oCUtlMemoryGrow not ready, cannot grow");
            return false;
        }
        return oCUtlMemoryGrow(pVec, grow_size);
    }

    bool InitFakeLicenseOnce(PackageInfo* pPkg) {
        // check package status before injecting
        if (pPkg->Status != EPackageStatus::Available) {
            LOG_PACKAGE_WARN("InitFakeLicenseOnce: package status is not Available ({}), skipping injection", static_cast<int>(pPkg->Status));
            return false;
        }

        // Inject all depots from config into the fake license. 
        std::vector<AppId_t> appIds = LuaConfig::GetAllDepotIds();
        if (!appIds.empty()) {
            uint32 oldSize = pPkg->AppIdVec.m_Size;
            uint32 numToAdd = static_cast<uint32>(appIds.size());
            LOG_PACKAGE_INFO("InitFakeLicense(PackageId={}): adding {} apps, oldSize={}", kInjectedPackageId, numToAdd, oldSize);
            if (!CUtlMemoryGrowWrap(&pPkg->AppIdVec, numToAdd)) {
                LOG_PACKAGE_WARN("InitFakeLicense(PackageId={}): failed to grow AppId vector", kInjectedPackageId);
                return false;
            }
            for (uint32 i = 0; i < numToAdd; i++)
                pPkg->AppIdVec.m_Memory.m_pMemory[oldSize + i] = appIds[i];
        }

        g_licenseInitialized = true;
        g_licenseRefreshPending = true;
        TryProcessPendingLicenseRefresh();
        // The first trigger lands seconds after injection — far too early for offline-mode
        // appinfo resolution. The retry window keeps re-triggering idempotently in the background.
        StartLicenseRetryWindow();
        // License injection only makes Steam believe the apps are owned. The
        // library's visible set is the steamui-side CSteamApp table, so push the
        // same ids through the UI addition channel (it retries while appinfo is
        // still building).
        Hooks_SteamUI::QueueAdditions(appIds);
        return true;
    }

    bool TryInitFakeLicenseOnce() {
        if (g_licenseInitialized) {
            return true;
        }
        if(CAPTURE_READY(GetPackageInfo)){
            PackageInfo* pPkg = oGetPackageInfo(g_pCPackageInfo, kInjectedPackageId, kInjectedPkgAccessToken);
            if(!pPkg) {
                LOG_PACKAGE_WARN("TryInitFakeLicenseOnce: GetPackageInfo returned null for injected package");
                return false;
            }
            if(!g_pInjectedPackageInfo) {
                g_pInjectedPackageInfo = pPkg;
            }
            return InitFakeLicenseOnce(pPkg);
        }
        return false;
    }


    // ── Owned depot enumeration ──────────────────────────────────────────────
    // The license list arrives once at logon and is the only enumeration of
    // owned packages available; CheckAppOwnership answers one app at a time and
    // only for apps something asks about. Resolving a package to its depots
    // needs GetPackageInfo, whose `this` is captured from Steam's own first
    // call — which normally has not happened by the time the list lands. So the
    // list is parked here and drained on the next CheckAppOwnership.
    std::vector<Hooks_Package::License> g_pendingLicenses;
    bool g_ownedDepotsDumped = false;

    // Filled by the same walk that logs. Read from the donor's worker thread,
    // written from CheckAppOwnership on a Steam thread, hence the mutex.
    std::vector<uint32_t> g_ownedDepots;
    bool                  g_ownedDepotsReady = false;
    std::mutex            g_ownedDepotsMutex;

    // Formats a CUtlVector<AppId_t> as "a, b, c", capped so one enormous package
    // cannot produce an unreadable log line.
    std::string JoinIds(const CUtlVector<AppId_t>& vec, uint32 maxShown = 64) {
        std::string out;
        const uint32 shown = vec.m_Size < maxShown ? vec.m_Size : maxShown;
        for (uint32 i = 0; i < shown; ++i) {
            if (i) {
                out += ", ";
            }
            out += std::to_string(vec.m_Memory.m_pMemory[i]);
        }
        if (vec.m_Size > shown)
            out += " … (+" + std::to_string(vec.m_Size - shown) + " more)";
        return out;
    }

    void DumpOwnedDepots() {
        size_t totalDepots = 0, resolved = 0, unresolved = 0;
        std::vector<uint32_t> owned;

        for (const auto& lic : g_pendingLicenses) {
            PackageInfo* pPkg = oGetPackageInfo(g_pCPackageInfo, lic.packageId, lic.accessToken);
            if (!pPkg) {
                // Usually a package whose info has not been cached yet rather
                // than a real failure; logged at debug so it does not drown the
                // useful lines.
                ++unresolved;
                LOG_PACKAGE_DEBUG("OwnedDepots: package {} did not resolve (token={})",
                                  lic.packageId, lic.accessToken);
                continue;
            }

            ++resolved;
            totalDepots += pPkg->DepotIdVec.m_Size;

            for (uint32 i = 0; i < pPkg->DepotIdVec.m_Size; ++i) {
                const uint32_t depotId = pPkg->DepotIdVec.m_Memory.m_pMemory[i];
                if (depotId) {
                    owned.push_back(depotId);
                }
            }

            LOG_PACKAGE_INFO("OwnedDepots: package {} apps={} depots={} | appids=[{}] | depotids=[{}]",
                             lic.packageId,
                             pPkg->AppIdVec.m_Size, pPkg->DepotIdVec.m_Size,
                             JoinIds(pPkg->AppIdVec), JoinIds(pPkg->DepotIdVec));
        }

        // Packages overlap heavily — the same depot arrives via several
        // licenses — so dedupe before anyone intersects against this.
        std::sort(owned.begin(), owned.end());
        owned.erase(std::unique(owned.begin(), owned.end()), owned.end());

        {
            std::lock_guard<std::mutex> lock(g_ownedDepotsMutex);
            g_ownedDepots      = std::move(owned);
            g_ownedDepotsReady = true;
        }

        LOG_PACKAGE_INFO("OwnedDepots: done — {} package(s) resolved, {} unresolved, "
                         "{} depot entr(ies), {} unique",
                         resolved, unresolved, totalDepots, g_ownedDepots.size());

        // The per-package lines above are capped by JoinIds, so for a package
        // with hundreds of depots they show a subset. This set — deduped, after
        // the walk — is the one the donor actually intersects a wanted list
        // against, and deciding what gets disclosed off a list nobody can read
        // back is not something to leave to inference. Chunked so no single
        // line is unusable, and debug-only: it is thousands of ids.
        {
            std::lock_guard<std::mutex> lock(g_ownedDepotsMutex);
            constexpr size_t kPerLine = 64;
            for (size_t i = 0; i < g_ownedDepots.size(); i += kPerLine) {
                const size_t end = (i + kPerLine < g_ownedDepots.size())
                                 ? i + kPerLine : g_ownedDepots.size();
                std::string chunk;
                for (size_t j = i; j < end; ++j) {
                    if (j > i) {
                        chunk += ", ";
                    }
                    chunk += std::to_string(g_ownedDepots[j]);
                }
                LOG_PACKAGE_DEBUG("OwnedDepots[{}-{}]: {}", i, end - 1, chunk);
            }
        }
    }


    HOOK_FUNC(CheckAppOwnership, bool, void* pObj, AppId_t appId, AppOwnership* pOwn) {
        if (!g_pCUser) {
            g_pCUser = pObj;
            LOG_PACKAGE_DEBUG("CheckAppOwnership: captured CUser {}", g_pCUser);
        }

        bool result = oCheckAppOwnership(pObj, appId, pOwn);

        // Record the genuine-license signal before any fake-package rewrite.
        // A fake-only app resolves through package 0; an owned/shared app has a
        // non-zero real package, and once the injected package coexists with it
        // the app appears in more than one package.
        if (pOwn != nullptr) {
            const bool validLicense = result &&
                (pOwn->PackageId != kInjectedPackageId || pOwn->ExistInPackageNums > 1);
            const std::scoped_lock<std::mutex> lock{g_validLicenseMutex};
            if (validLicense) {
                g_validLicenseApps.insert(appId);
            } else {
                g_validLicenseApps.erase(appId);
            }
        }

        TryInitFakeLicenseOnce();
        Hooks_Package::TryDumpOwnedDepots();

        if (LuaConfig::HasDepot(appId,false)) {
            if (pOwn == nullptr) {
                return result;
            }
            // Keep Steam's current family license, including any lock or expiry.
            if (result && pOwn != nullptr && pOwn->PackageId != kInjectedPackageId &&
                (pOwn->bFamilyShared || pOwn->bBorrowed)) {
                return result;
            }

            if (result && pOwn != nullptr && pOwn->ExistInPackageNums > 1) {
                // Actually owned — record so HasDepot excludes it going forward
                LuaConfig::MarkOwned(appId);
                pOwn->ReleaseState = EAppReleaseState::Released;
            } else {
                pOwn->PackageId    = kInjectedPackageId;
                pOwn->ReleaseState = EAppReleaseState::Released;
                pOwn->bOwnsLicense = true; //This forces DLCs on steam family shared games that u dont own when adding their appid via .lua
                // Setting this free flag to false will hide it from the library UI.
                pOwn->bFreeLicense = false;
                return true;
            }
        }
        return result;
    }
}

namespace Hooks_Package {
    bool LicenseRetryBudgetExpired() {
        return g_licenseRetryExpired.load(std::memory_order_acquire);
    }

    bool HasValidLicense(AppId_t appId) {
        const std::scoped_lock<std::mutex> lock{g_validLicenseMutex};
        return g_validLicenseApps.contains(appId);
    }


    void OnLicenseList(std::vector<License> licenses) {
        g_pendingLicenses  = std::move(licenses);
        g_ownedDepotsDumped = false;
    }

    void TryDumpOwnedDepots() {
        if (g_ownedDepotsDumped || g_pendingLicenses.empty()) {
            return;
        }
        if (!CAPTURE_READY(GetPackageInfo)) {
            return;
        }

        // Set before dumping, not after: DumpOwnedDepots calls back into
        // steamclient, and CheckAppOwnership is what drives us — without this
        // a re-entrant call would start a second dump.
        g_ownedDepotsDumped = true;
        DumpOwnedDepots();
    }

    OwnedDepots GetOwnedDepots() {
        std::lock_guard<std::mutex> lock(g_ownedDepotsMutex);
        return {g_ownedDepotsReady, g_ownedDepots};
    }

    void Install() {
        RESOLVE_C(CUtlMemoryGrow);
        RESOLVE_C(MarkLicenseAsChanged);
        RESOLVE_C(ProcessPendingLicenseUpdates);

        ARM_CAPTURE_C(GetPackageInfo);

        HOOK_BEGIN();
        INSTALL_HOOK_C(CheckAppOwnership);
        HOOK_END();

        // Keep the optional gate in its own Detours transaction. An Attach
        // failure here must not disturb the already-installed ownership hook.
        if (void* gateTarget = ResolveDepotLicenseGate(); gateTarget != nullptr) {
            oDepotLicenseGate = reinterpret_cast<DepotLicenseGate_t>(gateTarget); // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
            HOOK_BEGIN(); // NOLINT(cppcoreguidelines-avoid-do-while)
            if (!OSTPlatform::Detour::Attach(reinterpret_cast<void**>(&oDepotLicenseGate), // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
                                             reinterpret_cast<void*>(hkDepotLicenseGate))) { // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
                LOG_PACKAGE_WARN("DepotLicenseGate: DetourAttach failed; optional hook disabled");
                oDepotLicenseGate = nullptr;
                _ost_detour_transaction_ok_ = false;
            }
            HOOK_END();
        }
    }

    void Uninstall() {
        UNHOOK_BEGIN();
        UNINSTALL_HOOK_C(CheckAppOwnership);
        UNHOOK_END();

        if (oDepotLicenseGate != nullptr) {
            UNHOOK_BEGIN();
            UNINSTALL_HOOK(DepotLicenseGate); // NOLINT(cppcoreguidelines-avoid-do-while,cppcoreguidelines-pro-type-reinterpret-cast)
            UNHOOK_END();
        }
    }

    void NotifyLicenseChanged() {
        PackageInfo* pPkg = g_pInjectedPackageInfo;
        if (!pPkg) {
            LOG_PACKAGE_WARN("NotifyLicenseChanged: injected PackageInfo not ready, cannot notify");
            return;
        }

        // ── Remove depots that were unloaded ──
        std::vector<AppId_t> removals = LuaConfig::TakePendingRemovals();
        LOG_PACKAGE_DEBUG("NotifyLicenseChanged: processing {} removals", removals.size());
        uint32_t removedCount = 0;
        for (AppId_t id : removals) {
            if (pPkg->AppIdVec.FindAndFastRemove(id)) {
                ++removedCount;
                LOG_PACKAGE_DEBUG("NotifyLicenseChanged: removed AppId {}", id);
            }else {
                LOG_PACKAGE_WARN("NotifyLicenseChanged: AppId {} not found in package AppIdVec during removal", id);
            }
        }

        // ── Add depots that are newly loaded ──
        std::vector<AppId_t> additions = LuaConfig::TakePendingAdditions();
        std::unordered_set<AppId_t> addedIds;
        LOG_PACKAGE_DEBUG("NotifyLicenseChanged: processing {} additions", additions.size());
        if (!additions.empty()) {
            uint32_t oldSize = pPkg->AppIdVec.m_Size;
            if (CUtlMemoryGrowWrap(&pPkg->AppIdVec, additions.size())) {
                // An applied addition invalidates any UI removal that has not
                // reached the UI thread yet.
                for (AppId_t id : additions)
                    Hooks_SteamUI::CancelRemoval(id);

                for (size_t i = 0; i < additions.size(); ++i) {
                    pPkg->AppIdVec.m_Memory.m_pMemory[oldSize + i] = additions[i];
                    addedIds.insert(additions[i]);
                    LOG_PACKAGE_DEBUG("NotifyLicenseChanged: inserted AppId {} at [{}]", additions[i], oldSize + i);
                }
            }else {
                LOG_PACKAGE_WARN("NotifyLicenseChanged: failed to grow AppId vector for additions");
            }
        }

        if (addedIds.empty() && removedCount == 0) {
            LOG_PACKAGE_DEBUG("NotifyLicenseChanged: no changes");
            return;
        }

        // Mark package 0 as changed and trigger library refresh.
        if (!MarkLicenseAsChangedAndProcessUpdates()) {
            LOG_PACKAGE_WARN("NotifyLicenseChanged: failed to mark license as changed");
            return;
        }
        LOG_PACKAGE_INFO("NotifyLicenseChanged: {} added, {} removed", addedIds.size(), removedCount);

        // Newly added apps need the steamui-side ownership push as well.
        if (!addedIds.empty()) {
            const std::vector<AppId_t> pushedAdditions(addedIds.begin(), addedIds.end());
            Hooks_SteamUI::QueueAdditions(pushedAdditions);
        }

        // Queue UI removals for the main-thread RunFrame hook to drain.
        // Never touch MarkAppChange from this (FileWatcher) thread.
        size_t queuedRemovalCount = 0;
        for (AppId_t id : removals) {
            // ParseFile unloads the old file before parsing the replacement.
            // Do not queue that transient removal when the id was added again.
            if (!addedIds.contains(id)) {
                Hooks_SteamUI::QueueRemoval(id);
                ++queuedRemovalCount;
            }
        }
        LOG_PACKAGE_DEBUG("NotifyLicenseChanged: queued {} UI removals, skipped {} transient removals",
                          queuedRemovalCount, removals.size() - queuedRemovalCount);
    }
}
