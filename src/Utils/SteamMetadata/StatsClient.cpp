#include "StatsClient.h"

#include "OSTPlatform/include/Http.h"
#include "OSTPlatform/include/Numbers.h"
#include "Utils/Config/Config.h"
#include "Utils/Logging/Log.h"

#include <cctype>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>

namespace StatsClient {
namespace {

    std::mutex g_mutex;
    std::unordered_map<AppId_t, uint64_t> g_cache;

    bool ParseSteamId(std::string_view body, uint64_t* outSteamId) {
        const auto parsed = OSTPlatform::Numbers::ParseUInt64(body);
        if (!parsed || *parsed == 0) return false;
        *outSteamId = *parsed;
        return true;
    }

} // namespace

bool FetchStatSteamId(AppId_t appId, uint64_t* outSteamId) {
    if (!outSteamId || appId == k_uAppIdInvalid) return false;

    if (!Config::GetStatsEnableApi()) {
        LOG_ACHIEVEMENT_DEBUG("Stats SteamID API disabled for appid={}", appId);
        return false;
    }

    {
        std::lock_guard<std::mutex> lock(g_mutex);
        auto it = g_cache.find(appId);
        if (it != g_cache.end()) {
            *outSteamId = it->second;
            LOG_ACHIEVEMENT_DEBUG("Stats SteamID API cache hit appid={} steamid={}", appId, *outSteamId);
            return true;
        }
    }

    // [stats] url_template may point the lookup at a mirror; it must contain
    // {appid} or the request would silently lose the app id. Fall back to the
    // built-in default on anything malformed rather than building a bad URL.
    std::string tpl = Config::GetStatsUrlTemplate();
    if (tpl.find("{appid}") == std::string::npos) {
        if (!tpl.empty())
            LOG_ACHIEVEMENT_WARN("Stats url_template missing {{appid}}, using default");
        tpl = "https://stats.luastools.xyz/{appid}";
    }
    const std::string appIdStr = std::to_string(appId);
    size_t pos = 0;
    while ((pos = tpl.find("{appid}", pos)) != std::string::npos) {
        tpl.replace(pos, 7, appIdStr);
        pos += appIdStr.size();
    }

    auto r = OSTPlatform::Http::Execute(L"GET", tpl.c_str());
    LOG_ACHIEVEMENT_INFO("Stats SteamID API status={} appid={}", r.status, appId);

    if (!r.ok || r.status != 200) {
        LOG_ACHIEVEMENT_WARN("Stats SteamID API failed appid={} status={} ok={}", appId, r.status, r.ok);
        return false;
    }

    uint64_t steamId = 0;
    if (!ParseSteamId(r.body, &steamId)) {
        LOG_ACHIEVEMENT_WARN("Stats SteamID API returned invalid body appid={} bytes={}", appId, r.body.size());
        return false;
    }

    {
        std::lock_guard<std::mutex> lock(g_mutex);
        g_cache[appId] = steamId;
    }

    *outSteamId = steamId;
    LOG_ACHIEVEMENT_INFO("Stats SteamID API resolved appid={} steamid={}", appId, steamId);
    return true;
}

} // namespace StatsClient
