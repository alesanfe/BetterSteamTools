#pragma once

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <string>
#include <vector>

// TEST-002 (C++ side): MergeWatchDirs decoupled from LuaConfig.cpp's Lua-state
// globals so the path-dedup logic is unit-testable. LuaConfig.cpp keeps the
// LuaConfig:: declaration in LuaConfig.h; this header provides the inline def.
namespace LuaConfig {

    // Merge the user-configured Lua directories with the built-in default, dropping any
    // entry that resolves to the same filesystem location (so a relative config entry
    // like "config/stplug-in" that equals the absolute default folder is not loaded
    // twice). Configured paths keep their order; the default is appended only if new.
    inline std::vector<std::string> MergeWatchDirs(const std::vector<std::string>& configured,
                                                   const std::string& defaultDir) {
        namespace fs = std::filesystem;

        // Canonical, case-folded key for a directory so relative and absolute spellings
        // of the same location compare equal. weakly_canonical resolves against the
        // current working directory (Steam's install root at runtime), matching how the
        // paths are later opened.
        auto key = [](const std::string& p) -> std::string {
            std::error_code ec;
            fs::path c = fs::weakly_canonical(p, ec);
            if (ec || c.empty()) c = fs::absolute(fs::path(p), ec);
            if (ec || c.empty()) c = fs::path(p).lexically_normal();
            std::string s = c.string();
            // Trailing separators survive canonicalization on non-existent paths —
            // "D:\dir\" and "D:\dir" are the same watch dir and must dedup.
            while (s.size() > 3 && (s.back() == '\\' || s.back() == '/')) s.pop_back();
            std::transform(s.begin(), s.end(), s.begin(),
                           [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
            return s;
        };

        std::vector<std::string> out;
        std::vector<std::string> seen;
        auto add = [&](const std::string& dir) {
            if (dir.empty()) return;
            const std::string k = key(dir);
            if (std::find(seen.begin(), seen.end(), k) != seen.end()) return;
            seen.push_back(k);
            out.push_back(dir);
        };

        for (const auto& d : configured) add(d);
        add(defaultDir);   // appended only if it isn't already covered above
        return out;
    }

} // namespace LuaConfig
