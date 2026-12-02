#pragma once

// TEST-002 (C++ side): the parseable core of PatternLoader, decoupled from
// DynamicLibrary/ModuleHandle and the popup/thread machinery so it can be
// unit-tested. PatternLoader.cpp keeps the module state + I/O; this header
// owns signature-string parsing, the byte-pattern scan and the TOML->map step.

#include "OSTPlatform/include/Numbers.h"

#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include <toml++/toml.hpp>

namespace PatternCore {

    // ---- per-function pattern record ----
    struct PatternEntry {
        std::string name;
        uintptr_t   rva = 0;   // 0 = not present in file
        std::string sig;        // empty = not present in file
    };

    // key = Fnv1aHash(funcName)
    using PatternMap = std::unordered_map<uint32_t, PatternEntry>;

    // IDA-style byte pattern: hex pairs, "??" wildcards, space/tab/comma separators.
    // Returns false on malformed input or an empty result.
    inline bool ParseSig(const std::string& str,
                         std::vector<uint8_t>& bytes,
                         std::vector<uint8_t>& mask)
    {
        bytes.clear();
        mask.clear();
        for (const char* p = str.c_str(); *p; ) {
            if (*p == ' ' || *p == '\t' || *p == ',') { ++p; continue; }
            if (p[0] == '?' && p[1] == '?') {
                bytes.push_back(0); mask.push_back(0); p += 2; continue;
            }
            char hi = p[0], lo = p[1];
            if (!hi || !lo) return false;
            auto nib = [](char c) -> int {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                return -1;
            };
            int h = nib(hi), l = nib(lo);
            if (h < 0 || l < 0) return false;
            bytes.push_back(static_cast<uint8_t>((h << 4) | l));
            mask.push_back(1);
            p += 2;
        }
        return !bytes.empty();
    }

    // Pure byte-pattern scan over a memory image — ScanModule wraps this after
    // resolving the module's base/size.
    inline void* ScanBytes(const uint8_t* base, size_t size,
                           const std::vector<uint8_t>& bytes,
                           const std::vector<uint8_t>& mask)
    {
        const size_t patLen = bytes.size();
        if (size < patLen) return nullptr;

        for (size_t i = 0; i <= size - patLen; ++i) {
            bool found = true;
            for (size_t j = 0; j < patLen; ++j) {
                if (mask[j] && base[i + j] != bytes[j]) { found = false; break; }
            }
            if (found) return const_cast<uint8_t*>(base + i);
        }
        return nullptr;
    }

    // Section keys are hex literals like "0x82428E37"; each section is a table
    // with optional `name`, `rva` (hex string), and `sig` (IDA-style bytes).
    inline PatternMap TableToPatternMap(const toml::table& tbl)
    {
        PatternMap map;
        map.reserve(tbl.size());
        for (auto& [rawKey, val] : tbl) {
            if (!val.is_table()) continue;
            auto& sub = *val.as_table();

            const auto parsedKey = OSTPlatform::Numbers::ParseHexUInt32(std::string(rawKey));
            if (!parsedKey) continue;
            const uint32_t hashKey = *parsedKey;

            PatternEntry entry;
            if (auto v = sub["name"].value<std::string>()) entry.name = *v;
            if (auto v = sub["rva"].value<std::string>()) {
                if (const auto rva = OSTPlatform::Numbers::ParseHexUInt64(*v)) {
                    entry.rva = static_cast<uintptr_t>(*rva);
                }
            }
            if (auto v = sub["sig"].value<std::string>()) entry.sig = *v;

            map[hashKey] = std::move(entry);
        }
        return map;
    }

    inline PatternMap ParsePatternString(std::string_view body,
                                         std::string* outError = nullptr)
    {
        try {
            return TableToPatternMap(toml::parse(body));
        } catch (const toml::parse_error& e) {
            if (outError) *outError = e.description();
            return {};
        }
    }

} // namespace PatternCore
