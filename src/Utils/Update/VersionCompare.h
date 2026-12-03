#pragma once

// REL-005: anti-downgrade version comparison, decoupled for adversarial tests.
//
// Versions in this channel are build tags, not strict semver ("v1.1.1-fork.2").
// Comparison is numeric-run based: digit runs become numbers, everything else is
// a separator, missing trailing components count as zero — so "1.2" == "1.2.0"
// and "v1.1.1" < "v1.1.1-fork.1". If either side has no digits at all the
// comparison is meaningless and returns nullopt; callers must fall back to
// legacy behavior there rather than guess.

#include <cstdint>
#include <optional>
#include <string_view>
#include <vector>

namespace VersionCompare {

inline std::vector<uint64_t> ParseNumbers(std::string_view v)
{
    std::vector<uint64_t> out;
    uint64_t cur = 0;
    bool inDigits = false;
    for (char c : v) {
        if (c >= '0' && c <= '9') {
            inDigits = true;
            // Saturate instead of overflowing — pathological digit runs must not
            // wrap around and invert the comparison.
            if (cur <= (UINT64_MAX - 9) / 10)
                cur = cur * 10 + static_cast<uint64_t>(c - '0');
            else
                cur = UINT64_MAX;
        } else if (inDigits) {
            out.push_back(cur);
            cur = 0;
            inDigits = false;
        }
    }
    if (inDigits) out.push_back(cur);
    return out;
}

// -1/0/+1 comparing a to b (positive = a newer), nullopt when either side
// carries no numeric information.
inline std::optional<int> Compare(std::string_view a, std::string_view b)
{
    const std::vector<uint64_t> x = ParseNumbers(a);
    const std::vector<uint64_t> y = ParseNumbers(b);
    if (x.empty() || y.empty()) return std::nullopt;
    const size_t n = x.size() > y.size() ? x.size() : y.size();
    for (size_t i = 0; i < n; ++i) {
        const uint64_t xa = i < x.size() ? x[i] : 0;
        const uint64_t yb = i < y.size() ? y[i] : 0;
        if (xa < yb) return -1;
        if (xa > yb) return 1;
    }
    return 0;
}

} // namespace VersionCompare
