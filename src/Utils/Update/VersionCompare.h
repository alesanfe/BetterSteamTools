#pragma once

// REL-005: anti-downgrade version comparison, decoupled for adversarial tests.
//
// Versions in this channel are build tags, not strict semver ("v1.1.1-fork.2").
// Comparison is numeric-run based: digit runs become numbers, everything else is
// a separator, missing trailing components count as zero — so "1.2" == "1.2.0"
// and "v1.1.1" < "v1.1.1-fork.1". If either side has no digits at all the
// comparison is meaningless and returns nullopt; callers must fall back to
// legacy behavior there rather than guess.

#include <algorithm>
#include <cstdint>
#include <optional>
#include <string_view>
#include <vector>

namespace VersionCompare {

inline std::vector<uint64_t> ParseNumbers(std::string_view version)
{
    std::vector<uint64_t> numbers;
    uint64_t current = 0;
    bool inDigits = false;
    for (char chr : version) {
        if (chr >= '0' && chr <= '9') {
            inDigits = true;
            // Saturate instead of overflowing — pathological digit runs must not
            // wrap around and invert the comparison.
            if (current <= (UINT64_MAX - 9) / 10) {
                current = current * 10 + static_cast<uint64_t>(chr - '0');
            } else {
                current = UINT64_MAX;
            }
        } else if (inDigits) {
            numbers.push_back(current);
            current = 0;
            inDigits = false;
        }
    }
    if (inDigits) {
        numbers.push_back(current);
    }
    return numbers;
}

// -1/0/+1 comparing lhs to rhs (positive = lhs newer), nullopt when either side
// carries no numeric information.
inline std::optional<int> Compare(std::string_view lhs, std::string_view rhs)
{
    std::vector<uint64_t> leftNums = ParseNumbers(lhs);
    std::vector<uint64_t> rightNums = ParseNumbers(rhs);
    if (leftNums.empty() || rightNums.empty()) {
        return std::nullopt;
    }
    // Pad the shorter run with zeros — missing trailing components count as zero —
    // then compare with iterators only: no indexing, no unchecked access by design.
    const size_t width = std::max(leftNums.size(), rightNums.size());
    leftNums.resize(width, 0);
    rightNums.resize(width, 0);
    const auto mismatch = std::mismatch(leftNums.begin(), leftNums.end(),
                                        rightNums.begin(), rightNums.end());
    if (mismatch.first == leftNums.end()) {
        return 0;
    }
    return *mismatch.first < *mismatch.second ? -1 : 1;
}

} // namespace VersionCompare
