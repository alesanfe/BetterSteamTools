// TEST-002 (C++ side): adversarial tests for the decoupled parse seams —
// OSTPlatform::Numbers (strict decimal/hex, used by LuaConfig's Lua-facing
// numeric args) and LuaConfig::MergeWatchDirs (watch-dir dedup). Both run
// without Lua state, WinHTTP or globals.
//
// Build & run (from repo root):
//   cmake -S src -B build -DOPENSTEAMTOOL_BUILD_TESTS=ON
//   cmake --build build --config Release --target lua_parse_tests
//   ctest --test-dir build -C Release --output-on-failure -R lua_parse

#include "OSTPlatform/include/Numbers.h"
#include "Utils/Config/LuaWatchDirs.h"

#include <cstdio>
#include <string>
#include <vector>

namespace {

int g_failures = 0;
int g_checks = 0;

void Check(bool ok, const char* what)
{
    ++g_checks;
    if (!ok) {
        ++g_failures;
        std::printf("FAIL  %s\n", what);
    }
}

template <typename T>
void ExpectNone(const char* name, std::optional<T> got)
{
    char buf[160];
    std::snprintf(buf, sizeof(buf), "%s: expected nullopt", name);
    Check(!got.has_value(), buf);
}

} // namespace

int main()
{
    using namespace OSTPlatform::Numbers;

    // ── ParseUInt64: strict decimal ────────────────────────────────
    Check(ParseUInt64("0") == 0, "u64: zero");
    Check(ParseUInt64("18446744073709551615") == UINT64_MAX, "u64: max");
    Check(ParseUInt64("007") == 7, "u64: leading zeros ok");
    ExpectNone<uint64_t>("u64: empty", ParseUInt64(""));
    ExpectNone<uint64_t>("u64: overflow", ParseUInt64("18446744073709551616"));
    ExpectNone<uint64_t>("u64: negative", ParseUInt64("-1"));
    ExpectNone<uint64_t>("u64: plus sign", ParseUInt64("+42"));
    ExpectNone<uint64_t>("u64: whitespace", ParseUInt64(" 42"));
    ExpectNone<uint64_t>("u64: trailing junk", ParseUInt64("42abc"));
    ExpectNone<uint64_t>("u64: interior space", ParseUInt64("4 2"));
    ExpectNone<uint64_t>("u64: hex digits", ParseUInt64("0x10"));
    ExpectNone<uint64_t>("u64: null cstr", ParseUInt64(static_cast<const char*>(nullptr)));

    // Slices: bounds are strict.
    Check(ParseUInt64("xx123yy", {2, 3}) == 123, "u64 slice: in-bounds");
    ExpectNone<uint64_t>("u64 slice: offset past end", ParseUInt64("ab", {5, 1}));
    Check(ParseUInt64("zz9", {2}) == 9, "u64 slice: npos count takes rest");

    // ── ParseInt64: signed strict ──────────────────────────────────
    Check(ParseInt64("-9223372036854775808") == INT64_MIN, "i64: min");
    Check(ParseInt64("9223372036854775807") == INT64_MAX, "i64: max");
    Check(ParseInt64("-0") == 0, "i64: negative zero");
    ExpectNone<int64_t>("i64: unsigned overflow", ParseInt64("9223372036854775808"));
    ExpectNone<int64_t>("i64: below min", ParseInt64("-9223372036854775809"));

    // ── ParseHexUInt8: strict hex, optional 0x ─────────────────────
    Check(ParseHexUInt8("ff") == 0xFF, "hex8: ff");
    Check(ParseHexUInt8("FF") == 0xFF, "hex8: uppercase");
    Check(ParseHexUInt8("0xff") == 0xFF, "hex8: 0x prefix");
    Check(ParseHexUInt8("0XAB") == 0xAB, "hex8: 0X prefix");
    Check(ParseHexUInt8("00") == 0, "hex8: zero");
    ExpectNone<uint8_t>("hex8: empty", ParseHexUInt8(""));
    ExpectNone<uint8_t>("hex8: lone prefix", ParseHexUInt8("0x"));
    ExpectNone<uint8_t>("hex8: overflow 3 digits", ParseHexUInt8("100"));
    ExpectNone<uint8_t>("hex8: negative", ParseHexUInt8("-1"));
    ExpectNone<uint8_t>("hex8: non-hex", ParseHexUInt8("zz"));
    ExpectNone<uint8_t>("hex8: decimal point", ParseHexUInt8("1.5"));
    ExpectNone<uint8_t>("hex8: prefix mid-string", ParseHexUInt8("a0xff"));

    // Hex64: full range + prefix edge cases.
    Check(ParseHexUInt64("0xffffffffffffffff") == UINT64_MAX, "hex64: max with prefix");
    ExpectNone<uint64_t>("hex64: overflow", ParseHexUInt64("0x10000000000000000"));
    Check(ParseHexUInt64("0") == 0, "hex64: single zero digit is valid");

    // ── MergeWatchDirs: dedup by canonical location ────────────────
    {
        const std::string def = "C:\\steam\\config\\stplug-in";
        // Default appended when not covered.
        auto r1 = LuaConfig::MergeWatchDirs({"D:\\mods\\a", "D:\\mods\\b"}, def);
        Check(r1.size() == 3 && r1[2] == def, "watchdirs: default appended");

        // Empty configured entries are skipped, order preserved.
        auto r2 = LuaConfig::MergeWatchDirs({"", "D:\\x"}, def);
        Check(r2.size() == 2 && r2[0] == "D:\\x", "watchdirs: empty skipped");

        // Exact duplicate configured entries collapse.
        auto r3 = LuaConfig::MergeWatchDirs({"D:\\same", "D:\\same"}, def);
        Check(r3.size() == 2, "watchdirs: dup configured collapses");

        // Case-differing duplicates collapse (Windows FS is case-insensitive).
        auto r4 = LuaConfig::MergeWatchDirs({"D:\\Same", "d:\\same"}, def);
        Check(r4.size() == 2, "watchdirs: case-insensitive dedup");

        // A configured entry equal to the default suppresses the append.
        auto r5 = LuaConfig::MergeWatchDirs({def}, def);
        Check(r5.size() == 1, "watchdirs: default not duplicated");

        // Trailing-slash spelling of the same dir dedups too.
        auto r6 = LuaConfig::MergeWatchDirs({"D:\\dir\\", "D:\\dir"}, def);
        Check(r6.size() == 2, "watchdirs: trailing slash dedups");
    }

    std::printf("%d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
