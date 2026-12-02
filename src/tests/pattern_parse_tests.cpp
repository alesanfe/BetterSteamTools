// TEST-002 (C++ side): adversarial tests for the PatternLoader parse core —
// IDA-style signature strings, the byte-pattern scanner and the TOML->map
// step — all decoupled into PatternCore.h (no module, no I/O, no globals).
//
// Build & run (from repo root):
//   cmake -S src -B build -DOPENSTEAMTOOL_BUILD_TESTS=ON
//   cmake --build build --config Release --target pattern_parse_tests
//   ctest --test-dir build -C Release --output-on-failure -R pattern_parse

#include "Utils/SteamMetadata/PatternCore.h"

#include <cstdio>
#include <cstring>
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

bool ParseOk(const std::string& s, std::vector<uint8_t>& b, std::vector<uint8_t>& m)
{
    return PatternCore::ParseSig(s, b, m);
}

} // namespace

int main()
{
    using PatternCore::ParsePatternString;
    using PatternCore::ParseSig;
    using PatternCore::ScanBytes;

    // ── ParseSig: well-formed ───────────────────────────────────────
    {
        std::vector<uint8_t> b, m;
        Check(ParseOk("48 89 5C 24", b, m) && b.size() == 4 && b[0] == 0x48 && m[0] == 1,
              "sig: plain hex bytes");
        Check(ParseOk("AA BB ?? CC", b, m) && b.size() == 4 && m[2] == 0,
              "sig: ?? wildcard");
    }

    // "0x" is NOT a valid pair — 'x' is not a hex digit.
    {
        std::vector<uint8_t> b, m;
        Check(!ParseOk("0x48", b, m), "sig: 0x prefix rejected (pairs are raw nibbles)");
    }

    // ── ParseSig: malformed ─────────────────────────────────────────
    {
        std::vector<uint8_t> b, m;
        Check(!ParseOk("", b, m), "sig: empty rejected");
        Check(!ParseOk("   ", b, m), "sig: whitespace-only rejected");
        Check(!ParseOk("4", b, m), "sig: lone nibble rejected");
        Check(!ParseOk("ZZ", b, m), "sig: non-hex rejected");
        Check(!ParseOk("4G", b, m), "sig: one bad nibble rejected");
        Check(!ParseOk("?", b, m), "sig: lone ? rejected");
        Check(!ParseOk("??Z", b, m), "sig: wildcard then junk — '??' consumed, 'Z' lone → false");
        Check(!ParseOk("AB?", b, m), "sig: trailing single ? rejected");
    }

    // Separators are free-form.
    {
        std::vector<uint8_t> b1, m1, b2, m2;
        ParseOk("48 89 5C", b1, m1);
        ParseOk("48,89,5C", b2, m2);
        Check(b1 == b2 && m1 == m2, "sig: separators equivalent");
    }

    // Case-insensitive hex.
    {
        std::vector<uint8_t> b, m;
        Check(ParseOk("aB cD", b, m) && b[0] == 0xAB && b[1] == 0xCD, "sig: mixed case");
    }

    // ── ScanBytes ───────────────────────────────────────────────────
    {
        const uint8_t img[] = { 0x90, 0x90, 0x48, 0x89, 0x5C, 0x24, 0x90 };
        std::vector<uint8_t> b, m;
        ParseSig("48 89 ?? 24", b, m);
        void* hit = ScanBytes(img, sizeof(img), b, m);
        Check(hit == img + 2, "scan: wildcard match at offset");

        ParseSig("48 89 5C 25", b, m); // last byte differs
        Check(ScanBytes(img, sizeof(img), b, m) == nullptr, "scan: no match");

        Check(ScanBytes(img, 3, b, m) == nullptr, "scan: image smaller than pattern");

        ParseSig("90", b, m);
        Check(ScanBytes(img, sizeof(img), b, m) == img, "scan: first-byte match");
    }

    // ── ParsePatternString: TOML -> map ─────────────────────────────
    {
        std::string err;
        auto map = ParsePatternString(R"TOML(
["0x82428E37"]
name = "BBuildAndAsyncSendFrame"
rva = "0x1234"
sig = "48 89 ?? 24"

["0xC37F2D8E"]
name = "BuildDepotDependency"
sig = "AA BB"
)TOML", &err);

        Check(err.empty(), "toml: valid doc parses without error");
        Check(map.size() == 2, "toml: two sections");
        Check(map.count(0x82428E37u) == 1, "toml: hex key parsed");
        const auto& e = map[0x82428E37u];
        Check(e.name == "BBuildAndAsyncSendFrame", "toml: name field");
        Check(e.rva == 0x1234, "toml: rva hex parsed");
        Check(e.sig == "48 89 ?? 24", "toml: sig field");
        Check(map[0xC37F2D8Eu].rva == 0, "toml: missing rva defaults 0");
    }

    // Non-table values and bad keys are skipped, not fatal.
    {
        auto map = ParsePatternString(R"TOML(
just_a_string = "nope"
["nothex"]
name = "bad key"
["0x1"]
name = "ok"
)TOML");
        Check(map.size() == 1 && map.count(1), "toml: bad keys/non-tables skipped");
    }

    // Malformed TOML -> empty map + error out.
    {
        std::string err;
        auto map = ParsePatternString("[unclosed", &err);
        Check(map.empty(), "toml: malformed -> empty");
        Check(!err.empty(), "toml: malformed -> error description");
    }

    // Empty doc -> empty map, no error.
    {
        std::string err;
        Check(ParsePatternString("").empty(), "toml: empty doc -> empty map");
        Check(err.empty(), "toml: empty doc -> no error");
    }

    std::printf("%d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
