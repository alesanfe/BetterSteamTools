// REL-005: adversarial tests for the anti-downgrade version comparison.
//
// Build & run (from repo root):
//   cmake -S src -B build -DOPENSTEAMTOOL_BUILD_TESTS=ON
//   cmake --build build --config Release --target updater_version_tests
//   ctest --test-dir build -C Release --output-on-failure -R updater_version

#include "Utils/Update/VersionCompare.h"

#include <cstdio>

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

void ExpectCmp(const char* a, const char* b, int want, const char* what)
{
    const auto got = VersionCompare::Compare(a, b);
    Check(got.has_value(), what);
    // Compare() returns exactly -1/0/+1, so exact equality is the right check.
    if (got) Check(*got == want, what);
}

void ExpectNoCmp(const char* a, const char* b, const char* what)
{
    Check(!VersionCompare::Compare(a, b).has_value(), what);
}

} // namespace

int main()
{
    using VersionCompare::Compare;

    // Core anti-downgrade semantics: positive = a newer than b.
    ExpectCmp("v1.1.1-fork.2", "v1.1.1-fork.1", 1,  "fork.2 newer than fork.1");
    ExpectCmp("v1.1.1-fork.1", "v1.1.1-fork.2", -1, "fork.1 older than fork.2 — downgrade");
    ExpectCmp("v1.1.2",        "v1.1.1",         1, "patch bump is newer");
    ExpectCmp("v1.1.1",        "v1.1.2",        -1, "patch drop is downgrade");
    ExpectCmp("v2.0.0",        "v1.9.9",         1, "major dominates");
    ExpectCmp("v1.1.1",        "v1.1.1",         0, "identical compares equal");

    // Missing trailing components count as zero.
    ExpectCmp("1.2",   "1.2.0", 0, "1.2 == 1.2.0 — no churn update");
    ExpectCmp("1.2.1", "1.2",   1, "1.2.1 newer than 1.2");

    // Fork suffix numbers are part of the comparison.
    ExpectCmp("v1.1.1",        "v1.1.1-fork.1", -1, "plain upstream older than fork build");
    ExpectCmp("v1.1.1-fork.1", "v1.1.1",         1, "fork build newer than plain upstream");

    // Leading zeros collapse numerically.
    ExpectCmp("v1.01.1", "v1.1.1", 0, "leading zeros collapse");

    // Two-digit ordering — the classic string-compare trap ("fork.10" vs "fork.9").
    ExpectCmp("v1.1.1-fork.10", "v1.1.1-fork.9", 1, "fork.10 newer than fork.9 (numeric, not lexicographic)");

    // Unparseable inputs — callers must fall back, never guess.
    ExpectNoCmp("beta",  "v1.1.1", "no digits on one side — undefined");
    ExpectNoCmp("",      "",       "empty strings — undefined");
    ExpectNoCmp("v1.1.1", "beta",  "no digits on the other side — undefined");

    // Pathological inputs: huge digit runs must not wrap or crash.
    ExpectCmp("v99999999999999999999999999.0", "v1.0", 1, "huge numbers saturate, do not wrap");
    ExpectCmp("v1.0", "v99999999999999999999999999.0", -1, "huge numbers saturate reversed");

    // Symmetry invariant: sign flips when arguments swap.
    for (auto* pair : { "v1.1.1-fork.2|v1.1.1-fork.10", "2.0|10.0", "v1|v1.0.1" }) {
        char buf[128];
        std::snprintf(buf, sizeof(buf), "%s", pair);
        char* sep = buf;
        while (*sep && *sep != '|') ++sep;
        if (!*sep) continue;
        *sep = '\0';
        const char* a = buf;
        const char* b = sep + 1;
        const auto ab = Compare(a, b);
        const auto ba = Compare(b, a);
        Check(ab.has_value() && ba.has_value(), "symmetry pair parseable");
        if (ab && ba) Check(*ab == -*ba, "symmetry: compare(a,b) == -compare(b,a)");
    }

    std::printf("%s (%d checks, %d failures)\n",
                g_failures ? "FAILURES" : "ALL PASS", g_checks, g_failures);
    return g_failures ? 1 : 0;
}
