// TEST-002 (C++ side): adversarial tests for the RemoteToml URL-template logic —
// the parseable core of the remote-TOML fetcher, decoupled into
// RemoteTomlTemplates.h so it runs without WinHTTP/Config/filesystem.
//
// Build & run (from repo root):
//   cmake -S src -B build -DOPENSTEAMTOOL_BUILD_TESTS=ON
//   cmake --build build --config Release --target remote_toml_template_tests
//   ctest --test-dir build -C Release --output-on-failure -R remote_toml

#include "Utils/SteamMetadata/RemoteTomlTemplates.h"

#include <cstdio>
#include <string>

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

} // namespace

int main()
{
    using namespace RemoteTomlTemplates;

    // ── IsValidTemplate ─────────────────────────────────────────────
    Check(IsValidTemplate("https://x/{channel}/{component}/{sha256}.toml"),
          "valid: all three placeholders");
    Check(!IsValidTemplate(""), "invalid: empty");
    Check(!IsValidTemplate("https://x/{channel}/{component}.toml"),
          "invalid: missing sha256");
    Check(!IsValidTemplate("https://x/{channel}/{sha256}.toml"),
          "invalid: missing component");
    Check(!IsValidTemplate("https://x/{component}/{sha256}.toml"),
          "invalid: missing channel");
    Check(!IsValidTemplate("https://x/channel/component/sha256.toml"),
          "invalid: no placeholders at all");
    Check(IsValidTemplate("{channel}{component}{sha256}"),
          "bare placeholders with no surrounding URL still count as valid");

    // Partial/near-miss placeholders must not satisfy validity.
    Check(!IsValidTemplate("https://x/{channel}/{component}/{sha256"),
          "invalid: unterminated sha256 placeholder");
    Check(!IsValidTemplate("https://x/{channel}/{component}/{sha256x}.toml"),
          "invalid: {sha256x} is not {sha256}");
    Check(!IsValidTemplate("https://x/{channel}/{component}/{SHA256}.toml"),
          "invalid: case-sensitive — {SHA256} != {sha256}");

    // ── ExpandTemplate ──────────────────────────────────────────────
    Check(ExpandTemplate("https://x/{channel}/{component}/{sha256}.toml",
                         "pattern", "steamclient", "abc123")
              == "https://x/pattern/steamclient/abc123.toml",
          "expand: canonical template");

    // Repeated placeholders all expand.
    Check(ExpandTemplate("{channel}/{channel}/{sha256}/{sha256}",
                         "c", "p", "s") == "c/c/s/s",
          "expand: repeated placeholders");

    // No placeholders → unchanged.
    Check(ExpandTemplate("https://x/static.toml", "c", "p", "s")
              == "https://x/static.toml",
          "expand: no placeholders is identity");

    // Values containing placeholder-like text in EARLIER slots get expanded
    // by LATER passes (documented order quirk: channel→component→sha256).
    Check(ExpandTemplate("{channel}/{component}/{sha256}",
                         "{component}", "real", "deadbeef")
              == "real/real/deadbeef",
          "expand: channel value '{component}' is expanded by the component pass");

    // A sha256-looking value must not be re-scanned (it is substituted last).
    Check(ExpandTemplate("{sha256}", "c", "{sha256}", "s") == "s",
          "expand: component '{sha256}' still gets replaced by real sha");

    // Empty substitutions.
    Check(ExpandTemplate("{channel}|{component}|{sha256}", "", "", "") == "||",
          "expand: empty values");

    // Adversarial: format-string-looking and percent content pass through raw.
    Check(ExpandTemplate("{channel}/{component}/{sha256}",
                         "%s%n{0}", "../../etc", "a\rb")
              == "%s%n{0}/../../etc/a\rb",
          "expand: hostile values are substituted literally, never interpreted");

    // Huge template doesn't crash and expands linearly.
    {
        constexpr int kPlaceholderCount = 10000;
        constexpr std::string_view kSha = "0123456789abcdef";
        std::string big;
        for (int i = 0; i < kPlaceholderCount; ++i) big += "{sha256}/";
        const std::string out = ExpandTemplate(big, "c", "p", kSha);
        Check(out.size() == static_cast<size_t>(kPlaceholderCount) * (kSha.size() + 1),
              "expand: 10k placeholders");
        Check(out.find("{sha256}") == std::string::npos, "expand: no placeholder survives");
    }

    // UTF-8 / non-ASCII bytes pass through untouched.
    Check(ExpandTemplate("{channel}/{component}/{sha256}",
                         "canal", "componente", "")
              == "canal/componente/",
          "expand: UTF-8 values");

    std::printf("%d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
