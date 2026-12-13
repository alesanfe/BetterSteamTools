// TEST-002 (C++ side): adversarial + shared-vector tests for ManifestSignature —
// the SEC-002 update-manifest verifier. Mirrors the C# SignedManifestTests cases
// plus the shared contracts/examples vectors, so a divergence in canonical
// payload, base64 handling, or status mapping fails here AND in dotnet test.
//
// Dependency-free by design: compiled without OPENSTEAMTOOL_LOGGING_ENABLED,
// so Log.h reduces LOG_* to no-ops and this target links only the sources
// under test (ManifestSignature.cpp + vendored ed25519).
//
// Build & run (from repo root, after the main configure):
//   cmake -S src -B build -DOPENSTEAMTOOL_BUILD_TESTS=ON
//   cmake --build build --config Release --target manifest_signature_tests
//   ctest --test-dir build -C Release --output-on-failure
//   # or run the exe directly for per-case output:
//   build/Release/manifest_signature_tests.exe

#include "Utils/Update/ManifestSignature.h"
#include "Utils/Update/ManifestSignatureVectors.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <utility>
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

void ExpectStatus(const char* name, const ManifestSignature::Fields& f,
                  ManifestSignature::Status want,
                  const std::pair<const char*, const char*>* keys = nullptr,
                  size_t keyCount = 0)
{
    const auto got = ManifestSignature::Verify(f, keys, keyCount);
    char buf[192];
    std::snprintf(buf, sizeof(buf), "%s: want %s, got %s",
                  name, ManifestSignature::ToString(want), ManifestSignature::ToString(got));
    Check(got == want, buf);
}

// The real signed v1.1.1 manifest from the shared vectors — fields verbatim,
// signature intact. Used as the base for tamper cases.
const ManifestSignature::SharedVector* FindVector(const char* name)
{
    for (const auto& v : ManifestSignature::kSharedVectors)
        if (std::strcmp(v.name, name) == 0) return &v;
    return nullptr;
}

ManifestSignature::Fields FieldsOf(const ManifestSignature::SharedVector& v)
{
    return ManifestSignature::Fields{v.schemaVersion, v.version, v.path, v.sha256,
                                     v.keyId, v.generatedAt, v.expiresAt, v.signature,
                                     v.minLuaToolsVersion, v.minBstVersion};
}

const std::pair<const char*, const char*>* KeysOf(const ManifestSignature::SharedVector& v,
                                                  size_t& count)
{
    // One-entry table is fine — Verify only reads [0, count).
    static thread_local std::pair<const char*, const char*> k[1];
    k[0] = {v.keyId, v.publicKeyB64};
    count = 1;
    return k;
}

} // namespace

int main()
{
    // ── 1. Shared vectors: every implementation must agree ──────────────
    for (const auto& v : ManifestSignature::kSharedVectors) {
        ManifestSignature::Fields f = FieldsOf(v);
        size_t n = 0;
        const auto* keys = KeysOf(v, n);   // separate statement — arg eval order is unspecified
        ExpectStatus(v.name, f, v.expected, keys, n);
    }

    const auto* real = FindVector("real-v1.1.1");
    Check(real != nullptr, "shared vector 'real-v1.1.1' present");
    if (!real) return 1;

    // ── 2. Embedded production key table ────────────────────────────────
    // The real manifest must verify with NO injected keys — proves the compiled-in
    // bst-manifest-2026-12 public key matches what the publisher signed with.
    ExpectStatus("embedded-key real manifest", FieldsOf(*real),
                 ManifestSignature::Status::Valid);

    // ── 3. Tamper cases (signature stays, one field changes) ────────────
    {
        auto f = FieldsOf(*real);
        f.version = "v9.9.9";
        ExpectStatus("tampered version", f, ManifestSignature::Status::BadSignature);
    }
    {
        auto f = FieldsOf(*real);
        f.sha256 = std::string(64, 'b');
        ExpectStatus("tampered sha256", f, ManifestSignature::Status::BadSignature);
    }
    {
        auto f = FieldsOf(*real);
        f.path = "opensteamtool/v9.9.9/OpenSteamTool.dll";
        ExpectStatus("tampered path", f, ManifestSignature::Status::BadSignature);
    }
    {
        auto f = FieldsOf(*real);
        f.expiresAt = "2999-01-01T00:00:00.000Z";   // forged freshness, sig now stale
        ExpectStatus("tampered expiresAt", f, ManifestSignature::Status::BadSignature);
    }

    // ── 4. Malformed signature envelope ─────────────────────────────────
    {
        auto f = FieldsOf(*real);
        f.signature = "!!!not-base64!!!";
        ExpectStatus("garbage signature", f, ManifestSignature::Status::Malformed);
    }
    {
        auto f = FieldsOf(*real);
        f.signature = std::string(f.signature).substr(0, 44);  // valid b64, 33 bytes ≠ 64
        ExpectStatus("short signature", f, ManifestSignature::Status::Malformed);
    }
    {
        auto f = FieldsOf(*real);
        f.signature = "";
        ExpectStatus("empty signature field", f, ManifestSignature::Status::Unsigned);
    }
    {
        auto f = FieldsOf(*real);
        f.keyId = "";
        ExpectStatus("missing keyId", f, ManifestSignature::Status::Malformed);
    }
    {
        auto f = FieldsOf(*real);
        f.schemaVersion = "";
        ExpectStatus("missing schemaVersion", f, ManifestSignature::Status::Malformed);
    }
    {
        auto f = FieldsOf(*real);
        f.generatedAt = "";
        ExpectStatus("missing generatedAt", f, ManifestSignature::Status::Malformed);
    }

    // ── 5. Trust decisions ──────────────────────────────────────────────
    {
        auto f = FieldsOf(*real);
        f.keyId = "attacker-key";   // unknown keyId → never auto-accept
        ExpectStatus("unknown keyId", f, ManifestSignature::Status::UnknownKey);
    }
    {
        auto f = FieldsOf(*real);
        f.schemaVersion = "99";     // newer than this build understands
        ExpectStatus("future schemaVersion", f, ManifestSignature::Status::UnsupportedVersion);
    }
    {
        auto f = FieldsOf(*real);
        f.schemaVersion = "abc";    // non-integer schema
        ExpectStatus("non-integer schemaVersion", f, ManifestSignature::Status::UnsupportedVersion);
    }
    {
        // schemaVersion "0" — parses, not > supported, so it proceeds to signature
        // verification and fails there (payload covers schemaVersion → sig mismatch).
        auto f = FieldsOf(*real);
        f.schemaVersion = "0";
        ExpectStatus("schemaVersion 0", f, ManifestSignature::Status::BadSignature);
    }

    // ── 6. Iso8601UtcNow sanity: must produce the fixed-width UTC shape ──
    // (internal function — exercised indirectly: 'expired' vector relies on it.)

    std::printf("%s — %d checks, %d failure%s\n",
                g_failures ? "FAILED" : "ALL PASS", g_checks, g_failures,
                g_failures == 1 ? "" : "s");
    return g_failures ? 1 : 0;
}
