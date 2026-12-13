#pragma once

#include <cstdint>
#include <string>

namespace ManifestSignature {

// SEC-002: Ed25519 verification for signed update manifests — the C++ mirror of
// LuaTools' ManifestSignature (Infrastructure/Security). Statuses match 1:1 so the
// shared test vectors in contracts/examples/manifest-signatures.json produce the
// same verdict on both sides.
enum class Status {
    Unsigned,          // no signature field — legacy manifest, accepted during rollout
    Valid,
    UnknownKey,        // keyId not in the trusted set — never auto-accept
    BadSignature,
    Expired,           // signature valid but expiresAt is past
    Malformed,         // required fields missing / bad base64 / bad lengths
    UnsupportedVersion // schemaVersion newer than this build understands
};

const char* ToString(Status status);

// The signed fields of latest.toml v2, kept raw — they are what the signature covers.
struct Fields {
    std::string schemaVersion;
    std::string version;
    std::string path;
    std::string sha256;
    std::string keyId;
    std::string generatedAt;
    std::string expiresAt;
    std::string signature;   // empty = unsigned
    // INT-002 version-compat gates. absent/empty = no floor. When present they are
    // inside the signed payload (appended after expiresAt, fixed order, only when
    // present), so a compromised mirror can neither strip nor inject them.
    std::string minLuaToolsVersion;
    std::string minBstVersion;
};

// Canonical payload — MUST match C# ManifestSignature.CanonicalPayload byte-for-byte:
//   "luatools-manifest-v1\n" + schemaVersion + '\n' + version + '\n' + path + '\n'
//   + sha256 + '\n' + keyId + '\n' + generatedAt + '\n' + expiresAt + '\n'
// UTF-8, LF, values verbatim.
std::string CanonicalPayload(const Fields& f);

// Verify signature then expiry. trustedKeys may be injected (tests); nullptr uses
// the compiled-in release set.
Status Verify(const Fields& f,
              const std::pair<const char*, const char*>* trustedKeys = nullptr,
              size_t trustedKeyCount = 0);

// Runs every shared vector embedded from contracts/examples/manifest-signatures.json.
// Returns the number of failures (0 = all pass). Called once at startup in Debug.
int RunSharedVectorSelfTest();

} // namespace ManifestSignature
