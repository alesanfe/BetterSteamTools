#include "ManifestSignature.h"

#include "Utils/Logging/Log.h"
#include "Utils/Support/ed25519/ed25519.h"

#include "ManifestSignatureVectors.h" // generated — shared test vectors

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

namespace ManifestSignature {
namespace {

constexpr const char* kCanonicalDomain = "luatools-manifest-v1";
constexpr int kSupportedSchemaVersion = 1;

// Release signing keys: keyId → base64 raw Ed25519 public key. Mirrors
// ManifestSignature.TrustedPublicKeys in LuaTools — keep both in sync on rotation
// (two valid keyIds during the overlap).
const std::pair<const char*, const char*> kTrustedKeys[] = {
    // bst-manifest-2026-12 — release signing key for update manifests.
    {"bst-manifest-2026-12", "8B9QCulZObsUkeXtKZHnOvaGolt4zXCMiPr2YI7kyC4="},
};

std::string CanonicalPayloadImpl(const Fields& f)
{
    std::string out;
    out.reserve(256);
    out += kCanonicalDomain; out += '\n';
    out += f.schemaVersion;   out += '\n';
    out += f.version;         out += '\n';
    out += f.path;            out += '\n';
    out += f.sha256;          out += '\n';
    out += f.keyId;           out += '\n';
    out += f.generatedAt;     out += '\n';
    out += f.expiresAt;       out += '\n';
    // INT-002: compat fields append only when present, fixed order — mirrors
    // ManifestSignature.CanonicalPayload in LuaTools byte-for-byte.
    if (!f.minLuaToolsVersion.empty()) { out += f.minLuaToolsVersion; out += '\n'; }
    if (!f.minBstVersion.empty())      { out += f.minBstVersion;      out += '\n'; }
    return out;
}

int B64Val(char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

// RFC 4648 base64 → bytes. Returns false on malformed input.
bool Base64Decode(std::string_view in, std::vector<uint8_t>& out)
{
    out.clear();
    out.reserve(in.size() * 3 / 4);
    uint32_t acc = 0;
    int bits = 0;
    bool padding = false;
    for (char ch : in) {
        if (ch == '=') { padding = true; continue; }
        if (padding) return false;                    // data after '='
        if (ch == '\r' || ch == '\n' || ch == ' ') continue;
        int v = B64Val(ch);
        if (v < 0) return false;
        acc = (acc << 6) | static_cast<uint32_t>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<uint8_t>((acc >> bits) & 0xFF));
        }
    }
    return true;
}

// days_from_civil / civil_from_days — Howard Hinnant's public-domain algorithms.
int64_t DaysFromCivil(int64_t y, unsigned m, unsigned d)
{
    y -= m <= 2;
    const int64_t era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = static_cast<unsigned>(y - era * 400);
    const unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + static_cast<int64_t>(doe) - 719468;
}

void CivilFromDays(int64_t z, int& y, unsigned& m, unsigned& d)
{
    z += 719468;
    const int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    const unsigned doe = static_cast<unsigned>(z - era * 146097);
    const unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    y = static_cast<int>(yoe) + static_cast<int>(era) * 400;
    const unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const unsigned mp = (5 * doy + 2) / 153;
    d = doy - (153 * mp + 2) / 5 + 1;
    m = mp + (mp < 10 ? 3 : -9);
    y += m <= 2;
}

// Current UTC as "YYYY-MM-DDTHH:MM:SS.mmmZ" — same fixed-width shape the publisher writes,
// so expiresAt compares correctly as a plain string (UTC, zero-padded, millisecond precision).
std::string Iso8601UtcNow()
{
    using namespace std::chrono;
    const auto now = system_clock::now();
    const auto ms = duration_cast<milliseconds>(now.time_since_epoch()) % 1000;
    const auto secs = time_point_cast<seconds>(now);
    const auto dayCount = duration_cast<days>(secs.time_since_epoch());
    int y; unsigned mo, d;
    CivilFromDays(dayCount.count(), y, mo, d);
    const auto sod = secs.time_since_epoch() - dayCount;   // seconds since midnight
    const auto h = duration_cast<hours>(sod).count();
    const auto mi = duration_cast<minutes>(sod - hours(h)).count();
    const auto s = duration_cast<seconds>(sod - hours(h) - minutes(mi)).count();
    char buf[40];
    std::snprintf(buf, sizeof(buf), "%04d-%02u-%02uT%02lld:%02lld:%02lld.%03lldZ",
                  y, mo, d, static_cast<long long>(h), static_cast<long long>(mi),
                  static_cast<long long>(s), static_cast<long long>(ms.count()));
    return buf;
}

bool LooksLikeIso8601Utc(std::string_view s)
{
    // "YYYY-MM-DDTHH:MM:SS.mmmZ" — fixed 24 chars; positions of separators checked.
    return s.size() == 24 && s[4] == '-' && s[7] == '-' && s[10] == 'T'
        && s[13] == ':' && s[16] == ':' && s[19] == '.' && s[23] == 'Z';
}

} // namespace

const char* ToString(Status status)
{
    switch (status) {
    case Status::Unsigned: return "Unsigned";
    case Status::Valid: return "Valid";
    case Status::UnknownKey: return "UnknownKey";
    case Status::BadSignature: return "BadSignature";
    case Status::Expired: return "Expired";
    case Status::Malformed: return "Malformed";
    case Status::UnsupportedVersion: return "UnsupportedVersion";
    }
    return "?";
}

std::string CanonicalPayload(const Fields& f) { return CanonicalPayloadImpl(f); }

Status Verify(const Fields& f,
              const std::pair<const char*, const char*>* trustedKeys,
              size_t trustedKeyCount)
{
    if (f.signature.empty()) return Status::Unsigned;
    if (f.keyId.empty() || f.schemaVersion.empty() || f.generatedAt.empty() || f.expiresAt.empty())
        return Status::Malformed;

    // schemaVersion must be a plain integer <= supported.
    int sv = 0;
    {
        const std::string& s = f.schemaVersion;
        if (s.empty() || !std::all_of(s.begin(), s.end(), [](char c) { return std::isdigit(static_cast<unsigned char>(c)); }))
            return Status::UnsupportedVersion;
        sv = std::stoi(s);
        if (sv > kSupportedSchemaVersion) return Status::UnsupportedVersion;
    }

    if (trustedKeys == nullptr) {
        trustedKeys = kTrustedKeys;
        trustedKeyCount = sizeof(kTrustedKeys) / sizeof(kTrustedKeys[0]);
    }

    const char* pkB64 = nullptr;
    for (size_t i = 0; i < trustedKeyCount; ++i) {
        if (f.keyId == trustedKeys[i].first) { pkB64 = trustedKeys[i].second; break; }
    }
    if (pkB64 == nullptr) return Status::UnknownKey;

    std::vector<uint8_t> sig, pk;
    if (!Base64Decode(f.signature, sig) || sig.size() != 64) return Status::Malformed;
    if (!Base64Decode(pkB64, pk) || pk.size() != 32) return Status::Malformed;

    const std::string payload = CanonicalPayloadImpl(f);
    if (ed25519_verify(sig.data(), reinterpret_cast<const unsigned char*>(payload.data()),
                       payload.size(), pk.data()) != 1)
        return Status::BadSignature;

    // Signature authentic — now enforce freshness. expiresAt must be ISO-8601 UTC; an
    // unparseable date fails closed as expired rather than malformed (it IS signed data,
    // just stale/hostile).
    if (!LooksLikeIso8601Utc(f.expiresAt) || f.expiresAt < Iso8601UtcNow())
        return Status::Expired;

    return Status::Valid;
}

int RunSharedVectorSelfTest()
{
    int failures = 0;
    for (const auto& v : kSharedVectors) {
        Fields f{v.schemaVersion, v.version, v.path, v.sha256,
                 v.keyId, v.generatedAt, v.expiresAt, v.signature,
                 v.minLuaToolsVersion, v.minBstVersion};
        std::vector<uint8_t> pk;
        if (!Base64Decode(v.publicKeyB64, pk) || pk.size() != 32) {
            ++failures;
            continue;
        }
        const std::pair<const char*, const char*> keys[] = {{v.keyId, v.publicKeyB64}};
        const Status got = Verify(f, keys, 1);
        const Status want = v.expected;
        if (got != want) {
            LOG_WARN("ManifestSignature self-test '{}' FAILED: expected {}, got {}",
                     v.name, ToString(want), ToString(got));
            ++failures;
        }
    }
    if (failures == 0)
        LOG_INFO("ManifestSignature self-test: {} vectors OK", kSharedVectorCount);
    return failures;
}

} // namespace ManifestSignature
