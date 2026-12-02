// GENERATED FILE — do not edit.
// Source: contracts/examples/manifest-signatures.json (LuaTools repo), the shared
// SEC-002 Ed25519 vectors. Regenerate with scripts/gen-signature-vectors.py.
#pragma once
#include "ManifestSignature.h"

namespace ManifestSignature {
struct SharedVector {
    const char* name;
    const char* schemaVersion;
    const char* version;
    const char* path;
    const char* sha256;
    const char* keyId;
    const char* generatedAt;
    const char* expiresAt;
    const char* signature;
    const char* publicKeyB64;
    Status expected;
};

static const SharedVector kSharedVectors[] = {
    {"real-v1.1.1", "1", "v1.1.1", "opensteamtool/v1.1.1/OpenSteamTool.dll", "ba1175f6750b15ae4e2f62234910fa004cc07a0a82a0dd71f95a35af460357d4", "bst-manifest-2026-12", "2026-12-02T08:56:54.616Z", "2027-12-02T08:56:54.616Z", "7zGj9Gf7+S6a4r2SqFyXGgIF/1zVs7F/OBafElQ57EyW9Vd9pmSaoAAn6xlOLlAL9DFN4ooENBvKMk671qq8DA==", "8B9QCulZObsUkeXtKZHnOvaGolt4zXCMiPr2YI7kyC4=", Status::Valid},
    {"tampered-sha256", "1", "v1.1.1", "opensteamtool/v1.1.1/OpenSteamTool.dll", "0000000000000000000000000000000000000000000000000000000000000000", "bst-manifest-2026-12", "2026-12-02T08:56:54.616Z", "2027-12-02T08:56:54.616Z", "7zGj9Gf7+S6a4r2SqFyXGgIF/1zVs7F/OBafElQ57EyW9Vd9pmSaoAAn6xlOLlAL9DFN4ooENBvKMk671qq8DA==", "8B9QCulZObsUkeXtKZHnOvaGolt4zXCMiPr2YI7kyC4=", Status::BadSignature},
    {"expired", "1", "v1.1.1", "opensteamtool/v1.1.1/OpenSteamTool.dll", "ba1175f6750b15ae4e2f62234910fa004cc07a0a82a0dd71f95a35af460357d4", "bst-manifest-2026-12", "2025-01-01T00:00:00.000Z", "2025-06-01T00:00:00.000Z", "ew4CYxaV9NI2fnOa+7GKpPRjCQudXXkpGR3Y4w/JApwGJDWpX1D2FIghYJvK+IDNIPSLheQTYd+VYZdm3j0TBg==", "8B9QCulZObsUkeXtKZHnOvaGolt4zXCMiPr2YI7kyC4=", Status::Expired},
    {"future-schema", "99", "v1.1.1", "opensteamtool/v1.1.1/OpenSteamTool.dll", "ba1175f6750b15ae4e2f62234910fa004cc07a0a82a0dd71f95a35af460357d4", "bst-manifest-2026-12", "2026-12-02T08:56:54.616Z", "2027-12-02T08:56:54.616Z", "tn6DUWCQjLrvwXV3jF2I/1V9wGql9hMu79yWtcLJEbxWPxEzfKyOSXc2AcYM66lrtYFmSmq/YAe5KNwfOfohDw==", "8B9QCulZObsUkeXtKZHnOvaGolt4zXCMiPr2YI7kyC4=", Status::UnsupportedVersion},
};
static const size_t kSharedVectorCount = sizeof(kSharedVectors) / sizeof(kSharedVectors[0]);
}
