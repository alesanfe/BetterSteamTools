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
    const char* minLuaToolsVersion;
    const char* minBstVersion;
    const char* publicKeyB64;
    Status expected;
};

static const SharedVector kSharedVectors[] = {
    {"real-v1.1.1", "1", "v1.1.1", "opensteamtool/v1.1.1/OpenSteamTool.dll", "ba1175f6750b15ae4e2f62234910fa004cc07a0a82a0dd71f95a35af460357d4", "bst-manifest-2026-12", "2026-12-02T08:56:54.616Z", "2027-12-02T08:56:54.616Z", "7zGj9Gf7+S6a4r2SqFyXGgIF/1zVs7F/OBafElQ57EyW9Vd9pmSaoAAn6xlOLlAL9DFN4ooENBvKMk671qq8DA==", "", "", "8B9QCulZObsUkeXtKZHnOvaGolt4zXCMiPr2YI7kyC4=", Status::Valid},
    {"tampered-sha256", "1", "v1.1.1", "opensteamtool/v1.1.1/OpenSteamTool.dll", "0000000000000000000000000000000000000000000000000000000000000000", "bst-manifest-2026-12", "2026-12-02T08:56:54.616Z", "2027-12-02T08:56:54.616Z", "7zGj9Gf7+S6a4r2SqFyXGgIF/1zVs7F/OBafElQ57EyW9Vd9pmSaoAAn6xlOLlAL9DFN4ooENBvKMk671qq8DA==", "", "", "8B9QCulZObsUkeXtKZHnOvaGolt4zXCMiPr2YI7kyC4=", Status::BadSignature},
    {"expired", "1", "v1.1.1", "opensteamtool/v1.1.1/OpenSteamTool.dll", "ba1175f6750b15ae4e2f62234910fa004cc07a0a82a0dd71f95a35af460357d4", "bst-manifest-2026-12", "2025-01-01T00:00:00.000Z", "2025-06-01T00:00:00.000Z", "ew4CYxaV9NI2fnOa+7GKpPRjCQudXXkpGR3Y4w/JApwGJDWpX1D2FIghYJvK+IDNIPSLheQTYd+VYZdm3j0TBg==", "", "", "8B9QCulZObsUkeXtKZHnOvaGolt4zXCMiPr2YI7kyC4=", Status::Expired},
    {"future-schema", "99", "v1.1.1", "opensteamtool/v1.1.1/OpenSteamTool.dll", "ba1175f6750b15ae4e2f62234910fa004cc07a0a82a0dd71f95a35af460357d4", "bst-manifest-2026-12", "2026-12-02T08:56:54.616Z", "2027-12-02T08:56:54.616Z", "tn6DUWCQjLrvwXV3jF2I/1V9wGql9hMu79yWtcLJEbxWPxEzfKyOSXc2AcYM66lrtYFmSmq/YAe5KNwfOfohDw==", "", "", "8B9QCulZObsUkeXtKZHnOvaGolt4zXCMiPr2YI7kyC4=", Status::UnsupportedVersion},
    {"min-versions-valid", "1", "v9.9.9-test", "opensteamtool/v9.9.9-test/OpenSteamTool.dll", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "test-compat-key", "2026-12-13T00:00:00.000Z", "2027-12-13T00:00:00.000Z", "f5u4BrRzvhnIzFUSidJI8Y+/wL/tVeAm1vxVV4nUpaJEEAdGkLdy8hQ4XQEp0pvCKY2XTw7t5Swb2tfl09R1AQ==", "1.2.0", "v1.2.0", "IVL40Zt5HSRFMkLhXy6rbLfP+ntqXtMAl5YOBpiB2xI=", Status::Valid},
    {"min-versions-stripped", "1", "v9.9.9-test", "opensteamtool/v9.9.9-test/OpenSteamTool.dll", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "test-compat-key", "2026-12-13T00:00:00.000Z", "2027-12-13T00:00:00.000Z", "f5u4BrRzvhnIzFUSidJI8Y+/wL/tVeAm1vxVV4nUpaJEEAdGkLdy8hQ4XQEp0pvCKY2XTw7t5Swb2tfl09R1AQ==", "", "", "IVL40Zt5HSRFMkLhXy6rbLfP+ntqXtMAl5YOBpiB2xI=", Status::BadSignature},
};
static const size_t kSharedVectorCount = sizeof(kSharedVectors) / sizeof(kSharedVectors[0]);
}
