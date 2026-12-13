#!/usr/bin/env python3
"""Generate src/Utils/Update/ManifestSignatureVectors.h from the shared vectors at
contracts/examples/manifest-signatures.json. The header embeds the vectors so the
AppUpdater self-test proves the C++ canonicalization against the same corpus the
C# suite (LuaTools SharedManifestVectorTests) and sign-manifest.py verify use.

Usage: python scripts/gen-signature-vectors.py
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VECTORS = ROOT / "contracts" / "examples" / "manifest-signatures.json"
OUT = ROOT / "src" / "Utils" / "Update" / "ManifestSignatureVectors.h"

# SharedVector member order — must match the struct in the generated header and the
# positional Fields construction in RunSharedVectorSelfTest.
FIELD_KEYS = ["schemaVersion", "version", "path", "sha256", "keyId",
              "generatedAt", "expiresAt"]


def cstr(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def main() -> int:
    data = json.loads(VECTORS.read_text(encoding="utf-8"))
    lines = [
        "// GENERATED FILE — do not edit.",
        "// Source: contracts/examples/manifest-signatures.json (LuaTools repo), the shared",
        "// SEC-002 Ed25519 vectors. Regenerate with scripts/gen-signature-vectors.py.",
        "#pragma once",
        '#include "ManifestSignature.h"',
        "",
        "namespace ManifestSignature {",
        "struct SharedVector {",
        "    const char* name;",
    ]
    for key in FIELD_KEYS:
        lines.append(f"    const char* {key};")
    lines += [
        "    const char* signature;",
        "    const char* minLuaToolsVersion;",
        "    const char* minBstVersion;",
        "    const char* publicKeyB64;",
        "    Status expected;",
        "};",
        "",
        "static const SharedVector kSharedVectors[] = {",
    ]
    for v in data["vectors"]:
        f = v["fields"]
        cols = [cstr(v["name"])]
        cols += [cstr(f.get(k, "")) for k in FIELD_KEYS]
        cols.append(cstr(v.get("signatureB64", "")))
        cols.append(cstr(f.get("minLuaToolsVersion", "")))
        cols.append(cstr(f.get("minBstVersion", "")))
        cols.append(cstr(v["publicKeyB64"]))
        cols.append("Status::" + v["expected"])
        lines.append("    {" + ", ".join(cols) + "},")
    lines += [
        "};",
        "static const size_t kSharedVectorCount = sizeof(kSharedVectors) / sizeof(kSharedVectors[0]);",
        "}",
        "",
    ]
    OUT.write_text("\n".join(lines), encoding="utf-8", newline="\n")
    print(f"wrote {OUT.name}: {len(data['vectors'])} vectors")
    return 0


if __name__ == "__main__":
    sys.exit(main())
