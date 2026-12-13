#!/usr/bin/env python3
"""SEC-002 manifest signer for the release pipeline.

Produces a complete, signed latest.toml (schemaVersion/keyId/generatedAt/
expiresAt/signature) so the in-DLL updater's Ed25519 verification actually
has something to verify. Canonical payload format MUST match
src/Utils/Update/ManifestSignature.cpp byte for byte:

    luatools-manifest-v1\n
    schemaVersion\n
    version\n
    path\n
    sha256\n
    keyId\n
    generatedAt\n
    expiresAt\n

Modes:
  sign    — sign a manifest (needs MANIFEST_SIGNING_KEY, base64 32-byte seed)
  verify  — check every shared vector (validates canonicalization against
            the real published signature — proof of byte-exactness)
"""
import argparse
import base64
import json
import sys
from datetime import datetime, timedelta, timezone

DOMAIN = "luatools-manifest-v1"


def canonical_payload(fields: dict) -> bytes:
    parts = [DOMAIN,
             fields["schemaVersion"], fields["version"], fields["path"],
             fields["sha256"], fields["keyId"], fields["generatedAt"],
             fields["expiresAt"]]
    # INT-002: compat gates append only when present, fixed order — mirrors
    # ManifestSignature.CanonicalPayload (C#) and CanonicalPayloadImpl (C++).
    # Presence itself is signature-committed: the gate can neither be stripped
    # from nor injected into a signed manifest.
    if fields.get("minLuaToolsVersion"):
        parts.append(fields["minLuaToolsVersion"])
    if fields.get("minBstVersion"):
        parts.append(fields["minBstVersion"])
    return ("\n".join(parts) + "\n").encode("utf-8")


def _iso(t) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def iso_now() -> str:
    return _iso(datetime.now(timezone.utc))


def iso_in(days: int) -> str:
    return _iso(datetime.now(timezone.utc) + timedelta(days=days))


def status_of(fields: dict, public_key_b64: str, signature_b64: str) -> str:
    """Mirror of ManifestSignature::Verify in C++ — same order of checks:
    schema → crypto → freshness. Python-side proof that both implementations
    agree on every shared vector."""
    from nacl.signing import VerifyKey
    from nacl.exceptions import BadSignatureError
    sv = fields.get("schemaVersion", "")
    if not sv.isdigit() or int(sv) > 1:
        return "UnsupportedVersion"
    try:
        vk = VerifyKey(base64.b64decode(public_key_b64))
        vk.verify(canonical_payload(fields), base64.b64decode(signature_b64))
    except (BadSignatureError, Exception):
        return "BadSignature"
    exp = fields.get("expiresAt", "")
    if len(exp) != 24 or exp < iso_now():
        return "Expired"
    return "Valid"


def cmd_verify(vectors_path: str) -> int:
    """Validate canonicalization + semantic checks against the shared vectors —
    including the REAL published signature (proof of byte-exactness)."""
    data = json.load(open(vectors_path, encoding="utf-8"))
    assert data["canonicalDomain"] == DOMAIN, "domain mismatch"
    ok = bad = 0
    for v in data["vectors"]:
        got = status_of(v["fields"], v["publicKeyB64"], v["signatureB64"])
        want = v["expected"]
        if got == want:
            ok += 1
            print(f"  {v['name']}: {got} as expected — OK")
        else:
            bad += 1
            print(f"  {v['name']}: MISMATCH — expected {want}, got {got}")
    print(f"{ok} vectors OK, {bad} mismatches")
    return 1 if bad else 0


def cmd_sign(args) -> int:
    from nacl.signing import SigningKey
    key_b64 = os.environ.get("MANIFEST_SIGNING_KEY", "")
    if not key_b64:
        print("MANIFEST_SIGNING_KEY env var missing (base64 32-byte Ed25519 seed)", file=sys.stderr)
        return 2
    sk = SigningKey(base64.b64decode(key_b64))
    fields = {
        "schemaVersion": "1",
        "version": args.version,
        "path": args.path,
        "sha256": args.sha256.lower(),
        "keyId": args.key_id,
        "generatedAt": iso_now(),
        "expiresAt": iso_in(args.expire_days),
    }
    if args.min_luatools_version:
        fields["minLuaToolsVersion"] = args.min_luatools_version
    if args.min_bst_version:
        fields["minBstVersion"] = args.min_bst_version
    sig = sk.sign(canonical_payload(fields)).signature
    lines = [
        f'schemaVersion = "{fields["schemaVersion"]}"',
        f'version       = "{fields["version"]}"',
        f'path          = "{fields["path"]}"',
        f'sha256        = "{fields["sha256"]}"',
        f'keyId         = "{fields["keyId"]}"',
        f'generatedAt   = "{fields["generatedAt"]}"',
        f'expiresAt     = "{fields["expiresAt"]}"',
    ]
    if "minLuaToolsVersion" in fields:
        lines.append(f'minLuaToolsVersion = "{fields["minLuaToolsVersion"]}"')
    if "minBstVersion" in fields:
        lines.append(f'minBstVersion      = "{fields["minBstVersion"]}"')
    lines.append(f'signature     = "{base64.b64encode(sig).decode()}"')
    with open(args.out, "w", encoding="ascii", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    print(f"signed manifest written to {args.out} (keyId={args.key_id})")
    return 0


import os  # noqa: E402  (used in cmd_sign; kept close to entry for readability)

def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify")
    v.add_argument("vectors")
    s = sub.add_parser("sign")
    s.add_argument("--version", required=True)
    s.add_argument("--path", required=True)
    s.add_argument("--sha256", required=True)
    s.add_argument("--key-id", default="bst-manifest-2026-12")
    s.add_argument("--expire-days", type=int, default=365)
    s.add_argument("--min-luatools-version", default=None,
                   help="INT-002: minimum LuaTools version this build requires (signed)")
    s.add_argument("--min-bst-version", default=None,
                   help="INT-002: minimum running BST component version for self-update (signed)")
    s.add_argument("--out", default="latest.toml")
    args = ap.parse_args()
    if args.cmd == "verify":
        return cmd_verify(args.vectors)
    return cmd_sign(args)


if __name__ == "__main__":
    sys.exit(main())
