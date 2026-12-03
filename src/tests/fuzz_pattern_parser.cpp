// SEC-020: libFuzzer harness for the signature parser core.
//
// Adversarial surface: pattern files are remote-delivered content parsed inside a
// hook DLL — a crash or UB here is a crash inside Steam. The harness drives three
// parse paths with the same input under different interpretations:
//   1. full TOML body → ParsePatternString (the remote pattern file path)
//   2. raw bytes as signature string → ParseSig
//   3. valid patterns then scanned over the input as a memory image → ScanBytes
//
// Build (clang-cl only — libFuzzer is a clang feature):
//   clang-cl /fsanitize=fuzzer,address fuzz_pattern_parser.cpp ...
// CI runs it bounded (-max_total_time); crashes fail the job.

#include "Utils/SteamMetadata/PatternCore.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size == 0 || size > 64 * 1024)
        return 0;   // real pattern files are small — bound the interesting space

    const std::string body(reinterpret_cast<const char*>(data), size);

    // 1. Full TOML pattern-file parse — must never crash or throw past the API.
    std::string error;
    PatternCore::PatternMap map = PatternCore::ParsePatternString(body, &error);

    // 2. Direct signature parse of the raw input.
    std::vector<uint8_t> sigBytes, sigMask;
    if (PatternCore::ParseSig(body, sigBytes, sigMask)) {
        // 3. Scan for it over the input itself as the memory image — exercises the
        // scanner with attacker-controlled patterns AND attacker-controlled memory.
        volatile const void* hit =
            PatternCore::ScanBytes(data, size, sigBytes, sigMask);
        (void)hit;
    }

    // 4. Scan using patterns the TOML parse produced, if any — cross-coverage of
    //    realistically-shaped sigs without needing a seed corpus.
    for (const auto& kv : map) {
        std::vector<uint8_t> pb, pm;
        if (PatternCore::ParseSig(kv.second.sig, pb, pm) && !pb.empty()) {
            volatile const void* hit = PatternCore::ScanBytes(data, size, pb, pm);
            (void)hit;
        }
    }
    return 0;
}
