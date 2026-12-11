// SEC-030: wire-format tests for the single JSON serialization writer.
// These are exact-output tests on purpose: request bodies are security-sensitive
// wire data, so escaping and comma placement must not drift.

#include "Utils/Support/JsonWriter.h"

#include <cstdio>
#include <string>

namespace {

int g_failures = 0;
int g_checks = 0;


void ExpectEq(const std::string& got, const std::string& want, const char* what)
{
    ++g_checks;
    if (got != want) {
        ++g_failures;
        std::printf("FAIL  %s\n  got : %s\n  want: %s\n", what, got.c_str(), want.c_str());
    }
}

} // namespace

int main()
{
    ExpectEq(JsonWriter::Object().Str(), "{}", "empty object");

    ExpectEq(JsonWriter::Object()
                 .AddString("code", "abc")
                 .Str(),
             "{\"code\":\"abc\"}", "single string field");

    ExpectEq(JsonWriter::Object()
                 .AddString("one", "1")
                 .AddString("two", "2")
                 .Str(),
             "{\"one\":\"1\",\"two\":\"2\"}", "comma placement is deterministic");

    ExpectEq(JsonWriter::Object()
                 .AddString("code", "quote\" backslash\\ line\n tab\t")
                 .Str(),
             "{\"code\":\"quote\\\" backslash\\\\ line\\n tab\\t\"}",
             "quotes, backslashes and whitespace are escaped");

    std::string controls = "x";
    controls.push_back('\x01');
    controls.push_back('\x1F');
    ExpectEq(JsonWriter::Object().AddString("control", controls).Str(),
             "{\"control\":\"x\\u0001\\u001f\"}", "control bytes use lowercase unicode escapes");

    ExpectEq(JsonWriter::Object()
                 .AddString("key\"\\\n", "value")
                 .Str(),
             "{\"key\\\"\\\\\\n\":\"value\"}", "keys are escaped as strictly as values");

    ExpectEq(JsonWriter::Object()
                 .AddNumber("n", 18446744073709551615ULL)
                 .AddBool("yes", true)
                 .AddBool("no", false)
                 .AddNull("missing")
                 .Str(),
             "{\"n\":18446744073709551615,\"yes\":true,\"no\":false,\"missing\":null}",
             "primitive field types");

    ExpectEq(JsonWriter::Escape("plain"), "plain", "Escape leaves safe text unchanged");

    std::printf("%s (%d checks, %d failures)\n",
                g_failures ? "FAILURES" : "ALL PASS", g_checks, g_failures);
    return g_failures ? 1 : 0;
}
