#pragma once

// SEC-030: the one supported way to serialize JSON request bodies. Small by
// design — this project only needs flat objects — but correct about the two
// things hand-built concatenation keeps getting wrong: string escaping and
// comma placement. Do not add a raw/unescaped field API; callers that need a
// nested structure should extend this writer instead of bypassing it.

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace JsonWriter {

namespace detail {

constexpr unsigned char kFirstPrintable = 0x20;
constexpr unsigned char kHexMask = 0x0F;
constexpr unsigned char kHighNibbleShift = 4;
constexpr std::size_t kEscapeReserveSlack = 8;
constexpr char kHexDigits[] = "0123456789abcdef";

inline void AppendEscaped(std::string& out, std::string_view value)
{
    for (const char ch : value) {
        const auto byte = static_cast<unsigned char>(ch);
        switch (byte) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b";  break;
            case '\f': out += "\\f";  break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:
                if (byte < kFirstPrintable) {
                    out += "\\u00";
                    out.push_back(kHexDigits[byte >> kHighNibbleShift]);
                    out.push_back(kHexDigits[byte & kHexMask]);
                } else {
                    // Bytes >= 0x20 pass through unchanged. Inputs are already
                    // UTF-8 at the project boundary, and multi-byte sequences
                    // must not be split into JSON \u escapes byte-by-byte.
                    out.push_back(ch);
                }
        }
    }
}

} // namespace detail

// Escape a JSON string value (without surrounding quotes). Exposed for tests
// and for future writers; object construction should normally use Object.
[[nodiscard]] inline std::string Escape(std::string_view value)
{
    std::string out;
    out.reserve(value.size() + detail::kEscapeReserveSlack);
    detail::AppendEscaped(out, value);
    return out;
}

// Flat JSON object writer. Field order is insertion order, which keeps wire
// fixtures deterministic; keys are escaped as strictly as values.
class Object
{
public:
    Object& AddString(std::string_view key, std::string_view value)
    {
        AddKey(key);
        out_.push_back('"');
        detail::AppendEscaped(out_, value);
        out_.push_back('"');
        return *this;
    }

    Object& AddNumber(std::string_view key, uint64_t value)
    {
        AddKey(key);
        out_ += std::to_string(value);
        return *this;
    }

    Object& AddBool(std::string_view key, bool value)
    {
        AddKey(key);
        out_ += value ? "true" : "false";
        return *this;
    }

    Object& AddNull(std::string_view key)
    {
        AddKey(key);
        out_ += "null";
        return *this;
    }

    [[nodiscard]] std::string Str() const
    {
        return out_ + '}';
    }

private:
    void AddKey(std::string_view key)
    {
        if (!first_) {
            out_.push_back(',');
        }
        first_ = false;
        out_.push_back('"');
        detail::AppendEscaped(out_, key);
        out_ += "\":";
    }

    std::string out_ = "{";
    bool first_ = true;
};

} // namespace JsonWriter
