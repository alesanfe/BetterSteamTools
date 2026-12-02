#pragma once

#include <string>
#include <string_view>

// TEST-002 (C++ side): pure URL-template logic for RemoteToml, decoupled from
// WinHTTP/Config/filesystem so it can be unit-tested adversarially. RemoteToml.cpp
// keeps the I/O; this header owns the string mechanics.
namespace RemoteTomlTemplates {

    inline bool HasPlaceholder(std::string_view text, std::string_view placeholder)
    {
        return text.find(placeholder) != std::string_view::npos;
    }

    // A usable template must carry all three substitutions — anything less would
    // produce a URL missing the channel, component or content hash.
    inline bool IsValidTemplate(std::string_view urlTemplate)
    {
        return HasPlaceholder(urlTemplate, "{channel}") &&
               HasPlaceholder(urlTemplate, "{component}") &&
               HasPlaceholder(urlTemplate, "{sha256}");
    }

    inline void ReplaceAll(std::string& text,
                           std::string_view from,
                           std::string_view to)
    {
        size_t pos = 0;
        while ((pos = text.find(from, pos)) != std::string::npos) {
            text.replace(pos, from.size(), to);
            pos += to.size();
        }
    }

    // Order matters: channel → component → sha256. A substituted value that itself
    // contains a later placeholder WILL be expanded (documented quirk — channel and
    // component are app-controlled constants, not attacker input).
    inline std::string ExpandTemplate(std::string urlTemplate,
                                      std::string_view channel,
                                      std::string_view component,
                                      std::string_view sha256)
    {
        ReplaceAll(urlTemplate, "{channel}", channel);
        ReplaceAll(urlTemplate, "{component}", component);
        ReplaceAll(urlTemplate, "{sha256}", sha256);
        return urlTemplate;
    }

} // namespace RemoteTomlTemplates
