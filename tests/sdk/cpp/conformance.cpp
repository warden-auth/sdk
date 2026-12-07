// sdk/PROTOCOL.md §3-4 against tests/sdk/run_conformance.py's mock server.
#include <cctype>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#include "../../../sdk/cpp/warden.hpp"

static std::string lower(std::string s) {
    for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

int main() {
    const std::string url = warden::detail::env("WARDEN_CONF_URL"), public_key = warden::detail::env("WARDEN_CONF_PUBLIC_KEY");
    std::ifstream cases(warden::detail::env("WARDEN_CONF_CASES"));
    std::vector<std::string> failures;
    std::string line;
    while (std::getline(cases, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.find_first_not_of(" \t") == std::string::npos || line[0] == '#') continue;
        std::istringstream row(line);
        std::string name, expect;
        row >> name >> expect;

        warden::Client app(name, public_key, "1.0", url);
        app.hwid = "conformance-hwid";
        auto res = app.init();
        if (expect == "ok") {
            if (!res.success || app.session_id != "conformance-session") failures.push_back(name + ": expected success, got \"" + res.message + "\"");
        } else if (res.success) {
            failures.push_back(name + ": accepted, expected rejection (" + expect + ")");
        } else if (expect != "error" && lower(res.message).find(lower(expect)) == std::string::npos) {
            failures.push_back(name + ": message \"" + res.message + "\" should mention \"" + expect + "\"");
        } else if (!app.session_id.empty()) {
            failures.push_back(name + ": rejected response still set a session");
        }
    }
    if (failures.empty()) {
        std::cout << "CONFORMANCE OK\n";
        return 0;
    }
    for (const auto& f : failures) std::cout << f << "\n";
    return 1;
}
