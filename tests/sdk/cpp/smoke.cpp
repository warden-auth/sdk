#include <cctype>
#include <cstdlib>
#include <iostream>
#include <string>

#include "../../../sdk/cpp/warden.hpp"

static void step(int n, bool ok, const std::string& what) {
    if (ok) return;
    std::cout << "step " << n << " failed: " << what << "\n";
    std::exit(1);
}

static std::string lower(std::string s) {
    for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

int main() {
    const std::string app_id = warden::detail::env("WARDEN_APP_ID"), public_key = warden::detail::env("WARDEN_PUBLIC_KEY"),
                      api_url = warden::detail::env("WARDEN_API_URL"), key = warden::detail::env("WARDEN_KEY");

    warden::Client bad(app_id, std::string(64, '1'), "1.0", api_url);
    auto res = bad.init();
    step(1, !res.success && lower(res.message).find("signature") != std::string::npos, res.message);

    warden::Client app(app_id, public_key, "1.0", api_url);
    app.hwid = "smoke-hwid-machine-a";
    res = app.init();
    step(2, res.success && !app.session_id.empty(), res.message);
    res = app.license(key);
    step(3, res.success && app.user.username == key, res.message);
    auto motd = app.var("motd");
    step(4, motd && *motd == "hello world", app.last_error);
    step(5, app.set_var("smoke", "42").success && app.get_var("smoke") == std::optional<std::string>("42"), app.last_error);
    step(6, app.check(), app.last_error);

    auto data = app.file(warden::detail::env("WARDEN_FILE_ID"));
    step(9, data && warden::detail::to_hex(data->data(), data->size()) == warden::detail::env("WARDEN_FILE_HEX"), app.last_error);
    auto hook = app.webhook("site", "nuget/index.json");
    step(10, hook && hook->find("PackageBaseAddress") != std::string::npos, app.last_error);
    const std::string tag = warden::detail::env("WARDEN_CHAT_TAG");
    step(11, app.chat_send("general", tag).success, app.last_error);
    bool seen = false;
    for (const auto& m : app.chat_get("general")) seen = seen || m.message == tag;
    step(11, seen, "chat message not found");
    step(12, app.log("smoke log " + tag).success, app.last_error);
    bool listed = false;
    for (const auto& name : app.fetch_online()) listed = listed || name == key;
    step(13, listed, "fetch_online");
    step(14, app.fetch_stats().success && app.app_info.num_keys >= 1, app.last_error);
    step(15, !app.check_blacklist(), "check_blacklist");
    const auto tampered = app.tamper("hook", "smoke");
    step(16, tampered.success && tampered.data["action"].as_string() == "continue", app.last_error);

    warden::Client other(app_id, public_key, "1.0", api_url);
    other.hwid = "smoke-hwid-machine-b";
    step(7, other.init().success, other.last_error);
    res = other.license(key);
    step(7, !res.success && (res.message.find("another machine") != std::string::npos || lower(res.message).find("mismatch") != std::string::npos),
         res.success ? "second machine accepted" : res.message);

    step(8, app.logout().success && app.session_id.empty(), app.last_error);
    std::cout << "SMOKE OK\n";
    return 0;
}
