// Warden C++ example.
// 1. Fill in the block below from the Warden dashboard
//    (Dashboard -> your app -> Overview -> Credentials card: Application ID, Public key, API URL).
// 2. Build with CMake (see README.md).

#include <ctime>
#include <iostream>
#include <string>

#include "warden.hpp"

// ---- Application credentials (replace with the values from your dashboard) ----
std::string app_id = "YOUR_APP_ID";
std::string public_key = "YOUR_PUBLIC_KEY";
std::string version = "1.0";
std::string api_url = "https://wardenauth.dev/api/v1";
// -------------------------------------------------------------------------------

static std::string fmt(int64_t ts) {
    if (ts <= 0) return "never";
    std::time_t t = static_cast<std::time_t>(ts);
    std::tm local{};
#ifdef _WIN32
    localtime_s(&local, &t);
#else
    localtime_r(&t, &local);
#endif
    char buf[32];
    std::strftime(buf, sizeof buf, "%Y-%m-%d %H:%M", &local);
    return buf;
}

static std::string ask(const char* prompt) {
    std::string value;
    std::cout << prompt;
    std::getline(std::cin, value);
    return value;
}

static int fail(const warden::Response& res) {
    std::cerr << "\nError: " << res.message << "\n";
    ask("Press Enter to exit...");
    return 1;
}

int main() {
    warden::Client app(app_id, public_key, version, api_url);

    std::cout << "Connecting...\n";
    auto res = app.init();
    if (!res.success) return fail(res);
    std::cout << "Connected.\n\n";

    std::cout << "[1] Login\n[2] Register\n[3] Upgrade (add a key to an account)\n[4] License key only\n";
    std::string choice = ask("\nChoose an option: ");

    if (choice == "1") {
        auto username = ask("Username: ");
        res = app.login(username, ask("Password: "));
    } else if (choice == "2") {
        auto username = ask("Username: ");
        auto password = ask("Password: ");
        res = app.register_user(username, password, ask("License key: "));
    } else if (choice == "3") {
        auto username = ask("Username: ");
        res = app.upgrade(username, ask("License key: "));
        if (!res.success) return fail(res);
        std::cout << "Upgraded. Log in to use the new subscription.\n";
        return 0;
    } else if (choice == "4") {
        res = app.license(ask("License key: "));
    } else {
        std::cout << "Unknown option.\n";
        return 0;
    }
    if (!res.success) return fail(res);

    std::cout << "\nLogged in as " << app.user.username << "\n"
              << "  IP address:   " << app.user.ip << "\n"
              << "  Created:      " << fmt(app.user.createdate) << "\n"
              << "  Last login:   " << fmt(app.user.lastlogin) << "\n"
              << "  Subscriptions:\n";
    for (const auto& sub : app.user.subscriptions)
        std::cout << "    - " << sub.name << " (level " << sub.level << "), expires " << fmt(sub.expiry) << "\n";

    // Your application code goes here. For example, read a server-side variable:
    //   auto motd = app.var("motd");

    std::cout << "\nSession valid: " << (app.check() ? "yes" : "no") << "\n";
    ask("\nPress Enter to exit...");
    return 0;
}
