// Cross-checks the header's SHA-2 and Ed25519 against vectors produced by Python's hashlib and
// cryptography (see gen_vectors.py). Prints "CRYPTO OK" on success.
#include <fstream>
#include <iostream>
#include <sstream>

#include "../../../sdk/cpp/warden.hpp"

using warden::detail::from_hex;
using warden::detail::to_hex;

int main(int argc, char** argv) {
    std::ifstream in(argc > 1 ? argv[1] : "vectors.txt");
    if (!in) {
        std::cout << "no vectors file\n";
        return 1;
    }
    int failures = 0, checked = 0;
    std::string kind, line;
    while (std::getline(in, line)) {
        std::istringstream row(line);
        row >> kind;
        if (kind == "hash") {
            std::string msg, s256, s512;
            row >> msg >> s256 >> s512;
            if (msg == "-") msg.clear();
            auto m = *from_hex(msg);
            auto a = warden::detail::sha256(m.data(), m.size());
            auto b = warden::detail::sha512(m.data(), m.size());
            if (to_hex(a.data(), a.size()) != s256) { ++failures; std::cout << "sha256 mismatch, len " << m.size() << "\n"; }
            if (to_hex(b.data(), b.size()) != s512) { ++failures; std::cout << "sha512 mismatch, len " << m.size() << "\n"; }
        } else if (kind == "sig") {
            std::string pub, sig, msg;
            row >> pub >> sig >> msg;
            if (msg == "-") msg.clear();
            auto p = *from_hex(pub), s = *from_hex(sig), m = *from_hex(msg);
            if (!warden::ed25519_verify(s.data(), m.data(), m.size(), p.data())) { ++failures; std::cout << "valid signature rejected\n"; }
            auto tampered = m;
            tampered.push_back('x');
            if (warden::ed25519_verify(s.data(), tampered.data(), tampered.size(), p.data())) { ++failures; std::cout << "tampered message accepted\n"; }
            auto flipped = s;
            flipped[40] ^= 1;
            if (warden::ed25519_verify(flipped.data(), m.data(), m.size(), p.data())) { ++failures; std::cout << "bit-flipped signature accepted\n"; }
        }
        ++checked;
    }
    warden::Json j = warden::Json::parse(R"({"a":[1,2.5,"xé\n"],"b":null,"c":true,"d":{"e":-3}})");
    if (j["a"].items().size() != 3 || j["a"].items()[1].as_number() != 2.5 || j["a"].items()[2].as_string() != "x\xc3\xa9\n" ||
        !j["b"].is_null() || !j["c"].as_bool() || j["d"]["e"].as_int() != -3) {
        ++failures;
        std::cout << "json parse mismatch\n";
    }
    std::cout << (failures == 0 && checked > 0 ? "CRYPTO OK" : "CRYPTO FAILED") << " (" << checked << " vectors)\n";
    return failures == 0 && checked > 0 ? 0 : 1;
}
