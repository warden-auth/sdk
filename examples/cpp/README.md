# Warden C++ example

1. Open `main.cpp` and fill in the **Application credentials** block from your app's Overview → *Credentials* card, which has copy buttons for the Application ID, Public key and API URL.
2. Build and run it with any C++17 compiler:

| Toolchain | Command |
| --- | --- |
| Visual Studio | Open this folder (**File → Open → Folder**, it uses `CMakeLists.txt`), or from a Developer Command Prompt: `cl /std:c++17 /EHsc main.cpp` |
| MinGW (g++) | `g++ -std=c++17 -O2 main.cpp -o warden_example -static -lwinhttp -lbcrypt` |
| Linux / macOS | `g++ -std=c++17 -O2 main.cpp -o warden_example -lcurl` |
| CMake (any) | `cmake -B build && cmake --build build --config Release` |

The whole SDK is `warden.hpp`, a single header. On Windows it has no dependencies: it uses WinHTTP and the system random number generator, which Visual Studio links automatically. On Linux and macOS it uses the system libcurl (`sudo apt install libcurl4-openssl-dev` on Debian/Ubuntu; macOS ships it).

To use Warden in your own project, copy `warden.hpp` in and `#include "warden.hpp"`.
