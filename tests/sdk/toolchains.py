"""Where each SDK's toolchain lives. Shared by run_smoke.py and run_conformance.py.

Anything on PATH wins; otherwise the usual Windows (winget) install folders are searched, so
freshly installed toolchains work without restarting the shell.
"""

from __future__ import annotations

import glob
import os
import shutil
import sys
from pathlib import Path


def find(exe: str, *patterns: str) -> str:
    found = shutil.which(exe)
    if found:
        return found
    for pattern in patterns:
        matches = sorted(glob.glob(os.path.expandvars(pattern)))
        if matches:
            return matches[-1]
    return exe


def available(exe: str) -> bool:
    return bool(shutil.which(exe)) or Path(exe).exists()


PYTHON = sys.executable
PHP = find("php", r"%LOCALAPPDATA%\Microsoft\WinGet\Packages\PHP.PHP.*\php.exe")
PHP_EXT = str(Path(PHP).parent / "ext")
# Stock Windows PHP has no php.ini, so load the optional extensions explicitly; Linux builds ship them enabled.
PHP_FLAGS = ["-d", f"extension_dir={PHP_EXT}", "-d", "extension=gmp", "-d", "extension=sodium"] if os.name == "nt" else []
RUBY = find("ruby", r"C:\Ruby*\bin\ruby.exe")
PERL = find("perl")
GO = find("go", r"C:\Program Files\Go\bin\go.exe")
CARGO = find("cargo", r"%USERPROFILE%\.cargo\bin\cargo.exe")
LUA = find("lua", r"%LOCALAPPDATA%\Programs\Lua\bin\lua.exe")
GXX = find("g++", r"%LOCALAPPDATA%\Microsoft\WinGet\Packages\BrechtSanders.WinLibs.*\mingw64\bin\g++.exe")
# Windows: WinHTTP + system RNG, linked statically so the exe never picks up another MinGW's DLLs.
CPP_LIBS = ["-static", "-lwinhttp", "-lbcrypt"] if os.name == "nt" else ["-lcurl"]
# On Linux/macOS also run under AddressSanitizer + UBSan, so use-after-free and UB fail loudly.
if os.name != "nt":
    CPP_LIBS = ["-g", "-fno-omit-frame-pointer", "-fsanitize=address,undefined", "-fno-sanitize-recover=all", *CPP_LIBS]
CPP_EXE = ".exe" if os.name == "nt" else ""
CPP_FLAGS = ["-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror"]


def is_build_step(cmd: list[str]) -> bool:
    """Compilers and generators just need to succeed; test programs must print their OK line."""
    return Path(cmd[0]).stem in ("javac", "g++", "c++") or cmd[1:2] == ["gen_vectors.py"]
