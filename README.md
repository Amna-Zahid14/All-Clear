```text
  +======================================================================+
  |      _    _     _       ____ _     _____    _    ____                |
  |     / \  | |   | |     / ___| |   | ____|  / \  |  _ \               |
  |    / _ \ | |   | |    | |   | |   |  _|   / _ \ | |_) |              |
  |   / ___ \| |___| |___ | |___| |___| |___ / ___ \|  _ <               |
  |  /_/   \_\_____|_____| \____|_____|_____/_/   \_\_| \_\              |
  |                                                                      |
  |  File Safety Checkpoint  |  Heuristics + SHA-256 + VirusTotal v3     |
  +======================================================================+
```

# AllClear — File Safety Checkpoint

![Language](https://img.shields.io/badge/Language-C%2B%2B17-00599C?style=flat-square&logo=cplusplus)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20CLI-0078D6?style=flat-square&logo=windows)
![Dependencies](https://img.shields.io/badge/External%20Dependencies-None%20(WinHTTP%20Optional)-2EA44F?style=flat-square)
![Build](https://img.shields.io/badge/Build-GCC%20%7C%20Dev--C%2B%2B%20%7C%20CMake-informational?style=flat-square)

**AllClear** is a high-precision, zero-external-dependency C++17 file safety checkpoint and static malware scanner. Built around explainable multi-heuristic scoring, pure-C++ FIPS 180-4 SHA-256 virus hash matching, optional VirusTotal v3 API reputation lookups, user-owned policy rules, binary random-access scan history, and Windows Explorer right-click integration, AllClear tells you **why** a file is Clean, Suspicious, or Malicious—instead of giving an opaque yes/no.

---

## Table of Contents

- [Key Features](#key-features)
- [Detection Pipeline (11 Scanners)](#detection-pipeline-11-scanners)
- [Project Structure](#project-structure)
- [Build & Compile](#build--compile)
  - [1. VS Code / Terminal via GCC (MSYS2 / MinGW-w64)](#1-vs-code--terminal-via-gcc-msys2--mingw-w64)
  - [2. Embarcadero / Orwell Dev-C++](#2-embarcadero--orwell-dev-c)
  - [3. CMake](#3-cmake)
- [Usage & Windows Right-Click Integration](#usage--windows-right-click-integration)
- [VirusTotal API Setup](#virustotal-api-setup)
- [Running Unit Tests](#running-unit-tests)
- [Known Limitations](#known-limitations)
- [Developers & Contributors](#developers--contributors)

---

## Key Features

- **Precision-Calibrated Multi-Heuristic Scoring:** Evaluates each file across 11 independent scanners and folds scores via `RiskScore::operator+` into **Clean (`< 30`)**, **Suspicious (`30–70`)**, or **Malicious (`> 70`)**. Legitimate compressed containers (`.pdf`, `.docx`, `.png`, `.jpg`, `.zip`, `.mp4`) and benign `.exe` binaries are handled accurately without false-positive quarantine.
- **Pure-C++ SHA-256 Virus Hash Matching:** Computes FIPS 180-4 SHA-256 digests (`Checksum::computeSha256`) natively in C++ with zero external libraries and matches against `signatures.csv`.
- **Optional VirusTotal v3 Integration:** Queries `https://www.virustotal.com/api/v3/files/<sha256>` via Windows built-in `WinHTTP` (hash-only lookup, never uploads files). Reads `VT_API_KEY` from your environment or gitignored `.env`—falls back silently when offline.
- **User-Owned Policy Rules (`rules.txt`):** Plain-text rule engine (`EXTENSION`, `SIZE`, `ENTROPY`) editable directly by the user.
- **Random-Access Persistence (`seekg` / `seekp`):**
  - CSV signature database (`SignatureDatabase`) supporting in-place label edits via `seekp`.
  - Fixed-width binary `ScanHistory` (`history.dat`) supporting `append`, `updateAt`, `deleteAt`, `findByChecksum`, and human verdict overrides (`Verdict::operator!()`).
- **Automatic Quarantine Vault:** Files classified **Malicious** are copied byte-for-byte into `quarantine/` as `.quarantined`, logged to `quarantine/quarantine.log`, and removed from their original location.
- **Windows Explorer Right-Click Integration:** Registers under `HKCU\Software\Classes\*\shell\ScanWithAllClear`—no administrator privileges required.

---

## Detection Pipeline (11 Scanners)

| Scanner | Technique | Purpose |
|---|---|---|
| `ExtensionScanner` | Extension risk profiling | Flags risky scripts (`.bat`, `.vbs`, `.scr`, `.ps1`, `.cmd`, `.hta`) and notes `.exe` |
| `SignatureScanner` (`final`) | SHA-256 + rotating checksum | Exact match against local `signatures.csv` virus database |
| `MagicNumberScanner` | Header byte verification | Catches spoofed types (e.g., `MZ` PE or `ELF` binary disguised as `.pdf`/`.png`/`.jpg`) |
| `ExtensionSpoofScanner` | Double-extension check | Catches disguised filenames like `invoice.pdf.exe` |
| `UnicodeRTLOScanner` | UTF-8 `U+202E` detection | Detects hidden Right-to-Left Override attacks (`photo_<RTLO>gnp.exe`) |
| `EncodedPayloadScanner` | Script/text obfuscation | Flags `FromBase64String`, `-EncodedCommand`, `eval(atob(`, and long Base64 blobs in text/scripts |
| `AutoRunTriggerScanner` | Office macro triggers | Detects `AutoOpen`, `Document_Open`, `Workbook_Open`, `Auto_Open` in raw bytes |
| `EntropyScanner` | Shannon byte entropy | Flags packed/encrypted non-container payloads (`entropy > 7.65`) |
| `RuleBasedScanner` | Custom `rules.txt` policy | Evaluates user-defined `EXTENSION`, `SIZE`, and `ENTROPY` rules |
| `HistoryTrustScanner` | Historical track record | Adjusts score using prior `ScanHistory` records |
| `VirusTotalScanner` | VirusTotal v3 API (WinHTTP) | Multi-engine reputation lookup by SHA-256 hash |

---

## Project Structure

```text
All-Clear-/
├── CMakeLists.txt
├── README.md
├── REPORT.md
├── rules.txt
├── sample_signatures.csv
├── src/
│   ├── main.cpp                          # CLI entry point, interactive menus, UTF-8 argv
│   ├── core/
│   │   ├── AppException.h / .cpp         # std::exception hierarchy
│   │   ├── Checksum.h / .cpp             # Overloaded checksum + FIPS 180-4 SHA-256
│   │   ├── DynamicArray.h                # Custom Rule-of-Three template array
│   │   ├── Pair.h                        # Two-parameter template pair
│   │   ├── FileEntity.h / .cpp           # Abstract base + hierarchical/multilevel classes
│   │   ├── HybridAsset.h / .cpp          # Virtual-inheritance diamond demo
│   │   ├── RiskScore.h / .cpp            # Score accumulator (operator+) & thresholds
│   │   ├── Verdict.h / .cpp              # Verdict enum + unary operator! & operator==
│   │   └── FileController.h / .cpp       # Composition root & scan pipeline
│   ├── scanners/
│   │   ├── Scanner.h / .cpp              # Abstract Scanner base & RawFileData
│   │   └── ConcreteScanners.h / .cpp     # All 11 scanners + Rule parser
│   ├── persistence/
│   │   ├── SignatureDatabase.h / .cpp    # CSV CRUD + in-place seekp + SHA-256 lookup
│   │   ├── ScanHistory.h / .cpp          # Fixed-size binary CRUD + serialization
│   │   └── QuarantineManager.h / .cpp    # Safe file isolation & logging
│   ├── presentation/
│   │   ├── ConsoleView.h / .cpp          # ANSI verdict cards, size formatting, errors
│   │   ├── ReportPrinter.h / .cpp        # Friend-class formatted signature printer
│   │   └── ui.hpp / .cpp                 # 24-bit truecolor Canvas UI, shield logo & menu
│   ├── platform/
│   │   └── ContextMenuInstaller.h / .cpp # HKCU Windows right-click shell installer
│   └── demo/
│       └── stl_overview_demo.cpp         # Standalone DynamicArray vs std::vector demo
└── tests/
    ├── test_dynamic_array.cpp
    ├── test_pair.cpp
    ├── test_checksum.cpp
    ├── test_signature_database.cpp
    ├── test_scan_history.cpp
    └── test_scanners.cpp
```

---

## Build & Compile

No third-party libraries are required. The project uses standard C++17 and the Windows `winhttp` system library (`-lwinhttp` on Windows).

### 1. VS Code / Terminal via GCC (MSYS2 / MinGW-w64)

1. Install **MSYS2** (`C:\msys64\ucrt64\bin` containing `g++.exe`) and add `C:\msys64\ucrt64\bin` to your Windows `PATH` (or prefix it in PowerShell).
2. Open the project folder in **VS Code**, open the integrated terminal (`Ctrl + ~`), and run:

**PowerShell:**
```powershell
$env:PATH = "C:\msys64\ucrt64\bin;" + $env:PATH
mkdir build -Force | Out-Null
g++ -std=c++17 -Wall -Wextra -Isrc `
  src/main.cpp `
  src/core/AppException.cpp `
  src/core/FileEntity.cpp `
  src/core/HybridAsset.cpp `
  src/core/Checksum.cpp `
  src/core/Verdict.cpp `
  src/core/RiskScore.cpp `
  src/core/FileController.cpp `
  src/scanners/Scanner.cpp `
  src/scanners/ConcreteScanners.cpp `
  src/persistence/SignatureDatabase.cpp `
  src/persistence/ScanHistory.cpp `
  src/persistence/QuarantineManager.cpp `
  src/presentation/ConsoleView.cpp `
  src/presentation/ReportPrinter.cpp `
  src/presentation/ui.cpp `
  src/platform/ContextMenuInstaller.cpp `
  -lwinhttp -static -static-libgcc -static-libstdc++ `
  -o build/AllClear.exe
```

**Single-line Command Prompt (`cmd.exe`) / Git Bash:**
```bash
g++ -std=c++17 -Wall -Wextra -Isrc src/main.cpp src/core/AppException.cpp src/core/FileEntity.cpp src/core/HybridAsset.cpp src/core/Checksum.cpp src/core/Verdict.cpp src/core/RiskScore.cpp src/core/FileController.cpp src/scanners/Scanner.cpp src/scanners/ConcreteScanners.cpp src/persistence/SignatureDatabase.cpp src/persistence/ScanHistory.cpp src/persistence/QuarantineManager.cpp src/presentation/ConsoleView.cpp src/presentation/ReportPrinter.cpp src/presentation/ui.cpp src/platform/ContextMenuInstaller.cpp -lwinhttp -static -static-libgcc -static-libstdc++ -o build/AllClear.exe
```

*(Tip: `-static -static-libgcc -static-libstdc++` ensures `AllClear.exe` runs anywhere from Windows Explorer right-click without needing MinGW DLLs on your global `PATH`.)*

**Optional VS Code `.vscode/tasks.json` (build with `Ctrl + Shift + B`):**
```json
{
  "version": "2.0.0",
  "tasks": [
    {
      "label": "Build AllClear (GCC C++17)",
      "type": "shell",
      "command": "g++",
      "args": [
        "-std=c++17", "-Wall", "-Wextra", "-Isrc",
        "src/main.cpp",
        "src/core/AppException.cpp", "src/core/FileEntity.cpp", "src/core/HybridAsset.cpp",
        "src/core/Checksum.cpp", "src/core/Verdict.cpp", "src/core/RiskScore.cpp",
        "src/core/FileController.cpp", "src/scanners/Scanner.cpp", "src/scanners/ConcreteScanners.cpp",
        "src/persistence/SignatureDatabase.cpp", "src/persistence/ScanHistory.cpp", "src/persistence/QuarantineManager.cpp",
        "src/presentation/ConsoleView.cpp", "src/presentation/ReportPrinter.cpp", "src/presentation/ui.cpp", "src/platform/ContextMenuInstaller.cpp",
        "-lwinhttp", "-static", "-static-libgcc", "-static-libstdc++",
        "-o", "build/AllClear.exe"
      ],
      "group": { "kind": "build", "isDefault": true }
    }
  ]
}
```

### 2. Embarcadero / Orwell Dev-C++

1. Open Dev-C++ → **File → New → Project → Console Application** (select **C++ Project**).
2. Remove the default auto-generated `main.cpp` from the project, then right-click the project → **Add to Project** and select all `.cpp` files inside `src/` (excluding `src/demo/stl_overview_demo.cpp`):
   - `src/main.cpp`
   - `src/core/`: `AppException.cpp`, `Checksum.cpp`, `FileController.cpp`, `FileEntity.cpp`, `HybridAsset.cpp`, `RiskScore.cpp`, `Verdict.cpp`
   - `src/scanners/`: `Scanner.cpp`, `ConcreteScanners.cpp`
   - `src/persistence/`: `QuarantineManager.cpp`, `ScanHistory.cpp`, `SignatureDatabase.cpp`
   - `src/presentation/`: `ConsoleView.cpp`, `ReportPrinter.cpp`, `ui.cpp`
   - `src/platform/`: `ContextMenuInstaller.cpp`
3. Open **Project → Project Options**:
   - **Compiler → Settings → Code Generation → Language standard (`-std`)**: select **ISO C++17** (or add `-std=c++17` under **Parameters → C++ compiler**).
   - **Directories → Include Directories**: add the repository's `src` folder path.
   - **Parameters → Linker**: add:
     ```text
     -lwinhttp -static -static-libgcc -static-libstdc++
     ```
4. Press **F11** (Compile & Run).

### 3. CMake

```bash
mkdir build && cd build
cmake ..
cmake --build .
```

To enable AddressSanitizer on Linux/Clang/GCC toolchains that bundle `libasan`:
```bash
cmake -DENABLE_ASAN=ON ..
cmake --build .
```

---

## Terminal Font & Display Requirements

For crisp box borders, braille shield shading, and 24-bit truecolor rendering without glyphs breaking:

- Set your **Windows Terminal** profile font to **`JetBrains Mono`** (recommended) or **`Cascadia Mono`**.
- Adapts automatically to any terminal size: renders the full layout at **`120 x 30`** (standard Windows Terminal) or **`120 x 35+`** (centered), with a clean compact layout for smaller panes.

---

## Usage & Windows Right-Click Integration

```bash
# Launch the interactive colored CLI dashboard
./build/AllClear.exe

# Scan a single file directly
./build/AllClear.exe path/to/file.pdf

# Scan and pause before exit (used automatically by Windows Explorer right-click)
./build/AllClear.exe path/to/file.pdf --paused

# Install / uninstall Windows Explorer right-click ("Scan with AllClear", no admin needed)
./build/AllClear.exe --install-context-menu
./build/AllClear.exe --uninstall-context-menu

# Configure VirusTotal API key interactively (saved locally to .env)
./build/AllClear.exe --set-vt-key

# Run standalone virtual-inheritance diamond demo
./build/AllClear.exe --demo-hybrid
```

---

## VirusTotal API Setup

AllClear never hardcodes API keys in source control. Configure your free VirusTotal v3 API key in any of these ways:

1. **Interactive Menu / CLI Flag (Recommended):**
   Run `./build/AllClear.exe --set-vt-key` (or choose **Option 3 → 8** in the menu) and enter your key when prompted. It is saved to `.env` next to the executable (`.env` is ignored by `.gitignore`).
2. **Environment Variable:**
   - **PowerShell:** `$env:VT_API_KEY = "your_api_key_here"`
   - **CMD:** `set VT_API_KEY=your_api_key_here`

If no key is configured, AllClear operates seamlessly in local/offline mode.

---

## Running Unit Tests

```powershell
$env:PATH = "C:\msys64\ucrt64\bin;" + $env:PATH
g++ -std=c++17 -Wall -Wextra -Isrc tests/test_dynamic_array.cpp -o build/test_dynamic_array.exe
g++ -std=c++17 -Wall -Wextra -Isrc tests/test_pair.cpp -o build/test_pair.exe
g++ -std=c++17 -Wall -Wextra -Isrc tests/test_checksum.cpp src/core/Checksum.cpp src/core/AppException.cpp -o build/test_checksum.exe
g++ -std=c++17 -Wall -Wextra -Isrc tests/test_signature_database.cpp src/persistence/SignatureDatabase.cpp src/presentation/ReportPrinter.cpp src/core/AppException.cpp -o build/test_signature_database.exe
g++ -std=c++17 -Wall -Wextra -Isrc tests/test_scan_history.cpp src/persistence/ScanHistory.cpp src/persistence/QuarantineManager.cpp src/core/Verdict.cpp src/core/AppException.cpp -o build/test_scan_history.exe
g++ -std=c++17 -Wall -Wextra -Isrc tests/test_scanners.cpp src/core/FileEntity.cpp src/core/RiskScore.cpp src/core/Verdict.cpp src/core/Checksum.cpp src/core/AppException.cpp src/persistence/SignatureDatabase.cpp src/persistence/ScanHistory.cpp src/scanners/Scanner.cpp src/scanners/ConcreteScanners.cpp -lwinhttp -o build/test_scanners.exe

.\build\test_dynamic_array.exe
.\build\test_pair.exe
.\build\test_checksum.exe
.\build\test_signature_database.exe
.\build\test_scan_history.exe
.\build\test_scanners.exe
```

---

## Known Limitations

- **Static Analysis Scope:** AllClear inspects static file bytes, headers, entropy, hashes, and signatures. Fileless in-memory attacks and live behavioral sandboxing (executing untrusted binaries/macros in an isolated VM) are outside current scope.
- **Platform Specifics:** Windows Explorer right-click integration (`ContextMenuInstaller`) and `WinHTTP` VirusTotal queries target Windows (`_WIN32`); on Linux/macOS, all local CLI scanning and persistence features run identically.

---

## Developers & Contributors

| Developer | Role & Modules Owned |
|---|---|
| **Umer** | **Project Lead** — `FileEntity` hierarchy, `HybridAsset` diamond inheritance, `Scanner` & `ConcreteScanners` (all heuristic engines & `VirusTotalScanner`), `RiskScore`, `Verdict`, `FileController` |
| **Rida** | `Signature` & `SignatureDatabase` (CSV CRUD, in-place `seekp`, SHA-256 lookup), `Pair<K, V>`, `RuleBasedScanner` policy config (`rules.txt`, `sample_signatures.csv`) |
| **Areeba** | `DynamicArray<T>` (Rule-of-Three template), `Checksum` (overloads & FIPS 180-4 SHA-256), `ScanLogEntry` & `ScanHistory` (binary `seekg`/`seekp` CRUD), `QuarantineManager` |
| **Amna** | `ConsoleView` (ASCII banner & ANSI UI), `ReportPrinter`, `ContextMenuInstaller`, `AppException` hierarchy, interactive `main.cpp` CLI, `stl_overview_demo.cpp`, documentation & UML report |
