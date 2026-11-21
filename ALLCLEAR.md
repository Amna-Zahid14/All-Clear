# AllClear
### A Daily-Use File Safety Checkpoint — Complete Project Specification

**Type:** C++ OOP coursework project, one repository, four contributors
**Team:** Umer (lead) · Rida · Areeba · Amna
**Course constraint:** every mechanism in this project must trace back to a
topic actually taught in our OOP course (see §2). Nothing here uses an
external library, a networking call, an STL container as backbone, or a
smart pointer.

This file is the single source of truth. It replaces all prior separate
discussion — requirements, design, detection techniques, presentation,
testing, team plan, and standards all live here. Nothing about this project
should need to be re-explained to an AI assistant or a teammate after
reading this file.

---

## 1. Overview & Problem Statement

Most people open files — downloaded documents, email attachments, photos —
without any visibility into what's actually inside them. Commercial
antivirus tools exist, but they work as an invisible background service and
largely rely on one technique: match the file against a list of known-bad
signatures. That approach misses anything new, and misses known techniques
dressed up in obfuscation.

AllClear is a command-line tool, reachable from a normal right-click on
Windows, that checks a file **before** it's opened, using several small,
independent heuristics rather than one blacklist lookup, explains its
reasoning in plain language instead of a flat yes/no, and lets the user see
and edit the rules it's using rather than trusting a hidden vendor policy.

**The one-sentence pitch:** *it doesn't just match a blacklist — it explains
why it's suspicious, catches techniques that hide rather than techniques
that are already known, and lets the user see the rules.*

---

## 2. Scope & Constraints

### 2.1 Allowed (this project is built entirely from these)

- Functions: overloading, default parameters, pass by value/reference, inline functions
- Classes: access specifiers, encapsulation, const member functions
- Constructors/destructors: default, parameterized, copy constructor, destructor, defined outside the class
- Static data members and static member functions
- Deep copy vs. shallow copy
- Class relationships: composition, aggregation, association
- Inheritance: single, multilevel, multiple (diamond problem, virtual inheritance), hierarchical, hybrid
- Friend functions and friend classes
- Polymorphism: static (overloading) and dynamic (overriding)
- Operator overloading: unary and binary
- Virtual functions, abstract classes, pure virtual functions, concrete derived classes
- `final` keyword
- Dynamic memory (`new`/`delete`), dangling objects, virtual destructors
- Exception handling: predefined (`std::exception` family) and user-defined
- Templates: function templates, class templates, multiple type parameters
- File handling: stream I/O, text I/O, CRUD on CSV/text files, `seekg`/`seekp`/`tellg`/`tellp`
- Binary I/O: read/write/update/search/delete objects
- STL: a brief, clearly separate comparison demo only (§2.3) — never the backbone
- Object serialization and deserialization

### 2.2 Explicitly not allowed

- `std::vector`/`std::map`/any STL container as the backbone — we write our
  own `DynamicArray<T>` instead (§5.1), because writing it ourselves is what
  demonstrates templates and dynamic memory; a container that does it for us
  demonstrates nothing.
- Smart pointers — raw pointers with explicit `new`/`delete`, because that's
  what the course covers, including dangling objects and virtual destructors,
  which only make sense with raw pointers.
- External libraries of any kind: no networking, no JSON, no SQLite, no
  zip/PDF/image-parsing library, no package manager.
- Named design-pattern vocabulary (Factory, Strategy, Singleton) — some of
  these shapes appear naturally from virtual functions and composition,
  that's fine, but don't name them as if they were taught topics.
- `auto`, lambdas, range-based `for` over STL algorithms — plain loops and
  explicit types only.

### 2.3 The one STL exception

The last lecture topic is "overview of the STL." To cover it honestly
without rebuilding the app around `std::vector`, keep one file,
`src/demo/stl_overview_demo.cpp`, never called from `main()`, showing the
same data stored in `DynamicArray<T>` and in `std::vector<T>` side by side
with comments on the difference.

### 2.4 Known limitations (say these out loud, don't hide them)

- **Fileless attacks** (malicious code run directly in memory, never
  touching disk as a distinct file) are out of reach — this tool scans
  files, and a fileless attack has no file to scan.
- **True behavioral/sandboxed detection** (actually running a file in
  isolation to see what it does) is out of scope — that needs real
  execution infrastructure our course never covered, and real EDR products
  solve it with far more machinery than a semester project should attempt.
- `Checksum` is a hand-written, non-cryptographic checksum, not a real
  hashing algorithm — fine for telling two files apart in a coursework
  demo, not something to ever describe as cryptographically secure.
- Right-click integration (§7.4) is **Windows-only**. On Linux/macOS the
  CLI works identically, just without the shell entry.

Stating these explicitly in the report is a stronger move than pretending
the tool solves everything — it shows you understand the real boundary
between static and dynamic analysis.

---

## 3. Functional Requirements

1. Given a file path, the system must compute a risk score and classify the
   file as **Clean**, **Suspicious**, or **Malicious**.
2. The system must run multiple independent detection heuristics (§6) and
   combine their results rather than relying on a single check.
3. The system must explain its verdict in plain language, listing which
   heuristics fired and why.
4. The system must maintain a local, user-editable list of known-bad
   signatures (CSV) with add/remove/update/search operations.
5. The system must maintain a local, user-editable rule file (text) that
   lets the user set their own policy (e.g. block a given extension, warn
   above a given file size).
6. The system must log every scan to a persistent binary history file,
   queryable by checksum, with full CRUD support.
7. The system must let a user manually override a past verdict after
   reviewing it.
8. A file classified **Malicious** must be moved to a quarantine folder
   automatically; the original location must no longer contain it.
9. The system must be reachable via a Windows right-click menu entry, not
   only via a manually-typed terminal command.
10. The system must present results as readable, colored, boxed output —
    not a raw dump of internal state.

## 4. Non-Functional Requirements

- No internet connection required for any feature — everything is local.
- No admin/root privileges required for installation or normal use
  (the registry key is written under `HKCU`, not `HKLM`).
- The program must not crash on a missing, empty, or unreadable file —
  every such case is a caught, user-readable exception.
- Memory safety: no leaks, no dangling pointers, verified with
  AddressSanitizer (§10.3) given the project manages its own raw-pointer
  lifetimes.
- Output must be legible on a default Windows terminal and a default Linux
  terminal (graceful fallback if ANSI colors aren't supported).

---

## 5. System Architecture

### 5.1 `DynamicArray<T>` (template class)

Our own resizable array, standing in for `std::vector`.
- Attributes: `T* data`, `int count`, `int capacity`
- Operations: `add(T)`, `removeAt(int)`, `get(int) const`, `operator[](int)`,
  `size() const`, copy constructor (deep copy), destructor
- Demonstrates: class templates, dynamic memory, deep vs. shallow copy,
  operator overloading, destructors

### 5.2 `Pair<K, V>` (template, two type parameters)

- Attributes: `K key`, `V value` — demonstrates templates with multiple
  placeholders.

### 5.3 Exception hierarchy

```
std::exception
    └── AppException
            ├── FileNotFoundException
            ├── InvalidRecordException
            └── DuplicateSignatureException
```
`AppException` overrides `what()`. Thrown by `SignatureDatabase` and any
file-open code. Caught once at the top (`main.cpp`/`ConsoleView`) and
translated into a plain-language message (§7.3).

### 5.4 `FileEntity` hierarchy

```
FileEntity (abstract)
    ├── DocumentFile
    │       └── PdfDocumentFile     (multilevel inheritance)
    ├── MediaFile
    └── ExecutableFile
```
- `FileEntity`: `string name`, `string path`, `long sizeInBytes`,
  `static int totalFilesCreated`; pure virtual `describe() const`; virtual
  destructor; copy constructor with deep copy if any member is a pointer.
- Demonstrates: abstraction, hierarchical + multilevel inheritance, static
  members, pure virtual functions, virtual destructor, const member functions.

### 5.5 Diamond / hybrid inheritance teaching example

```
      Identifiable
       /         \
  Loggable      Scannable
       \         /
      HybridAsset
```
`Identifiable` (`int id`) is inherited **virtually** by both `Loggable` and
`Scannable`, so `HybridAsset` has exactly one `Identifiable` subobject.
`Loggable::logEvent(const string&) const`; `Scannable::needsScan() const`
(virtual). `HybridAsset : public Loggable, public Scannable` is the hybrid
example (multiple + hierarchical combined). Referenced once in `main.cpp`
as a standalone demo — not part of the scanning pipeline.

### 5.6 `Checksum` (utility)

- `static long compute(const string& path, int blockSize = 1024)` —
  function overloading + default parameter (also overloaded without
  `blockSize` for a single-pass version).
- `operator==` between two checksums — binary operator overload.
- A hand-written additive/rotating checksum — **not** cryptographic (§2.4).

### 5.7 `Scanner` (abstract base) and the full detection set

```cpp
class Scanner {
public:
    virtual ~Scanner() {}
    virtual int evaluate(const FileEntity& file, const RawFileData& raw) const = 0;
    virtual string reason() const = 0; // explains the last evaluate() result
};
```
Every concrete scanner below returns a point contribution (not a bare
bool) and a plain-language reason string — this is what lets `ConsoleView`
show "why," not just "what" (§7.3). `RawFileData` is a small struct holding
the raw byte buffer and the filename, read once by `FileController` and
passed to every scanner so each file is only read from disk a single time.

| Scanner | What it catches | Why it's different from a blacklist |
|---|---|---|
| `ExtensionScanner` | Extension on a small built-in risky list (`.exe`, `.bat`, `.vbs`, `.scr`) | Baseline, same as any AV |
| `SignatureScanner final` | Checksum matches a known-bad entry in `SignatureDatabase` | Same as any AV — kept as the baseline comparison point |
| `MagicNumberScanner` | File's actual header bytes don't match what its extension claims (e.g. `invoice.pdf` whose first bytes are `MZ`, a Windows executable header, not `%PDF`) | Catches a file lying about what it is |
| `ExtensionSpoofScanner` | Double extensions, e.g. `invoice.pdf.exe`, where Windows hides the real, final extension by default | Catches the "user's eyes lie to them" trick |
| `UnicodeRTLOScanner` | The 3-byte UTF-8 Right-to-Left Override sequence (`0xE2 0x80 0xAE`) in a filename, used to make `gnp.exe` display as `exe.png` | A real technique used in in-the-wild campaigns; almost never checked by basic tools |
| `EncodedPayloadScanner` | Unusually long contiguous Base64/hex-looking character runs inside the file (`FromBase64String`, `-enc`, long `[A-Za-z0-9+/=]` blocks) | Flags the *presence of obfuscation itself*, without needing to decode it |
| `AutoRunTriggerScanner` | Literal Office auto-run entry-point names (`AutoOpen`, `Document_Open`, `Workbook_Open`) anywhere in the raw bytes | Office must keep these names in plain sight for the macro to auto-run at all — an attacker can obfuscate the macro's *logic* but not rename this trigger without breaking the attack. This directly answers "what about obfuscated macros" |
| `EntropyScanner` | Shannon entropy over a 256-slot byte-frequency count; unusually high, flat entropy suggests packed/encrypted/obfuscated content | Catches *unknown* threats by statistical shape, not by matching something already seen |
| `RuleBasedScanner` | Evaluates the user-editable `rules.txt` (§6.2) against the file | Lets the user set policy instead of trusting a hidden vendor list |
| `HistoryTrustScanner` | Looks this file's checksum up in `ScanHistory` (association — holds a reference, doesn't own it); files seen clean before score lower, files flagged before score higher | A file isn't judged cold every time — its track record matters |

`SignatureScanner` is marked `final` (no further overriding) — demonstrates
the `final` keyword. All scanners share one virtual destructor path through
`Scanner`.

### 5.8 `RiskScore`

- Attributes: `int totalPoints`, `DynamicArray<string> reasons`
- `operator+` — **binary operator overload** — combines two `RiskScore`s
  (adds points, merges reason lists); `FileController` folds every
  scanner's result into one running `RiskScore` this way.
- `classify() const` — returns a `Verdict` by threshold
  (e.g. `< 30` Clean, `30–70` Suspicious, `> 70` Malicious).

### 5.9 `Verdict`

- Attributes: `VerdictLevel level` (`enum class { Clean, Suspicious, Malicious }`), `int score`
- `toString() const`, `operator==` (binary overload)
- `operator!() const` — **unary operator overload** — flips a flagged
  verdict to cleared or vice versa; used for manual override
  (`Verdict corrected = !originalVerdict;`) after a human reviews a
  `Suspicious` entry in the history log.

### 5.10 `Signature` / `SignatureDatabase` (CSV CRUD)

- `Signature`: `long checksum`, `string label`, `string dateAdded`
- `friend ostream& operator<<(ostream&, const Signature&)` — **friend
  function** — compact single-line print without exposing every field via
  a public getter.
- `friend class ReportPrinter;` declared inside `Signature` — **friend
  class** — `ReportPrinter::printFormatted(const Signature&) const` reaches
  private fields directly for a nicer, multi-line report entry. Kept as a
  distinct example from the friend function above, since the syllabus
  lists them as two separate topics.
- `SignatureDatabase`: `string filePath`, `DynamicArray<Signature> signatures`;
  `loadAll()`, `saveAll()`, `addSignature()` (throws
  `DuplicateSignatureException`), `removeSignature()`/`updateSignature()`
  (throw `InvalidRecordException` if missing — `updateSignature` edits the
  row in place with `seekp` rather than rewriting the whole file),
  `search()`.

### 5.11 `rules.txt` / `RuleBasedScanner` (user-owned policy)

A plain text file the user edits directly:
```
EXTENSION .scr BLOCK
SIZE > 50MB WARN
ENTROPY > 7.5 WARN
```
- `Rule`: `string field`, `string comparisonOperator`, `string value`, `string action`
- `RuleBasedScanner` parses this file at startup into `DynamicArray<Rule>`
  and evaluates each rule against the file being scanned, contributing
  points/reasons the same way every other scanner does.
- This is a second, deliberately different demonstration of text-file
  parsing, distinct from the CSV CRUD pattern in `SignatureDatabase`.

### 5.12 `ScanLogEntry` / `ScanHistory` (binary CRUD + serialization)

- `ScanLogEntry`: `string fileName`, `long checksum`, `Verdict verdict`,
  `string timestamp`; `writeTo(ofstream&) const` / `readFrom(ifstream&)` —
  fixed-size binary serialization.
- `ScanHistory`: `append()`, `readAll()`, `updateAt(int, ScanLogEntry)`,
  `deleteAt(int)`, `findByChecksum(long)` — every method uses
  `seekg`/`seekp`/`tellg`/`tellp` to jump directly to a record's byte
  offset rather than re-reading the whole file; this is the actual point
  of the random-access lecture topic.

### 5.13 `QuarantineManager`

- `quarantine(const string& path, const Verdict& verdict)` — copies the
  file's bytes into `quarantine/` via plain `ifstream`/`ofstream`, deletes
  the original with `remove()`, logs the new location.
- Plain byte copy, no new library — makes a "Malicious" verdict a real
  action instead of only a logged line.

### 5.14 `ConsoleView` (presentation layer — §7)

Formatting lives here and nowhere else; no other class calls `cout`
directly. Methods: `printMenu()`, `printVerdictCard(const FileEntity&, const RiskScore&, const Verdict&)`,
`printError(const AppException&)`, `formatSize(long bytes) const`, and a
static `enableAnsiColors()` run once at program start.

### 5.15 `ContextMenuInstaller` (Windows platform integration — §7.4)

- `static void install(const string& exePath)` / `static void uninstall()`
- Writes/removes a single `HKCU\Software\Classes\*\shell\ScanWithAllClear`
  registry key — no admin rights required.

### 5.16 `FileController` (composition root)

- `SignatureDatabase database` — **composition**
- `ScanHistory history` — **composition**
- `QuarantineManager quarantine` — **composition**
- `DynamicArray<Scanner*> scanners` — **aggregation**; allocated in the
  constructor, deleted in the destructor (explained in the report as the
  simplest correct ownership choice given no smart pointers)
- `Verdict processFile(const string& path)` — reads the file once into a
  `RawFileData`, runs every scanner, folds results via `RiskScore::operator+`,
  classifies, logs, quarantines if `Malicious`, returns the `Verdict` to
  `ConsoleView`.

### 5.17 `main.cpp`

Parses `argv`: a bare file path runs one scan and exits (optionally
`--paused`, used by the right-click launch so the console doesn't flash
shut); no arguments drops into the interactive menu loop (§7.2);
`--install-context-menu` / `--uninstall-context-menu` call
`ContextMenuInstaller`.

### 5.18 UML diagrams to draw

1. `FileEntity` tree (§5.4) — hierarchical + multilevel inheritance
2. `Identifiable`/`Loggable`/`Scannable`/`HybridAsset` diamond (§5.5)
3. `Scanner` tree (§5.7) — one base, nine derived classes
4. `FileController`'s composition/aggregation relationships (§5.16)

Four small diagrams, each matching a distinct lecture topic, beat one giant
one.

---

## 6. What Makes This Different From a Typical Blacklist Scanner

Stated directly, for the report's introduction and for viva:

1. **Multiple independent heuristics instead of one lookup** (§5.7) — a
   file is scored, not just matched.
2. **Visible reasoning** — every verdict comes with the specific list of
   things that fired, in plain language, not a black-box yes/no.
3. **User-owned policy** (§5.11) — the rules a user can read and edit
   themselves, not a hidden vendor list.
4. **Catches the mechanism, not the obfuscation** — `AutoRunTriggerScanner`
   and `EncodedPayloadScanner` work precisely because an attacker can hide
   their logic but can't hide the parts of the file format that have to
   stay in plain sight to function.
5. **A file's history matters** (`HistoryTrustScanner`) — not judged cold
   every single time.
6. **Honest about its limits** (§2.4) — says plainly what a static CLI
   scanner cannot do, rather than overclaiming.

---

## 7. Presentation & User Experience

### 7.1 Colored, boxed verdict output

ANSI escape codes through plain `cout` (`\033[31m` red / `\033[33m` yellow
/ `\033[32m` green / `\033[0m` reset), enabled once at startup via one
`SetConsoleMode` call on Windows (falls back to plain text if that call
fails — never assume ANSI support). Output drawn as a bordered card:

```
┌─────────────────────────────────────────┐
│  invoice.pdf                             │
│  Verdict: SUSPICIOUS (score: 65/100)     │
│                                           │
│  - Entropy 7.8 — unusually high           │
│  - Filename contains hidden Unicode       │
│    direction-override character           │
└─────────────────────────────────────────┘
```

### 7.2 Interactive menu, not one-shot

```
AllClear — what would you like to do?
  1) Scan a file
  2) View scan history
  3) Manage signatures / rules
  4) Exit
```
Loops until exit — matches the "daily tool," not "run once and forget" goal.

### 7.3 Human-readable everything

- Exceptions caught once at the top and translated to plain sentences
  ("Couldn't find that file — check the path and try again"), never a raw
  `what()` dump.
- Sizes shown as `2.3 MB`, not `2411520`.
- Output wrapped to a consistent width regardless of terminal size.

### 7.4 Right-click → "Scan with AllClear" (Windows)

`ContextMenuInstaller::install()` writes:
```
HKCU\Software\Classes\*\shell\ScanWithAllClear
    (default) = "Scan with AllClear"
    Icon      = "C:\Path\To\AllClear.exe,0"
HKCU\Software\Classes\*\shell\ScanWithAllClear\command
    (default) = "C:\Path\To\AllClear.exe" "%1" --paused
```
`%1` becomes `argv[1]` — the file that was right-clicked. `--paused` makes
`ConsoleView` wait for a keypress after showing the verdict, so a fast scan
doesn't flash the window shut before anyone reads it. Run once via
`AllClear.exe --install-context-menu`; no admin rights needed since the key
is under `HKCU`. Windows-only (§2.4).

### 7.5 First-run setup

If `sample_signatures.csv`/`rules.txt` don't exist on first launch, create
them with sample entries and inline comments explaining each line, rather
than greeting a new user with an empty, unexplained config file.

---

## 8. Testing Plan

| Test case | Exercises |
|---|---|
| Plain clean `.txt` | Baseline — scores Clean |
| EICAR test string | `SignatureScanner` match |
| `invoice.pdf` with `MZ` header bytes | `MagicNumberScanner` |
| `invoice.pdf.exe` | `ExtensionSpoofScanner` |
| Filename with RTLO character inserted | `UnicodeRTLOScanner` |
| Text file with a long Base64 blob | `EncodedPayloadScanner` |
| Text file containing `Document_Open` surrounded by garbled/obfuscated filler | `AutoRunTriggerScanner` — proves the obfuscated-macro case directly |
| Randomly-generated high-entropy byte file | `EntropyScanner` |
| Same checksum scanned 3 times, all clean | `HistoryTrustScanner` lowers score on repeat |
| `rules.txt` with `EXTENSION .scr BLOCK` + a `.scr` file | `RuleBasedScanner` |
| Zero-byte file / missing file / no permissions | Each throws and is caught as a plain-language message, no crash |
| Malicious verdict | File actually appears in `quarantine/`, gone from original path |

### 8.1 Unit-style test files

One throwaway `test_*.cpp` per class (`test_dynamic_array.cpp`,
`test_checksum.cpp`, `test_signature_database.cpp`, `test_scan_history.cpp`,
`test_scanners.cpp`), each using plain `cout`/`assert` checks — no test
framework, matches course scope.

### 8.2 Memory safety

Build once with `g++ -fsanitize=address -g` and run through every test
case above. This course explicitly taught dangling objects and manual
`new`/`delete` — catching and fixing a real use-after-free or leak is a
far stronger thing to say in viva than "we were careful."

---

## 9. Topic Traceability

| Date | Topic | Where it lives |
|---|---|---|
| 03-Sep | Overloading, default params, pass by reference, inline functions | `Checksum::compute` (overload + default param); `updateSignature(checksum, const string&)` (reference); `toString(Verdict)` (inline) |
| 04-Sep | OOP vs. structured programming | §1/§6 rationale |
| 10-Sep | Class, object, memory concepts | `FileEntity` |
| 11-Sep | Access specifiers, encapsulation | Every class |
| 17-Sep | Methods outside class, const methods | `SignatureDatabase::search()` defined with `::`; `getChecksum() const` |
| 18-Sep | UML diagrams | §5.18 |
| 24-Sep | Constructors/destructor outside class | `FileEntity::FileEntity(...)` |
| 25-Sep | Static members, objects as parameters | `FileEntity::totalFilesCreated`; `ReportPrinter::printFormatted(const Signature&)` |
| 01-Oct | Copy constructor, deep/shallow copy | `DynamicArray<T>`, `FileEntity` |
| 02-Oct | Composition, association, aggregation | `FileController` (§5.16); `HistoryTrustScanner` holds `ScanHistory&` (association) |
| 08-Oct | Single inheritance | `DocumentFile : FileEntity` |
| 09-Oct | Multilevel inheritance | `PdfDocumentFile : DocumentFile` |
| 15-Oct | Multiple inheritance, diamond, virtual inheritance | §5.5 |
| 16-Oct | Hierarchical, hybrid inheritance | §5.4 / §5.5 |
| 22-Oct | Constructors/destructors in inheritance | Base-class init lists; virtual destructor chain |
| 23-Oct | Friend functions and classes | §5.10 |
| 05-Nov | Static polymorphism, overloading | Same as 03-Sep |
| 06-Nov | Operator overloading, unary and binary | `Verdict::operator!()` (unary); `RiskScore::operator+`, `Checksum::operator==` (binary) |
| 12-Nov | Runtime polymorphism, base pointer to derived | `Scanner*` array, §5.7 |
| 13-Nov | `final`, dynamic memory, dangling objects, virtual destructor | `SignatureScanner final`; `FileController`'s scanner `new`/`delete`; §8.2 |
| 19-Nov | Virtual functions, abstract class, pure virtual | `Scanner`, `FileEntity` |
| 20-Nov | Exception handling intro | try/catch in `FileController` |
| 26-Nov | Predefined/user-defined exceptions | §5.3 |
| 27-Nov | Templates, multiple placeholders | `DynamicArray<T>`, `Pair<K,V>` |
| 03-Dec | File handling, stream I/O | `SignatureDatabase` |
| 04-Dec | CRUD on CSV/txt | §5.10, §5.11 |
| 10-Dec | Text I/O, seekg/seekp/tellg/tellp | `SignatureDatabase::updateSignature` in-place edit |
| 11-Dec | Binary I/O, text vs. binary, sequential vs. random | `ScanHistory` vs. `SignatureDatabase` comparison in report |
| 17-Dec | Binary I/O CRUD | §5.12 |
| 18-Dec | STL overview, serialization | `stl_overview_demo.cpp`; `ScanLogEntry::writeTo/readFrom` |

---

## 10. Team & Weekly Plan

Paced against remaining lecture dates (today: Nov 21), assuming submission
aligns with the last lecture (Dec 18) — confirm actual deadline and adjust
if different.

| Member | Primary ownership |
|---|---|
| Umer | `FileEntity`/diamond hierarchy, `Scanner` base + core scanners, final integration |
| Rida | `SignatureDatabase`, `rules.txt`/`RuleBasedScanner`, exception hierarchy |
| Areeba | `DynamicArray`/`Pair`, `ScanHistory`/`ScanLogEntry`, `QuarantineManager` |
| Amna | `ConsoleView`, `ContextMenuInstaller`, menu loop, report/viva prep |

**Week of Nov 24** (templates lecture): `DynamicArray<T>`, `Pair<K,V>`,
repo skeleton from this file's class list, Git setup.

**Week of Dec 1** (file handling lectures): `Signature`/`SignatureDatabase`
CSV CRUD, `FileEntity` hierarchy, `Checksum`, first two UML diagrams.

**Week of Dec 8** (binary I/O lectures): `ScanLogEntry`/`ScanHistory`,
`Scanner` hierarchy incl. the heuristic scanners (§5.7), diamond-inheritance
demo, exception wiring.

**Week of Dec 15** (STL/serialization lectures): `FileController`
integration, `ConsoleView`, `ContextMenuInstaller`, `stl_overview_demo.cpp`,
full test pass + AddressSanitizer, report + diagrams finalized, viva
rehearsal from §6/§9.

---

## 11. Git Workflow

- One repo, `main` always buildable, nobody commits to it directly.
- Branch names: `<name>/<short-topic>` (e.g. `umer/file-entity-hierarchy`).
- **Pull before starting work, every session** — `git pull origin main`.
- Commit in small working steps, plain messages: `Area: what changed`
  (e.g. `ScanHistory: use seekp for updateAt instead of rewriting file`).
- **Push your branch at the end of every session you worked**, even if
  unfinished — a local-only commit doesn't count as done.
- Pull request into `main` once a class compiles and matches this file;
  one other member reviews before merge.
- `.gitignore`: `build/`, compiled binaries, generated `.dat`/runtime
  `.csv` files (commit sample data files instead, named clearly).

---

## 12. Coding Standards

- Humanized names, no abbreviations: `totalFilesCreated` not `tfc`,
  `filePath` not `fp`.
- Classes `PascalCase`, functions/variables `camelCase`, constants
  `ALL_CAPS_WITH_UNDERSCORES`.
- Comment *why*, not *what* — skip comments on self-explanatory lines
  (a getter that just returns a field needs none); do comment anything
  whose purpose isn't obvious from its name, and anything that matters for
  viva (why a destructor is virtual, why `seekp` instead of rewriting).
- 4-space indentation, header guards (`#ifndef`/`#define`/`#endif`), no
  `#pragma once`.
- No `auto`, no lambdas, no STL containers as backbone (§2.2) — explicit
  types and plain loops throughout.
- Any class owning a raw pointer must have an explicit destructor, copy
  constructor, and assignment operator — never rely on compiler defaults
  once a pointer is involved (Rule of Three).

---

## 13. Build & Run

```
mkdir build && cd build
cmake ..
cmake --build .
```
No external dependencies — standard C++ only.

```
./AllClear                        # interactive menu
./AllClear path/to/file           # one-shot scan
./AllClear path/to/file --paused  # used by right-click launch
./AllClear --install-context-menu # Windows: add right-click entry
```

---

## 14. Viva Quick Reference

- **Why no `std::vector`/smart pointers?** — §2.2's reasoning: writing our
  own container/manual memory management is what the course actually
  covers and tests.
- **Where's composition vs. aggregation?** — `FileController` (§5.16).
- **Where's the diamond problem?** — §5.5, resolved with virtual
  inheritance.
- **How do you catch an obfuscated macro?** — §5.7's `AutoRunTriggerScanner`:
  the trigger name can't be hidden without breaking the attack, even if
  everything around it is obfuscated.
- **What can't this tool do?** — §2.4, stated plainly, not improvised.
- **Where's unary vs. binary operator overloading?** — `Verdict::operator!()`
  (unary) and `RiskScore::operator+`/`Checksum::operator==` (binary).
