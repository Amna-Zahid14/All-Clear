# AllClear — Semester Project Report & Coursework Documentation

**Course:** Object-Oriented Programming (CS214 / Coursework Project)  
**Project:** AllClear — Command-Line File Safety Checkpoint  
**Repository:** https://github.com/Amna-Zahid14/All-Clear.git  
**Team Members & Roles:**
- **Umer:** Project Lead, `FileEntity` hierarchy, `Scanner` hierarchy, final integration
- **Rida:** `SignatureDatabase` (CSV/text CRUD), `Pair<K,V>`, `RuleBasedScanner`, diamond demo
- **Areeba:** `DynamicArray<T>`, `ScanHistory` (binary I/O CRUD), `Checksum`, `QuarantineManager`
- **Amna:** CLI Presentation Layer (`ConsoleView`), `ContextMenuInstaller`, Git workflow & repository management, exception hierarchy, documentation, UML diagrams, STL comparison demo

---

## 1. Project Overview & Problem Statement

AllClear is a lightweight command-line file safety checkpoint built in C++ without external libraries. When users download documents or email attachments, traditional antivirus tools operate as opaque background services relying heavily on static blacklist matching, often missing obfuscated scripts, spoofed extensions, or high-entropy packed payloads.

AllClear evaluates suspicious files using several distinct heuristic scanners (extension matching, magic number verification, double extension spoofing, RTLO Unicode overrides, base64 payload detection, auto-run macro triggers, Shannon entropy, user-defined rules, and historical scan trust). It outputs a clear, human-readable verdict card that explains **why** a file is flagged rather than offering a simple opaque binary verdict.

Crucially, the entire architecture is built strictly within the topics taught in our semester OOP syllabus:
- Manual dynamic memory (`new` and `delete`), avoiding smart pointers to demonstrate lifetime management, dangling object prevention, and virtual destructors.
- Custom template classes (`DynamicArray<T>`, `Pair<K,V>`), avoiding STL containers as the backbone.
- Full object-oriented inheritance models: single, multilevel, multiple, hierarchical, and hybrid with virtual inheritance to solve the diamond problem.
- Binary and stream file I/O using `seekg`, `seekp`, `tellg`, and `tellp` for random-access record operations.
- Custom exception hierarchies inheriting from `std::exception`.

---

## 2. Weekly Progress Log

### Week 1 (Week of Nov 24) — Project Genesis, Templates & Git Infrastructure
- **Lecture Topics Paced:** Class and function templates (Nov 27 lecture).
- **Core Activities:**
  - Initial repository layout and class declarations skeleton established by Umer per `ARCHITECTURE.md`.
  - Template design for `DynamicArray<T>` (Areeba) and `Pair<K,V>` (Rida) initiated.
  - **Amna's Contributions:**
    - Established Git workflow standards per `GIT_WORKFLOW.md`.
    - Created the official GitHub Pull Request Template (`.github/pull_request_template.md`) enforcing syllabus constraints and code review checks.
    - Documented repository branch protection guidelines in `BRANCH_PROTECTION.md`.
    - Initialized the coursework progress report and structured the documentation tracking deliverables.

### Week 2 (Week of Dec 1) — File Handling, CSV Database & UML Modeling
- **Lecture Topics Paced:** File handling, stream I/O (`ifstream`/`ofstream`), CSV CRUD operations, friend functions & classes (Dec 3–4 lectures).
- **Core Activities:**
  - Rida designed `Signature` and `SignatureDatabase` with CSV file operations (`loadAll`, `saveAll`, `addSignature`, `removeSignature`, `updateSignature`, `search`).
  - Umer implemented the `FileEntity` class hierarchy demonstrating abstract classes, pure virtual functions, and static members.
  - Areeba developed `Checksum::compute()` for byte-level hash simulation and equality operator overload.
  - **Amna's Contributions:**
    - Authored the first two formal UML class diagrams for the coursework report:
      1. **Diagram 1: FileEntity Hierarchy** (Hierarchical + Multilevel Inheritance)
      2. **Diagram 2: Signature & SignatureDatabase** (Friend functions, friend classes, CSV stream CRUD, composition with `DynamicArray<T>`)
    - Documented the architecture mapping directly to the syllabus requirements.

### Week 3 (Week of Dec 8) — Binary File I/O, Serialization & Exception Hierarchy
- **Lecture Topics Paced:** Binary file stream I/O, `seekg`/`seekp`/`tellg`/`tellp` random access, serialization, user-defined exception handling (Dec 10–11 lectures).
- **Core Activities:**
  - Areeba implemented `ScanLogEntry` binary serialization (`writeTo`/`readFrom`) and `ScanHistory` random-access record CRUD.
  - Umer completed the polymorphic `Scanner` hierarchy (`Scanner*` base pointer dispatch).
  - Rida implemented the `Identifiable`/`Loggable`/`Scannable`/`HybridAsset` diamond inheritance demo using `virtual` inheritance.
  - **Amna's Contributions:**
    - Drafted and implemented the `AppException` class hierarchy in `src/core/AppException.h` and `src/core/AppException.cpp`.
    - Wired `FileNotFoundException`, `InvalidRecordException`, and `DuplicateSignatureException` into the system architecture.
    - Authored the core architectural rationale: *"Why We Don't Use Smart Pointers / Why Raw new-delete"* for coursework documentation and viva examination preparation.

### Week 4 (Week of Dec 15) — STL Overview Demo, CLI Presentation Layer & System Finalization
- **Lecture Topics Paced:** STL overview, object serialization, system integration (Dec 17–18 lectures).
- **Core Activities:**
  - Full team integration of `FileController` composition root and polymorphic scanning pipeline.
  - End-to-end verification of binary history CRUD (`seekg`/`seekp`), CSV signature lookups, and rule-based evaluation.
  - **Amna's Contributions:**
    - Developed `src/demo/stl_overview_demo.cpp` providing the syllabus-mandated side-by-side comparison between `DynamicArray<std::string>` and `std::vector<std::string>`.
    - Implemented `ConsoleView` in `src/presentation/ConsoleView.cpp` featuring ANSI colored verdict cards, human-readable file size formatting, and caught exception message translation.
    - Implemented `ReportPrinter` in `src/presentation/ReportPrinter.cpp` demonstrating friend class access to private `Signature` members.
    - Implemented `ContextMenuInstaller` in `src/platform/ContextMenuInstaller.cpp` providing Windows Explorer right-click shell integration via `HKCU` registry entries.
    - Wired `src/main.cpp` entry-point handling single-shot scans, `--paused` mode, registry installation/uninstallation flags, and interactive menu loops with top-level exception handling.
    - Completed all 4 UML class diagrams and compiled the comprehensive coursework defense report.

---

## 4. Architectural Rationale: Manual Memory Management vs. Modern Smart Pointers

A deliberate architectural decision in AllClear is the strict exclusion of modern C++ smart pointers (`std::unique_ptr`, `std::shared_ptr`). In commercial production software, smart pointers are standard practice to automate RAII. However, in this semester coursework project, using smart pointers would directly obscure and circumvent the core syllabus topics being evaluated:

1. **Demonstrating Dynamic Memory Lifecycle (`new` and `delete`):**
   Our syllabus explicitly tests manual allocation, tracking object ownership, and explicit destruction. Hiding this behind `std::make_unique` removes the opportunity to prove an understanding of heap memory allocation mechanics.
2. **Virtual Destructors in Polymorphic Hierarchies:**
   When deleting derived scanner instances through a base pointer (`Scanner*`), the base class destructor must be marked `virtual`. If it were omitted, deleting through a base pointer would cause undefined behavior and resource leaks. With manual `delete`, this mechanic is exposed and testable.
3. **Dangling Objects and Scope Ownership:**
   Manual management forces our architecture to explicitly define ownership rules (such as `FileController` owning and deallocating its aggregated `Scanner*` instances in its destructor), directly demonstrating how dangling pointers and double frees are prevented.
4. **The Rule of Three:**
   Because dynamic resources are managed directly (notably the raw buffer in `DynamicArray<T>`), our classes explicitly implement the destructor, copy constructor (deep copy), and copy assignment operator. Automated smart containers make understanding deep vs. shallow copying invisible.


---

## 3. System Architecture & UML Diagrams

### 3.1 Diagram 1: FileEntity Hierarchy (Hierarchical & Multilevel Inheritance)
*Topics Demonstrated: Abstract Base Class, Pure Virtual Functions, Static Member Variables/Functions, Const Member Functions, Hierarchical Inheritance, Multilevel Inheritance.*

```mermaid
classDiagram
    class FileEntity {
        <<abstract>>
        #string name
        #string path
        #long sizeInBytes
        #static int totalFilesCreated
        +FileEntity(string name, string path, long size)
        +virtual ~FileEntity()
        +virtual void describe() const = 0
        +string getName() const
        +string getPath() const
        +long getSizeInBytes() const
        +static int getTotalFilesCreated()
    }

    class DocumentFile {
        #int pageCount
        +DocumentFile(string name, string path, long size, int pages)
        +virtual ~DocumentFile()
        +virtual void describe() const override
        +int getPageCount() const
    }

    class PdfDocumentFile {
        -string pdfVersion
        +PdfDocumentFile(string name, string path, long size, int pages, string version)
        +virtual ~PdfDocumentFile()
        +virtual void describe() const override
        +string getPdfVersion() const
    }

    class MediaFile {
        -int durationSeconds
        +MediaFile(string name, string path, long size, int duration)
        +virtual ~MediaFile()
        +virtual void describe() const override
    }

    class ExecutableFile {
        -string targetArchitecture
        +ExecutableFile(string name, string path, long size, string arch)
        +virtual ~ExecutableFile()
        +virtual void describe() const override
    }

    FileEntity <|-- DocumentFile : Hierarchical
    DocumentFile <|-- PdfDocumentFile : Multilevel
    FileEntity <|-- MediaFile : Hierarchical
    FileEntity <|-- ExecutableFile : Hierarchical
```

### 3.2 Diagram 2: Signature & SignatureDatabase (CSV CRUD & Friend Relationships)
*Topics Demonstrated: Composition, Friend Function (`operator<<`), Friend Class (`ReportPrinter`), Stream I/O, User-Defined Exceptions.*

```mermaid
classDiagram
    class Signature {
        -long checksum
        -string label
        -string dateAdded
        +Signature()
        +Signature(long checksum, string label, string dateAdded)
        +long getChecksum() const
        +string getLabel() const
        +string getDateAdded() const
        +friend ostream& operator<<(ostream& os, const Signature& sig)
        +friend class ReportPrinter
    }

    class ReportPrinter {
        +void printFormatted(const Signature& sig) const
    }

    class SignatureDatabase {
        -string filePath
        -DynamicArray~Signature~ signatures
        +SignatureDatabase(string filePath)
        +void loadAll()
        +void saveAll() const
        +void addSignature(const Signature& sig)
        +void removeSignature(long checksum)
        +void updateSignature(long checksum, const string& newLabel)
        +bool search(long checksum) const
        +int getCount() const
    }

    class DynamicArray~T~ {
        -T* data
        -int count
        -int capacity
        +void add(T item)
        +void removeAt(int index)
        +T get(int index) const
        +int size() const
    }

    SignatureDatabase *-- DynamicArray~T~ : Composition
    SignatureDatabase ..> Signature : Manages (CRUD)
    ReportPrinter ..> Signature : Friend Access (Private Members)
```

### 3.3 Diagram 3: Diamond Problem & Virtual Inheritance (HybridAsset Hierarchy)
*Topics Demonstrated: Multiple Inheritance, Virtual Inheritance, Diamond Problem Resolution, Hybrid Inheritance.*

```mermaid
classDiagram
    class Identifiable {
        #int id
        +Identifiable(int id)
        +virtual ~Identifiable()
        +int getId() const
    }

    class Loggable {
        +Loggable(int id)
        +virtual ~Loggable()
        +void logEvent(const string& message) const
    }

    class Scannable {
        +Scannable(int id)
        +virtual ~Scannable()
        +virtual bool needsScan() const
    }

    class HybridAsset {
        -string assetType
        +HybridAsset(int id, string type)
        +virtual ~HybridAsset()
        +virtual bool needsScan() const override
        +void inspectAsset() const
    }

    Identifiable <|-- Loggable : virtual inheritance
    Identifiable <|-- Scannable : virtual inheritance
    Loggable <|-- HybridAsset : multiple inheritance
    Scannable <|-- HybridAsset : multiple inheritance
```

### 3.4 Diagram 4: Scanner Polymorphism & FileController Composition Root
*Topics Demonstrated: Runtime Polymorphism, Pure Virtual Functions, `final` Keyword, Composition vs. Aggregation, Dynamic Memory Management.*

```mermaid
classDiagram
    class Scanner {
        <<abstract>>
        +virtual ~Scanner()
        +virtual int evaluate(const FileEntity& file, const RawFileData& raw) const = 0
        +virtual string reason() const = 0
    }

    class ExtensionScanner {
        +virtual int evaluate(const FileEntity& file, const RawFileData& raw) const override
        +virtual string reason() const override
    }

    class SignatureScanner {
        <<final>>
        -const SignatureDatabase& db
        +SignatureScanner(const SignatureDatabase& db)
        +virtual int evaluate(const FileEntity& file, const RawFileData& raw) const override
        +virtual string reason() const override
    }

    class MagicNumberScanner {
        +virtual int evaluate(const FileEntity& file, const RawFileData& raw) const override
        +virtual string reason() const override
    }

    class RuleBasedScanner {
        -DynamicArray~Rule~ rules
        +virtual int evaluate(const FileEntity& file, const RawFileData& raw) const override
        +virtual string reason() const override
    }

    class FileController {
        -SignatureDatabase database
        -ScanHistory history
        -QuarantineManager quarantine
        -DynamicArray~Scanner*~ scanners
        +FileController(string sigPath, string histPath, string quarFolder, string rulesPath)
        +~FileController()
        +Verdict processFile(string path)
    }

    Scanner <|-- ExtensionScanner
    Scanner <|-- SignatureScanner : final
    Scanner <|-- MagicNumberScanner
    Scanner <|-- RuleBasedScanner

    FileController *-- SignatureDatabase : Composition
    FileController *-- ScanHistory : Composition
    FileController *-- QuarantineManager : Composition
    FileController o-- Scanner : Aggregation (Scanner* array)
```

---

## 5. Standard Template Library (STL) Overview & Analysis

Per `PROJECT_SCOPE.md` §2.3, the course syllabus concludes with an overview of the Standard Template Library. To demonstrate this topic without compromising the requirement to write our own data structures, an isolated executable (`src/demo/stl_overview_demo.cpp`) compares `DynamicArray<std::string>` against `std::vector<std::string>`:

| Feature / Dimension | Hand-Written `DynamicArray<T>` | Standard Library `std::vector<T>` |
|---|---|---|
| **Memory Management** | Manual `new[]` and `delete[]` in constructor and destructor | Automated dynamic allocation via `std::allocator` |
| **Resizing Mechanism** | Explicit `resize()` doubling internal capacity | Automatic geometric growth ($O(1)$ amortized insertion) |
| **Copy Semantics** | Explicit copy constructor performing element-wise deep copy | Built-in deep copy constructor and copy assignment operator |
| **Element Access** | Overloaded `operator[]` and `get(int index)` | `operator[]`, bounds-checked `.at()`, `.front()`, `.back()` |
| **Iterators & Algorithms** | Simple index loops (`for (int i = 0; i < size(); ++i)`) | Compatible with `<algorithm>` (`std::sort`, `std::find`) |
| **Educational Value** | Directly demonstrates pointers, Rule of Three, and templates | Abstracted high-level container suitable for commercial production |

---

## 6. Presentation Layer & Windows Platform Integration

### 6.1 `ConsoleView` Encapsulation
In accordance with clean OOP design, all output formatting and console interactions are encapsulated within `ConsoleView`:
- **ANSI Color Formatting:** Uses Windows Console API (`SetConsoleMode` with `ENABLE_VIRTUAL_TERMINAL_PROCESSING`) to render colored verdict cards without third-party libraries.
- **Human-Readable Error Translation:** Intercepts `AppException` derivatives and outputs descriptive user-facing advice rather than raw exception strings.
- **Data Formatting:** Automatically converts raw byte counts into B, KB, or MB representations.

### 6.2 `ContextMenuInstaller` (Windows Right-Click Shell Integration)
To enable real-world daily utility, `ContextMenuInstaller` registers AllClear into the Windows Explorer context menu:
- Writes keys under `HKEY_CURRENT_USER\Software\Classes\*\shell\ScanWithAllClear`
- Points the execution command to `"<AllClear.exe>" "%1" --paused`
- Runs entirely without requiring administrative privileges, adhering to non-functional security requirements (§4).

---

## 7. Syllabus Topic Traceability Matrix

| Date | Topic Covered | Implementation Location in AllClear |
|---|---|---|
| **03-Sep** | Overloading, default parameters, pass by reference, inline functions | `Checksum::compute` (overloading & default parameter); `updateSignature(long, const string&)` (reference); `toString(Verdict)` (inline) |
| **04-Sep** | Structured vs. Object-Oriented Programming | Architecture separating presentation (`ConsoleView`), logic (`FileController`), and storage (`ScanHistory`) |
| **10-Sep** | Classes, objects, and memory layouts | `FileEntity` hierarchy, `RawFileData` struct |
| **11-Sep** | Access specifiers & encapsulation | Private data members with protected/public accessors across all classes |
| **17-Sep** | Scope resolution `::` & const member functions | Out-of-line method definitions (`AppException::what`); `getChecksum() const`, `describe() const` |
| **18-Sep** | UML class diagrams | Section 3 of this report: 4 complete UML diagrams |
| **24-Sep** | Constructors and destructors defined outside class | `AppException::AppException`, `FileEntity::FileEntity` |
| **25-Sep** | Static members & objects as function parameters | `FileEntity::totalFilesCreated`, `FileEntity::getTotalFilesCreated()`; `ReportPrinter::printFormatted(const Signature&)` |
| **01-Oct** | Copy constructors, deep copy vs. shallow copy | `DynamicArray<T>` deep copy constructor allocating new heap array; `FileEntity` copy constructor |
| **02-Oct** | Composition, aggregation, and association | `FileController` (composes `SignatureDatabase` & `ScanHistory`; aggregates `Scanner*`); `HistoryTrustScanner` (associates `ScanHistory&`) |
| **08-Oct** | Single inheritance | `DocumentFile : public FileEntity` |
| **09-Oct** | Multilevel inheritance | `PdfDocumentFile : public DocumentFile` (`PdfDocumentFile` -> `DocumentFile` -> `FileEntity`) |
| **15-Oct** | Multiple inheritance & the diamond problem | `HybridAsset : public Loggable, public Scannable` inheriting virtually from `Identifiable` |
| **16-Oct** | Hierarchical and hybrid inheritance | `DocumentFile`, `MediaFile`, `ExecutableFile` from `FileEntity` (hierarchical); `HybridAsset` (hybrid) |
| **22-Oct** | Base class initialization lists & virtual destructor chains | Member initializer lists in all derived constructors; virtual destructors ensuring top-down cleanup |
| **23-Oct** | Friend functions and friend classes | `friend ostream& operator<<(ostream&, const Signature&)` (friend function); `friend class ReportPrinter` in `Signature` (friend class) |
| **05-Nov** | Static polymorphism (function overloading) | `Checksum::compute(path)` and `Checksum::compute(path, blockSize)` |
| **06-Nov** | Operator overloading (unary and binary) | `Verdict::operator!()` (unary negation for review override); `RiskScore::operator+` and `Checksum::operator==` (binary overloads) |
| **12-Nov** | Runtime polymorphism via base pointers | `FileController` storing `DynamicArray<Scanner*>` and dispatching `scanner->evaluate()` through base pointer |
| **13-Nov** | `final` keyword, dynamic memory, virtual destructors | `SignatureScanner final`; explicit `new`/`delete` in `FileController`; virtual destructor `virtual ~Scanner()` |
| **19-Nov** | Virtual functions, abstract classes, pure virtual | `Scanner` (`evaluate() = 0`), `FileEntity` (`describe() = 0`) |
| **20-Nov** | Exception handling fundamentals | Try/catch blocks in `FileController` and `main.cpp` |
| **26-Nov** | Predefined and user-defined exception hierarchies | `AppException : public std::exception`, `FileNotFoundException`, `InvalidRecordException`, `DuplicateSignatureException` |
| **27-Nov** | Class templates & multiple type parameters | `DynamicArray<T>` (single type parameter), `Pair<K,V>` (multiple type parameters) |
| **03-Dec** | Stream file handling (`ifstream`/`ofstream`) | `SignatureDatabase::loadAll()` and `SignatureDatabase::saveAll()` |
| **04-Dec** | Text file CRUD operations | CSV parsing and record manipulation in `SignatureDatabase` |
| **10-Dec** | Random access stream pointers (`seekp`/`seekg`/`tellp`/`tellg`) | `SignatureDatabase::updateSignature` performing in-place CSV record updating using `seekp` |
| **11-Dec** | Binary stream I/O vs. text I/O | Fixed-length record binary operations in `ScanHistory` vs. CSV text records in `SignatureDatabase` |
| **17-Dec** | Binary file CRUD operations | `ScanHistory::append`, `readAll`, `updateAt`, `deleteAt`, and `findByChecksum` |
| **18-Dec** | Object serialization & STL overview | `ScanLogEntry::writeTo`/`readFrom`; side-by-side analysis in `src/demo/stl_overview_demo.cpp` |

---

## 8. Viva Voce Examination Defense Guide

### Q1: Why does AllClear manage raw pointers manually instead of using `std::unique_ptr`?
**Defense:** In standard industry software, `std::unique_ptr` is preferred for automated RAII. However, this coursework explicitly tests manual dynamic memory allocation (`new` and `delete`), understanding dangling pointers, and implementing virtual destructors. Using smart pointers would automate away the exact heap mechanics our examiners need to evaluate.

### Q2: Where in the codebase is the difference between composition and aggregation demonstrated?
**Defense:** In `FileController` (`src/core/FileController.h`):
- **Composition:** `SignatureDatabase`, `ScanHistory`, and `QuarantineManager` are composed directly as member objects; their lifetime is strictly tied to the lifetime of `FileController`.
- **Aggregation:** `DynamicArray<Scanner*> scanners` holds pointers to `Scanner` instances. Conceptually, scanners can exist independently and be swapped or reused without altering the controller's fundamental identity.

### Q3: What is the diamond problem and how does AllClear solve it?
**Defense:** The diamond problem occurs when a derived class (`HybridAsset`) inherits through multiple paths from two base classes (`Loggable` and `Scannable`) that both inherit from a common ancestor (`Identifiable`). Without virtual inheritance, `HybridAsset` would contain two duplicate subobjects of `Identifiable`, causing ambiguity when accessing members like `id`. By having `Loggable` and `Scannable` inherit virtually (`virtual public Identifiable`), the compiler guarantees that only one shared instance of `Identifiable` is constructed.

### Q4: How does `AutoRunTriggerScanner` detect obfuscated malicious macros?
**Defense:** While attackers can obfuscate Visual Basic macro logic through string encoding or variable randomization, Microsoft Office requires entry-point symbols (such as `AutoOpen`, `Document_Open`, or `Workbook_Open`) to remain in literal plaintext for the macro to trigger automatically upon opening. `AutoRunTriggerScanner` inspects the raw file buffer specifically for these immutable entry points.

### Q5: Where are unary and binary operator overloads used?
**Defense:**
- **Unary Operator Overload:** `Verdict::operator!()` in `src/core/Verdict.h` inverts a verdict (for example, allowing a user to manually override a flagged false-positive to clean after review).
- **Binary Operator Overloads:** `RiskScore::operator+` in `src/core/RiskScore.h` combines two risk assessments by summing points and concatenating reasons; `Checksum::operator==` in `src/core/Checksum.h` evaluates checksum equality.

### Q6: What are the acknowledged technical boundaries of this tool?
**Defense:** As documented in `PROJECT_SCOPE.md` §2.4:
- Fileless in-memory attacks cannot be detected because the tool evaluates static on-disk files.
- Dynamic behavioral sandboxing is omitted as executing untrusted binaries requires virtualization outside course scope.
- Checksums are non-cryptographic additive hashes suitable for coursework demonstration, not cryptographically secure hashes like SHA-256.


