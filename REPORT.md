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

