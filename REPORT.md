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
