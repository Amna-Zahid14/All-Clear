# Project Scope — Read This Before Writing Any Code

This project exists to demonstrate the OOP topics taught in our course, in
the order they were taught. Nothing in this codebase should use a concept,
library, or technique that wasn't covered in class. If a feature would
require something outside this list, cut the feature instead of reaching
for an outside tool.

This file is the authority Antigravity (or any contributor) should check
before adding a dependency or a language feature.

## Allowed — this project is built entirely from these

- Functions: overloading, default parameters, pass by value/reference, inline functions
- Classes: access specifiers, encapsulation, const member functions
- Constructors/destructors: default, parameterized, copy constructor, destructor, constructors defined outside the class
- Static data members and static member functions
- Deep copy vs. shallow copy
- Class relationships: composition, aggregation, association
- Inheritance: single, multilevel, multiple (with the diamond problem and virtual inheritance), hierarchical, hybrid
- Friend functions and friend classes
- Polymorphism: static (overloading) and dynamic (overriding)
- Operator overloading: unary and binary
- Virtual functions, abstract classes, pure virtual functions, concrete derived classes
- `final` keyword
- Dynamic memory (`new`/`delete`), dangling objects, virtual destructors
- Exception handling: predefined (`std::exception` and friends) and user-defined exception classes
- Templates: function templates, class templates, templates with more than one type parameter
- File handling: stream I/O (`ifstream`/`ofstream`/`fstream`), text I/O, CRUD on CSV/text files
- `seekg`, `seekp`, `tellg`, `tellp`, sequential and random file access
- Binary I/O: reading, writing, updating, searching, deleting objects in a binary file
- STL: a brief, clearly-labelled comparison/demo only (see note below) — not used as the backbone of the app
- Object serialization and deserialization

## Explicitly not allowed

- `std::vector`, `std::map`, `std::unordered_map`, or any other STL container as the backbone of the app. We write our own template container (`DynamicArray<T>`, see `ARCHITECTURE.md`) instead, because writing it ourselves is what demonstrates templates and dynamic memory — a container that does it for us demonstrates nothing.
- Smart pointers (`std::unique_ptr`, `std::shared_ptr`). We use raw pointers with explicit `new`/`delete`, because that's what the course covers (including the dangling-object and virtual-destructor topics, which only make sense with raw pointers).
- Any external library: no `libcurl`, no JSON parsing library, no SQLite, no PDF/zip/image-parsing library, no package manager (`vcpkg`, `conan`).
- Any networking or web API calls of any kind (no VirusTotal, no HTTP requests).
- Design-pattern vocabulary we weren't taught (Factory, Strategy, Singleton, Observer). Several of these patterns show up naturally once we use virtual functions and composition — that's fine — but don't name them in comments or the report as if they were taught topics, and don't reach for a pattern as a goal in itself.
- Lambda expressions, `auto`, range-based `for` with STL algorithms, or other modern-C++ conveniences that weren't covered. Plain loops and explicit types only.

## Why the scope changed from the original idea

The original pitch (hash a file, check it against VirusTotal, sanitize PDFs
with QPDF, cache results in SQLite) is a real architecture, but every one of
those pieces is an external library or a network call — none of it is
something our course taught us to build. AllClear keeps the same idea and
the same user-facing behaviour (check a file, decide if it's safe, log the
result) but every mechanism underneath is something we can point to in the
syllabus and say "this is the lecture that taught us this."

## The one STL exception

The last lecture topic is "overview of the Standard Template Library."
To cover that topic honestly without quietly rebuilding the app around
`std::vector`, we keep one small, separate file —
`src/demo/stl_overview_demo.cpp` — that is never called from `main()`. It
shows the same kind of data (a list of file names) stored first in our own
`DynamicArray<T>` and then in a `std::vector<T>`, with comments pointing out
the difference. It exists only to prove we covered the topic; the real
program never depends on it.
