# Architecture

Every class below exists to demonstrate a specific thing from `PROJECT_SCOPE.md`.
Where a class maps to a UML diagram, draw it the standard way: class name on
top, attributes in the middle, operations at the bottom.

## 1. `DynamicArray<T>` (template class)

Our own resizable array, written instead of using `std::vector`.

- Attributes: `T* data`, `int count`, `int capacity`
- Operations: `add(T item)`, `removeAt(int index)`, `get(int index) const`,
  `operator[](int index)`, `size() const`, copy constructor (deep copy —
  allocates a new buffer and copies each element), destructor (`delete[] data`)
- Topics demonstrated: class templates, dynamic memory, deep copy vs.
  shallow copy, operator overloading (`[]`), destructors
- Used by every other class in this project that needs a list of things —
  `SignatureDatabase`, `ScanHistory`, and `FileController` all hold a
  `DynamicArray<T>` of their own, never a raw array and never `std::vector`.

## 2. `Pair<K, V>` (template class, two type parameters)

A simple key/value holder.

- Attributes: `K key`, `V value`
- Topics demonstrated: templates with multiple placeholders
- Used inside `SignatureDatabase` to pair a file hash with its threat label.

## 3. Exception hierarchy

```
std::exception
    └── AppException            (user-defined base)
            ├── FileNotFoundException
            ├── InvalidRecordException
            └── DuplicateSignatureException
```

- `AppException` overrides `what()` and stores a message string.
- Topics demonstrated: predefined exception classes (catching
  `std::exception`, `std::out_of_range` from bad file reads), user-defined
  exception classes, exception hierarchies, try/catch
- Thrown by `SignatureDatabase` (duplicate/missing records) and by file-open
  code anywhere a file fails to open.

## 4. `FileEntity` (abstract base class)

Represents *what a file is*.

- Attributes: `string name`, `string path`, `long sizeInBytes`, `static int totalFilesCreated`
- Operations: constructor, parameterized constructor, copy constructor
  (deep copy if any member is a pointer), virtual destructor,
  `virtual void describe() const = 0` (pure virtual),
  `static int getTotalFilesCreated()`
- Topics demonstrated: abstract classes, pure virtual functions, static
  data members and static member functions, virtual destructor, const
  member functions

### Inheritance tree from `FileEntity`

```
FileEntity (abstract)
    ├── DocumentFile
    │       └── PdfDocumentFile        (multilevel inheritance)
    ├── MediaFile
    └── ExecutableFile
```

This set — three direct children plus one grandchild — is deliberately
built to show **hierarchical inheritance** (three siblings from one base)
and **multilevel inheritance** (`PdfDocumentFile → DocumentFile →
FileEntity`) in the same tree.

### Multiple inheritance + the diamond problem

```
      Identifiable
       /         \
  Loggable      Scannable
       \         /
      HybridAsset
```

- `Identifiable` holds a simple `int id` and is inherited **virtually** by
  both `Loggable` and `Scannable`, so `HybridAsset` ends up with exactly one
  `Identifiable` subobject instead of two.
- `Loggable` adds `void logEvent(const string& message) const`.
- `Scannable` adds `virtual bool needsScan() const`.
- `HybridAsset : public Loggable, public Scannable` is our **hybrid
  inheritance** example (it combines multiple inheritance with the
  hierarchy above) and is where we explain the diamond problem and its fix
  with `virtual` inheritance in the report and in viva.
- This class is a teaching example — it's referenced once in `main.cpp` with
  a short demo, it is not part of the main scanning pipeline.

## 5. `Scanner` (abstract base class) and its children

Represents *what to do* to a file.

- `Scanner`: `virtual bool isSafe(const FileEntity& file) = 0`, virtual destructor
- `ExtensionScanner : public Scanner` — flags a small built-in list of
  risky extensions (`.exe`, `.bat`, `.vbs`)
- `SignatureScanner final : public Scanner` — looks the file's computed
  checksum up in `SignatureDatabase`; marked `final` so nothing can inherit
  from it further
- Topics demonstrated: abstract classes, pure virtual functions, function
  overriding, `final` keyword, base-class pointer to a derived-class object
  (`FileController` holds `DynamicArray<Scanner*>` and calls `isSafe()`
  through the base pointer — this is where runtime polymorphism is easiest
  to point to in viva)

## 6. `Checksum` (plain utility class, not a hierarchy)

A small, hand-written checksum function standing in for a real hash —
course does not cover cryptographic hashing, so this is a simple additive/
rotating checksum over the file's bytes, enough to tell two files apart for
our purposes.

- Operation: `static long compute(const string& path)`
- Operator overloading: `operator==` between two `Checksum` results (binary
  operator overloading)

## 7. `Signature`

One row of the known-bad-file database.

- Attributes: `long checksum`, `string label` (e.g. "test-malicious"), `string dateAdded`
- `friend ostream& operator<<(ostream&, const Signature&)` — friend function,
  used so the database can print a `Signature` without exposing its
  private members through a public getter for every field

## 8. `SignatureDatabase`

CRUD over a plain `.csv`/`.txt` file of `Signature` rows.

- Attributes: `string filePath`, `DynamicArray<Signature> signatures`
- Operations: `loadAll()`, `saveAll()`, `addSignature(Signature)`,
  `removeSignature(long checksum)`, `updateSignature(long checksum, string newLabel)`,
  `search(long checksum)`
- Topics demonstrated: stream I/O, text I/O, CRUD on CSV/text files,
  `ifstream`/`ofstream`, user-defined exceptions (`DuplicateSignatureException`
  on add, `InvalidRecordException` on update/remove of a missing row)

## 9. `ScanLogEntry`

One row of scan history — what gets written to the binary log.

- Attributes: `string fileName`, `long checksum`, `bool wasSafe`, `string timestamp`
- Operations: `void writeTo(ofstream&) const`, `void readFrom(ifstream&)` —
  fixed-size binary read/write of this record
- Topics demonstrated: object serialization and deserialization, binary I/O

## 10. `ScanHistory`

Binary-file CRUD over `ScanLogEntry` records, including random access by
record position.

- Attributes: `string filePath`
- Operations: `append(ScanLogEntry)`, `readAll()` returning `DynamicArray<ScanLogEntry>`,
  `updateAt(int index, ScanLogEntry)`, `deleteAt(int index)`, `findByChecksum(long checksum)`
- Implementation detail every method must use directly:
  `seekg`/`seekp`/`tellg`/`tellp` to jump to a record's byte offset
  (`index * sizeof-equivalent record size`) rather than re-reading the whole
  file — this is the actual point of the "random access" lecture topic, so
  don't take a shortcut that reads everything into memory and skips it.
- Topics demonstrated: binary I/O, sequential vs. random file access,
  `seekg`/`seekp`/`tellg`/`tellp`, CRUD on binary-serialized objects

## 11. `Verdict` (small value type)

- A plain enum `enum class Verdict { Clean, Suspicious }` plus a free
  function `string toString(Verdict)`.

## 12. `FileController` (composition root)

Wires everything together. This is the class to point to for "where do you
use composition/aggregation" in viva.

- Attributes:
  - `SignatureDatabase database` — **composition** (owned outright, created
    and destroyed with the controller)
  - `ScanHistory history` — **composition**
  - `DynamicArray<Scanner*> scanners` — **aggregation** (the controller uses
    these scanners but they could, in principle, be shared or swapped
    without the controller owning their lifetime exclusively; in our case
    the controller does allocate them in its constructor and delete them in
    its destructor, which is explained in the report as the simplest
    correct ownership choice given we don't use smart pointers)
- Operation: `Verdict processFile(const string& path)` — loads the file,
  runs every scanner in `scanners` against it (polymorphic call through
  `Scanner*`), writes a `ScanLogEntry` to `history`, returns a `Verdict`
- Topics demonstrated: composition, aggregation, dynamic memory (manual
  `new`/`delete` of the scanner objects), polymorphism, exception handling
  (catches `FileNotFoundException` from the file-open step)

## 13. `main.cpp`

The CLI entry point. Reads the file path from `argv[1]`, constructs one
`FileController`, calls `processFile()`, prints the verdict, pauses before
exit so the console window doesn't close instantly on Windows.

## UML note

Draw one diagram for the `FileEntity` tree (§4), one for the
`Identifiable`/`Loggable`/`Scannable`/`HybridAsset` diamond (§4), one for
the `Scanner` tree (§5), and one for `FileController`'s composition/
aggregation relationships (§12). Four small, readable diagrams beat one
giant one — and four diagrams matching four lecture topics is an easy
structure to defend in viva.
