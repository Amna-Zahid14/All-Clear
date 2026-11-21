# Weekly Plan

Paced against the topics still ahead on the syllabus (today: Nov 21). Each
week's work only uses what's been taught by the Thursday of that week —
don't build the templates or file-handling pieces early just because
they're easy; build them when their lecture lands, so the repo's history
itself shows the course being applied as it's taught.

## Week of Nov 24 (covers: templates, Nov 27 lecture)

- **Areeba:** `DynamicArray<T>` — add, removeAt, get, operator[], copy
  constructor (deep copy), destructor. Write a throwaway `test_dynamic_array.cpp`
  that adds, removes, and copies a `DynamicArray<int>` and a
  `DynamicArray<string>` to prove the deep copy actually works (copy one,
  mutate the copy, confirm the original is untouched).
- **Rida:** `Pair<K, V>` template (two placeholders). Keep it tiny — this
  is one lecture's worth of concept, not a big class.
- **Umer:** Set up the repo structure from `ARCHITECTURE.md` (empty header
  files with class skeletons and comments only — no logic yet), so everyone
  branches off the same folder layout.
- **Amna:** Set up `GIT_WORKFLOW.md` practices for real (branch protection,
  PR template); write the Week-1 progress note for the report.

## Week of Dec 1 (covers: file handling, Dec 3–4 lectures)

- **Rida:** `Signature` class (+ friend `operator<<`). `SignatureDatabase`:
  `loadAll()`/`saveAll()` against a `.csv` file, then `addSignature()`,
  `removeSignature()`, `updateSignature()`, `search()`. Throw
  `DuplicateSignatureException`/`InvalidRecordException` where
  `ARCHITECTURE.md` says to.
- **Umer:** `FileEntity` hierarchy (§4 in `ARCHITECTURE.md`): abstract
  base, `DocumentFile`/`MediaFile`/`ExecutableFile`, then
  `PdfDocumentFile` for the multilevel example. Keep `describe()`
  implementations short (print name, size, type).
- **Areeba:** `Checksum::compute()` (hand-written checksum over a file's
  bytes) and `operator==` between two checksums.
- **Amna:** Draw the first two UML diagrams (`FileEntity` tree, and a
  simple one for `Signature`/`SignatureDatabase`) for the report.

## Week of Dec 8 (covers: binary I/O, Dec 10–11 lectures)

- **Areeba:** `ScanLogEntry` (writeTo/readFrom) and `ScanHistory` —
  `append`, `readAll`, and specifically `updateAt`/`deleteAt`/`findByChecksum`
  using `seekg`/`seekp`/`tellg`/`tellp` by record position, not by re-reading
  the whole file.
- **Umer:** `Scanner` hierarchy (§5): abstract base, `ExtensionScanner`,
  `SignatureScanner final`. Wire a quick `main.cpp` test that holds
  `Scanner*` pointers to both derived types and calls `isSafe()` through
  the base pointer, to prove runtime polymorphism works before
  `FileController` depends on it.
- **Rida:** `Identifiable`/`Loggable`/`Scannable`/`HybridAsset` diamond
  example from §4 — this is a self-contained teaching example, build and
  test it on its own branch, it doesn't touch anything else in the app.
- **Amna:** Draft the exception hierarchy (§3) and wire it into whatever
  file-opening code exists so far; this is a good week to also write the
  "why we don't use smart pointers / why raw new-delete" paragraph for the
  report while it's fresh.

## Week of Dec 15 (covers: STL overview + serialization, Dec 17–18 lectures)

- **All four:** Integration week. Build `FileController` (§12), wiring
  `SignatureDatabase`, `ScanHistory`, and the `Scanner` list together behind
  `processFile()`. Finish `main.cpp`.
- **Amna:** Write `src/demo/stl_overview_demo.cpp` exactly as described in
  `PROJECT_SCOPE.md`'s STL exception note — a small side-by-side of
  `DynamicArray<T>` vs. `std::vector<T>`, never called from the real app.
- **Umer:** Final pass over every class against `ARCHITECTURE.md` — confirm
  every listed topic actually has a line of code and a comment pointing to
  it, since that mapping is the whole point of this project.
- **Areeba + Rida:** Full run-through test (every `Scanner`, every CRUD
  path on both the CSV database and the binary history file, both
  exception types) and bug-fixing.
- **Whole team:** Finalize the report and the four UML diagrams; rehearse
  viva answers from the "why this class" notes already sitting in
  `ARCHITECTURE.md` and `PROJECT_SCOPE.md`.
