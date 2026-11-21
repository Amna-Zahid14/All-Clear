# AllClear

A command-line file safety checkpoint, written in C++ as a semester-long OOP
coursework project.

AllClear takes a file path, checks it against a local database of known-bad
signatures, runs it through a small set of rule-based scanners, logs the
result to a binary history file, and only then tells the user whether the
file is safe to open.

This repository is built **strictly within the bounds of our course
syllabus**. See `PROJECT_SCOPE.md` before writing or generating any code —
it lists exactly which C++/OOP topics this project may use, and a short list
of things it must *not* use, even if they would make the code shorter.

## Team

| Member | Area |
|---|---|
| Umer | File entity hierarchy, scanner hierarchy, project lead |
| Rida | Signature database (CSV/text CRUD), exception handling |
| Areeba | Dynamic array template, scan history (binary I/O + serialization) |
| Amna | CLI front-end, Git workflow, documentation |

## Documents in this repo

- `PROJECT_SCOPE.md` — the syllabus-to-feature mapping. Read this first.
- `ARCHITECTURE.md` — every class, what it does, and which topic it exists to demonstrate.
- `WEEKLY_PLAN.md` — what to build each week, matched to what's being taught that week.
- `GIT_WORKFLOW.md` — branching, commits, when to pull/push.
- `CODING_STANDARDS.md` — naming and comment conventions.

## Build

```
mkdir build && cd build
cmake ..
cmake --build .
```

No external libraries are required. The project depends only on the
standard C++ library (`<iostream>`, `<fstream>`, `<string>`, `<stdexcept>`).

## Run

```
./AllClear path/to/file
```
