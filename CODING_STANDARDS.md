# Coding Standards

## Naming

Names should read like plain English, not abbreviations. A reader who has
never seen the code should be able to guess what a variable holds from its
name alone.

```cpp
// Good
int totalFilesCreated;
string filePath;
bool wasSafe;
long checksumValue;

// Avoid
int tfc;
string fp;
bool flag;
long cv;
```

- Classes: `PascalCase` — `FileEntity`, `SignatureDatabase`, `ScanLogEntry`
- Functions and variables: `camelCase` — `computeChecksum()`, `isSafe()`, `totalRecords`
- Constants: `ALL_CAPS_WITH_UNDERSCORES` — `MAX_SIGNATURE_LENGTH`
- Private member variables: no special prefix (no `m_` or trailing
  underscore) — keep it plain, access specifiers already say what's private

## Comments

Comment *why*, not *what*. If the code already says what it does, a comment
repeating that is clutter.

```cpp
// Avoid — just repeats the code
// increment the counter
totalFilesCreated++;

// Good — explains something the code doesn't say on its own
// Counted at construction, not destruction, so a file that errors out
// mid-scan still counts toward the total.
totalFilesCreated++;
```

Comment:
- Any class or function whose *purpose* isn't obvious from its name
- Any place where the choice matters for viva (e.g. why a destructor is
  virtual, why a constructor is explicit, why we use `seekp` instead of
  rewriting the file)
- Anything genuinely tricky (byte offsets in binary I/O, the diamond
  inheritance setup)

Don't comment:
- A getter that just returns a field
- A line whose meaning is already clear from reading it once
- Every single function just because "functions should have comments" —
  a one-line function named `getName()` needs no comment

## Formatting

- 4-space indentation, no tabs
- Opening brace on the same line as the declaration
- One blank line between member functions
- Header guards in every `.h` file (`#ifndef FILE_ENTITY_H` / `#define ...`
  / `#endif`), not `#pragma once` — stick to what's portable and explicit

## General style

- Explicit types everywhere — no `auto`, since it wasn't part of the course
  and hides exactly the information a reader needs when learning OOP
- No STL containers as the backbone of the app (see `PROJECT_SCOPE.md`) —
  use `DynamicArray<T>`
- No lambdas, no range-based `for` over STL algorithms — plain `for` loops
- Every class that owns a pointer (allocates with `new`) must have an
  explicit destructor, copy constructor, and assignment operator written
  out — never rely on the compiler-generated ones once a raw pointer is
  involved, since the whole point of that section of the course is
  understanding why the default ones are wrong here
