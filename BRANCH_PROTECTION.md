# GitHub Branch Protection & Collaboration Rules

As established in `GIT_WORKFLOW.md`, `AllClear` follows a strict trunk-based git collaboration workflow designed to ensure code stability and maintain strict adherence to our course syllabus constraints.

## Branch Protection Configuration for `main`

The `main` branch is protected and serves as the single source of truth for buildable releases. The following settings are enforced:

1. **Require pull request before merging:**
   - Direct pushes to `main` are strictly disabled for all team members (including administrators/leads).
   - All changes must arrive via a pull request originating from a feature branch named `<member>/<short-topic>` (e.g., `amna/git-setup`, `umer/file-entity-hierarchy`).

2. **Require peer review approval:**
   - At least 1 approving review from another team member is required before merging.
   - The reviewer verifies that the class matches `ARCHITECTURE.md` and does not violate `PROJECT_SCOPE.md` boundaries.

3. **Status checks & clean builds:**
   - Branches must build cleanly without warnings or errors before merging.
   - Branch must be up-to-date with `main` before merging (`git pull origin main` before opening/updating PR).

4. **Linear history & clean commit messages:**
   - Commit messages must follow the `<Area>: <what changed>` format defined in `GIT_WORKFLOW.md`.
   - Work is pushed regularly to personal remote branches at the end of each work session.
