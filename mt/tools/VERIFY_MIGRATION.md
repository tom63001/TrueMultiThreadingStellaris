# Win64 SDK migration checks

Run the verifier from a trusted checkout. Point it at a separate Git checkout of the candidate. It executes the candidate's validation scripts and compiled tests, so use only code you trust. The file checks enforce review scope. They do not sandbox a build.

## Replay a completed batch

From the repository root in PowerShell, with Python 3.11, Git, Windows PowerShell, and the [project's MSVC toolchain](../../.github/Guidelines/Building_And_Parallel_Testing.md) available, use a fresh directory for this local replay.

```powershell
$candidate = Join-Path $env:TEMP ("mts-replay-" + [guid]::NewGuid().ToString('N'))
git clone --quiet --local --no-hardlinks --no-checkout -- . $candidate
if ($LASTEXITCODE -ne 0) { throw 'Clone failed' }
git -C $candidate checkout --quiet --detach a9ed2a0
if ($LASTEXITCODE -ne 0) { throw 'Candidate checkout failed' }
py -3 -B mt/tools/verify_migration.py --batch phase3b --repo-root $candidate --quick
```

The [3B manifest](migration_batches/phase3b.json) compares the candidate against `c714138`. The [3C manifest](migration_batches/phase3c.json) starts at `a9ed2a0`. Running 3C on the unchanged 3B checkout must fail with an empty diff. For actual work, point `--repo-root` at the integrated candidate with all declared modules changed.

## Choose one mode

| Mode | Checks |
|---|---|
| `--quick` | Verify the batch and Git scope, run ABI validation, check generated files and the raw-offset census, then run the declared isolated test suites |
| `--integration` | Run all quick checks, enforce mandatory Win64 reconciliation for both targets, and check the batch's required SDK view reads in the Clang report |

For integration use the candidate's Release compilation database and the project's Clang extractor. Run in a VS x64 developer shell with CMake and Ninja on PATH. Set `$extractor` to the built `mts_clang_extractor.exe` and `$resourceDir` to the matching Clang resource directory containing `include`. Omit `--resource-dir` when the toolchain resolves it automatically. See the [CI setup](../../.github/workflows/ci.yml).

```powershell
Push-Location $candidate
try {
    cmake --preset windows-release
    if ($LASTEXITCODE -ne 0) { throw 'CMake configure failed' }
} finally {
    Pop-Location
}
py -3 -B mt/tools/verify_migration.py --batch phase3b --repo-root $candidate --integration `
  --compile-commands (Join-Path $candidate 'build/cmake/windows-release/compile_commands.json') `
  --clang-extractor $extractor --resource-dir $resourceDir
```

## Freeze the batch before delegation

Copy a sample manifest. Supply its name under `mt/tools/migration_batches/` or a JSON file path to `--batch`. Keep the reviewed file outside the candidate. If using a batch inside the candidate, place it under that directory and pass `--batch-sha256` with the digest recorded by the reviewer **before** delegation. Do not derive the trusted digest from an edited candidate. A batch cannot exempt changes to the verifier itself.

| Field | Meaning |
|---|---|
| `baseline` | Full Git object ID of an ancestor of the candidate HEAD. This repository uses SHA-256 |
| `target` | `win64_v462_9281` or `win64_v314_b9c5` |
| `modules` | Module stems. Each listed production `.cpp` must have a change relative to the baseline |
| `allowed_paths` | Exact repository-relative paths with forward slashes. No globs or commands. The integrated scope does not grant each worker ownership of every file |
| `tests` | Isolated suite stems including each module's assigned suite |
| `required_reads` | Each row names a module, function, layout C++ name without the `Layout` suffix and generated offset member. List each expected view read once. The ABI manifest remains authoritative for numeric offsets and field types |

The runner checks committed, staged, unstaged, and non-ignored untracked paths separately. It compares snapshots again after successful execution. Use a dedicated checkout with no unrelated changes or concurrent writers. Review the diff within allowed files separately, especially fixture expectations and ABI evidence.

## Read the result

The final line points to `result.json`. The default evidence directory is unique under the system temp directory. `--out-dir` accepts a new directory outside the candidate. Use `--timeout` for the limit in seconds per validation step (default 600). Save the directory with the candidate if the evidence must outlive the temp folder.

- Exit 0 means the selected **offline** checks passed. Quick mode omits Clang reconciliation and field coverage. Neither mode runs live gameplay, mutation tests, machine-code comparisons, or performance tests. Release approval still requires the [release gate](../../.github/Guidelines/PreRelease_Verification_Gate.md).
- A nonzero exit blocks the batch. Start with `failed_step`, `error`, and the failed step's log. Later steps may be `not_run`. Invalid CLI or output paths may fail before a report can be written.
- Use the concise console result first. Read the relevant log or `reconcile/reconciliation_diff.json` only when needed. Check `skipped` for optional local game-file tests. Presence in the AST alone does not prove access order, branch execution or runtime parity.

Run the runner's own regression suite with `py -3 -B mt/tools/test_verify_migration.py`.
