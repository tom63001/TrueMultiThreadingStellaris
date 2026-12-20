# Reviewing target-specific SDK interfaces

Each reviewed domain has one C++ header in `mt/sdk/include/mts_sdk/<target>/<domain>.h`, an independent evidence note here, and a JSON receipt. Plugin modules own their state and call sites. Phase 3 layout generation is unchanged.

The note identifies the exact binary and the observations supporting the declaration. Review callers, return use, receiver identity and thread ownership as applicable. A source test alone cannot establish the game's ABI. The receipt records the reviewed target manifest, note, header and Clang facts by SHA-256. It does not certify the reviewer or assert live coverage.

## Run the Windows checks

From a Windows Release checkout with the production compilation database, set `$extractor` to the project's built Clang extractor. No game files are needed for this check.

```powershell
$reports = Join-Path $env:TEMP ("sdk_review_" + [guid]::NewGuid().ToString("N"))
python mt/tools/verify_sdk_interfaces.py --clang-extractor $extractor --compile-commands build/cmake/windows-release/compile_commands.json --out-dir $reports
if ($LASTEXITCODE) { throw 'Inspect changed observations before proceeding' }
python mt/tools/test_sdk_interface_evidence.py --out-dir $reports
```

The project CI also exercises both source readers, Clang fixtures and isolated AI thread-state tests. The legacy site verifier remains active.

## Review a change

1. Keep one domain per header and use the target's fully qualified namespace. Include the header directly in the consuming module. The first version supports a single production translation unit per reviewed domain. Extend the tool and its tests before adding a second consumer.
2. Obtain independent target evidence. Record limitations and the binary digest in the note. For a new domain, register its name in `REQUIRED` and check the translation unit selected by `source()`. The required set guards against removing the header and receipt together.
3. Inspect the fresh JSON facts under the report directory. The extractor accepts `--sdk-interface <domain>`, `--target-filter <target>` and `--source <file>` with its normal compile database, repository and output arguments. Compare declarations, call sites, argument positions and occurrences with the previous reviewed build. The source and consumer positions are part of the review, so moving lines can invalidate it.
4. After review, use `snapshot(root, target, module, report)` in [verify_sdk_interfaces.py](../../tools/verify_sdk_interfaces.py) to compute the new receipt from a parsed extractor report and repository root Path. Review the diff and rerun the checks. Never refresh receipts as an automatic response to CI failure. Header and note digests normalize line endings. Source facts are sorted as a multiset, preserving duplicates and argument order.
5. Verify the actual binary and run the relevant isolated and live tests separately. An approved declaration does not authorize a different game build. Roll back the consumer, header and receipt together if the evidence no longer applies.
