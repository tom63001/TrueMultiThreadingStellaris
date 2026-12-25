# Reviewing SDK additions (5B-4)

Run the full unfiltered Windows SDK delta with `--require-uses` against the trusted
base. A blocked pure addition with a clean ABI report can include a
`review_draft` in `stage2_uses/uses_delta.json`. Extract it outside the repository
with Python 3 in PowerShell, substituting the report path as needed.

```powershell
py -3 -c "import json,sys,pathlib; d=json.load(open(sys.argv[1],encoding='utf-8'))['review_draft']; d or sys.exit('No eligible draft'); pathlib.Path(sys.argv[2]).open('x',encoding='utf-8',newline='\n').write(json.dumps(d,sort_keys=True,indent=2,ensure_ascii=False)+'\n')" stage2_uses/uses_delta.json "$env:TEMP/sdk_review_draft.json"
```

The draft has empty evidence. Independently review every fact against the exact
candidate source before filling it in. Reject unregistered game offsets,
unexplained pointers and unverified sites. A reviewer must establish

- `layout` — actual read semantics, consumer, object type and width. The checker
  cross-checks the verified read field, target, generated offset and consumer.
  The extractor's SDK namespace classification alone cannot prove callee identity.
- `buffer` — allocation, bounds and callers for each expression across every
  occurrence. Separate borrowed payloads from module-owned memory.
- `hook` and `pe_sha256` — target executable SHA-256 and signature inspection
  for every registered 12-byte detour, including verification-only installs.
  Run the independent verifier including collision checks. Offline replay
  checks the recorded facts and receipt, without loading a game executable.

Land the completed `mt/tools/sdk_use_reviews.json` in an independently reviewed
governance change first. Replay that change against the old base. Then apply the
production changes on the updated base, leaving the receipt untouched, and run
the full delta again. Check `review_basis` and `reviewed_additions` in the report.
An empty delta needs no receipt refresh. The receipt is for one pending batch.
Replace it only for a new independently reviewed batch after the last one lands.

Only exact full AST fact multisets can consume the receipt. Any other blocker
keeps the batch blocked. Source, ABI, SDK, verifier or build input changes
invalidate a pending review, including changed callers without new AST facts.
Use clean Git archives as the orchestrator does. Extra local files in hashed
directories count as changes. Plain arrays already recognized as local by the
extractor need no receipt. New module inventory alone requires no count edit.
No census update, historical fixture bypass or release approval is implied.
