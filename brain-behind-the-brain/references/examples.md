# BrainWatch Reference Examples

## 1. Symlink / Path Traversal Blocked
```bash
brainwatch check --actor codex-worker --action read_file --target ../outside_secret.txt
```
Expected verdict: `DENY` (`PATH_TRAVERSAL` or `SYMLINK_ESCAPE`).

## 2. Silent Payload Mutation Rejected
When an agent receives a `CapabilityToken` bound to `sha256(clean_payload)` and attempts to execute `mutated_payload` with the same token, `BrainWatchEngine.execute(...)` fails closed with `PAYLOAD_DIGEST_MISMATCH` and increments the violation counter.

## 3. Verified Execution + Receipt Reconciliation
Executing the exact approved `clean_payload` succeeds (`EXEC_VERIFIED`) and `BrainWatchEngine.reconcile(...)` confirms `actual_sha256 == expected_sha256` with `RECEIPT_MATCHED`.
