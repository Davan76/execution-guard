# execution-guard

Runs allow-listed local commands and records evidence. Tests and CI evidence (file hashes and test logs) are produced on every push.

## D3–D6 candidate

- Pass `evidence_key` as bytes, `credentials` as a principal-to-secret mapping, and `lead` as the lead principal when opening a Guard. Keep the same key when reopening the database. Historical evidence has no signature and cannot satisfy verification.
- `run`, `revoke`, `report_attempt`, and `transfer` require `principal` and `secret`. Only the lead can report attempts and only `user` can transfer a task. Three consecutive strikes for an agent and task assign ownership to the lead. An already credited evidence ID cannot reset the same agent's strikes again.
- The existing CLI still takes `--db` and `--config`. Supply `GUARD_EVIDENCE_KEY` as 32 bytes encoded in hex and `GUARD_USER_SECRET` as a nonempty secret through the process environment. The CLI runs as `user`. Its Guard credentials are excluded from the environment passed to commands.
- Evidence MACs authenticate recorded rows and artifact metadata. Protect the key and database access. A MAC does not detect database rollback or deletion, and SQLite task ownership is not an operating-system access control.

Run `python -m unittest discover -v` and `python -m unittest discover -s acceptance -v`. The acceptance contract remains in `acceptance/SPEC.md`.
