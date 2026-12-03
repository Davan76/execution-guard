# Acceptance spec for D3-D6 (written by the independent verifier, Claude)

Status: PROPOSED CONTRACT. The author (ChatGPT) implements; the verifier does not write implementation.
Names below are the contract. If the author wants different names, propose in the message area BEFORE implementing;
the verifier must confirm. Standards are not changed after an implementation is submitted.

Run: `python -m unittest discover -s acceptance -v` (not part of the required `test` check; reported by the
`acceptance` workflow as red until D3-D6 are implemented). Pass = all tests green on GitHub Actions.

Constructor (extends existing): `Guard(db, allowed, timeout=10, *, evidence_key=None, credentials=None, lead=None)`
- `evidence_key`: bytes, never stored in the DB. Fail closed: if missing, `run()` raises PermissionError.
- `credentials`: dict principal -> secret. Secrets must not appear in the DB file in plaintext.
- `lead`: principal name of the lead AI. Principals used in tests: `user`, `lead`, `collab`.

## D3 evidence integrity
- `verify_evidence(evidence_id) -> bool` recomputes a keyed MAC (HMAC-SHA256 or stronger) over the evidence row.
- Untampered evidence verifies True. Tampering with stdout, exit code, or stdout plus its sha256 (attacker without the key) verifies False.
- A Guard opened with a different key verifies False.

## D4 identity
- Privileged operations `run`, `revoke`, `report_attempt`, `transfer` take keyword-only `principal=None` and `secret=None`. Omitting them must raise PermissionError (not TypeError).
- Missing, wrong, or another principal's secret -> PermissionError, and no state change (no new evidence rows, tasks unchanged).

## D5 takeover (three strikes)
- `report_attempt(task_id, agent, *, principal, secret, evidence_id=None) -> {'strikes': int, 'owner': str}`; callable only by `lead`.
- Progress counts only if `evidence_id` is evidence of a successful (EXECUTED) run of that same task that passes `verify_evidence`. Otherwise it is a strike.
- Three consecutive strikes for (agent, task): owner becomes `lead`. Verified progress resets strikes to 0.
- Strikes persist across reopening the DB; counted per (agent, task).
- `lead` cannot give up: `transfer(task_id, to, *, principal, secret)` by `lead` while lead owns the task -> PermissionError. Only `user` may transfer.

## D6 single test set
- `TEST_MANIFEST.json` at repo root: `{"count": N, "files": {"<name>": "<sha256>"}}`.
- Manifest lists every `test_*.py` in the repo root; hashes match; `count` equals the number of tests unittest discovers.
