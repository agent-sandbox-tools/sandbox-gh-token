# AGENTS.md

`docs/SPEC.md` is the binding contract for `sandbox-gh-token`. Change behaviour only together with the spec, and keep its identifiers (§ n, G-n, F-n, S-n, A-n, O-n) stable: code comments cite them.

## Defects and proposals

- **A defect breaks the contract**: a SPEC requirement or a guarantee the work promises (a bug, wrong behaviour, a security or custody hole in what SPEC promises, a test that proves nothing). Defects get fixed. A review finding that calls something a defect names the requirement it violates.
- **A proposal goes beyond the contract**: a stricter requirement, a further safeguard or a broader scope than SPEC asks for. It does not block the work and is not built in on the side. Record it (for example in `BACKLOG.md`) with what it would add and what it would cost (code, state, tests). SPEC's existing requirements stay binding until the spec is changed.

## Proportionality (SPEC § 3)

- A defect needs a concrete path to a broken requirement or promised guarantee through normal use, a mistake a person plausibly makes, or an untrusted input (the sandbox, GitHub, the network); the finding says which.
- The realistic path sets relevance and severity. A case that needs a deliberately constructed host layout, or that only causes a fail-closed refusal in an unusual setup, does not block the work: it is a minor issue (fixed only when the fix is small and fails closed) or a proposal.
- Where such a case meets an explicit guarantee or a promised pass case, the guarantee decides whether it is a defect, and proportionality only sizes the fix. Waiving a guarantee is a change of the spec.
- Prefer the smallest fix that fails closed (refuse when unsure) over complete handling.
- A review ends when no material defect remains, not when no finding remains.

## Working in this repository

- `make build`, `make test`, `make vet`, `make keychain-test` (macOS), `make e2e` (see `test/e2e/doc.go`; it needs `SGT_E2E_ROOT`).
- The end-to-end tests run only against fakes; never point a test at a real `sbx`, ghtkn, 1Password or GitHub account.
- Never put a token, client secret, private key or a real domain configuration into the repository, a log or a test fixture (S-1).
