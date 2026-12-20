# Rules for agents

This repository is public. `docs/design.md` is the specification. Read it before you change behavior.

## Safety

- Never run `grants` or `go run` against the real home folder. It reads and can change real agent settings. Use the tests. For a manual run, use a temporary `HOME`. Leave `CLAUDE_CONFIG_DIR` and `CODEX_HOME` unset, or point them into it. Set `GRANTS_STATE_DIR` to a folder inside it.
- Never write private, employer or machine-specific text in a file, a commit or a pull request. This includes home paths.
- Build test strings that look like credentials from parts, for example `"ghp_" + strings.Repeat("a1B2", 9)`. A whole literal is flagged by secret scanners.
- Public commits use a GitHub noreply email address.

## Checks

- Run `scripts/check.sh` before you push. It is the same command as CI.
- Do not copy rules that a check already holds. Run the check.

## Changes

- A change in behavior updates `docs/design.md`, `README.md` and the help text in the same commit.
- A new kind of grant goes to the roadmap in `docs/design.md` first.
- Write docs and help text in short, plain sentences.

## Pull requests and merges

- Make one pull request for each fix.
- Every pull request needs the owner's OK. The owner merges it, or says OK in the session. A list of fixes that the owner approves in the session counts for a pull request that does exactly one item on it. An approving review on GitHub does not count, because agents use the owner's account.
- The session that wrote a pull request never merges it.
- Only the owner changes these rules.

## Releases and branches

- Only the owner creates `v*` tags and releases. Never push a tag. Never run `scripts/release.sh`, `goreleaser` or `gh release`.
- Only the owner pushes a branch that is not for a pull request.
