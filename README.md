# quietcheck

**Discipline: Sprint** (standard library only, well under 300 counted lines).

Before you publish a repository, a demo folder or a contest entry, one
question matters: did a secret, a phone number or a giant junk file slip
in? `quietcheck` answers it in one command, offline, with nothing to
install. It reports only the file, line and kind of each finding — the
suspected value itself is never printed, so the report is safe to paste
into an issue or a chat.

## Run it

```sh
python3 quietcheck.py .            # scan the current folder
python3 quietcheck.py path/to/repo --json
python3 quietcheck.py . --max-mb 2 # flag files over 2 MB
```

Exit codes: `0` clean, `1` findings, `2` bad path — so it drops straight
into a pre-push hook or CI step.

Try the bundled sample (it contains fake, obviously-labelled values):

```sh
python3 quietcheck.py examples
```

## What it catches

- Known credential shapes: AWS access keys, GitHub tokens, `sk-` style
  API keys, bearer tokens, private-key blocks, and assigned
  `api_key` / `secret` / `password` / `token` values.
- High-entropy strings (Shannon entropy plus character-class mix), the
  shape of a pasted key that matches no known prefix.
- Personal data people forget in demos: email addresses, Chinese mobile
  numbers, IPv4 addresses.
- Oversized files that bloat a fresh repository.

Placeholders (`example`, `your-…`, `changeme`, `localhost`, …) are
ignored, `.git` / `node_modules` / build folders are skipped, and
non-UTF-8 files never crash the scan.

## Tests

```sh
python3 -m unittest discover -s tests -v
```

Eight tests cover a clean tree, secret and private-key detection,
placeholder handling, skipped directories, hostile binary input,
high-entropy detection and the exit-code contract.

## Decisions

- One file, standard library only: the tool you run before publishing
  should not itself need a package install or a network call.
- Never print values: a scanner whose output leaks the secret into CI
  logs has made things worse, not better.
- Heuristics over perfection: findings are prompts to look, with the
  exact line named, not a guarantee of safety.

## AI tools

Built with AI assistance (Muse) during the Code Olympics Winter
Championship 2026 window: the idea, code, tests and this README were
drafted with the assistant and reviewed by the entrant, who can explain
every part. No third-party code or libraries are used.
