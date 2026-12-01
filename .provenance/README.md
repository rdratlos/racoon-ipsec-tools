# AI provenance (RFC 0005 "provpaws")

This directory records **which AI models produced output that entered the
repository**, in a tool-neutral format that lives with the code. The design
and its rationale are in `docs/rfcs/0005-provpaws-ai-provenance.md` (on
`main`). This file is the short version for contributors.

**Read [`PRINCIPLES.md`](PRINCIPLES.md) first.** It states why provenance
exists, what it must not become, and how agents and humans work with it.
Where this file and the principles disagree, the principles win. Raise the
conflict with the maintainer instead of resolving it yourself.

## The rule in one paragraph

Provenance is optional unless someone needs it (principle 2). This project
needs it, so the rules below apply to every commit on `develop`.

A human is always the author and the only one who signs off; the agent may
appear as **committer**. If AI output ends up in a commit, it carries three
trailers and a manifest (`tools/prov.py declare` writes both). Before merge,
the accountable human runs `tools/prov.py attest`, which adds their
Signed-off-by and writes a **signed approval commit** that binds the
approval to the reviewed diffs. CI (`develop-provenance.yml`) checks all of
it.

```
Assisted-by: <profile>@r<N> [analysis tools]
AI-Scope: code, tests
Provenance-Id: 20261012T081500Z-3f9a1c2e
Signed-off-by: Your Name <you@example.org>
```

Never put an AI in `Signed-off-by:` or `Co-Authored-By:`.

## Typical session

The agent (Claude Code, OpenCode, ...) commits with **you as author** and
itself as committer, and records the session with `--statement pending`:

Git identity for agent commits -- author = you, committer = the agent:

- **Committer** is the same for everyone and comes with the repository for
  Claude Code (`.claude/settings.json`, `env`). Other harnesses set
  `GIT_COMMITTER_NAME`/`GIT_COMMITTER_EMAIL` the same way. A harness with
  its own GitHub App commits as that app's bot, so the committer matches
  the identity that pushes and comments; OpenCode uses `racoon-opencode`
  (`doc/dev/agent-identity.md`).
- **Author** is yours and never in the repository: set
  `GIT_AUTHOR_NAME`/`GIT_AUTHOR_EMAIL` in your own configuration -- the
  environment variables of your Claude Code cloud environment, or `env` in
  `~/.claude/settings.json` for local sessions. If you forget, git uses
  `user.name`/`user.email`; in a cloud session that is the agent's own
  identity, and `verify` fails the commit for an AI author.

```sh
# what an agent session looks like (Claude Code sets these for you)
export GIT_AUTHOR_NAME="Your Name" GIT_AUTHOR_EMAIL="you@example.org"
export GIT_COMMITTER_NAME="Claude Code" GIT_COMMITTER_EMAIL="agent@agents.invalid"

python3 tools/prov.py declare --statement pending --reported-by manual \
    --contrib <profile>@r<N>:implementer=src/racoon/isakmp.c,test/test_isakmp.c \
    --scope code,tests  > /tmp/trailers
git commit -t /tmp/trailers        # no Signed-off-by: that is yours to add
```

You name the profile and role for the session; the agent does not pick
them from what it believes its own model is (principle 11).
`--reported-by manual` is the default, and stays right until a tool reads
the model:
- `config` only when a tool read the model from the harness configuration;
- `api` (set by `--model ROLE=ID`) only when a tool read that id from
  the provider's response, never from what the agent says about itself
  (principle 12).

List a reviewer role only for a model that actually ran in the session.

The agent pushes its own branch and opens a pull request; it never
pushes to `develop` or `main`. Then you review the branch and approve
it, in your own terminal, **before the merge**. `attest` adds your
`Signed-off-by:` by rewriting commit messages. On a branch that is
normal; on `develop` or `main` it would need a force-push. So `attest`
refuses a range with a commit that is already on a remote `develop` or
`main`.

Your attestation is the approval: the repository requires no GitHub
review from a second account. You merge after attesting; the agent never
merges or approves. A commit that changes files and whose committer is
an agent identity must carry the trailers. `verify` fails it otherwise,
so an undeclared agent commit cannot pass as human work.

```sh
BASE=$(git merge-base origin/develop HEAD)     # as CI does; see below
python3 tools/prov.py attest --range "$BASE..HEAD" --test "make check"
python3 tools/prov.py verify --range "$BASE..HEAD"    # what CI runs
```

Use the merge base, not `origin/develop` itself. Once `develop` has moved
on, `origin/develop..HEAD` reports the records merged there in the meantime
as "deleted" (#168).

**Keep the approval key out of the agent's reach** (principle 14). `attest`
refuses to run when one of the agent markers in `policy.toml` is set
(`CLAUDECODE`, `AI_AGENT`, `OPENCODE`), so it is blocked in Claude Code
and OpenCode sessions. That check is only a speed bump; the control is
the key. An agent that runs under your account
(OpenCode, a local CLI) can use a signing key that a gpg-agent or ssh-agent
holds in its cache. So:
- use a separate approval key, and list only that key in `allowed_signers`;
- require touch for every signature (a FIDO2 `ed25519-sk` key with
  `verify-required`, or an OpenPGP card with a signature touch policy);
- do not let the agent cache it.

`attest` runs the tests (exit 0 required for `reviewed-and-tested`), shows
what you approve, adds your Signed-off-by to every commit in the range
(message-only rewrite; trees, author and committer unchanged), and commits
`.provenance/attestations/<YYYY>/<id>/<time>.json` **signed with your SSH
key**. The attestation lists each commit by `git patch-id --stable`:

- a later rebase keeps the approval valid, if you re-sign while rebasing
  (`git rebase --gpg-sign`, or `commit.gpgsign = true`), unless the new base
  changed a reviewed hunk or its context lines. That changes the patch-id
  even without a conflict; `verify` then reports "diff changed after
  approval": attest again (#168);
- any change to a reviewed diff invalidates it: attest again;
- further commits of the same session need a further `attest`.

One-time setup: an SSH signing key (preferably on a hardware token) and its
public key in `.provenance/allowed_signers` -- see "Maintainer workstation"
below, including how to use an existing OpenPGP key.

CI reads the rules -- `policy.toml`, the schemas in `schema/` and
`allowed_signers` -- from the **base** of a change, so a pull request
cannot loosen its own rules or admit its own key; a base without them
fails (principle 15). A rule change therefore takes effect once it is
merged: put it in a pull request of its own, ahead of the one that relies
on it (for example a new schema version, then the first manifest that
uses it). `verify` warns when a range changes the rules, so the change is
not missed when you review before attesting. Merge into
`develop` with merge commits: GitHub's rebase- and squash-merge recreate
commits without your signature.

## Retyped is still assisted

**Provenance follows the text, not the keyboard.** Whether the agent
committed its output, or you copied, retyped, pasted or edited it yourself,
makes no difference: if the agent's output is in the lines you commit, the
commit is assisted and carries the trailers. Your name as author and your
`Signed-off-by:` stay exactly where they are -- you are still the
accountable author; the trailers only say where the text came from.

The one-question test, before every commit:

> **Would these lines look like this if the agent had never answered?**
> No → declare it.

| Situation | Assisted? |
| --- | --- |
| The agent commits its own output | yes -- the agent declares it |
| You apply a file, snippet or patch the agent proposed, by hand | **yes** -- same `Provenance-Id` as the session, or `declare --reported-by manual` |
| You take the agent's draft and rework it | **yes**, as long as any of its output survives in the file |
| You start from the agent's draft and end up rewriting every line | no -- the final text is yours |
| The agent only searched, explained or reviewed; you wrote the lines | no -- need not be declared |
| A colleague's suggestion, a Stack Overflow snippet | not RFC 0005 -- license and attribution rules apply as before |

Why AI output is treated differently from a colleague or Stack Overflow:
a model repeats its mistakes. When one model is found to have a systematic
bug pattern, the recall drill (`prov query`) has to find **every** place its
output landed, across all contributors -- and an undeclared line is exactly
the line it cannot find.

Declaring is not a confession. There is no quota and no penalty for a high
AI share; the only commit that harms the project is the one that hides its
origin. List in the manifest only files whose committed content still
contains AI output.

## Guest contributions (pull requests from a fork)

**Strict where the maintainer works, light where guests work** (RFC 0005
§11). A guest whose pull request contains AI output writes one sentence in
the pull request, or as a trailer, naming tools, models and what they did --
for example `Assisted-by: Claude Code (Opus), review by GPT-5` -- and signs
off their own commits. Nothing else: no profile, manifest, `declare` or
`attest`. On fork pull requests `verify` is advisory: it stays green and
lists in the job summary what the maintainer will complete. Human-only
guest pull requests need nothing and may be merged directly.

### Intake (maintainer)

An AI-assisted guest pull request is never merged with the merge button.
Take it in through a branch in this repository instead:

```sh
python3 tools/prov.py intake --pr 151 \
    --guest-statement "Claude Code (Opus) wrote the fix, review by GPT-5" \
    --scope code,tests \
    --new-profile guest-jdoe --owner rdratlos \
    --role implementer=anthropic-claude:claude-opus-5-5 \
    --author "J. Doe <jdoe@example.org>"        # only if an agent was author
```

`intake` fetches the pull request into `intake/pr-<N>`, then

1. writes an **intake commit** on the base: a maintainer-owned profile
   mirroring the statement (`--new-profile`; or reuse one with
   `--profile ID@rN`, e.g. a contributor-kit profile) and a manifest with
   `model_reported_by = "manual"` listing every file the guest changed (an
   upper bound, stated as such);
2. rebuilds the guest's commits on it: original trees plus those files, so
   every diff and patch-id is unchanged; free-text `Assisted-by:`,
   `AI-Scope:`, `Provenance-Id:` and AI `Co-Authored-By:`/`Signed-off-by:`
   lines are replaced by canonical trailers; the guest's own
   `Signed-off-by:` stays; a commit whose author is an AI gets the guest
   (`--author`) as author of record.

For guest `code` in a critical path, run a review with a model from another
family yourself and add it with `--reviewed-by <profile>@rN` (the commits
then carry one `Assisted-by:` per profile). Then review, `prov attest`, push
the branch, open a pull request that says "supersedes #N", and merge it with
a merge commit. `intake` refuses guest commits that change `.provenance/`.

## Maintainer workstation

Attesting needs Git >= 2.34, OpenSSH >= 8.2, Python >= 3.11 (and GnuPG >= 2.2
for an OpenPGP key). That is the workstation that signs approvals, not a
platform racoon supports: racoon still builds and runs down to Ubuntu Bionic,
which cannot attest.

### SSH signing with an existing OpenPGP key (gpg-agent)

gpg-agent can serve your OpenPGP signing (sub)key as an SSH key, so you keep
one key. Tested with Git 2.34 and later.

```sh
# 1. signing (sub)key [S]: fingerprint and keygrip
gpg -K --with-subkey-fingerprint --with-keygrip <you@example.org>
FPR=<fingerprint of the [S] key>; KEYGRIP=<its keygrip>

# 2. public key as an SSH file ("!" = exactly this subkey, even without [A])
mkdir -p ~/.ssh && chmod 700 ~/.ssh
gpg --export-ssh-key "${FPR}"'!' > ~/.ssh/git-signing.pub

# 3. gpg-agent as ssh-agent for this key
echo enable-ssh-support >> ~/.gnupg/gpg-agent.conf
echo "$KEYGRIP" >> ~/.gnupg/sshcontrol
gpgconf --kill gpg-agent
cat >> ~/.bashrc <<'EOF'
export GPG_TTY=$(tty)
export SSH_AUTH_SOCK="$(gpgconf --list-dirs agent-ssh-socket)"
gpg-connect-agent updatestartuptty /bye >/dev/null
EOF
. ~/.bashrc; ssh-add -L          # must show the key from step 2

# 4. git, in this repository only (OpenPGP signing elsewhere is unaffected)
git config gpg.format ssh
git config user.signingkey ~/.ssh/git-signing.pub   # a path: works from Git 2.34
git config gpg.ssh.allowedSignersFile "$(git rev-parse --show-toplevel)/.provenance/allowed_signers"

# 5. the allowed_signers line, added by a reviewed commit on develop
printf '%s %s %s\n' <you@example.org> "$(cut -d' ' -f1,2 ~/.ssh/git-signing.pub)" \
    "openpgp:0x${FPR: -16}"

# 6. test
git commit --allow-empty -S -m "signing test" && git log -1 --format='%G? %GS'
git reset --hard HEAD~1          # expected above: "G <you@example.org>"
```

Use a path for `user.signingkey`: the inline `key::ssh-ed25519 ...` form
needs Git >= 2.35, and Git 2.34 reads it as a file name.

| Message | Cause |
| --- | --- |
| `Couldn't get agent socket?` | `SSH_AUTH_SOCK` not set in this shell (step 3) |
| `Couldn't find key in agent?` | keygrip missing from `sshcontrol`, or another subkey's |
| `agent refused operation?` | gpg-agent cannot show pinentry here: `gpg-connect-agent updatestartuptty /bye`; on a headless machine install `pinentry-curses` |
| `Couldn't load public key ...` followed by the key text | `user.signingkey` is not read as a key: quotes in the stored value, or `key::` on Git 2.34 -- use the path form |
| `%G?` is `U` | e-mail in `allowed_signers` does not match the key |
| `%G?` is `N`, or an `allowedSignersFile` error | the path from step 4 is wrong, or the file has no line for the key yet |

`prov verify` always checks signatures with plain `ssh-keygen`, whatever
`gpg.ssh.program` you configured for signing.

## Layout

| Path | What | Mutability |
| --- | --- | --- |
| `PRINCIPLES.md` | guiding principles for humans and agents; identical on `main` and `develop` | approved; changed only by the maintainer's decision |
| `policy.toml` | baseline, allowed scopes, critical paths, rules | reviewed like code |
| `schema/*.schema.json` | manifest, profile and attestation schemas | **immutable** once merged; a change = new version file |
| `profiles/<id>/r<N>.toml` | which model per role in a setup | **immutable**; change = `r<N+1>` |
| `manifests/<YYYY>/<id>.json` | one per AI-assisted session | **immutable** |
| `attestations/<YYYY>/<id>/<time>.json` | human approval, in a signed commit | **immutable** |
| `allowed_signers` | SSH keys allowed to sign approvals | reviewed like code |
| `legacy-map.toml` | maps pre-policy free-text trailers for `query` | editable |

## Profiles and confidential models

A profile names a setup, not a vendor in your commit message. If your
organisation does not disclose a model, use `disclosure = "withheld"` with a
neutral `model_id` that your organisation resolves internally. Withheld
models may not write files under the critical paths in `policy.toml`,
because nobody outside your organisation could act on a recall.

## Evidence handling for gateway and router sessions

For a session whose harness reaches the model through a gateway or router
(KITCH), or wherever you want `router` or `api` evidence instead of a
declaration, run the harness through the capture proxy. The log is the
evidence; the manifest holds only its digest, its time window, the request
count and the deployments seen. Nothing in this section is needed for a
`manual` declaration.

### Procedure

1. **One log per authoring act.** An authoring act is one session of one
   model that wrote the files you declare. A second model editing the same
   file is a second act: its own log, its own commit, its own manifest.
   Correct a file by a new commit, not by rewriting the first.
2. **Start the proxy; keep the log outside the repository.**
   `python3 tools/provcap-proxy.py --listen localhost:8787 --upstream <provider base URL> --log <file outside the repository>`.
   Point the harness at `localhost`, not `127.0.0.1`. The proxy appends the
   request path to the upstream URL as it is.
3. **Check the hop with the first prompt.** The log must gain a line. Every
   request that reaches the proxy is logged, errors included, so an empty
   log means the traffic bypassed it (typically an environment proxy that
   does not exempt `localhost`). Stop and fix this before you work.
4. **Scope and sanitize before you declare.** Keep the raw log as it is.
   Make a copy limited to the requests of this act (route group and time
   window), without the `endpoint` field of each entry (declare would
   publish it) and without other host or API-base values you do not want
   in a file someone else may be asked to review. Write a one-line scoping
   note: the filter, the digest of the raw log and of the copy, who made it
   and when. Today this is manual; an agent that does it says so in the PR.
5. **Declare from the sanitized copy.**
   `python3 tools/prov.py declare --statement pending --contrib <profile>@r<N>:<role>=<files> --scope <scopes> --evidence capture-log:<sanitized copy>`.
   A gateway signal in the log makes declare record `router` itself. Do not
   pass `--model`. The manifest window is the first and last entry of the
   file you pass, so scope it to the act, not to a day of route traffic.
6. **Say it in the pull request.** One table: manifest, profile, what it
   covers, deployment, requests, window. Deployment traffic that is only
   corroboration (earlier requests on the same route) goes beside the
   table, not into a manifest that claims authorship. A manifest declared
   after the fact says so, because its Provenance-Id time is the
   declaration time, not the session time.
7. **Keep the evidence, never commit it.** Retention is below. Logs and
   transcripts contain internal host names or prompts, so they never
   enter the repository. `.gitignore` covers `.provpaws/` and `*.jsonl` as
   a safety net, but a renamed or copied file escapes a pattern: keep them
   outside the repository.

A withheld profile (see above) must not use `--evidence` today: the
manifest would publish the observed deployment names and the endpoints.

### Retention

The maintainer owns this commitment. It applies to the maintainer's own
sessions; a guest pull request owes no log (see "Guest contributions").

| What | Kept | For how long | Where |
| --- | --- | --- | --- |
| Raw capture log | as captured | one year from capture | private storage of the maintainer, never committed |
| Sanitized copy (the digest source of a manifest) | as declared from | one year from capture | same place, together with the raw log |
| Scoping note (filter, digests, who, when) | one line per copy | as long as its copy | same place, next to the copy |
| Transcript of a CLI or container session | copied out before the container goes | one year from the session | same place; its `sha256` is in the pull request |

A manifest's `log_digest` can be re-checked only while the sanitized copy
exists. After the period the digest stays in the record as a statement that
a log existed, nothing more. If a log is lost earlier, say so in the pull
request that relies on it; do not reconstruct one.

Anyone who needs a log for a recall or an audit asks the maintainer. The
logs are not shared by default because they hold internal host names or
prompts.

### What each harness gives you

| Setup | Evidence | Limits |
| --- | --- | --- |
| Claude Code on the web | the `Claude-Session:` URL (`--session-ref` records it) and the platform's session record, which shows the configured and the served model | held outside your container; retention and access for others are not yours to promise. Compare configured and served model before you attest |
| Claude Code in a CLI or container | the local transcript (`~/.claude/projects/<cwd>/<session>.jsonl`): returned and requested model per message, file paths of edits | written by the harness, but writable by the agent's user, lost with the container, kept 30 days by default. Copy it out, record its `sha256` in the pull request, never commit it. Count `assistant` records only: tool calls are stored twice |
| OpenCode through the proxy | the capture log | as above |
| OpenCode without the proxy, browser chat, copy and paste | the configured model at best | declare `manual` |

`declare` has no option for a transcript digest yet; put it in the pull
request text. The evidence says what a gateway, a provider or the harness
recorded. It does not prove which model produced the lines (principle 8).

## Recall drill

```sh
python3 tools/prov.py query --model 'qwen3-coder' --blame --include-legacy
```

lists every commit and file a model contributed to and how many of its lines
survive at `HEAD`.
