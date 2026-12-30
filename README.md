# publish-gates

Gates between a private working tree and anything public: a pre-commit code
scanner, a git hook that refuses commit messages GitHub would turn into
cross-references, a pre-push hook that stops a push to a public remote
unless the owner approved it, a scan of a directory for addresses, names and
credential shapes before it goes anywhere public, and a check of whether a
GitHub repo is public, and a check that photos and video carry no
location or device metadata. Each gate is one file, shell except the media
gate, which is Python. They were written
for a machine where an AI coding agent commits and pushes on its own, and
they catch mistakes, not a hostile contributor: every one of them can be
bypassed by someone who means to.

| gate | runs | what it stops |
|---|---|---|
| `scan.sh` | by hand, or from `git-hooks/pre-commit` on `git commit` | syntax errors and undefined names (ruff), insecure Python patterns (bandit), shell mistakes (shellcheck) and secret shapes (gitleaks) in the files being committed; `--secrets` runs gitleaks alone |
| `git-hooks/pre-commit` | on `git commit`, in repos that opt in with `gates.scan true`, `gates.pathCommit true` or both | a commit that `scan.sh --staged` finds something in; and, with `gates.pathCommit`, a commit in the main checkout that names no paths, which would take whatever is staged, including what someone else staged in a checkout several people or agents share |
| `git-hooks/commit-msg` | on `git commit` in a private repo | a message holding `owner/repo#N`, `owner/repo@sha`, `user@sha`, `user#N`, `GH-N` or a github.com issue, pull, commit or discussions URL (the full list is in the section below): GitHub posts the commit's title on that public item's timeline, which leaks a private repo's history one line at a time |
| `git-hooks/pre-push` | on every `git push` to github.com | the same cross-references in any commit being pushed, unless the target repo is known public (the gate behind `commit-msg`, which git skips for `-n`, cherry-pick, rebase and `am`); and any push to a GitHub repo that is not known private, unless `GATES_PUBLIC_PUSH_OK=yes` is on the command |
| `public-scan.sh DIR` | by hand, before a directory goes public | IPv4, IPv6 and MAC addresses, Tailscale names, email addresses, phone numbers, token and key shapes of a dozen vendors, private key blocks, passwords in assignments and URLs, and your own list of private terms |
| `check-media-metadata.py PATH...` | by hand, before photos or video go public | location and device metadata: every image and video is read by its bytes against a per-format allow-list of segments, chunks, boxes and tags, and what is not on the list is refused, the tag named and never its value |
| `check-csp-hashes.py DIR` | by hand, before a static site is deployed | an inline script the site's own Content-Security-Policy would block: every inline `<script>` in `DIR/*.html` must have its hash in the directive that governs it (`script-src-elem`, else `script-src`, else `default-src`) in each policy `DIR/_headers` gives the page; also an `on*=` attribute or a `javascript:` URL, which a hash-only policy blocks |
| `check-visibility.sh OWNER REPO` | from `pre-push`, or by hand | prints `public`, `private` or `ask`; an answer it cannot settle is `ask`, not `private` (a 404, which is also what a misspelt name gets, is `private`: see below) |

No gate scans the file content of past commits. `public-scan.sh` reads the
files in the working tree, and `pre-push` reads the messages of the commits
being pushed, not their files. git does not run `pre-commit` for a merge,
cherry-pick, revert or rebase that completes on its own, or for `git am`, so
content that arrives that way is not scanned when it is committed. A secret
removed in a later commit, or deleted in the working tree but not yet
committed, still goes out with the push. Before a private repository's
history goes public, scan the history itself, for example with `gitleaks
git`, using a config without the global path allowlist (see `scan.sh`
below) so vendored and lock files are read too.

## Setup

Clone the repo anywhere and keep the layout: the tools find each other by
relative path. The scanner's tools below go beside `scan.sh`, inside the
clone; add `.venv-scan/` and `gitleaks/` to the clone's `.git/info/exclude`
so they stay out of `git status` (the repo ships no `.gitignore`, so that
your own copy decides).

**Requirements:** bash 4.4 or later (`scan.sh` and `public-scan.sh` use
associative arrays and `mapfile -d`; macOS ships 3.2, and `public-scan.sh`
exits 2 naming the version), Python 3.7 or later for `check-media-metadata.py`, Python 3 for `check-csp-hashes.py` (tested on 3.12), GNU grep with PCRE (`grep -P`; `public-scan.sh` checks at start
and exits 2 without it), git 2.31 or later (`rev-parse --path-format`),
coreutils `timeout` for `scan.sh --deps` and to bound `pre-push`'s network calls, curl for `check-visibility.sh`
(and, optionally, the GitHub CLI `gh`, logged in, plus `timeout`, for its second opinion),
ffprobe (ffmpeg) for `check-media-metadata.py` when a video is present
(and ffmpeg with libx264, libwebp and libvpx-vp9 for its test),
perl for `public-scan.sh`'s allow list, and gitleaks 8.30.1 or later
(`scan.sh` uses its `dir` subcommand and `--gitleaks-ignore-path`,
verified on 8.30.1 only).

**Scanner tools** for `scan.sh` (the hooks `commit-msg` and `pre-push`,
`public-scan.sh` and `check-visibility.sh` need none of these):

    python3 -m venv .venv-scan && .venv-scan/bin/pip install -r scan-requirements.txt
    # ruff, bandit and pip-audit, pinned

- gitleaks, a release binary at `gitleaks/gitleaks` beside `scan.sh`. The
  config it runs with is `gitleaks-config.toml`, shipped beside `scan.sh`:
  the 8.30.1 default config with rules added and one allowlist tightened
  (see `scan.sh`, "The gitleaks config"). Without that file `scan.sh` falls
  back to the release's own `config/gitleaks.toml`, placed beside the binary
  as `gitleaks/gitleaks.toml`. The config is always passed explicitly: a
  `.gitleaks.toml` in a scanned tree must not be able to switch rules off.
- shellcheck on `PATH` (apt, brew or a release binary).

Other locations: `GATES_SCAN_VENV`, `GATES_GITLEAKS`, `GATES_GITLEAKS_CONFIG`
and `GATES_PIP_AUDIT` override the defaults, which are resolved beside the
script. From a git worktree the defaults resolve to the main checkout's
copies, so one install serves every worktree.

**Hooks.** Point git at the `git-hooks/` directory, for one repo or for every
repo on the machine:

    git config core.hooksPath /path/to/publish-gates/git-hooks            # this repo
    git config --global core.hooksPath /path/to/publish-gates/git-hooks   # every repo

**What is on from that moment:** `pre-push`'s visibility gate runs on every
push to github.com, so a push to your own public repo is refused until you
put `GATES_PUBLIC_PUSH_OK=yes` on the command; its cross-reference scan runs
on every push to a repo not known public; `commit-msg` runs in repos with no
origin. Everything else is opt-in by git config:

    git config --global --add gates.privateRepo OWNER/REPO    # once per private repo
    git config gates.scan true                                # in each repo to scan
    git config gates.scanOnly secrets                         # optional: gitleaks alone
    git config gates.pathCommit true                          # in each shared checkout

`gates.privateRepo` is read with `git config --get-all`, so a local entry
counts as well as a global one; names compare case-insensitively, as
GitHub's do. It is what `commit-msg` goes by (it has no network to ask);
`pre-push` scans by the repo's actual visibility, listed or not. Check the
list with `git config --get-all gates.privateRepo`: a second `git config
--global gates.privateRepo` without `--add` replaces the first entry.
`gates.scan` is read from the repo being committed in; a worktree shares
its main checkout's local config. A value that is not a boolean refuses the
commit rather than passing it. `gates.pathCommit` is read the same way and
is independent of `gates.scan`. `gates.scanOnly secrets` makes the hook run
`scan.sh --staged --secrets`, for a repo with old linter findings in files
you touch; any other value refuses the commit, and it does nothing unless
`gates.scan` is true.

## scan.sh

    scan.sh [--staged]            default: what the pre-commit hook runs
    scan.sh --all [-v|--verbose]  every tracked file; -v also prints known findings
    scan.sh [--staged|--all] --secrets
                                  gitleaks alone: no ruff, bandit or shellcheck,
                                  and no scanner venv needed
    scan.sh --deps [VENV_DIR...]  pip-audit the venvs (needs network)

Exit 0 clean, 1 findings, 2 usage or setup error (a tool or config missing,
under `--deps` any venv skipped) or a scan that did not complete: a scanner
that started and recorded no exit status, gitleaks did not read a file,
bandit reporting an error for a file or not analysing one it was given, or a
selected path whose name holds a newline or carriage return.

`--staged` and `--all` are offline and scan the **index**, not the working
tree: for the linters the selected paths are exported with `git checkout-index`
into a temp directory, and gitleaks reads the raw blobs (below), so a partly
staged file is judged as it will be committed, and
nothing is written into the repo. Python files are `*.py` or an
extensionless file whose shebang names python; shell files are `*.sh` or an
extensionless file whose shebang ends in sh, bash or dash.

| linter | what it checks |
|---|---|
| ruff | `--isolated`, only E9, F63, F7, F82: syntax errors and undefined names |
| bandit | medium and higher severity and confidence, over every selected Python file: its default excludes (`.git` anywhere in a path, so `.github/` and `.githooks/`, `.tox`, `__pycache__` and the like) are switched off, and a file it errors on or leaves out of its report is a tool error. bandit parses with the scanner venv's Python, so a file using newer syntax than that Python (or Python 2) cannot pass: rebuild the venv on a newer Python, or list the file in `scan.exclude` |
| shellcheck | `--norc`, warning and higher |
| gitleaks | every selected file, not only Python and shell, read as the raw blob in the index, so no `.gitattributes` (`-diff`, `binary`, an encoding) can hide one; whole files, so a secret already in a file you modify is reported too; `--redact`, so a found secret is never printed, except one in a file name, since the path is printed. The config's global path allowlist (the release config skips `node_modules/`, some `vendor/` trees, lock files and image-named files) is dropped from a temporary copy, so those files are read too, and a secret in a dependency tree you commit is reported; the content allowlists and each rule's own allowlists stay, and a config with an `[extend]` table is refused (exit 2), since it would bring a base allowlist back. Under `--staged`, `scan.exclude` does not apply to it, so a commit made only of excluded files, or only of type changes, still gets the secret scan. gitleaks itself skips a file that starts like a PDF, zip or other application type, or is named like an archive, and misses a token across its 100000-byte read boundary. So each file is cut into overlapping pieces of at most 48000 bytes (at line ends where possible), each after a blank filler line, and gitleaks runs over them twice: once as `NNNNNN/<real path>`, so the rules that look at a path (terraform, yaml) see the name, and once under neutral names, where each piece ends in a planted token that must be reported, or the run is a tool error naming the file. A secret in a file name is found too. Because the neutral copy has no path, a rule's own path allowlist does not hold: a token in a file the rule would skip by path is reported; its content allowlists stay. A file that itself contains `scancanary_` and 20 letters or digits is reported as rule `scan-canary`. Not found: an encoded secret (gitleaks decodes some base64, not reliably), a compressed or split one, or one longer than 8 KB across a cut. Temp space is about 5 times the size of a large file, and at least 80 KB for each file |

Every linter ignores config files in the scanned tree (`pyproject.toml`,
`ruff.toml`, `.shellcheckrc`, `.bandit`, `.gitleaks.toml`, `.gitleaksignore`).
What suppresses a finding is the tools' own inline comments: `# noqa: CODE`,
`# nosec BNNN`, `# shellcheck disable=SCNNNN` and `gitleaks:allow` (the
blanket forms the tools accept, a bare `# noqa` or `# nosec`, work too; the
scanner does not police them, and nothing checks that a reason is written
beside the comment, which is a convention for you to keep).

### The gitleaks config

`gitleaks-config.toml` is gitleaks 8.30.1's default config with these
changes; `diff gitleaks/gitleaks.toml gitleaks-config.toml` shows exactly
them. Each came from a made-up secret that the default config passed:

- The global allowlist `(?i)^true|false|null$` is anchored as a group. As
  shipped, the alternation binds looser than the anchors, so any secret that
  starts with `true`, contains `false` or ends in `null`, in any letter
  case, was allowed.
- `anthropic-oauth-token` (`sk-ant-oat01-`) and `anthropic-token-general`
  (the `sk-ant-<kind><nn>-` forms: two to six lower-case letters, two
  digits, then a body of 20 characters or more), both above an entropy
  floor, so a low-entropy body passes.
- `aws-access-token-glued`: the stock rule starts at a word boundary, so an
  access key with a word character directly before it (`id_AKIA...`) was
  not seen. It has an entropy floor too.
- Four forms that had no rule: `putty-private-key-unencrypted` (a PuTTY key
  file with `Encryption: none`), `netrc-password`, `password-hash-crypt`
  (shadow-style `$1$`, `$5$`, `$6$`, `$y$`, `$2a$`/`$2b$`/`$2y$` hashes)
  and `url-password-scheme` (a user and a password before the host of a
  postgres, postgresql, mysql, mongodb, mongodb+srv, redis, amqp, rsync,
  ftp, sftp or smb URL; common placeholders such as `<password>`,
  `${VAR}`, `%s` or a row of `x` or `*` pass; http and https are not in
  it).

Expect secret-scanning alerts if you copy this file into a GitHub repo. The
stock `gcp-api-key` rule carries an allowlist of sixteen well-known example
keys, and the stock Bedrock rule's own pattern text looks like a key. GitHub's
secret scanning reports the sixteen as "Google API Key", and `scan.sh`
would report the Bedrock line (it is the one entry in `scan.baseline`). They are
gitleaks' examples, unchanged from its release, not credentials of this
repo; close the alerts as "used in tests" or "won't fix".

What this does not do: a scanner knows the forms it has rules for. It
catches a secret committed by mistake. It does not stop someone who means
to get one through: an encoding, a split across lines, or a form with no
rule passes. Repeated testing kept finding one more such form; the list
above is where adding rules stopped being worth it.

`scan.exclude`, beside the script, lists paths not to lint, one glob per
line (`*` crosses `/`). It and `scan.baseline` live in this clone, so every
repo that opts in shares the one exclude list and the one baseline; their
paths are relative to whichever repo is being scanned. `scan.baseline` lists findings that exist already,
one per line, `TOOL<TAB>PATH<TAB>CODE<TAB>REASON`: a matching finding is
counted as known and does not fail the run. There are no line numbers, so a
new finding with the same code in the same file is masked too; prefer an
inline suppression with a reason for anything new. `--all` lists baseline
entries that no longer match anything. Both files ship empty but for their
format comment.

`--deps` runs pip-audit over each venv's installed packages: by default
every directory holding `pyvenv.cfg` under the top of the repository you
run it in (outside any repository, name the venvs), else the ones named. pip, setuptools and wheel findings are reported as "venv tooling" and
do not fail the run. A venv found by the default search that git tracks is
never run (its `bin/python` would be the repository's code), and pip-audit
runs from an empty temporary directory with `PYTHONSAFEPATH=1`, so a `pip`
package or `pip.py` in the directory you start from is not imported. A venv whose
audit fails (no network, a pip-audit error) or that is tracked is skipped,
and any skip makes the run exit 2 with `incomplete (M audited, S skipped)`;
findings still exit 1. Packages pip-audit cannot look up (local or editable
ones) are named as not audited and do not change the exit.

## git-hooks/pre-commit

Runs the `scan.sh` beside its own directory (this clone's, not one in the
repo being committed in) with `--staged`, against the index of the repo
being committed in, when that repo has `gates.scan true` (with
`--secrets` too where `gates.scanOnly` is `secrets`). Unset or false,
it exits 0 silently; any other value refuses the commit. Refuses the commit
on a finding (exit 1) or when the scanner is not set up (exit 2, with the
rebuild line). A staged `*requirements*.txt` prints a reminder to run
`scan.sh --deps`; it does not block. If no `scan.sh` sits beside the hook's
directory the commit passes with a one-line note. Bypass for one commit:
`git commit --no-verify`.

`scan.sh` reads `scan.baseline` and `scan.exclude` beside itself. If the
gates are tracked in the repo you commit in and `core.hooksPath` is an
absolute path into its main checkout, a commit made in a linked worktree
reads the main checkout's copies, not the worktree's. A new baseline
entry has to be in the main checkout before that commit. (A relative
`core.hooksPath` runs the worktree's own hook instead; git 2.43.0.)

With `gates.pathCommit true` it first refuses (exit 1) a commit that names
no paths, when the commit runs in the repo's main checkout: `git commit -m
msg` and `git commit -a` are refused, `git commit -m msg -- PATHS` and `-o
PATHS` pass. It is for a checkout that more than one person or agent works
in: a path-less commit there takes everything staged, whoever staged it.
`--amend` follows the same rule. One commit can be let through with
`GATES_PATHLESS_OK=yes git commit ...`.

Two limits. Concluding a merge or a cherry-pick that stopped on a conflict
always needs that override (also before `--continue`): git allows no paths
on that commit, so the hook's usual advice cannot be followed there, and
its message says so. A conflicted revert takes paths like any commit. And the gate acts in the main checkout
only. In a linked worktree it does nothing, so if the checkout people
share is itself a linked worktree (a bare repository with worktrees, or one
worktree several agents use), nothing is refused.

How it tells: git gives the hook `GIT_INDEX_FILE`, and it is
`next-index-<pid>.lock` only when paths were named (`index` for a plain
commit, `index.lock` for `-a`). That is how git 2.43.0 behaves and it is
not documented, so `test-git-hooks.sh` makes real commits and checks all
four forms: if a git release changes it, the test fails, and a hook that
sees an unexpected or unset value refuses, it does not pass. It catches a
mistake, not someone set on committing: `--no-verify` and the override are
both there.

## git-hooks/commit-msg and git-hooks/pre-push

The rule: a commit message that holds `owner/repo#N`, `owner/repo@sha`,
`user@sha`, `user#N`, `GH-N`, or a github.com issue, pull, commit or
discussions URL is refused in a private repo. Write `owner/repo PR N`
instead. A bare `#N` is not refused. The sha may be upper-case hex.

The URL is matched whatever the case of its scheme and host
(`HTTPS://GitHub.com/...`), with or without a scheme, a `user@`, a port or
a trailing dot on the host. The path word (`issues`, `pull`, `commit`,
`discussions`) is matched in lower case only.

The hook refuses more than GitHub is documented to link. GitHub's
"Autolinked references and URLs" page lists `owner/repo#N`,
`owner/repo@sha`, `user@sha`, `GH-N` and the plain URLs; the other
variants are refused because we could not rule out that they link, and a
refusal costs a reworded message while a link cannot be taken back. So
expect false alarms: `user#N` also catches `issue#5`, `C#7` and
`src/main.c#12`, `GH-N` is refused although it points into the same repo,
and an email address is refused when its domain starts with seven or more
hex characters (a domain such as `facade1.org`). An ordinary address
passes.

`commit-msg` is the early catch, on `git commit` and `git merge` (the two
commands githooks(5) lists for it), where the repo's `origin` is in
`gates.privateRepo` or there is no origin at all (a fresh repo is private
until proven otherwise). It exits 0 elsewhere, so a checkout of a public
fork can reference upstream on purpose. Git does not run it for `-n`,
cherry-pick, rebase picks, `commit-tree` or `am`, so the gate is
`pre-push`.

`pre-push` does two things on a push to github.com (https, the scp-like
`git@` form and `ssh://`):

1. It runs `check-visibility.sh OWNER REPO` once. Unless the answer is
   `public`, it scans the full message of every commit being pushed that is
   not already on the target: listed by `git ls-remote` of the push URL,
   or the pushed ref's current tip there. It refuses the push on a
   cross-reference, naming the commit and line. The scan is bytewise, so an
   invalid byte on a line cannot hide a reference. A deleted ref is skipped; a
   `rev-list`, `log` or `grep` failure refuses; if `ls-remote` fails only the tip is
   exempt, so more is scanned, not less. It runs with `GIT_TERMINAL_PROMPT=0`,
   so it never asks for credentials a second time. A commit that is only on a mirror, or on the old
   repository behind a remote whose URL changed, is not exempt.
2. `private` passes. `public`, `ask`, a checker failure or a URL it cannot
   read an owner and repo from is refused, because an unknown is not
   private, unless the owner's approval is in the environment of the push
   as `GATES_PUBLIC_PUSH_OK=yes` (exactly `yes`; put it on the command, not
   exported, or every push in that shell is approved, each saying so on
   stderr). The approval does not skip step 1.

The host counts as GitHub when it is `github.com`, `www.github.com`,
`ssh.github.com` or `gist.github.com`, after a trailing dot is stripped.
For the scp-like and `ssh://` forms (`git+ssh://` and `ssh+git://` too), a
host that is not already one of those names is resolved as an ssh `Host`
alias, to its `HostName` from `ssh -G` (which reads ssh config and connects
to nothing); `GATES_SSH=PATH` replaces ssh (the test stubs it). If `ssh -G`
fails, times out after 5 s, is not found or prints no `hostname`, the host
is unknown and the push is refused unless approved; stderr says which, and
the remedy is the ssh config or `GATES_SSH`, not the approval. Only the
default ssh config is read: if git is pointed at another one
(`core.sshCommand`, `GIT_SSH_COMMAND` or `GIT_SSH` with `-F FILE`, or another
program), an alias defined only there is not resolved and passes as not
checked, unless `ssh -G` itself fails. A gist push is
refused unless approved, since the checker judges repos, not gists. So is a
push whose host, after that resolution (the alias's `HostName` when it has
one), holds a character outside
`[a-z0-9.-]` (a `%XX` escape, which git decodes; an IPv6 literal; an
underscore), whose path holds a `%` or a segment after `OWNER/REPO` (git removes
`/../` from an http path, so the repo contacted is not the one named), or
whose repo is named `X.wiki` in any case (the wiki of `X`, which the
checker cannot judge): each is an unknown, and the odd host is named on
stderr. Any
other host passes both checks with one `pre-push: not checked: host H is
not GitHub` line on stderr; a local path passes silently. The visibility
check is one unauthenticated API call, up to 20 s, and the scan adds one
`git ls-remote`; with no network the check answers `ask` and the push is
refused. Both hooks source
`git-hooks/xref.sh`, which holds the pattern and the config lookup; a
missing `xref.sh` refuses. `pre-push` finds `check-visibility.sh` at
`../check-visibility.sh`; `GATES_CHECK_VISIBILITY=PATH` replaces it (the test
stubs it). `git push --no-verify` bypasses the whole hook, and a
`core.hooksPath` override bypasses every hook: if an agent runs under an
outer permission layer, those two forms are what it should prompt on.

## public-scan.sh

    public-scan.sh DIR

Scans every file under DIR: in a git checkout the tracked and
untracked-not-ignored files, so a file copied in before `git add` is
covered; elsewhere every file, `.git` excluded. Exit 0 clean, 1 on any hit
(each printed with file and line), 2 when it could not check: bad usage, a
grep without PCRE, an empty selection (an empty or gitignored directory),
a listed path that cannot be read as a file (a tracked file deleted from
the worktree, an unreadable file or directory, a fifo or other special
file, a directory listed in place of a file, an untracked nested
repository; each named), a name containing a newline, or any error from
the listing or from grep. So a scan of nothing, or of less than it says,
never passes. A symbolic link is not followed: its target string is
scanned as text (a hit prints as `PATH (symlink target)`) and it is named
and counted as a link not followed. A submodule is named and counted as
not scanned; scan it separately. A file containing a NUL byte is
binary: it is named on stderr as `skipped (binary)` and not scanned, and
the ok line counts them, `(T files, B binary skipped)`, plus links and
submodules when there are any; images and video go
through `check-media-metadata.py`. Matching is bytewise (`LC_ALL=C`), so no
line is dropped for its encoding. git runs with `core.fsmonitor=false`, so a
`core.fsmonitor` command set in a `.git/config` inside DIR (a copied or
extracted tree) is not run. It does not replace reading the diff; it catches what reading
misses.

Patterns: IPv4 addresses, also after an underscore (`127.0.0.1`
and `0.0.0.0` exactly pass), global and ULA IPv6, compressed forms with at least one group after `::`
included (`2001:db8:` passes), MAC addresses with colons or dashes, or in dotted groups of four that
hold a letter, `*.ts.net` names, email addresses, US phone numbers with or without
the area code in parentheses, GitHub, Anthropic, OpenAI-style, Google API, npm, GitLab,
AWS, Slack and Tailscale token shapes, `Bearer` header values, assigned API
keys, private key blocks, WiFi pre-shared keys, assigned passwords, Cloudflare tunnel
credentials and Artifacts tokens, and a password in a URL of any scheme. An
email or IPv4 address written with Markdown backslash escapes or HTML
character references, which a page renders as a plain address, is caught
too. Placeholders: an API-key value that starts with `$`, `<`, `{` or `%`
passes, and a URL password that starts with `$`, `<`, `{`, `\` or `*` (a
URL password under four characters, `%s` among them, is not read); an assigned password has no placeholder form, except that sudoers'
`NOPASSWD` (upper case, exactly, as a whole word) is not read as one. Hostnames and
home-directory paths pass on purpose. The patterns are shapes, not a complete
list: a secret in a form none of them describes passes.

Your own terms: `public-scan.deny` beside the script, one term per line,
`#` comments, matched as a whole word and case-insensitively (ASCII only);
leading and trailing white space and a CR are trimmed, and the ok line
says how many terms it applied. A missing default file is skipped;
`PUBLIC_SCAN_DENY=FILE` names another file, which must be a readable
regular file or the exit is 2. `PUBLIC_SCAN_TERMS`
adds terms, comma or newline separated, for an environment where no file
can be kept. The terms are never printed except as matched lines.

`PUBLIC_SCAN_ALLOW=FILE` lists exact strings you publish on purpose, one per
line. On a hit, the Markdown and HTML escape forms the email and IPv4
rules accept (`&#46;`, `&#x2e;`, `&period;`, `&#64;`, `&#x40;`, `&commat;`,
zero-padded forms, a backslash before `.` or `@`) are decoded in a copy of the line and in the allow strings, then
every allow string is removed from that copy and the rule is
tested on what is left, so an allowed address passes and a second, different
address on the same line still fails. A string is removed only as a whole
token: allowing an address does not hide a longer one it is part of (a
letter in front, `.au` after, one more digit on an IP address), while a full
stop ending a sentence is not part of the token. A string that starts or
ends with something other than a letter or digit (a dash, say) brings its
own boundary on that side. An allow string that holds a colon (an IPv6 or
MAC address) is bounded by colons too, so it does not hide a longer address;
one without a colon, such as `git@github.com`, still passes before
`:owner/repo`. Needs perl.

## check-media-metadata.py

    python3 -I check-media-metadata.py [-v] [--] PATH...

`-h` alone prints the help. An option that is also the name of an existing
file (a file called `-v` or `-h` that a glob expanded) is a usage error, so
such a file cannot turn the run into a pass. `--` ends the options: put it
before a glob, or pass the directory. Each PATH is a file or a directory, walked. Every plain file is opened and
told apart by its first bytes: JPEG, PNG, WebP, GIF, the MP4 family or
Matroska/WebM. The name decides only two things: a camera sidecar name
(`.srt`, `.lrv`, `.thm` and the like) is refused, and a media name over
other bytes is refused. A symbolic link, or anything that is not a plain
file, is refused unopened. For each format there is an allow-list of
segments, chunks, boxes and tags, and a file is clean only if everything in
it is on the list, so what is unknown is refused too: EXIF and XMP (which
carry GPS and the camera), Photoshop and C2PA segments, a JPEG or GIF
comment, a `uuid` box in any walked container, bytes behind the end of the
image. Video is read with `ffprobe`; only a handful of container tags pass,
`title` and `comment` among them, with their values unread. The MP4 tag list
(`ilst`, `keys`) and Matroska `Tags` are also read by the gate itself, wherever
they sit, so a tag ffprobe does not list is still judged: an MP4 `meta` must
start with its `hdlr`, its items may be only title, comment and encoder,
plus freeform and `keys` entries named on the container tag list, and
a Matroska binary tag is refused. Artist, album and date tags are refused
with the rest. A `.mov` from ffmpeg is refused for its QuickTime boxes, which
are outside the MP4 allow-list. A PNG `Title`, `Software` or `Comment` text
chunk passes, its value unread, like the video title: the gate is for the tags
that carry location and device, not for what you wrote yourself. Text files
with the extensions `.svg .css .html .htm .xml .txt .json .js .webmanifest
.md .markdown` are refused when they hold a `data:image/`, `data:video/` or
`data:audio/` URI, and an `.svg` also for editor metadata (`<metadata`,
`sodipodi:`, `inkscape:`, `xmlns:rdf`); any other file holding a NUL byte is
refused as binary, and other text passes. One `path: reason` line per
finding, the tag named and never its value (a value may be the
coordinates), at most twelve per file and then one line with the count of
the rest. Exit 0 clean, 1 a finding (a file that cannot be opened is a
finding too), 2 usage, a PATH that does not exist or a directory that
cannot be read, or no `ffprobe` when a video or an HEIF/AVIF image is
present. The full allow-lists, and what the gate does not check (TIFF, Ogg,
MPEG-TS, the content of comments), are in the file's docstring.
`test-check-media-metadata.sh` builds a fixture for each of the main rules
and runs it.

## check-csp-hashes.py

    python3 -I check-csp-hashes.py DIR
    python3 -I check-csp-hashes.py --selftest

For a static site whose headers come from a `_headers` file (Cloudflare
Pages, or Workers static assets). DIR is the directory that holds the
pages and `_headers`. A CSP that allows inline scripts by hash breaks a
page when one of those scripts is edited and the hash is not, and a
browser reports that only in its console. This finds it before the deploy,
with no browser. For each `DIR/*.html` (not subdirectories) it takes every
inline executable script's exact text between the tags and requires its
digest (sha256, sha384 or sha512, base64) in every policy `_headers`
applies to the page, in the directive CSP Level 3 uses for a `<script>`
element: `script-src-elem`, else `script-src`, else `default-src`. Hash
sources match as CSP compares them: the algorithm name in any case, the
digest in base64 or base64url. JSON-LD and other data blocks are skipped,
and a page that no policy covers gets no hash check. On every page it also
fails on an `on*=` attribute or a `javascript:` URL, which a hash-only
policy without `'unsafe-hashes'` blocks.

What it does not do: nonces are not read (a static site has no
per-response nonce), so a directive with only nonces, or only
`'unsafe-inline'`, reports every script as stale, the safe direction. Each
script reports the first policy it fails, so after a fix a second policy on
the same page may still fail; rerun until clean. A script holding `<!--` in
a string is hashed wrong (HTML comments are stripped first). A hash that no
page's script matches is printed as information and does not fail, but only
from the directive that governs `<script>`: hashes left in a `script-src`
that a `script-src-elem` overrides are not reported.

`_headers` it does not understand (placeholders, `!` detach lines, a splat
in the middle of a path) is exit 2, not a guess.

Standard library only, read-only. One line per problem. Exit 0 clean, 1 a
problem, 2 usage, an unreadable or unparsed `_headers`, an unreadable
page, or no `.html` pages in DIR.

## check-visibility.sh

    check-visibility.sh OWNER REPO
    check-visibility.sh --selftest      offline, curl and gh replaced by stubs

An unauthenticated request to the GitHub API (`api.github.com/repos/OWNER/REPO`)
decides first. Prints exactly one word: `public` (status 200 and `"visibility": "public"`),
`private` (200 and `"visibility": "private"`, or a 404 with no visibility
field: an unauthenticated request to a private repo is a 404, and so is one
to a repo that does not exist, so check against the remote's own URL, not a
name typed by hand) or `ask` (anything else: 403, 5xx, no connection, an
unparsable answer). Exit 0 for public or private, 2 for ask, 1 for bad usage.
Through some proxies a private repo can answer 200 and a public one 403; a
200 is still judged by its body, so `public` holds and a `private` from a
404 proves less there.

When that unauthenticated call gives `ask`, and only then, it asks the
GitHub CLI for a second opinion:

    GH_HOST=github.com GH_PROMPT_DISABLED=1 timeout 20 \
      gh repo view github.com/OWNER/REPO --json visibility -q .visibility </dev/null

The host is pinned twice, so a `GH_HOST` left set for another server cannot
redirect it; prompting is off and stdin is empty, so it can never stop a
push hook to ask anything; the timeout is 20 s, or `GH_TIMEOUT` if that is
a positive integer. Only an exact `PRIVATE` or
`PUBLIC` from a successful `gh` changes the answer; anything else (not
installed, not logged in, an error, a timeout, `INTERNAL`, other output)
leaves `ask`. It never overrides a `public` or `private` the first check
gave. Without a `timeout` on PATH the second opinion is skipped, and the
selftest prints SKIP for the cases that need it (on macOS, Homebrew's
coreutils installs it as `gtimeout` unless its gnubin directory is on
PATH).
`CHECK_VISIBILITY_VERBOSE=1` names the source of the answer on stderr;
stdout stays one word.

## Tests

    ./test-scan.sh             # scan.sh and pre-commit, in temp repos with the real linters
    ./test-git-hooks.sh        # commit-msg and pre-push, with a stub in place of the network; pre-commit's gates.pathCommit and gates.scanOnly, with real commits
    ./test-public-scan.sh      # public-scan.sh, in temp directories
    ./check-visibility.sh --selftest
    python3 -I check-csp-hashes.py --selftest
    ./test-check-media-metadata.sh   # the media gate, 53 fixture cases (needs ffmpeg)

All offline. `test-scan.sh` needs the scanner tools above;
`test-check-media-metadata.sh` needs python3 and ffmpeg with ffprobe,
libx264, libwebp and libvpx-vp9; `test-public-scan.sh` needs git, perl and GNU grep with PCRE; `check-csp-hashes.py --selftest` needs python3; the others need only git.

The tests' fixtures hold email-shaped strings on purpose (`t@example.invalid`
as the temp repos' author, the `git@` URL form), so `public-scan.sh .` run on
this clone flags them. That is the scanner working; a repo that ships such
fixtures lists them in a `PUBLIC_SCAN_ALLOW` file, as this one's publisher
does.

## Licence

GPL-3.0-or-later, Copyright (C) 2026 Joe Fernandez. See [LICENSE](LICENSE).

One file is not GPL: `gitleaks-config.toml` is a modified copy of the
default config of [gitleaks](https://github.com/gitleaks/gitleaks) 8.30.1,
Copyright (c) 2019 Zachary Rice, and is distributed here under gitleaks'
MIT licence, whose text is [LICENSE.gitleaks](LICENSE.gitleaks). The
changes are listed at the top of the file and under "The gitleaks config"
above.
