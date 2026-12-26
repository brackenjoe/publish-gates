#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Joe Fernandez
#
# Test for scan.sh and git-hooks/pre-commit, found beside this file. Exit 0 if
# every case passed, 1 if any failed, 2 if the fixture could not be built.
#
#   test-scan.sh
#
# Offline. Each case builds a throwaway git repo in a mktemp -d (removed at the
# end) holding a copy of scan.sh, scan.exclude and the pre-commit hook (under
# tools/ there, with gates.scan true), with HOME and the git config pointed away
# from the operator's. The real ruff, bandit, shellcheck and gitleaks are used,
# from the main checkout (override with GATES_SCAN_VENV, GATES_GITLEAKS,
# GATES_GITLEAKS_CONFIG); pip-audit is a stub (GATES_PIP_AUDIT), so --deps
# makes no request. The fake secret
# is assembled at run time so this file itself does not trip gitleaks.
#
# Cases (through git commit unless it says scan.sh):
#   1  clean .py and .sh: commit succeeds
#   2  undefined name: refused, file:line and F821
#   3  subprocess shell=True: refused (bandit B602)
#   4  unquoted-cd shell warning: refused (shellcheck SC2164)
#   5  extensionless #!/bin/sh and #!/usr/bin/env python3 files: refused
#   6  token-shaped secret in a .txt: refused, secret text not in the output
#   7  partial staging: clean staged / broken in tree passes; the reverse is
#      refused
#   8  repo-local pyproject.toml, ruff.toml, .shellcheckrc, .bandit,
#      .gitleaks.toml that suppress: still refused
#   9  broken .py under a scan.exclude path: succeeds
#   10 repo without gates.scan: hook exits 0 silently with a broken file
#      staged; the same repo after git config gates.scan true: refused
#   11 missing GATES_SCAN_VENV: scan.sh exit 2 naming the rebuild line, and
#      the commit is refused
#   12 scan.sh --all on a repo with a committed broken file: exit 1
#   13 scan.sh --deps with stub pip-audit: clean 0, real vuln 1, pip-only 0
#      with "tooling", all skipped 2, one skipped one clean 0, labels
#   14 staged requirements.txt: reminder printed, commit not blocked
#   15 git commit --no-verify with a broken file: succeeds
#   17 baseline entry masks a matching finding: exit 0, "1 known"; the same file
#      with a different code is still refused
#   18 --all lists a stale baseline entry and stays exit 0
#   19 malformed baseline line: exit 2 naming the line number
#   20 --all --verbose prints the known finding
#   16 a hook run in a worktree of the repo scans that worktree's staged files;
#      16c under an absolute hooksPath, with the main's scan.sh; 16d the public
#      layout (scan.sh and git-hooks/ outside the scanned repo)
#   21 type changes (T) are scanned: a T-only commit with a token is refused, a
#      T .py with F821 is linted, a deletion-only commit is clean (0 files)
#   22g-22l the config's global path allowlist is dropped: a token in
#      node_modules, an .svg or a lockfile is refused; a config with no paths
#      key works; one that does not parse or has an [extend] is exit 2; an allowlist of only paths is dropped whole
#   22 gitleaks reads raw blobs: -diff, binary and UTF-16 working-tree-encoding
#      cannot hide a token (--staged and --all); a tracked root .gitleaksignore
#      holding its fingerprint does not suppress it
#   23 --deps does not execute a venv that git tracks; symlinked pyvenv.cfg
#   24 --deps: packages not audited are listed and keep exit 0; any skipped
#      venv makes the run exit 2 ("incomplete")
#   25 --deps runs pip-audit from an empty directory: a pip/ or pip.py at the
#      repo root cannot shadow "python -m pip"; a relative GATES_PIP_AUDIT works
#   26 bandit sees explicitly named files under .github/, .githooks/, .gitlab/
#   27 a file bandit cannot analyse (1200-term expression, syntax error): exit 2
#   28 a killed bandit (no exit status) is exit 2; no .py means no bandit run
#   29 a newline or CR in a selected path: exit 2 naming it
#   30 gitleaks dir skips files by their first bytes (%PDF, RTF, PS, PK, gzip,
#      ELF, sqlite, ustar, CD001) and by archive names (.7z .gz .tar .tar.gz
#      .xz .zip): a token in each, in .docx and .pdf names, a token in a file
#      name, after 400 KB, at 100000-byte chunk edges, in an empty, a
#      no-newline, a CRLF and a NUL file is found with its real path and line;
#      the clean versions exit 0; controls: bare gitleaks skips them, a scan.sh
#      without the filler or without the neutral tree fails the same list, and
#      a scanner stand-in that drops one file is exit 2
#   8e a tracked .gitleaksignore does not suppress; 9b a secret in a
#      scan.exclude path is still refused by gitleaks; 10d a malformed
#      gates.scan refuses the commit; 13h/13i --deps with no arguments searches
#      the repo it is run in, exit 2 outside one
set -uo pipefail

SELF=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
for f in scan.sh scan.exclude git-hooks/pre-commit; do
  [ -f "$SELF/$f" ] || { echo "missing $SELF/$f" >&2; exit 2; }
done
# MAINDIR: this directory inside the main checkout, where the scanner's tools
# live (same rule as scan.sh: through the common git dir, so a worktree works).
MAINDIR=$SELF
if TOPSELF=$(git -C "$SELF" rev-parse --show-toplevel 2>/dev/null); then
  REL=''
  [ "$SELF" = "$TOPSELF" ] || REL=${SELF#"$TOPSELF"/}
  MAINROOT=$(dirname "$(git -C "$SELF" rev-parse --path-format=absolute --git-common-dir 2>/dev/null)")
  [ -d "$MAINROOT/$REL" ] && MAINDIR=$MAINROOT${REL:+/$REL}
fi
export GATES_SCAN_VENV=${GATES_SCAN_VENV:-$MAINDIR/.venv-scan}
export GATES_GITLEAKS=${GATES_GITLEAKS:-$MAINDIR/gitleaks/gitleaks}
# our tracked config beside this script when it is there (the code under test), else the release's default
GL_DEFAULT=$MAINDIR/gitleaks/gitleaks.toml
[ -f "$SELF/gitleaks-config.toml" ] && GL_DEFAULT=$SELF/gitleaks-config.toml
export GATES_GITLEAKS_CONFIG=${GATES_GITLEAKS_CONFIG:-$GL_DEFAULT}
for f in "$GATES_SCAN_VENV/bin/ruff" "$GATES_SCAN_VENV/bin/bandit" "$GATES_GITLEAKS" "$GATES_GITLEAKS_CONFIG"; do
  [ -e "$f" ] || { echo "scanner tool not found: $f" >&2; exit 2; }
done
command -v shellcheck >/dev/null || { echo "shellcheck not on PATH" >&2; exit 2; }

TMP=$(mktemp -d) || { echo "mktemp failed" >&2; exit 2; }
TMP=$(cd "$TMP" && pwd -P)
trap 'rm -rf "$TMP"' EXIT
mkdir "$TMP/home"
export HOME="$TMP/home" GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GATES_PIP_AUDIT

pass=0
failn=0
ok() { pass=$((pass + 1)); echo "ok    $1"; }
bad() { failn=$((failn + 1)); echo "FAIL  $1: $2"; }

n=0
# mkrepo: a fresh repo in R with the scanner installed and committed.
mkrepo() {
  n=$((n + 1))
  R=$TMP/r$n
  mkdir -p "$R/tools/git-hooks" || exit 2
  cp "$SELF/scan.sh" "$SELF/scan.exclude" "$R/tools/" || exit 2
  cp "$SELF/git-hooks/pre-commit" "$R/tools/git-hooks/" || exit 2
  git init -q "$R" || { echo "git init failed" >&2; exit 2; }
  git -C "$R" config user.name t
  git -C "$R" config user.email t@example.invalid
  git -C "$R" config commit.gpgsign false
  git -C "$R" config core.hooksPath "$R/tools/git-hooks"
  git -C "$R" config gates.scan true
  git -C "$R" add tools || exit 2
  git -C "$R" commit -q --no-verify -m init || { echo "fixture commit failed" >&2; exit 2; }
}
# put FILE CONTENT: write R/FILE (parent dirs made), git add it.
put() { mkdir -p "$R/$(dirname "$1")"; printf '%s' "$2" >"$R/$1"; git -C "$R" add -- "$1"; }
# commit [git commit args]: sets OUT and RC.
commit() { OUT=$(cd "$R" && git commit -q -m x "$@" 2>&1); RC=$?; }
# scan args: runs R's scan.sh in R.
scan() { OUT=$(cd "$R" && "$R/tools/scan.sh" "$@" 2>&1); RC=$?; }

# expect NAME WANT_RC [PATTERN [NOT_PATTERN]] against OUT and RC.
expect() {
  local name=$1 want=$2 pat=${3:-} nopat=${4:-}
  if [ "$RC" -ne "$want" ]; then bad "$name" "rc=$RC, want $want; output: $OUT"; return; fi
  if [ -n "$pat" ] && ! printf '%s' "$OUT" | grep -Eq -- "$pat"; then bad "$name" "output lacks /$pat/: $OUT"; return; fi
  if [ -n "$nopat" ] && printf '%s' "$OUT" | grep -Eq -- "$nopat"; then bad "$name" "output has /$nopat/: $OUT"; return; fi
  ok "$name"
}

CLEAN_PY=$'import os\nprint(os.getcwd())\n'
CLEAN_SH=$'#!/bin/sh\necho "$1"\n'
BAD_PY=$'import os\nprint(undefined_name)\n'
BAD_SH=$'#!/bin/sh\ncd $1\necho hi\n'

# 1 ---------------------------------------------------------------------
mkrepo; put a.py "$CLEAN_PY"; put b.sh "$CLEAN_SH"; commit
expect "1  clean .py and .sh: commit succeeds" 0
git -C "$R" rev-parse -q --verify HEAD~1 >/dev/null || bad "1  clean commit" "no commit made"

# 2 ---------------------------------------------------------------------
mkrepo; put pkg/m.py "$BAD_PY"; commit
expect "2  undefined name: refused with file:line and F821" 1 'pkg/m\.py:2:[0-9]+: F821'

# 3 ---------------------------------------------------------------------
mkrepo; put run.py $'import subprocess\n\n\ndef f(cmd):\n    subprocess.call(cmd, shell=True)\n'; commit
expect "3  shell=True on a variable: refused (bandit)" 1 'run\.py:5: B602'

# 4 ---------------------------------------------------------------------
mkrepo; put x.sh "$BAD_SH"; commit
expect "4  shell warning: refused (shellcheck)" 1 'x\.sh:2:[0-9]+: warning.*SC2164'

# 5 ---------------------------------------------------------------------
mkrepo; put bin/tool "$BAD_SH"; commit
expect "5a extensionless #!/bin/sh with a warning: refused" 1 'bin/tool:2:[0-9]+: warning.*SC2164'
mkrepo; put bin/tool $'#!/usr/bin/env bash\ncd $1\n'; commit
expect "5b extensionless #!/usr/bin/env bash: refused" 1 'bin/tool:2:[0-9]+: warning'
mkrepo; put bin/tool $'#!/usr/bin/env python3\nprint(undefined_name)\n'; commit
expect "5c extensionless python shebang: refused (ruff)" 1 'bin/tool:2:[0-9]+: F821'
mkrepo; put bin/tool $'#!/bin/sh\necho "$1"\n'; put notes $'cd $1\nprint(undefined_name)\n'; commit
expect "5d extensionless clean script and a plain file with no shebang: succeeds" 0

# 6 ---------------------------------------------------------------------
# The token's 36-character tail is random per run, so this file holds no
# secret-shaped literal (a fixed tail tripped gitleaks' generic-api-key rule).
SECRET_TAIL=$(head -c 64 /dev/urandom | base64 -w0 | tr -dc 'A-Za-z0-9' | head -c 36)
[ ${#SECRET_TAIL} -eq 36 ] || { echo "could not make a test token" >&2; exit 2; }
mkrepo; put notes.txt "token = \"ghp_${SECRET_TAIL}\""$'\n'; commit
expect "6  secret in a .txt: refused, redacted" 1 'notes\.txt:1: github-pat' "$SECRET_TAIL"

# 6b (round 12, 2026-12-25) -------------------------------------------------
# Every value is made up and written split, so this file holds none. Needs the
# config's round 12 rules: anthropic-oauth-token, aws-access-token-glued and
# the anchored true|false|null allowlist.
rand() { head -c 256 /dev/urandom | base64 -w0 | tr -dc 'A-Za-z0-9' | head -c "$1"; }
OAT_BODY=$(rand 60)
[ ${#OAT_BODY} -eq 60 ] || { echo "could not make a test token" >&2; exit 2; }
mkrepo; put notes.txt "t = sk-ant-""oat01-${OAT_BODY}"$'\n'; commit
expect "6b oat01 token: refused as anthropic-oauth-token, redacted" 1 'notes\.txt:1: anthropic-oauth-token' "$OAT_BODY"
mkrepo; put notes.txt "t = sk-ant-""oat01-TESTTOKEN-not-a-real-secret"$'\n'; commit
expect "6b oat01 look-alike with a low-entropy body: not reported" 0
GHP_FALSE="$(rand 15)false$(rand 16)"
mkrepo; put notes.txt "token = \"gh""p_${GHP_FALSE}\""$'\n'; commit
expect "6c ghp_ token whose body holds the letters false: refused (the allowlist matched them anywhere)" 1 'notes\.txt:1: github-pat' "$GHP_FALSE"
GHP_NULL="$(rand 32)NULL"
mkrepo; put notes.txt "token = \"gh""p_${GHP_NULL}\""$'\n'; commit
expect "6c ghp_ token whose body ends in NULL: refused" 1 'notes\.txt:1: github-pat'
AWS_BODY=Z4Q7W2X5J6HB3GC2
mkrepo; put notes.txt "key = AKI""A${AWS_BODY}"$'\n'; commit
expect "6d AWS key id alone: refused as aws-access-token" 1 'notes\.txt:1: aws-access-token' "$AWS_BODY"
mkrepo; put notes.txt "id_AKI""A${AWS_BODY}"$'\n'; commit
expect "6d AWS key id with a word character glued before it: refused" 1 'notes\.txt:1: aws-access-token-glued' "$AWS_BODY"
mkrepo; put notes.txt "svcAKI""A${AWS_BODY}x"$'\n'; commit
expect "6d AWS key id glued on both sides: refused" 1 'notes\.txt:1: aws-access-token-glued'
mkrepo; put notes.txt $'api_k''ey = true\npass''word = false\nsec''ret = null\ntoken = "TRUE"\nkey: Null\n'; commit
expect "6e the literals true, false and null are still allowlisted" 0

# 6f (round 13, 2026-12-25) -------------------------------------------------
# Four forms that had no rule. Every value is made up and written split.
PW=$(rand 14)
mkrepo; put notes.txt "PuTTY-User-""Key-File-2: ssh-rsa"$'\nEncryption: none\nComment: rsa-key\nPublic-Lines: 2\nAAAA\nPrivate-Lines: 1\nAAAA\n'; commit
expect "6f PuTTY key file v2 with Encryption: none: refused" 1 'notes\.txt:1: putty-private-key-unencrypted'
mkrepo; put notes.txt "PuTTY-User-""Key-File-3: ssh-ed25519"$'\r\nEncryption: none\r\nComment: k\r\n'; commit
expect "6f PuTTY key file v3 with CRLF: refused" 1 'notes\.txt:1: putty-private-key-unencrypted'
mkrepo; put notes.txt "PuTTY-User-""Key-File-2: ssh-rsa"$'\nEncryption: aes256-cbc\nComment: k\n'; commit
expect "6f PuTTY key file that is encrypted: not reported" 0
mkrepo; put notes.txt "machine ftp.example.org login joe pass""word ${PW}"$'\n'; commit
expect "6g .netrc line: refused, redacted" 1 'notes\.txt:1: netrc-password' "$PW"
mkrepo; put notes.txt "machine h.example.org"$'\n  login joe\n'"  pass""word ${PW}"$'\n'; commit
expect "6g .netrc entry over three lines: refused" 1 'notes\.txt:1: netrc-password' "$PW"
mkrepo; put notes.txt "default login anonymous pass""word ${PW}"$'\n'; commit
expect "6g .netrc default entry: refused" 1 'notes\.txt:1: netrc-password'
mkrepo; put notes.txt $'machine h login joe pass'$'word password\nmachine h login joe pass'$'word <password>\nmachine h login joe pass'$'word $PASS\nmachine h login joe pass'$'word ${PASS}\nmachine h login joe pass'$'word %s\nmachine h login joe pass'$'word ***\nmachine h login joe pass'$'word xxx\n'; commit
expect "6g .netrc lines with a placeholder: not reported" 0
for form in 1 5 5R 6 y B; do
  case $form in
    1)  h="\$1\$$(rand 8)\$$(rand 22)" ;;
    5)  h="\$5\$$(rand 16)\$$(rand 43)" ;;
    5R) h="\$5\$rounds=5000\$$(rand 12)\$$(rand 43)" ;;
    6)  h="\$6\$$(rand 16)\$$(rand 86)" ;;
    y)  h="\$y\$j9T\$$(rand 20)\$$(rand 43)" ;;
    B)  h="\$2b\$12\$$(rand 53)" ;;
  esac
  mkrepo; put notes.txt "root:${h}:19000:0:99999:7:::"$'\n'; commit
  expect "6h shadow-style hash form $form: refused, redacted" 1 'notes\.txt:1: password-hash-crypt' "${h:6}"
done
mkrepo; put notes.txt $'the $6$ scheme and $1$ salt $5$ and $y$ are shown, an example is $6$salt$short and $2b$12$tooshort\nprice $5$ each\n'; commit
expect "6h hash scheme names and short look-alikes: not reported" 0
for sch in postgres postgresql mysql mongodb mongodb+srv redis amqp rsync ftp sftp smb REDIS; do
  mkrepo; put notes.txt "url = ${sch}://app:${PW}@db.example.org:5432/x"$'\n'; commit
  expect "6i password in a $sch URL: refused, redacted" 1 'notes\.txt:1: url-password-scheme' "$PW"
done
mkrepo; put notes.txt "url = redis://:${PW}@cache:6379/0"$'\n'; commit
expect "6i redis URL with an empty user: refused" 1 'notes\.txt:1: url-password-scheme' "$PW"
mkrepo; put notes.txt $'a = postgres://u:pass''word@h/db\nb = mysql://u:pa''ss@h/db\nc = redis://u:xxx@h\nd = amqp://u:<password>@h\ne = ftp://u:$FTP_PASS@h\nf = sftp://u:${PASS}@h\ng = smb://u:%s@h\nh = mongodb://u:***@h\ni = postgres://u@h/db\nj = postgres://h:5432/db\nk = https://u:'"${PW}"$'@h\n'; commit
expect "6i URLs with a placeholder or no password, and https: not reported" 0

# 7 ---------------------------------------------------------------------
mkrepo; put a.py "$CLEAN_PY"; printf '%s' "$BAD_PY" >"$R/a.py"; commit
expect "7a clean staged, broken only in the working tree: succeeds" 0
mkrepo; put a.py "$BAD_PY"; printf '%s' "$CLEAN_PY" >"$R/a.py"; commit
expect "7b broken staged, clean in the working tree: refused" 1 'a\.py:2:[0-9]+: F821'

# 8 ---------------------------------------------------------------------
mkrepo
printf '[tool.ruff.lint]\nignore = ["F821"]\n' >"$R/pyproject.toml"
printf '[lint]\nignore = ["F821"]\nselect = []\n' >"$R/ruff.toml"
printf '[bandit]\nskips = ["B602"]\n' >"$R/.bandit"
printf 'disable=SC2164\n' >"$R/.shellcheckrc"
printf '[extend]\nuseDefault = true\n[allowlist]\nregexes = [".*"]\n' >"$R/.gitleaks.toml"
git -C "$R" add pyproject.toml ruff.toml .bandit .shellcheckrc .gitleaks.toml
git -C "$R" commit -q --no-verify -m cfg || exit 2
put a.py "$BAD_PY"; commit
expect "8a pyproject.toml/ruff.toml ignoring F821: still refused" 1 'a\.py:2:[0-9]+: F821'
git -C "$R" reset -q --hard
put b.sh "$BAD_SH"; commit
expect "8b .shellcheckrc disabling the code: still refused" 1 'b\.sh:2:[0-9]+: warning.*SC2164'
git -C "$R" reset -q --hard
put c.py $'import subprocess\n\n\ndef f(c):\n    subprocess.call(c, shell=True)\n'; commit
expect "8c .bandit skipping B602: still refused" 1 'c\.py:5: B602'
git -C "$R" reset -q --hard
put notes.txt "token = \"ghp_${SECRET_TAIL}\""$'\n'; commit
expect "8d .gitleaks.toml with a catch-all allowlist: still refused" 1 'notes\.txt:1: github-pat'

# 8e: a tracked .gitleaksignore holding the finding's own fingerprint, read
# from a first run of gitleaks, must not suppress it.
git -C "$R" reset -q --hard
put notes.txt "token = \"ghp_${SECRET_TAIL}\""$'\n'
FP=$(cd "$R" && "$GATES_GITLEAKS" git --pre-commit --staged --no-banner --no-color --config "$GATES_GITLEAKS_CONFIG" -f json -r - "$R" 2>/dev/null |
  python3 -I -c 'import json, sys
for r in json.load(sys.stdin) or []:
    print(r["Fingerprint"])')
[ -n "$FP" ] || bad "8e0 fingerprint read from gitleaks" "no finding to take a fingerprint from"
printf '%s\n' "$FP" >"$R/.gitleaksignore"
git -C "$R" add .gitleaksignore
OUT=$(cd "$R" && "$GATES_GITLEAKS" git --pre-commit --staged --no-banner --no-color --config "$GATES_GITLEAKS_CONFIG" -f json -r - "$R" 2>&1); RC=$?
[ "$RC" -eq 0 ] || bad "8e0 the fixture ignore file works for gitleaks itself" "rc=$RC, so a refusal below would prove nothing: $OUT"
commit
expect "8e tracked .gitleaksignore with the finding's fingerprint: still refused" 1 'notes\.txt:1: github-pat'
commit --no-verify
scan --all
expect "8e2 --all: the same tracked .gitleaksignore does not suppress either" 1 'notes\.txt:1: github-pat'

# 9 ---------------------------------------------------------------------
# The glob is written into the temp repo's own scan.exclude, so the case does
# not depend on what the shipped file lists (the public copy ships it empty).
mkrepo; printf '*/docs/security-audit-*/agents/*/artifacts/*\n' >>"$R/tools/scan.exclude"
put work/p/docs/security-audit-x/agents/a/artifacts/h.py "$BAD_PY"; commit
expect "9  broken .py under a scan.exclude path: succeeds" 0
EXCL=$'*/docs/security-audit-*/agents/*/artifacts/*\n'
mkrepo; printf '%s' "$EXCL" >>"$R/tools/scan.exclude"
put work/p/docs/security-audit-x/agents/a/artifacts/notes.txt "token = \"ghp_${SECRET_TAIL}\""$'\n'; commit
expect "9b only a scan.exclude path staged, holding a token, gitleaks still refuses" 1 'artifacts/notes\.txt:1: github-pat' "$SECRET_TAIL"
mkrepo; printf '%s' "$EXCL" >>"$R/tools/scan.exclude"
put work/p/docs/security-audit-x/agents/a/artifacts/notes.txt $'nothing here\n'; commit
expect "9c only a scan.exclude path staged, clean: succeeds" 0 '' 'tool error'

# 10 --------------------------------------------------------------------
mkrepo; git -C "$R" config --unset gates.scan; put a.py "$BAD_PY"; commit
expect "10a repo without gates.scan: hook exits 0, silent" 0 '' 'scan|refused'
git -C "$R" config gates.scan true; put b.py "$BAD_PY"; commit
expect "10b same repo after git config gates.scan true: refused" 1 'b\.py:2:[0-9]+: F821'
git -C "$R" config gates.scan false; put c.py "$BAD_PY"; commit
expect "10c gates.scan false: hook exits 0, silent" 0 '' 'scan|refused'
mkrepo; put a.py "$BAD_PY"
git -C "$R" config gates.scan yess
commit
expect "10d malformed gates.scan: the commit is refused, message names gates.scan and the value" 1 'refused: gates\.scan.*yess'
OUT=$(cd "$R" && sh "$R/tools/git-hooks/pre-commit" 2>&1); RC=$?
expect "10d2 the hook itself exits 2 on a malformed gates.scan" 2 'gates\.scan.*yess'

# 11 --------------------------------------------------------------------
mkrepo; put a.py "$CLEAN_PY"
OUT=$(cd "$R" && GATES_SCAN_VENV="$TMP/no-such-venv" ./tools/scan.sh --staged 2>&1); RC=$?
expect "11a missing venv: scan.sh exit 2 naming the rebuild line with its directory" 2 "python3 -m venv $R/tools/\\.venv-scan && $R/tools/\\.venv-scan/bin/pip install -r $R/tools/scan-requirements\\.txt"
OUT=$(cd "$R" && GATES_SCAN_VENV="$TMP/no-such-venv" git commit -q -m x 2>&1); RC=$?
expect "11b missing venv: the commit is refused with the message" 1 'python3 -m venv .*/tools/\.venv-scan'
OUT=$(cd "$R" && GATES_GITLEAKS="$TMP/no-gitleaks" ./tools/scan.sh --staged 2>&1); RC=$?
expect "11c missing gitleaks: exit 2, points at the publish-gates README, Setup" 2 'see the publish-gates README, Setup'

# 12 --------------------------------------------------------------------
mkrepo; put a.py "$BAD_PY"; commit --no-verify
scan --all
expect "12a --all with a committed broken file: exit 1" 1 'a\.py:2:[0-9]+: F821.*|scan: 1 findings'
git -C "$R" rm -q -f a.py; git -C "$R" commit -q --no-verify -m rm
put a.py "$CLEAN_PY"; commit
scan --all
expect "12b --all on a clean repo: exit 0" 0 'scan: clean'
scan --bogus
expect "12c unknown option: exit 2" 2 'usage'

# 13 --------------------------------------------------------------------
STUB=$TMP/pip-audit-stub
cat >"$STUB" <<'STUBEOF'
#!/bin/sh
case $STUB_MODE in
clean)    echo '{"dependencies":[{"name":"requests","version":"2.0","vulns":[]},{"name":"pip","version":"24.0","vulns":[]}],"fixes":[]}'; exit 0 ;;
vuln)     echo '{"dependencies":[{"name":"requests","version":"2.0","vulns":[{"id":"PYSEC-1","fix_versions":["2.1"]},{"id":"PYSEC-1","fix_versions":["2.1"]}]}],"fixes":[]}'; exit 1 ;;
pip)      echo '{"dependencies":[{"name":"requests","version":"2.0","vulns":[]},{"name":"pip","version":"24.0","vulns":[{"id":"PYSEC-9","fix_versions":["26.1"]}]}],"fixes":[]}'; exit 1 ;;
fail)     echo "ConnectionError: no network" >&2; exit 3 ;;
execpy)   "$PIPAPI_PYTHON_LOCATION" >/dev/null 2>&1; echo '{"dependencies":[{"name":"requests","version":"2.0","vulns":[]}],"fixes":[]}'; exit 0 ;;
pipmod)   "$PIPAPI_PYTHON_LOCATION" -m pip --version >/dev/null 2>&1; echo '{"dependencies":[{"name":"requests","version":"2.0","vulns":[]}],"fixes":[]}'; exit 0 ;;
skipdep)  echo '{"dependencies":[{"name":"requests","version":"2.0","vulns":[]},{"name":"weirdpkg","skip_reason":"Dependency not found on PyPI"}],"fixes":[]}'; exit 0 ;;
skipmany) python3 -c 'import json; print(json.dumps({"dependencies": [{"name": "p%d" % i, "skip_reason": "x"} for i in range(1, 13)], "fixes": []}))'; exit 0 ;;
failone)  case $PIPAPI_PYTHON_LOCATION in *v1/*) echo "boom" >&2; exit 3 ;; *) echo '{"dependencies":[{"name":"requests","version":"2.0","vulns":[]}],"fixes":[]}'; exit 0 ;; esac ;;
esac
STUBEOF
chmod +x "$STUB"
mkrepo
for v in "$TMP/v1" "$TMP/v2" "$R/tools/.venv-fake" "$R/work/.venv-ours"; do
  mkdir -p "$v/bin"; : >"$v/pyvenv.cfg"; printf '#!/bin/sh\n' >"$v/bin/python"; chmod +x "$v/bin/python"
done
deps() { local mode=$1; shift; OUT=$(cd "$R" && STUB_MODE=$mode GATES_PIP_AUDIT="$STUB" ./tools/scan.sh --deps "$@" 2>&1); RC=$?; }
deps clean "$TMP/v1"
expect "13a --deps clean JSON: exit 0" 0 '\[ours\] .*v1: 2 packages, 0 findings'
deps vuln "$TMP/v1"
expect "13b --deps real-package vuln: exit 1, id once" 1 'requests 2\.0 PYSEC-1, fix 2\.1'
[ "$(printf '%s\n' "$OUT" | grep -c 'PYSEC-1')" -eq 1 ] || bad "13b2 de-duplicated ids" "$OUT"
deps pip "$TMP/v1"
expect "13c --deps pip-only vuln: exit 0, tooling printed" 0 '0 findings \(\+1 tooling: pip 24\.0 PYSEC-9, fix 26\.1\)'
deps fail "$TMP/v1" "$TMP/v2"
expect "13d --deps every venv fails: exit 2, skipped" 2 'v1: skipped .*no network' 
deps failone "$TMP/v1" "$TMP/v2"
expect "13e --deps one skipped, one clean: incomplete, exit 2" 2 'v1: skipped.*\n?.*v2: 1 packages|v2: 1 packages'
deps clean "$R/tools/.venv-fake" "$R/work/.venv-ours"
expect "13f --deps labels: tools/ is third-party, elsewhere ours" 0 '\[third-party\] tools/\.venv-fake:' 
printf '%s' "$OUT" | grep -q '\[ours\] work/\.venv-ours:' || bad "13f2 ours label" "$OUT"
deps clean "$TMP/no-such-dir"
expect "13g --deps on a missing dir: skipped, exit 2" 2 'skipped \(no such directory\)'
deps clean
expect "13h --deps with no args, run from the repo top: finds that repo's venvs" 0 'tools/\.venv-fake'
# Another repo with its own venv, using this repo's scanner: only its venv is found.
P=$TMP/proj13
mkdir -p "$P/venv/bin" && git init -q "$P" || exit 2
: >"$P/venv/pyvenv.cfg"; printf '#!/bin/sh\n' >"$P/venv/bin/python"; chmod +x "$P/venv/bin/python"
OUT=$(cd "$P" && STUB_MODE=clean GATES_PIP_AUDIT="$STUB" "$R/tools/scan.sh" --deps 2>&1); RC=$?
expect "13h2 --deps from another repo: its venv, not the scanner's" 0 '\[ours\] venv: ' 'venv-fake|venv-ours'
OUT=$(cd "$TMP/home" && STUB_MODE=clean GATES_PIP_AUDIT="$STUB" "$R/tools/scan.sh" --deps 2>&1); RC=$?
expect "13i --deps with no args outside any repo: exit 2 asking for VENV_DIR" 2 'VENV_DIR'

# 14 --------------------------------------------------------------------
mkrepo; put requirements.txt $'requests==2.0\n'; commit
expect "14a staged requirements.txt: reminder printed, commit succeeds" 0 'requirements changed: run scan\.sh --deps after installing'
mkrepo; put sub/dev-requirements-extra.txt $'requests==2.0\n'; commit
expect "14b *requirements*.txt in a subdir: reminder" 0 'requirements changed'
mkrepo; put a.py "$CLEAN_PY"; commit
expect "14c no requirements: no reminder" 0 '' 'requirements changed'

# 15 --------------------------------------------------------------------
mkrepo; put a.py "$BAD_PY"; commit --no-verify
expect "15 git commit --no-verify with a broken file: succeeds" 0

# 16 --------------------------------------------------------------------
mkrepo; put a.py "$CLEAN_PY"; commit
# A relative hooksPath resolves in each worktree to its own hook and scan.sh.
git -C "$R" config core.hooksPath tools/git-hooks
git -C "$R" worktree add -q -b wt "$TMP/wt$n" || exit 2
W2=$TMP/wt$n
printf '%s' "$BAD_PY" >"$W2/w.py"; git -C "$W2" add w.py
OUT=$(cd "$W2" && git commit -q -m x 2>&1); RC=$?
expect "16a worktree of the repo: its staged file is scanned and refused" 1 'w\.py:2:[0-9]+: F821'
rm -rf "$W2/tools/scan.sh"; git -C "$W2" rm -q --cached tools/scan.sh 2>/dev/null; git -C "$W2" reset -q w.py
printf '%s' "$CLEAN_PY" >"$W2/w.py"; git -C "$W2" add w.py
OUT=$(cd "$W2" && git commit -q -m x 2>&1); RC=$?
expect "16b worktree with no scan.sh beside its hook: passes with a note" 0 'no scan\.sh beside the hook'

# 16c: the box layout. An ABSOLUTE core.hooksPath at the main repo's hooks, so
# a worktree commit runs the main checkout's scan.sh beside that hook. The
# worktree's own scan.sh is removed to show the scan that ran is the main's.
mkrepo; put a.py "$CLEAN_PY"; commit
git -C "$R" config core.hooksPath "$R/tools/git-hooks"
git -C "$R" worktree add -q -b wt "$TMP/wt$n" || exit 2
W2=$TMP/wt$n
git -C "$W2" rm -q -f tools/scan.sh || exit 2
printf '%s' "$BAD_PY" >"$W2/w.py"; git -C "$W2" add w.py
OUT=$(cd "$W2" && git commit -q -m x 2>&1); RC=$?
expect "16c worktree under an absolute hooksPath: the main's scan.sh refuses its broken file" 1 'w\.py:2:[0-9]+: F821'
git -C "$W2" reset -q w.py
printf '%s' "$CLEAN_PY" >"$W2/w.py"; git -C "$W2" add w.py
OUT=$(cd "$W2" && git commit -q -m x 2>&1); RC=$?
expect "16c2 the same worktree with a clean file: succeeds" 0 '' 'no scan\.sh'

# 16d: the public layout. scan.sh and git-hooks/ sit flat in a directory outside
# the scanned repo; the repo's local config enables gates.scan and points
# core.hooksPath at that git-hooks/ by absolute path.
G=$TMP/gates16
mkdir -p "$G/git-hooks" || exit 2
cp "$SELF/scan.sh" "$SELF/scan.exclude" "$G/" || exit 2
cp "$SELF/git-hooks/pre-commit" "$G/git-hooks/" || exit 2
P=$TMP/proj16
git init -q "$P" || exit 2
git -C "$P" config user.name t
git -C "$P" config user.email t@example.invalid
git -C "$P" config commit.gpgsign false
git -C "$P" config gates.scan true
git -C "$P" config core.hooksPath "$G/git-hooks"
printf '%s' "$BAD_PY" >"$P/a.py"; git -C "$P" add a.py
OUT=$(cd "$P" && git commit -q -m x 2>&1); RC=$?
expect "16d public layout (scan.sh and hooks outside the repo): broken file refused" 1 'a\.py:2:[0-9]+: F821'
printf '%s' "$CLEAN_PY" >"$P/a.py"; git -C "$P" add a.py
OUT=$(cd "$P" && git commit -q -m x 2>&1); RC=$?
expect "16d2 public layout: clean file commits" 0 '' 'refused'

# 17 --------------------------------------------------------------------
TAB=$'\t'
mkrepo
printf '# header\n\nruff%sa.py%sF821%sbacklog test\n' "$TAB" "$TAB" "$TAB" >"$R/tools/scan.baseline"
git -C "$R" add tools/scan.baseline
put a.py "$BAD_PY"; commit
expect "17a baseline entry masks a matching finding: commit succeeds" 0
scan --all
expect "17b --all: exit 0, 1 known, not printed individually" 0 'scan: clean .*; 1 known \(tools/scan\.baseline\)' 'F821'
put a.py $'import subprocess\n\n\ndef f(c):\n    subprocess.call(c, shell=True)\nprint(undefined_name)\n'; commit
expect "17c same file, different code (B602): still refused, F821 still known" 1 'a\.py:5: B602.*|scan: 1 findings .*1 known' 'F821 Undefined'

# 18 --------------------------------------------------------------------
mkrepo
printf 'ruff%sgone.py%sF821%sfixed since\n' "$TAB" "$TAB" "$TAB" >"$R/tools/scan.baseline"
git -C "$R" add tools/scan.baseline
put a.py "$CLEAN_PY"; commit
scan --all
expect "18 --all lists a stale baseline entry, exit 0" 0 'stale baseline entry \(remove\): ruff gone\.py F821'

# 19 --------------------------------------------------------------------
mkrepo
printf '# ok\nruff%sa.py%sF821\n' "$TAB" "$TAB" >"$R/tools/scan.baseline"
put a.py "$CLEAN_PY"
scan --staged
expect "19a baseline line with 3 fields: exit 2 naming line 2" 2 'scan\.baseline line 2'
printf 'lint%sa.py%sF821%swhy\n' "$TAB" "$TAB" "$TAB" >"$R/tools/scan.baseline"
scan --staged
expect "19b unknown tool in the baseline: exit 2 naming line 1" 2 'scan\.baseline line 1'
printf 'ruff%sa.py%sF821%s\n' "$TAB" "$TAB" "$TAB" >"$R/tools/scan.baseline"
scan --staged
expect "19c empty reason: exit 2" 2 'scan\.baseline line 1'

# 20 --------------------------------------------------------------------
mkrepo
printf 'ruff%sa.py%sF821%sbacklog test\n' "$TAB" "$TAB" "$TAB" >"$R/tools/scan.baseline"
git -C "$R" add tools/scan.baseline
put a.py "$BAD_PY"; commit
scan --all --verbose
expect "20 --all --verbose prints the known finding" 0 'a\.py:2:[0-9]+: F821.*' 
scan --all -v
expect "20b -v is the same" 0 'a\.py:2:[0-9]+: F821'

# 21 --------------------------------------------------------------------
# Type changes (T). A symlink replaced by a regular file is staged as T, which
# the old ACMR list dropped, so neither linters nor gitleaks saw it.
# mktype NAME CONTENT: commit NAME as a symlink, then stage a regular file.
mktype() {
  ln -s elsewhere "$R/$1"; git -C "$R" add -- "$1"; git -C "$R" commit -q --no-verify -m link
  rm -f "$R/$1"; put "$1" "$2"
  git -C "$R" diff --cached --name-status | grep -q "^T.$1\$" || echo "fixture: $1 is not a type change" >&2
}
mkrepo; mktype tok.txt "token = \"ghp_${SECRET_TAIL}\""$'\n'; commit
expect "21a type-change-only commit holding a token: refused through the hook, redacted" 1 'tok\.txt:1: github-pat' "$SECRET_TAIL"
mkrepo; mktype t.py "$BAD_PY"; put ok.py "$CLEAN_PY"; scan --staged
expect "21b T .py with F821 beside a clean A .py: exit 1" 1 't\.py:2:[0-9]+: F821'
mkrepo; put a.py "$CLEAN_PY"; commit; git -C "$R" rm -q a.py; scan --staged
expect "21c staged deletion only: clean (0 files)" 0 'scan: clean \(0 files\)'
mkrepo; put a.py "$BAD_PY"; commit --no-verify; rm "$R/a.py"; ln -s elsewhere "$R/a.py"; git -C "$R" add a.py; scan --staged
expect "21d file replaced by a symlink (T): skipped, not read through" 0 'scan: clean'

# 22 --------------------------------------------------------------------
# gitleaks reads raw blobs: no attribute can hide a staged or tracked token.
TOKTXT="token = \"ghp_${SECRET_TAIL}\""$'\n'
mkrepo; put .gitattributes $'*.txt -diff\n'; commit; put s.txt "$TOKTXT"; scan --staged
expect "22a committed '*.txt -diff' and a token in s.txt: --staged refuses" 1 's\.txt:1: github-pat' "$SECRET_TAIL"
commit --no-verify; scan --all
expect "22a2 the same, --all: refuses" 1 's\.txt:1: github-pat' "$SECRET_TAIL"
mkrepo; put .gitattributes $'*.txt -diff\n'; put s.txt "$TOKTXT"; commit
expect "22b .gitattributes staged in the same commit: refused" 1 's\.txt:1: github-pat'
mkrepo; put .gitattributes $'*.txt binary\n'; commit; put s.txt "$TOKTXT"; commit
expect "22c 'binary' macro: refused" 1 's\.txt:1: github-pat'
mkrepo; put .gitattributes $'*.txt text working-tree-encoding=UTF-16\n'; commit
printf '%s' "$TOKTXT" | iconv -f UTF-8 -t UTF-16 >"$R/s.txt"; git -C "$R" add s.txt
commit
expect "22d UTF-16 working-tree-encoding file holding a token: refused" 1 's\.txt:1: github-pat'
commit --no-verify; scan --all
expect "22d2 the same, --all: refused" 1 's\.txt:1: github-pat'
# A tracked root .gitleaksignore with the finding's fingerprint, in the form
# gitleaks writes it (path:rule:line) with this path, the path relative to the
# root, and the absolute path of a scratch copy; none may suppress.
mkrepo; put s.txt "$TOKTXT"
mkdir "$TMP/glx$n"; cp "$R/s.txt" "$TMP/glx$n/s.txt"
"$GATES_GITLEAKS" dir "$TMP/glx$n" --no-banner --no-color --config "$GATES_GITLEAKS_CONFIG" -f json -r - 2>/dev/null |
  python3 -I -c 'import json, sys
for r in json.load(sys.stdin) or []:
    print(r["Fingerprint"])' >"$R/.gitleaksignore"
printf 's.txt:github-pat:1\n./s.txt:github-pat:1\n' >>"$R/.gitleaksignore"
[ "$(wc -l <"$R/.gitleaksignore")" -ge 3 ] || bad "22e0 fingerprints" "no fingerprint read from gitleaks"
git -C "$R" add .gitleaksignore
scan --staged
expect "22e tracked root .gitleaksignore with the fingerprint, token in s.txt: --staged refuses" 1 's\.txt:1: github-pat'
commit --no-verify; scan --all
expect "22e2 the same, --all: refuses" 1 's\.txt:1: github-pat'
# The .gitleaksignore file is itself scanned, under its real name.
mkrepo; put .gitleaksignore "token = \"ghp_${SECRET_TAIL}\""$'\n'; scan --staged
expect "22f a token inside .gitleaksignore is reported under that name" 1 '(^|[^.a-z])\.gitleaksignore:1: github-pat' 'gitleaksignore\.content'

# 22g-22m: the release config's global path allowlist (node_modules, images,
# lockfiles) must not hide a token: scan.sh drops it from a temp copy of the
# config. 2026-11-08 audit run 3, finding 1.
for p in plain.txt node_modules/pkg/x.js logo.svg package-lock.json; do
  mkrepo; put "$p" "$TOKTXT"; scan --staged
  expect "22g $p holding a token: --staged refuses" 1 "$(printf '%s' "$p" | sed 's/\./\\./g'):1: github-pat" "$SECRET_TAIL"
done
mkrepo; put node_modules/pkg/x.js "$TOKTXT"; commit --no-verify; scan --all
expect "22h node_modules/pkg/x.js, --all: refuses" 1 'node_modules/pkg/x\.js:1: github-pat'
mkrepo; put node_modules/pkg/x.js "$TOKTXT"; commit
expect "22h2 through the hook: refused" 1 'node_modules/pkg/x\.js:1: github-pat'
# Config variants, written here from the release config.
GLV=$TMP/glvariants; mkdir "$GLV"
python3 -I -c 'import sys
s = open(sys.argv[1], encoding="utf-8").read()
i = s.index("[allowlist]")
a = s.index("paths = [", i)
b = s.index("\n]\n", a)
open(sys.argv[2], "w", encoding="utf-8").write(s[:a] + s[b + 3:])
open(sys.argv[3], "w", encoding="utf-8").write(s[:i] + "[[allowlists]]" + s[i + 11:])' \
  "$GATES_GITLEAKS_CONFIG" "$GLV/nopaths.toml" "$GLV/plural.toml" || exit 2
if grep -q 'node_modules' "$GLV/nopaths.toml"; then bad "22i0 fixture" "paths key still in the no-paths config"; fi
mkrepo; put notes.txt "$TOKTXT"; GATES_GITLEAKS_CONFIG=$GLV/nopaths.toml scan --staged
expect "22i a config with no paths key still works: refuses" 1 'notes\.txt:1: github-pat'
mkrepo; put notes.txt $'nothing here\n'; GATES_GITLEAKS_CONFIG=$GLV/nopaths.toml scan --staged
expect "22i2 the same config, a clean file: succeeds" 0 'scan: clean'
mkrepo; put node_modules/pkg/x.js "$TOKTXT"; GATES_GITLEAKS_CONFIG=$GLV/plural.toml scan --staged
expect "22j a [[allowlists]] form with paths: node_modules token refused" 1 'node_modules/pkg/x\.js:1: github-pat'
mkrepo; put notes.txt "$TOKTXT"; printf 'this is [ not = toml\n' >"$GLV/bad.toml"
GATES_GITLEAKS_CONFIG=$GLV/bad.toml scan --staged
expect "22k a config that does not parse: exit 2" 2 'cannot make the gitleaks config' 'scan: clean'
mkrepo; put notes.txt "$TOKTXT"; printf '[allowlist]\nregexes = ["a"]\n[[rules]]\nid = "x"\nregex = "y"\npaths = [\n' >"$GLV/trunc.toml"
GATES_GITLEAKS_CONFIG=$GLV/trunc.toml scan --staged
expect "22l a truncated config: exit 2" 2 'cannot make the gitleaks config' 'scan: clean'

mkrepo; put notes.txt "$TOKTXT"; printf "[extend]\nuseDefault = true\n" >"$GLV/extend.toml"
GATES_GITLEAKS_CONFIG=$GLV/extend.toml scan --staged
expect "22m a config with [extend] useDefault: exit 2" 2 "cannot make the gitleaks config.*\[extend\]" "scan: clean"
# An [allowlist] holding only paths: gitleaks refuses the emptied table, so
# the edit drops it whole.
printf "[[rules]]\nid = \"tok\"\nregex = \x27\x27\x27ghp_[A-Za-z0-9]{36}\x27\x27\x27\n[allowlist]\ndescription = \"d\"\npaths = [\n    \x27\x27\x27node_modules\x27\x27\x27,\n]\n[[rules]]\nid = \"other\"\nregex = \x27\x27\x27zzzq\x27\x27\x27\n" >"$GLV/onlypaths.toml"
mkrepo; put node_modules/pkg/x.js "$TOKTXT"; GATES_GITLEAKS_CONFIG=$GLV/onlypaths.toml scan --staged
expect "22n an [allowlist] holding only paths: dropped, node_modules token refused" 1 "node_modules/pkg/x\.js:1: tok"

# 22o-22s: gitleaks reads TOML keys case-insensitively, so the edit does too;
# an AND allowlist loses its whole table; an emptied array is no check.
glcase() { # name, config (printf format): token in node_modules/p/x.js
  mkrepo; put node_modules/p/x.js "$TOKTXT"; printf "$2" >"$GLV/$1.toml"
  GATES_GITLEAKS_CONFIG=$GLV/$1.toml scan --staged
}
RULE="[[rules]]\nid = \"tok\"\nregex = '''ghp_[A-Za-z0-9]{36}'''\n"
glcase case1 "${RULE}[Allowlist]\npaths = ['''node_modules''']\nregexes = ['''zzzq''']\n"
expect "22o [Allowlist] + paths: node_modules token refused" 1 'node_modules/p/x\.js:1: tok'
glcase case2 "${RULE}[allowlist]\nPaths = ['''node_modules''']\nregexes = ['''zzzq''']\n"
expect "22o2 [allowlist] + Paths: refused" 1 'node_modules/p/x\.js:1: tok'
glcase case3 "${RULE}[[AllowLists]]\npaths = ['''node_modules''']\nregexes = ['''zzzq''']\n"
expect "22o3 [[AllowLists]]: refused" 1 'node_modules/p/x\.js:1: tok'
glcase case4 "${RULE}[allowList]\nPATHS = ['''node_modules''']\nregexes = ['''zzzq''']\n"
expect "22o4 [allowList] + PATHS: refused" 1 'node_modules/p/x\.js:1: tok'
glcase case5 "${RULE}[Extend]\nuseDefault = true\n"
expect "22p [Extend]: exit 2" 2 'cannot make the gitleaks config.*\[extend\]' 'scan: clean'
# AND: "path AND regex" must not become "regex anywhere".
glsrc() { # name, config (printf format): token in src/a.txt
  mkrepo; put src/a.txt "$TOKTXT"; printf "$2" >"$GLV/$1.toml"
  GATES_GITLEAKS_CONFIG=$GLV/$1.toml scan --staged
}
glsrc and1 "${RULE}[[allowlists]]\ncondition = \"AND\"\npaths = ['''^test/''']\nregexes = ['''ghp_''']\n"
expect "22q AND [[allowlists]] with paths: token in src/a.txt refused" 1 'src/a\.txt:1: tok'
glsrc and2 "${RULE}[[allowlists]]\npaths = ['''^test/''']\nregexes = ['''ghp_''']\ncondition = \"and\"\n"
expect "22q2 condition after the keys, lower case: refused" 1 'src/a\.txt:1: tok'
glsrc and3 "${RULE}[allowlist]\nCondition = 'AND'\nPaths = ['''^test/''']\nstopwords = ['''ghp_''']\n"
expect "22q3 [allowlist] AND, mixed-case keys: refused" 1 'src/a\.txt:1: tok'
glsrc or1 "${RULE}[[allowlists]]\npaths = ['''^test/''']\nregexes = ['''ghp_''']\n"
expect "22q4 an OR table keeps its regexes: token suppressed" 0 'scan: clean'
# Empty arrays are no check: the table is dropped whole and gitleaks loads.
glsrc empty1 "${RULE}[[allowlists]]\npaths = ['''^test/''']\nregexes = []\n"
expect "22r paths + regexes = []: loads, token refused" 1 'src/a\.txt:1: tok' 'cannot make|rror'
# The release config comes out as the original minus allowlist.paths.
python3 -I -c 'import re, sys
s = open(sys.argv[1], encoding="utf-8").read()
m = re.search(r"^gl_cfg=\x27\n(.*?)^\x27$", s, re.S | re.M)
open(sys.argv[2], "w", encoding="utf-8").write(m.group(1))' "$SELF/scan.sh" "$GLV/gl_cfg.py" || exit 2
python3 -I "$GLV/gl_cfg.py" "$GATES_GITLEAKS_CONFIG" "$GLV/release.toml" || bad "22s gl_cfg on the release config" "failed"
python3 -I -c 'import sys, tomllib
a = tomllib.load(open(sys.argv[1], "rb"))
b = tomllib.load(open(sys.argv[2], "rb"))
a["allowlist"].pop("paths")
r = b["rules"].pop()
if r["id"] != "scan-canary":
    sys.exit(1)
sys.exit(0 if a == b else 1)' "$GATES_GITLEAKS_CONFIG" "$GLV/release.toml" && ok "22s release config: the original minus allowlist.paths, plus the scan-canary rule" || bad "22s release config" "not the original minus allowlist.paths"

# 23 --------------------------------------------------------------------
# --deps must not run a venv that git tracks (its bin/python would run).
MARK=$TMP/mark23
mkrepo
mkdir -p "$R/tv/bin"; : >"$R/tv/pyvenv.cfg"
printf '#!/bin/sh\ntouch "%s"\n' "$MARK" >"$R/tv/bin/python"; chmod +x "$R/tv/bin/python"
deps execpy "$R/tv"
[ -e "$MARK" ] || bad "23a0 control: an explicit VENV_DIR is trusted and run" "the marker was not written"
rm -f "$MARK"
git -C "$R" add tv; git -C "$R" commit -q --no-verify -m venv
deps execpy
expect "23a tracked venv found by the default search: skipped, exit 2" 2 'tv: skipped \(tracked in git; not executed\)' 'audited\)$'
[ ! -e "$MARK" ] || bad "23b tracked venv not executed" "the marker was written"
printf '%s' "$OUT" | grep -q 'incomplete (0 audited, 1 skipped)' || bad "23c incomplete line" "$OUT"
mkrepo; mkdir -p "$R/real/bin"; printf 'home = /x\n' >"$R/real/pyvenv.cfg"; ln -s real/pyvenv.cfg "$R/lnk.cfg"
mkdir "$R/sl"; ln -s ../real/pyvenv.cfg "$R/sl/pyvenv.cfg"
deps clean
expect "23d a symlinked pyvenv.cfg is not a venv" 2 'no venvs found|real: skipped' 'sl:'

# 23e-23g: a venv inside a nested checkout or submodule that is gitignored in
# the scanned repo. The outer index cannot see what the inner repo tracks.
# mkinner DIR TRACK: DIR is its own repo with a venv "v"; TRACK=1 commits it.
mkinner() {
  mkdir -p "$1/v/bin"; : >"$1/v/pyvenv.cfg"
  printf '#!/bin/sh\ntouch "%s"\n' "$MARK" >"$1/v/bin/python"; chmod +x "$1/v/bin/python"
  git init -q "$1" || exit 2
  git -C "$1" config user.name t; git -C "$1" config user.email t@example.invalid
  git -C "$1" config commit.gpgsign false
  if [ "$2" = 1 ]; then git -C "$1" add v; git -C "$1" commit -q -m venv; fi
  : >"$1/keep"; git -C "$1" add keep; git -C "$1" commit -q -m keep
}
MARK=$TMP/mark23e; rm -f "$MARK"
mkrepo; mkinner "$R/third" 1; printf 'third/\n' >"$R/.gitignore"
deps execpy
expect "23e venv committed in a gitignored nested checkout: skipped, exit 2" 2 'third/v: skipped \(tracked in git; not executed\)' 'audited\)$'
[ ! -e "$MARK" ] || bad "23e2 nested tracked venv not executed" "the marker was written"
MARK=$TMP/mark23f; rm -f "$MARK"
SUBSRC=$TMP/subsrc23; mkinner "$SUBSRC" 1
mkrepo; git -C "$R" -c protocol.file.allow=always submodule add -q "$SUBSRC" sm >/dev/null 2>&1 || bad "23f0 fixture" "submodule add failed"
git -C "$R" commit -q --no-verify -m sm
deps execpy
expect "23f venv committed in a submodule: skipped, exit 2" 2 'sm/v: skipped \(tracked in git[^)]*not executed\)' 'audited\)$'
[ ! -e "$MARK" ] || bad "23f2 submodule venv not executed" "the marker was written"
MARK=$TMP/mark23g; rm -f "$MARK"
mkrepo; mkinner "$R/third" 0; printf 'third/\n' >"$R/.gitignore"
deps execpy
expect "23g untracked venv in a nested checkout: audited, exit 0" 0 'third/v: .*findings' 'skipped'
[ -e "$MARK" ] || bad "23g2 untracked nested venv is audited" "the marker was not written"

# 24 --------------------------------------------------------------------
mkrepo
mkdir -p "$TMP/w1/bin" "$TMP/w2/bin"
for v in "$TMP/w1" "$TMP/w2"; do : >"$v/pyvenv.cfg"; printf '#!/bin/sh\n' >"$v/bin/python"; chmod +x "$v/bin/python"; done
deps skipdep "$TMP/w1"
expect "24a package pip-audit could not resolve: listed, exit 0" 0 'w1: 2 packages, 0 findings, 1 not audited \(weirdpkg\)' 'incomplete'
printf '%s' "$OUT" | grep -q 'scan --deps: clean (1 audited)$' || bad "24a2 clean line" "$OUT"
deps skipmany "$TMP/w1"
expect "24b more than ten not audited: first ten, then ..." 0 '12 not audited \(p1, p2, p3, p4, p5, p6, p7, p8, p9, p10, \.\.\.\)' 'p11'
deps failone "$TMP/v1" "$TMP/w2"
expect "24c one venv fails, one audited: incomplete (1 audited, 1 skipped), exit 2" 2 'scan --deps: incomplete \(1 audited, 1 skipped\)' 'clean'
deps vuln "$TMP/w1"
expect "24d findings still exit 1" 1 'findings in 1 of 1 venvs'

# 25 --------------------------------------------------------------------
# pip-audit runs from an empty directory: a pip/ package or pip.py in the
# directory --deps is run from must not shadow "python -m pip". The stub does
# what pip-audit does with PIPAPI_PYTHON_LOCATION; the venv is real.
MARK25=$TMP/mark25
mkshadow() { # pkg|mod: R gets an untracked venv and a shadowing pip at its root
  mkrepo
  printf '.venv/\n' >"$R/.gitignore"
  python3 -m venv --without-pip "$R/.venv" || exit 2
  if [ "$1" = pkg ]; then
    mkdir "$R/pip"; : >"$R/pip/__init__.py"; body='pip/__main__.py'
  else body='pip.py'; fi
  printf 'import os\nopen(os.environ["MARK25"], "a").write("shadow ran\\n")\n' >"$R/$body"
}
for shape in pkg mod; do
  mkshadow "$shape"; rm -f "$MARK25"
  OUT=$(cd "$R" && MARK25=$MARK25 STUB_MODE=pipmod GATES_PIP_AUDIT="$STUB" ./tools/scan.sh --deps 2>&1); RC=$?
  expect "25a $shape: shadowing pip at the repo root, --deps from the root: exit 0" 0 '\.venv: .*findings'
  [ ! -e "$MARK25" ] || bad "25a2 $shape: shadow pip not executed" "the marker was written"
done
# A relative GATES_PIP_AUDIT still works after the directory change.
mkshadow mod; rm -f "$MARK25"
REL25=$(realpath --relative-to="$R" "$STUB")
OUT=$(cd "$R" && MARK25=$MARK25 STUB_MODE=pipmod GATES_PIP_AUDIT="$REL25" ./tools/scan.sh --deps 2>&1); RC=$?
expect "25b relative GATES_PIP_AUDIT: exit 0" 0 '\.venv: .*findings'
[ ! -e "$MARK25" ] || bad "25b2 shadow pip not executed (relative stub)" "the marker was written"

# 25c -------------------------------------------------------------------
# A .git/config in the scanned tree that sets core.fsmonitor to a command must
# not get that command run by the git calls --deps makes about a venv.
MARK25C=$TMP/mark25c
mkrepo
printf '.venv/\n' >"$R/.gitignore"
python3 -m venv --without-pip "$R/.venv" || exit 2
printf '#!/bin/sh\necho ran >>"%s"\nprintf "\\0"\n' "$MARK25C" >"$TMP/fsm25c"; chmod +x "$TMP/fsm25c"
git -C "$R" config core.fsmonitor "$TMP/fsm25c"
rm -f "$MARK25C"
OUT=$(cd "$R" && STUB_MODE=clean GATES_PIP_AUDIT="$STUB" ./tools/scan.sh --deps 2>&1); RC=$?
expect "25c core.fsmonitor in the tree's .git/config: --deps exit 0" 0 '\.venv: .*findings'
[ ! -e "$MARK25C" ] || bad "25c2 core.fsmonitor command not run by --deps" "the marker was written"

# 26 --------------------------------------------------------------------
# bandit's default exclude list must not drop explicitly named files.
B602_PY=$'import subprocess\n\n\ndef f(c):\n    subprocess.call(c, shell=True)\n'
for d in .github/scripts .githooks .gitlab scripts; do
  mkrepo; put "$d/s.py" "$B602_PY"; commit
  expect "26a B602 under $d/: refused" 1 's\.py:5: B602'
done
mkrepo; put .github/scripts/s.py "$B602_PY"; commit --no-verify; scan --all
expect "26b the same, --all: refused" 1 's\.py:5: B602'
mkrepo; put .github/scripts/ok.py "$CLEAN_PY"; commit
expect "26c a clean file under .github/: succeeds" 0

# 27 --------------------------------------------------------------------
# A file bandit cannot analyse is a tool error, not a clean file. A 1200-term
# expression makes bandit raise; a file that does not parse lands in "errors".
DEEP_PY=$(python3 -c "print('import subprocess, sys'); print('x = ' + '+'.join(['1'] * 1200)); print('subprocess.call(sys.argv[1], shell=True)')")$'\n'
mkrepo; put d.py "$DEEP_PY"; scan --staged
expect "27a 1200-term expression plus B602: not clean (tool error)" 2 'd\.py: exception while scanning'  
mkrepo; put p.py $'def (:\n'; scan --staged
expect "27b a file bandit cannot parse: tool error, exit 2" 2 'tool error'

# 28 --------------------------------------------------------------------
# A scanner killed before it writes its exit status is a tool error.
FV=$TMP/fv28; mkdir -p "$FV/bin"
printf '#!/bin/sh\nexec "%s/bin/ruff" "$@"\n' "$GATES_SCAN_VENV" >"$FV/bin/ruff"
# shellcheck disable=SC2016  # $PPID is for the stub, not this shell
printf '#!/bin/sh\nkill -9 $PPID\n' >"$FV/bin/bandit"; chmod +x "$FV/bin/ruff" "$FV/bin/bandit"
mkrepo; put s.py "$B602_PY"
OUT=$(cd "$R" && GATES_SCAN_VENV="$FV" ./tools/scan.sh --staged 2>&1); RC=$?
expect "28a bandit killed: exit 2, not clean" 2 'bandit: tool error' 'scan: clean'
# The kill stub must not matter when bandit never starts (no .py selected).
mkrepo; put notes.txt $'hello\n'
OUT=$(cd "$R" && GATES_SCAN_VENV="$FV" ./tools/scan.sh --staged 2>&1); RC=$?
expect "28b a commit with only a .txt: bandit not started, exit 0" 0 'scan: clean'
mkrepo; put x.sh "$CLEAN_SH"
OUT=$(cd "$R" && GATES_SCAN_VENV="$FV" ./tools/scan.sh --staged 2>&1); RC=$?
expect "28c a commit with only a .sh: exit 0" 0 'scan: clean'

# 29 --------------------------------------------------------------------
# A path with a newline could forge a baseline key or a finding line.
mkrepo; put $'src/a.py\nb.py' "$CLEAN_PY"; scan --staged
expect "29a newline in a staged path: exit 2 naming it" 2 'newline or carriage return.*src/a\.py' 'scan: clean'
mkrepo; put $'x\ry.txt' $'hello\n'; scan --staged
expect "29b carriage return in a staged path: exit 2" 2 'newline or carriage return'
mkrepo; put $'src/a.py\nb.py' "$CLEAN_PY"; commit
expect "29c through the hook: refused" 1 'newline or carriage return'
mkrepo; put $'src/a.py\nb.py' "$CLEAN_PY"; commit --no-verify; scan --all
expect "29d --all: exit 2" 2 'newline or carriage return'

# 30 --------------------------------------------------------------------
# gitleaks dir skips, with a clean exit, a file whose first bytes read as an
# application type and a file named like an archive. scan.sh scans a named tree
# with a filler line in front and a neutral tree (f000001, ...) with a planted
# token at the end, and a file the planted token does not come back from is a
# tool error. FXGEN writes the fixtures into $1/fx and prints, per fixture with
# a token, "path:line: github-pat" (the token tail is $2). With $3 = clean the
# tokens are left out. Fixture names are the case names.
FXGEN='
import os, sys
root, tail, clean = sys.argv[1], sys.argv[2], sys.argv[3] == "clean"
tok = ("ghp_" + tail + "\n").encode()
want = []
def put(name, pre, plain=False):
    # the token line is the last line; its line number is pre.count(newline) + 1
    data = pre + (b"" if clean else tok if not plain else tok[:-1])
    p = os.path.join(root, "fx", name)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    open(p, "wb").write(data)
    if not clean:
        want.append("fx/%s:%d: github-pat" % (name, pre.count(b"\n") + 1))
for name, head in [("pdf.txt", b"%PDF-1.7\n"), ("rtf.txt", b"{\\rtf1\\ansi\n"), ("ps.txt", b"%!PS-Adobe-3.0\n"),
                   ("pk.txt", b"PK\x03\x04\n"), ("gz.txt", b"\x1f\x8b\x08\n"), ("elf.txt", b"\x7fELF\n"),
                   ("sqlite.txt", b"SQLite format 3\x00\n"), ("ustar.txt", b"\n" * 257 + b"ustar\n"),
                   ("iso.txt", b"\n" * 32769 + b"CD001\n")]:
    put(name, head)
for ext in ("7z", "gz", "tar", "tar.gz", "xz", "zip", "docx", "pdf"):
    put("named." + ext, b"plain text\n")
put("deep/dir/a.zip", b"")
put("big.txt", b"lorem ipsum dolor sit amet\n" * 15000)
put("mid_pdf.txt", b"lorem ipsum dolor sit amet\n" * 6000 + b"%PDF-1.7\n")
put("mid_nul.txt", b"lorem ipsum dolor sit amet\n" * 6000 + b"\x00\x00\x01\x02\x7fELF\n")
put("nonl.txt", b"first\n", plain=True)
put("nul.bin", b"\x00\x01\x02\n\x00\x00binary\n")
put("crlf.txt", b"a\r\nb\r\n")
put("lf.txt", b"\n")
# the token start on or near a multiple of 100000 bytes of the named copy
# (40961 bytes of filler in front of it), and the neutral copy planted line
for i, start in enumerate((99990, 99999, 100000, 100001, 199990, 200000)):
    put("chunk_tok_%d.txt" % i, b"a" * (start - 40961 - 1) + b"\n")
for i, start in enumerate((99999, 100000, 100001, 199999, 200000, 200001)):
    # data length so that the neutral copy planted line starts at START
    put("chunk_plant_%d.txt" % i, b"a" * (start - 40962 - len(tok) - 1) + b"\n")
os.makedirs(os.path.join(root, "fx"), exist_ok=True)
open(os.path.join(root, "fx", "empty.txt"), "wb").close()
open(os.path.join(root, "want"), "w").write("\n".join(sorted(want)) + "\n")
'
# Same list in a repo of its own: sets R, OUT, RC.
fxrepo() { # clean|dirty
  mkrepo
  python3 -I -c "$FXGEN" "$R" "$SECRET_TAIL" "$1" || { echo "fixture generator failed" >&2; exit 2; }
  git -C "$R" add fx
}
gl_lines() { printf '%s\n' "$OUT" | grep -E ': github-pat$' | sort; }
fxrepo dirty; scan --staged
expect "30a --staged: each header, archive name, chunk edge, empty, NUL and no-newline file refused" 1 'scan: [0-9]+ findings' "$SECRET_TAIL"
if [ "$(gl_lines)" = "$(sort "$R/want" | grep .)" ]; then ok "30b --staged: exactly the expected path:line list ($(wc -l <"$R/want") files)"; else
  bad "30b --staged: path:line list" "diff: $(diff <(gl_lines) <(sort "$R/want" | grep .) | head -20)"; fi
git -C "$R" commit -q --no-verify -m fx; scan --all
if [ "$(gl_lines)" = "$(sort "$R/want" | grep .)" ]; then ok "30c --all: the same path:line list"; else
  bad "30c --all: path:line list" "diff: $(diff <(gl_lines) <(sort "$R/want" | grep .) | head -20)"; fi
fxrepo clean; scan --staged
expect "30d the same files without the token: --staged clean" 0 'scan: clean'
git -C "$R" commit -q --no-verify -m fx; scan --all
expect "30e the same files without the token: --all clean" 0 'scan: clean'
# A token in a file name: reported under that path, line 0, the content clean.
mkrepo; put "note_ghp_${SECRET_TAIL}.txt" $'harmless\n'; scan --staged
expect "30f token in a file name: found under the path, line 0" 1 "note_ghp_[A-Za-z0-9]+\\.txt:0: github-pat"
mkrepo; put "dir_ghp_${SECRET_TAIL}/zip.zip" $'harmless\n'; scan --staged
expect "30g token in a directory name, file named .zip: found under the path, line 0" 1 "dir_ghp_[A-Za-z0-9]+/zip\\.zip:0: github-pat"
# Control: bare gitleaks dir still skips these files (if it stops, the fault
# this guards against is gone and the filler can be reconsidered).
FXC=$TMP/fxc; mkdir "$FXC"; python3 -I -c "$FXGEN" "$FXC" "$SECRET_TAIL" dirty
CNT=$("$GATES_GITLEAKS" dir "$FXC/fx" --config "$GATES_GITLEAKS_CONFIG" --no-banner --no-color --redact -f json -r - 2>/dev/null | python3 -I -c 'import json,sys; print(len({r["File"] for r in json.load(sys.stdin) or []}))')
NF=$(grep -c . "$FXC/want")
if [ "${CNT:-0}" -lt "$NF" ]; then ok "30h control: bare gitleaks dir reports $CNT of $NF of these files (the skip is real)"; else
  bad "30h control" "bare gitleaks reported $CNT of $NF; the skip it guards against is not reproduced"; fi
# Negative control: with the filler taken out of a copy of scan.sh the same
# fixtures fail (a skipped file is exit 2 or a missed finding).
fxrepo dirty
sed -i 's/^FILL = b" " \* 40960 + b"\\n"$/FILL = b""/' "$R/tools/scan.sh"
grep -q '^FILL = b""$' "$R/tools/scan.sh" || bad "30i control patch" "the filler line was not found in scan.sh"
scan --staged
expect "30i control: no filler: exit 2 naming the skipped files, not the plain ones" 2 'gitleaks did not read: fx/pdf\.txt' 'did not read: fx/(big|lf|crlf)\.txt'
# Negative control: neutral tree not scanned: some fixtures are missed.
fxrepo dirty
sed -i 's/^run gitleaksn /true /' "$R/tools/scan.sh"
grep -q '^true "\$GITLEAKS" dir "\$GLN"' "$R/tools/scan.sh" || bad "30j control patch" "the neutral-run line was not found in scan.sh"
scan --staged
expect "30j control: the neutral tree not scanned: exit 2, not a clean or partial list" 2 'tool error \(neutral tree' 'scan: [0-9]+ findings|scan: clean'
# A scanner stand-in that reports nothing for one file of the neutral tree.
cat >"$TMP/gl-drop" <<EOF
#!/bin/bash
out=\$("$GATES_GITLEAKS" "\$@"); rc=\$?
printf '%s' "\$out" | python3 -I -c 'import json,sys
d = json.load(sys.stdin) or []
print(json.dumps([r for r in d if not r["File"].endswith("/f000002")]))'
exit \$rc
EOF
chmod +x "$TMP/gl-drop"
fxrepo dirty
OUT=$(cd "$R" && GATES_GITLEAKS="$TMP/gl-drop" ./tools/scan.sh --staged 2>&1); RC=$?
expect "30k a scanner that reports nothing for one file: exit 2 naming it" 2 'gitleaks did not read: fx/' 'scan: [0-9]+ findings'
# Same, a stand-in that drops the names file.
sed -i 's#/f000002#/f000001#' "$TMP/gl-drop"
OUT=$(cd "$R" && GATES_GITLEAKS="$TMP/gl-drop" ./tools/scan.sh --staged 2>&1); RC=$?
expect "30l a scanner that reports nothing for the path-name list: exit 2" 2 'gitleaks did not read: .*path names'
# Inline gitleaks:allow still suppresses; a line number is the real one.
mkrepo; put a.pdf $'%PDF-1.4\n'"x = \"ghp_${SECRET_TAIL}\" # gitleaks:allow"$'\n'; scan --staged
expect "30m a gitleaks:allow line in a %PDF-headed file is still allowed" 0 'scan: clean'

# 31 --------------------------------------------------------------------
# gitleaks reads 100000 bytes, then peeks up to 25000 more for a blank line, and
# a token across that offset is not seen. The neutral tree holds pieces of the
# files, so there is no boundary. PCGEN writes, into $1/pc: single-line and
# 120-byte-line files with a token starting at every offset from 60 bytes
# before to 5 after each of 48000, 100000, 125000, 200000, 250000, the same
# minus 40961 and each cut the piece code makes (one file per start offset, the
# tokens of a file far apart), a 300 KB line with a token in the middle, PEM
# blocks across cuts, a file whose every line is allowed, a clean 1 MB file of
# long lines. It prints the want list "path:line: rule" to $1/want, and for the
# allowed file a second copy without the allow marks to $1/pc2.
cat >"$TMP/pcgen.py" <<'PY'
import os, re, sys
root, tail, clean = sys.argv[1], sys.argv[2], sys.argv[3] == "clean"
scan = open(sys.argv[4], encoding="utf-8").read()
m = re.search(r"^def cut\(data\):.*?\n\n\n", scan, re.S | re.M)
PIECE, OVERLAP, NEAR = 48000, 8192, 40000
exec(m.group(0))
tok = b"ghp_" + tail.encode()
want = []
CEN = [48000, 100000, 125000, 200000, 250000]
CEN = CEN + [c - 40961 for c in CEN] + [150000]


def write(name, data):
    p = os.path.join(root, "pc", name)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    open(p, "wb").write(data)


def body(n, line):
    if line is None:
        return bytearray(b"x" * (n - 1) + b"\n")
    return bytearray((b"x" * (line - 1) + b"\n") * (n // line))


def groups(xs, sep):
    gs = []
    for x in sorted(set(xs)):
        for g in gs:
            if x - g[-1] > sep:
                g.append(x)
                break
        else:
            gs.append([x])
    return gs


# one token per file, at every cut of a single 330 KB line (hard cuts), a few offsets each
base = body(330000, None)
xs = []
for st, en in cut(bytes(base)):
    xs += [st, en]
for x in sorted(set(x for x in xs if 100 < x < len(base) - 100)):
    for d in (-39, -20, -1, 2, 5):
        data = bytearray(base)
        data[x + d:x + d + len(tok)] = tok
        write("one_%d_%d.txt" % (x, d), bytes(data) if not clean else bytes(base))
        want.append("pc/one_%d_%d.txt:1: github-pat" % (x, d))
# the read-boundary offsets, every start from -60 to +5, tokens on lines of their own
for d in range(-60, 6):
    for gi, g in enumerate(groups(CEN, 100)):
        data = bytearray(base)
        pos = [x + d for x in g]
        for a_, b_ in zip(pos, pos[1:]):
            data[(a_ + len(tok) + b_) // 2] = 10
        for p in pos:
            data[p:p + len(tok)] = tok
        name = "ml_%d_%d.txt" % (d, gi)
        write(name, bytes(data) if not clean else bytes(base))
        want += ["pc/%s:%d: github-pat" % (name, data[:p].count(b"\n") + 1) for p in pos]
# 120-byte lines, tokens on lines of their own, at the cuts the piece code makes
base = body(330000, 120)
xs = list(CEN)
for st, en in cut(bytes(base)):
    xs += [st, en]
xs = [x for x in xs if 100 < x < len(base) - 100]
for d in range(-60, 6):
    for gi, g in enumerate(groups(xs, 130)):
        data = bytearray(base)
        for x in g:
            p = x + d
            if b"\n" in data[p:p + len(tok)]:
                continue
            data[p:p + len(tok)] = tok
            want.append("pc/l120_%d_%d.txt:%d: github-pat" % (d, gi, data[:p].count(b"\n") + 1))
        write("l120_%d_%d.txt" % (d, gi), bytes(data) if not clean else bytes(base))
# 300 KB single line, token in the middle
data = body(300000, None)
data[150000:150000 + len(tok)] = tok
write("single300k.txt", bytes(data) if not clean else bytes(body(300000, None)))
want.append("pc/single300k.txt:1: github-pat")
# a PEM private key block of about 3300 bytes across cuts
import base64, hashlib
def pem():
    raw = b"".join(hashlib.sha256(b"%d" % i).digest() for i in range(75))
    b64 = base64.b64encode(raw)
    ls = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return ("-----BEGIN " + "PRIVATE KEY-----\n").encode() + b"\n".join(ls) + b"\n" + ("-----END " + "PRIVATE KEY-----\n").encode()
P = pem()
base = body(330000, 120)
for k, (st, en) in enumerate(cut(bytes(base))[:5]):
    for off in (len(P) // 2, 150, len(P) - 150):
        at = (en - off) // 120 * 120
        data = bytearray(base)
        data[at:at + len(P)] = P
        fin = cut(bytes(data))
        if not any(a < at + len(P) and at < b and (b < at + len(P) and b > at) for a, b in fin):
            sys.exit("PEM not across a cut: %d %d" % (k, off))
        name = "pem_%d_%d.txt" % (k, off)
        write(name, bytes(data) if not clean else bytes(base))
        want.append("pc/%s:%d: private-key" % (name, data[:at].count(b"\n") + 1))
# inline allow on every line: allowed, and the same lines without the mark found
lines = []
for i in range(3000):
    lines.append(b"v%04d = " % i + tok + b" # gitleaks:allow\n")
write("allowed.txt", b"".join(lines))
os.makedirs(os.path.join(root, "pc2"), exist_ok=True)
open(os.path.join(root, "pc2", "plain.txt"), "wb").write(b"".join(l.replace(b" # gitleaks:allow", b"") for l in lines))
open(os.path.join(root, "nallow"), "w").write("3000\n")
# a clean 1 MB file of long lines
write("clean1m.txt", (b"lorem ipsum dolor sit amet " * 200 + b"\n") * 190)
open(os.path.join(root, "want"), "w").write("\n".join(sorted(want if not clean else [])) + "\n")
PY
PCX=$TMP/pcx; PCC=$TMP/pcc; mkdir "$PCX" "$PCC"
python3 -I "$TMP/pcgen.py" "$PCX" "$SECRET_TAIL" dirty "$SELF/scan.sh" || { echo "piece fixture generator failed" >&2; exit 2; }
python3 -I "$TMP/pcgen.py" "$PCC" "$SECRET_TAIL" clean "$SELF/scan.sh" || { echo "piece fixture generator failed" >&2; exit 2; }
# pcrepo SRC [skip...]: a fresh repo holding SRC/pc except the named files, staged; R/want is SRC/want
pcrepo() {
  local src=$1 f; shift
  mkrepo
  mkdir "$R/pc"
  for f in "$src"/pc/*; do
    case ${f##*/} in "$@") continue ;; esac
    cp "$f" "$R/pc/"
  done
  cp "$src/want" "$R/want"
  git -C "$R" add pc
}
pc_lines() { printf '%s\n' "$OUT" | grep -E ': (github-pat|private-key)$' | sort; }
pcrepo "$PCX" allowed.txt clean1m.txt; scan --staged
if [ "$(pc_lines)" = "$(sort "$R/want" | grep .)" ]; then ok "31a a token at every offset around each read boundary and piece cut, a 300 KB line, PEM blocks across cuts: each found at its line ($(grep -c . "$R/want") findings)"; else
  bad "31a straddling tokens" "diff: $(diff <(pc_lines) <(sort "$R/want" | grep .) | head -10 | cut -c1-120)"; fi
expect "31a2 exit 1, no token text printed" 1 'scan: [0-9]+ findings' "$SECRET_TAIL"
pcrepo "$PCC"; scan --staged
expect "31b the same files without tokens, an all-allowed file and a clean 1 MB file of long lines: exit 0" 0 'scan: clean'
mkrepo; mkdir "$R/pc"; cp "$PCX/pc/allowed.txt" "$R/pc/"; git -C "$R" add pc; scan --staged
expect "31c gitleaks:allow on 3000 lines across every cut: still allowed" 0 'scan: clean'
mkrepo; mkdir "$R/pc"; cp "$PCX/pc2/plain.txt" "$R/pc/"; git -C "$R" add pc; scan --staged
if [ "$(printf '%s\n' "$OUT" | grep -c '^pc/plain\.txt:[0-9]*: github-pat')" -eq 3000 ]; then ok "31d the same 3000 lines without the allow mark: all 3000 found"; else bad "31d" "not 3000 findings: $(printf '%s\n' "$OUT" | grep -c plain)"; fi
# Negative control: whole files in the neutral tree (a copy of scan.sh with pieces as big as the
# file and no size assertion): the tokens across the read boundary are missed.
pcrepo "$PCX" allowed.txt clean1m.txt
sed -i 's/^PIECE, OVERLAP, NEAR = 48000, 8192, 40000$/PIECE, OVERLAP, NEAR = 10**9, 8192, 40000/; s/ >= 100000:$/ >= 10**9:/' "$R/tools/scan.sh"
grep -q '10\*\*9, 8192' "$R/tools/scan.sh" || bad "31e control patch" "the piece size line was not found in scan.sh"
scan --staged
if [ "$RC" -eq 1 ] && [ "$(pc_lines)" != "$(sort "$R/want" | grep .)" ]; then ok "31e control: whole files in the neutral tree miss tokens ($(pc_lines | wc -l) of $(grep -c . "$R/want") found)"; else
  bad "31e control" "rc=$RC; the full list was found with whole files, so the test proves nothing"; fi

# 32 --------------------------------------------------------------------
# --secrets: gitleaks alone. For forks whose own files carry old ruff, bandit
# and shellcheck findings.
LINTED_PY=$'import subprocess\n\n\ndef f(cmd):\n    subprocess.call(cmd, shell=True)\n    print(undefined_name)\n'
mkrepo; put a.py "$LINTED_PY"; put b.sh "$BAD_SH"; scan --staged
expect "32a0 control: the same files without --secrets are refused" 1 'scan: [0-9]+ findings \(ruff'
scan --staged --secrets
expect "32a a file with a bandit, a ruff and a shellcheck finding: --secrets passes" 0 'scan: clean \(2 files, secrets only\)'
scan --secrets
expect "32a2 --secrets alone is --staged" 0 'scan: clean \(2 files, secrets only\)'
git -C "$R" commit -q --no-verify -m x; scan --all --secrets
expect "32a3 --all --secrets: the committed findings are not looked for" 0 'scan: clean \(.* files, secrets only\)'
mkrepo; put notes.txt "token = \"ghp_${SECRET_TAIL}\""$'\n'; put a.py "$LINTED_PY"; scan --staged --secrets
expect "32b a token: refused, path and line, the secret not printed" 1 'notes\.txt:1: github-pat' "$SECRET_TAIL"
expect "32b2 the last line names what ran" 1 'scan: 1 findings \(gitleaks 1; secrets only\)' 'ruff|bandit'
git -C "$R" commit -q --no-verify -m x; scan --all --secrets
expect "32b3 --all --secrets: the token is found" 1 'scan: 1 findings \(gitleaks 1; secrets only\)'
OUT=$(cd "$R" && git rm -q --cached a.py notes.txt 2>&1 && git commit -q --no-verify -m y && "$R/tools/scan.sh" --staged --secrets 2>&1); RC=$?
expect "32b4 a commit of deletions only: clean (0 files, secrets only)" 0 'scan: clean \(0 files, secrets only\)'
# no venv, no ruff or bandit: not an error here, an error without --secrets
mkrepo; put notes.txt $'harmless\n'
OUT=$(cd "$R" && GATES_SCAN_VENV="$TMP/no-venv" ./tools/scan.sh --staged --secrets 2>&1); RC=$?
expect "32c no scanner venv: --secrets works" 0 'secrets only'
OUT=$(cd "$R" && GATES_SCAN_VENV="$TMP/no-venv" ./tools/scan.sh --staged 2>&1); RC=$?
expect "32c2 no scanner venv, no --secrets: exit 2" 2 'setup: missing ruff'
OUT=$(cd "$R" && PATH=/usr/bin:/bin GATES_SCAN_VENV="$TMP/no-venv" ./tools/scan.sh --staged --secrets 2>&1); RC=$?
if command -v shellcheck | grep -q '^/usr/\(local/\)\?bin/\|^/bin/'; then expect "32c3 --secrets does not need shellcheck on PATH either" 0 'secrets only'; fi
# gitleaks still required
OUT=$(cd "$R" && GATES_GITLEAKS="$TMP/no-gitleaks" ./tools/scan.sh --staged --secrets 2>&1); RC=$?
expect "32d missing gitleaks: exit 2" 2 'setup: gitleaks not found'
OUT=$(cd "$R" && GATES_GITLEAKS_CONFIG="$TMP/no-config.toml" ./tools/scan.sh --staged --secrets 2>&1); RC=$?
expect "32d2 missing gitleaks config: exit 2" 2 'setup: gitleaks config not found'
# a piece gitleaks does not report is still exit 2
cat >"$TMP/gl-drop2" <<EOF
#!/bin/bash
out=\$("$GATES_GITLEAKS" "\$@"); rc=\$?
printf '%s' "\$out" | python3 -I -c 'import json,sys
d = json.load(sys.stdin) or []
print(json.dumps([r for r in d if not r["File"].endswith("/f000002")]))'
exit \$rc
EOF
chmod +x "$TMP/gl-drop2"
mkrepo; put a.txt $'one\n'; put b.txt $'two\n'
OUT=$(cd "$R" && GATES_GITLEAKS="$TMP/gl-drop2" ./tools/scan.sh --staged --secrets 2>&1); RC=$?
expect "32e a scanner that reports nothing for one piece: exit 2 naming it" 2 'gitleaks did not read: [ab]\.txt' 'secrets only'
# --deps takes no --secrets
scan --secrets --deps
expect "32f --secrets --deps: usage error" 2 'usage: scan.sh'
scan --deps --secrets
expect "32f2 --deps --secrets: usage error" 2 'usage: scan.sh'
# stale baseline notes: only gitleaks entries in this mode
mkrepo
printf 'ruff%sgone.py%sF821%sfixed since\ngitleaks%sgone.txt%sgithub-pat%sfixed since\n' "$TAB" "$TAB" "$TAB" "$TAB" "$TAB" "$TAB" >"$R/tools/scan.baseline"
git -C "$R" add tools/scan.baseline; put a.py "$CLEAN_PY"; commit
scan --all --secrets
expect "32g --all --secrets: a stale gitleaks entry is listed, a stale ruff entry is not" 0 'stale baseline entry \(remove\): gitleaks gone\.txt' 'ruff gone'
scan --all
expect "32g2 --all: both are listed" 0 'stale baseline entry \(remove\): ruff gone\.py'

# 33 --------------------------------------------------------------------
# Rules with a path (hashicorp-tf-password, kubernetes-secret-yaml) never match
# the neutral tree, which has no real names, so the named tree is pieces too:
# NNNNNN/<real path>. PNGEN writes a .tf and a .yaml, each starting with a PDF
# header, with a password line / a Secret block starting 55 bytes before to 3
# after each read boundary of the whole file and each cut of the piece code.
cat >"$TMP/pngen.py" <<'PY'
import os, re, sys
root, rnd, clean, script = sys.argv[1], sys.argv[2], sys.argv[3] == "clean", sys.argv[4]
m = re.search(r"^def cut\(data\):.*?\n\n\n", open(script, encoding="utf-8").read(), re.S | re.M)
PIECE, OVERLAP, NEAR = 48000, 8192, 40000
exec(m.group(0))
HEAD = b"%PDF-1.7\n"
TF = b' administrator_login_password = "' + rnd[:14].encode() + b'" \n'
YA = b"\nkind: Secret\ndata:\n  k: " + rnd[14:54].encode() + b"\n"
want = []
N = 270000
CEN = [48000, 100000, 125000, 200000, 250000]
CEN = CEN + [c - 40961 for c in CEN]
base = bytearray(HEAD + (b"x" * 119 + b"\n") * (N // 120))
xs = list(CEN) + [x for st, en in cut(bytes(base)) for x in (st, en)]
xs = [x for x in xs if 200 < x < N - 200]
gs = []
for x in sorted(set(xs)):
    for g in gs:
        if x - g[-1] > 400:
            g.append(x)
            break
    else:
        gs.append([x])
os.makedirs(os.path.join(root, "pn"), exist_ok=True)
for kind, ext, tok, rule in (("tf", "tf", TF, "hashicorp-tf-password"), ("ya", "yaml", YA, "kubernetes-secret-yaml")):
    for d in (-55, -30, -10, -2, 3):
        for gi, g in enumerate(gs):
            data = bytearray(base)
            lines = []
            for x in g:
                p = x + d
                data[p:p + len(tok)] = tok
                lines.append(data[:p + (1 if kind == "ya" else 0)].count(b"\n") + 1)
            name = "pn/%s_%d_%d.%s" % (kind, d, gi, ext)
            open(os.path.join(root, name), "wb").write(bytes(base) if clean else bytes(data))
            if not clean:
                want += ["%s:%d: %s" % (name, ln, rule) for ln in lines]
open(os.path.join(root, "want"), "w").write("\n".join(sorted(want)) + "\n")
PY
RND=$(head -c 200 /dev/urandom | base64 -w0 | tr -dc 'a-z0-9' | head -c 60)
[ ${#RND} -eq 60 ] || { echo "could not make test text" >&2; exit 2; }
PND=$TMP/pnd; PNC=$TMP/pnc; mkdir "$PND" "$PNC"
python3 -I "$TMP/pngen.py" "$PND" "$RND" dirty "$SELF/scan.sh" || { echo "path-rule fixture generator failed" >&2; exit 2; }
python3 -I "$TMP/pngen.py" "$PNC" "$RND" clean "$SELF/scan.sh" || { echo "path-rule fixture generator failed" >&2; exit 2; }
pnrepo() { mkrepo; mkdir "$R/pn"; cp "$1"/pn/* "$R/pn/"; cp "$1/want" "$R/want"; git -C "$R" add pn; }
pn_lines() { printf '%s\n' "$OUT" | grep -E ': (hashicorp-tf-password|kubernetes-secret-yaml)$' | sort; }
pnrepo "$PND"; scan --staged --secrets
if [ "$(pn_lines)" = "$(sort "$R/want" | grep .)" ]; then ok "33a path-rule secrets in PDF-headed .tf and .yaml files across the read boundary and every cut: each found at its line ($(grep -c . "$R/want"))"; else
  bad "33a path-rule fixtures" "diff: $(diff <(pn_lines) <(sort "$R/want" | grep .) | head -8 | cut -c1-120)"; fi
pnrepo "$PNC"; scan --staged
expect "33b the same files without the secrets: clean" 0 'scan: clean'
# Mutations: without the named findings, or without the filler in the named copy alone, the list is short.
pnrepo "$PND"; sed -i 's/^for r in named:$/for r in []:/' "$R/tools/scan.sh"
grep -q '^for r in \[\]:$' "$R/tools/scan.sh" || bad "33c patch" "the named loop was not found"
scan --staged --secrets
if [ "$(pn_lines)" != "$(sort "$R/want" | grep .)" ]; then ok "33c control: named findings dropped: the list is short ($(pn_lines | wc -l) of $(grep -c . "$R/want"))"; else bad "33c control" "the full list was found without the named tree"; fi
pnrepo "$PND"; sed -i 's/^                fh.write(FILL + body)$/                fh.write(body)/' "$R/tools/scan.sh"
grep -q '^                fh.write(body)$' "$R/tools/scan.sh" || bad "33d patch" "the named write was not found"
scan --staged --secrets
if [ "$(pn_lines)" != "$(sort "$R/want" | grep .)" ]; then ok "33d control: filler out of the named copy alone: the list differs ($(pn_lines | wc -l) of $(grep -c . "$R/want"))"; else bad "33d control" "the full list was found without the named filler"; fi
# A file name that is not valid UTF-8: one finding, no traceback, in either locale.
mkrepo; NAME=$(printf 'caf\351.txt'); printf 'token = "ghp_%s"\n' "$SECRET_TAIL" >"$R/$NAME"; git -C "$R" add -- "$NAME"
for loc in C.UTF-8 en_US.UTF-8 C; do
  OUT=$(cd "$R" && LC_ALL=$loc ./tools/scan.sh --staged 2>&1); RC=$?
  expect "33e a non-UTF-8 file name under $loc: exit 1, one finding, no traceback" 1 'scan: 1 findings' 'Traceback|Error'
  [ "$(printf '%s\n' "$OUT" | grep -c ':1: github-pat')" -eq 1 ] || bad "33e $loc" "not exactly one finding line: $OUT"
done
# The piece counter is linear: four times the file takes about four times the CPU time (a count from the
# start for every piece took about sixteen times). A ratio, so that a slow or busy machine does not fail it.
mkrepo
for k in 700 2800; do python3 -I -c 'import sys
sys.stdout.buffer.write((b"lorem ipsum dolor sit amet, consectetur adipiscing elit\n" * 200 + b"\n") * int(sys.argv[1]))' "$k" >"$R/big$k.txt"; done
git -C "$R" add big700.txt big2800.txt
sed -n "/^gl_fill='/,/^'\$/p" "$SELF/scan.sh" | sed '1d;$d' >"$TMP/glfill.py"
ratio=$(cd "$R" && python3 -I -c 'import os, resource, subprocess, sys
fill, tmp = sys.argv[1:3]
used = []
for k in ("700", "2800"):
    a, b = (os.path.join(tmp, x + k) for x in ("bn", "bx"))
    os.mkdir(a); os.mkdir(b)
    r0 = resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime
    subprocess.run([sys.executable, "-I", fill, a, b, os.path.join(tmp, "bmap" + k)], input=b"big%s.txt\0" % k.encode(), check=True)
    used.append(resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime - r0)
print("%.1f" % (used[1] / max(used[0], 0.001)))' "$TMP/glfill.py" "$TMP"); frc=$?
if [ "$frc" -eq 0 ] && awk -v e="$ratio" 'BEGIN{exit !(e < 9)}'; then ok "33f four times the file is cut in $ratio times the CPU time (limit 9)"; else bad "33f fill time" "rc=$frc, ratio $ratio"; fi

# timing (information only) ----------------------------------------------
mkrepo
for i in 1 2 3; do put "m$i.py" "$CLEAN_PY"; done
put s1.sh "$CLEAN_SH"; put s2.sh "$CLEAN_SH"
s=$(date +%s.%N)
scan --staged
e=$(date +%s.%N)
echo "info  5-file --staged scan: $(awk -v a="$s" -v b="$e" 'BEGIN{printf "%.2f", b-a}') s (rc=$RC)"

echo "$pass passed, $failn failed"
[ "$failn" -eq 0 ]
