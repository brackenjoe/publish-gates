#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Joe Fernandez
#
# Code scanner: ruff, bandit, shellcheck and gitleaks over the files of a
# commit or of the whole index, and pip-audit over the Python venvs.
#
#   scan.sh [--staged]                  default; what git-hooks/pre-commit runs
#   scan.sh --all [-v|--verbose]        every tracked file (the whole index);
#                                       -v also prints the known findings
#   scan.sh --deps [VENV_DIR...]        pip-audit the venvs (needs network)
#   scan.sh [--staged|--all] --secrets  gitleaks alone: the linters (ruff,
#                                       bandit, shell lint) are not started and
#                                       need not exist (a missing gitleaks is
#                                       still exit 2); everything below about
#                                       gitleaks holds. The last line ends
#                                       "secrets only". Baseline notes for the
#                                       other tools are not printed. Not with
#                                       --deps.
#
# Exit 0 clean, 1 findings, 2 usage or setup error (a tool or config missing,
# a scanner that started and left no exit status, gitleaks did not read a file
# (see below), or a bandit run that did
# not analyse every selected .py; under --deps any venv skipped; a selected
# path whose name holds a newline or carriage return).
#
# --staged and --all are offline. They scan the INDEX content, not the working
# tree, so a partly staged file is judged as it will be committed, and nothing
# is written into the repo. --staged covers added, copied, modified, renamed and
# type-changed paths (not deletions); a commit that only deletes files is clean
# (0 files). For the linters the selected paths are exported with git
# checkout-index into a temp dir. Paths in scan.exclude (beside this script)
# are dropped first.
#   Python: *.py, or no extension and a shebang naming python.
#   Shell:  *.sh, or no extension and a shebang ending in sh, bash or dash.
#   ruff        --isolated, only E9,F63,F7,F82 (syntax errors, undefined names)
#   bandit      medium and higher severity and confidence. Run with -f json and
#               an exclude that matches nothing (bandit's default exclude list
#               would otherwise drop explicitly named files under .github/,
#               .githooks/, .gitlab/ and the like). The JSON is turned into
#               PATH:LINE: CODE [SEVERITY] message lines. It is a tool error
#               (exit 2), not a clean run, if the JSON does not parse, bandit
#               reports any entry in "errors" (a file it could not parse or
#               analyse), or a selected .py is missing from its "metrics".
#   Shell lint  shellcheck --norc, warning and higher
#   gitleaks    every staged (--staged) or selected (--all) file, not only py
#               and sh; always the config beside the binary and --redact (a
#               .gitleaks.toml in the scanned tree would otherwise replace the
#               rules). The config's global path allowlist (the paths key of
#               [allowlist] and of any top-level [[allowlists]]: node_modules,
#               lockfiles, images, vendor/ and the like) is dropped from a temp
#               copy, so every selected file is read; [[rules.allowlists]] and
#               the other global keys stay. The copy is checked with tomllib; if
#               that fails, or the config cannot be read, it is exit 2. It runs
#               "gitleaks dir" over trees of the RAW blob of each path, read
#               with git cat-file from the index. No .gitattributes filter,
#               working-tree-encoding or -diff attribute applies, so none can
#               hide content from it. Symlinks and gitlinks are not copied.
#               Whole files are scanned, not only the added lines, so a secret
#               already sitting in a modified file is reported; that is
#               intended. Under --staged every staged path is read, so
#               scan.exclude does not apply to it and it runs even when every
#               staged path is excluded; under --all scan.exclude is honoured.
#               Findings are reported under the repo path, and a found secret
#               is never printed, except one in a file NAME, whose path is
#               printed. Checked against gitleaks 8.30.1: dir mode reads a
#               .gitleaksignore only from the source root (and from its working
#               directory, -i); a .gitleaksignore in a subdirectory and a
#               .gitleaks.toml anywhere in the source are not read, and no file
#               sits at the root of a tree here (each is under a numbered
#               directory), so none is honoured. -i points at a file that does
#               not exist. Fingerprints carry the temp path, which no tracked
#               file can match.
#               gitleaks dir skips, silently and with a clean exit, a file
#               whose first bytes read as an application type (%PDF, {\rtf1,
#               %!PS, PK, gzip, ELF, sqlite, ustar at byte 257, CD001 at byte
#               32769) even when it is plain text, and a file named .7z .gz
#               .tar .tar.gz .xz or .zip whatever it holds; and it misses a
#               token across its read boundary (it reads 100000 bytes, then
#               peeks 25000 more for a blank line). So each file is cut into
#               pieces (gl_fill: at most 48000 bytes, overlapping by 8192 or
#               more, cut at a newline when one is near, so a gitleaks:allow
#               stays on its token line), each after a filler line of 40 KiB of
#               spaces, and gitleaks runs twice, in parallel, over the same
#               pieces; the findings are the union, deduplicated by path, line
#               and rule, with real lines (so the baseline and inline
#               suppression work as before):
#                 named tree    NNNNNN/<real path>: the rules that have a path
#                               (terraform, yaml) see the real name. A piece
#                               of an archive-named file is skipped here.
#                 neutral tree  fNNNNNN: each piece ends in a planted token
#                               that the scan-canary rule (appended to the
#                               config copy) finds, plus a piece list of the
#                               path names, so a secret in a file name is
#                               found (reported under the path, line 0). A
#                               file that itself holds scancanary_ and 20
#                               letters or digits is reported as scan-canary.
#               Every neutral piece must be reported on its planted line, which
#               is never printed; one that is not was not read: tool error
#               (exit 2) naming the file. Because that copy has no path, the
#               path allowlists of a rule do not hold: a token in a file the
#               rule would skip by path is reported. A rule's content
#               allowlists stay. Not found: an encoded secret is not reliably
#               found (gitleaks decodes some base64), nor a compressed or
#               split one, nor one longer than 8 KB across a cut. Temp space:
#               about 5 times the size of the files scanned (two trees, 40 KiB
#               of filler a piece), more for many small files.
# Every linter ignores config files in the scanned tree (pyproject.toml,
# ruff.toml, .shellcheckrc, .bandit). The only suppressions are the tools' own
# comments: # noqa: CODE, # nosec BNNN, # shellcheck disable=SCNNNN, and
# gitleaks:allow. Each needs a reason comment beside it.
#
# Known findings: scan.baseline (beside this script) lists findings that
# exist already, one per line: TOOL<TAB>PATH<TAB>CODE<TAB>REASON (see the file).
# A finding whose (tool, path, code) matches an entry is known: not printed, not
# counted, exit stays 0. There are no line numbers, so a NEW finding with the
# same code in the same file is masked too; accept that, and prefer an inline
# suppression with a reason for anything new. --all also lists entries that
# matched nothing as stale (informational, exit unchanged). A malformed baseline
# line is exit 2 naming the line number.
#
# --deps audits each venv's installed packages. Default list: every directory
# holding pyvenv.cfg under the top level of the repository the command is run
# in (git rev-parse --show-toplevel from the current directory; outside a
# repository it is exit 2 asking for VENV_DIR arguments). Labelled third-party when it sits
# in this script's directory (except its own .venv-scan; checked-out trees live
# beside the scanner), else ours. pip, setuptools and wheel findings are
# "venv tooling": printed, but do not make the exit 1. A venv whose audit
# fails (no network, pip-audit error, unparsable output), has no bin/python, or
# is tracked in git is skipped, not a finding. pip-audit runs from an empty
# temporary directory with PYTHONSAFEPATH=1, so a pip/ or pip.py in the current
# directory cannot shadow pip. A venv with tracked files is
# never executed (its bin/python would run), unless named as a VENV_DIR argument,
# which is trusted. A pyvenv.cfg that is not a regular file is not a venv.
# A package pip-audit could not resolve (skip_reason) is reported per venv as
# "K not audited (names)" and does not change the exit. Exit 1 on findings;
# else exit 2 if any venv was skipped ("incomplete (M audited, S skipped)");
# else 0 ("clean (M audited)"). So 0 means every venv was audited.
#
# Tools (resolved, never installed). DIR is this script's directory inside the
# main checkout (MAIN/REL, where REL is the script's path from its worktree top;
# empty when the script sits at the top):
#   GATES_SCAN_VENV           default DIR/.venv-scan (ruff, bandit, pip-audit);
#                             rebuild: python3 -m venv DIR/.venv-scan &&
#                             DIR/.venv-scan/bin/pip install -r
#                             DIR/scan-requirements.txt
#   GATES_GITLEAKS            default DIR/gitleaks/gitleaks
#   GATES_GITLEAKS_CONFIG     default DIR/gitleaks-config.toml when that file is there (the
#                             release's config with rules added or tightened, kept beside
#                             this script), else DIR/gitleaks/gitleaks.toml
#   GATES_PIP_AUDIT           default the venv's bin/pip-audit
#   the shellcheck binary comes from PATH
# MAIN is the main checkout, found from this script's own directory so a
# worktree resolves to the same tools.
set -uo pipefail

SELF=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
MAIN=$SELF
REL=''
# Inside a git hook GIT_DIR and friends are set and would make git answer for
# the commit's repo (or for $SELF itself) instead of for this script's own.
selfgit() { env -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_COMMON_DIR git -C "$SELF" "$@"; }
if TOPSELF=$(selfgit rev-parse --show-toplevel 2>/dev/null); then
  [ "$SELF" = "$TOPSELF" ] || REL=${SELF#"$TOPSELF"/}
  MAIN=$(dirname "$(selfgit rev-parse --path-format=absolute --git-common-dir 2>/dev/null)")
  [ -d "$MAIN/$REL" ] || { MAIN=$SELF; REL=''; }
fi
DIR=$MAIN${REL:+/$REL}
SCAN_VENV=${GATES_SCAN_VENV:-$DIR/.venv-scan}
GITLEAKS=${GATES_GITLEAKS:-$DIR/gitleaks/gitleaks}
GL_DEFAULT=$DIR/gitleaks/gitleaks.toml
[ -f "$DIR/gitleaks-config.toml" ] && GL_DEFAULT=$DIR/gitleaks-config.toml
GL_CONFIG=${GATES_GITLEAKS_CONFIG:-$GL_DEFAULT}
REBUILD="python3 -m venv $DIR/.venv-scan && $DIR/.venv-scan/bin/pip install -r $DIR/scan-requirements.txt"

die() { echo "scan: $*" >&2; exit 2; }

USAGE="usage: scan.sh [--staged | --all [-v|--verbose]] [--secrets] | --deps [VENV_DIR...]"
mode=staged
verbose=0
secrets=0
if [ "${1:-}" = --deps ]; then
  mode=deps; shift
  for arg in "$@"; do [ "$arg" != --secrets ] || die "$USAGE"; done
else
  for arg in "$@"; do
    case $arg in
    --staged) mode=staged ;;
    --all) mode=all ;;
    -v | --verbose) verbose=1 ;;
    --secrets) secrets=1 ;;
    *) die "$USAGE" ;;
    esac
  done
fi

# ---------------------------------------------------------------- --deps
if [ "$mode" = deps ]; then
  PIP_AUDIT=${GATES_PIP_AUDIT:-$SCAN_VENV/bin/pip-audit}
  [ -x "$PIP_AUDIT" ] || die "setup: pip-audit not found at $PIP_AUDIT; rebuild the scanner venv: $REBUILD"
  # Absolute: pip-audit runs from another directory below.
  case $PIP_AUDIT in /*) ;; *) PIP_AUDIT=$(cd "$(dirname "$PIP_AUDIT")" && pwd -P)/$(basename "$PIP_AUDIT") ;; esac
  command -v python3 >/dev/null || die "setup: python3 not found on PATH"
  venvs=()
  explicit=0
  SEARCH=$(git rev-parse --show-toplevel 2>/dev/null) || SEARCH=''
  if [ $# -gt 0 ]; then
    venvs=("$@"); explicit=1
  else
    [ -n "$SEARCH" ] || die "--deps: not inside a git repository; pass VENV_DIR arguments"
    while IFS= read -r -d '' cfg; do
      venvs+=("$(dirname "$cfg")")
    done < <(find "$SEARCH" \( -name node_modules -o -name .git \) -prune -o -type f -name pyvenv.cfg -print0 2>/dev/null | sort -z)
  fi
  [ ${#venvs[@]} -gt 0 ] || die "no venvs found under $SEARCH"

  parser='
import json, sys
label, path = sys.argv[1], sys.argv[2]
try:
    data = json.load(sys.stdin)
    deps = data["dependencies"]
except Exception:
    sys.exit(3)
TOOLING = {"pip", "setuptools", "wheel"}
real, tool, seen_r, seen_t, noaud = [], [], set(), set(), []
for d in deps:
    name = str(d.get("name", "?"))
    if d.get("skip_reason"):
        noaud.append(name)
    for v in d.get("vulns") or []:
        vid = str(v.get("id", "?"))
        fix = ", ".join(v.get("fix_versions") or []) or "none"
        item = "%s %s %s, fix %s" % (name, d.get("version", "?"), vid, fix)
        if name.lower().replace("_", "-") in TOOLING:
            if vid not in seen_t:
                seen_t.add(vid); tool.append(item)
        elif vid not in seen_r:
            seen_r.add(vid); real.append(item)
line = "[%s] %s: %d packages, %d findings" % (label, path, len(deps), len(real))
if noaud:
    line += ", %d not audited (%s%s)" % (len(noaud), ", ".join(noaud[:10]), ", ..." if len(noaud) > 10 else "")
if tool:
    line += " (+%d tooling: %s)" % (len(tool), "; ".join(tool))
print(line)
for item in real:
    print("    " + item)
sys.exit(10 if real else 0)
'
  # venv_tracked ABS: 0 untracked, 1 tracked, 2 git could not tell (the caller
  # treats it as tracked). Asks the outer repo, then the repository that holds
  # the venv itself (a nested checkout or submodule the outer index cannot
  # see). Any nonzero exit or stderr from git is "could not tell". The trees
  # are not ours, so every call turns core.fsmonitor off: a copied .git/config
  # could otherwise name a command for git to run.
  venv_tracked() {
    local abs=$1 gerr top out rc
    gerr=$(mktemp) || return 2
    gq() { env -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_COMMON_DIR LC_ALL=C git -c core.fsmonitor=false "$@" 2>"$gerr"; }
    out=$(gq -C "$SEARCH" ls-files -- ":(literal)$abs"); rc=$?
    if [ $rc -ne 0 ] || [ -s "$gerr" ]; then rm -f "$gerr"; return 2; fi
    if [ -n "$out" ]; then rm -f "$gerr"; return 1; fi
    top=$(gq -C "$abs" rev-parse --show-toplevel); rc=$?
    if [ $rc -ne 0 ]; then
      if grep -q '^fatal: not a git repository' "$gerr"; then rm -f "$gerr"; return 0; fi
      rm -f "$gerr"; return 2
    fi
    if [ -s "$gerr" ] || [ -z "$top" ]; then rm -f "$gerr"; return 2; fi
    out=$(gq -C "$abs" ls-files -- .); rc=$?
    if [ $rc -ne 0 ] || [ -s "$gerr" ]; then rm -f "$gerr"; return 2; fi
    rm -f "$gerr"
    [ -n "$out" ] && return 1
    return 0
  }
  AUDCWD=$(mktemp -d) || die "mktemp failed"
  trap 'rm -rf "$AUDCWD"' EXIT
  nfind=0; nskip=0; naud=0
  for v in "${venvs[@]}"; do
    v=${v%/}
    abs=$(cd "$v" 2>/dev/null && pwd) || { echo "$v: skipped (no such directory)"; nskip=$((nskip + 1)); continue; }
    rel=$abs
    label=ours
    if [ -n "$SEARCH" ] && [ "${abs#"$SEARCH"/}" != "$abs" ]; then
      rel=${abs#"$SEARCH"/}
    elif [ "${abs#"$MAIN"/}" != "$abs" ]; then
      rel=${abs#"$MAIN"/}
    fi
    case $abs in
    "$DIR/.venv-scan") ;;
    "$DIR"/*) label=third-party ;;
    esac
    if [ "$explicit" -eq 0 ]; then
      venv_tracked "$abs"
      case $? in
      0) ;;
      1) echo "$rel: skipped (tracked in git; not executed)"; nskip=$((nskip + 1)); continue ;;
      *) echo "$rel: skipped (tracked in git, or git could not tell; not executed)"; nskip=$((nskip + 1)); continue ;;
      esac
    fi
    if [ ! -x "$abs/bin/python" ]; then
      echo "$rel: skipped (no bin/python)"; nskip=$((nskip + 1)); continue
    fi
    errf=$(mktemp) || die "mktemp failed"
    json=$(cd "$AUDCWD" && PYTHONSAFEPATH=1 PIPAPI_PYTHON_LOCATION="$abs/bin/python" timeout 180 "$PIP_AUDIT" --progress-spinner off -f json 2>"$errf")
    rc=$?
    out=$(printf '%s' "$json" | python3 -I -c "$parser" "$label" "$rel" 2>/dev/null)
    prc=$?
    if [ $prc -ne 0 ] && [ $prc -ne 10 ]; then
      reason=$(grep -v '^[[:space:]]*$' "$errf" | tail -n1 | cut -c1-160)
      echo "$rel: skipped (${reason:-pip-audit exit $rc, no usable output})"
      nskip=$((nskip + 1))
    else
      printf '%s\n' "$out"
      naud=$((naud + 1))
      [ $prc -eq 10 ] && nfind=$((nfind + 1))
    fi
    rm -f "$errf"
  done
  if [ $nfind -gt 0 ]; then
    echo "scan --deps: findings in $nfind of ${#venvs[@]} venvs ($nskip skipped)"
    exit 1
  fi
  if [ $nskip -gt 0 ]; then
    echo "scan --deps: incomplete ($naud audited, $nskip skipped)"
    exit 2
  fi
  echo "scan --deps: clean ($naud audited)"
  exit 0
fi

# ------------------------------------------------------ --staged and --all
missing=()
if [ "$secrets" -eq 0 ]; then
  [ -x "$SCAN_VENV/bin/ruff" ] || missing+=("ruff ($SCAN_VENV/bin/ruff)")
  [ -x "$SCAN_VENV/bin/bandit" ] || missing+=("bandit ($SCAN_VENV/bin/bandit)")
  if [ ${#missing[@]} -gt 0 ]; then
    die "setup: missing ${missing[*]}; rebuild the scanner venv: $REBUILD"
  fi
  command -v shellcheck >/dev/null || die "setup: shellcheck not on PATH; see the publish-gates README, Setup"
fi
command -v python3 >/dev/null || die "setup: python3 not on PATH"
[ -x "$GITLEAKS" ] || die "setup: gitleaks not found at $GITLEAKS; see the publish-gates README, Setup"
[ -f "$GL_CONFIG" ] || die "setup: gitleaks config not found at $GL_CONFIG; see the publish-gates README, Setup"
RUFF=$SCAN_VENV/bin/ruff
BANDIT=$SCAN_VENV/bin/bandit

TOP=$(git rev-parse --show-toplevel 2>/dev/null) || die "not inside a git repository"
cd "$TOP" || die "cannot enter $TOP"

excludes=()
if [ -f "$SELF/scan.exclude" ]; then
  while IFS= read -r line || [ -n "$line" ]; do
    case $line in '' | '#'*) continue ;; esac
    excludes+=("$line")
  done <"$SELF/scan.exclude"
fi

declare -A bl=() hits=()
baseorder=()
if [ -f "$SELF/scan.baseline" ]; then
  ln=0
  while IFS= read -r line || [ -n "$line" ]; do
    ln=$((ln + 1))
    case $line in '' | '#'*) continue ;; esac
    tabs=${line//[^$'\t']/}
    [ ${#tabs} -eq 3 ] || die "scan.baseline line $ln: want TOOL<TAB>PATH<TAB>CODE<TAB>REASON"
    t=${line%%$'\t'*}; rest=${line#*$'\t'}
    pth=${rest%%$'\t'*}; rest=${rest#*$'\t'}
    cde=${rest%%$'\t'*}; why=${rest#*$'\t'}
    case $t in ruff | bandit | shellcheck | gitleaks) ;; *) die "scan.baseline line $ln: unknown tool '$t'" ;; esac
    [ -n "$pth" ] && [ -n "$cde" ] && [ -n "${why// /}" ] || die "scan.baseline line $ln: empty PATH, CODE or REASON"
    key=$t$'\t'$pth$'\t'$cde
    bl[$key]=1; hits[$key]=0; baseorder+=("$key")
  done <"$SELF/scan.baseline"
fi

all=()
if [ "$mode" = staged ]; then
  while IFS= read -r -d '' p; do all+=("$p"); done < <(git diff --cached --name-only --diff-filter=ACMRT -z)
else
  while IFS= read -r -d '' p; do all+=("$p"); done < <(git ls-files -z)
fi

# The baseline key and the finding lines are newline-delimited; a path with a
# newline or CR could forge a key, so refuse it outright.
for p in "${all[@]}"; do
  case $p in
  *$'\n'* | *$'\r'*) die "path contains a newline or carriage return: $(printf '%q' "$p")" ;;
  esac
done

files=()
for p in "${all[@]}"; do
  skip=0
  for g in "${excludes[@]}"; do
    # shellcheck disable=SC2053  # the glob is meant to be a pattern
    if [[ $p == $g ]]; then skip=1; break; fi
  done
  [ $skip -eq 1 ] || files+=("$p")
done

so=''
[ "$secrets" -eq 0 ] || so=', secrets only'
# Under --staged gitleaks reads every staged path and ignores scan.exclude, so
# the early exit is only for a commit that holds nothing but deletions. Under
# --all gitleaks reads files[], which honours the exclude list.
if [ "$mode" = staged ]; then
  if git diff --cached --quiet --diff-filter=d; then
    echo "scan: clean (0 files${so})"
    exit 0
  fi
elif [ ${#files[@]} -eq 0 ]; then
  echo "scan: clean (0 files${so})"
  exit 0
fi

TMP=$(mktemp -d) || die "mktemp failed"
trap 'rm -rf "$TMP"' EXIT
W=$TMP/w
mkdir "$W" || die "mkdir failed"
if [ ${#files[@]} -gt 0 ] && [ "$secrets" -eq 0 ]; then
  printf '%s\0' "${files[@]}" | git checkout-index --prefix="$W/" -z --stdin || die "could not export the index"
fi

# Fills the gitleaks trees: stdin is the NUL-separated path list, argv the
# named tree, the neutral tree and the map file. Blobs come from the index
# (stage 0) through git cat-file, so no attribute, filter or encoding touches
# them; symlinks and gitlinks are left out.
# gitleaks dir skips, silently and with a clean exit, a file whose first bytes
# read as an application type (a %PDF header, RTF, PostScript, PK, gzip, ELF,
# sqlite, ustar at byte 257, CD001 at byte 32769), whatever the file really
# holds, and a file named like an archive (.zip .gz .tar .7z .xz). It also
# misses a token across its read boundary: it reads 100000 bytes, then peeks
# up to 25000 more for a blank line and ends the fragment there if it finds
# none. So each file is cut into PIECES of at most 48000 bytes content,
# overlapping by at least 8192 (a string up to 8 KB is whole in one), cut at a
# newline when one is in reach (so an inline gitleaks:allow stays on its token
# line), hard otherwise; an empty file is one empty piece. Each piece is
# written twice, after a filler line of 40 KiB of spaces (it covers every
# signature offset up to 32769), so that filler and piece are under one read:
#   named tree    NNNNNN/<real path>, NNNNNN the piece number. The path rules
#                 of the config, and the path allowlists of a rule, see the
#                 real name. A piece of an archive-named file is skipped here.
#   neutral tree  fNNNNNN, the same piece, then a newline and a last line
#                 holding a planted token. No name can make gitleaks skip it,
#                 and every piece must be reported on its planted line, so a
#                 skipped one is a tool error. The path names, one per line,
#                 are cut the same way (neutral only), so a secret in a file
#                 name is found.
#   map file      name NUL planted line NUL newlines before the piece NUL real
#                 path NUL, per piece (an empty path is a piece of the names).
# The planted line matches scan-canary, a rule gl_cfg appends to the config
# copy (so the control does not depend on which rules the config holds).
gl_fill='
import os, subprocess, sys, tempfile
dst, ndst, mapf = sys.argv[1:4]
FILL = b" " * 40960 + b"\n"
PIECE, OVERLAP, NEAR = 48000, 8192, 40000
PLANT = b"planted = " + b"scancanary_" + b"Zq7Xv2Kp9Lm4Wn8Rt3Yb6" + b"\n"


def cut(data):
    # (start, end) of the pieces: PIECE bytes at most, each starting OVERLAP
    # bytes or more before the end of the one before, at a newline when one
    # is in reach. Each step moves start forward: when there is more to cut,
    # e is at least s + NEAR + 1, so e - OVERLAP > s.
    n, s, out = len(data), 0, []
    while True:
        e = min(s + PIECE, n)
        if e < n:
            i = data.rfind(b"\n", s + NEAR, e)
            if i >= 0:
                e = i + 1
        out.append((s, e))
        if e >= n:
            return out
        lim = e - OVERLAP
        i = data.rfind(b"\n", s, lim)
        s = i + 1 if i >= 0 else lim


paths = [p for p in sys.stdin.buffer.read().split(b"\0") if p]
ls = subprocess.run(["git", "ls-files", "-s", "-z"], stdout=subprocess.PIPE, check=True).stdout
index = {}
for ent in ls.split(b"\0"):
    if not ent:
        continue
    meta, _, path = ent.partition(b"\t")
    mode, sha, stage = meta.split()
    if stage == b"0":
        index[path] = (mode, sha)
todo = []
for p in paths:
    ent = index.get(p)
    if ent and ent[0] in (b"100644", b"100755"):
        todo.append((p, ent[1]))
FL = FILL.count(b"\n")
mp = [b"#fill\0%d\0" % FL + b"0\0\0"]
cnt = [0]


def piece(data, real):
    before, last = 0, 0
    for st, en in cut(data):
        before += data.count(b"\n", last, st)
        last = st
        body = data[st:en]
        if len(FILL) + len(body) + 1 + len(PLANT) >= 100000:
            sys.exit(1)
        cnt[0] += 1
        num = b"%06d" % cnt[0]
        with open(os.path.join(os.fsencode(ndst), b"f" + num), "wb") as fh:
            fh.write(FILL + body + b"\n" + PLANT)
        if real:
            out = os.path.join(os.fsencode(dst), num, real)
            os.makedirs(os.path.dirname(out), exist_ok=True)
            with open(out, "wb") as fh:
                fh.write(FILL + body)
        mp.append(b"f" + num + b"\0%d\0%d\0" % (FL + 2 + body.count(b"\n"), before) + real + b"\0")


names = b"\n".join(paths)
open(mapf + ".names", "wb").write(names)
if paths:
    piece(names, b"")
if todo:
    with tempfile.TemporaryFile() as req, tempfile.TemporaryFile() as resp:
        for _, sha in todo:
            req.write(sha + b"\n")
        req.seek(0)
        subprocess.run(["git", "cat-file", "--batch"], stdin=req, stdout=resp, check=True)
        resp.seek(0)
        for p, sha in todo:
            head = resp.readline().split()
            if len(head) != 3 or head[1] != b"blob":
                sys.exit(1)
            size = int(head[2])
            data = resp.read(size)
            resp.read(1)
            piece(data, p)
open(mapf, "wb").write(b"".join(mp))
'
# Writes a copy of the gitleaks config ($1 to $2) without the paths key of the
# global allowlist: [allowlist] and every top-level [[allowlists]] table. The
# release config skips node_modules, lockfiles, images and the like by path,
# so a token staged there would never be read. [[rules.allowlists]] and every
# other key (regexes, stopwords, commits) stay. A line-based edit that follows
# the table headers and skips strings, arrays and comments; tomllib then parses
# the result and checks no top-level allowlist still has paths. Any failure
# (no tomllib, unreadable or unparsable config) is a non-zero exit.
gl_cfg='
import re, sys, tomllib

DQ = chr(34)
QUOTES = chr(34) + chr(39)
src = open(sys.argv[1], "rb").read().decode("utf-8")
n = len(src)


def skip_str(i):
    # i is at a quote character; returns the index after the string.
    q = src[i]
    if src.startswith(q * 3, i):
        j = i + 3
        while j < n:
            if q == DQ and src[j] == "\\":
                j += 2
                continue
            if src.startswith(q * 3, j):
                j += 3
                while j < n and src[j] == q:
                    j += 1
                return j
            j += 1
        raise ValueError("unterminated string")
    j = i + 1
    while j < n:
        c = src[j]
        if c == "\n":
            raise ValueError("unterminated string")
        if q == DQ and c == "\\":
            j += 2
            continue
        if c == q:
            return j + 1
        j += 1
    raise ValueError("unterminated string")


def skip_value(i):
    # i is at the first character of a value; returns the index after it.
    if src[i] in QUOTES:
        return skip_str(i)
    if src[i] not in "[{":
        while i < n and src[i] not in "\n#":
            i += 1
        return i
    depth = 0
    while i < n:
        c = src[i]
        if c in QUOTES:
            i = skip_str(i)
            continue
        if c == "#":
            while i < n and src[i] != "\n":
                i += 1
            continue
        if c in "[{":
            depth += 1
        elif c in "]}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    raise ValueError("unterminated array")


def eol(i):
    while i < n and src[i] != "\n":
        i += 1
    return i


cuts = []
recs = []
rec = None
table = ""
i = 0
while i < n:
    while i < n and src[i] in " \t\r":
        i += 1
    if i >= n:
        break
    c = src[i]
    if c == "\n":
        i += 1
    elif c == "#":
        i = eol(i)
    elif c == "[":
        e = eol(i)
        m = re.match(r"(\[\[?)\s*([^\]]*?)\s*\]\]?\s*(#.*)?$", src[i:e].rstrip())
        if not m:
            raise ValueError("unreadable table header")
        name = re.sub(r"\s+", "", m.group(2)).lower()
        table = name + ("[]" if m.group(1) == "[[" else "")
        if rec is not None:
            rec["he"] = i
        rec = None
        if table in ("allowlist", "allowlists[]"):
            rec = {"hs": i, "he": n, "checks": False, "and": False, "paths": False}
            recs.append(rec)
        i = e
    else:
        k0 = i
        while i < n and src[i] != "=" and src[i] != "\n":
            i += 1
        if i >= n or src[i] != "=":
            raise ValueError("unreadable key")
        key = src[k0:i].strip().strip(QUOTES).lower()
        i += 1
        while i < n and src[i] in " \t":
            i += 1
        if i >= n or src[i] == "\n":
            raise ValueError("missing value")
        v1 = skip_value(i)
        e = eol(v1)
        if rec is not None and key in ("commits", "regexes", "stopwords"):
            # only a non-empty array counts as a check
            if len(tomllib.loads("x = " + src[i:v1]).get("x") or []) > 0:
                rec["checks"] = True
        if rec is not None and key == "condition":
            rec["and"] = src[i:v1].strip().strip(QUOTES).lower() == "and"
        if rec is not None and key == "paths":
            rec["paths"] = True
            cuts.append((k0, e))
        i = e

# gitleaks refuses an allowlist table with no check left, so one that held
# only paths is dropped whole. An AND table with paths is dropped whole too:
# without paths, "path AND regex" would become "regex anywhere".
for r in recs:
    if (r["and"] and r["paths"]) or not r["checks"]:
        cuts = [c for c in cuts if not r["hs"] <= c[0] < r["he"]]
        cuts.append((r["hs"], r["he"]))
cuts.sort()
out = src
for a, b in reversed(cuts):
    out = out[:a] + out[b:]

out += "\n[[rules]]\nid = " + DQ + "scan-canary" + DQ + "\nregex = " + chr(39) * 3 + "scancanary_[A-Za-z0-9]{20}" + chr(39) * 3 + "\n"
cfg = tomllib.loads(out)
tops = []
for k, v in cfg.items():
    k = k.lower()
    if k == "extend":
        raise ValueError("an [extend] would pull the base config allowlist back in")
    if k == "allowlist" or k == "allowlists":
        if k == "allowlist" and isinstance(v, dict):
            tops.append(v)
        elif k == "allowlists" and isinstance(v, list):
            tops.extend(t for t in v if isinstance(t, dict))
        else:
            raise ValueError("unexpected allowlist form")
for t in tops:
    if any(k.lower() == "paths" for k in t):
        raise ValueError("a global paths key remains")
open(sys.argv[2], "w", encoding="utf-8").write(out)
'
# Turns the two gitleaks reports into "path:line: rule" lines, the union
# deduplicated by (path, line, rule). argv: named tree, neutral tree, map
# file, named report, neutral report. Both trees start with the filler, whose
# line count (first map record) is taken off every reported line; a piece
# adds the newlines before it. The real path comes from the map through the
# piece number (the directory of a named file, the name of a neutral one),
# never from the path gitleaks prints, so a name that is not valid UTF-8 is
# one finding. A finding of the scan-canary rule on a neutral piece's planted
# line is the control, not a finding, and is never printed (any other rule on
# that line is dropped); a piece with no such finding was not read: exit 3,
# naming its file. A finding in the path names is reported under the path it
# names, line 0. Output is bytes, the paths as they are.
gl_parse='
import json, sys
nroot, xroot = sys.argv[1].rstrip("/") + "/", sys.argv[2].rstrip("/") + "/"
try:
    ent = open(sys.argv[3], "rb").read().split(b"\0")
    plant = {}
    for i in range(0, len(ent) - 3, 4):
        plant[ent[i].decode()] = (int(ent[i + 1]), int(ent[i + 2]), ent[i + 3].decode("utf-8", "surrogateescape"))
    fl = plant.pop("#fill", (1,))[0]
    plist = open(sys.argv[3] + ".names", "rb").read().split(b"\n")
    named = json.load(open(sys.argv[4])) or []
    neutral = json.load(open(sys.argv[5])) or []
except Exception as e:
    sys.stderr.write("unusable gitleaks output: %r\n" % (e,))
    sys.exit(3)
out, seen, planted = [], set(), set()
def add(f, line, rule):
    k = (f, line, rule)
    if k not in seen:
        seen.add(k)
        out.append("%s:%s: %s" % k)
for r in named:
    f = r["File"]
    if f.startswith(nroot):
        f = f[len(nroot):]
    key = "f" + f.split("/", 1)[0]
    if key not in plant or not plant[key][2]:
        sys.stderr.write("unexpected file in the named tree: %s\n" % f.encode("ascii", "replace").decode())
        sys.exit(3)
    pl, nl, real = plant[key]
    add(real, max(r["StartLine"] - fl, 1) + nl, r["RuleID"])
for r in neutral:
    f = r["File"]
    if f.startswith(xroot):
        f = f[len(xroot):]
    if f not in plant:
        sys.stderr.write("unexpected file in the neutral tree: %s\n" % f)
        sys.exit(3)
    pl, nl, real = plant[f]
    if r["StartLine"] == pl:
        if r["RuleID"] == "scan-canary":
            planted.add(f)
    elif real == "":
        add(plist[r["StartLine"] - fl + nl - 1].decode("utf-8", "surrogateescape"), 0, r["RuleID"])
    else:
        add(real, max(r["StartLine"] - fl, 1) + nl, r["RuleID"])
missing = sorted({(plant[f][2] or "(the list of path names)") for f in plant if f not in planted})
if missing:
    for m in missing:
        sys.stderr.buffer.write(b"gitleaks did not read: " + m.encode("utf-8", "surrogateescape") + b"\n")
    sys.exit(3)
if out:
    sys.stdout.buffer.write(("\n".join(out) + "\n").encode("utf-8", "surrogateescape"))
'

py=(); sh=()
re_py='^#!.*python'
re_sh='^#!.*[/ ](sh|bash|dash)([[:space:]].*)?$'
for p in "${files[@]}"; do
  [ "$secrets" -eq 0 ] || break
  f=$W/$p
  [ -f "$f" ] && [ ! -L "$f" ] || continue
  base=${p##*/}
  case $base in
  *.py) py+=("$p"); continue ;;
  *.sh) sh+=("$p"); continue ;;
  *.*) continue ;;
  esac
  first=''
  IFS= read -r first <"$f" 2>/dev/null || true
  first=${first%$'\r'}
  if [[ $first =~ $re_py ]]; then py+=("$p")
  elif [[ $first =~ $re_sh ]]; then sh+=("$p")
  fi
done

# Each linter runs in $W (cwd), writes to $TMP/NAME.out and NAME.err, and its
# exit status to NAME.rc. They run in parallel.
run() { # name, command...
  local n=$1; shift
  : >"$TMP/$n.started"
  ( cd "$W" && "$@" >"$TMP/$n.out" 2>"$TMP/$n.err"; echo $? >"$TMP/$n.rc" ) &
}
if [ ${#py[@]} -gt 0 ]; then
  run ruff "$RUFF" check --isolated --no-cache --select E9,F63,F7,F82 --output-format concise -- "${py[@]}"
  # -x with a path that matches nothing: the default exclude list otherwise
  # drops explicitly named files (.github/, .githooks/, ...), silently.
  run bandit "$BANDIT" -q -ll -ii -f json -x /nonexistent/scan-sh-no-exclude -- "${py[@]}"
  printf '%s\0' "${py[@]}" >"$TMP/py.list"
fi
if [ ${#sh[@]} -gt 0 ]; then
  run shellcheck shellcheck --norc -S warning -f gcc -- "${sh[@]}"
fi
# gitleaks reads two separate trees of raw blobs, the named one and the neutral
# one (see gl_fill and the header).
GLDIR=$TMP/gl
GLN=$TMP/gln
mkdir "$GLDIR" "$GLN" || die "mkdir failed"
: >"$TMP/gl.map"; : >"$TMP/gl.map.names"
if [ "$mode" = staged ]; then glpaths=("${all[@]}"); else glpaths=("${files[@]}"); fi
if [ ${#glpaths[@]} -gt 0 ]; then
  printf '%s\0' "${glpaths[@]}" | python3 -I -c "$gl_fill" "$GLDIR" "$GLN" "$TMP/gl.map" || die "could not read the index blobs for gitleaks"
fi
python3 -I -c "$gl_cfg" "$GL_CONFIG" "$TMP/gl.toml" >/dev/null 2>"$TMP/gl.cerr" ||
  die "setup: cannot make the gitleaks config without its global path allowlist from $GL_CONFIG (needs python 3.11+ tomllib; an [extend] table is refused): $(tail -n 1 "$TMP/gl.cerr")"
run gitleaks "$GITLEAKS" dir "$GLDIR" --redact --no-banner --no-color --config "$TMP/gl.toml" --gitleaks-ignore-path "$TMP/no-gitleaksignore" -f json -r -
run gitleaksn "$GITLEAKS" dir "$GLN" --redact --no-banner --no-color --config "$TMP/gl.toml" --gitleaks-ignore-path "$TMP/no-gitleaksignore" -f json -r -
wait

# Bandit JSON to finding lines on stdout. argv[1] is the NUL-separated list of
# the .py paths that were selected. Exit 3 (nothing trusted) if the JSON does
# not parse, "errors" is non-empty, or a selected path is missing from
# "metrics" (an analysed file always has an entry, even a clean one).
bandit_parse='
import json, os, sys
try:
    d = json.load(sys.stdin)
    errs = d["errors"]
    metrics = d["metrics"]
    results = d["results"]
    want = [p for p in open(sys.argv[1], "rb").read().decode("utf-8", "surrogateescape").split("\0") if p]
    seen = {os.path.normpath(k) for k in metrics if k != "_totals"}
    problems = ["%s: %s" % (e.get("filename"), e.get("reason")) for e in errs]
    problems += ["%s: not analysed" % p for p in want if os.path.normpath(p) not in seen]
    if problems:
        for x in problems:
            sys.stderr.write(x + "\n")
        sys.exit(3)
    for r in results:
        msg = " ".join(str(r["issue_text"]).split())
        print("%s:%s: %s [%s] %s" % (os.path.normpath(r["filename"]), r["line_number"], r["test_id"], r["issue_severity"], msg))
except SystemExit:
    raise
except Exception as e:
    sys.stderr.write("unusable bandit output: %r\n" % (e,))
    sys.exit(3)
'

total=0; toolerr=0; known=0
declare -A cnt=([ruff]=0 [bandit]=0 [shellcheck]=0 [gitleaks]=0)
re_ruff='^(.+):[0-9]+:[0-9]+: ([^ :]+)'
re_bandit='^(.+):[0-9]+: (B[0-9]+) '
re_sc='^(.+):[0-9]+:[0-9]+: .*\[(SC[0-9]+)\]$'
re_gl='^(.+):[0-9]+: (.+)$'
for n in ruff bandit shellcheck gitleaks; do
  if [ ! -f "$TMP/$n.rc" ]; then
    if [ -f "$TMP/$n.started" ]; then
      echo "== $n: tool error (started, no exit status: killed?) ==" >&2
      cat "$TMP/$n.out" "$TMP/$n.err" 2>/dev/null >&2
      toolerr=1
    fi
    continue
  fi
  rc=$(cat "$TMP/$n.rc")
  case $n in
  ruff | shellcheck) lines=$(grep -E '^.+:[0-9]+:[0-9]+: ' "$TMP/$n.out") ;;
  bandit)
    if ! lines=$(python3 -I -c "$bandit_parse" "$TMP/py.list" <"$TMP/$n.out" 2>"$TMP/bandit.perr"); then
      echo "== bandit: tool error (exit $rc; output not trusted) ==" >&2
      cat "$TMP/bandit.perr" "$TMP/$n.err" >&2
      toolerr=1
      continue
    fi
    ;;
  gitleaks)
    rcn=''
    [ ! -f "$TMP/gitleaksn.rc" ] || rcn=$(cat "$TMP/gitleaksn.rc")
    case $rcn in
    0 | 1) ;;
    *)
      echo "== gitleaks: tool error (neutral tree: exit ${rcn:-none}) ==" >&2
      cat "$TMP/gitleaksn.out" "$TMP/gitleaksn.err" 2>/dev/null >&2
      toolerr=1
      continue
      ;;
    esac
    if ! lines=$(python3 -I -c "$gl_parse" "$GLDIR" "$GLN" "$TMP/gl.map" "$TMP/gitleaks.out" "$TMP/gitleaksn.out" 2>"$TMP/gl.perr"); then
      echo "== gitleaks: tool error (a file was not read, or the output is unusable) ==" >&2
      cat "$TMP/gl.perr" >&2
      toolerr=1
      continue
    fi
    ;;
  esac
  k=0
  [ -n "$lines" ] && k=$(printf '%s\n' "$lines" | wc -l)
  if [ "$rc" -ne 0 ] && [ "$k" -eq 0 ]; then
    echo "== $n: tool error (exit $rc) ==" >&2
    cat "$TMP/$n.out" "$TMP/$n.err" >&2
    toolerr=1
    continue
  fi
  new_lines=(); known_lines=()
  while IFS= read -r l; do
    [ -n "$l" ] || continue
    case $n in ruff) re=$re_ruff ;; bandit) re=$re_bandit ;; shellcheck) re=$re_sc ;; gitleaks) re=$re_gl ;; esac
    key=''
    if [[ $l =~ $re ]]; then
      code=${BASH_REMATCH[2]}
      key=$n$'\t'${BASH_REMATCH[1]}$'\t'$code
    fi
    if [ -n "$key" ] && [ -n "${bl[$key]:-}" ]; then
      hits[$key]=$((hits[$key] + 1)); known_lines+=("$l")
    else
      new_lines+=("$l")
    fi
  done <<<"$lines"
  known=$((known + ${#known_lines[@]}))
  if [ ${#new_lines[@]} -gt 0 ]; then
    echo "== $n =="
    printf '%s\n' "${new_lines[@]}"
  fi
  if [ "$verbose" -eq 1 ] && [ ${#known_lines[@]} -gt 0 ]; then
    echo "== $n (known) =="
    printf '%s\n' "${known_lines[@]}"
  fi
  cnt[$n]=${#new_lines[@]}
  total=$((total + ${#new_lines[@]}))
done

[ $toolerr -eq 0 ] || exit 2
if [ "$mode" = all ]; then
  for key in "${baseorder[@]}"; do
    [ "${hits[$key]}" -eq 0 ] || continue
    IFS=$'\t' read -r t pth cde <<<"$key"
    [ "$secrets" -eq 0 ] || [ "$t" = gitleaks ] || continue
    echo "stale baseline entry (remove): $t $pth $cde"
  done
fi
suffix=''
[ $known -eq 0 ] || suffix="; $known known (${REL:+$REL/}scan.baseline)"
if [ $total -gt 0 ]; then
  if [ "$secrets" -eq 1 ]; then
    echo "scan: $total findings (gitleaks ${cnt[gitleaks]}; secrets only)$suffix"
  else
    echo "scan: $total findings (ruff ${cnt[ruff]}, bandit ${cnt[bandit]}, shellcheck ${cnt[shellcheck]}, gitleaks ${cnt[gitleaks]})$suffix"
  fi
  exit 1
fi
if [ "$secrets" -eq 1 ]; then
  echo "scan: clean (${#files[@]} files${so})$suffix"
  exit 0
fi
echo "scan: clean (${#files[@]} files)$suffix"
exit 0
