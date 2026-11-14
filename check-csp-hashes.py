#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Joe Fernandez
"""Static check that every inline script of a site is allowed by its CSP hashes.

    python3 -I check-csp-hashes.py DIR
    python3 -I check-csp-hashes.py --selftest

DIR is a site's public/ directory (Cloudflare Workers static assets / Pages
`_headers` format). No browser, standard library only, read-only.

For each DIR/*.html it finds the inline executable scripts (<script> with no
src and no type, or a JavaScript or module type; application/ld+json and other
data blocks are skipped), hashes the exact text between <script ...> and
</script> the way CSP does (base64 of the UTF-8 bytes' digest), and requires
that hash in the source list of every Content-Security-Policy the page's
_headers blocks give it. The list is read as CSP Level 3 does for a <script>
element: the first present of script-src-elem, script-src, default-src (a page
no policy governs, or a policy with none of the three, is not checked). Hash
sources 'sha256-', 'sha384-' and 'sha512-' are accepted, the name in any case
and the digest in base64 or base64url, as CSP3 compares them. Nonces are not
read (a static site has no per-response nonce), so a directive with only
nonces, or only 'unsafe-inline', reports every script STALE: the safe
direction. Each script reports the first policy it fails, so after a fix a
second policy on the same page may still fail. It also fails on an on*=
attribute or a javascript: URL on every page, which a hash-only policy
without 'unsafe-hashes' blocks. A hash that no page's script matches, in a
directive that governs <script>, is printed as info and does not fail; hashes
in a directive another overrides are not read.

_headers forms understood: `#` comment lines, blank lines, a path line at
column 0 (`/*`, `/`, an exact path, or a prefix ending `/*`), then indented
`Name: value` lines. Anything else (placeholders, `!` detach lines, a header
before any path, a path with a splat in the middle) is exit 2, not a guess.
`/x` also governs x.html, and `/` governs index.html, as the asset handler
serves them.

Output: one line per problem. Exit 0 clean, 1 a problem, 2 usage, unreadable
or unparsed _headers.
"""
import base64
import hashlib
import os
import re
import sys
import tempfile

JS_TYPES = {"", "text/javascript", "application/javascript", "application/x-javascript",
            "text/ecmascript", "application/ecmascript", "text/jscript", "module"}
URL_ATTRS = {"href", "src", "action", "formaction", "xlink:href", "data", "poster", "srcset"}


class HeadersError(Exception):
    pass


def parse_headers(text):
    """-> list of (pattern, [csp policy strings]) in file order."""
    blocks = []
    cur = None
    for n, raw in enumerate(text.splitlines(), 1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if raw[0] not in " \t":
            pat = raw.strip()
            if not pat.startswith("/"):
                raise HeadersError("line %d: path pattern %r is not a path starting with /" % (n, pat))
            if ":" in pat or re.search(r"\s", pat):
                raise HeadersError("line %d: path pattern %r (placeholder, host or space) not understood" % (n, pat))
            if "*" in pat and not (pat == "/*" or (pat.endswith("/*") and "*" not in pat[:-1])):
                raise HeadersError("line %d: splat in path pattern %r not understood" % (n, pat))
            cur = (pat, [])
            blocks.append(cur)
            continue
        line = raw.strip()
        if cur is None:
            raise HeadersError("line %d: header line before any path line" % n)
        if line.startswith("!"):
            raise HeadersError("line %d: detach line %r not understood" % (n, line))
        if ":" not in line:
            raise HeadersError("line %d: %r is not 'Name: value'" % (n, line))
        name, value = line.split(":", 1)
        if name.strip().lower() == "content-security-policy":
            # a header named twice is joined with ", ", which is two policies
            for pol in value.split(","):
                if pol.strip():
                    cur[1].append(pol.strip())
    return blocks


def pattern_matches(pat, page):
    stem = page[:-5] if page.endswith(".html") else page
    urls = {"/" + page, "/" + stem}
    if page == "index.html":
        urls.add("/")
    if pat == "/*":
        return True
    if pat.endswith("/*"):
        pre = pat[:-1]
        return any(u.startswith(pre) for u in urls)
    return pat in urls


ALGOS = ("sha256", "sha384", "sha512")


def script_sources(policy):
    """-> (directive name, source list) that governs a <script> element under CSP3
    (script-src-elem, else script-src, else default-src), or None if the policy
    has none of them. Directive names are case-insensitive, the first wins."""
    dirs = {}
    for part in policy.split(";"):
        toks = part.split()
        if toks:
            dirs.setdefault(toks[0].lower(), toks[1:])
    for name in ("script-src-elem", "script-src", "default-src"):
        if name in dirs:
            return name, dirs[name]
    return None


def hashes_of(sources):
    """-> {algorithm: set of base64 digests} for the 'shaNNN-...' sources. As CSP3
    matches them: the algorithm name in any case, base64url read as base64."""
    out = {}
    for s in sources:
        if len(s) > 2 and s[0] == "'" and s[-1] == "'":
            algo, dash, dg = s[1:-1].partition("-")
            algo = algo.lower()
            if dash and algo in ALGOS:
                out.setdefault(algo, set()).add(dg.replace("-", "+").replace("_", "/"))
    return out


def digest(body, algo):
    return base64.b64encode(hashlib.new(algo, body.encode("utf-8")).digest()).decode()


def csp_hash(body, algo="sha256"):
    return algo + "-" + digest(body, algo)


SCRIPT_RE = re.compile(r"<script\b((?:[^>\"']|\"[^\"]*\"|'[^']*')*)>(.*?)</script\s*>", re.S | re.I)
COMMENT_RE = re.compile(r"<!--.*?-->", re.S)
TAG_RE = re.compile(r"<([a-zA-Z][^\s/>]*)((?:[^>\"']|\"[^\"]*\"|'[^']*')*)>")
ATTR_RE = re.compile(r"([^\s\"'<>/=]+)(?:\s*=\s*(\"[^\"]*\"|'[^']*'|[^\s\"'>]+))?")


def attrs_of(s):
    out = {}
    for m in ATTR_RE.finditer(s):
        v = m.group(2) or ""
        if v[:1] in "\"'" and v[-1:] == v[:1] and len(v) >= 2:
            v = v[1:-1]
        out.setdefault(m.group(1).lower(), v)
    return out


def scan_page(html):
    """-> (inline script bodies, list of handler/javascript: problems)."""
    html = COMMENT_RE.sub("", html)
    scripts = []
    for m in SCRIPT_RE.finditer(html):
        a = attrs_of(m.group(1))
        if "src" in a:
            continue
        if a.get("type", "").strip().lower() in JS_TYPES:
            scripts.append(m.group(2))
    bare = SCRIPT_RE.sub(lambda m: "<script" + m.group(1) + "></script>", html)
    probs = []
    for m in TAG_RE.finditer(bare):
        tag = m.group(1).lower()
        for k, v in attrs_of(m.group(2)).items():
            if k.startswith("on") and len(k) > 2:
                probs.append("HANDLER: %s= attribute on <%s>" % (k, tag))
            elif k in URL_ATTRS and re.sub(r"[\s\x00-\x1f]", "", v).lower().startswith("javascript:"):
                probs.append("JSURL: javascript: URL in %s of <%s>" % (k, tag))
    return scripts, probs


def check(d):
    """-> (exit code, output lines)."""
    hp = os.path.join(d, "_headers")
    try:
        with open(hp, encoding="utf-8") as f:
            blocks = parse_headers(f.read())
        pages = sorted(n for n in os.listdir(d) if n.endswith(".html") and os.path.isfile(os.path.join(d, n)))
    except (OSError, UnicodeDecodeError) as e:
        return 2, ["cannot read %s: %s" % (hp, e)]
    except HeadersError as e:
        return 2, ["%s: unparsed _headers: %s" % (hp, e)]
    if not pages:
        return 2, ["no .html pages in %s" % d]
    out, bad = [], 0
    used, nscripts = set(), 0
    algos_listed = {a for _, pols in blocks for pol in pols
                    for a in hashes_of((script_sources(pol) or (None, []))[1])}
    for page in pages:
        try:
            with open(os.path.join(d, page), encoding="utf-8") as f:
                html = f.read()
        except (OSError, UnicodeDecodeError) as e:
            return 2, ["cannot read %s: %s" % (page, e)]
        scripts, probs = scan_page(html)
        for p in probs:
            out.append("%s %s: %s" % (p.split(":")[0], page, p.split(": ", 1)[1]))
            bad += 1
        policies = [pol for pat, pols in blocks if pattern_matches(pat, page) for pol in pols]
        for i, body in enumerate(scripts, 1):
            used.update((a, digest(body, a)) for a in algos_listed)
            nscripts += 1
            for pol in policies:
                gov = script_sources(pol)
                if gov is None:
                    continue
                name, src = gov
                hs = hashes_of(src)
                if not any(digest(body, a) in hs[a] for a in hs):
                    first = next((a for a in ALGOS if a in hs), "sha256")
                    out.append("STALE %s: inline script %d %s not in %s" % (page, i, csp_hash(body, first), name))
                    bad += 1
                    break
    for pat, pols in blocks:
        for pol in pols:
            hs = hashes_of((script_sources(pol) or (None, []))[1])
            for a in ALGOS:
                for dg in sorted(hs.get(a, ())):
                    if (a, dg) not in used:
                        out.append("info: %s-%s in %s (%s) is used by no page" % (a, dg, "_headers", pat))
    if not bad:
        out.append("ok: %d pages, %d inline scripts, every one allowed by hash" % (len(pages), nscripts))
    return (1 if bad else 0), out


# ----------------------------------------------------------------- selftest
def selftest():
    A, B = "console.log(1)", "console.log(2)"
    ha, hb = csp_hash(A), csp_hash(B)

    def page(*bodies, extra=""):
        return "<!doctype html><title>t</title>%s%s" % (extra, "".join("<script>%s</script>" % b for b in bodies))

    def hdr(*hs, path="/*"):
        return "# c\n%s\n  X-Frame-Options: DENY\n  Content-Security-Policy: default-src 'self'; script-src 'self' %s\n" % (
            path, " ".join("'%s'" % h for h in hs))

    results = []

    def case(name, files, want, marker=None):
        with tempfile.TemporaryDirectory() as d:
            for n, c in files.items():
                with open(os.path.join(d, n), "w", encoding="utf-8") as f:
                    f.write(c)
            rc, out = check(d)
        text = "\n".join(out)
        ok = rc == want and (marker is None or marker in text)
        results.append(ok)
        print("%s  %s (exit %d, want %d)%s" % ("PASS" if ok else "FAIL", name, rc, want, "" if ok else "\n    " + text))

    case("clean", {"_headers": hdr(ha), "index.html": page(A)}, 0, "ok: 1 pages")
    case("edited script is stale", {"_headers": hdr(ha), "index.html": page(A + ";")}, 1,
         "STALE index.html: inline script 1 %s not in script-src" % csp_hash(A + ";"))
    case("second script stale, numbered 2", {"_headers": hdr(ha), "index.html": page(A, B)}, 1, "inline script 2 " + hb)
    case("ld+json skipped", {"_headers": hdr(ha), "index.html": page(A) + '<script type="application/ld+json">{"a":1}</script>'}, 0)
    case("script with src skipped", {"_headers": hdr(ha), "index.html": page(A) + '<script src="/x.js"></script>'}, 0)
    case("module type is checked", {"_headers": hdr(ha), "index.html": page(A) + '<script type="module">x</script>'}, 1, "STALE")
    case("both /* and the page's own block apply (a stale one in either fails)",
         {"_headers": hdr(hb, path="/*") + hdr(ha, path="/index.html").replace("# c\n", ""),
          "index.html": page(A), "b.html": page(B)}, 1, "STALE index.html")
    case("per-path block: both pages allowed by their own",
         {"_headers": "/index.html\n  Content-Security-Policy: script-src '%s'\n/b.html\n  Content-Security-Policy: script-src '%s'\n"
          % ("sha256-" + ha[7:], "sha256-" + hb[7:]), "index.html": page(A), "b.html": page(B)}, 0)
    case("a page no block governs is not checked",
         {"_headers": "/b.html\n  Content-Security-Policy: script-src '%s'\n" % hb, "index.html": page(A), "b.html": page(B)}, 0)
    case("unused hash is info only", {"_headers": hdr(ha, hb), "index.html": page(A)}, 0, "info: %s" % hb)
    case("onclick= attribute", {"_headers": hdr(ha), "index.html": page(A, extra='<button onclick="go()">x</button>')}, 1,
         "HANDLER index.html: onclick= attribute on <button>")
    case("javascript: URL", {"_headers": hdr(ha), "index.html": page(A, extra='<a href="javascript:go()">x</a>')}, 1, "JSURL")
    case("onclick text inside a script or comment is not an attribute",
         {"_headers": hdr(ha), "index.html": page(A, extra='<!-- <b onclick="x"> --><p title="onclick=">')}, 0)
    case("missing _headers", {"index.html": page(A)}, 2, "cannot read")
    case("unknown form: placeholder", {"_headers": "/:x\n  Content-Security-Policy: script-src 'self'\n", "index.html": page(A)}, 2, "unparsed")
    case("unknown form: detach line", {"_headers": "/*\n  ! Content-Security-Policy\n", "index.html": page(A)}, 2, "unparsed")
    case("unknown form: header before path", {"_headers": "  X: y\n", "index.html": page(A)}, 2, "unparsed")
    case("no pages", {"_headers": hdr(ha)}, 2, "no .html")
    h384 = csp_hash(A, "sha384")
    h512b = csp_hash(B, "sha512")

    def pol(policy, path="/*"):
        return "%s\n  Content-Security-Policy: %s\n" % (path, policy)

    case("script-src-elem lacks the hash while script-src has it: STALE names script-src-elem",
         {"_headers": pol("script-src '%s'; script-src-elem 'self' '%s'" % (ha, hb)), "index.html": page(A)}, 1,
         "STALE index.html: inline script 1 %s not in script-src-elem" % ha)
    case("script-src-elem has the hash while script-src does not",
         {"_headers": pol("script-src 'self'; script-src-elem '%s'" % ha), "index.html": page(A)}, 0, "ok: 1 pages")
    case("sha384 source matches", {"_headers": pol("script-src '%s'" % h384), "index.html": page(A)}, 0, "ok: 1 pages")
    case("sha512 source for a different body is stale, prints that algorithm",
         {"_headers": pol("script-src '%s'" % h512b), "index.html": page(A)}, 1,
         "STALE index.html: inline script 1 %s not in script-src" % csp_hash(A, "sha512"))
    case("unused sha384 hash is info only",
         {"_headers": pol("script-src '%s' '%s'" % (ha, csp_hash(B, "sha384"))), "index.html": page(A)}, 0,
         "info: %s" % csp_hash(B, "sha384"))
    case("default-src fallback still works (stale)",
         {"_headers": pol("default-src 'self' '%s'" % hb), "index.html": page(A)}, 1, "not in default-src")
    case("default-src fallback still works (clean)", {"_headers": pol("default-src '%s'" % ha), "index.html": page(A)}, 0)
    case("upper-case algorithm name matches",
         {"_headers": pol("script-src 'SHA256-%s'" % ha[len("sha256-"):]), "index.html": page(A)}, 0, "ok: 1 pages")
    case("base64url digest matches, and is not reported unused",
         {"_headers": pol("script-src '%s'" % ha.replace("+", "-").replace("/", "_")), "index.html": page(A)}, 0, "ok: 1 pages")
    case("unsafe-inline only: every script stale",
         {"_headers": pol("script-src 'unsafe-inline'"), "index.html": page(A)}, 1, "STALE")
    n_ok = sum(results)
    print("selftest: %d passed, %d failed" % (n_ok, len(results) - n_ok))
    return 0 if n_ok == len(results) else 1


def main(argv):
    if argv == ["--selftest"]:
        return selftest()
    if len(argv) != 1 or argv[0].startswith("-"):
        print("usage: check-csp-hashes.py DIR | --selftest", file=sys.stderr)
        return 2
    if not os.path.isdir(argv[0]):
        print("not a directory: %s" % argv[0], file=sys.stderr)
        return 2
    rc, out = check(argv[0])
    print("\n".join(out))
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
