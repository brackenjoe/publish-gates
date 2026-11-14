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
</script> the way CSP does (base64 of sha256 of the UTF-8 bytes), and requires
that hash in the script-src of every Content-Security-Policy the page's
_headers blocks give it (default-src when a policy has no script-src; a page
no policy governs is not checked). It also fails on an on*= attribute or a
javascript: URL, which a hash-only policy blocks. A hash in _headers that no
page uses is printed as info and does not fail.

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


def script_sources(policy):
    """The source list that governs scripts: script-src, else default-src, else None."""
    dirs = {}
    for part in policy.split(";"):
        toks = part.split()
        if toks:
            dirs.setdefault(toks[0].lower(), toks[1:])
    return dirs.get("script-src", dirs.get("default-src"))


def hashes_of(sources):
    return {s[1:-1] for s in sources if s.startswith("'sha256-") and s.endswith("'")}


def csp_hash(body):
    return "sha256-" + base64.b64encode(hashlib.sha256(body.encode("utf-8")).digest()).decode()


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
            h = csp_hash(body)
            used.add(h)
            nscripts += 1
            for pol in policies:
                src = script_sources(pol)
                if src is not None and h not in hashes_of(src):
                    out.append("STALE %s: inline script %d %s not in script-src" % (page, i, h))
                    bad += 1
                    break
    for pat, pols in blocks:
        for pol in pols:
            for h in sorted(hashes_of(script_sources(pol) or [])):
                if h not in used:
                    out.append("info: %s in %s (%s) is used by no page" % (h, "_headers", pat))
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
