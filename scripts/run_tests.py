#!/usr/bin/env python3
"""Run every rule against its pre-patch and post-patch tree and write RESULTS.md.

PASS means: >=1 finding in the CVE's target files on pre, and 0 findings in the
target files on post (apart from findings listed in `post_known_residual`, which are
reported separately). Whole-tree counts are reported as noise information only.

Usage: python3 scripts/run_tests.py [--only CVE-ID]
Run `bash scripts/fetch_sources.sh` first. Requires .venv/bin/semgrep and, for the
CodeQL rows, tools/codeql/codeql.
"""
import argparse, csv, io, json, os, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORK = ROOT / "work"
SEMGREP = ROOT / ".venv" / "bin" / "semgrep"
CODEQL = ROOT / "tools" / "codeql" / "codeql"
HOME = Path(os.environ.get("TEST_HOME", tempfile.gettempdir())) / "semhome"


LAST_PARSE_ERRORS = []  # files semgrep could not fully parse in the last run


def env():
    HOME.mkdir(parents=True, exist_ok=True)
    e = dict(os.environ)
    e.update(HOME=str(HOME), SEMGREP_SEND_METRICS="off")
    return e


def run_semgrep(rule, tree):
    """Return list of (relative_path, line) for every finding in the whole tree."""
    p = subprocess.run(
        [str(SEMGREP), "--metrics=off", "--disable-version-check", "--no-git-ignore",
         "-q", "--json", "--config", str(rule), str(tree)],
        capture_output=True, text=True, env=env())
    if p.returncode not in (0, 1):
        raise RuntimeError(f"semgrep failed: {p.stderr[-500:]}")
    d = json.loads(p.stdout)
    def is_parse(e):
        return "Syntax" in e.get("message", "") or "Partial" in str(e.get("type"))
    fatal = [e for e in d["errors"]
             if not is_parse(e) and (e.get("type") == "Rule parse error" or e.get("level") == "error")]
    if fatal:
        raise RuntimeError(f"semgrep rule error: {fatal[0]['message'][:300]}")
    LAST_PARSE_ERRORS[:] = sorted({(os.path.relpath(e["path"], tree), sp["start"]["line"], sp["end"]["line"])
                                   for e in d["errors"] if is_parse(e) and e.get("path")
                                   for sp in (e.get("spans") or [])})
    return [(os.path.relpath(r["path"], tree), r["start"]["line"]) for r in d["results"]]


def run_codeql(cve, variant, query, lang):
    db = WORK / "codeql-db" / f"{cve}-{variant}"
    if not db.exists():
        db.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run([str(CODEQL), "database", "create", str(db), f"--language={lang}",
                        f"--source-root={WORK / cve / variant}", "--overwrite"],
                       check=True, capture_output=True, env=env())
    qdir = ROOT / query
    qdir = qdir.parent
    subprocess.run([str(CODEQL), "pack", "install"], cwd=qdir, check=True, capture_output=True, env=env())
    with tempfile.TemporaryDirectory() as t:
        bqrs = Path(t) / "r.bqrs"
        subprocess.run([str(CODEQL), "query", "run", f"--database={db}", f"--output={bqrs}",
                        str(ROOT / query)], check=True, capture_output=True, env=env())
        out = subprocess.run([str(CODEQL), "bqrs", "decode", "--format=csv", "--entities=string,url", str(bqrs)],
                             check=True, capture_output=True, text=True, env=env()).stdout
    res = []
    rows = list(csv.reader(io.StringIO(out)))
    for row in rows[1:]:
        # url column looks like file:///<abs path>:<line>:<col>:<line>:<col>
        for cell in row:
            if cell.startswith("file://"):
                path, line = cell[len("file://"):].rsplit(":", 4)[0], int(cell.rsplit(":", 4)[1])
                src = path.split(f"/{variant}/", 1)[-1] if f"/{variant}/" in path else path
                res.append((src, line))
                break
    return res


def synthetic_tests(cve):
    """Run `semgrep --test` on cves/<ID>/ when it ships annotated sample files.

    Returns None when there are no samples, else (passed_rules, total_rules,
    matched_lines, expected_lines)."""
    d = ROOT / "cves" / cve
    if not (d / "rule.yaml").exists() or not any(
            f.stem == "rule" and f.suffix != ".yaml" for f in d.iterdir()):
        return None
    p = subprocess.run([str(SEMGREP), "--test", "--json", "--metrics=off", "--disable-version-check",
                        str(d)], capture_output=True, text=True, env=env())
    try:
        j = json.loads(p.stdout)
    except ValueError:
        return (0, 1, 0, 1)
    checks = [c for f in j["results"].values() for c in f["checks"].values()]
    passed = sum(1 for c in checks if c["passed"] and not c["errors"])
    exp = matched = 0
    for c in checks:
        for m in c["matches"].values():
            e, r = set(m["expected_lines"]), set(m["reported_lines"])
            exp += len(e); matched += len(e & r)
    if j.get("config_with_errors") or not checks:
        return (0, max(len(checks), 1), matched, max(exp, 1))
    return (passed, len(checks), matched, exp)


def source_line(cve, variant, rel, line):
    try:
        return (WORK / cve / variant / rel).read_text(errors="replace").splitlines()[line - 1]
    except Exception:
        return ""


def evaluate(c, tool, finder):
    cve = c["id"]
    targets = set(c["target_files"])
    out = {"tool": tool}
    for v in ("pre", "post"):
        LAST_PARSE_ERRORS.clear()
        allf = finder(v)
        # Partial-parse spans overlapping a declared fix region (or anywhere in a target
        # file when the CVE declares no region) mean a 0 could be "unparsed", not "clean".
        regions = c.get("fix_regions")
        if isinstance(regions, dict):  # per-variant regions: {"pre": [...], "post": [...]}
            regions = regions.get(v)
        # `parse_error_benign` lists substrings of single-line spans that are known not to
        # hold a sink (logging macros whose PRIu64 string concatenation Semgrep cannot parse).
        benign = c.get("parse_error_benign", [])
        unparsed = [e for e in LAST_PARSE_ERRORS if e[0] in targets and
                    (not regions or any(e[0] == r["file"] and e[1] <= r["end"] and e[2] >= r["start"]
                                        for r in regions)) and
                    not (e[1] == e[2] and any(b in source_line(cve, v, e[0], e[1]) for b in benign))]
        scoped = [f for f in allf if f[0] in targets]
        residual = []
        if v == "post":
            for f in list(scoped):
                for r in c.get("post_known_residual", []):
                    if (f[0] == r["file"] and r.get("line", f[1]) == f[1]
                            and r["line_contains"] in source_line(cve, v, *f)):
                        residual.append(f); scoped.remove(f); break
        out[v] = {"scoped": scoped, "whole": len(allf), "residual": residual,
                  "noise": len(allf) - len(scoped) - len(residual), "unparsed": unparsed}
    # A target file that did not parse cleanly could hide findings, so it fails the row.
    out["pass"] = (len(out["pre"]["scoped"]) >= 1 and len(out["post"]["scoped"]) == 0
                   and not out["pre"]["unparsed"] and not out["post"]["unparsed"])
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only")
    a = ap.parse_args()
    manifest = json.loads((ROOT / "cves.json").read_text())
    rows = []
    for c in manifest["cves"]:
        if a.only and c["id"] != a.only:
            continue
        cve = c["id"]
        for v in ("pre", "post"):
            if not (WORK / cve / v).is_dir():
                sys.exit(f"missing work/{cve}/{v}; run bash scripts/fetch_sources.sh")
        print(f"[{cve}] semgrep", flush=True)
        r = evaluate(c, "Semgrep", lambda v: run_semgrep(ROOT / c["rule"], WORK / cve / v))
        r["synthetic"] = synthetic_tests(cve)
        r["pass"] = r["pass"] and (r["synthetic"] is None or r["synthetic"][0] == r["synthetic"][1])
        rows.append((c, r))
        if c.get("codeql_query"):
            print(f"[{cve}] codeql", flush=True)
            r = evaluate(c, "CodeQL", lambda v: run_codeql(cve, v, c["codeql_query"], c["codeql_language"]))
            r["synthetic"] = None
            rows.append((c, r))
    for c, r in rows:
        print(f"{c['id']:15} {r['tool']:8} pre={len(r['pre']['scoped'])} post={len(r['post']['scoped'])}"
              f" post_residual={len(r['post']['residual'])} synthetic={fmt_syn(r['synthetic'])}"
              f" {'PASS' if r['pass'] else 'FAIL'}")
    if not a.only:
        write_results(rows)
    return 0 if all(r["pass"] for _, r in rows) else 1


def fmt_syn(syn):
    if syn is None:
        return "no"
    return f"yes ({syn[0]}/{syn[1]} rules, {syn[2]}/{syn[3]} lines)"


def write_results(rows):
    L = ["# Results", "",
         "Generated by `python3 scripts/run_tests.py`. Findings are counted in each CVE's target files. "
         "PASS requires pre-patch findings >= 1 and post-patch findings == 0 in those target files, "
         "and no parse errors overlapping the fix site (`fix_regions` in `cves.json`). It does not mean the whole post-patch tree is silent: "
         "see the whole-tree table below, where several rules still report findings elsewhere "
         "and one CVE has a known unpatched site.", "",
         "| CVE | Repo | Tool | Pre SHA | Post SHA | Pre findings | Post findings | Synthetic | Advisory-confirmed fix | Result |",
         "|---|---|---|---|---|---|---|---|---|---|"]
    for c, r in rows:
        post = str(len(r["post"]["scoped"]))
        if r["post"]["residual"]:
            post += f" (+{len(r['post']['residual'])} known residual, see below)"
        L.append(f"| {c['id']} | {c['repo']} | {r['tool']} | `{c['pre_sha'][:10]}` | `{c['post_sha'][:10]}` | "
                 f"{len(r['pre']['scoped'])} | {post} | {fmt_syn(r['synthetic'])} | "
                 f"{'yes' if c.get('fix_confirmed_by_advisory') else 'no'} | {'PASS' if r['pass'] else 'FAIL'} |")
    L += ["", "## Whole-tree noise on post-patch source", "",
          "Findings outside the CVE's target files, run over the complete post-patch checkout. "
          "These are not test failures. They are either sibling instances of the same pattern "
          "elsewhere in the project (often legitimate leads) or false positives.", "",
          "| CVE | Tool | Whole-tree post findings | In target files | Known residual | Outside target files |",
          "|---|---|---|---|---|---|"]
    for c, r in rows:
        p = r["post"]
        L.append(f"| {c['id']} | {r['tool']} | {p['whole']} | {len(p['scoped'])} | {len(p['residual'])} | {p['noise']} |")
    res = [(c, r) for c, r in rows if r["post"]["residual"]]
    if res:
        L += ["", "## Known residual findings on post-patch source", ""]
        for c, r in res:
            for rr in c["post_known_residual"]:
                L.append(f"- {c['id']} ({r['tool']}): `{rr['file']}` {rr['reason']}")
    notes = [(c, r) for c, r in rows if c.get("noise_notes") and r["tool"] == "Semgrep"]
    if notes:
        L += ["", "## Noise notes", ""] + [f"- {c['id']}: {c['noise_notes']}" for c, _ in notes]
    L += ["", "Synthetic = `semgrep --test` on `cves/<ID>/rule.<ext>` (`ruleid:`/`ok:` annotations), "
          "including a guard-on-unrelated-variable case that must still fire."]
    (ROOT / "RESULTS.md").write_text("\n".join(L) + "\n")


if __name__ == "__main__":
    sys.exit(main())
