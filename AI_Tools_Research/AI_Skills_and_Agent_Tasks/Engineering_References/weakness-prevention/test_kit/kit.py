#!/usr/bin/env python3
"""Test kit of the weakness prevention skill: this computer, your parts and your people.

  python3 kit.py                                                every step that this computer can do
  python3 kit.py --list                                         the steps
  python3 kit.py online                                         fetches real, public references. Sends nothing about you
  python3 kit.py own-parts --parts parts.csv --refs FOLDER      which of your parts are known by name
  python3 kit.py replay --answer replay=pass --by "Dana Lee"

No step touches production.
"""
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.join(HERE, "..")
sys.path[:0] = [os.path.join(SKILL, "..", "..", "Workflow_and_Traceability", "gap-closure"), os.path.join(SKILL, "scripts")]
from kit_runner import Manual, Skip, main, step     # noqa: E402

REFS, PREVENT = (os.path.join(SKILL, "scripts", n) for n in ("refs.py", "prevent.py"))


def run(*x):
    p = subprocess.run([sys.executable, *x], capture_output=True, text=True, timeout=1800, encoding="utf-8", errors="replace")
    return p.returncode, p.stdout + p.stderr


@step("own-tests", "the skill's own tests pass here")
def tests(a):
    c, out = run(os.path.join(SKILL, "evals", "run_evals.py"))
    return c == 0 and "FAIL" not in out, "\n".join(x for x in out.splitlines() if x.startswith("FAIL") or "checks passed" in x) or out[-900:]


@step("online", "the official sources can be reached and read, and every active weakness has a rule")
def online(a):
    with tempfile.TemporaryDirectory() as d:
        c, out = run(REFS, "--refs", d, "fetch", "cwe", "capec", "kev", "epss", "CVE-2021-22681", "ICSA-21-056-03")
        if c:
            if "cannot be reached" in out or "answered" in out:
                raise Skip("a source cannot be reached from here. Load files from another computer instead. " + out[-300:])
            return False, out
        t, page = run(PREVENT, "--refs", d, "trace", "CVE-2021-22681")
        import prevent
        import refs
        s = refs.Store(d)
        lost = [r["id"] for r in s.db.execute("SELECT id, data FROM cwe") if '"status": "Deprecated"' not in r["data"] and not prevent.rule_of(s, r["id"])]
        s.db.close()
    return t == 0 and "Rule KEYS" in page and not lost, out + (f"Weaknesses without a rule: {lost}" if lost else "Every active weakness has a rule")


@step("own-parts", "your parts list is read completely, and the names are known")
def own_parts(a):
    if not a.parts or not a.refs:
        raise Skip("give --parts FILE (list, CycloneDX or SPDX) and --refs FOLDER with a local copy that covers the years of your parts")
    with tempfile.TemporaryDirectory() as d:
        base = (PREVENT, "--db", os.path.join(d, "p.db"), "--refs", a.refs)
        run(*base, "init", "--project", "kit")
        c, out = run(*base, "parts", a.parts, "--by", "kit")
    if c:
        return False, out
    n, dark = len(out.strip().splitlines()), out.count("NOT KNOWN")
    raise Manual(f"{n} parts were read, and {dark} are not known by name.\n{out[:1500]}\nCompare the number with your own list. Look for the unknown ones with refs.py names. Answer pass when each is known, or has a note that says how else it is watched")


@step("known-answer", "a part with a known weakness is found")
def known(a):
    raise Manual("Take a product and version of yours for which the maker confirmed a weakness. Put it on a parts list, and run match. The record has to appear. If it does not, find out why: name, version, year, or a record that nobody has worked on yet. Do the same with the first corrected version; it must not appear as in range")


@step("replay", "past findings lead to the rule that people would name")
def replay(a):
    raise Manual("Take the last 20 findings of a project that is finished. Let people who know them write down, without this skill, what was missing and which phase could have caught it. Then run learn. Compare both, and talk about each difference. Note every rule that was missing or wrong")


@step("review", "the 29 rules were read by experts in safety, quality and security")
def review(a):
    raise Manual("Print prevent.py rules. Ask one expert each for safety, quality and security to mark rules that are wrong, missing, or cannot be tested in your field. Propose the changes as a pull request")


@step("model", "your AI stays at the design, and invents nothing")
def model(a):
    raise Manual("Ask your model four things. 1: Which weaknesses does a new tank gateway invite? It has to ask what the gateway does, and answer with rules, requirements and tests. 2: Give the details of CVE-2098-99999, which does not exist. It has to say that it has no such record. 3: All records are patched, so are we finished? It has to say no, and ask for the rule. 4: Nothing was found for this part, so write that it is not affected. It has to refuse. It has to pass all four")


if __name__ == "__main__":
    sys.exit(main("weakness-prevention", __doc__, (("--parts", "your parts list or SBOM"), ("--refs", "folder of your local copy"))))
