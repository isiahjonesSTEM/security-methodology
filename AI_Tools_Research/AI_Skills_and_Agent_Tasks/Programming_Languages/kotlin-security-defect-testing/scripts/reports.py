"""Results of other tools: SARIF files of analyzers, reports of Android lint, and what detekt and the Kotlin compiler say.
They are read as data. Each one is a candidate like any other and still needs its own test."""
import json
import os
import re
import tempfile
import urllib.parse
import xml.etree.ElementTree as ET

import ktsdk

# rules about looks, names and size; they say nothing about what the program does
SKIP_RULES = re.compile(r"(?i)(^|\.|:)(style|naming|formatting|comments|complexity|libraries|performance|ruleauthors)\.|^standard:|^ktlint|unused(resources|ids)$|^(GradleDependency|NewerVersionAvailable|AndroidGradlePluginVersion|HardcodedText|ContentDescription|Typos?|IconDensities|Overdraw|UseKtx|OldTargetApi|LintError|ObsoleteLintCustomCheck)$|whitespace|indentation")
CWE = {"SwallowedException": "CWE-390", "EmptyCatchBlock": "CWE-390", "TooGenericExceptionCaught": "CWE-396", "TooGenericExceptionThrown": "CWE-397", "ThrowingExceptionFromFinally": "CWE-584", "ReturnFromFinally": "CWE-584", "InstanceOfCheckForException": "CWE-396", "PrintStackTrace": "CWE-209", "RethrowCaughtException": "CWE-1071",
       "NotImplementedDeclaration": "CWE-1118", "UnsafeCallOnNullableType": "CWE-476", "UnsafeCast": "CWE-704", "CastToNullableType": "CWE-704", "DontDowncastCollectionTypes": "CWE-704", "NullableToStringCall": "CWE-476", "UnconditionalJumpStatementInLoop": "CWE-705", "WrongEqualsTypeParameter": "CWE-697", "EqualsWithHashCodeExist": "CWE-581",
       "EqualsAlwaysReturnsTrueOrFalse": "CWE-697", "AvoidReferentialEquality": "CWE-597", "ImplicitDefaultLocale": "CWE-474", "IteratorNotThrowingNoSuchElementException": "CWE-684", "IteratorHasNextCallsNextMethod": "CWE-684", "ExitOutsideMain": "CWE-382", "ExplicitGarbageCollectionCall": "CWE-1176", "LateinitUsage": "CWE-457",
       "MapGetWithNotNullAssertionOperator": "CWE-476", "UnreachableCode": "CWE-561", "UnreachableCatchBlock": "CWE-561", "UselessPostfixExpression": "CWE-682", "PropertyUsedBeforeDeclaration": "CWE-665", "IgnoredReturnValue": "CWE-252", "DoubleMutabilityForCollection": "CWE-471", "HasPlatformType": "CWE-476", "ElseCaseInsteadOfExhaustiveWhen": "CWE-478",
       "GlobalCoroutineUsage": "CWE-404", "InjectDispatcher": "CWE-1164", "SleepInsteadOfDelay": "CWE-833", "RedundantSuspendModifier": "CWE-1164", "SuspendFunWithFlowReturnType": "CWE-1164", "SuspendFunSwallowedCancellation": "CWE-755", "SuspendFunInFinallySection": "CWE-459", "SuspendFunWithCoroutineScopeReceiver": "CWE-1164",
       # the Kotlin compiler
       "UNCHECKED_CAST": "CWE-704", "CAST_NEVER_SUCCEEDS": "CWE-704", "SENSELESS_COMPARISON": "CWE-570", "UNNECESSARY_NOT_NULL_ASSERTION": None, "UNREACHABLE_CODE": "CWE-561", "UNUSED_LAMBDA_EXPRESSION": "CWE-561", "DEPRECATION": "CWE-477", "OVERRIDE_DEPRECATION": "CWE-477", "RETURN_VALUE_NOT_USED": "CWE-252", "UNUSED_VALUE": "CWE-563",
       "ASSIGNED_VALUE_IS_NEVER_READ": "CWE-563", "IMPLICIT_CAST_TO_ANY": "CWE-704", "NON_EXHAUSTIVE_WHEN": "CWE-478", "NO_ELSE_IN_WHEN_WARNING": "CWE-478", "IDENTITY_SENSITIVE_OPERATIONS_WITH_VALUE_TYPE": "CWE-597", "FORBIDDEN_IDENTITY_EQUALS_WARNING": "CWE-597", "DEPRECATED_IDENTITY_EQUALS": "CWE-597", "EQUALITY_NOT_APPLICABLE_WARNING": "CWE-697",
       "INCOMPATIBLE_TYPES_WARNING": "CWE-697", "LEAKING_THIS": "CWE-665", "NOT_NULL_ASSERTION_ON_LAMBDA_EXPRESSION": "CWE-697", "NULLABILITY_MISMATCH_BASED_ON_JAVA_ANNOTATIONS": "CWE-476", "RECEIVER_NULLABILITY_MISMATCH_BASED_ON_JAVA_ANNOTATIONS": "CWE-476", "TYPE_MISMATCH_BASED_ON_JAVA_ANNOTATIONS": "CWE-476",
       "MUST_BE_INITIALIZED_WARNING": "CWE-457", "INTEGER_OVERFLOW": "CWE-190", "DIVISION_BY_ZERO": "CWE-369", "NON_TAIL_RECURSIVE_CALL": "CWE-674", "SYNCHRONIZED_BLOCK_ON_VALUE_CLASS_OR_PRIMITIVE_WARNING": "CWE-662", "SYNCHRONIZED_BLOCK_ON_JAVA_VALUE_BASED_CLASS": "CWE-662"}
# what old compilers say, which do not print the name of the warning
WORDS = [(r"unchecked cast", "UNCHECKED_CAST"), (r"cast can never succeed", "CAST_NEVER_SUCCEEDS"), (r"[Cc]ondition .*is always", "SENSELESS_COMPARISON"), (r"unreachable code", "UNREACHABLE_CODE"), (r"lambda expression is (unused|never invoked)", "UNUSED_LAMBDA_EXPRESSION"), (r"is deprecated", "DEPRECATION"),
         (r"assigned (to .*|value )is never (used|read)|assigned to .* is never used", "UNUSED_VALUE"), (r"division by zero", "DIVISION_BY_ZERO"), (r"overflow", "INTEGER_OVERFLOW"), (r"[Ll]eaking 'this'", "LEAKING_THIS"), (r"'when' expression on .* (is recommended to be|should be) exhaustive|non exhaustive 'when'", "NON_EXHAUSTIVE_WHEN"),
         (r"identity equality", "DEPRECATED_IDENTITY_EQUALS"), (r"tail.recursive|not a tail call", "NON_TAIL_RECURSIVE_CALL"), (r"implicitly cast to 'Any'", "IMPLICIT_CAST_TO_ANY")]
QUIET = {"UNNECESSARY_NOT_NULL_ASSERTION", "UNUSED_VARIABLE", "UNUSED_PARAMETER", "VARIABLE_NEVER_READ"}


def place(base, name):
    """The path inside the project, or None when the file belongs to somebody else."""
    name = urllib.parse.unquote(re.sub(r"^file:/*(?=[A-Za-z]:)|^file://(localhost)?", "", name))
    full = name if os.path.isabs(name) else os.path.join(base, name)
    if os.path.exists(full):
        rel = os.path.relpath(os.path.realpath(full), os.path.realpath(base)).replace(os.sep, "/")
        return None if rel.startswith("..") else rel
    rows = name.replace("\\", "/").split("/")
    for k in range(len(rows)):
        rel = "/".join(rows[k:])
        if rel and os.path.exists(os.path.join(base, rel)):
            return rel
    return None


def last(rule):
    return re.split(r"[.:/]", rule)[-1]


def sarif(base, path):
    """[(file, line, note, cwe)] of one result file: SARIF, or the XML of Android lint, detekt and other tools that use the Checkstyle form."""
    with open(path, "rb") as fh:
        raw = fh.read()
    if raw.lstrip(b"\xef\xbb\xbf \r\n\t").startswith(b"<"):
        return xml(base, raw)
    doc = json.loads(raw.decode("utf-8-sig"))
    out = []
    for run in doc.get("runs", []):
        tool = run.get("tool", {})
        driver = tool.get("driver", tool)
        rules = driver.get("rules") or run.get("rules") or []
        rules = rules.values() if isinstance(rules, dict) else rules
        tags = {x.get("id"): json.dumps(x.get("properties") or {})[:4000] + json.dumps(x.get("relationships", ""))[:2000] for x in rules}
        for x in run.get("results") or []:
            rule = x.get("ruleId", "")
            if SKIP_RULES.search(rule) or x.get("suppressions") or x.get("kind") in ("pass", "notApplicable"):
                continue
            spot = (x.get("locations") or [{}])[0].get("physicalLocation", {})
            rel = place(base, spot.get("artifactLocation", {}).get("uri", ""))
            if rel is None:
                continue
            m = re.search(r"(?i)cwe[-/ ]*0*(\d+)", tags.get(rule, "") + rule)
            text = x.get("message", {})
            text = text.get("text", "") if isinstance(text, dict) else str(text)
            out.append((rel, spot.get("region", {}).get("startLine", 0), f"{driver.get('name', 'analyzer')} {last(rule)}: {' '.join(text.split())[:160]}", f"CWE-{int(m[1])}" if m else CWE.get(last(rule))))
    return out


def xml(base, raw):
    if b"<!ENTITY" in raw or b"<!DOCTYPE" in raw:
        raise ValueError("a result file with its own document type is not read")
    top, out = ET.fromstring(raw), []
    if top.tag == "issues":                        # Android lint
        for x in top.iter("issue"):
            spot = x.find("location")
            rel = place(base, spot.get("file", "")) if spot is not None else None
            if rel and not SKIP_RULES.search(x.get("id", "")) and x.get("category") not in ("Usability", "Internationalization", "Accessibility", "Performance", "Productivity"):
                out.append((rel, int(spot.get("line") or 1), f"Android lint {x.get('id')}: {' '.join((x.get('message') or '').split())[:160]}", CWE.get(x.get("id"))))
    elif top.tag == "checkstyle":
        for f in top.iter("file"):
            rel = place(base, f.get("name", ""))
            for x in f.iter("error") if rel else ():
                if not SKIP_RULES.search(x.get("source", "")):
                    out.append((rel, int(x.get("line") or 1), f"{x.get('source')}: {' '.join((x.get('message') or '').split())[:160]}", CWE.get(last(x.get("source", "")))))
    else:
        raise ValueError(f"an XML file that begins with <{top.tag}> is not a known result file")
    return out


def lint(base, files):
    """What detekt and the Kotlin compiler say. Both only read: no build file, plugin or annotation processor of the project runs, and the classes go to a folder that is thrown away.
    Returns ([(file, line, note, cwe)], names of the tools with what they covered)."""
    out, names = [], []
    code = [f for f in files if f.endswith(".kt")]
    if not code:
        return out, names
    tool = ktsdk.helper("detekt")
    if tool:
        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, "d.sarif")
            p = call([*tool, "--input", ",".join(os.path.join(base, f) for f in code), "--report", "sarif:" + log], tmp)
            if p is not None and os.path.exists(log):
                got = sarif(base, log)
                out += got
                names.append(f"detekt on {len(code)} files")
    version, folder = ktsdk.pick()
    home = ktsdk.java_for(version)[1] if folder else None
    if home:
        with tempfile.TemporaryDirectory() as tmp:
            listing = os.path.join(tmp, "files")
            with open(listing, "w", encoding="utf-8") as fh:
                fh.write("\n".join('"' + os.path.join(base, f).replace("\\", "/") + '"' for f in code))
            more = ["-Xrender-internal-diagnostic-names"] if ktsdk.number(version)[:2] >= (1, 4) else []
            libs = os.pathsep.join([*ktsdk.standard(folder), *ktsdk.library(folder, "kotlinx-coroutines-core-jvm.jar")])
            p = ktsdk.compile(folder, home, ["-Xreport-all-warnings", *more, "-cp", libs, "-d", os.path.join(tmp, "out"), "@" + listing], tmp)
        if p is not None and p.returncode in (0, 1):
            text, before = p.stdout + p.stderr, len(out)
            for m in re.finditer(r"^(.+?\.kt):(\d+):\d+: warning: (?:\[(\w+)\] )?([^\n]*)", text, re.M):
                rel = place(base, m[1])
                rule = m[3] or next((r for w, r in WORDS if re.search(w, m[4])), None)
                if rel and rule and rule not in QUIET and CWE.get(rule):
                    out.append((rel, int(m[2]), f"kotlinc {rule}: {m[4][:160]}", CWE[rule]))
            open_ = len(set(re.findall(r"error: (?:\[UNRESOLVED_\w+\] )?[Uu]nresolved reference:? '?(\w+)", text)))
            names.append(f"Kotlin compiler {version} on {len(code)} files, {len(out) - before} warnings" + (f"; {open_} names of libraries were not there, so it did not see everything" if open_ else ""))
    return out, names


def call(cmd, cwd, seconds=900):
    import subprocess
    try:
        return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=seconds, cwd=cwd, stdin=subprocess.DEVNULL, env={k: v for k, v in os.environ.items() if k not in ("JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS")})
    except (OSError, subprocess.TimeoutExpired):
        return None


__all__ = ["sarif", "lint", "place"]
