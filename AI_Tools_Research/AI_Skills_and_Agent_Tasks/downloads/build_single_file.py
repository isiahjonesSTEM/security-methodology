#!/usr/bin/env python3
"""Join the parts a chat or multimodal model needs into one file per language, to attach or paste."""
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))


def gaps_of(name):
    with open(os.path.join(HERE, "..", "Programming_Languages", name, "gaps.json"), encoding="utf-8") as fh:
        return [g for g in json.load(fh)["gaps"] if not g.get("closed")]


def without_names(text):
    """The lists of library names are for the tools. A chat model needs the risk and the test of each header."""
    out, cut = [], False
    for line in text.split("\n"):
        cells = line.split(" | ")
        cut = line.endswith(("| Names |", "| Functions |", "| Public types |", "| Public names |")) or cut and line.startswith("|")
        out.append(" | ".join(cells[:3]) + " |" if cut and len(cells) > 3 else "|---|---|---|" if cut and line.startswith("|---") else line)
    return "\n".join(out)


for name, language in (("python-security-defect-testing", "Python"), ("c-security-defect-testing", "C"), ("cpp-security-defect-testing", "C++"), ("java-security-defect-testing", "Java"), ("javascript-security-defect-testing", "JavaScript"), ("csharp-security-defect-testing", "C#"), ("visual-basic-security-defect-testing", "Visual Basic"), ("shell-powershell-security-defect-testing", "Shell and PowerShell"), ("go-security-defect-testing", "Go"), ("kotlin-security-defect-testing", "Kotlin"), ("sql-security-defect-testing", "SQL")):
    def part(path, after=None, before=None):
        with open(os.path.join(HERE, "..", "Programming_Languages", name, path), encoding="utf-8") as fh:
            text = fh.read()
        if after:
            text = text.split(after, 1)[1]
        return (text.rsplit(before, 1)[0] if before else text).strip()

    body = [f"# {language} security defect testing, single file", "",
            "Version 1.0.0, for AI models that cannot run commands. Source: https://github.com/isiahjonesSTEM/security-methodology",
            "", f"A person gave you this file so that you can review their {language} code. Follow Part 1. Use Part 2 when the material is not plain text. "
            "Parts 3 and 4 are reference: look up what the code uses. Part 5 lists what the skill does not cover.", "", "# Part 1: how to review", "",
            part("variants/llm.md", "\n---\n", "\n---\n"), "", "# Part 2: images, video, audio and binary files", "",
            part("variants/lmm.md", "\n---\n", "\n---\n"), "", "# Part 3: known patterns", "", part("references/checks.md").split("\n", 1)[1].strip(),
            "", "# Part 4: the whole language", "", (without_names if language in ("C++", "Java", "JavaScript") else str)(part("references/language-surface.md").split("\n", 1)[1].strip()),
            "", "# Part 5: what this skill does not cover", "", "Tell the person when their material falls in one of these. The skill's `GAPS.md` says how to close each.", "",
            "\n".join("- **" + g["topic"] + "**: " + g["missing"] for g in gaps_of(name)), ""]
    with open(os.path.join(HERE, f"{name}_single-file.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(body))
    print(f"{name}: {len(' '.join(body).split())} words")
