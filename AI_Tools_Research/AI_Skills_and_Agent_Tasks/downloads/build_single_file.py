#!/usr/bin/env python3
"""Join the parts a chat or multimodal model needs into one file to attach or paste."""
import os

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.join(HERE, "..", "Programming_Languages", "python-security-defect-testing")


def part(path, after=None, before=None):
    text = open(os.path.join(SKILL, path), encoding="utf-8").read()
    if after:
        text = text.split(after, 1)[1]
    return (text.rsplit(before, 1)[0] if before else text).strip()


body = ["# Python security defect testing, single file", "",
        "Version 1.0.0, for AI models that cannot run commands. Source: https://github.com/isiahjonesSTEM/security-methodology",
        "", "A person gave you this file so that you can review their Python code. Follow Part 1. Use Part 2 when the material is not plain text. "
        "Parts 3 and 4 are reference: look up what the code uses.", "", "# Part 1: how to review", "",
        part("variants/llm.md", "\n---\n", "\n---\n"), "", "# Part 2: images, video, audio and binary files", "",
        part("variants/lmm.md", "\n---\n", "\n---\n"), "", "# Part 3: known patterns", "", part("references/checks.md").split("\n", 1)[1].strip(),
        "", "# Part 4: the whole language", "", part("references/language-surface.md").split("\n", 1)[1].strip(), ""]
out = os.path.join(HERE, "python-security-defect-testing_single-file.md")
with open(out, "w", encoding="utf-8") as fh:
    fh.write("\n".join(body))
print(f"{len(' '.join(body).split())} words")
