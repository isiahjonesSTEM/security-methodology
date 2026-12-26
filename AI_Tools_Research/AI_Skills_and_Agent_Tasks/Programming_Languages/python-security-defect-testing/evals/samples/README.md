# Samples

Small functions used to measure `scan.py`. **They contain deliberate defects. Never run, import or copy them.** The passwords are invented.

| File | Contents |
|---|---|
| `defects.py`, `defects_reliability.py` | Defects, labeled `# EXPECT` with the check that must find them, or `# KNOWN MISS` |
| `defects_safety.py`, `clean_safety.py` | The same for safety, access, quality and platform differences |
| `clean.py`, `clean_reliability.py` | Correct code that looks similar and must not be reported |

| `defects_interfaces.py`, `clean_interfaces.py` | The same for interfaces and old features |
| `python2_tool.py`, `pyproject.toml`, `Dockerfile`, `requirements.txt` | Legacy samples |
| `sample-package-facts.json` | Invented package data for the legacy checks |

Exposure samples are written during the test and never stored, so no credential pattern sits in the repository.

To add a check, add at least one defect and one correct look-alike.
