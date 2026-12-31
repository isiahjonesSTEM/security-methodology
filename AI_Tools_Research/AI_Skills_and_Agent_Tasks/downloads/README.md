# Downloads

| File | Contents |
|---|---|
| `AI_Skills_and_Agent_Tasks_v1.0.0.zip` | The whole catalog: every skill, the shared tools and the user guides |
| `AI_Skills_and_Agent_Tasks_v1.0.0.sha256` | Checksum of the zip |
| `python-security-defect-testing_single-file.md`, `c-security-defect-testing_single-file.md`, `cpp-security-defect-testing_single-file.md`, `java-security-defect-testing_single-file.md`, `javascript-security-defect-testing_single-file.md`, `csharp-security-defect-testing_single-file.md`, `visual-basic-security-defect-testing_single-file.md`, `shell-powershell-security-defect-testing_single-file.md`, `go-security-defect-testing_single-file.md`, `kotlin-security-defect-testing_single-file.md`, `sql-security-defect-testing_single-file.md` | Everything a chat or multimodal model needs for that language, in one file to attach |
| `build_single_file.py` | Rebuilds the single files |
| `build_zip.py` | Rebuilds the zip and checksum |
| `build_user_guide_python.py`, `build_user_guide_c.py`, `build_user_guide_cpp.py`, `build_user_guide_java.py`, `build_user_guide_javascript.py`, `build_user_guide_csharp.py`, `build_user_guide_vba.py`, `build_user_guide_shell.py`, `build_user_guide_go.py`, `build_user_guide_kotlin.py`, `build_user_guide_sql.py`, `build_user_guide_poam.py`, `build_user_guide_remediation.py`, `build_user_guide_verification.py`, `build_user_guide_validation.py`, `build_user_guide_iec62443.py`, `build_user_guide_acceptance.py`, `build_user_guide_operational.py`, `build_user_guide_dynamic.py`, `build_user_guide_assurance.py`, `build_user_guide_quality.py`, `build_user_guide_corrective.py`, `build_user_guide_prevention.py`, `build_user_guide_controls.py`, `build_user_guide_plc.py`, `build_user_guide_safety.py`, `build_user_guide_api.py`, `build_user_guide_aimodel.py`, `build_user_guide_aiagent.py`, `build_user_guide_device.py` | Rebuild the PDF user guides (need reportlab) |
| `guide_kit.py` | The shared layout of every user guide |

Check the zip before you use it:

```
sha256sum -c AI_Skills_and_Agent_Tasks_v1.0.0.sha256
```

On macOS use `shasum -a 256 -c`. On Windows, compare the output of `certutil -hashfile FILE SHA256` by eye. This shows the file arrived complete. It does not prove who made it, so download it only from this repository.

Keep the folder structure after unpacking. The skills use the shared tools beside them.
