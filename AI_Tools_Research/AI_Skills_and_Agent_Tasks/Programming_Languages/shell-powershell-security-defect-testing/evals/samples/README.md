# Samples

Small files used to measure `scan.py`. **They contain deliberate defects, and some of them would delete files or open a computer. Never run, install or copy them.** The passwords and keys are invented.

| File | Contents |
|---|---|
| `values.sh`, `arguments.sh`, `typed.sh`, `order.zsh` | Values and arguments in shells; slips of the keyboard; Zsh |
| `errors.sh`, `strict.sh`, `deleting.sh`, `commands.sh`, `page.cgi.sh` | Lost failures, also with `set -e`; deleting and overwriting; text that becomes a command; a web program |
| `rights.sh`, `files.sh`, `network.sh`, `secrets.sh`, `settings.sh` | Rights; files, locks and time; downloads and servers; secrets; settings of the system |
| `portable.sh`, `versions.sh`, `quality.sh`, `undocumented.sh` | Shells and systems that differ; old versions; quality; a script without a word about itself |
| `plant.sh`, `device_write.sh`, `backup_plc.sh`, `backup_db.sh`, `alarm_mail.sh`, `safety.sh` | Commands to a plant, backups, alarms and functional safety |
| `Values.ps1`, `Errors.ps1`, `Silent.ps1`, `Code.ps1`, `Files.ps1`, `Network.ps1`, `Rights.ps1`, `Versions.ps1` | PowerShell |
| `Service.psrc`, `Nodes.psd1` | A constrained endpoint and a DSC configuration |
| `plant.bat`, `rights.cmd`, `nightly.cmd`, `blocks.cmd` | Batch files |
| `values.tcl`, `device.exp` | Tcl and Expect |
| `clean.sh`, `clean_posix.sh`, `Clean.ps1`, `clean.cmd`, `clean.tcl`, `clean.exp` | Correct scripts that look similar and must not be reported |
| [`line_project`](./line_project), [`clean_project`](./clean_project) | Files that start scripts, with defects and without |

Each defect line is labeled `EXPECT` with the check that must find it, or `EXPECT-NEXT` on the line before. To add a check, add at least one defect and one correct look-alike.
