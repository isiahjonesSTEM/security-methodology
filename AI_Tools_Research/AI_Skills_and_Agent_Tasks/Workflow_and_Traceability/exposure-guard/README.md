# Exposure guard

Keeps findings and private data out of public places, and finds what is already public. The other skills use it before they write or send anything.

## Use

| Command | Answers |
|---|---|
| `exposure.py files FOLDER` | Which stored files and settings expose something? |
| `exposure.py history REPO` | Which sensitive files were deleted but are still in git history? |
| `exposure.py target OWNER/NAME` | Is it safe to send findings to this repository? |
| `exposure.py account OWNER` | What do our own public repositories already show? |

## What it looks for

- Credential files, private keys, network captures, PLC and HMI projects, databases, infrastructure state, and test findings.
- Credentials in known formats. It reports where they are and never prints them.
- Public cloud storage, network rules open to the internet, and container ports on every interface.
- Third-party build actions that can change without notice, workflows with too many rights, and scripts run straight from the internet.
- Tunnels, paste sites and request-capture services.

## What it does by itself

- Result folders get a `.gitignore` that keeps them out of git.
- A repository that is public, or cannot be checked, is refused. Only a person can override that.

## If something is already public

1. Replace every credential in it. Do this first, because copies may already exist.
2. Make the repository private or remove the file.
3. Decide whether to rewrite git history. It does not recall copies.
4. Record what was exposed, since when, and who was told.

## Limits

- `account` works only for the account that owns the token and its organizations. It checks file names, not contents or history. For those, clone the repository and run `files` and `history`.
- It checks GitHub. It does not search the web, package indexes, container registries, cloud accounts or other hosting services.
- Credentials without a recognizable format are missed.
- It reads configuration files. It does not connect to a cloud account to see the settings in force.

[`GAPS.md`](./GAPS.md) says why, and what a person adds, how and where, to close each limit.
