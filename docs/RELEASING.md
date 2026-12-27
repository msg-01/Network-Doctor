# Working with GitHub: setup, releases, and what GitHub checks

GitHub setup and releases are done with **gitship**, a separate tool that works with any project (it is not part of
Network Doctor). `.gitship.json` in this repository tells gitship how Network Doctor works: where the version is written,
which checks to run, which GitHub jobs must pass, and how to build the downloads.

## One time
1. Install gitship (see its README): `install.cmd`, then in a new terminal `gitship doctor`.
2. In this folder: `gitship setup` - creates the GitHub repository, pushes, switches on branch protection and security features.

## Every day
- Work on a branch (`git switch -c fix/short-name`), commit small and often, say *why* in the message
  (`fix: ignore a second quit request`). The release notes are built from these messages.
- Open a Pull Request on GitHub. CI runs by itself; squash-merge when it is green.
- `gitship status` shows branch, last commits, tags and the latest GitHub runs.

## Publishing a version
`gitship release current` (the version already in `cmd/networkdoctor/main.go`, for the first release), `release patch`
(3.0.3 -> 3.0.4, bug fixes), `release minor` (3.1.0, new feature), `release major` (4.0.0). Add `-DryRun` first.
It checks the branch and the tests, writes the version into `main.go` and a section into `CHANGELOG.md`, commits,
tags and pushes; GitHub then tests again, builds the six downloads with `SHA256SUMS.txt` and publishes the release.

Without gitship, by hand: edit `const version` in `cmd/networkdoctor/main.go`, add a `## X.Y.Z` section to `CHANGELOG.md`,
commit, `git tag -a vX.Y.Z -m vX.Y.Z`, `git push --atomic origin main vX.Y.Z`. The release workflow refuses a tag that
does not match the version in `main.go`, or a tag that is not on `main`.

## What GitHub checks (`.github/workflows/`)
| Workflow | When | What |
|---|---|---|
| `ci.yml` | every push to `main`, every pull request | gofmt; `go vet` and a build for all six systems we ship; tests on Windows, macOS and Linux; the race detector on Linux; the embedded PowerShell scripts parse in Windows PowerShell 5.1 and PowerShell 7 |
| `release.yml` | a tag `v*` is pushed | the tag matches `main.go` and sits on `main`; format, vet, tests; builds the downloads; publishes with the CHANGELOG text |
| `security.yml` | every Monday and by hand | `govulncheck` and CodeQL. Never blocks your work - look at the Security tab if it reports something |
| `dependabot.yml` | weekly | proposes updates for the GitHub Actions versions |

The job names in `ci.yml` are what branch protection waits for; they are listed under `requiredChecks` in `.gitship.json`.
If you rename a job, change it there too.

What GitHub cannot check: the real Windows firewall, AVG, the UAC prompt, a Mac. Before each release run this list on a real PC:
- [ ] Windows: one UAC prompt, then the page; Check, phone test, Devices, Activity, Folders, sign-in toggle
- [ ] Windows: kill the program during a phone test, start it again, `auditpol /get /subcategory:"Filtering Platform Connection"` is back to its old value
- [ ] Windows: starting the program a second time only opens the page
- [ ] macOS: Check, phone test, Devices (File Sharing on, nobody connected must not show an error)
- [ ] CHANGELOG.md says what a person using the tool will notice

## The project website (GitHub Pages)
`docs/index.html` is a one-page website (it uses `docs/assets/` and `docs/screenshots/`). To publish it once: on GitHub open **Settings > Pages**, set **Source: Deploy from a branch**, **Branch: main**, **Folder: /docs**, press Save. The address is `https://<your-name>.github.io/<repository>/`. The page finds the repository address from that URL, so its Download and Source links need no editing. `docs/.nojekyll` stops GitHub from rebuilding the files. After a redesign, take new screenshots (they use demo data) and replace the files in `docs/screenshots/` with the same names.


## After creating the GitHub repository (once)
The README and the issue form contain `YOUR-USER` / `YOUR-REPO`. Run `bash scripts/set-repo-address.sh <github-name> <repository-name>`
(Windows PowerShell: `.\scripts\set-repo-address.ps1 <github-name> <repository-name>`), check `git diff`, commit and push.
