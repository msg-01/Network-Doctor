# Contributing

Bug reports with a pasted report (Check page > *Download report*) are the most useful contribution - the Windows and
macOS parts especially need testing on real machines.

## Run it
```
go run ./cmd/networkdoctor          # opens the browser
go test ./...                   # unit tests, no admin rights needed (tests that need PowerShell or Samba skip themselves)
go vet ./...                    # also run with GOOS=windows and GOOS=darwin
```

## Where things go
| You want to... | Edit |
|---|---|
| add or change a check / its wording | `internal/core/rules.go` (pure, add a test in `core_test.go`) |
| read something new from the OS | `internal/platform/<os>.go`, return it through `internal/model` |
| add a fix button | `PlanFix` + `ApplyFix` in the platform file, then give the finding a `FixID` |
| change the look | `internal/web/static/index.html` (one file, no build step, no libraries; colours, type and rules in `docs/DESIGN.md`) |
| change the website or README picture | `docs/index.html`, `docs/screenshots/` (see `docs/RELEASING.md`) |

Rules never call the operating system; collectors never decide anything. Keep it that way and the tests stay simple.

## Live test on Linux
With Samba installed and a share for a user called `alice`:
`NETWORKDOCTOR_INTEGRATION=1 go test ./internal/platform -run Integration -v`

## Releasing
See `docs/RELEASING.md` - the separate gitship tool does the GitHub setup and the releases (configured by `.gitship.json`).

## Testing on a real Windows PC
`tools/pc-test-kit/` is a read-only script that checks a real Windows PC (normal and administrator run), times the program's own
PowerShell steps and zips the answers - see its `README.txt`. If you test on Windows, run it and attach the zip to your issue.
Its `driver/` folder is a copy of `internal/platform/winlib.ps1` and `windriver.ps1`; a test fails if the copies differ.
Copy them again with `bash scripts/sync-kit.sh` after changing those scripts.

## Pull requests
- One change per pull request, with a test for what it fixes. Say in the description which systems you tried it on.
- A line in `CHANGELOG.md` for anything a person using the tool will notice, written for that person, not for programmers.
- Be kind - see [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
