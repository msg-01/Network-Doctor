# Contributing

Bug reports with a pasted report (Check page > *Download report*) are the most useful contribution - the Windows and
macOS parts especially need testing on real machines.

## Run it
```
go run ./cmd/smbdoctor          # opens the browser
go test ./...                   # unit tests, no admin rights needed
```

## Where things go
| You want to... | Edit |
|---|---|
| add or change a check / its wording | `internal/core/rules.go` (pure, add a test in `core_test.go`) |
| read something new from the OS | `internal/platform/<os>.go`, return it through `internal/model` |
| add a fix button | `PlanFix` + `ApplyFix` in the platform file, then give the finding a `FixID` |
| change the look | `internal/web/static/index.html` (one file, no build step, no libraries) |

Rules never call the operating system; collectors never decide anything. Keep it that way and the tests stay simple.

## Live test on Linux
With Samba installed and a share for a user called `alice`:
`SMBDOCTOR_INTEGRATION=1 go test ./internal/platform -run Integration -v`

## Releasing
See `docs/RELEASING.md` - the separate gitship tool does the GitHub setup and the releases (configured by `.gitship.json`).
