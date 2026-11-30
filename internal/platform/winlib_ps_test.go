package platform

import (
	"os/exec"
	"testing"
)

// The Windows collector library is PowerShell. Its logic that needs no Windows (the Security-log query, which is
// replaced by a fake) is tested in winlib_test.ps1. It runs here when PowerShell is installed (pwsh, or Windows
// PowerShell on Windows) and is skipped otherwise.
func TestWinlibPowerShellChecks(t *testing.T) {
	ps, err := exec.LookPath("pwsh")
	if err != nil {
		if ps, err = exec.LookPath("powershell"); err != nil {
			t.Skip("PowerShell is not installed")
		}
	}
	out, err := exec.Command(ps, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "winlib_test.ps1").CombinedOutput()
	if err != nil {
		t.Fatalf("winlib_test.ps1 failed: %v\n%s", err, out)
	}
	t.Logf("\n%s", out)
}
