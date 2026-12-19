package platform

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// The PC test kit (tools/pc-test-kit) must run the same PowerShell scripts that the program runs.
func TestPcTestKitDriverIsInStepWithTheProgram(t *testing.T) {
	root := filepath.Join("..", "..", "tools", "pc-test-kit", "driver")
	for name, embedded := range map[string][]byte{"winlib.ps1": winLibPS, "windriver.ps1": winDriverPS} {
		got, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Skipf("the kit is not part of this checkout: %v", err)
		}
		if !bytes.Equal(bytes.ReplaceAll(got, []byte("\r\n"), []byte("\n")), bytes.ReplaceAll(embedded, []byte("\r\n"), []byte("\n"))) {
			t.Errorf("tools/pc-test-kit/driver/%s differs from internal/platform/%s - run: bash scripts/sync-kit.sh", name, name)
		}
	}
}
