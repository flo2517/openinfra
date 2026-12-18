package dashboard

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestDashboardAssetsLoadInABrowser evaluates every <script> index.html
// loads, in order, against one shared global context -- the thing a
// browser does and no other test here does.
//
// The gap this closes is not theoretical. Every Go test in this package
// serves the assets as bytes and asserts on JSON from the handlers; none
// of them ever evaluates a line of the JavaScript. So when auth.js
// arrived declaring a top-level `const $` that app.js already declared,
// the redeclaration SyntaxError meant app.js never executed and the
// entire main dashboard went blank -- with a fully green test suite and a
// green CI run.
//
// It deliberately does NOT skip when node is missing. A test that skips
// itself into silence reports as a pass, which is the precise failure
// mode issue #98 was filed for (Postgres-backed tests skipping in CI and
// the job going green anyway). CI installs node explicitly for this
// reason; a local run without node should fail loudly and tell you what
// to install.
func TestDashboardAssetsLoadInABrowser(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatalf("node is required to run the dashboard asset harness and was not found on PATH: %v\n"+
			"Install Node.js (any maintained LTS) and re-run. This test is not skipped when node is\n"+
			"absent on purpose -- a skipped test reports as a pass, and this is the only test that\n"+
			"catches a dashboard that fails to load at all.", err)
	}

	output, err := exec.Command(node, "assets_browser_harness.js", "assets").CombinedOutput()
	if err != nil {
		t.Fatalf("dashboard assets failed to load the way a browser loads them:\n%s", strings.TrimSpace(string(output)))
	}
	t.Log(strings.TrimSpace(string(output)))
}

// TestDashboardKeepsNoSigningKeyInBrowserStorage is ADR-063's test 1 for
// the existing dashboard (ADR-014 Amendment 1): auth.js must remove the
// legacy `openinfra_wallet_key` JWK from localStorage once the person has
// saved or discarded it (and an unreadable entry at once), write nothing
// key-shaped to any storage during a login, and never touch crypto.subtle.
// Like the load test above it runs under node and is not skipped without it.
func TestDashboardKeepsNoSigningKeyInBrowserStorage(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatalf("node is required to run the dashboard auth storage harness and was not found on PATH: %v", err)
	}
	output, err := exec.Command(node, "auth_storage_harness.js", "assets").CombinedOutput()
	if err != nil {
		t.Fatalf("auth.js broke the no-key-in-browser-storage contract:\n%s", strings.TrimSpace(string(output)))
	}
	t.Log(strings.TrimSpace(string(output)))
}

// TestDashboardAssetsDoNotPersistKeys is a static backstop for the harness
// above: no asset may write to localStorage at all, or touch the key-
// management half of WebCrypto. A page that never stores anything long-lived
// has nothing for an XSS to read (ADR-063 §3).
func TestDashboardAssetsDoNotPersistKeys(t *testing.T) {
	files, err := filepath.Glob("assets/*.js")
	if err != nil || len(files) == 0 {
		t.Fatalf("no dashboard assets found: %v", err)
	}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for lineNumber, line := range strings.Split(string(data), "\n") {
			code := line
			if i := strings.Index(code, "//"); i >= 0 {
				code = code[:i]
			}
			for _, forbidden := range []string{"localStorage.setItem", "indexedDB", "generateKey", "exportKey", "crypto.subtle.sign"} {
				if strings.Contains(code, forbidden) {
					t.Errorf("%s:%d uses %q: the dashboard must not generate, hold or export a signing key (ADR-014 Amendment 1)", file, lineNumber+1, forbidden)
				}
			}
		}
	}
}
