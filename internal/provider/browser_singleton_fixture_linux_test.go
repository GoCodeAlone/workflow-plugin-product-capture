//go:build linux

package provider

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOwnedChromeFixtureReadiness(t *testing.T) {
	for _, tc := range []struct{ name, mode, want string }{
		{"early exit", "exit", "exited before"},
		{"wrong owner", "wrong", "lock owner"},
		{"bounded timeout", "none", "readiness deadline"},
		{"live owned lock", "owned", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			cmd := exec.Command("sleep", "30")
			if tc.mode == "exit" {
				cmd = exec.Command("sh", "-c", "printf 'synthetic startup failure\\n' >&2; exit 17")
			}
			diagnostic, stop := launchOwnedChromeFixture(t, cmd)
			if tc.mode == "wrong" || tc.mode == "owned" {
				host, err := os.Hostname()
				if err != nil {
					t.Fatal(err)
				}
				pid := cmd.Process.Pid
				if tc.mode == "wrong" {
					pid++
				}
				if err := os.Symlink(fmt.Sprintf("%s-%d", host, pid), filepath.Join(root, "SingletonLock")); err != nil {
					t.Fatal(err)
				}
			}
			deadline := 2 * time.Second
			if tc.mode == "none" {
				deadline = 250 * time.Millisecond
			}
			err := waitForOwnedChromeSingleton(cmd.Process.Pid, root, deadline)
			if tc.want == "" && err != nil {
				t.Fatal(err)
			}
			if tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("readiness error = %v, want %q", err, tc.want)
			}
			waitErr, cleanupErr := stop()
			if cleanupErr != nil {
				t.Fatal(cleanupErr)
			}
			if tc.mode == "exit" && (waitErr == nil || !strings.Contains(waitErr.Error(), "exit status 17") || !strings.Contains(diagnostic.String(), "synthetic startup failure")) {
				t.Fatalf("missing child exit evidence: %v %q", waitErr, diagnostic.String())
			}
		})
	}
}

// Launch only an owned command in the same dedicated group used by the
// production process policy. Keep the direct child unreaped until group
// termination verifies its identity, including on an early startup exit.
func launchOwnedChromeFixture(t *testing.T, cmd *exec.Cmd) (*boundedTailBuffer, func() (error, error)) {
	t.Helper()
	diagnostic := &boundedTailBuffer{max: 8192}
	cmd.Stderr = diagnostic
	cmd.WaitDelay = 2 * time.Second
	policy := newBrowserProcessPolicy()
	policy.Configure(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start owned Chrome fixture: %v", err)
	}
	var stopped bool
	var waitErr, cleanupErr error
	stop := func() (error, error) {
		if stopped {
			return waitErr, cleanupErr
		}
		stopped = true
		cleanupErr = policy.TerminateGroup(cmd, 2*time.Second)
		if cleanupErr != nil {
			_ = cmd.Process.Kill()
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case waitErr = <-done:
		case <-time.After(4 * time.Second):
			cleanupErr = fmt.Errorf("wait for owned fixture child after termination: deadline exceeded (group cleanup: %v)", cleanupErr)
		}
		return waitErr, cleanupErr
	}
	t.Cleanup(func() {
		if _, err := stop(); err != nil {
			t.Errorf("clean up owned Chrome fixture: %v", err)
		}
	})
	return diagnostic, stop
}

func waitForOwnedChromeSingleton(pid int, profileDir string, timeout time.Duration) error {
	host, err := os.Hostname()
	if err != nil {
		return err
	}
	expected := fmt.Sprintf("%s-%d", host, pid)
	deadline := time.Now().Add(timeout)
	for {
		identity, exists, err := readLinuxProcessIdentity(pid)
		if err != nil {
			return fmt.Errorf("inspect Chrome fixture child: %w", err)
		}
		if !exists || identity.state == 'Z' || identity.state == 'X' || identity.state == 'x' {
			return fmt.Errorf("Chrome fixture child exited before verified SingletonLock (state %q)", identity.state)
		}
		if identity.processGroupID != pid {
			return fmt.Errorf("Chrome fixture child is not leader of owned process group")
		}
		target, err := os.Readlink(filepath.Join(profileDir, "SingletonLock"))
		if err == nil {
			if target != expected {
				return fmt.Errorf("Chrome fixture lock owner does not match launched child")
			}
			after, live, err := readLinuxProcessIdentity(pid)
			if err != nil || !live || after.state == 'Z' || after.state == 'X' || after.state == 'x' || after.startTime != identity.startTime || after.processGroupID != pid {
				return fmt.Errorf("Chrome fixture child identity changed before lock verification: %v", err)
			}
			return nil
		}
		if !os.IsNotExist(err) {
			return fmt.Errorf("read Chrome fixture SingletonLock: %w", err)
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return fmt.Errorf("Chrome fixture readiness deadline exceeded before verified SingletonLock")
		}
		time.Sleep(min(25*time.Millisecond, remaining))
	}
}
