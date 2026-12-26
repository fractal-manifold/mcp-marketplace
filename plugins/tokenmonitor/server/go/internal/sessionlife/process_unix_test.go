//go:build !windows

package sessionlife

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

func zombieChildren(t *testing.T) int {
	t.Helper()
	out, err := exec.Command("ps", "-A", "-o", "ppid=,stat=").Output()
	if err != nil {
		t.Skipf("ps unavailable: %v", err)
	}
	n := 0
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == strconv.Itoa(os.Getpid()) && strings.HasPrefix(f[1], "Z") {
			n++
		}
	}
	return n
}

// The spawned executable is this test binary, which rejects --daemon and exits
// at once: the same shape as a daemon that cannot bind its port.
func TestStartDaemonReapsFailedChild(t *testing.T) {
	t.Setenv("TMON_RUNTIME_DIR", t.TempDir())
	for i := 0; i < 3; i++ {
		if err := StartDaemon(""); err != nil {
			t.Fatal(err)
		}
	}
	// Let every child exit before looking, so a missing Wait cannot pass.
	time.Sleep(time.Second)
	deadline := time.Now().Add(5 * time.Second)
	for zombieChildren(t) > 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d failed daemons left as zombies", zombieChildren(t))
		}
		time.Sleep(50 * time.Millisecond)
	}
}
