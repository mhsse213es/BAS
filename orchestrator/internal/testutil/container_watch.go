package testutil

import (
	"context"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/moby/moby/api/types/container"
)

// containerWatchInterval is how often the harness checks that its database container is still running.
const containerWatchInterval = 2 * time.Second

// containerObserver is the part of a testcontainers container the watcher needs. A fake implements it in tests.
type containerObserver interface {
	State(ctx context.Context) (*container.State, error)
	Logs(ctx context.Context) (io.ReadCloser, error)
}

// watchContainer reports to out if the database container stops (or disappears) while the harness still owns it, and
// returns a stop function the harness calls before it terminates the container itself.
//
// CI has intermittently lost its Postgres container mid-run: connections reset, then refused. The workflow already
// records Docker events, but they only reach the end of a long run and say who the container was, not why it stopped.
// This reports at the moment it happens, in the failing test's own output: the exit code, whether the kernel OOM-killed
// it, and the last lines of Postgres's own log, which separate a requested shutdown ("received fast shutdown request")
// from a crash ("terminated by signal 9").
func watchContainer(obs containerObserver, id string, interval time.Duration, out io.Writer) (stop func()) {
	quit := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		failures := 0
		for {
			select {
			case <-quit:
				return
			case <-ticker.C:
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			st, err := obs.State(ctx)
			cancel()
			if err != nil {
				// One failed inspect is a hiccup in the Docker daemon. Two in a row means the container is gone.
				if failures++; failures < 2 {
					continue
				}
				if stopped(quit) {
					return
				}
				fmt.Fprintf(out, "testutil: database container %s can no longer be inspected (removed or the daemon is gone): %v\n", id, err)
				return
			}
			failures = 0
			if st.Running {
				continue
			}
			if stopped(quit) {
				return
			}
			fmt.Fprint(out, describeStoppedContainer(obs, id, st))
			return
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() { close(quit) })
		<-done
	}
}

func stopped(quit <-chan struct{}) bool {
	select {
	case <-quit:
		return true
	default:
		return false
	}
}

// describeStoppedContainer builds the report for a container that is no longer running.
func describeStoppedContainer(obs containerObserver, id string, st *container.State) string {
	var b strings.Builder
	fmt.Fprintf(&b, "testutil: DATABASE TEST CONTAINER %s STOPPED WHILE A TEST WAS STILL USING IT\n", id)
	fmt.Fprintf(&b, "  status=%q exitCode=%d oomKilled=%v error=%q startedAt=%s finishedAt=%s\n",
		st.Status, st.ExitCode, st.OOMKilled, st.Error, st.StartedAt, st.FinishedAt)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rc, err := obs.Logs(ctx)
	if err != nil {
		fmt.Fprintf(&b, "  container log unavailable: %v\n", err)
		return b.String()
	}
	defer rc.Close()
	raw, _ := io.ReadAll(io.LimitReader(rc, 1<<20))
	b.WriteString("  last container log lines:\n")
	for _, line := range lastLines(printable(string(raw)), 40) {
		b.WriteString("    " + line + "\n")
	}
	return b.String()
}

// printable drops the control bytes of Docker's multiplexed log framing, keeping newlines and tabs.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || r >= 0x20 && r != 0x7f && r != 0xfffd {
			return r
		}
		return -1
	}, s)
}

func lastLines(s string, n int) []string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return lines
}
