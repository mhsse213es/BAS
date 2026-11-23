package testutil

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
)

type fakeContainer struct {
	mu      sync.Mutex
	state   container.State
	stateEr error
	log     string
}

func (f *fakeContainer) State(context.Context) (*container.State, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.stateEr != nil {
		return nil, f.stateEr
	}
	s := f.state
	return &s, nil
}

func (f *fakeContainer) Logs(context.Context) (io.ReadCloser, error) {
	return io.NopCloser(strings.NewReader(f.log)), nil
}

func (f *fakeContainer) set(fn func(*container.State)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(&f.state)
}

// safeBuffer is a bytes.Buffer the watcher goroutine and the test can both touch.
type safeBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuffer) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *safeBuffer) String() string             { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if ok() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// A container that stops under a test is reported with its exit code, OOM flag and its own log tail, so the cause is
// visible in the failing test's output.
func TestWatchContainer_ReportsAnUnexpectedStopWithItsCauseAndLog(t *testing.T) {
	f := &fakeContainer{log: "\x01\x00\x00\x00\x00\x00\x00\x2aLOG: received fast shutdown request\nLOG: database system is shut down\n"}
	f.set(func(s *container.State) { s.Running = true; s.Status = "running" })
	var out safeBuffer
	stop := watchContainer(f, "abc123", 5*time.Millisecond, &out)
	defer stop()

	f.set(func(s *container.State) { s.Running = false; s.Status = "exited"; s.ExitCode = 137; s.OOMKilled = true })
	waitFor(t, "the stop to be reported", func() bool { return strings.Contains(out.String(), "STOPPED WHILE A TEST") })

	got := out.String()
	for _, want := range []string{"abc123", "exitCode=137", "oomKilled=true", `status="exited"`, "received fast shutdown request", "database system is shut down"} {
		if !strings.Contains(got, want) {
			t.Errorf("report is missing %q:\n%s", want, got)
		}
	}
	if strings.ContainsRune(got, 0) || strings.ContainsRune(got, 1) {
		t.Errorf("Docker's log framing bytes leaked into the report: %q", got)
	}
}

// Stopping the watcher first, as the harness does before it terminates the container itself, reports nothing.
func TestWatchContainer_OurOwnTerminationIsNotReported(t *testing.T) {
	f := &fakeContainer{}
	f.set(func(s *container.State) { s.Running = true })
	var out safeBuffer
	stop := watchContainer(f, "abc123", 5*time.Millisecond, &out)
	time.Sleep(30 * time.Millisecond)
	stop()
	f.set(func(s *container.State) { s.Running = false; s.Status = "exited" })
	time.Sleep(30 * time.Millisecond)
	if got := out.String(); got != "" {
		t.Fatalf("our own shutdown was reported as a failure:\n%s", got)
	}
}

// One failed inspect is a daemon hiccup and is not reported; two in a row mean the container is gone.
func TestWatchContainer_AContainerThatDisappearsIsReportedAfterTwoFailedInspects(t *testing.T) {
	f := &fakeContainer{}
	f.set(func(s *container.State) { s.Running = true })
	var out safeBuffer
	stop := watchContainer(f, "abc123", 5*time.Millisecond, &out)
	defer stop()

	f.mu.Lock()
	f.stateEr = errors.New("No such container: abc123")
	f.mu.Unlock()
	waitFor(t, "the disappearance to be reported", func() bool { return strings.Contains(out.String(), "can no longer be inspected") })
	if !strings.Contains(out.String(), "No such container") {
		t.Errorf("the inspect error is missing from the report:\n%s", out.String())
	}
}

func TestWatchContainer_ASingleFailedInspectIsNotReported(t *testing.T) {
	f := &fakeContainer{}
	f.set(func(s *container.State) { s.Running = true })
	var out safeBuffer
	stop := watchContainer(f, "abc123", 20*time.Millisecond, &out)
	f.mu.Lock()
	f.stateEr = errors.New("daemon busy")
	f.mu.Unlock()
	time.Sleep(25 * time.Millisecond) // about one tick
	f.mu.Lock()
	f.stateEr = nil
	f.mu.Unlock()
	time.Sleep(80 * time.Millisecond)
	stop()
	if got := out.String(); got != "" {
		t.Fatalf("a single transient inspect failure was reported:\n%s", got)
	}
}
