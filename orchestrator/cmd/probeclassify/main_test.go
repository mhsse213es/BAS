package main

import (
	"io"
	"os"
	"regexp"
	"testing"
)

// The tool reads ../scenarios relative to the orchestrator directory. Against the real library it must load it and
// classify at least some hand-authored steps; "classified: 0" would mean the classifier is not being consulted.
func TestMainClassifiesTheScenarioLibrary(t *testing.T) {
	t.Chdir("../..")
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	out := make(chan []byte, 1)
	go func() { b, _ := io.ReadAll(r); out <- b }()
	main()
	os.Stdout = old
	_ = w.Close()
	got := string(<-out)

	if !regexp.MustCompile(`(?m)^total custom/hand-authored steps: [1-9]`).MatchString(got) ||
		!regexp.MustCompile(`(?m)^classified: [1-9]`).MatchString(got) {
		t.Fatalf("unexpected summary:\n%.600s", got)
	}
}
