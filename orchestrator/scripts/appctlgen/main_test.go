package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestGenerateOrdersStagesAppliesSafeDefaultsAndWiresUndoScripts(t *testing.T) {
	src, common := t.TempDir(), t.TempDir()
	write(t, common, "lib.ps1", "# comment dropped\n\nfunction Get-Oracle { 1 }\n")
	write(t, src, "header.yaml", "id: demo\r\nsteps:\r\n")
	write(t, src, "stages.json", `[{"id":"second","n":2,"name":"Two","technique_id":"T1059","reversible":false},
		{"id":"first","n":1,"name":"One","technique_id":"T1218"}]`)
	write(t, src, "first.ps1", "  Write-Output 'one'\n")
	write(t, src, "second.ps1", "Write-Output 'two'\n")
	write(t, src, "second.undo.ps1", "Write-Output 'undo two'\n")

	b, err := Generate(src, common)
	if err != nil {
		t.Fatal(err)
	}
	y := string(b)
	one, two := strings.Index(y, "- id: first"), strings.Index(y, "- id: second")
	if one < 0 || two < one {
		t.Fatalf("stages not ordered by n:\n%s", y)
	}
	first, second := y[one:two], y[two:]
	for _, want := range []string{"requires_priv: user", "production_safe: false", "reversible: true", "bas-appctl-*"} {
		if !strings.Contains(first, want) {
			t.Errorf("first step missing %q", want)
		}
	}
	if !strings.Contains(second, "reversible: false") || !strings.Contains(second, "undo two") || strings.Contains(second, "bas-appctl-*") {
		t.Errorf("second step must use its undo script instead of the default sweep:\n%s", second)
	}
	if strings.Contains(y, "comment dropped") || strings.Contains(y, "\r") {
		t.Error("comments and CR characters must not reach the output")
	}
}

func TestGenerateRefusesAStageWithoutATechnique(t *testing.T) {
	src, common := t.TempDir(), t.TempDir()
	write(t, common, "lib.ps1", "")
	write(t, src, "header.yaml", "id: demo\n")
	write(t, src, "stages.json", `[{"id":"x","n":1,"name":"No technique"}]`)
	if _, err := Generate(src, common); err == nil || !strings.Contains(err.Error(), "required") {
		t.Fatalf("err = %v, want a required-field error", err)
	}
}
