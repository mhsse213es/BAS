package main

import (
	"slices"
	"testing"
)

func TestSplitCSVTrimsAndDropsEmptyParts(t *testing.T) {
	if got := splitCSV(""); got != nil {
		t.Errorf("empty input = %v, want nil", got)
	}
	if got := splitCSV(" banking , ,financial-services,"); !slices.Equal(got, []string{"banking", "financial-services"}) {
		t.Errorf("got %q", got)
	}
}
