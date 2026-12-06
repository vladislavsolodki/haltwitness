package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanner(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "input.go")
	for _, test := range []struct {
		source string
		code   int
	}{
		{"package p\nvar URL = \"https://example.test/a/*b*/\"\n", 0},
		{"package p\n// disallowed\n", 1},
		{"package p\n/* disallowed */\n", 1},
		{"package p\nvar fail = \"unterminated\n", 1},
	} {
		if err := os.WriteFile(path, []byte(test.source), 0600); err != nil {
			t.Fatal(err)
		}
		var diagnostics bytes.Buffer
		if got := check(root, &diagnostics); got != test.code {
			t.Fatal(got, diagnostics.String())
		}
	}
	var err bytes.Buffer
	if check(filepath.Join(root, "missing"), &err) != 1 || err.Len() == 0 {
		t.Fatal(err.String())
	}
	if checkFile(filepath.Join(root, "missing.go"), &err) || !strings.Contains(err.String(), "missing.go") {
		t.Fatal(err.String())
	}
}
