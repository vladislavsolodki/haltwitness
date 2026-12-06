package main

import (
	"fmt"
	"go/scanner"
	"go/token"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
)

// Scan comment tokens so directive spellings in strings and examples remain valid.
var suppression = regexp.MustCompile(`(?im)\bNOSONAR\b|\#nosec\b|^[\t /*]*(?:nolint\b|noinspection\b|lint:(?:file-)?ignore\b|gosec:disable\b)`)

// main runs the source checker and exits with its result.
func main() {
	os.Exit(check(".", os.Stderr))
}

// check walks authored Go sources and reports file or suppression errors.
func check(root string, errors io.Writer) int {
	result := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && ignored(d.Name()) {
			return filepath.SkipDir
		}
		if !d.IsDir() && filepath.Ext(path) == ".go" && !checkFile(path, errors) {
			result = 1
		}
		return nil
	})
	if err != nil {
		fmt.Fprintln(errors, err)
		return 1
	}
	return result
}

// ignored identifies directories containing tooling state, build output, or vendored source.
func ignored(name string) bool {
	switch name {
	case ".git", ".scannerwork", "dist", "bin", "vendor":
		return true
	default:
		return false
	}
}

// checkFile scans Go tokens for analyzer directives and lexical errors.
func checkFile(path string, errors io.Writer) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintln(errors, err)
		return false
	}
	file := token.NewFileSet().AddFile(path, -1, len(data))
	s := new(scanner.Scanner)
	s.Init(file, data, func(p token.Position, message string) { fmt.Fprintln(errors, p, message) }, scanner.ScanComments)
	clean := true
	for {
		pos, kind, text := s.Scan()
		switch kind {
		case token.EOF:
			return clean && s.ErrorCount == 0
		case token.COMMENT:
			if suppression.MatchString(text) {
				fmt.Fprintln(errors, file.Position(pos), "comment-based analyzer suppression")
				clean = false
			}
		}
	}
}
