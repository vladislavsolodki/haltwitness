package main

import (
	"fmt"
	"go/scanner"
	"go/token"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

func main() {
	os.Exit(check(".", os.Stderr))
}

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

func ignored(name string) bool {
	switch name {
	case ".git", ".scannerwork", "dist", "bin", "vendor":
		return true
	default:
		return false
	}
}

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
		pos, kind, _ := s.Scan()
		switch kind {
		case token.EOF:
			return clean && s.ErrorCount == 0
		case token.COMMENT:
			fmt.Fprintln(errors, file.Position(pos), "unauthorized comment")
			clean = false
		}
	}
}
