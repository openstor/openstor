// Command checkmutablestate scans production Go files with go/parser and go/ast
// and reports unsolicited package-level mutable variables and service-locator
// function patterns as JSON. It uses only the Go standard library so the Python
// boundary checker can invoke it for any repository layout.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

type mutableVar struct {
	Package   string `json:"package"`
	File      string `json:"file"`
	Name      string `json:"name"`
	Line      int    `json:"line"`
	Exported  bool   `json:"exported"`
	Generated bool   `json:"generated"`
}

type serviceLocator struct {
	Package string `json:"package"`
	File    string `json:"file"`
	Name    string `json:"name"`
	Line    int    `json:"line"`
	Pattern string `json:"pattern"`
}

type output struct {
	MutableVars     []mutableVar     `json:"mutableVars"`
	ServiceLocators []serviceLocator `json:"serviceLocators"`
}

var globalServiceLocator = regexp.MustCompile(`^(?:(?:Get|MustGet|Current|Default)Global[A-Za-z0-9_]*|Global[A-Z][A-Za-z0-9_]*|(?:get|mustGet|current|default)Global[A-Za-z0-9_]*)$`)

func main() {
	rootFlag := flag.String("root", ".", "repository root used for relative package/file names")
	flag.Parse()
	dirs := flag.Args()
	if len(dirs) == 0 {
		dirs = []string{"cmd", "pkg", "internal"}
	}

	root, err := filepath.Abs(*rootFlag)
	if err != nil {
		fatal(err)
	}
	result := output{MutableVars: []mutableVar{}, ServiceLocators: []serviceLocator{}}
	seenFiles := map[string]bool{}
	for _, dir := range dirs {
		start := filepath.Join(root, filepath.FromSlash(dir))
		info, err := os.Stat(start)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			fatal(err)
		}
		if !info.IsDir() {
			continue
		}
		err = filepath.WalkDir(start, func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() {
				if path != start && (entry.Name() == ".git" || entry.Name() == "vendor") {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
				return nil
			}
			abs, err := filepath.Abs(path)
			if err != nil {
				return err
			}
			if seenFiles[abs] {
				return nil
			}
			seenFiles[abs] = true
			return scanFile(root, abs, &result)
		})
		if err != nil {
			fatal(err)
		}
	}

	sort.Slice(result.MutableVars, func(i, j int) bool {
		a, b := result.MutableVars[i], result.MutableVars[j]
		if a.Package != b.Package {
			return a.Package < b.Package
		}
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.Name < b.Name
	})
	sort.Slice(result.ServiceLocators, func(i, j int) bool {
		a, b := result.ServiceLocators[i], result.ServiceLocators[j]
		if a.Package != b.Package {
			return a.Package < b.Package
		}
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.Name < b.Name
	})

	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(result); err != nil {
		fatal(err)
	}
}

func scanFile(root, path string, result *output) error {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
	if err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return err
	}
	rel = filepath.ToSlash(rel)
	pkg, err := filepath.Rel(root, filepath.Dir(path))
	if err != nil {
		return err
	}
	pkg = filepath.ToSlash(pkg)
	if pkg == "." {
		pkg = ""
	}
	generated := isGenerated(file)

	for _, decl := range file.Decls {
		switch node := decl.(type) {
		case *ast.GenDecl:
			if node.Tok != token.VAR {
				continue
			}
			for _, spec := range node.Specs {
				valueSpec, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for _, name := range valueSpec.Names {
					if name.Name == "_" || name.Name == "" {
						continue
					}
					result.MutableVars = append(result.MutableVars, mutableVar{
						Package:   pkg,
						File:      rel,
						Name:      name.Name,
						Line:      fset.Position(name.Pos()).Line,
						Exported:  ast.IsExported(name.Name),
						Generated: generated,
					})
				}
			}
		case *ast.FuncDecl:
			if node.Recv != nil || node.Name == nil {
				continue
			}
			if !globalServiceLocator.MatchString(node.Name.Name) {
				continue
			}
			result.ServiceLocators = append(result.ServiceLocators, serviceLocator{
				Package: pkg,
				File:    rel,
				Name:    node.Name.Name,
				Line:    fset.Position(node.Pos()).Line,
				Pattern: "global_service_locator",
			})
		}
	}
	return nil
}

func isGenerated(file *ast.File) bool {
	for _, group := range file.Comments {
		if group.Pos() >= file.Package {
			continue
		}
		text := group.Text()
		if strings.Contains(text, "Code generated") && strings.Contains(text, "DO NOT EDIT.") {
			return true
		}
	}
	return false
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "checkmutablestate:", err)
	os.Exit(1)
}
