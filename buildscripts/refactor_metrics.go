//go:build ignore

// Command refactor_metrics snapshots Go source/test metrics and compares two
// snapshots. It uses only the Go standard library and is intentionally run by
// explicit file path (the build tag keeps it separate from other buildscripts
// commands).
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/scanner"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const schemaVersion = 1

type Totals struct {
	NonTestFiles     int `json:"nonTestFiles"`
	NonTestRaw       int `json:"nonTestRawLines"`
	NonTestEff       int `json:"nonTestEffectiveLines"`
	GenNonTestFiles  int `json:"generatedNonTestFiles"`
	GenNonTestRaw    int `json:"generatedNonTestRawLines"`
	GenNonTestEff    int `json:"generatedNonTestEffectiveLines"`
	HandNonTestFiles int `json:"handwrittenNonTestFiles"`
	HandNonTestRaw   int `json:"handwrittenNonTestRawLines"`
	HandNonTestEff   int `json:"handwrittenNonTestEffectiveLines"`

	TestFiles     int `json:"testFiles"`
	TestRaw       int `json:"testRawLines"`
	TestEff       int `json:"testEffectiveLines"`
	GenTestFiles  int `json:"generatedTestFiles"`
	GenTestRaw    int `json:"generatedTestRawLines"`
	GenTestEff    int `json:"generatedTestEffectiveLines"`
	HandTestFiles int `json:"handwrittenTestFiles"`
	HandTestRaw   int `json:"handwrittenTestRawLines"`
	HandTestEff   int `json:"handwrittenTestEffectiveLines"`

	NonTestFunctions int     `json:"nonTestFunctions"`
	TestFunctions    int     `json:"testFunctions"`
	AverageSpan      float64 `json:"averageNonTestFunctionSpan"`
	MaxSpan          int     `json:"maxNonTestFunctionSpan"`
}

type PackageMetric struct {
	Package string `json:"package"`
	Totals
}

type FunctionMetric struct {
	Package          string `json:"package"`
	File             string `json:"file"`
	Function         string `json:"function"`
	Line             int    `json:"line"`
	Span             int    `json:"span"`
	Branches         int    `json:"branches"`
	BooleanDecisions int    `json:"booleanDecisions"`
	Test             bool   `json:"test"`
}

type Snapshot struct {
	SchemaVersion int              `json:"schemaVersion"`
	Root          string           `json:"root"`
	Totals        Totals           `json:"totals"`
	Packages      []PackageMetric  `json:"packages"`
	Functions     []FunctionMetric `json:"functions"`
}

type PackageDelta struct {
	Package string `json:"package"`
	Delta   Totals `json:"delta"`
}

type CompareOutput struct {
	SchemaVersion int            `json:"schemaVersion"`
	TotalDelta    Totals         `json:"totalDelta"`
	PackageDeltas []PackageDelta `json:"packageDeltas"`
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "snapshot":
		err = runSnapshot(os.Args[2:])
	case "compare":
		err = runCompare(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "refactor_metrics: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: refactor_metrics snapshot --root DIR --output FILE | compare --before FILE --after FILE --output FILE")
	os.Exit(2)
}

func runSnapshot(args []string) error {
	fs := flag.NewFlagSet("snapshot", flag.ContinueOnError)
	rootFlag := fs.String("root", ".", "repository root")
	outputFlag := fs.String("output", "", "output snapshot JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *outputFlag == "" {
		return errors.New("snapshot requires --output")
	}
	root, err := filepath.Abs(*rootFlag)
	if err != nil {
		return err
	}
	snapshot, err := takeSnapshot(root)
	if err != nil {
		return err
	}
	return writeJSON(*outputFlag, snapshot)
}

func runCompare(args []string) error {
	fs := flag.NewFlagSet("compare", flag.ContinueOnError)
	beforeFlag := fs.String("before", "", "before snapshot JSON")
	afterFlag := fs.String("after", "", "after snapshot JSON")
	outputFlag := fs.String("output", "", "output comparison JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *beforeFlag == "" || *afterFlag == "" || *outputFlag == "" {
		return errors.New("compare requires --before, --after, and --output")
	}
	before, err := readSnapshot(*beforeFlag)
	if err != nil {
		return fmt.Errorf("before: %w", err)
	}
	after, err := readSnapshot(*afterFlag)
	if err != nil {
		return fmt.Errorf("after: %w", err)
	}
	out := compareSnapshots(before, after)
	return writeJSON(*outputFlag, out)
}

func readSnapshot(path string) (Snapshot, error) {
	var snapshot Snapshot
	data, err := os.ReadFile(path)
	if err != nil {
		return snapshot, err
	}
	if err := json.Unmarshal(data, &snapshot); err != nil {
		return snapshot, err
	}
	if snapshot.SchemaVersion != schemaVersion {
		return snapshot, fmt.Errorf("unsupported schema version %d (want %d)", snapshot.SchemaVersion, schemaVersion)
	}
	return snapshot, nil
}

func writeJSON(path string, value any) error {
	if dir := filepath.Dir(path); dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0o644)
}

func takeSnapshot(root string) (Snapshot, error) {
	snapshot := Snapshot{SchemaVersion: schemaVersion, Root: filepath.ToSlash(root), Packages: []PackageMetric{}, Functions: []FunctionMetric{}}
	packages := map[string]*Totals{}
	spans := make([]int, 0)
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if path != root {
				switch entry.Name() {
				case ".git", ".worktrees", ".superpowers", ".omagents", "vendor":
					return filepath.SkipDir
				}
			}
			return nil
		}
		if !strings.HasSuffix(entry.Name(), ".go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		pkg := filepath.ToSlash(filepath.Dir(rel))
		if pkg == "." {
			pkg = "."
		}
		if packages[pkg] == nil {
			packages[pkg] = &Totals{}
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		raw := rawLines(src)
		eff := effectiveLines(path, src)
		fset := token.NewFileSet()
		parsed, err := parser.ParseFile(fset, path, src, parser.ParseComments)
		if err != nil {
			return fmt.Errorf("parse %s: %w", rel, err)
		}
		generated := ast.IsGenerated(parsed)
		isTest := strings.HasSuffix(rel, "_test.go")
		p := packages[pkg]
		if isTest {
			snapshot.Totals.TestFiles++
			snapshot.Totals.TestRaw += raw
			snapshot.Totals.TestEff += eff
			p.TestFiles++
			p.TestRaw += raw
			p.TestEff += eff
			if generated {
				snapshot.Totals.GenTestFiles++
				snapshot.Totals.GenTestRaw += raw
				snapshot.Totals.GenTestEff += eff
				p.GenTestFiles++
				p.GenTestRaw += raw
				p.GenTestEff += eff
			} else {
				snapshot.Totals.HandTestFiles++
				snapshot.Totals.HandTestRaw += raw
				snapshot.Totals.HandTestEff += eff
				p.HandTestFiles++
				p.HandTestRaw += raw
				p.HandTestEff += eff
			}
		} else {
			snapshot.Totals.NonTestFiles++
			snapshot.Totals.NonTestRaw += raw
			snapshot.Totals.NonTestEff += eff
			p.NonTestFiles++
			p.NonTestRaw += raw
			p.NonTestEff += eff
			if generated {
				snapshot.Totals.GenNonTestFiles++
				snapshot.Totals.GenNonTestRaw += raw
				snapshot.Totals.GenNonTestEff += eff
				p.GenNonTestFiles++
				p.GenNonTestRaw += raw
				p.GenNonTestEff += eff
			} else {
				snapshot.Totals.HandNonTestFiles++
				snapshot.Totals.HandNonTestRaw += raw
				snapshot.Totals.HandNonTestEff += eff
				p.HandNonTestFiles++
				p.HandNonTestRaw += raw
				p.HandNonTestEff += eff
			}
		}
		for _, decl := range parsed.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			name := fn.Name.Name
			if fn.Recv != nil && len(fn.Recv.List) > 0 {
				name = exprString(fset, fn.Recv.List[0].Type) + "." + name
			}
			branches, boolean := countDecisions(fn.Body)
			start := fset.Position(fn.Pos()).Line
			end := fset.Position(fn.End()).Line
			span := end - start + 1
			fm := FunctionMetric{Package: pkg, File: rel, Function: name, Line: start, Span: span, Branches: branches, BooleanDecisions: boolean, Test: isTest}
			snapshot.Functions = append(snapshot.Functions, fm)
			if isTest {
				snapshot.Totals.TestFunctions++
				p.TestFunctions++
			} else {
				snapshot.Totals.NonTestFunctions++
				p.NonTestFunctions++
				spans = append(spans, span)
			}
		}
		return nil
	})
	if err != nil {
		return snapshot, err
	}
	if len(spans) > 0 {
		total := 0
		for _, span := range spans {
			total += span
			if span > snapshot.Totals.MaxSpan {
				snapshot.Totals.MaxSpan = span
			}
		}
		snapshot.Totals.AverageSpan = float64(total) / float64(len(spans))
	}
	names := make([]string, 0, len(packages))
	for name := range packages {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		snapshot.Packages = append(snapshot.Packages, PackageMetric{Package: name, Totals: *packages[name]})
	}
	sort.Slice(snapshot.Functions, func(i, j int) bool {
		a, b := snapshot.Functions[i], snapshot.Functions[j]
		if a.Package != b.Package {
			return a.Package < b.Package
		}
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.Function < b.Function
	})
	return snapshot, nil
}

func rawLines(src []byte) int {
	if len(src) == 0 {
		return 0
	}
	n := bytes.Count(src, []byte{'\n'})
	if !bytes.HasSuffix(src, []byte{'\n'}) {
		n++
	}
	return n
}

func effectiveLines(path string, src []byte) int {
	fset := token.NewFileSet()
	file := fset.AddFile(path, -1, len(src))
	var s scanner.Scanner
	s.Init(file, src, nil, scanner.ScanComments)
	lines := map[int]bool{}
	for {
		pos, tok, _ := s.Scan()
		if tok == token.EOF {
			break
		}
		if tok == token.COMMENT {
			continue
		}
		lines[fset.Position(pos).Line] = true
	}
	return len(lines)
}

func exprString(fset *token.FileSet, expr ast.Expr) string {
	var b bytes.Buffer
	if err := format.Node(&b, fset, expr); err != nil {
		return ""
	}
	return b.String()
}

func countDecisions(body *ast.BlockStmt) (branches, boolean int) {
	if body == nil {
		return 0, 0
	}
	ast.Inspect(body, func(node ast.Node) bool {
		switch x := node.(type) {
		case *ast.IfStmt, *ast.ForStmt, *ast.RangeStmt, *ast.CaseClause, *ast.CommClause, *ast.SwitchStmt, *ast.TypeSwitchStmt:
			branches++
		case *ast.BinaryExpr:
			if x.Op == token.LAND || x.Op == token.LOR {
				boolean++
			}
		}
		return true
	})
	return branches, boolean
}

func subtractTotals(after, before Totals) Totals {
	return Totals{
		NonTestFiles:     after.NonTestFiles - before.NonTestFiles,
		NonTestRaw:       after.NonTestRaw - before.NonTestRaw,
		NonTestEff:       after.NonTestEff - before.NonTestEff,
		GenNonTestFiles:  after.GenNonTestFiles - before.GenNonTestFiles,
		GenNonTestRaw:    after.GenNonTestRaw - before.GenNonTestRaw,
		GenNonTestEff:    after.GenNonTestEff - before.GenNonTestEff,
		HandNonTestFiles: after.HandNonTestFiles - before.HandNonTestFiles,
		HandNonTestRaw:   after.HandNonTestRaw - before.HandNonTestRaw,
		HandNonTestEff:   after.HandNonTestEff - before.HandNonTestEff,
		TestFiles:        after.TestFiles - before.TestFiles,
		TestRaw:          after.TestRaw - before.TestRaw,
		TestEff:          after.TestEff - before.TestEff,
		GenTestFiles:     after.GenTestFiles - before.GenTestFiles,
		GenTestRaw:       after.GenTestRaw - before.GenTestRaw,
		GenTestEff:       after.GenTestEff - before.GenTestEff,
		HandTestFiles:    after.HandTestFiles - before.HandTestFiles,
		HandTestRaw:      after.HandTestRaw - before.HandTestRaw,
		HandTestEff:      after.HandTestEff - before.HandTestEff,
		NonTestFunctions: after.NonTestFunctions - before.NonTestFunctions,
		TestFunctions:    after.TestFunctions - before.TestFunctions,
		AverageSpan:      after.AverageSpan - before.AverageSpan,
		MaxSpan:          after.MaxSpan - before.MaxSpan,
	}
}

func compareSnapshots(before, after Snapshot) CompareOutput {
	out := CompareOutput{SchemaVersion: schemaVersion, TotalDelta: subtractTotals(after.Totals, before.Totals)}
	befores := map[string]Totals{}
	afters := map[string]Totals{}
	names := map[string]bool{}
	for _, p := range before.Packages {
		befores[p.Package] = p.Totals
		names[p.Package] = true
	}
	for _, p := range after.Packages {
		afters[p.Package] = p.Totals
		names[p.Package] = true
	}
	ordered := make([]string, 0, len(names))
	for name := range names {
		ordered = append(ordered, name)
	}
	sort.Strings(ordered)
	for _, name := range ordered {
		out.PackageDeltas = append(out.PackageDeltas, PackageDelta{Package: name, Delta: subtractTotals(afters[name], befores[name])})
	}
	return out
}
