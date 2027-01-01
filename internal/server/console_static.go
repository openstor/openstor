/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package server

import (
	"io"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"

	consoleweb "github.com/openstor/openstor/internal/console/web"
)

const consoleBasePath = "/openstor/console/"

func serveConsoleFile(w http.ResponseWriter, r *http.Request, filesystem fs.FS, name string) bool {
	if !fs.ValidPath(name) {
		return false
	}
	file, err := filesystem.Open(name)
	if err != nil {
		return false
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || info.IsDir() {
		return false
	}
	reader, ok := file.(io.ReadSeeker)
	if !ok {
		return false
	}
	if strings.HasPrefix(name, "_next/static/") {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else if name == "index.html" {
		w.Header().Set("Cache-Control", "no-store")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if ctype := mime.TypeByExtension(path.Ext(name)); ctype != "" {
		w.Header().Set("Content-Type", ctype)
	}
	http.ServeContent(w, r, info.Name(), info.ModTime(), reader)
	return true
}

func (rt *App) serveConsoleStatic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.URL.Path == strings.TrimSuffix(consoleBasePath, "/") {
		target := consoleBasePath
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, target, http.StatusPermanentRedirect)
		return
	}
	if !strings.HasPrefix(r.URL.Path, consoleBasePath) {
		http.NotFound(w, r)
		return
	}
	filesystem := consoleweb.FS()
	rel := strings.TrimPrefix(r.URL.Path, consoleBasePath)
	trimmedRel := strings.TrimSuffix(rel, "/")
	// Decide SPA fallback from the original request path (before appending
	// index.html for directory-style URLs) so trailing-slash deep routes match.
	spaFallback := trimmedRel == "" || path.Ext(path.Base(trimmedRel)) == ""
	if rel == "" || strings.HasSuffix(rel, "/") {
		rel += "index.html"
	}
	if !fs.ValidPath(rel) {
		http.NotFound(w, r)
		return
	}
	if serveConsoleFile(w, r, filesystem, rel) {
		return
	}
	if info, err := fs.Stat(filesystem, rel); err == nil && info.IsDir() {
		if serveConsoleFile(w, r, filesystem, path.Join(rel, "index.html")) {
			return
		}
	}
	if spaFallback {
		if serveConsoleFile(w, r, filesystem, "index.html") {
			return
		}
	}
	http.NotFound(w, r)
}

// ConsoleAssetIdentity returns the embedded Console identity for diagnostics and release evidence.
func ConsoleAssetIdentity() map[string]string {
	return map[string]string{
		"version":           consoleweb.AssetVersion,
		"sha256":            consoleweb.AssetSHA256,
		"sourceRepository":  consoleweb.SourceRepository,
		"sourceTag":         consoleweb.SourceTag,
		"sourceCommit":      consoleweb.SourceCommit,
		"consoleRepository": consoleweb.ConsoleRepository,
		"consoleTag":        consoleweb.ConsoleTag,
		"consoleCommit":     consoleweb.ConsoleCommit,
	}
}
