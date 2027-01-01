// Copyright (C) 2026 Vox Pupuli and contributors
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License along
// with this program; if not, write to the Free Software Foundation, Inc.,
// 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.

// Package outpath checks where an operator asked for private key material to be
// written.
package outpath

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Outside returns the absolute, symlink-free form of out, refusing a path
// inside dir and one whose directory does not exist. An empty dir excludes
// nothing. flag and dirName name the two in errors. The returned path is the one
// to create, so that what was checked is what gets created; whether it already
// exists is the caller's to judge.
func Outside(flag, out, dirName, dir string) (string, error) {
	// Split, not Dir or Abs: those resolve ".." in the text, whereas the file
	// system resolves it after following any symlink before it.
	parent, name := filepath.Split(out)
	if name == "" || name == "." || name == ".." {
		return "", fmt.Errorf("%s must name a file, not %q", flag, out)
	}
	if !filepath.IsAbs(out) {
		wd, err := os.Getwd()
		if err != nil {
			return "", fmt.Errorf("resolving %s: %w", flag, err)
		}
		parent = wd + string(filepath.Separator) + parent
	}

	realParent, err := resolveExisting(parent)
	if err != nil {
		return "", fmt.Errorf("resolving %s: %w", flag, err)
	}
	path := filepath.Join(realParent, name)
	if dir != "" {
		realDir, err := resolveExisting(dir)
		if err != nil {
			return "", fmt.Errorf("resolving %s: %w", dirName, err)
		}
		rel, err := filepath.Rel(realDir, path)
		if err != nil {
			return "", fmt.Errorf("comparing %s with %s: %w", flag, dirName, err)
		}
		if filepath.IsLocal(rel) {
			return "", fmt.Errorf("%s %s is inside %s %s: choose a path outside it", flag, out, dirName, dir)
		}
	}

	// Stat the directory as written: resolveExisting tolerates a missing one.
	if _, err := os.Stat(parent); err != nil {
		return "", fmt.Errorf("the directory for %s must already exist: %w", flag, err)
	}
	return path, nil
}

// Resolve returns the absolute, symlink-free form of path, which need not
// exist: what does not is appended as written.
func Resolve(path string) (string, error) {
	if !filepath.IsAbs(path) {
		wd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		// Not Join, which resolves ".." in the text.
		path = wd + string(filepath.Separator) + path
	}
	return resolveExisting(path)
}

// resolveExisting follows the symlinks in the longest part of the absolute
// path that exists, and appends the rest unchanged.
func resolveExisting(path string) (string, error) {
	var missing string
	for {
		resolved, err := filepath.EvalSymlinks(path)
		if err == nil {
			return filepath.Join(resolved, missing), nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return "", err
		}
		parent, name := filepath.Split(strings.TrimRight(path, string(filepath.Separator)))
		missing = filepath.Join(name, missing)
		path = parent
	}
}
