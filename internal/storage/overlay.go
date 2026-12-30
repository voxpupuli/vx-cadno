// Copyright (C) 2026 Chris Boot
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

package storage

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/voxpupuli/vx-cadno/internal/outpath"
)

// OverlayBackend wraps a Backend, redirecting reads and writes for a fixed
// set of logical keys to explicit local filesystem paths. The typical use
// is to keep the CA certificate and/or private key on local disk (or a
// mounted secret volume) even when the rest of the CA state lives in a
// remote backend such as etcd.
//
// Only single-blob keys (KeyCACert, KeyCAKey, KeyCAPubKey, etc.) are safe
// to override. Operations on list-style keys (csrPrefix, certPrefix) and
// append-style keys (KeyInventory) are always delegated to the underlying
// backend; AppendLine on an overridden key returns an error.
type OverlayBackend struct {
	base      Backend
	overrides map[string]string // logical key -> absolute local path

	// generatedKeyDir is the directory holding the key generated for each
	// certname, or "". A root key override inside it is never a root key: see
	// rootKeyAmongGeneratedKeys.
	generatedKeyDir string
}

// NewOverlayBackend returns a backend that serves overrides from local
// files and delegates everything else to base. Empty override values are
// ignored; the backend requires at least one non-empty override. All paths
// are resolved to absolutes.
func NewOverlayBackend(base Backend, overrides map[string]string) (*OverlayBackend, error) {
	if base == nil {
		return nil, fmt.Errorf("overlay backend requires a base backend")
	}
	clean := make(map[string]string, len(overrides))
	for k, p := range overrides {
		if p == "" {
			continue
		}
		abs, err := filepath.Abs(p)
		if err != nil {
			return nil, fmt.Errorf("resolving override path for %q: %w", k, err)
		}
		clean[k] = abs
	}
	if len(clean) == 0 {
		return nil, fmt.Errorf("overlay backend requires at least one non-empty override")
	}
	return &OverlayBackend{base: base, overrides: clean}, nil
}

// EnsureReady prepares the base backend and ensures each override's parent
// directory exists. Operators supplying a pre-existing file still need to
// ensure the directory mode is acceptable; EnsureReady only creates the
// directory when missing.
func (o *OverlayBackend) EnsureReady(ctx context.Context) error {
	if err := o.base.EnsureReady(ctx); err != nil {
		return err
	}
	for _, p := range o.overrides {
		if err := os.MkdirAll(filepath.Dir(p), DirPerm); err != nil {
			return err
		}
	}
	return nil
}

// rootKeyAmongGeneratedKeys reports whether key is the root key and its
// override lies inside generatedKeyDir, where <certname>_key.pem holds each
// generated key and root_key.pem is therefore the key of certname "root". Such a
// file is read as absent, never deleted and never written as a root key.
// Symlinks are resolved on both sides.
func (o *OverlayBackend) rootKeyAmongGeneratedKeys(key string) (bool, error) {
	p, ok := o.overrides[key]
	if key != KeyCARootKey || !ok || o.generatedKeyDir == "" {
		return false, nil
	}
	dir, err := outpath.Resolve(filepath.Dir(p))
	if err != nil {
		return false, fmt.Errorf("resolving the root key path %s: %w", p, err)
	}
	generated, err := outpath.Resolve(o.generatedKeyDir)
	if err != nil {
		return false, fmt.Errorf("resolving the private key directory: %w", err)
	}
	return dir == generated, nil
}

// rootKeyLocation implements rootKeyPlacer: the root key override, or "" when it
// is among the generated keys. An override that cannot be resolved is still
// named, as it is where the operator has to look.
func (o *OverlayBackend) rootKeyLocation() (string, bool) {
	p, ok := o.overrides[KeyCARootKey]
	if !ok {
		return "", false
	}
	if among, err := o.rootKeyAmongGeneratedKeys(KeyCARootKey); err == nil && among {
		return "", true
	}
	return p, true
}

// checkRootKeyWritable refuses a root key override inside generatedKeyDir.
func (o *OverlayBackend) checkRootKeyWritable() error {
	among, err := o.rootKeyAmongGeneratedKeys(KeyCARootKey)
	if err != nil || !among {
		return err
	}
	return fmt.Errorf("refusing to write the root key to %s: %s holds the generated keys, named after their "+
		"certnames, so %s there is the key of certname \"root\"; move ca_key_file to a directory of its own",
		o.overrides[KeyCARootKey], o.generatedKeyDir, RootKeyFileName)
}

// refuseBrokenRootKeyOverride is refuseBrokenKeyLink for an overridden root
// key, whose path vx-cadno chose. A ca_cert_file or ca_key_file link leading
// nowhere reads as absent, as it did before there was a root key.
func refuseBrokenRootKeyOverride(key, p string) error {
	if key != KeyCARootKey {
		return nil
	}
	return refuseBrokenKeyLink(key, p)
}

// Get reads an overridden key from its local file (returning fs.ErrNotExist
// when absent) or delegates to the base backend.
func (o *OverlayBackend) Get(ctx context.Context, key string) ([]byte, error) {
	if p, ok := o.overrides[key]; ok {
		among, err := o.rootKeyAmongGeneratedKeys(key)
		if err != nil {
			return nil, err
		}
		if among {
			return nil, &fs.PathError{Op: "get", Path: key, Err: fs.ErrNotExist}
		}
		data, err := os.ReadFile(p)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				if lerr := refuseBrokenRootKeyOverride(key, p); lerr != nil {
					return nil, lerr
				}
				return nil, &fs.PathError{Op: "get", Path: key, Err: fs.ErrNotExist}
			}
			return nil, err
		}
		return data, nil
	}
	return o.base.Get(ctx, key)
}

// Put writes to the overridden file atomically (temp + rename) honouring
// kind for permissions, or delegates to the base backend.
func (o *OverlayBackend) Put(ctx context.Context, key string, data []byte, kind BlobKind) error {
	if p, ok := o.overrides[key]; ok {
		if key == KeyCARootKey {
			if err := o.checkRootKeyWritable(); err != nil {
				return err
			}
		}
		if err := refuseBrokenRootKeyOverride(key, p); err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(p), DirPerm); err != nil {
			return err
		}
		return AtomicWriteFile(p, data, permFor(kind))
	}
	return o.base.Put(ctx, key, data, kind)
}

// Delete removes the local file for an overridden key, wrapping
// fs.ErrNotExist when absent; otherwise delegates.
func (o *OverlayBackend) Delete(ctx context.Context, key string) error {
	if p, ok := o.overrides[key]; ok {
		among, err := o.rootKeyAmongGeneratedKeys(key)
		if err != nil {
			return err
		}
		if among {
			return &fs.PathError{Op: "delete", Path: key, Err: fs.ErrNotExist}
		}
		if err := refuseBrokenRootKeyOverride(key, p); err != nil {
			return err
		}
		if err := os.Remove(p); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return &fs.PathError{Op: "delete", Path: key, Err: fs.ErrNotExist}
			}
			return err
		}
		return nil
	}
	return o.base.Delete(ctx, key)
}

// Exists reports whether the overridden file exists, or delegates.
func (o *OverlayBackend) Exists(ctx context.Context, key string) (bool, error) {
	if p, ok := o.overrides[key]; ok {
		if among, err := o.rootKeyAmongGeneratedKeys(key); err != nil || among {
			return false, err
		}
		_, err := os.Stat(p)
		if err == nil {
			return true, nil
		}
		if errors.Is(err, fs.ErrNotExist) {
			return false, refuseBrokenRootKeyOverride(key, p)
		}
		return false, err
	}
	return o.base.Exists(ctx, key)
}

// List always delegates: override keys are single-blob, not list-style.
func (o *OverlayBackend) List(ctx context.Context, prefix string) ([]string, error) {
	return o.base.List(ctx, prefix)
}

// AppendLine rejects overridden keys — the override targets single blobs —
// and otherwise delegates.
func (o *OverlayBackend) AppendLine(ctx context.Context, key string, data []byte, kind BlobKind) error {
	if _, ok := o.overrides[key]; ok {
		return fmt.Errorf("AppendLine is not supported on overridden key %q", key)
	}
	return o.base.AppendLine(ctx, key, data, kind)
}

// ModTime reports the local file mtime for overridden keys, or delegates.
func (o *OverlayBackend) ModTime(ctx context.Context, key string) (time.Time, error) {
	if p, ok := o.overrides[key]; ok {
		info, err := os.Stat(p)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return time.Time{}, &fs.PathError{Op: "modtime", Path: key, Err: fs.ErrNotExist}
			}
			return time.Time{}, err
		}
		return info.ModTime(), nil
	}
	return o.base.ModTime(ctx, key)
}

// Close closes the base backend.
func (o *OverlayBackend) Close() error {
	return o.base.Close()
}

// Path implements PathProvider: returns the override path for overridden
// keys, or delegates to the base if it implements PathProvider. A root key
// override among the generated keys, or one that cannot be resolved, has no
// path: that file is not the root key.
func (o *OverlayBackend) Path(key string) string {
	if p, ok := o.overrides[key]; ok {
		if among, err := o.rootKeyAmongGeneratedKeys(key); err != nil || among {
			return ""
		}
		return p
	}
	if pp, ok := o.base.(PathProvider); ok {
		return pp.Path(key)
	}
	return ""
}

// CAKeyFile forwards to the base backend's, so that CheckKeyPermissions still
// finds a filesystem CA or root key when only other keys (ca_cert_file, say)
// are overridden. An overridden key is not reported: it is the configured
// file, not one the cadir holds.
func (o *OverlayBackend) CAKeyFile(key string) string {
	if _, ok := o.overrides[key]; ok {
		return ""
	}
	if f, ok := o.base.(caKeyFiler); ok {
		return f.CAKeyFile(key)
	}
	return ""
}

// BaseDir implements PathProvider by delegating; overlay has no single root.
func (o *OverlayBackend) BaseDir() string {
	if pp, ok := o.base.(PathProvider); ok {
		return pp.BaseDir()
	}
	return ""
}

// KeyFilePaths implements KeyFileLister by delegating, plus the CA key and root
// key overrides if there are any. collectOverrides populates only KeyCACert,
// KeyCAKey and KeyCARootKey, and of those only the keys are material worth
// checking — ca_key_file is a local file the operator pointed the CA key at,
// and the root key sits beside it, which is exactly what this check is for.
// The base's own files still hold whatever was not overridden.
func (o *OverlayBackend) KeyFilePaths() []string {
	var paths []string
	if l, ok := asKeyFileLister(o.base); ok {
		paths = append(paths, l.KeyFilePaths()...)
	}
	for _, key := range []string{KeyCAKey, KeyCARootKey} {
		if p, ok := o.overrides[key]; ok {
			paths = append(paths, p)
		}
	}
	return paths
}

// Unwrap returns the wrapped base backend, letting capability checks that
// don't have their own OverlayBackend forwarding method (e.g. InventoryStore)
// see through the wrapper to the concrete backend beneath it. Overriding only
// the CA certificate and keys never touches the inventory, so it is always
// correct for such a check to consult base directly.
func (o *OverlayBackend) Unwrap() Backend {
	return o.base
}

// AcquireLock delegates to the base backend's Locker implementation when
// present. Locks must span the whole cluster (e.g. "bootstrap" must serialise
// across replicas even when the CA key sits on a local file), so it is the
// base backend's job to provide cross-node coordination. When the base does
// not implement Locker, this returns ErrDistributedLockingUnsupported so
// StorageService.WithLock drops to the next tier — AcquireSameHostLock below,
// and only then a process-local mutex.
func (o *OverlayBackend) AcquireLock(ctx context.Context, name string) (Unlocker, error) {
	if lk, ok := o.base.(Locker); ok {
		return lk.AcquireLock(ctx, name)
	}
	return nil, ErrDistributedLockingUnsupported
}

// AcquireSameHostLock delegates to the base backend's SameHostLocker when
// present, for the same reason AcquireLock delegates to its Locker: the
// override files are local copies of CA material, but the store the lock
// protects is the base backend's, so it is the base that must decide how
// processes exclude each other on it. When the base offers no same-host lock
// either, this returns ErrSameHostLockingUnsupported and
// StorageService.WithLock falls back to a process-local mutex.
func (o *OverlayBackend) AcquireSameHostLock(ctx context.Context, name string) (Unlocker, error) {
	if hl, ok := o.base.(SameHostLocker); ok {
		return hl.AcquireSameHostLock(ctx, name)
	}
	return nil, ErrSameHostLockingUnsupported
}

// AcquireInstanceLock delegates to the base backend's InstanceLocker when
// present, for the same reason the two lock methods above delegate: the
// override files are local copies of CA material, but the store an instance
// must be alone in is the base backend's.
//
// Forwarding is what makes the rule hold for an overlay at all. An overlay over
// a filesystem base reports no distributed locking, so the single-instance rule
// applies to it — and without this method a type assertion would find no
// InstanceLocker and silently permit the second instance the rule exists to
// refuse.
func (o *OverlayBackend) AcquireInstanceLock() (Unlocker, error) {
	if il, ok := o.base.(InstanceLocker); ok {
		return il.AcquireInstanceLock()
	}
	return nil, ErrSameHostLockingUnsupported
}
