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

package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/subtle"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/voxpupuli/vx-cadno/internal/ca"
	"github.com/voxpupuli/vx-cadno/internal/outpath"
	"github.com/voxpupuli/vx-cadno/internal/pkcs8enc"
	"github.com/voxpupuli/vx-cadno/internal/storage"
)

// newExportRootKeyCmd builds the "export-root-key" subcommand, which takes the
// root key offline in two runs: --out copies it, and --delete-stored removes the
// stored one once the operator names it by fingerprint. Nothing removes a key in
// the run that copies it.
//
// It is on the server binary for the reason import-ca-cert is: it must reach the
// configured backend.
func newExportRootKeyCmd() *cobra.Command {
	var (
		configFile     string
		caDir          string
		out            string
		passphraseFile string
		unencrypted    bool
		deleteStored   bool
		fingerprint    string
	)

	cmd := &cobra.Command{
		Use:   "export-root-key",
		Short: "Take the root key offline: copy it out, then delete the stored copy",
		Long: `Take the key of the root certificate offline, in two steps.

With --out, copy the stored root key to a new file as PKCS#8, which openssl
reads. It takes one of two options: --out-passphrase-file encrypts the copy
under the first line of that file, a passphrase of its own apart from the CA
key's, and --unencrypted leaves it in plaintext.

The same step re-issues the root certificate's CRL so that you leave with its
full lifetime. The CRL is left alone where crl_chain maintains it, where none is
published for the root certificate, or where the stored key belongs to no
certificate in the bundle. The key stays stored, and the command prints its
fingerprint and the second step.

With --delete-stored, delete the stored root key, provided --fingerprint is the
one the first step printed. This does not remove earlier copies from backups or
from the storage backend's own history.

On the filesystem and sqlite backends, stop vx-cadno first.`,
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			// Given at all, so that an empty value, as an unset shell variable
			// gives, is refused as a file rather than taken for no choice.
			encrypt := cmd.Flags().Changed("out-passphrase-file")
			switch {
			case out != "" && deleteStored:
				return errors.New("--out and --delete-stored cannot be combined: copy the key first, " +
					"check the copy, then delete the stored one in a second run")
			case out == "" && !deleteStored:
				return errors.New("one of --out or --delete-stored is required")
			case deleteStored && (encrypt || unencrypted):
				return errors.New("--out-passphrase-file and --unencrypted only apply to --out")
			case deleteStored && !cmd.Flags().Changed("fingerprint"):
				return errors.New("--delete-stored requires --fingerprint, which --out prints")
			case !deleteStored && cmd.Flags().Changed("fingerprint"):
				return errors.New("--fingerprint only applies to --delete-stored")
			case !deleteStored && encrypt == unencrypted:
				return errors.New("--out requires exactly one of --out-passphrase-file, to encrypt the copy under " +
					"the passphrase in that file, or --unencrypted, to write it in plaintext")
			}

			ctx := cmd.Context()
			w := cmd.ErrOrStderr()

			resolvedCfgFile, err := resolveServerConfigFile(configFile)
			if err != nil {
				return err
			}
			cfg, err := loadOfflineConfig(resolvedCfgFile)
			if err != nil {
				return err
			}
			if cmd.Flags().Changed("cadir") {
				cfg.CADir = caDir
			}
			dest := rootKeyDest{out: out, passphraseFile: passphraseFile, unencrypted: unencrypted}
			if encrypt {
				dest.passphrase, err = ca.ReadRootKeyPassphrase(ctx, passphraseFile, keyPassphraseConfig(cfg))
				if err != nil {
					return fmt.Errorf("reading --out-passphrase-file %q: %w", passphraseFile, err)
				}
			}
			reportResolvedConfig(w, resolvedCfgFile, cfg)
			closeLog := applySubcommandLogging(cfg, w, "the log record of this run", cmd.Name())
			defer closeLog()

			// Deleting uses no CA key, so it opens no session to a key provider.
			rt, err := resolveRuntime(ctx, cfg, !deleteStored)
			if err != nil {
				return err
			}
			defer func() { _ = rt.Close() }()

			if _, err := holdInstanceLock(ctx, rt); err != nil {
				return err
			}

			myCA := ca.New(rt.Store, ca.AutosignConfig{Mode: "off"}, cfg.Hostname)
			if err := applyCAConfig(myCA, cfg); err != nil {
				return err
			}
			myCA.KeyProvider = rt.KeyProvider

			// Re-issuing the root CRL needs an initialised CA. Init takes the
			// bootstrap lock itself to seed a missing CRL, and the lock is not
			// reentrant, so this comes before it is taken below.
			if !deleteStored {
				keyPEM, err := storedRootKey(ctx, rt.Store)
				if err != nil {
					return err
				}
				_, _, unusable := myCA.IdentifyRootKey(ctx, keyPEM)
				if unusable != nil && !errors.Is(unusable, ca.ErrNoUsableRootKey) {
					return unusable
				}
				// Judged here, as Init below seeds what a store lacks and a
				// refused run is to leave it as it was. copyRootKey judges again
				// under the lock.
				if _, err := planRootKeyCopy(myCA, rt.Store, dest, keyPEM); err != nil {
					return err
				}
				if unusable == nil {
					myCA.NoBootstrap = true
					if err := assertCAUsable(ctx, myCA, rt.Store, cfg); err != nil {
						return err
					}
					if err := myCA.Init(ctx); err != nil {
						return fmt.Errorf("loading the store and CA key: %w", err)
					}
				}
			}

			lockCtx, cancel := context.WithTimeout(ctx, ca.LockTimeout)
			defer cancel()
			return rt.Store.WithLock(lockCtx, ca.LockNameBootstrap, func() error {
				if deleteStored {
					return deleteRootKey(lockCtx, w, myCA, rt.Store, fingerprint)
				}
				// The second step must reach the same store, so it repeats the
				// flags that chose it.
				second := "vx-cadno export-root-key"
				for _, name := range []string{"config", "cadir"} {
					if f := cmd.Flags().Lookup(name); f.Changed {
						second += " --" + name + " " + shellQuote(f.Value.String())
					}
				}
				return copyRootKey(lockCtx, w, myCA, rt.Store, dest, second+" --delete-stored --fingerprint ")
			})
		},
	}

	f := cmd.Flags()
	f.StringVar(&configFile, "config", "", "Path to YAML config file (default: "+defaultConfigFile+" if it exists)")
	f.StringVar(&caDir, "cadir", "", "CA storage directory (overrides the config file)")
	f.StringVar(&out, "out", "", "Copy the stored root key to this file, which must be outside the store's directory")
	f.StringVar(&passphraseFile, "out-passphrase-file", "",
		"With --out, encrypt the copy under the passphrase on the first line of this file")
	f.BoolVar(&unencrypted, "unencrypted", false, "With --out, write the copy in plaintext")
	f.BoolVar(&deleteStored, "delete-stored", false, "Delete the stored root key; needs --fingerprint")
	f.StringVar(&fingerprint, "fingerprint", "", "Fingerprint of the root key to delete, as --out printed it")

	return cmd
}

// storedRootKey reads the stored root key, refusing where there is none.
func storedRootKey(ctx context.Context, store *storage.StorageService) ([]byte, error) {
	keyPEM, err := store.GetCARootKey(ctx)
	if errors.Is(err, fs.ErrNotExist) {
		if store.CARootKeyLocation() == "" {
			return nil, errors.New("no root key is stored, so there is nothing to do: ca_key_file is in the " +
				"private key directory, where root_key.pem is the key of certname \"root\", so no root key " +
				"is kept there")
		}
		return nil, fmt.Errorf("no root key is stored at %q, so there is nothing to do", store.CARootKeyLocation())
	}
	if err != nil {
		return nil, fmt.Errorf("reading the root key stored at %q: %w", store.CARootKeyLocation(), err)
	}
	return keyPEM, nil
}

// unreadableRootKeyError says why the stored root key cannot be read, and what
// to do: check the passphrase source where the key is in vx-cadno's encrypted
// form and did not open, and otherwise remove or replace the key by hand.
// encrypted is as ca.CA.ParseRootKey reports it.
func unreadableRootKeyError(myCA *ca.CA, store *storage.StorageService, encrypted bool, cause error) error {
	err := fmt.Errorf("cannot read the root key stored at %q: %w", store.CARootKeyLocation(), cause)
	if !encrypted || errors.Is(cause, ca.ErrDecryptedKeyUnusable) {
		return fmt.Errorf("%w\nRemove or replace the stored key by hand: see \"A stored root key that cannot be "+
			"read\" in docs/operator-cli.md", err)
	}
	source := "the environment variable " + myCA.KeyPassphrase.EnvVar()
	if file := myCA.KeyPassphrase.PassphraseFile; file != "" {
		source = fmt.Sprintf("the file %q, named by ca_key_passphrase_file", file)
	}
	return fmt.Errorf("%w\nThe key is encrypted under the CA key passphrase. Check its source: %s", err, source)
}

// copyRootKey is the first step: it re-issues the root certificate's CRL where
// it can, writes the stored key to dest and prints how to delete it. The caller
// holds the bootstrap lock, and myCA has been through Init if the key is usable.
// deleteCommand lacks only the fingerprint.
func copyRootKey(ctx context.Context, w io.Writer, myCA *ca.CA, store *storage.StorageService,
	dest rootKeyDest, deleteCommand string,
) error {
	keyPEM, err := storedRootKey(ctx, store)
	if err != nil {
		return err
	}
	fingerprint, root, unusable := myCA.IdentifyRootKey(ctx, keyPEM)
	if unusable != nil && !errors.Is(unusable, ca.ErrNoUsableRootKey) {
		return unusable
	}

	// Judge the destination, and encode the key, before publishing anything.
	keyCopy, err := planRootKeyCopy(myCA, store, dest, keyPEM)
	if err != nil {
		return err
	}
	path, existing := keyCopy.path, keyCopy.held != nil
	data := keyCopy.held
	if !existing {
		if data, err = ca.EncodeOfflineRootKey(keyCopy.key, dest.passphrase, dest.unencrypted); err != nil {
			return fmt.Errorf("%w\nNothing was written to %q and the root key is still stored", err, path)
		}
	}

	var crlLine string
	switch {
	case unusable != nil:
		_, _ = fmt.Fprintf(w, "Warning: the stored root key is not usable, so no CRL was re-issued: %q\n",
			unusable.Error())
	default:
		_, _ = fmt.Fprintf(w, "Root certificate: %q\n", root.Subject.String())
		nextUpdate, err := myCA.ReissueRootCRLNow(ctx)
		switch {
		case errors.Is(err, ca.ErrRootCRLMaintainedByCRLChain):
			published, err := publishedRootCRLExpiry(ctx, store, root)
			if err != nil {
				return err
			}
			crlLine = "The root certificate's CRL is maintained through crl_chain and was left as it is; " + published
		// The key is what signs the missing CRL, and on a database backend
		// this command is the only way to get it.
		case errors.Is(err, ca.ErrNoRootCRLPublished):
			crlLine = "Warning: no CRL is published for the root certificate, so none was re-issued. Agents " +
				"that check revocation for the whole chain (Puppet's default) refuse connections until one " +
				"is. The exported key is what signs one, and crl_chain publishes it: see \"Re-signing the root " +
				"certificate's CRL\" in docs/ca-key-security.md."
		case err != nil:
			return fmt.Errorf("%w\nNothing was written to %q and the root key is still stored", err, path)
		default:
			crlLine = "The root certificate's CRL was re-issued and runs until " +
				nextUpdate.UTC().Format(time.RFC3339) + "."
		}
	}

	if err := writeRootKeyCopy(path, data, existing); err != nil {
		return fmt.Errorf("writing the root key to %q: %w\nThe root key is still stored at %q",
			path, err, store.CARootKeyLocation())
	}
	form := "unencrypted"
	if !dest.unencrypted {
		form = fmt.Sprintf("encrypted under the passphrase in %q", dest.passphraseFile)
	}
	if existing {
		slog.Info("--out already holds the root key, so nothing was written", "path", path, "encrypted", !dest.unencrypted)
		_, _ = fmt.Fprintf(w, "%q already holds the stored root key, %s.\n", path, form)
		if info, err := os.Stat(path); err == nil && info.Mode().Perm()&0o077 != 0 {
			_, _ = fmt.Fprintf(w, "Warning: %q has mode %04o, so others can read it.\n", path, info.Mode().Perm())
		}
	} else {
		slog.Info("Copied the root key", "path", path, "encrypted", !dest.unencrypted)
		_, _ = fmt.Fprintf(w, "Copied the stored root key to %q, %s.\n", path, form)
	}
	_, _ = fmt.Fprintf(w, "Fingerprint (SHA-256 of the public key): %s\n", fingerprint)
	if crlLine != "" {
		_, _ = fmt.Fprintln(w, crlLine)
	}
	if !dest.unencrypted {
		_, _ = fmt.Fprintf(w, "Nothing opens the copy without that passphrase: keep it, apart from the copy. Check "+
			"that openssl opens the copy with:\n  openssl pkey -in %s -passin %s -noout\n",
			shellQuote(path), shellQuote("file:"+dest.passphraseFile))
	} else {
		_, _ = fmt.Fprintf(w, "%q is not encrypted: anyone who can read it holds the root key. For an encrypted "+
			"copy, before deleting the stored key, run this again with a new --out and --out-passphrase-file, "+
			"then remove %q.\n", path, path)
	}
	_, _ = fmt.Fprintf(w, "The root key is still stored at %q. Move the copy offline, then delete the stored "+
		"key with:\n  %s%s\n", store.CARootKeyLocation(), deleteCommand, fingerprint)
	return nil
}

// rootKeyDest is where the copy step is told to put the root key, and in what
// form.
type rootKeyDest struct {
	out string
	// passphraseFile is what --out-passphrase-file names, for messages.
	passphraseFile string
	// passphrase encrypts the copy.
	passphrase []byte
	// unencrypted is the --unencrypted flag. Plaintext is written on the strength
	// of it alone, never because passphrase is missing.
	unencrypted bool
}

// rootKeyCopy is what one run of the copy step has to do.
type rootKeyCopy struct {
	// path is where to write, as outpath.Outside returned it.
	path string
	// key is the stored root key.
	key crypto.Signer
	// held is what path holds if it already is the copy asked for, and nil if
	// there is no file there.
	held []byte
}

// planRootKeyCopy decides what the copy step has to do, refusing a stored key it
// cannot read and any destination that the delete step could destroy or that
// holds something else. It writes nothing.
func planRootKeyCopy(myCA *ca.CA, store *storage.StorageService, dest rootKeyDest, keyPEM []byte,
) (rootKeyCopy, error) {
	var none rootKeyCopy
	key, encrypted, err := myCA.ParseRootKey(keyPEM)
	if err != nil {
		return none, fmt.Errorf("nothing was written: %w", unreadableRootKeyError(myCA, store, encrypted, err))
	}

	path, err := outpath.Outside("--out", dest.out, "the store directory", store.CADir())
	if err != nil {
		return none, err
	}
	plan := rootKeyCopy{path: path, key: key}
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return plan, nil
	}
	if err != nil {
		return none, fmt.Errorf("checking --out: %w", err)
	}
	// The key may be stored outside the store directory, beside ca_key_file.
	if keyPath := store.CARootKeyPath(); keyPath != "" {
		stored, err := os.Stat(keyPath)
		if err != nil {
			return none, fmt.Errorf("checking the stored root key: %w", err)
		}
		if os.SameFile(info, stored) {
			return none, fmt.Errorf("--out %q is where the root key is stored: choose another path", path)
		}
	}
	if !info.Mode().IsRegular() {
		return none, fmt.Errorf("--out %q already exists and is not a regular file", path)
	}
	held, err := os.ReadFile(path)
	if err != nil {
		return none, fmt.Errorf("reading the existing --out file: %w", err)
	}

	// Whether the file holds the stored key and nothing else, in the form this
	// run writes. The encoding of the key is not significant, and an encrypted
	// one differs each time; its public key is.
	block, rest := pem.Decode(held)
	// pem.Decode skips whatever precedes the first block, a line that only looks
	// like the start of one included.
	begin := []byte("-----BEGIN ")
	if block != nil && len(bytes.TrimSpace(rest)) == 0 &&
		bytes.HasPrefix(bytes.TrimSpace(held), begin) && bytes.Count(held, begin) == 1 {
		var heldKey crypto.Signer
		var err error
		switch {
		case block.Type != ca.EncryptedPEMType:
			heldKey, _, err = myCA.ParseRootKey(held)
		case !dest.unencrypted:
			heldKey, err = pkcs8enc.Decrypt(block.Bytes, dest.passphrase)
			if errors.Is(err, pkcs8enc.ErrOtherForm) {
				return none, fmt.Errorf("--out %q already exists and is encrypted in a form this command neither writes "+
					"nor reads, such as openssl's own or the one vx-cadno stores keys in, so whether it holds the stored "+
					"root key is unknown and it is left untouched: choose a new path", path)
			}
			if err != nil {
				return none, fmt.Errorf("--out %q already exists and does not open under the passphrase in "+
					"--out-passphrase-file %q, so whether it holds the stored root key is unknown and it is left "+
					"untouched: give the passphrase it was written under, or choose a new path: %w",
					path, dest.passphraseFile, err)
			}
		default:
			return none, fmt.Errorf("--out %q already exists and is encrypted, which is not what --unencrypted "+
				"would write, so it is left untouched: choose a new path", path)
		}
		public, ok := key.Public().(interface{ Equal(crypto.PublicKey) bool })
		if err == nil && ok && public.Equal(heldKey.Public()) {
			if block.Type == ca.EncryptedPEMType || dest.unencrypted && block.Type == "PRIVATE KEY" {
				plan.held = held
				return plan, nil
			}
			return none, fmt.Errorf("--out %q already holds the stored root key as an unencrypted %q block, which is "+
				"not what this run would write, so it is left untouched: choose a new path", path, block.Type)
		}
	}
	return none, fmt.Errorf("--out %q already exists and does not hold the stored root key, so it is "+
		"left untouched. If an interrupted run left it incomplete, remove it and run this again: "+
		"the stored key is unchanged", path)
}

// writeRootKeyCopy creates path holding keyPEM unless it exists already, then
// makes it durable and reads it back, because the operator deletes the stored
// key on the strength of it. A file it created is removed if any of that fails.
func writeRootKeyCopy(path string, keyPEM []byte, existing bool) (err error) {
	if !existing {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, storage.FilePermPrivate)
		if err != nil {
			return err
		}
		_, writeErr := f.Write(keyPEM)
		if err := errors.Join(writeErr, f.Close()); err != nil {
			return errors.Join(err, os.Remove(path))
		}
	}
	defer func() {
		if err != nil && !existing {
			err = errors.Join(err, os.Remove(path))
		}
	}()

	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	held, err := io.ReadAll(f)
	if err != nil {
		return err
	}
	if !bytes.Equal(held, keyPEM) {
		return errors.New("the file read back does not hold what was written")
	}
	if err := f.Sync(); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	return dir.Sync()
}

// publishedRootCRLExpiry says how long the published CRL of root's has left,
// for a root CRL that this command does not maintain.
func publishedRootCRLExpiry(ctx context.Context, store *storage.StorageService,
	root *x509.Certificate,
) (string, error) {
	blob, err := store.GetCRL(ctx)
	if err != nil {
		return "", fmt.Errorf("reading the published CRLs: %w", err)
	}
	chain, err := ca.DecodeCRLChain(blob)
	if err != nil {
		return "", fmt.Errorf("decoding the published CRLs: %w", err)
	}
	newest := ca.NewestRootCRL(chain, root)
	if newest == nil {
		return "none is published.", nil
	}
	return "the published one runs until " + newest.NextUpdate.UTC().Format(time.RFC3339) + ".", nil
}

// deleteRootKey is the second step: it deletes the stored root key if expected
// is its fingerprint. The caller holds the bootstrap lock.
func deleteRootKey(ctx context.Context, w io.Writer, myCA *ca.CA, store *storage.StorageService,
	expected string,
) error {
	keyPEM, err := storedRootKey(ctx, store)
	if err != nil {
		return err
	}
	location := store.CARootKeyLocation()

	if _, encrypted, err := myCA.ParseRootKey(keyPEM); err != nil {
		return fmt.Errorf("--fingerprint cannot be checked, so nothing was deleted: %w",
			unreadableRootKeyError(myCA, store, encrypted, err))
	}
	// A key that belongs to no certificate still has a fingerprint, and can go.
	fingerprint, _, identifyErr := myCA.IdentifyRootKey(ctx, keyPEM)
	if fingerprint == "" {
		return identifyErr
	}
	if subtle.ConstantTimeCompare([]byte(fingerprint), []byte(expected)) != 1 {
		return fmt.Errorf("--fingerprint does not match the root key stored at %q, so nothing was deleted: "+
			"give the one --out printed", location)
	}

	// Removing a symlink leaves the key in the file it points to.
	var target string
	if path := store.CARootKeyPath(); path != "" {
		if info, err := os.Lstat(path); err == nil && info.Mode()&fs.ModeSymlink != 0 {
			if target, err = filepath.EvalSymlinks(path); err != nil {
				return fmt.Errorf("resolving the link at %q, so nothing was deleted: %w", path, err)
			}
		}
	}

	if err := store.DeleteCARootKey(ctx); err != nil {
		if stored, hasErr := store.HasCARootKey(ctx); hasErr == nil && stored {
			return fmt.Errorf("deleting failed, so the root key is still stored at %q: %w", location, err)
		}
		return fmt.Errorf("deleting failed, and the root key may still be stored at %q: %w", location, err)
	}
	slog.Info("Deleted the stored root key", "location", location, "fingerprint", fingerprint)

	_, _ = fmt.Fprintf(w, "Deleted the stored root key from %q.\n", location)
	if target != "" {
		_, _ = fmt.Fprintf(w, "Warning: that was a symbolic link: %q still holds the root key. Remove it too.\n",
			target)
	}
	_, _ = fmt.Fprint(w, "Earlier copies are not removed: backups, etcd history, SQL write-ahead logs and "+
		"replicas, and Redis append-only files can still hold the key.\n"+
		"Restart every vx-cadno process now: a running signer holds the key in memory until it does.\n")
	return nil
}
