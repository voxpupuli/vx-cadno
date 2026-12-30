// Copyright (C) 2026 Trevor Vaughan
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

package ca

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/voxpupuli/vx-cadno/internal/storage"
)

// LockNameBootstrap is the lock held while the CA certificate and keys are
// created or replaced, exported for offline commands that act on them.
const LockNameBootstrap = "bootstrap"

// Named lock identifiers used with StorageService.WithLock. These names
// are stable across releases since every replica must agree on them for
// the cross-node coordination to work.
//
// Adding a *singleton* name here means adding it to reservedLockOrdinals in
// internal/storage/sql.go as well. That table is what keeps the singleton locks
// out of the hashed half of the SQL advisory-lock key space, so an unreserved
// singleton silently forfeits the guarantee that no other lock name can alias
// it. See rule 7 and rule 11 of docs/development/locking.md.
//
// A subject lock needs no registration: lockSubjectPrefix is precisely what
// keeps it in the hashed half, where it belongs.
const (
	lockNameBootstrap = LockNameBootstrap
	lockNameCRL       = "crl"
	lockSubjectPrefix = "subject:"
)

// LockTimeout bounds how long Init/Sign/Revoke will wait to acquire a
// distributed lock before giving up. Long enough to ride out a brief
// leader election, short enough that a stuck lease on a crashed replica
// does not hang startup past the lease TTL on the etcd backend.
//
// At Init it covers more than an acquisition: it is the budget for the whole
// inventory-HMAC step — the `hmac-key` lock EnsureHMACKey may wait on, plus the
// verification scan that follows it. Other budgets are derived from this
// constant (the shipped unit's WatchdogSec below, the chart's startupProbe,
// sweepStepBudget in crlyield.go, the frontend's signer handshake bound in
// signerHandshakeTimeout in cmd/vx-cadno), so that second job is named here
// and not only at the call site.
//
// Read "distributed" strictly: it bounds the cross-node half of an acquisition
// and not a wait on another goroutine in this process, which no deadline ends.
// See StorageService.WithLock's godoc, and Revoke's for what that means for a
// wait that outlives this budget.
//
// Exported because the shipped systemd unit's WatchdogSec has to exceed it:
// the status line the heartbeat sends takes the CA's read lock, so a storage
// operation holding the write lock blocks the heartbeat for up to this long.
// A watchdog shorter than this budget would have systemd kill a healthy CA
// that is merely waiting on a slow backend. cmd/vx-cadno asserts that.
const LockTimeout = 60 * time.Second

// subjectLockName returns the distributed-lock name used to serialise
// operations on a single subject: duplicate check or evict, save CSR, sign,
// delete CSR, renew, import, clean, revoke, generate (offline and through
// POST /generate) and managed-certificate reconcile. Anything that issues or
// mutates that subject's certificate takes it. Keep this list and the
// Serialises cell of the Tier 1 table in docs/development/locking/tiers.md in step
// — they are the same claim written twice, so they should read the same.
func subjectLockName(subject string) string { return lockSubjectPrefix + subject }

func (c *CA) Init(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	// ExternalSigner (frontend proxying to an isolated signer) and KeyProvider
	// (this process reaching the key itself) are mutually exclusive by design:
	// a frontend never loads or generates a key, and loadCA would silently
	// prefer ExternalSigner and ignore the KeyProvider if both were set.
	// Reject the misconfiguration explicitly rather than let it pass quietly.
	if c.ExternalSigner != nil && c.KeyProvider != nil {
		return fmt.Errorf("CA misconfigured: ExternalSigner and KeyProvider are mutually exclusive")
	}

	// Size the CA-key signing bound first, because Init has several exits and
	// only the first statement is on all of them. The fast path below returns
	// as soon as an existing CA loads — which is what almost every start does —
	// so a sizing placed after it would leave the commonest deployment
	// unbounded, and nothing would say so.
	//
	// Not because Init signs through it: it does not. The bootstrap's
	// self-signature calls x509.CreateCertificate directly and its CRL goes
	// straight to storage, so neither takes a slot. That is correct rather than
	// an omission — startup is single-threaded and has nothing to contend with —
	// but it does mean this ordering is about Init's control flow, not about
	// beating a signature to it.
	c.initSigningBound()

	if err := c.Storage.EnsureDirs(ctx); err != nil {
		return err
	}

	// Initialise inventory HMAC integrity checking. On a cold start against a
	// fresh shared backend, EnsureHMACKey generates the key under its own
	// cluster lock so two replicas cannot fork it, which means this call can
	// now wait on a peer. Bound that wait exactly as the bootstrap lock below
	// is bounded, so a stuck lease cannot hang startup indefinitely. The
	// timeout lives here and not inside EnsureHMACKey because the other caller
	// of that path, storage.MigrateService, deliberately applies none — a
	// migration waits for its store rather than abandoning it. Startup is the
	// caller that must not wait forever.
	//
	// The budget covers all of InitHMAC, verification included, not only the
	// lock: VerifyInventoryHMAC reads the whole inventory and folds a MAC over
	// it, and that scan had no deadline before. It is a generous ceiling rather
	// than a tight one — every backend already caps a single call far below it
	// (etcd and SQL at ~10s) and the fold is in memory — so what the budget
	// newly catches is a backend that has stopped answering, which used to hang
	// startup with no bound at all.
	//
	// This stays *outside* the bootstrap lock taken below, and that is the
	// point rather than an oversight: InitHMAC runs on every start, and the
	// fast path a few lines down deliberately loads an already-bootstrapped CA
	// without taking a distributed lock. Moving it inside would make every
	// replica's every start contend for `bootstrap`, and would enlarge the
	// bootstrap critical section that #201's re-entrancy was found inside. That
	// gap is fixed below; the contention argument stands on its own. Once the
	// key exists EnsureHMACKey takes no lock either, so a warm start still costs
	// no lock at all.
	hmacCtx, cancelHMAC := context.WithTimeout(ctx, LockTimeout)
	errHMAC := c.Storage.InitHMAC(hmacCtx)
	cancelHMAC()
	if errHMAC != nil {
		// "integrity check failed" is this project's tampering wording, and it
		// is what an operator escalates on. Reserve it for an actual failed
		// verification: InitHMAC can now also fail on lock contention or a
		// backend outage, and reporting a stuck lease on a peer as a suspected
		// compromise sends the on-call after the wrong thing. sql_inventory.go
		// names its columns explicitly for this same reason.
		if errors.Is(errHMAC, storage.ErrInventoryTampered) {
			return fmt.Errorf("inventory integrity check failed: %w", errHMAC)
		}
		return fmt.Errorf("initialising inventory integrity: %w", errHMAC)
	}

	// Fast path: load an already-bootstrapped CA without taking a
	// distributed lock. Once a CA exists, all replicas can read it.
	loadErr := c.loadCA(ctx)
	if loadErr == nil {
		if err := c.finishLoadExisting(ctx, c.seedSupportingState); err != nil {
			return err
		}
		return c.setUpRootCRLReissue(ctx)
	}

	// When using an external signer (key isolation mode), the frontend must
	// never bootstrap a new CA (that's the signer's responsibility). If the
	// cert/CRL aren't on disk yet, the signer hasn't finished bootstrapping.
	if c.ExternalSigner != nil {
		return fmt.Errorf("failed to load the CA certificate and key in frontend mode (signer should have bootstrapped them): %w", loadErr)
	}

	// Slow path: another replica may be bootstrapping right now. Acquire the
	// bootstrap lock before deciding whether to generate a fresh CA, and
	// re-check the keyspace after winning the lock so we don't race two
	// replicas into writing different CAs.
	ctx, cancel := context.WithTimeout(ctx, LockTimeout)
	defer cancel()
	if err := c.Storage.WithLock(ctx, lockNameBootstrap, func() error {
		if err := c.loadCA(ctx); err == nil {
			slog.Info("Loaded the CA certificate and key another replica bootstrapped", "cert", c.Storage.CACertPath())
			// ...Locked: we are inside the bootstrap critical section, and
			// WithLock is not reentrant. See finishLoadExisting's comment.
			return c.finishLoadExisting(ctx, c.seedSupportingStateLocked)
		}
		hasCert, errCert := c.Storage.HasCACert(ctx)
		if errCert != nil {
			return fmt.Errorf("checking CA cert: %w", errCert)
		}
		hasKey, errKey := c.HasCAKey(ctx)
		if errKey != nil {
			return fmt.Errorf("checking CA key: %w", errKey)
		}
		// A root key with no CA certificate is left over from a bootstrap that
		// was interrupted, or from a certificate since removed. Bootstrapping
		// over it would destroy it.
		hasRootKey, errRoot := c.Storage.HasCARootKey(ctx)
		if errRoot != nil {
			return fmt.Errorf("checking root key: %w", errRoot)
		}
		rootKeyAt := c.Storage.CARootKeyLocation()
		// Fail closed when a CA key already exists but the certificate does
		// not. Two situations produce that state and bootstrapping ruins both:
		//
		//   - Disaster recovery: storage or the certificate was wiped while the
		//     key persists. bootstrapCA would call KeyProvider.Generate on a
		//     populated slot, and a provider implementing that as
		//     create-or-rotate would silently rotate the live CA key, destroying
		//     the ability to verify every previously issued certificate.
		//   - An outstanding external signing request from
		//     "vx-cadno csr --create-key": regenerating destroys the key the
		//     parent CA is in the middle of certifying, and the signed chain
		//     that comes back can then never be imported.
		//
		// The local-key path is included deliberately. It used to bootstrap over
		// an orphaned key, which is harmless after a half-finished bootstrap and
		// unrecoverable mid-request — and the two are indistinguishable from
		// here. The harmless case costs the operator one deletion.
		if !hasCert && hasKey {
			where := "in storage"
			if c.KeyProvider != nil {
				where = "at the configured key provider"
			}
			alsoRoot := ""
			if hasRootKey {
				alsoRoot = fmt.Sprintf(". A root key is stored too (%s): if you remove the CA key to bootstrap afresh, remove it too", rootKeyAt)
			}
			return fmt.Errorf("a CA key already exists %s but the CA certificate is missing: refusing to "+
				"bootstrap, as that would replace the key and invalidate every certificate issued under it. "+
				"If a certificate signing request is outstanding, install the signed chain with "+
				"'vx-cadno import-ca-cert'; otherwise restore the CA certificate, or remove the orphaned "+
				"key (see the storage backends guide for how, per backend) to bootstrap afresh%s: %w",
				where, alsoRoot, loadErr)
		}
		// The mirror case, and the argument for refusing is the same one. A
		// certificate with no key cannot sign anything, so bootstrapping does
		// not recover the CA — it discards the certificate every already-issued
		// certificate is verified against, and replaces it with one for a key
		// nobody has seen. Losing the key is the disaster; overwriting the only
		// record of what the CA was is not the remedy for it.
		if hasCert && !hasKey {
			where := "in storage"
			if c.KeyProvider != nil {
				where = "at the configured key provider"
			}
			return fmt.Errorf("a CA certificate exists but its key is missing %s: refusing to bootstrap, "+
				"as that would discard the certificate every certificate issued so far is verified against. "+
				"Restore the key, or remove the CA certificate to bootstrap afresh — which retires the current "+
				"CA certificate and requires every agent to be re-enrolled: %w", where, loadErr)
		}
		if !hasCert && hasRootKey {
			return fmt.Errorf("a root key is already stored (%s) but the CA certificate is missing: refusing to "+
				"bootstrap, as that would replace the root key. Restore the CA certificate, or remove the "+
				"orphaned root key to bootstrap afresh: %w", rootKeyAt, loadErr)
		}
		if !hasCert || !hasKey {
			if c.NoBootstrap {
				return fmt.Errorf("no CA certificate or key exists in the configured storage, and this caller "+
					"will not create them: %w", loadErr)
			}
			slog.Info("No existing CA certificate found, bootstrapping a new CA certificate and key")
			return c.bootstrapCA(ctx)
		}
		return fmt.Errorf("failed to load the existing CA certificate and key: %w", loadErr)
	}); err != nil {
		return err
	}
	return c.setUpRootCRLReissue(ctx)
}

// finishLoadExisting runs the post-load bookkeeping (serial index, CRL
// cache). c.mu must be held by the caller. When the CRL is absent from the
// backend but the cert+key loaded successfully — the common case when an
// existing CA cert/key is mounted via an overlay against a fresh remote
// backend — the CRL, inventory and serial file are seeded so startup can
// complete.
//
// That seeding is the only part of this function that takes a distributed
// lock, and only the caller knows whether the bootstrap lock is already held,
// so the caller passes the variant to use. Init's fast path holds nothing and
// passes seedSupportingState, which acquires bootstrap; Init's slow path is
// already inside the bootstrap critical section and passes
// seedSupportingStateLocked, which does the same work without acquiring it
// again. finishLoadExisting itself acquires nothing either way.
//
// Making that the caller's choice is not a stylistic preference. WithLock is
// not reentrant at any tier — every implementation takes a plain per-name
// sync.Mutex before it touches the network or the filesystem, and a plain
// sync.Mutex ignores the context — so a second acquisition on this goroutine
// does not fail at LockTimeout, it hangs startup outright. The slow path used
// to call the acquiring variant from inside the lock, which is #201.
func (c *CA) finishLoadExisting(ctx context.Context, seed func(context.Context) error) error {
	slog.Info("Loaded the existing CA certificate and key", "cert", c.Storage.CACertPath())
	if err := c.buildSerialIndex(ctx); err != nil {
		slog.Warn("Failed to build OCSP serial index", "error", err)
	}
	err := c.loadCRLCache(ctx)
	if err == nil {
		c.rebuildCertIndex(ctx)
		return nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("failed to load CRL into memory: %w", err)
	}
	// In frontend-only mode the signer process owns bootstrapping; a missing
	// CRL here means the signer hasn't finished yet and retrying is its job.
	if c.ExternalSigner != nil {
		return fmt.Errorf("failed to load CRL into memory: %w", err)
	}
	if err := seed(ctx); err != nil {
		return fmt.Errorf("seeding CA supporting state: %w", err)
	}
	if err := c.loadCRLCache(ctx); err != nil {
		return err
	}
	// A freshly seeded CA has an empty index; running the repair pass anyway
	// keeps this path identical to the loaded-CRL one (it is a no-op then).
	c.rebuildCertIndex(ctx)
	return nil
}

// seedSupportingState writes the public key, CRL and inventory that
// bootstrapCA would normally create, and the serial file kept for OpenVox
// Server's layout (which bootstrapCA does not write), for the case where the
// cert+key already exist (e.g. mounted via an overlay against an empty
// backend). It takes the bootstrap lock so concurrent replicas don't race to
// seed, so the caller must NOT already hold that lock — one that does wants
// seedSupportingStateLocked below, because WithLock is not reentrant.
func (c *CA) seedSupportingState(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, LockTimeout)
	defer cancel()
	return c.Storage.WithLock(ctx, lockNameBootstrap, func() error {
		return c.seedSupportingStateLocked(ctx)
	})
}

// seedSupportingStateLocked does the seeding itself. The caller must hold the
// bootstrap lock, and c.mu along with it — Init is the only caller of either
// variant, and it holds c.mu across the whole of itself.
//
// The public key is also a backfill, for a cert and key that arrived without
// it: nothing else rewrites that blob, so this is the only path that would ever
// write it.
func (c *CA) seedSupportingStateLocked(ctx context.Context) error {
	// The public key first, and before the CRL short-circuit below, because this
	// is the one blob nothing else ever rewrites. bootstrapCA writes it before
	// the certificate, but earlier releases wrote it after, so one of their
	// bootstraps that failed on it left a cert and key that load cleanly with
	// ca_pub.pem missing, as a mounted cert and key may too. Taken from the
	// certificate rather than the key because it is the public component every
	// consumer already trusts, and because it is available whether the key is
	// local or at a provider. Idempotent, so a replica that lost the race simply
	// rewrites identical bytes.
	if err := savePubKeyPEM(ctx, c.Storage, c.CACert.PublicKey); err != nil {
		return fmt.Errorf("writing CA public key: %w", err)
	}

	// Another replica may have seeded between our initial check and the
	// lock acquisition.
	if _, err := c.Storage.GetCRL(ctx); err == nil {
		return nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("re-checking CRL: %w", err)
	}
	// A root key that is not usable gets no CRL. One that cannot be read fails
	// the seeding: writing the CRL blob without the root's CRL would be final,
	// as nothing creates that CRL once the blob exists.
	rootKey, root, err := c.loadRootKey(ctx)
	if err != nil {
		if !errors.Is(err, ErrNoUsableRootKey) {
			return err
		}
		if err := c.warnIfRootCRLUnpublished(ctx, err); err != nil {
			return err
		}
	}
	_, crlPEM, err := c.initialCRLs(root, rootKey)
	if err != nil {
		return fmt.Errorf("creating initial CRL: %w", err)
	}
	// Bootstrap-only write: runs before any CRL consumer exists, so it
	// deliberately skips the crlNotify signal (see signCRLLocked).
	if err := c.Storage.UpdateCRL(ctx, crlPEM); err != nil {
		return fmt.Errorf("writing initial CRL: %w", err)
	}
	if err := c.Storage.TouchInventory(ctx); err != nil {
		return fmt.Errorf("creating inventory: %w", err)
	}
	hasSerial, err := c.Storage.HasSerial(ctx)
	if err != nil {
		return fmt.Errorf("checking serial: %w", err)
	}
	if !hasSerial {
		if err := c.Storage.WriteSerial(ctx, "0001"); err != nil {
			return fmt.Errorf("writing serial: %w", err)
		}
	}
	slog.Info("Seeded CA supporting state for existing cert+key",
		"cert", c.Storage.CACertPath())
	return nil
}

// warnIfRootCRLUnpublished reports a CRL blob about to be written without the
// CRL of a root certificate that the stored bundle holds, for want of a usable
// root key; reason says why there is none. Nothing adds that CRL later.
func (c *CA) warnIfRootCRLUnpublished(ctx context.Context, reason error) error {
	bundlePEM, err := c.Storage.GetCACert(ctx)
	if err != nil {
		return fmt.Errorf("reading the CA bundle for the root certificate: %w", err)
	}
	// Only the first certificate has been parsed to get this far. A later one
	// that does not parse is not a reason to refuse the start.
	bundle, err := ParseCABundle(bundlePEM)
	if err != nil {
		slog.Warn("Could not read the certificate bundle to tell whether the root certificate's CRL is missing",
			"error", err)
		return nil
	}
	if slices.ContainsFunc(bundle[1:], func(cert *x509.Certificate) bool {
		return bytes.Equal(cert.RawSubject, cert.RawIssuer)
	}) {
		slog.Warn("The root certificate's CRL is not published, so agents that check revocation for the whole "+
			"chain will refuse connections: publish it through crl_chain, or with 'vx-cadno-ctl import --crl-chain'",
			"reason", reason)
	}
	return nil
}

// loadCA reads and validates the CA key and certificate from disk.
// It accepts RSA keys (PKCS1 and PKCS8) and ECDSA keys (SEC1 and PKCS8),
// and verifies that the private key matches the certificate's public key.
//
// When ExternalSigner is set, key loading from disk is skipped entirely:
// the private key lives in a separate signer process and is never loaded
// into the frontend's address space. When KeyProvider is set instead, the
// key is loaded through it (e.g. an OpenBao Transit key) rather than from a
// local PEM file.
func (c *CA) loadCA(ctx context.Context) error {
	switch {
	case c.ExternalSigner != nil:
		// Key isolation mode: use the remote signer instead of loading the
		// private key from disk. The signer process verified key/cert match
		// when it loaded the key.
		c.CAKey = c.ExternalSigner
	case c.KeyProvider != nil:
		key, err := c.KeyProvider.Load(ctx)
		if err != nil {
			return err
		}
		c.CAKey = key
	default:
		if err := c.loadCAKeyFromDisk(ctx); err != nil {
			return err
		}
	}

	// Always load the certificate (it's public).
	certPEM, err := c.Storage.GetCACert(ctx)
	if err != nil {
		return err
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return fmt.Errorf("failed to decode CA cert PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}

	// The certificate's key rather than c.CAKey's, so the frontend checks it
	// too: its ExternalSigner reports the certificate's key as its own.
	if err := checkCAKeyType(cert.PublicKey); err != nil {
		return err
	}

	// Verify that the loaded key matches the certificate's public key.
	// Skip when using an external signer; the signer process verifies this,
	// and the RemoteSigner's Public() is derived from the cert anyway.
	if c.ExternalSigner == nil {
		certPubDER, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
		if err != nil {
			return fmt.Errorf("failed to marshal cert public key for validation: %w", err)
		}
		keyPubDER, err := x509.MarshalPKIXPublicKey(c.CAKey.Public())
		if err != nil {
			return fmt.Errorf("failed to marshal loaded key's public key for validation: %w", err)
		}
		if !bytes.Equal(certPubDER, keyPubDER) {
			return fmt.Errorf("CA private key does not match CA certificate's public key")
		}
	}

	c.CACert = cert
	c.markReadyLocked()
	return nil
}

// IdentifyRootKey says which key the stored root key bytes keyPEM hold and which
// certificate it belongs to. The fingerprint is the lowercase hex SHA-256 of the
// key's PKIX-encoded public key, so it is the same whether the key is stored
// encrypted or not. It is empty when keyPEM cannot be parsed or decrypted.
//
// The errors are loadRootKey's: ErrNoUsableRootKey where the key cannot be used,
// which may still come with a fingerprint, and any other error where the store
// could not be read. It needs no Init.
func (c *CA) IdentifyRootKey(ctx context.Context, keyPEM []byte) (string, *x509.Certificate, error) {
	key, root, matchErr := c.matchRootKey(ctx, keyPEM)
	if key == nil {
		return "", nil, matchErr
	}
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return "", nil, fmt.Errorf("encoding the root key's public key: %w", err)
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), root, matchErr
}

// ParseRootKey parses root key bytes in either form a root key is stored in:
// vx-cadno's own envelope, decrypted under KeyPassphrase, or plaintext.
// encrypted reports that keyPEM is in that envelope, which the PEM block alone
// tells, so it is set on an error too; a key another tool encrypted is not in
// it, nor is an envelope cut short, as no passphrase opens either. It reads
// nothing from the store and needs no Init.
func (c *CA) ParseRootKey(keyPEM []byte) (key crypto.Signer, encrypted bool, err error) {
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return nil, false, errors.New("the key is not PEM-encoded")
	}
	encrypted = isEncryptedPEM(block) && checkKeyEnvelope(block.Bytes) == nil
	key, err = c.parseStoredKey(block)
	if err != nil {
		return nil, encrypted, err
	}
	return key, encrypted, nil
}

// parseStoredKey parses a private key block as it is stored, decrypting it
// first if it is encrypted.
func (c *CA) parseStoredKey(block *pem.Block) (crypto.Signer, error) {
	if isEncryptedPEM(block) {
		return decryptCAKey(block, c.KeyPassphrase, c.Storage.CADir(), needStoredKeyEncrypted)
	}
	return parsePrivateKeyDER(block.Type, block.Bytes)
}

// loadCAKeyFromDisk reads and parses the CA private key from disk.
// Supports RSA (PKCS1, PKCS8), ECDSA (SEC1, PKCS8), and encrypted PEM.
func (c *CA) loadCAKeyFromDisk(ctx context.Context) error {
	keyPEM, err := c.Storage.GetCAKey(ctx)
	if err != nil {
		return err
	}
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return fmt.Errorf("failed to decode CA key PEM")
	}

	key, err := c.parseStoredKey(block)
	if err != nil {
		return err
	}
	if c.EncryptCAKey && !isEncryptedPEM(block) {
		c.plaintextKeyWarning.Do(c.warnPlaintextKey)
	}
	c.CAKey = key
	return nil
}

// warnPlaintextKey reports a stored CA key held in plaintext while
// EncryptCAKey is set (#432).
//
// That is a key created before the setting was, and the server does not
// re-encrypt it: EncryptCAKey acts only when a key is written. An operator
// who set it expects the protection docs/ca-key-security.md describes, against
// a copied backup, disk image or snapshot, and does not have it; without this
// the only sign is reading the key file.
//
// Here, on the branch that has just parsed a plaintext key from the store,
// because that is the one place the condition is known rather than inferred.
// Nothing else reaches it: a key at a KeyProvider, or behind the frontend's
// ExternalSigner, never comes through loadCAKeyFromDisk, so there is no stored
// key to judge and no warning. The launcher's preflight reads the same PEM,
// but runs again in the signer child it forks, which would say it twice.
//
// The message points at the documentation rather than naming a remedy,
// because the remedy depends on the backend: vx-cadno-ctl import encrypts
// the key in a local cadir, and the other options are written up there too.
// The key's path is named only where the backend has one: on a database
// backend without a ca_key_file override it is a blob, and key="" would read
// as a misconfigured path.
func (c *CA) warnPlaintextKey() {
	var args []any
	if path := c.Storage.CAKeyPath(); path != "" {
		args = append(args, "key", path)
	}
	slog.Warn("encrypt_ca_key is set, but the stored CA key is not encrypted: "+
		"the setting applies only when a CA key is created and does not re-encrypt an existing one; "+
		"see \"Encrypting a key that already exists\" in docs/ca-key-security.md", args...)
}

func (c *CA) bootstrapCA(ctx context.Context) (retErr error) {
	// The CA key is written before the root key, so a place that will not take
	// the root key is refused before either.
	if c.RootKeyOut == "" && c.KeyProvider == nil {
		if err := c.Storage.CheckCARootKeyWritable(); err != nil {
			return err
		}
	}

	hostname := c.Hostname
	if hostname == "" {
		hostname = "puppet"
	}

	keyCfg := c.caKeyConfig()

	slog.Debug("Generating CA key", "algo", string(keyCfg.Algo), "size", keyCfg.Size)
	var key crypto.Signer
	var err error
	if c.KeyProvider != nil {
		key, err = c.KeyProvider.Generate(ctx, keyCfg)
	} else {
		key, err = generateKey(keyCfg)
	}
	if err != nil {
		return fmt.Errorf("failed to generate CA key: %w", err)
	}

	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		return fmt.Errorf("failed to generate serial number: %w", err)
	}

	// SubjectKeyIdentifier: SHA-1 of SubjectPublicKeyInfo DER (RFC 5280 §4.2.1.2).
	subjectKeyID, err := subjectKeyIDFromPublicKey(key.Public())
	if err != nil {
		return fmt.Errorf("failed to compute SubjectKeyIdentifier: %w", err)
	}

	// Build subject DN. Shared with the CSR path (see CASubjectName) so a
	// self-signed bootstrap and a request sent to an external parent can never
	// disagree about this CA's own name.
	subject := CASubjectName(hostname, c.CASubject)

	now := time.Now().UTC()

	caValidity := certValidity
	if c.CAValidityDays > 0 {
		caValidity = time.Duration(c.CAValidityDays) * 24 * time.Hour
	}

	// The root above the CA certificate. A key provider holds one key, and a
	// root key in ordinary storage above a key held there would undo the point
	// of the provider, so with one the CA certificate is self-signed.
	var rootKey crypto.Signer
	var root *x509.Certificate
	if c.KeyProvider == nil {
		if rootKey, err = generateKey(keyCfg); err != nil {
			return fmt.Errorf("failed to generate the root key: %w", err)
		}
		rootSubject, err := rootSubjectName(c.CASubject)
		if err != nil {
			return err
		}
		if root, err = newRootCertificate(rootKey, rootSubject, caValidity, now); err != nil {
			return err
		}
	} else {
		slog.Info("Creating a single self-signed CA certificate, as a key provider holds only the CA key: " +
			"for a root certificate above it, use 'vx-cadno csr' and 'vx-cadno import-ca-cert'")
	}

	template := &x509.Certificate{
		SerialNumber:          serialNumber,
		Subject:               subject,
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(caValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          subjectKeyID,
	}

	// Apply pathLenConstraint when CAPathLength >= 0.
	// -1 (the default) means unconstrained: leave MaxPathLen/MaxPathLenZero at
	// their zero values, which Go's x509 package interprets as "no constraint".
	if c.CAPathLength >= 0 {
		template.MaxPathLen = c.CAPathLength
		template.MaxPathLenZero = (c.CAPathLength == 0)
	}

	// x509 takes the authority key identifier from the root's subject key
	// identifier when the root is the parent.
	parent, parentKey := template, key
	if root != nil {
		parent, parentKey = root, rootKey
	}
	certBytes, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), parentKey)
	if err != nil {
		return fmt.Errorf("failed to create CA cert: %w", err)
	}

	parsedCert, err := x509.ParseCertificate(certBytes)
	if err != nil {
		return fmt.Errorf("failed to parse generated CA cert: %w", err)
	}
	c.CAKey = key
	c.CACert = parsedCert
	c.markReadyLocked()

	// Everything is encoded and signed before the first write, so that a
	// passphrase that cannot be resolved, or a signature that fails, leaves
	// nothing behind.
	var keyPEM, rootKeyPEM []byte
	if c.KeyProvider == nil {
		if keyPEM, err = c.marshalCAKeyForStorage(key); err != nil {
			return err
		}
	}
	// The CA certificate, with the root that signed it after it.
	bundle := []*x509.Certificate{parsedCert}
	if root != nil {
		if c.RootKeyOut != "" {
			rootKeyPEM, err = EncodeOfflineRootKey(rootKey, c.RootKeyOutPassphrase, c.RootKeyOutUnencrypted)
		} else {
			rootKeyPEM, err = c.marshalCAKeyForStorage(rootKey)
		}
		if err != nil {
			return fmt.Errorf("encoding the root key: %w", err)
		}
		bundle = append(bundle, root)
	}
	crl, crlPEM, err := c.initialCRLs(root, rootKey)
	if err != nil {
		return err
	}

	// A root key bound for RootKeyOut is written first: an existing or
	// uncreatable file then fails the bootstrap with the store untouched.
	if root != nil && c.RootKeyOut != "" {
		if err := writeNewKeyFile(c.RootKeyOut, rootKeyPEM); err != nil {
			return fmt.Errorf("failed to write the root key: %w", err)
		}
		// The file outlives a bootstrap that fails from here on, and whether it
		// is then spare or the only copy turns on the certificate bundle.
		defer func() {
			if retErr != nil {
				retErr = fmt.Errorf("%w\nThe root key had already been written to %s. If the cadir holds no "+
					"ca_crt.pem, the bootstrap did not complete: delete that file, and, if the cadir was empty "+
					"before this run, delete what the run left in it too, then run it again. If ca_crt.pem is "+
					"there, that file is the only copy of the root key: keep it", retErr, c.RootKeyOut)
			}
		}()
	}

	// The certificate bundle is written last: it is the single commit point of a
	// bootstrap. A crash or a failed write before it leaves a CA key without a
	// certificate, which Init refuses rather than bootstrapping again, and once
	// it exists everything else a bootstrap writes does too.
	//
	// Private keys first, the CA key before the root's. Skipped entirely when
	// KeyProvider is set: the key lives at its provider (e.g. an OpenBao Transit
	// key) and there is no local blob to write or encrypt.
	rootKeyStored := false
	if c.KeyProvider == nil {
		if err := c.Storage.SaveCAKey(ctx, keyPEM); err != nil {
			return fmt.Errorf("failed to write CA key: %w", err)
		}
		if c.RootKeyOut == "" {
			if err := c.Storage.SaveCARootKey(ctx, rootKeyPEM); err != nil {
				return c.incompleteBootstrapError(fmt.Errorf("failed to write the root key: %w", err), rootKeyStored)
			}
			rootKeyStored = true
		}
		if c.EncryptCAKey {
			logCAKeyStoredEncrypted()
		}
	}

	// The public key file kept alongside the certificate. Named as a write
	// failure because that is the only half reachable here:
	// x509.CreateCertificate above has already marshalled this same public key
	// into the certificate, so a key savePubKeyPEM could not encode would have
	// failed the bootstrap long before this line.
	if err := savePubKeyPEM(ctx, c.Storage, key.Public()); err != nil {
		return c.incompleteBootstrapError(fmt.Errorf("failed to write CA public key: %w", err), rootKeyStored)
	}

	// Bootstrap-only write: runs before any CRL consumer exists, so it
	// deliberately skips the crlNotify signal (see signCRLLocked).
	if err := c.Storage.UpdateCRL(ctx, crlPEM); err != nil {
		return c.incompleteBootstrapError(fmt.Errorf("failed to write initial CRL: %w", err), rootKeyStored)
	}

	// Touch inventory.
	if err := c.Storage.TouchInventory(ctx); err != nil {
		return c.incompleteBootstrapError(fmt.Errorf("failed to create inventory: %w", err), rootKeyStored)
	}

	if err := c.Storage.SaveCACert(ctx, EncodeCABundle(bundle)); err != nil {
		return c.incompleteBootstrapError(fmt.Errorf("failed to write CA cert: %w", err), rootKeyStored)
	}

	// Cache the CA certificate's own CRL. It is returned parsed, so there is
	// nothing to re-parse and no second failure mode to report.
	c.installCachedCRLLocked(crl)

	attrs := []any{
		"cn", template.Subject.CommonName,
		"algo", string(keyCfg.Algo),
		"size", keyCfg.Size,
		"cadir", c.Storage.CADir(),
	}
	if root != nil {
		attrs = append(attrs, "root_cn", root.Subject.CommonName)
	}
	slog.Info("CA certificate and key bootstrapped", attrs...)
	return nil
}

// incompleteBootstrapError annotates a bootstrap write that failed after the CA
// key was stored. With no CA certificate there, Init refuses the next start until
// every key the bootstrap stored is removed. A bootstrap never removes key
// material itself, so the error has to say which keys those are. Removal is
// conditional on that refusal, because a remote backend can report an error for a
// certificate write that was committed, and the keys are then in use.
func (c *CA) incompleteBootstrapError(err error, rootKeyStored bool) error {
	keys := "the CA key"
	if c.KeyProvider != nil {
		keys = "the CA key at the configured key provider"
	}
	if rootKeyStored {
		keys = fmt.Sprintf("the CA key and the root key (%s)", c.Storage.CARootKeyLocation())
	}
	return fmt.Errorf("%w. The bootstrap may not have completed: start vx-cadno again, and only if that start "+
		"is refused because no CA certificate is stored, remove %s (see the storage backends guide for how, "+
		"per backend) to bootstrap afresh", err, keys)
}

// writeNewKeyFile creates path holding a private key, at 0600, and never
// replaces anything already there. The file and its directory are flushed,
// because this may be the only copy of the key. A failure leaves no file behind.
func writeNewKeyFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, storage.FilePermPrivate)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		// Ours to remove: O_EXCL says this call created it.
		return errors.Join(err, os.Remove(path))
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return errors.Join(fmt.Errorf("opening the directory of %s to flush it: %w", path, err), os.Remove(path))
	}
	if err := errors.Join(dir.Sync(), dir.Close()); err != nil {
		return errors.Join(fmt.Errorf("flushing the directory of %s: %w", path, err), os.Remove(path))
	}
	return nil
}

// loadCRLCache reads the CRL from disk and caches it in memory.
// Must be called with c.mu held.
func (c *CA) loadCRLCache(ctx context.Context) error {
	crlPEM, err := c.Storage.GetCRL(ctx)
	if err != nil {
		return fmt.Errorf("reading CRL: %w", err)
	}
	// Block 0 is parsed on its own, and is the only part whose failure is fatal.
	// Decoding the whole blob here would make a single corrupt trailing block
	// abort startup — which is both harsher than this function's own policy for
	// a strictly worse condition (a foreign block 0, warned about below) and
	// unnecessary: the cache answers from block 0, and handleGetCRL streams the
	// blob without parsing it, so a malformed ancestor block affects neither.
	block, _ := pem.Decode(crlPEM)
	if block == nil {
		return fmt.Errorf("CRL is empty or not PEM-encoded")
	}
	crl, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		return fmt.Errorf("parsing CRL: %w", err)
	}

	// The cache answers "did we revoke this serial", so it must hold our own
	// CRL. Block 0 is ours by construction — signCRLLocked writes it first and
	// import reorders to match — but a hand-assembled blob could put an
	// ancestor's CRL there, and checking revocation against an ancestor's list
	// would let a certificate this CA revoked go on authenticating.
	//
	// A warning rather than a hard failure: refusing to start leaves the CA
	// entirely unavailable, where continuing gives a running CA with a loud,
	// actionable message. The write path (readStoredCRL) does fail closed,
	// because re-signing over an ancestor's CRL destroys it.
	//
	// The remedy offered is a re-import. 'vx-cadno-ctl reissue-crl' is
	// deliberately not suggested: it reaches readStoredCRL and fails closed on
	// this very condition, so it would send the operator to a command that
	// returns 500 without surfacing why.
	// The search runs unconditionally, not only when block 0 is foreign. Block 0
	// being ours is not the same as block 0 being our *newest*: a blob holding a
	// stale export ahead of the current one passes the ownership check, and the
	// cache then answers "did we revoke this serial" from a list missing every
	// serial revoked since the export -- so a certificate this CA revoked
	// authenticates, silently, which is the exact failure the foreign-block-0
	// search exists to prevent. Gating the search on the foreign case left the
	// stale case uncovered, and the stale case is one a store can hold: builds
	// of main before v1.0.0-alpha1 imported the operator's bundle verbatim.
	// Captured before the selection replaces crl. The remedy warning below has to
	// describe the blob as *stored*, not as repaired: on [foreign, ours] the
	// selection makes crl ours, so testing it afterwards suppressed the one line
	// that names the fix -- and every write path still fails closed on that blob,
	// so the operator was left with an informational "found later in the chain"
	// line and no remedy, indistinguishable from the benign stale-duplicate case
	// that self-heals at the next re-sign.
	leadIsOurs := c.ownsCRL(crl)

	newest, position, decodeErr := c.selectOwnCRL(crlPEM)
	switch {
	case decodeErr != nil:
		// A chain that will not decode keeps block 0, warned about below if it is
		// also foreign. The blob is served without parsing and the cache answers
		// from block 0, so neither is affected by a malformed ancestor.
		slog.Warn("Could not decode the stored CRL chain to look for the CA certificate's own block; "+
			"continuing with block 0", "error", decodeErr)
	case newest == nil:
		// Nothing in the blob is ours. There is nothing better to cache, so the
		// foreign block stays: the same outcome as an empty CRL, and the
		// deliberate availability trade-off described above.
	case position > 0:
		slog.Warn("Using the CA certificate's own CRL found later in the stored chain",
			"position", position, "crl_number", newest.Number)
		crl = newest
	case newerCRL(newest, crl):
		// position == 0 and still newer than what block 0 parsed to cannot
		// happen; kept as a belt-and-braces arm so the selection, not this
		// switch, decides which block wins.
		crl = newest
	}

	if !leadIsOurs {
		slog.Warn("Stored CRL does not lead with the CA certificate's own CRL; revocation checks may be using the wrong list. "+
			"Re-import the CRL chain with the CA certificate's own CRL first",
			"crl_authority_key_id", fmt.Sprintf("%x", crl.AuthorityKeyId),
			"ca_subject_key_id", fmt.Sprintf("%x", c.CACert.SubjectKeyId))
	}

	c.installCachedCRLLocked(crl)
	return nil
}

// indexOfCRL returns the position of crl in chain, for diagnostics.
func indexOfCRL(chain []*x509.RevocationList, crl *x509.RevocationList) int {
	for i, candidate := range chain {
		if candidate == crl {
			return i
		}
	}
	return -1
}
