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

// Keeping the root certificate's CRL current in the published chain. rootca.go
// holds the signing; this file decides when to ask for it and publishes what
// comes back.
//
// The re-issue itself goes through CA.RootCRLReissuer and is always asked for
// with no lock held, as it may be a call to the signer process. Publishing then
// takes the CRL lock and judges the result against what is published at that
// moment, which is what makes replicas that re-issued in the same round
// converge on one of their results.

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"
)

// ErrRootCRLMaintainedByCRLChain reports that crl_chain.file or crl_chain.urls
// is configured, so the operator maintains the CRLs above the CA certificate,
// the root certificate's among them, and vx-cadno does not re-issue it.
var ErrRootCRLMaintainedByCRLChain = errors.New("the root certificate's CRL is maintained through crl_chain")

// ErrNoRootCRLPublished reports that the published chain holds no CRL of the
// root certificate's, so there is nothing to re-issue.
var ErrNoRootCRLPublished = errors.New("no CRL is published for the root certificate")

// publishedRootCRL is a root certificate from the stored bundle and the CRL of
// its that the published chain holds.
type publishedRootCRL struct {
	root *x509.Certificate
	crl  *x509.RevocationList
}

// issuedByRoot reports whether crl is root's. The name is compared as well as
// the signature, because two self-signed certificates may share a key.
func issuedByRoot(root *x509.Certificate, crl *x509.RevocationList) bool {
	return bytes.Equal(crl.RawIssuer, root.RawSubject) && crlSignedBy(root, crl)
}

// NewestRootCRL returns the newest CRL of root's in chain, by newerCRL, or nil.
func NewestRootCRL(chain []*x509.RevocationList, root *x509.Certificate) *x509.RevocationList {
	var newest *x509.RevocationList
	for _, crl := range chain {
		if issuedByRoot(root, crl) && (newest == nil || newerCRL(crl, newest)) {
			newest = crl
		}
	}
	return newest
}

// publishedRootCRLs returns the published CRL of each self-signed certificate
// above the CA certificate, and those of these certificates that have none.
//
// The stored CRL is read first, and a failure to read it is not counted: the CRL
// refresh, which runs on the same interval, makes the same read and counts it,
// and counting it twice would let one backend restart fire
// VxCadnoCRLUpdateFailing. That refresh reads neither the bundle nor, until its
// own CRL is due, the rest of the chain, so a failure of either is counted here.
func (c *CA) publishedRootCRLs(ctx context.Context) (published []publishedRootCRL,
	missing []*x509.Certificate, err error,
) {
	stored, err := c.parseStoredCRL(ctx)
	if err != nil {
		return nil, nil, err
	}
	bundle, err := c.bundleCertificates(ctx)
	if err != nil {
		if !StoppedByShutdown(ctx, err) {
			c.crlUpdateFailures.Add(1)
		}
		return nil, nil, fmt.Errorf("finding the root certificate: %w", err)
	}
	chain, err := decodeCRLChain(stored.blob)
	if err != nil {
		c.crlUpdateFailures.Add(1)
		return nil, nil, fmt.Errorf("decoding the published CRL chain: %w", err)
	}
	for _, cert := range bundle[1:] {
		if !bytes.Equal(cert.RawSubject, cert.RawIssuer) {
			continue
		}
		if crl := NewestRootCRL(chain, cert); crl != nil {
			published = append(published, publishedRootCRL{root: cert, crl: crl})
		} else {
			missing = append(missing, cert)
		}
	}
	return published, missing, nil
}

// reissueRootCRL has the reissuer sign current afresh and checks that what
// comes back is that root's CRL. Failing to get one is a CRL update failure,
// except where there is no root key to use. No lock may be held: the reissuer
// may be a call to another process.
func (c *CA) reissueRootCRL(ctx context.Context, current publishedRootCRL) (*x509.RevocationList, error) {
	der, err := c.RootCRLReissuer(ctx, current.crl.Raw)
	if err != nil {
		if !errors.Is(err, ErrNoUsableRootKey) && !StoppedByShutdown(ctx, err) {
			c.crlUpdateFailures.Add(1)
		}
		return nil, fmt.Errorf("re-issuing the root CRL: %w", err)
	}
	next, err := x509.ParseRevocationList(der)
	if err != nil {
		c.crlUpdateFailures.Add(1)
		return nil, fmt.Errorf("parsing the re-issued root CRL: %w", err)
	}
	if !issuedByRoot(current.root, next) {
		c.crlUpdateFailures.Add(1)
		return nil, errors.New("the re-issued root CRL is not signed by the root certificate under its name")
	}
	return next, nil
}

// publishRootCRLLocked replaces root's CRL in the published chain with next if
// next is newer than the one published now, re-signing the CA certificate's own
// CRL as every other chain update does. It returns the root CRL published
// afterwards and whether it wrote. A chain holding no CRL of root's is left
// alone, and the returned CRL is nil. The cluster CRL lock and c.mu must both
// be held.
func (c *CA) publishRootCRLLocked(ctx context.Context, root *x509.Certificate,
	next *x509.RevocationList,
) (*x509.RevocationList, bool, error) {
	stored, err := c.readStoredCRL(ctx)
	if err != nil {
		return nil, false, err
	}
	chain, err := decodeCRLChain(stored.blob)
	if err != nil {
		c.crlUpdateFailures.Add(1)
		return nil, false, fmt.Errorf("decoding the published CRL chain: %w", err)
	}
	current := NewestRootCRL(chain, root)
	if current == nil || !newerCRL(next, current) {
		return current, false, nil
	}
	// next takes the place of the first of root's blocks, and any other copy of
	// root's goes.
	at := slices.IndexFunc(chain, func(crl *x509.RevocationList) bool { return issuedByRoot(root, crl) })
	chain = slices.DeleteFunc(chain, func(crl *x509.RevocationList) bool { return issuedByRoot(root, crl) })
	chain = slices.Insert(chain, at, next)
	if err := c.signCRLLocked(ctx, &storedCRL{own: stored.own, blob: encodeCRLChain(chain)},
		stored.own.RevokedCertificateEntries); err != nil {
		return nil, false, err
	}
	slog.Info("Published a re-issued CRL for the root certificate",
		"number", next.Number, "next_update", next.NextUpdate.UTC().Format(time.RFC3339))
	return next, true, nil
}

// RefreshRootCRLIfDue re-issues and publishes the root certificate's CRL when
// less than RootCRLRefreshBefore of it remains, and reports whether it did. It
// re-issues nothing without a RootCRLReissuer or a usable root key, while
// crl_chain maintains the ancestors' CRLs, or where no root CRL is published: it
// never creates one. It warns, once, of the root certificates that have none.
//
// Background work, so the publication runs as one sweep step under the yielding
// CRL lock (locking.md, rule 13).
func (c *CA) RefreshRootCRLIfDue(ctx context.Context) (bool, error) {
	// Both sources are authoritative for ancestor CRLs, so one published from
	// here would be dropped again.
	if c.CRLChainFile != "" || len(c.crlChainURLs) > 0 {
		if c.RootCRLReissuer != nil {
			c.rootCRLStandDown.Do(func() {
				slog.Info("Not maintaining the root certificate's CRL, as crl_chain maintains the CRLs above the CA certificate")
			})
		}
		return false, nil
	}
	published, missing, err := c.publishedRootCRLs(ctx)
	if err != nil {
		return false, err
	}
	if len(missing) > 0 {
		c.rootCRLMissing.Do(func() {
			names := make([]string, len(missing))
			for i, root := range missing {
				names[i] = root.Subject.String()
			}
			slog.Warn("No CRL is published for the root certificate, so there is none to re-issue: "+
				"publish it through crl_chain, or with 'vx-cadno-ctl import --crl-chain'", "root_certificates", names)
		})
	}
	if c.RootCRLReissuer == nil {
		return false, nil
	}

	// Normally one. A bundle with more than one root has a key for at most one
	// of them, so each due CRL is tried.
	var failures []error
	for _, current := range published {
		if time.Until(current.crl.NextUpdate) > RootCRLRefreshBefore {
			continue
		}
		next, err := c.reissueRootCRL(ctx, current)
		if errors.Is(err, ErrNoUsableRootKey) {
			continue
		}
		if err != nil {
			failures = append(failures, err)
			continue
		}
		reissued := false
		err = c.sweepStep(ctx, c.withCRLLockYielding, func(ctx context.Context) error {
			c.mu.Lock()
			defer c.mu.Unlock()
			var err error
			_, reissued, err = c.publishRootCRLLocked(ctx, current.root, next)
			return err
		})
		return reissued, err
	}
	return false, errors.Join(failures...)
}

// ReissueRootCRLNow re-issues and publishes the root certificate's CRL however
// long it has left. An operator is waiting on it, so it takes the CRL lock with
// priority.
//
// The time returned is the nextUpdate of the root CRL published when this call
// held the CRL lock. That is normally the one it re-issued, but where another
// writer had already published one numbered as high or higher, it is that one's,
// which may run out sooner than RootCRLValidity from now. It says nothing about
// what is published later. On an error the time is zero.
//
// With crl_chain.file or crl_chain.urls set it returns
// ErrRootCRLMaintainedByCRLChain, as RefreshRootCRLIfDue stands down for both:
// the file would drop the result, and a later complete urls round may.
func (c *CA) ReissueRootCRLNow(ctx context.Context) (time.Time, error) {
	if c.RootCRLReissuer == nil {
		return time.Time{}, fmt.Errorf("re-issuing the root CRL: %w", ErrNoUsableRootKey)
	}
	if c.CRLChainFile != "" || len(c.crlChainURLs) > 0 {
		return time.Time{}, fmt.Errorf("re-issuing the root CRL: %w", ErrRootCRLMaintainedByCRLChain)
	}
	published, missing, err := c.publishedRootCRLs(ctx)
	if err != nil {
		return time.Time{}, err
	}
	// Another root's CRL being published gives the root key nothing to sign.
	ownMissing := c.rootKeyCert != nil && slices.ContainsFunc(missing, c.rootKeyCert.Equal)
	if ownMissing || len(published) == 0 {
		return time.Time{}, fmt.Errorf("re-issuing the root CRL: %w", ErrNoRootCRLPublished)
	}

	var failures []error
	for _, current := range published {
		next, err := c.reissueRootCRL(ctx, current)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		ctx, cancel := context.WithTimeout(ctx, LockTimeout)
		defer cancel()
		var nextUpdate time.Time
		err = c.withCRLLockCounted(ctx, func() error {
			c.mu.Lock()
			defer c.mu.Unlock()
			now, _, err := c.publishRootCRLLocked(ctx, current.root, next)
			if err != nil {
				return err
			}
			if now == nil {
				return errors.New("re-issuing the root CRL: it was removed from the published chain meanwhile")
			}
			nextUpdate = now.NextUpdate
			return nil
		})
		return nextUpdate, err
	}
	return time.Time{}, errors.Join(failures...)
}

// setUpRootCRLReissue reports the state of a stored root key and, where it is
// usable and the caller has set no RootCRLReissuer, sets one holding it. A key
// that cannot be read or used is reported and left alone, because vx-cadno
// serves without it; only ctx ending is an error. Behind an external signer it
// does nothing: the root key never enters this process, and the signer, which
// reads it, says what it found. With NoRootCRLMaintenance set it does nothing
// either.
func (c *CA) setUpRootCRLReissue(ctx context.Context) error {
	if c.ExternalSigner != nil || c.NoRootCRLMaintenance {
		return nil
	}
	notUsed := func(reason error) error {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("loading the root key: %w", err)
		}
		slog.Warn("The stored root key is not used, so the root certificate's CRL is not re-issued", "reason", reason)
		return nil
	}
	// Asked first, because a missing passphrase file also reads as
	// fs.ErrNotExist from loadRootKey.
	stored, err := c.Storage.HasCARootKey(ctx)
	if err != nil {
		return notUsed(fmt.Errorf("checking for a stored root key: %w", err))
	}
	if !stored {
		return c.reportOfflineRootCRL(ctx)
	}
	key, root, err := c.loadRootKey(ctx)
	if err != nil {
		return notUsed(err)
	}
	slog.Warn("The root key is stored: anyone who can read it and the CA key holds both the root certificate "+
		"and the CA certificate. Take it offline with 'vx-cadno export-root-key'", "key", c.Storage.CARootKeyLocation())
	if c.RootCRLReissuer == nil {
		// Read now, as the signer's store is closed by the time it is asked.
		var bundle []*x509.Certificate
		bundlePEM, err := c.Storage.GetCACert(ctx)
		if err == nil {
			bundle, err = ParseCABundle(bundlePEM)
		}
		if err != nil {
			return notUsed(fmt.Errorf("reading the CA bundle to tell which root certificates' CRLs "+
				"the stored root key may re-issue: %w", err))
		}
		c.rootKeyCert = root
		c.RootCRLReissuer = func(_ context.Context, currentDER []byte) ([]byte, error) {
			current, err := x509.ParseRevocationList(currentDER)
			if err != nil {
				return nil, fmt.Errorf("parsing the current root CRL: %w", err)
			}
			if !issuedByRoot(root, current) {
				// A bundle with more than one root has a key for one of them
				// here, and the others' CRLs are offered to it too. Anything no
				// root in the bundle signed is a request nothing should make.
				another := slices.ContainsFunc(bundle[1:], func(cert *x509.Certificate) bool {
					return bytes.Equal(cert.RawSubject, cert.RawIssuer) && issuedByRoot(cert, current)
				})
				if !another {
					return nil, errors.New("refusing to re-issue a CRL signed by no root certificate in the bundle; " +
						"if the CA bundle was replaced since this process started, restart vx-cadno")
				}
				return nil, fmt.Errorf("%w: the CRL is not from the root certificate the stored root key belongs to",
					ErrNoUsableRootKey)
			}
			next, err := ReissueRootCRL(root, key, current, time.Now())
			if err != nil {
				return nil, err
			}
			return next.Raw, nil
		}
	}
	return nil
}

// reportOfflineRootCRL says, where no root key is held, that a published root
// CRL is the operator's to maintain and when the first of them runs out. It
// says nothing while crl_chain supplies them, as the operator has said so
// already. Failing to read them is reported; only ctx ending is an error.
func (c *CA) reportOfflineRootCRL(ctx context.Context) error {
	if c.CRLChainFile != "" || len(c.crlChainURLs) > 0 {
		return nil
	}
	published, _, err := c.publishedRootCRLs(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("reading the root certificate's CRL: %w", err)
		}
		slog.Warn("Could not read the root certificate's CRL", "error", err)
		return nil
	}
	if len(published) == 0 {
		return nil
	}
	first := slices.MinFunc(published, func(a, b publishedRootCRL) int {
		return a.crl.NextUpdate.Compare(b.crl.NextUpdate)
	})
	slog.Info("No root key is held, so the root certificate's CRL is not re-issued: sign and publish a new one "+
		"before it expires (see \"Re-signing the root certificate's CRL\" in docs/ca-key-security.md)",
		"next_update", first.crl.NextUpdate.UTC().Format(time.RFC3339))
	return nil
}
