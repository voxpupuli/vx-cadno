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

// The root certificate above the CA certificate, and its CRL. The package
// functions work on values passed in: no storage, no locks, no CA instance, so
// that the signer process can re-issue the root CRL with nothing but the root
// key. The CA methods at the end read the stored root key and sign the first
// CRLs.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math/big"
	"slices"
	"time"
)

const (
	// RootCRLValidity is how long a root CRL lasts. It is fixed, and apart from
	// the CRL validity setting, because once the root key is offline nothing in
	// vx-cadno can move this deadline.
	RootCRLValidity = 5 * 365 * 24 * time.Hour

	// RootCRLRefreshBefore is how much lifetime a root CRL must have left for
	// it not to be re-issued. It must stay above the fraction of
	// RootCRLValidity that upstreamCRLExpiryWarningFraction in
	// mixin/config.libsonnet names, or the shipped alert fires for a root CRL
	// that is only waiting for its re-issue.
	RootCRLRefreshBefore = 365 * 24 * time.Hour
)

// ErrNoUsableRootKey reports that a root key cannot be used with the stored
// certificate bundle. The wrapping error says why.
var ErrNoUsableRootKey = errors.New("no usable root key")

// oidCRLReasonCode is the CRL entry extension x509 parses into ReasonCode.
var oidCRLReasonCode = asn1.ObjectIdentifier{2, 5, 29, 21}

// The two CRL extensions x509.CreateRevocationList writes itself.
var (
	oidCRLNumber      = asn1.ObjectIdentifier{2, 5, 29, 20}
	oidAuthorityKeyID = asn1.ObjectIdentifier{2, 5, 29, 35}
)

// rootSubjectName builds a root certificate's subject DN: the organisation
// attributes of the CA certificate under a random common name, in the form
// OpenVox Server uses.
func rootSubjectName(cfg CASubjectConfig) (pkix.Name, error) {
	suffix := make([]byte, 7)
	if _, err := rand.Read(suffix); err != nil {
		return pkix.Name{}, fmt.Errorf("generating the root certificate name: %w", err)
	}
	subject := CASubjectName("", cfg)
	subject.CommonName = "Puppet Root CA: " + hex.EncodeToString(suffix)
	return subject, nil
}

// newRootCertificate self-signs a root certificate for key, with no path length
// constraint.
func newRootCertificate(key crypto.Signer, subject pkix.Name, validity time.Duration, now time.Time) (*x509.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("generating the root certificate serial number: %w", err)
	}
	subjectKeyID, err := subjectKeyIDFromPublicKey(key.Public())
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               subject,
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(validity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          subjectKeyID,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return nil, fmt.Errorf("creating the root certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parsing the generated root certificate: %w", err)
	}
	return cert, nil
}

// rootCertFor returns the certificate in bundle that makes the key behind pub
// usable as a root key: a self-signed certificate for that key, other than the
// CA certificate in bundle[0], that can sign a CRL. The key is matched by public
// key, never by position, because a bundle installed by import may not end in
// the root the stored key belongs to.
func rootCertFor(bundle []*x509.Certificate, pub crypto.PublicKey) (*x509.Certificate, error) {
	reason := "it matches no self-signed certificate above the CA certificate"
	for i, cert := range bundle {
		if i == 0 || !publicKeysEqual(pub, cert.PublicKey) || !bytes.Equal(cert.RawSubject, cert.RawIssuer) ||
			cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) != nil {
			continue
		}
		// What x509 requires of a CRL issuer, to verify its CRL and to sign one.
		switch {
		case cert.Version == 3 && !cert.BasicConstraintsValid || cert.BasicConstraintsValid && !cert.IsCA:
			reason = "its certificate is not a CA certificate"
		case cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageCRLSign == 0:
			reason = "its certificate lacks the cRLSign key usage"
		case len(cert.SubjectKeyId) == 0:
			reason = "its certificate has no subject key identifier"
		default:
			return cert, nil
		}
	}
	return nil, fmt.Errorf("%w: %s", ErrNoUsableRootKey, reason)
}

// crlIssuer returns the issuer to hand x509.CreateRevocationList for a root
// certificate. One without a key usage extension may sign a CRL, and
// rootCertFor accepts it, but CreateRevocationList demands the cRLSign bit. It
// takes only the name and key identifier from the issuer besides, so a copy
// carrying the bit signs the same CRL.
func crlIssuer(rootCert *x509.Certificate) *x509.Certificate {
	issuer := *rootCert
	if issuer.KeyUsage == 0 {
		issuer.KeyUsage = x509.KeyUsageCRLSign
	}
	return &issuer
}

// ReissueRootCRL returns current signed afresh by the root: the same revoked
// entries and extensions, the next CRL number, and RootCRLValidity from now.
// It is the only thing the root key signs after bootstrap, so it refuses any
// current CRL that rootCert did not sign or that names another issuer, and never
// makes a CRL from nothing.
func ReissueRootCRL(rootCert *x509.Certificate, rootKey crypto.Signer, current *x509.RevocationList, now time.Time) (*x509.RevocationList, error) {
	if current == nil {
		return nil, errors.New("re-issuing the root CRL: there is no current root CRL")
	}
	if !publicKeysEqual(rootKey.Public(), rootCert.PublicKey) {
		return nil, errors.New("re-issuing the root CRL: the root key does not match the root certificate")
	}
	if err := current.CheckSignatureFrom(rootCert); err != nil {
		return nil, fmt.Errorf("re-issuing the root CRL: the current CRL is not signed by the root certificate: %w", err)
	}

	// The re-issue takes its name from rootCert and has to replace the CRL it
	// came from.
	if !bytes.Equal(current.RawIssuer, rootCert.RawSubject) {
		return nil, errors.New("re-issuing the root CRL: the current CRL's issuer name is not the root certificate's")
	}

	// x509 writes only ReasonCode and ExtraExtensions when it signs, while
	// parsing fills Extensions, so every other entry extension has to be moved
	// across or the re-issue would silently drop it. A reason code of 0
	// (unspecified) is the one thing not carried: x509 writes ReasonCode only
	// when it is non-zero, and RFC 5280 prefers the extension omitted to that
	// value.
	entries := slices.Clone(current.RevokedCertificateEntries)
	for i := range entries {
		entries[i].ExtraExtensions = slices.DeleteFunc(slices.Clone(entries[i].Extensions),
			func(ext pkix.Extension) bool { return ext.Id.Equal(oidCRLReasonCode) })
	}

	// The CRL's own extensions too: dropping an issuing distribution point, for
	// one, would widen what the CRL claims to cover. x509 writes the CRL number
	// and the authority key identifier itself.
	extensions := slices.DeleteFunc(slices.Clone(current.Extensions), func(ext pkix.Extension) bool {
		return ext.Id.Equal(oidCRLNumber) || ext.Id.Equal(oidAuthorityKeyID)
	})

	// A CRL carrying no number starts the sequence, as signCRLLocked does.
	number := big.NewInt(1)
	if current.Number != nil {
		number.Add(current.Number, number)
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:                    number,
		RevokedCertificateEntries: entries,
		ThisUpdate:                now,
		NextUpdate:                now.Add(RootCRLValidity),
		ExtraExtensions:           extensions,
	}, crlIssuer(rootCert), rootKey)
	if err != nil {
		return nil, fmt.Errorf("signing the root CRL: %w", err)
	}
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		return nil, fmt.Errorf("parsing the re-issued root CRL: %w", err)
	}
	return crl, nil
}

// loadRootKey reads the stored root key as the CA key is read, and pairs it with
// the certificate in the stored bundle that makes it usable (see rootCertFor).
// An error wrapping ErrNoUsableRootKey means there is none, or it cannot be
// used; any other error means the store could not be read, which says nothing
// about the key.
func (c *CA) loadRootKey(ctx context.Context) (crypto.Signer, *x509.Certificate, error) {
	keyPEM, err := c.Storage.GetCARootKey(ctx)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, fmt.Errorf("%w: no root key is stored: %w", ErrNoUsableRootKey, err)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("reading the root key: %w", err)
	}
	key, root, err := c.matchRootKey(ctx, keyPEM)
	if err != nil {
		return nil, nil, err
	}
	return key, root, nil
}

// matchRootKey is loadRootKey on key bytes already read. The key is returned
// whenever keyPEM parses, even beside an error about the certificate bundle.
func (c *CA) matchRootKey(ctx context.Context, keyPEM []byte) (crypto.Signer, *x509.Certificate, error) {
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return nil, nil, fmt.Errorf("%w: the stored root key is not PEM-encoded", ErrNoUsableRootKey)
	}
	key, err := c.parseStoredKey(block)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: reading the stored root key: %w", ErrNoUsableRootKey, err)
	}
	if c.EncryptCAKey && !isEncryptedPEM(block) {
		c.plaintextRootKeyWarning.Do(c.warnPlaintextRootKey)
	}
	bundlePEM, err := c.Storage.GetCACert(ctx)
	if errors.Is(err, fs.ErrNotExist) {
		return key, nil, fmt.Errorf("%w: no CA certificate bundle is stored", ErrNoUsableRootKey)
	}
	if err != nil {
		return key, nil, fmt.Errorf("reading the CA bundle for the root key: %w", err)
	}
	bundle, err := ParseCABundle(bundlePEM)
	if err != nil {
		return key, nil, fmt.Errorf("%w: %w", ErrNoUsableRootKey, err)
	}
	root, err := rootCertFor(bundle, key.Public())
	if err != nil {
		return key, nil, err
	}
	return key, root, nil
}

// warnPlaintextRootKey is warnPlaintextKey for the root key, which may have
// been adopted from OpenVox Server as well as written before the setting.
func (c *CA) warnPlaintextRootKey() {
	var args []any
	if path := c.Storage.CARootKeyPath(); path != "" {
		args = append(args, "key", path)
	}
	slog.Warn("encrypt_ca_key is set, but the stored root key is not encrypted: "+
		"the setting applies only when a key is written and does not re-encrypt an existing one; "+
		"see \"While the root key is stored\" in docs/ca-key-security.md", args...)
}

// initialCRLs signs the CRLs of a deployment that has revoked nothing: the CA
// certificate's own and, when root is not nil, the root's after it. It returns
// the first, which is the one the cache holds, and the blob to store.
func (c *CA) initialCRLs(root *x509.Certificate, rootKey crypto.Signer) (*x509.RevocationList, []byte, error) {
	own, err := newEmptyCRL(c.CACert, c.CAKey, c.CRLValidityDuration())
	if err != nil {
		return nil, nil, err
	}
	chain := []*x509.RevocationList{own}
	if root != nil {
		rootCRL, err := newEmptyCRL(crlIssuer(root), rootKey, RootCRLValidity)
		if err != nil {
			return nil, nil, fmt.Errorf("root CRL: %w", err)
		}
		chain = append(chain, rootCRL)
	}
	return own, encodeCRLChain(chain), nil
}
