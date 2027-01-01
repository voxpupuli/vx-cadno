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

package testutil

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"time"

	"github.com/voxpupuli/vx-cadno/internal/storage"
)

// SingleTierLabel is the Ginkgo label of a spec whose container should seed
// with SeedSingleTierCA before its CA.Init, rather than bootstrap a root.
const SingleTierLabel = "single-tier"

// SeedSingleTierCA stores a single self-signed CA certificate for hostname and
// its ECDSA P-256 key, with no root above it: what a deployment created by an
// earlier release, or with a key provider, has. The next CA.Init loads them and
// seeds the rest, the CRL among it.
//
// For specs about a CA whose only ancestors are the ones the spec adds. A plain
// CA.Init on an empty store creates a root, which would be one more.
func SeedSingleTierCA(ctx context.Context, store *storage.StorageService, hostname string) error {
	now := time.Now().UTC()
	_, keyPEM, cert, err := generateECDSACA(pkix.Name{CommonName: "Puppet CA: " + hostname},
		now.Add(-24*time.Hour), now.AddDate(5, 0, 0), x509.KeyUsageCertSign|x509.KeyUsageCRLSign)
	if err != nil {
		return err
	}

	if err := store.EnsureDirs(ctx); err != nil {
		return err
	}
	if err := store.SaveCAKey(ctx, keyPEM); err != nil {
		return fmt.Errorf("writing the CA key: %w", err)
	}
	if err := store.SaveCACert(ctx, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})); err != nil {
		return fmt.Errorf("writing the CA certificate: %w", err)
	}
	return nil
}
