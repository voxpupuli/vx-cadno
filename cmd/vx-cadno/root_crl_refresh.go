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
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/voxpupuli/vx-cadno/internal/ca"
	"github.com/voxpupuli/vx-cadno/internal/signer"
)

// rootCRLReissuer is the shape of ca.CA.RootCRLReissuer, which
// signer.RemoteSigner.ReissueRootCRL shares.
type rootCRLReissuer = func(ctx context.Context, currentDER []byte) ([]byte, error)

// signerRootCRLReissueFunc adapts the reissuer ca.CA.Init built from the stored
// root key into what signer.Serve answers ReissueRootCRL with. A nil reissuer,
// meaning there is no usable root key, stays nil. A CRL the key cannot re-issue
// is reported as signer.ErrNoRootKey, returned bare because net/rpc carries
// only an error's text.
func signerRootCRLReissueFunc(reissue rootCRLReissuer) signer.RootCRLReissueFunc {
	if reissue == nil {
		return nil
	}
	return func(current []byte) ([]byte, error) {
		// The reissuer signs in memory and ignores the context; net/rpc has
		// none to hand it.
		crl, err := reissue(context.Background(), current)
		if errors.Is(err, ca.ErrNoUsableRootKey) {
			return nil, signer.ErrNoRootKey
		}
		return crl, err
	}
}

// remoteRootCRLReissuer is the frontend's ca.CA.RootCRLReissuer: it asks the
// signer process, and turns its signer.ErrNoRootKey back into
// ca.ErrNoUsableRootKey, which the CA treats as nothing to do.
func remoteRootCRLReissuer(remote rootCRLReissuer) rootCRLReissuer {
	return func(ctx context.Context, current []byte) ([]byte, error) {
		crl, err := remote(ctx, current)
		if errors.Is(err, signer.ErrNoRootKey) {
			return nil, fmt.Errorf("%w: %w", ca.ErrNoUsableRootKey, err)
		}
		return crl, err
	}
}

// runRootCRLRefresher keeps the root certificate's CRL from lapsing while the
// root key is stored. CA.RefreshRootCRLIfDue decides whether there is anything
// to do, and is safe to run on every replica.
//
// It returns when ctx is cancelled (i.e. on shutdown).
func runRootCRLRefresher(ctx context.Context, c *ca.CA, interval time.Duration) {
	slog.Info("Starting root CRL refresh job", "interval", interval, "refresh_before", ca.RootCRLRefreshBefore)

	// Check immediately at startup, as runCRLRefresher does.
	refreshRootCRLOnce(ctx, c)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			slog.Debug("Root CRL refresh job stopping")
			return
		case <-ticker.C:
			refreshRootCRLOnce(ctx, c)
		}
	}
}

// refreshRootCRLOnce runs a single check, logging the outcome. Errors are
// logged and swallowed; the next tick retries. Having no usable root key is not
// an error, and is logged with the other reasons for doing nothing.
func refreshRootCRLOnce(ctx context.Context, c *ca.CA) {
	reissued, err := c.RefreshRootCRLIfDue(ctx)
	switch {
	case ca.StoppedByShutdown(ctx, err):
		slog.Info("Root CRL refresh check stopped by shutdown; the next pass retries it")
	case err != nil:
		slog.Warn("Root CRL refresh check failed", "error", err)
	case reissued:
		slog.Info("Root CRL refreshed (validity window renewed)")
	default:
		slog.Debug("Root CRL refresh check: nothing to do")
	}
}
