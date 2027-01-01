// Copyright (C) 2026 Trevor Vaughan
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
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/argon2"

	"github.com/voxpupuli/vx-cadno/internal/boundedfile"
	"github.com/voxpupuli/vx-cadno/internal/pkcs8enc"
)

// Encrypted PEM envelope format (inside the PEM block body):
//
//	version    1 byte   (currently 0x01)
//	salt      32 bytes  (random, for Argon2id)
//	nonce     12 bytes  (random, for AES-256-GCM)
//	ciphertext variable (AES-256-GCM encrypted PKCS#8 DER + 16-byte GCM tag)
//
// Key derivation: Argon2id(passphrase, salt, time=3, memory=64 MiB, threads=4) → 32 bytes.
// Plaintext: PKCS#8 DER encoding of the private key.

const (
	keyEncVersion  = 0x01
	keyEncSaltLen  = 32
	keyEncNonceLen = 12
	keyEncMinLen   = 1 + keyEncSaltLen + keyEncNonceLen + aes.BlockSize // version + salt + nonce + min ciphertext

	argon2Time    = 3
	argon2Memory  = 64 * 1024 // 64 MiB
	argon2Threads = 4
	argon2KeyLen  = 32
)

// EncryptedPEMType is the PEM type of a private key encrypted in vx-cadno's own
// form. OpenSSL gives an encrypted PKCS#8 key the same type.
const EncryptedPEMType = "ENCRYPTED PRIVATE KEY"

// KeyPassphraseConfig holds the passphrase source for CA key encryption.
type KeyPassphraseConfig struct {
	// PassphraseFile is a path to a file containing the passphrase (its first line,
	// taken verbatim -- see readPassphraseFile).
	PassphraseFile string
	// PassphraseEnvVar is the name of the environment variable holding the passphrase.
	// Defaults to DefaultPassphraseEnvVar.
	PassphraseEnvVar string
}

// DefaultPassphraseEnvVar is the variable the passphrase is read from when
// KeyPassphraseConfig.PassphraseEnvVar is empty.
const DefaultPassphraseEnvVar = "VX_CADNO_KEY_PASSPHRASE" //nolint:gosec // G101: the name of the variable holding the passphrase, not a passphrase

// EnvVar returns the name of the environment variable the passphrase is read
// from.
//
// Exported so the launcher withholds from the frontend exactly the variable
// this package reads, rather than its own copy of the name.
func (cfg KeyPassphraseConfig) EnvVar() string {
	if cfg.PassphraseEnvVar != "" {
		return cfg.PassphraseEnvVar
	}
	return DefaultPassphraseEnvVar
}

// deriveKey derives a 32-byte AES key from passphrase and salt using Argon2id.
func deriveKey(passphrase, salt []byte) []byte {
	return argon2.IDKey(passphrase, salt, argon2Time, argon2Memory, argon2Threads, argon2KeyLen)
}

// encryptKeyPEM encrypts a private key (as PKCS#8 DER) with the given
// passphrase and returns PEM-encoded encrypted data.
func encryptKeyPEM(pkcs8DER, passphrase []byte) ([]byte, error) {
	salt := make([]byte, keyEncSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generating salt: %w", err)
	}

	key := deriveKey(passphrase, salt)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("creating cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("creating GCM: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generating nonce: %w", err)
	}

	ciphertext := gcm.Seal(nil, nonce, pkcs8DER, nil)

	// Assemble envelope: version || salt || nonce || ciphertext.
	envelope := make([]byte, 0, 1+len(salt)+len(nonce)+len(ciphertext))
	envelope = append(envelope, keyEncVersion)
	envelope = append(envelope, salt...)
	envelope = append(envelope, nonce...)
	envelope = append(envelope, ciphertext...)

	return pem.EncodeToMemory(&pem.Block{
		Type:  EncryptedPEMType,
		Bytes: envelope,
	}), nil
}

// errNotOwnEnvelope reports an ENCRYPTED PRIVATE KEY block that is not this
// CA's own envelope. The PEM type is the standard one for an encrypted PKCS#8
// key, so a key encrypted by OpenSSL arrives looking like one of ours and is
// told apart only here, by its first byte.
var errNotOwnEnvelope = errors.New("the key is not in vx-cadno's own encrypted form; " +
	"a key encrypted by another tool, such as OpenSSL, has the same PEM header and has to be " +
	"decrypted with that tool first")

// ErrDecryptedKeyUnusable reports a key the passphrase opened that does not hold
// a private key. Another passphrase is no remedy.
var ErrDecryptedKeyUnusable = errors.New("parsing decrypted CA key")

// checkKeyEnvelope refuses bytes that no passphrase could open: ones too short
// to be vx-cadno's own envelope, or without its version byte.
func checkKeyEnvelope(envelope []byte) error {
	if len(envelope) < keyEncMinLen {
		return fmt.Errorf("encrypted key envelope too short")
	}
	if envelope[0] != keyEncVersion {
		return fmt.Errorf("unsupported encrypted key version %d: %w", envelope[0], errNotOwnEnvelope)
	}
	return nil
}

// decryptKeyDER decrypts an encrypted PEM envelope and returns the PKCS#8 DER.
func decryptKeyDER(envelope, passphrase []byte) ([]byte, error) {
	if err := checkKeyEnvelope(envelope); err != nil {
		return nil, err
	}

	offset := 1
	salt := envelope[offset : offset+keyEncSaltLen]
	offset += keyEncSaltLen
	nonce := envelope[offset : offset+keyEncNonceLen]
	offset += keyEncNonceLen
	ciphertext := envelope[offset:]

	key := deriveKey(passphrase, salt)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("creating cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("creating GCM: %w", err)
	}

	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("decryption failed (wrong passphrase?): %w", err)
	}
	return plaintext, nil
}

// isEncryptedPEM reports whether the PEM block is an encrypted private key.
func isEncryptedPEM(block *pem.Block) bool {
	return block != nil && block.Type == EncryptedPEMType
}

// encryptAndMarshalKey encrypts a crypto.Signer private key with the given
// passphrase and returns PEM-encoded encrypted data.
func encryptAndMarshalKey(key any, passphrase []byte) ([]byte, error) {
	pkcs8DER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("marshalling key to PKCS#8: %w", err)
	}
	return encryptKeyPEM(pkcs8DER, passphrase)
}

// encodeCAKey encodes a CA key for storage, encrypted under the passphrase
// cfg resolves when encrypt is set and in plaintext otherwise.
//
// The single encoder for every path that writes a CA key it holds as a
// crypto.Signer: bootstrapCA and csr --create-key (through
// marshalCAKeyForStorage), vx-cadno-ctl import, and vx-cadno-ctl migrate
// (through MigrateCAKey). A key any of them writes encrypted is
// indistinguishable from one the others write encrypted; import and migrate
// write a plaintext key as it was given. It is shared rather than mirrored
// because a divergence fails silently: a CA key written in plaintext when it
// was meant to be encrypted is discovered whenever someone next reads the file.
//
// need says why a passphrase is being resolved, so that a refusal names the
// condition and the setting the operator actually has.
func encodeCAKey(key crypto.Signer, encrypt bool, cfg KeyPassphraseConfig, caDir string, need passphraseNeed) ([]byte, error) {
	if !encrypt {
		keyPEM, err := marshalPrivateKeyPEM(key)
		if err != nil {
			return nil, fmt.Errorf("marshalling CA key: %w", err)
		}
		return keyPEM, nil
	}
	passphrase, err := resolvePassphrase(cfg, caDir, need)
	if err != nil {
		return nil, fmt.Errorf("resolving CA key passphrase: %w", err)
	}
	keyPEM, err := encryptAndMarshalKey(key, passphrase)
	if err != nil {
		return nil, fmt.Errorf("encrypting CA key: %w", err)
	}
	return keyPEM, nil
}

// logCAKeyStoredEncrypted reports a CA key that has been written encrypted.
// Callers make it after the write, not encodeCAKey: import encodes before the
// checks that can still refuse, and a line saying the key is encrypted at rest
// on a run that stored nothing would be false.
func logCAKeyStoredEncrypted() {
	slog.Info("CA private key encrypted at rest")
}

// decryptCAKey decrypts an encrypted CA key PEM block under the passphrase cfg
// resolves, and parses it. need is as for encodeCAKey.
func decryptCAKey(block *pem.Block, cfg KeyPassphraseConfig, caDir string, need passphraseNeed) (crypto.Signer, error) {
	// Before the passphrase is resolved, so that a key no passphrase opens is
	// not refused by asking for one.
	if err := checkKeyEnvelope(block.Bytes); err != nil {
		return nil, fmt.Errorf("decrypting CA key: %w", err)
	}
	passphrase, err := resolvePassphrase(cfg, caDir, need)
	if err != nil {
		return nil, fmt.Errorf("resolving CA key passphrase: %w", err)
	}
	pkcs8DER, err := decryptKeyDER(block.Bytes, passphrase)
	if err != nil {
		return nil, fmt.Errorf("decrypting CA key: %w", err)
	}
	k, err := x509.ParsePKCS8PrivateKey(pkcs8DER)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrDecryptedKeyUnusable, err)
	}
	signer, ok := k.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("%w: it does not implement crypto.Signer", ErrDecryptedKeyUnusable)
	}
	return signer, nil
}

// passphraseNeed says why a passphrase has to be resolved, so that a refusal
// can name the condition the operator actually has rather than guessing.
//
// The distinction is not cosmetic: the two conditions are independent. The
// load path needs a passphrase because the *stored key* is encrypted
// (loadCAKeyFromDisk branches on the PEM block, not on EncryptCAKey), so an
// operator who turns encrypt_ca_key off while the key on disk stays encrypted
// still has to supply one. A refusal that told them to look at encrypt_ca_key
// would be pointing at a setting they had just unset.
type passphraseNeed int

const (
	// needEncryptConfigured: encrypt_ca_key is set and a key is about to be
	// written, so the passphrase is needed to encrypt it.
	needEncryptConfigured passphraseNeed = iota
	// needStoredKeyEncrypted: the key already in the store is an encrypted
	// PEM, so the passphrase is needed to decrypt it, whatever encrypt_ca_key
	// is set to.
	needStoredKeyEncrypted
	// needImportEncrypt: vx-cadno-ctl import was asked to encrypt the key
	// it writes.
	needImportEncrypt
	// needImportedKeyEncrypted: the key handed to vx-cadno-ctl import is
	// itself encrypted, so it has to be decrypted to be checked against the
	// certificate, and re-encrypted to be written.
	needImportedKeyEncrypted
	// needSourceKeyEncrypted: vx-cadno-ctl migrate is copying an encrypted
	// key, and decrypts it with the source configuration's passphrase.
	needSourceKeyEncrypted
	// needDestEncryptConfigured: the destination configuration of a migrate
	// sets encrypt_ca_key, so the key is encrypted under its passphrase.
	needDestEncryptConfigured
	// needDestKeepsEncrypted: migrate is copying an encrypted key into a
	// destination without encrypt_ca_key. It is still written encrypted, under
	// the destination's passphrase, because migrate never writes a decrypted
	// copy of a key that was encrypted.
	needDestKeepsEncrypted
)

// because returns the clause naming this need, for the refusal messages below.
func (n passphraseNeed) because() string {
	switch n {
	case needStoredKeyEncrypted:
		return "the CA key in the store is encrypted"
	case needImportEncrypt:
		return "--encrypt-ca-key is set"
	case needImportedKeyEncrypted:
		return "the key given to --private-key is encrypted"
	case needSourceKeyEncrypted:
		return "the source's CA key is encrypted"
	case needDestEncryptConfigured:
		return "encrypt_ca_key is set in --dest-config"
	case needDestKeepsEncrypted:
		return "the source's CA key is encrypted, and migrate does not write a decrypted copy of it"
	default:
		return "encrypt_ca_key is set"
	}
}

// fileSetting names where the operator configures a passphrase file for this
// need: the server's setting, import's flag, or the setting in whichever of
// migrate's two configuration files is being read.
func (n passphraseNeed) fileSetting() string {
	switch n {
	case needImportEncrypt, needImportedKeyEncrypted:
		return "--ca-key-passphrase-file"
	case needSourceKeyEncrypted:
		return "ca_key_passphrase_file in --source-config"
	case needDestEncryptConfigured, needDestKeepsEncrypted:
		return "ca_key_passphrase_file in --dest-config"
	default:
		return "ca_key_passphrase_file"
	}
}

// fileReadLabel names the passphrase file in the error for one that cannot be
// read. The server's two needs keep the flag's name, as they did before import
// and migrate had needs of their own: vx-cadno-ctl setup reaches them too,
// through Init, and its flag has the same name. import and migrate name the
// flag or setting they read.
func (n passphraseNeed) fileReadLabel() string {
	switch n {
	case needEncryptConfigured, needStoredKeyEncrypted:
		return "--ca-key-passphrase-file"
	default:
		return n.fileSetting()
	}
}

// PassphraseNeeded reports whether a CA with this configuration and this
// stored key will have to resolve a passphrase during Init.
//
// It derives the answer from state rather than from configuration alone,
// because the two disagree in both directions. A stored key that is already
// encrypted needs a passphrase even with encrypt_ca_key off; a stored key held
// in plaintext needs none even with encrypt_ca_key on, since the server does
// not re-encrypt a key that already exists (only the offline vx-cadno-ctl
// import and migrate do). An encrypted key that is not in vx-cadno's own
// envelope needs none either, because no passphrase opens it: Init refuses it,
// and CheckKeyPassphrase before that. Only when there is no stored key --
// the bootstrap case, where one is about to be written -- does the flag decide.
//
// storedKeyPEM is the PEM as the store holds it, or nil when the store has no
// CA key yet. A blob that does not decode as PEM is treated as "no stored
// key": judging it is Init's job, and refusing here on a condition Init will
// report precisely would replace a good error with a worse one.
func PassphraseNeeded(encryptCAKey bool, storedKeyPEM []byte) bool {
	if len(storedKeyPEM) > 0 {
		if block, _ := pem.Decode(storedKeyPEM); block != nil {
			return isEncryptedPEM(block) && checkKeyEnvelope(block.Bytes) == nil
		}
	}
	return encryptCAKey
}

// CheckKeyPassphrase reports whether the passphrase this CA will need can be
// resolved, without keeping it. It exists so that a refusal for a missing
// passphrase source can be raised *before* the server forks for --daemon:
// past that point the child's stderr is /dev/null, the parent has already
// printed "started in background" and exited 0, and the operator is told the
// CA came up when it never will. cmd/vx-cadno's preflight calls this for the
// same reason it preflights the instance lock and key permissions.
//
// A stored key in the encrypted PEM type that no passphrase opens is refused
// here too, whether or not a source is configured, with the cause Init would
// give.
//
// The resolved passphrase is zeroed before returning. Nothing here needs its
// value -- only whether it exists -- and a copy left in the parent's memory
// would be a copy the parent never had a reason to hold.
func CheckKeyPassphrase(cfg KeyPassphraseConfig, caDir string, encryptCAKey bool, storedKeyPEM []byte) error {
	if block, _ := pem.Decode(storedKeyPEM); isEncryptedPEM(block) {
		if err := checkKeyEnvelope(block.Bytes); err != nil {
			remedy := "restore the key from a backup: see docs/backup-and-restore.md"
			if errors.Is(err, errNotOwnEnvelope) {
				remedy = "to store it again once decrypted, see \"Encrypting a key that already exists\" in " +
					"docs/ca-key-security.md"
			}
			return fmt.Errorf("the CA key in the store cannot be read: %w; %s", err, remedy)
		}
	}
	if !PassphraseNeeded(encryptCAKey, storedKeyPEM) {
		return nil
	}
	need := needEncryptConfigured
	if len(storedKeyPEM) > 0 {
		if block, _ := pem.Decode(storedKeyPEM); block != nil && isEncryptedPEM(block) {
			need = needStoredKeyEncrypted
		}
	}
	pp, err := resolvePassphrase(cfg, caDir, need)
	for i := range pp {
		pp[i] = 0
	}
	return err
}

// resolvePassphrase determines the CA key passphrase from the configured
// sources: PassphraseFile, then the environment variable. There is no third
// source -- with neither configured, this refuses (#432).
//
// It does not generate one. A generated passphrase would have to live beside
// the key it protects, and docs/ca-key-security.md offers encryption at rest as
// protection against a copied backup, disk image or snapshot: that claim is
// false when the passphrase travels in the same directory as the ciphertext,
// because anybody holding the copy holds both halves.
//
// Refusing matters on the load path too, which calls this as well. An operator
// whose passphrase came from the environment and who restarts without it set
// gets an error naming the missing passphrase, not a freshly generated one
// followed by a failure to decrypt the existing key with it. A missing
// passphrase is a missing passphrase wherever it is noticed.
//
// The error names the remedy, including when a file already exists at
// autoPassphrasePath: it may still be a perfectly good passphrase, and pointing
// ca_key_passphrase_file at it keeps the CA working.
func resolvePassphrase(cfg KeyPassphraseConfig, caDir string, need passphraseNeed) ([]byte, error) {
	envVar := cfg.EnvVar()

	// 1. Explicit file.
	if cfg.PassphraseFile != "" {
		pp, err := readPassphraseFile(cfg.PassphraseFile)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", need.fileReadLabel(), err)
		}
		return pp, nil
	}

	// 2. Environment variable.
	if val := os.Getenv(envVar); val != "" {
		return []byte(val), nil
	}

	// 3. Nothing configured, and nothing is generated (#432).
	autoPath := autoPassphrasePath(caDir)
	if _, err := os.Stat(autoPath); err == nil {
		return nil, fmt.Errorf("%s and no passphrase source is configured, "+
			"but %s exists -- vx-cadno does not read a passphrase from it implicitly, "+
			"because a passphrase stored beside the key it protects defends neither against a "+
			"copied cadir; set %s to that path to use it, or set %s, then "+
			"move the file somewhere the cadir's backups do not reach",
			need.because(), autoPath, need.fileSetting(), envVar)
	}
	return nil, fmt.Errorf("%s but no passphrase source is configured; "+
		"set %s to a file holding the passphrase, or set %s. vx-cadno does "+
		"not generate one: it would have to live beside the key it protects, which defends neither "+
		"against a copied backup, disk image or snapshot", need.because(), need.fileSetting(), envVar)
}

// PassphraseFileError returns err, from opening or checking the file a
// passphrase setting names, without the file name that an fs.PathError carries.
// An operator may have set the passphrase itself where the path belongs, and
// then that name is the passphrase, on its way to a log. Callers name the
// setting instead. It still matches the cause, such as fs.ErrNotExist.
func PassphraseFileError(err error) error {
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		return fmt.Errorf("%w (the setting's value is not shown, in case it is the passphrase and not a path)",
			pathErr.Err)
	}
	return err
}

// readPassphraseFile reads a passphrase from a file, using the first line.
//
// "First line" means up to the first CR or LF, and nothing else is removed: a
// passphrase may legitimately end in a space, so trimming here would stop an
// existing CA decrypting. Deliberate, not an oversight (#432).
func readPassphraseFile(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, PassphraseFileError(err)
	}
	return firstLinePassphrase(data)
}

// firstLinePassphrase returns the passphrase in data, the contents of a
// passphrase file, under the rule readPassphraseFile documents.
func firstLinePassphrase(data []byte) ([]byte, error) {
	// First line only. Not trimmed -- see readPassphraseFile.
	for i, b := range data {
		if b == '\n' || b == '\r' {
			data = data[:i]
			break
		}
	}
	if len(data) == 0 {
		return nil, errors.New("the passphrase file is empty")
	}
	return data, nil
}

const (
	// maxRootKeyPassphraseFileBytes bounds the file ReadRootKeyPassphrase reads,
	// so that a mistaken path (a log, a disk image) is refused, not loaded.
	maxRootKeyPassphraseFileBytes = 64 << 10

	// rootKeyPassphraseReadTimeout bounds how long that read may take.
	rootKeyPassphraseReadTimeout = 10 * time.Second
)

// ReadRootKeyPassphrase reads the passphrase of an offline copy of the root key
// from path: its first line, verbatim, as readPassphraseFile takes one. It
// refuses one that openssl could not open the copy with, given the same file,
// and one that is the CA key passphrase, where caKey names a source for that:
// the copy is to stay closed to whoever learns the passphrase vx-cadno runs with.
func ReadRootKeyPassphrase(ctx context.Context, path string, caKey KeyPassphraseConfig) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, rootKeyPassphraseReadTimeout)
	defer cancel()
	data, err := boundedfile.Read(ctx, path, maxRootKeyPassphraseFileBytes)
	if err != nil {
		return nil, PassphraseFileError(err)
	}
	passphrase, err := firstLinePassphrase(data)
	if err != nil {
		return nil, err
	}
	if len(data) > len(passphrase) && data[len(passphrase)] == '\r' {
		return nil, errors.New("the first line contains a carriage return, as a file with Windows line endings does: " +
			"vx-cadno would drop it but 'openssl -passin file:' keeps it, so this file would not open the key with " +
			"openssl; remove the carriage return")
	}
	if err := pkcs8enc.CheckPassphrase(passphrase); err != nil {
		return nil, err
	}
	// An error means no CA key passphrase is configured, or none can be read, so
	// there is nothing to compare. If the run needs one, loading or writing the CA
	// key reports it. The directory is only for that error's text.
	if caPassphrase, err := resolvePassphrase(caKey, "", needEncryptConfigured); err == nil &&
		subtle.ConstantTimeCompare(passphrase, caPassphrase) == 1 {
		return nil, errors.New("this is the CA key passphrase: the root key's offline copy needs one of its own")
	}
	return passphrase, nil
}

// EncodeOfflineRootKey encodes a root key that is to leave vx-cadno, as PKCS#8
// that openssl reads: encrypted under passphrase, or in plaintext if unencrypted
// is set. It refuses to be given neither or both, so that a plaintext key is
// only ever the caller's explicit choice.
func EncodeOfflineRootKey(key crypto.Signer, passphrase []byte, unencrypted bool) ([]byte, error) {
	switch {
	case len(passphrase) == 0 && !unencrypted:
		return nil, errors.New("neither a passphrase for the root key's offline copy nor the choice to leave it " +
			"unencrypted was given")
	case len(passphrase) > 0 && unencrypted:
		return nil, errors.New("both a passphrase for the root key's offline copy and the choice to leave it " +
			"unencrypted were given")
	case unencrypted:
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, fmt.Errorf("encoding the root key: %w", err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
	}
	keyPEM, err := pkcs8enc.Encrypt(key, passphrase)
	if err != nil {
		return nil, fmt.Errorf("encrypting the root key's offline copy: %w", err)
	}
	return keyPEM, nil
}

// autoPassphrasePath returns <cadir>/private/.ca_key_passphrase, where a
// passphrase generated beside the key would sit. Nothing writes it; the sole
// caller is the refusal above, which stats it so that an operator with a file
// there gets a remedy naming it.
func autoPassphrasePath(caDir string) string {
	return filepath.Join(caDir, "private", ".ca_key_passphrase")
}
