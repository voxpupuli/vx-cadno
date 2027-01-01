# CA key security

For operators deciding how to protect vx-cadno's CA key. Back to the
[README](../README.md).

This page covers:

- how the CA private key is protected while vx-cadno is running and at rest;
- the root key: taking it offline, and using it once it is;
- the options for moving key custody off the vx-cadno host entirely;
- the detective control that watches for anomalous destructive operations;
- where inventory integrity's own key lives.

## Process isolation

By default `vx-cadno` runs as three processes, and **only one of them ever
loads the CA private key**:

| Process | Holds the key | Listens on the network |
| --- | --- | --- |
| launcher | no | no |
| `vx-cadno [signer]` | yes | no |
| `vx-cadno [frontend]` | no | yes |

The frontend serves every API request and never has the key in its address
space. When it needs a signature it sends the digest to the signer over a
pre-connected Unix socketpair and gets the signature back. So a
memory-disclosure bug in the HTTP layer, the part exposed to agents, cannot leak
the key. `--single-process` collapses all three into one and gives that up; it
is a debugging aid. The container images and the Helm chart run the default
three processes, because the isolation matters in a container as much as
anywhere.

How the three processes start, and how a signature is made:

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {
  'primaryColor': '#2f6dab',
  'primaryTextColor': '#1e1e1e',
  'primaryBorderColor': '#7c8ba1',
  'lineColor': '#7c8ba1',
  'edgeLabelBackground': '#eef2f8',
  'tertiaryColor': 'transparent',
  'tertiaryTextColor': '#7c8ba1',
  'tertiaryBorderColor': '#7c8ba1',
  'clusterBkg': 'transparent',
  'clusterBorder': '#7c8ba1',
  'titleColor': '#7c8ba1',
  'noteBkgColor': '#eef2f8',
  'noteTextColor': '#1e1e1e',
  'actorTextColor': '#ffffff',
  'labelTextColor': '#ffffff',
  'loopTextColor': '#7c8ba1',
  'signalTextColor': '#7c8ba1',
  'signalColor': '#7c8ba1',
  'fontFamily': 'system-ui, sans-serif'
}, 'themeCSS': '.node .nodeLabel{color:#ffffff!important;fill:#ffffff!important;}'}}%%
sequenceDiagram
  participant L as Launcher
  participant S as Signer
  participant F as Frontend
  participant A as Agent
  L->>S: start, with a socket (fd 3) and the pre-shared key (fd 4)
  L->>F: start, with the other end of the socket and the same key
  S->>S: load the CA key, certificate and CRL
  S->>F: a random challenge
  F->>S: prove it knows the pre-shared key
  S->>F: prove it knows the pre-shared key
  A->>F: request that needs a signature
  F->>S: digest only
  alt SHA-256, SHA-384 or SHA-512 digest of the right length
    S->>F: signature
    F->>A: response
  else anything else
    S->>F: refusal, recorded in the audit log
  end
```

The isolation holds only while the frontend's own TLS key is something else. A `tls_key`
(or `--tls-key`) naming `ca_key.pem` loads the CA key straight into the
frontend to serve TLS with, and vx-cadno warns at startup that it has.
[`serving_cert`](configuration.md#vx-cadnos-own-serving-certificate), which the
container images use by default, has vx-cadno issue the listener a certificate
and key of its own instead.

The signer answers two other requests over the socketpair. `ReissueRootCRL`
re-issues the root certificate's CRL: the frontend sends the current CRL, of at
most 4 MiB, and gets the re-issued one back. It is not a signature on demand,
and a signer with no root key refuses it.

`Metrics` returns the signer's Go runtime statistics (heap, garbage collection,
goroutines, its memory limit), plus `vx_cadno_openbao_authenticated` when the
key is in OpenBao Transit. The frontend serves them on `/metrics` under
`role="signer"`. The signer has no listener of its own, by design. `Metrics`
takes no input and never touches the key. What it returns is aggregate runtime
telemetry with nothing in it that depends on the key, and it reaches the same
audience as the frontend's own `go_*` series: whoever can reach
`metrics_listen`. A signer that does not answer within five seconds costs a
scrape only the series the signer returns (`go_*`, and
`vx_cadno_openbao_authenticated` under Transit)
([why](development/design-notes.md#one-outstanding-signer-metrics-request)).

The two children inherit two file descriptors from the launcher:

| Descriptor | Contents |
| --- | --- |
| fd 3 | this child's end of the socketpair |
| fd 4 | read end of a pipe holding a per-start pre-shared key |

Before the first signing call the two ends run a **mutual** challenge-response
over that pre-shared key: each proves knowledge of it to the other, with distinct
domain-separation labels per direction. A process that somehow obtained a leaked
socketpair descriptor can impersonate neither side, and a child whose fd 4 is not
the launcher's pipe refuses to start rather than proceeding unauthenticated.

The signer sends its first handshake message only once it has initialised the CA
key, certificate and CRL, so the frontend's wait for it covers the signer's
whole start. That wait is bounded at `sql_migration_timeout_sec` plus 60
seconds, 11 minutes by default and never less than 3. When it expires the
frontend logs `Gave up waiting for the signer process` and exits, and the
signer's own log lines say where it stopped. See
[how long startup may wait](storage-backends/sql.md#how-long-startup-may-wait).

**The signer signs only the kinds of signature that vx-cadno itself produces.**
A request must name SHA-256, SHA-384 or SHA-512 and carry a digest of that
hash's length. Anything else is refused, and the signer writes the
[audit record](configuration.md#audit-events) `event=signer.request_refused`,
with the reason in `error`. The frontend never builds such a request itself, so
one in the log means a frontend that is broken or no longer yours; see
[Monitoring destructive operations](#monitoring-destructive-operations). Those
three are every hash the CA key signs with: SHA-256 for any RSA key, and
SHA-256, SHA-384 or SHA-512 for ECDSA P-256, P-384 or P-521. This takes away
what a compromised frontend could otherwise get from an RSA key: a raw signature
over arbitrary bytes, with no hash at all, or a signature under a legacy hash
such as SHA-1.

It does not stop a compromised frontend from obtaining CA signatures. The signer
sees a digest, not the certificate, CRL or OCSP response it was computed over. A
frontend that has passed the handshake can therefore still have the CA key sign
anything it builds itself, a certificate the CSR path would refuse included. For
an ECDSA key the check constrains only the digest's length.

Nor does it stop code running in the frontend from reading a key held in the
store; see [What the split does not cover](#what-the-split-does-not-cover). With
[OpenBao Transit custody](#openbao-transit-engine-key-custody) the key cannot be
copied out, but an attacker who has reached the signer's OpenBao credentials can
sign until those credentials, and any token already issued from them, are revoked
or expire. Anything signed in that time stays valid until it is revoked or
expires.

The CA key must therefore be RSA or ECDSA. An Ed25519 key signs with no hash,
which this signer refuses. Such a key is therefore refused at startup, at import
and by `csr` in every topology, rather than failing every signature in this one
alone.

> **The pre-shared key travels over a pipe, not the environment.** A process's
> exec-time environment stays readable at `/proc/<pid>/environ` for its whole
> lifetime, because `os.Unsetenv` only mutates the process's own copy.
> Crash-dump tooling such as `systemd-coredump` also captures it verbatim. A
> pipe is consumed once and leaves no such residue.
>
> **Do not run a role process by hand with a descriptor open at fd 3 or fd 4.**
> The launcher replaces both numbers in the children it spawns, so a descriptor
> your supervisor or wrapper script leaks is harmless in the default topology.
> It matters when you set `VX_CADNO_ROLE` yourself. `execve` preserves every
> descriptor not marked close-on-exec, so whatever your shell left at fd 4 is
> what the process finds there. A descriptor that is not a pipe is refused
> immediately. A *pipe* cannot be told from the launcher's by inspection, so it
> gets ten seconds to produce a valid pre-shared key before the process gives up
> and says so. It fails at once if it is already at end-of-file or carries
> anything else.

Because the environment stays readable for the life of the process, the launcher
also withholds `VX_CADNO_KEY_PASSPHRASE` from the frontend, along with every
`BAO_*` and `VAULT_*` variable, which the OpenBao client library reads for
itself. The signer still receives them. The rest of the `VX_CADNO_*`
configuration, `VX_CADNO_OPENBAO_*` included, still reaches the frontend, which
reads its own settings from it. The OpenBao credentials among those settings are
file paths, not the credentials themselves. The exception is the AppRole
`role_id`, which can be given as a literal value (`openbao.approle_role_id`) and
cannot log in without the `secret_id`. `--single-process` has no frontend to
withhold anything from.

The same isolation is why the shipped systemd unit sets `LimitCORE=0` and
withholds `$NOTIFY_SOCKET` from the signer. See
[running under systemd](systemd.md).

### What the split does not cover

The split keeps the key out of the frontend's address space, so a bug that
discloses the frontend's memory cannot leak it. It does not stand between the
key and code running in the frontend. Both children run as the same user, and
the frontend opens the same store as the signer, with the same credentials, to
serve requests. The frontend can read the stored key (`ca_key.pem` on the
filesystem backend, the `ca_key` blob on the others). It can also read anything
else that user can read: a passphrase file and the signer's environment.

Two things change that:

1. **OpenBao Transit custody (recommended).** The key is created inside OpenBao
   and never leaves it, so there is nothing in the store or on the host to copy.
   Code running as the service user can still reach the signer's OpenBao
   credentials and sign with the key until they, and any token already issued
   from them, are revoked or expire, but it cannot take the key away.
   See [OpenBao Transit-engine key
   custody](#openbao-transit-engine-key-custody).
2. **[Encryption at rest](#ca-key-encryption-at-rest).** The stored key is
   unusable without the passphrase wherever it travels on its own: backups,
   database dumps, replicas, another user of a shared database. It does not
   protect the key from the service user, which can read the passphrase
   wherever the signer reads it from; see
   [security considerations](#security-considerations).

### The signer is a shared resource, and how it is bounded

Every signature made with the CA key crosses the socketpair to this one process:
certificate issuance, CRL re-signing, **and OCSP responses**. Isolation decides
*where* the key lives. On its own it does nothing to limit how much work reaches
it.

**OCSP signing does not serialise, and `/ocsp` is unauthenticated.** Issuance
holds a process-wide lock across its signing call, so it proceeds at roughly one
round trip at a time. The OCSP responder does not
([#197](https://github.com/voxpupuli/vx-cadno/issues/197)), so concurrent OCSP
requests become concurrent signer round trips. The endpoint is public by design,
since verifiers query it before they hold a client certificate. Its rate limit
(`ocsp_rate_limit`) is per client address, and a response that misses the cache
signs. An RFC 8954 nonced request misses on every request. All of this applies
only while [`enable_ocsp`](configuration.md#serving-ocsp) serves the responder.
It is off by default, and a deployment that does not use OCSP should leave it
off.

**`ca_signing_concurrency` is the aggregate cap**
([#274](https://github.com/voxpupuli/vx-cadno/issues/274)). It bounds all three
paths together, because they share one key, and it defaults to
`max(4, GOMAXPROCS)`. That is sized for this topology: signing is CPU-bound
inside the signer child, and beyond the CPU count extra concurrency buys latency
and memory rather than throughput.

Issuance and CRL re-signing queue for a slot. The OCSP responder is refused with
RFC 6960 `tryLater`, which costs no key work because a non-success OCSP response
carries no signature. See
[bounding CA-key signing](configuration.md#bounding-ca-key-signing).

**The frontend waits at most two minutes for each signature.** The OpenBao
Transit path gives each signing call a fixed 10-second limit. The isolated
signer's RPC is bounded too, because without a deadline a signer child that
stopped answering would block its caller indefinitely. The caller gives up and
returns an error, which is what lets a signing slot come back.

That deadline is a backstop, not a tuning, and it bounds *this caller's wait
rather than the signer's work*. The RPC layer has no cancellation, so an
abandoned call leaves the child still signing and its reply is discarded. The
signer child's own OpenBao call is bounded at roughly twice that 10-second
limit, because a re-authentication can wait on a login already in progress. That
is still well inside two minutes.

While a signer is wedged rather than dead, abandoned calls also make the
frontend's memory grow slowly. A call whose request was sent leaves a small
entry behind, roughly a megabyte a day in all. Where the signer has also stopped
reading, the call stuck writing its request holds that entry and a goroutine, and
each call queued behind it holds a goroutine and no entry yet, until the signer
reads again, the connection breaks or the frontend shuts down.
`ca_signing_concurrency` limits how fast both grow; with it set to 0, only the
number of requests being served limits them. Nothing needs doing beyond fixing
the signer; restarting the service clears it
([why](development/design-notes.md#abandoned-signing-calls)).

Fronting `/ocsp` with a cache or a proxy-level rate limit remains worthwhile
where it is reachable by untrusted clients. The cap stops CA-key work growing
without limit, but it does not stop the connections, handshakes and goroutines
that carry the requests.

Watch `vx_cadno_ca_signing_shed_total` and `vx_cadno_ca_signing_in_flight`
against `vx_cadno_ca_signing_limit`. Sustained shedding while the signer has
capacity to spare means the limit is too low. A rise in issuance latency with no
rise in issuance *rate* is still the signal that OCSP is crowding issuance out.
See [metrics.md](metrics.md).

The equivalent note for the OpenBao Transit backend is in
[Performance and outage
behaviour](openbao-transit/operations.md#performance-and-outage-behaviour).

## The root certificate and its key

A first start creates two certificates: a root certificate, and the CA
certificate that the root certificate signs. The CA key signs node
certificates. The root key signs only the CA certificate and the root
certificate's CRL, so it can be kept offline. If the CA key is compromised, the
root key lets you [replace the CA certificate](#replacing-the-ca-certificate-with-the-offline-root)
and revoke the old one without every agent having to trust a new root.

The root certificate and the CA certificate expire together
(`ca_validity_days`). The root protects against a compromised CA key, not
against expiry.

The root certificate's subject is `Puppet Root CA: <14 random hexadecimal digits>`
as the common name, with the same organisation fields as the CA certificate. It
has no path length constraint, whatever `ca_path_length` says. The settings that
shape a first start reach the two certificates as follows:

| Setting | Root certificate | CA certificate |
| --- | --- | --- |
| `ca_key_algo`, `ca_key_size` | yes | yes (the two keys are different) |
| `ca_subject_*` | yes | yes |
| `ca_validity_days` | yes | yes |
| `hostname` | no | yes, as `Puppet CA: <hostname>` |
| `ca_path_length` | no | yes |

With a key provider such as [OpenBao Transit](openbao-transit.md), a first start
creates a single self-signed CA certificate and no root key. For a root above
it, use an [external root](operator-cli.md#offline-subcommands-on-the-server-binary).

### While the root key is stored

The root key is stored beside the CA key: `vx-cadno-root-key.pem` in the cadir,
the `root_key` blob on the other backends, or `vx-cadno-root-key.pem` beside
`ca_key_file`. A first start and `vx-cadno-ctl migrate` encrypt it when the CA
key is, with the same passphrase.
**Anyone who can read the store holds both keys**, and vx-cadno warns of that at
every start.

vx-cadno signs only the root certificate's CRL with it. It re-issues that CRL,
valid for five years, when less than a year of it remains, and creates an empty
one at startup if the store has no CRL at all. To re-issue, it checks every
`crl_refresh_interval_sec`. It does not do this with `disable_crl_refresh` set,
or with [`crl_chain`](configuration.md#publishing-an-upstream-crl-chain)
configured. A stored key that cannot be read or used is reported with a warning
at startup, and vx-cadno starts without it.

Under [process isolation](#process-isolation) the signer holds the root key,
which keeps it out of the network-facing process's memory and lets that process
ask for nothing but a re-issued root CRL. The signer logs each one it signs, and
records a request it refuses, such as for a CRL that no root certificate in the
bundle signed, as
[`event=signer.request_refused`](configuration.md#audit-events). That is not
protection against the network-facing process reading the key from the store. Nor
does it stop that process from submitting an older, genuine root CRL and having
it re-issued as fresh, without the revocations made since.

### Using a root key from OpenVox Server

`puppetserver ca setup` leaves its root key in the CA directory as
`root_key.pem`. vx-cadno ignores that file: it does not read it, check its
permissions, or copy it with `vx-cadno-ctl migrate`.

To have vx-cadno keep the root certificate's CRL current with that key, or to
take the key offline with `export-root-key`, vx-cadno needs a copy of it where it
keeps its own. A file in the CA directory is that place only on the `filesystem`
backend. With `ca_key_file` set, whatever the backend, it is that file's
directory. On any other backend the root key is an entry in the store, and
vx-cadno does not read a file:

- If you have yet to run `vx-cadno-ctl migrate` from the OpenVox Server CA
  directory, make the copy below in that directory first. `migrate` then takes
  it into the store.
- If the store is already in use, follow the steps for storing an offline copy
  again, at the end of [a stored root key that cannot be
  read](operator-cli.md#a-stored-root-key-that-cannot-be-read), with OpenVox
  Server's `root_key.pem` as the offline copy.

To make the copy, stop vx-cadno and give the key the name vx-cadno uses. On a
package install:

```bash
sudo -u puppet bash -c 'umask 077; cd /etc/puppetlabs/puppet/ssl/ca &&
  cp -n root_key.pem vx-cadno-root-key.pem'
```

With `ca_key_file` set, put the copy in that file's directory instead. Then start
vx-cadno, and look for the warning that starts `The root key is stored:`. If it
is not there, vx-cadno is not using the key: a warning that starts `The stored
root key is not used` gives the reason, and with neither, it found no root key.
From then on the copy is [treated as any stored root
key](#while-the-root-key-is-stored): a world-readable one refuses startup, and
`migrate` copies it, and refuses if it cannot read it. `encrypt_ca_key` does not
encrypt a plaintext copy, and with that setting on, vx-cadno warns of it at
startup. OpenVox Server's own `root_key.pem` stays where it is: remove it
yourself once the key is offline.

### Taking the root key offline

Use [`vx-cadno export-root-key`](operator-cli.md#export-root-key-taking-the-root-key-offline),
which copies the key out and then, in a second run, deletes the stored one. For
a new cadir, [`vx-cadno-ctl setup --root-key-out`](operator-cli.md#creating-or-importing-a-ca-offline)
never stores it. Then make the root CRL's expiry date someone's job: vx-cadno
can no longer move it, and once it passes, agents that check revocation for the
whole chain (Puppet's default) refuse connections. Until then vx-cadno logs an
`INFO` at each start naming when the published root CRL expires, unless a
`crl_chain` source is set.

The shipped mixin's `VxCadnoUpstreamCRLExpiringSoon` alert covers this CRL, and
by default fires once a tenth of its life, about six months, remains. While
vx-cadno maintains the CRL it does not fire at the default
`upstreamCRLExpiryWarningFraction`, because the re-issue comes with a year left;
a raised fraction, or an `upstreamCRLExpiryWarningSeconds` above a year, makes
it fire. Once the key is offline, or a `crl_chain` source is set, it fires at
the configured fraction, which is your cue to
[re-sign the CRL](#re-signing-the-root-certificates-crl).

#### The form of the offline key

Both commands write the key as PKCS#8, which `openssl` reads and the procedures
below sign with. Each requires exactly one of two options:

| Offline key | `export-root-key --out` | `setup --root-key-out` |
| --- | --- | --- |
| Encrypted under a passphrase of its own | `--out-passphrase-file <file>` | `--root-key-passphrase-file <file>` |
| In plaintext | `--unencrypted` | `--root-key-unencrypted` |

How the key is stored makes no difference. One that `encrypt_ca_key` encrypted is
decrypted with the CA key passphrase and encrypted again under the new one, and
no plaintext copy reaches the disk.

**With the plaintext options, protecting the file is up to you.** Anyone who can
read it, or a snapshot or backup of the disk it was on, can sign a CA certificate
that every agent trusts. Removing the file does not scrub it from the disk. Use
them only where something else protects the key, such as an encrypted volume.

vx-cadno does not read the encrypted form from its own store: an offline copy put
back as the stored root key is reported with a warning at startup, and not used.

#### The passphrase file

The passphrase is the first line of the file, exactly as it stands, spaces
included. `openssl` reads the same line with `-passin file:`. The commands refuse:

- an empty first line
- a first line with a carriage return in it, as Windows line endings leave:
  `openssl` would take it as part of the passphrase
- a passphrase longer than 1023 bytes or with a NUL byte in it, which `openssl`
  would cut short
- the CA key passphrase, where one is configured, whether or not the CA key is
  encrypted: whoever learns that one must not be able to open the offline key

Make the file as the user that runs the command. Typing the passphrase keeps it
out of the shell's history. On `filesystem` and `sqlite`, stop vx-cadno before
the second command, which is refused while it holds the store:

```bash
sudo -u puppet bash -c 'umask 077; IFS= read -rsp "Root key passphrase: " p && echo &&
  printf "%s\n" "$p" > /path/to/root_key.pass'
sudo -u puppet vx-cadno export-root-key --out /path/to/root_key.pem \
  --out-passphrase-file /path/to/root_key.pass
sudo -u puppet openssl pkey -in /path/to/root_key.pem \
  -passin file:/path/to/root_key.pass -noout
```

The last command prints nothing if `openssl` opens the key. Run it again without
`-passin` and type the passphrase from your own record of it, because **nothing
opens the key without that passphrase, and it cannot be recovered**.

Then move the key offline, keep the passphrase apart from it, and remove both
files from the host. Removing a file does not scrub it from the disk or its
snapshots: where that matters, put the passphrase file on a RAM filesystem such
as `/dev/shm`.

The `openssl` commands below that use the key read the passphrase from
`/path/to/root_key.pass` on the machine that holds the key. Make that file there
with the first command above, without `sudo -u puppet`, and remove it when the
procedure is done. Or leave `-passin` out and type the passphrase each time
`openssl` asks. Leave it out for a key in plaintext too.

### Re-signing the root certificate's CRL

Do this before the root CRL expires. It needs the offline key and [its
passphrase](#the-passphrase-file), the root certificate and the published root
CRL. Work in a new directory on the machine that holds the key.

1. Fetch what vx-cadno publishes (port 8141 on a `.deb` or `.rpm` install), and
   take the root certificate and its CRL from it. `ca.pem` is the CA certificate
   bundle you already trust, such as an agent's
   `/etc/puppetlabs/puppet/ssl/certs/ca.pem`. With the two certificates a first
   start creates, each is the second block:

   ```bash
   base=https://vx-cadno.example.com:8140/puppet-ca/v1
   curl -fsS --cacert ca.pem "$base/certificate/ca" |
     awk '/BEGIN CERTIFICATE/{n++} n==2' > root.pem
   curl -fsS --cacert ca.pem "$base/certificate_revocation_list/ca" |
     awk '/BEGIN X509 CRL/{n++} n==2' > root_crl.pem
   openssl crl -in root_crl.pem -CAfile root.pem -noout -verify
   ```

   The last command must print `verify OK`.

2. Write `root.cnf`:

   ```ini
   [ca]
   default_ca = root

   [root]
   database         = index.txt
   crlnumber        = crlnumber
   default_md       = sha256
   default_crl_days = 1825
   crl_extensions   = crl_ext

   [crl_ext]
   authorityKeyIdentifier = keyid:always
   ```

3. Create the files it names. `crlnumber` holds the new CRL's number in
   hexadecimal with an even number of digits, and it must be higher than the
   published one, or vx-cadno keeps the published CRL:

   ```bash
   touch index.txt
   n=$(openssl crl -in root_crl.pem -noout -crlnumber | cut -d= -f2)
   printf '%X\n' $((0x${n#0x} + 1)) |
     awk '{ print (length($0) % 2 ? "0" : "") $0 }' > crlnumber
   ```

4. **Carry over every revocation.** The new CRL lists only what is in
   `index.txt`, so anything left out is no longer revoked. List the published
   entries:

   ```bash
   openssl crl -in root_crl.pem -noout -text
   ```

   Add a line to `index.txt` for each serial under `Revoked Certificates`: see
   [the line format](#revocations-in-indextxt).

5. Sign and check the new CRL:

   ```bash
   openssl ca -config root.cnf -keyfile /path/to/root_key.pem \
     -passin file:/path/to/root_key.pass -cert root.pem \
     -gencrl -out upstream-crls.pem
   openssl crl -in root_crl.pem -noout -crlnumber
   openssl crl -in upstream-crls.pem -CAfile root.pem -noout -verify -crlnumber -nextupdate
   ```

   Confirm that the second `crlNumber`, the new CRL's, is higher than the first,
   the published one's. Both are hexadecimal. If it is not, write a number higher
   than the published one to `crlnumber`, in hexadecimal with an even number of
   digits, such as `echo 1F > crlnumber`. Then run the `-gencrl` command and the
   ones after it again.

   Then remove the passphrase file, if you made one.

6. Copy `upstream-crls.pem` to the vx-cadno host, readable by the user vx-cadno
   runs as, and point [`crl_chain.file`](configuration.md#publishing-from-a-file)
   at it:

   ```yaml
   crl_chain:
     file: /etc/vx-cadno/upstream-crls.pem
   ```

   Restart vx-cadno after adding the setting. A later change to the file is
   picked up within `crl_chain.refresh_interval_sec`, one hour by default.

**If no CRL is published for the root certificate**, `export-root-key` says so
and copies the key all the same. Follow the steps above with these changes: in
step 1 take only `root.pem`; in step 3 run `echo 01 > crlnumber` instead of the
`n=` and `printf` lines; in step 4 add every certificate the root certificate has
revoked, from a saved copy of its last CRL or your own records, as nothing
published lists them; in step 5 leave out the command that reads `root_crl.pem`,
as there is no published number to compare.

The file must hold the CRL of **every** certificate above the CA certificate:
vx-cadno publishes what the file lists and drops the rest. Check that the
published root CRL now has the new number.

### Replacing the CA certificate with the offline root

Use the first procedure below to issue a new CA certificate for the same CA key,
and the second if the CA key is compromised. Both need the root key offline: if
it is still stored, [export it](operator-cli.md#export-root-key-taking-the-root-key-offline)
first. They also need [its passphrase](#the-passphrase-file). If the root key was
still stored when the CA key was compromised, treat it as compromised too.
Neither procedure helps then, because every agent has to trust a new root.

The commands are for a `.deb` or `.rpm` install: vx-cadno runs as `puppet`, and
reads `/etc/vx-cadno/config.yaml`. Adjust the user, the paths and the port (8141
on a package install) to yours. Run the steps marked **root key machine** where
the root key is, and move the files named between the two machines. They hold no
private key.

#### Keeping the CA key

Every issued certificate stays valid.

1. On the vx-cadno host, save the current CA certificate and the root
   certificate. From a filesystem store (`ca_crt.pem` is in the cadir, or where
   `ca_cert_file` names it):

   ```bash
   cadir=/etc/puppetlabs/puppet/ssl/ca
   sudo awk '/BEGIN CERTIFICATE/{n++} n==1' "$cadir/ca_crt.pem" > old_ca.pem
   sudo awk '/BEGIN CERTIFICATE/{n++} n==2' "$cadir/ca_crt.pem" > root.pem
   ```

   With any other store, fetch them while vx-cadno is running. `ca.pem` is the
   CA certificate bundle you already trust, such as an agent's
   `/etc/puppetlabs/puppet/ssl/certs/ca.pem`:

   ```bash
   url=https://puppet.example.com:8140/puppet-ca/v1/certificate/ca
   curl -fsS --cacert ca.pem "$url" | awk '/BEGIN CERTIFICATE/{n++} n==1' > old_ca.pem
   curl -fsS --cacert ca.pem "$url" | awk '/BEGIN CERTIFICATE/{n++} n==2' > root.pem
   ```

2. Stop vx-cadno and back up the store.

3. Make the signing request:

   ```bash
   sudo -u puppet vx-cadno csr > ca-request.pem
   ```

4. **Root key machine**, with `ca-request.pem`, `old_ca.pem` and `root.pem`:
   sign the request. The new certificate must carry the current one's subject
   key identifier, which issued certificates name. OpenSSL's `hash` computes a
   different one, so copy it. Choose `-days` so that the certificate does not
   outlive the root certificate (`openssl x509 -in root.pem -noout -enddate`).
   If you set `ca_path_length`, add `,pathlen:<n>` to `basicConstraints`.

   ```bash
   skid=$(openssl x509 -in old_ca.pem -noout -ext subjectKeyIdentifier | tail -n1 | tr -d ' ')
   cat > ca_ext.cnf <<END
   basicConstraints       = critical,CA:TRUE
   keyUsage               = critical,keyCertSign,cRLSign
   subjectKeyIdentifier   = $skid
   authorityKeyIdentifier = keyid:always
   END
   openssl x509 -req -in ca-request.pem -CA root.pem -CAkey /path/to/root_key.pem \
     -passin file:/path/to/root_key.pass \
     -set_serial "0x$(openssl rand -hex 16)" -days 1800 -sha256 \
     -extfile ca_ext.cnf -out ca_new.pem
   cat ca_new.pem root.pem > chain.pem
   ```

   Then remove the passphrase file, if you made one.

5. On the vx-cadno host, with `chain.pem`, install it:

   ```bash
   sudo install -m 0644 chain.pem /etc/vx-cadno/chain.pem
   sudo -u puppet vx-cadno import-ca-cert --cert-bundle /etc/vx-cadno/chain.pem --force
   ```

6. Start vx-cadno. Agents keep a copy of the CA bundle, so give them
   `chain.pem` before the old CA certificate expires.

#### Replacing a compromised CA key

**Every certificate signed by the old key stops working**, your administrators'
and vx-cadno's serving certificate included, and every agent needs the new CA
bundle and a new certificate.

1. On the vx-cadno host, save the current CA certificate, the root certificate
   and the root certificate's CRL. From a filesystem store (the files are in the
   cadir; the certificate is where `ca_cert_file` names it, if set):

   ```bash
   cadir=/etc/puppetlabs/puppet/ssl/ca
   sudo awk '/BEGIN CERTIFICATE/{n++} n==1' "$cadir/ca_crt.pem" > old_ca.pem
   sudo awk '/BEGIN CERTIFICATE/{n++} n==2' "$cadir/ca_crt.pem" > root.pem
   sudo awk '/BEGIN X509 CRL/{n++} n==2' "$cadir/ca_crl.pem" > root_crl.pem
   ```

   With any other store, fetch them while vx-cadno is running. `ca.pem` is the
   CA certificate bundle you already trust, such as an agent's
   `/etc/puppetlabs/puppet/ssl/certs/ca.pem`:

   ```bash
   base=https://puppet.example.com:8140/puppet-ca/v1
   curl -fsS --cacert ca.pem "$base/certificate/ca" |
     awk '/BEGIN CERTIFICATE/{n++} n==1' > old_ca.pem
   curl -fsS --cacert ca.pem "$base/certificate/ca" |
     awk '/BEGIN CERTIFICATE/{n++} n==2' > root.pem
   curl -fsS --cacert ca.pem "$base/certificate_revocation_list/ca" |
     awk '/BEGIN X509 CRL/{n++} n==2' > root_crl.pem
   ```

   Whoever has the CA key may have changed what this host stores or serves.
   Prefer to take the two certificates from a CA bundle held elsewhere, such as
   an agent's `ca.pem` or a copy saved before the compromise:

   ```bash
   awk '/BEGIN CERTIFICATE/{n++} n==1' ca.pem > old_ca.pem
   awk '/BEGIN CERTIFICATE/{n++} n==2' ca.pem > root.pem
   ```

2. Stop vx-cadno and back up the store.

3. Remove the old CA key and make a new one with its signing request. On the
   filesystem backend (with `ca_key_file`, move that file instead):

   ```bash
   sudo mv /etc/puppetlabs/puppet/ssl/ca/ca_key.pem /root/old_ca_key.pem
   ```

   On other backends, remove the `ca_key` entry named in [where the keys
   live](storage-backends/ca-files.md#removing-an-orphaned-ca-key). Then:

   ```bash
   sudo -u puppet vx-cadno csr --create-key > ca-request.pem
   ```

4. **Root key machine**, with `ca-request.pem`, `old_ca.pem`, `root.pem` and
   `root_crl.pem`: before signing anything, check that the root certificate
   signed the other two:

   ```bash
   openssl verify -no-CApath -no-CAstore -CAfile root.pem old_ca.pem
   openssl crl -in root_crl.pem -no-CApath -no-CAstore -CAfile root.pem -noout -verify
   ```

   The `-no-` options keep `openssl` from also trusting the system's own
   certificates; OpenSSL 1.1.1 has no `-no-CAstore`, so leave that one out there.
   The first must print `old_ca.pem: OK` and the second `verify OK`. **Stop if
   either does not**, and get that file from somewhere else: `openssl ca` in
   step 6 revokes whatever serial number `old_ca.pem` carries, without checking
   who signed it. A `root.pem` that does not belong to the root key is refused
   when you sign. An older root CRL passes the check too, so also compare the
   revocations that step 5 lists with your own records.

   Then sign the new CA certificate. Choose `-days` so that it does not outlive
   the root certificate (`openssl x509 -in root.pem -noout -enddate`). If you
   set `ca_path_length`, add `,pathlen:<n>` to `basicConstraints`.

   ```bash
   cat > ca_ext.cnf <<END
   basicConstraints       = critical,CA:TRUE
   keyUsage               = critical,keyCertSign,cRLSign
   subjectKeyIdentifier   = hash
   authorityKeyIdentifier = keyid:always
   END
   openssl x509 -req -in ca-request.pem -CA root.pem -CAkey /path/to/root_key.pem \
     -passin file:/path/to/root_key.pass \
     -set_serial "0x$(openssl rand -hex 16)" -days 1800 -sha256 \
     -extfile ca_ext.cnf -out ca_new.pem
   cat ca_new.pem root.pem > chain.pem
   ```

5. **Root key machine**: prepare the root certificate's new CRL, numbered above
   the published one:

   ```bash
   cat > root.cnf <<END
   [ca]
   default_ca = root

   [root]
   database         = index.txt
   crlnumber        = crlnumber
   default_md       = sha256
   default_crl_days = 1825
   crl_extensions   = crl_ext

   [crl_ext]
   authorityKeyIdentifier = keyid:always
   END
   : > index.txt
   n=$(openssl crl -in root_crl.pem -noout -crlnumber | cut -d= -f2)
   printf '%X\n' $((0x${n#0x} + 1)) |
     awk '{ print (length($0) % 2 ? "0" : "") $0 }' > crlnumber
   openssl crl -in root_crl.pem -noout -text
   ```

   **If the last command lists any `Revoked Certificates`**, add each to
   `index.txt`, or it is no longer revoked: [the line
   format](#revocations-in-indextxt).

6. **Root key machine**: revoke the old CA certificate and sign the CRL.
   Without this, agents go on accepting certificates signed with the old key.

   ```bash
   openssl ca -config root.cnf -keyfile /path/to/root_key.pem \
     -passin file:/path/to/root_key.pass -cert root.pem \
     -revoke old_ca.pem -crl_reason keyCompromise
   openssl ca -config root.cnf -keyfile /path/to/root_key.pem \
     -passin file:/path/to/root_key.pass -cert root.pem \
     -gencrl -out upstream-crls.pem
   openssl crl -in root_crl.pem -noout -crlnumber
   openssl crl -in upstream-crls.pem -noout -crlnumber
   openssl crl -in upstream-crls.pem -CAfile root.pem -noout -verify -text
   openssl x509 -in old_ca.pem -noout -serial
   ```

   Confirm that the second `crlNumber`, the new CRL's, is higher than the first,
   the published one's. Both are hexadecimal. If it is not, write a number higher
   than the published one to `crlnumber`, in hexadecimal with an even number of
   digits, such as `echo 1F > crlnumber`. Then run the `-gencrl` command and the
   ones after it again.

   The serial number that the last command prints must be under `Revoked
   Certificates`. If `old_ca.pem` came from the compromised host, run that
   command on a copy of the old CA certificate from somewhere else, and compare
   that one: another certificate that the root certificate signed would pass
   the check in step 4.

   **If the serial numbers differ, do not go on to step 7.** The CRL revokes the
   wrong certificate. Delete `upstream-crls.pem`, put the right certificate in
   `old_ca.pem` and check it as in step 4. Then repeat step 5, which empties
   `index.txt` and resets `crlnumber`, adding any earlier revocations again, and
   this step. The new CA certificate from step 4 is not affected.

   Once they match, remove the passphrase file, if you made one.

7. On the vx-cadno host, with `chain.pem` and `upstream-crls.pem`, publish the
   CRL through `crl_chain.file` and install the new chain. Do not start vx-cadno
   yet:

   ```bash
   sudo install -m 0644 upstream-crls.pem /etc/vx-cadno/upstream-crls.pem
   sudo install -m 0644 chain.pem /etc/vx-cadno/chain.pem
   ```

   Add to `/etc/vx-cadno/config.yaml`:

   ```yaml
   crl_chain:
     file: /etc/vx-cadno/upstream-crls.pem
   ```

   If `crl_chain.file` is already set, put the new CRL in that file in place of
   the old root CRL instead. With `crl_chain.urls`, publish it where the root
   certificate's entry fetches it. Then:

   ```bash
   sudo -u puppet vx-cadno import-ca-cert --cert-bundle /etc/vx-cadno/chain.pem --force
   ```

8. Issue a new administrator certificate offline, under the name your
   administrator already has (`openvox-admin` here):

   ```bash
   (
     set -e
     keydir=$(sudo -u puppet mktemp -d)
     trap 'sudo rm -rf "$keydir"' EXIT
     sudo -u puppet vx-cadno generate --certname openvox-admin \
       --ttl 8760h --pp-cli-auth --force \
       --key-out "$keydir/openvox-admin_key.pem" > openvox-admin.crt
     sudo install -m 0600 -o "$(id -u)" -g "$(id -g)" \
       "$keydir/openvox-admin_key.pem" openvox-admin_key.pem
   )
   ```

   A [`serving_cert`](configuration.md#vx-cadnos-own-serving-certificate) is
   re-issued by itself at the next start. A pair you set with `tls_cert` and
   `tls_key` is not: replace it now too, under the name it is for:

   ```bash
   (
     set -e
     keydir=$(sudo -u puppet mktemp -d)
     trap 'sudo rm -rf "$keydir"' EXIT
     sudo -u puppet vx-cadno generate --certname puppet.example.com \
       --dns puppet.example.com --ttl 8760h --force \
       --key-out "$keydir/server_key.pem" > server.crt
     sudo install -m 0600 -o "$(id -u)" -g "$(id -g)" \
       "$keydir/server_key.pem" server_key.pem
   )
   ```

   Install `server.crt` and `server_key.pem` at the paths `tls_cert` and
   `tls_key` name, with the owner and mode the old files had.

   On a `.deb` or `.rpm` install with the shipped `tls_cert` and `tls_key`,
   those two paths are symbolic links to this host's own
   `certs/<certname>.pem` and `private_keys/<certname>.pem`. `readlink
   /etc/puppetlabs/puppet/ssl/certs/vx-cadno-server.pem` prints
   `<certname>.pem`: generate under that name. Write through the links with
   `cp`, which keeps them and the files' owner and mode (`install` and `mv`
   would replace a link with a separate file):

   ```bash
   sudo cp server.crt /etc/puppetlabs/puppet/ssl/certs/vx-cadno-server.pem
   sudo cp server_key.pem /etc/puppetlabs/puppet/ssl/private_keys/vx-cadno-server.pem
   ```

   This also renews the certificate of an agent on this host that uses that
   name, which the old key signed. If that agent's
   `/etc/puppetlabs/puppet/ssl/certs/ca.pem` is a file of its own rather than a
   link into the CA directory, give it `chain.pem` as its contents too.

9. Start vx-cadno. Then, for every other name, revoke and delete the old
   certificate, and have its owner fetch the new CA bundle (`chain.pem`) and
   request a new one:

   ```bash
   vx-cadno-ctl clean --certname agent01.example.com \
     --server-url https://puppet.example.com:8140 --ca-cert chain.pem \
     --client-cert openvox-admin.crt --client-key openvox-admin_key.pem
   ```

#### Revocations in index.txt

`openssl ca -gencrl` lists only what `index.txt` holds. For each serial under
`Revoked Certificates` in the current root CRL, add one line, with tabs between
the fields: `R`, any future date, the revocation date as `YYMMDDHHMMSSZ`
(followed by `,` and the reason, if it has one), the serial, `unknown`, and
`/CN=` with any name:

```text
R	491231235959Z	261228082602Z,keyCompromise	4E241C4971A1865B9AF142EB32890291	unknown	/CN=old CA certificate
```

`openssl crl -text` spells the reasons differently from `index.txt`:

| In the CRL text | In `index.txt` |
| --- | --- |
| Unspecified | `unspecified` |
| Key Compromise | `keyCompromise` |
| CA Compromise | `CACompromise` |
| Affiliation Changed | `affiliationChanged` |
| Superseded | `superseded` |
| Cessation Of Operation | `cessationOfOperation` |
| Certificate Hold | `certificateHold` |

## CA key encryption at rest

By default, the CA private key is stored as unencrypted PEM at `<cadir>/ca_key.pem`.
Enable `--encrypt-ca-key` to encrypt the key at rest using AES-256-GCM with an Argon2id-derived key.

That path is the filesystem backend's. On the other backends the key is a blob
in the store instead, unless `ca_key_file` pins it to a local file. The
encryption below is applied before the key reaches the store, so it protects it
on every backend. Failing that, what protects it at rest is whatever protects
the store itself. For SQLite that is the mode of the database file and its
sidecars; see [storage backends](storage-backends/sql.md#sqlite-backend).

### How it works

- The private key is marshalled to PKCS#8 DER, then encrypted with AES-256-GCM.
- The encryption key is derived from a passphrase using Argon2id (time=3, memory=64 MiB, threads=4).
- The encrypted key is stored as a PEM block with type `ENCRYPTED PRIVATE KEY`.
- On startup, the key is decrypted into memory and used for all signing operations.

### Passphrase resolution order

There are two sources, and you must configure one:

1. **`--ca-key-passphrase-file`** / `ca_key_passphrase_file`: reads the first
   line of the specified file.
2. **`VX_CADNO_KEY_PASSPHRASE`** environment variable: avoids CLI
   `/proc/cmdline` exposure.
   Under the default process split only the signer child receives it; see
   [process isolation](#process-isolation).

With `encrypt_ca_key` set and neither configured, the server **refuses to
start**. It does not generate a passphrase for you, because one it generated
would have to live beside the key it protects. Encryption at rest is protection
against a copied backup, disk image or snapshot. A copy of the cadir would then
carry the ciphertext and the passphrase together.

If the file cannot be read, the error names the setting but not its value. The
passphrase may have been set there by mistake, in place of the file's path, and
errors end up in logs.

A passphrase file readable by every local account makes vx-cadno **refuse to
start** as well, whichever backend you run: it unlocks the encrypted key, so
world access to it is world access to the key. Group access is reported and does
not stop vx-cadno. `insecure_allow_world_readable_keys` downgrades the
world-access refusal to a loud warning. It does not cover a missing passphrase
source, which is a configuration that cannot proceed. The permission check and
its remedy are described in full under
[the filesystem backend](storage-backends.md#filesystem-backend-default).

Encryption at rest defends copies of the stored key, such as a backup, a
snapshot or a restored tarball. It does not defend the key from the service
user, which has to be able to decrypt it to sign. A passphrase vx-cadno can read
unattended is a passphrase an attacker who is already that user can read.

### Example usage

```bash
# Bootstrap with encryption. A passphrase source is required: this refuses.
vx-cadno --cadir /srv/vx-cadno --encrypt-ca-key

# Bootstrap with an explicit passphrase file. It is created with no access for
# anyone but its owner before anything is written to it, and the passphrase is
# read from the terminal so that it stays out of the shell's history. The
# server reads the file as its own user, so create it as that user, or give it
# to that user afterwards:
(umask 077 && IFS= read -rsp 'CA key passphrase: ' p && echo &&
  printf '%s\n' "$p" > /etc/vx-cadno/key-passphrase)
vx-cadno --cadir /srv/vx-cadno --encrypt-ca-key \
  --ca-key-passphrase-file /etc/vx-cadno/key-passphrase

# Or via environment variable:
export VX_CADNO_KEY_PASSPHRASE="my-secret-passphrase"
vx-cadno --cadir /srv/vx-cadno --encrypt-ca-key

# vx-cadno-ctl setup also supports encryption, and needs a source just the
# same. It reads VX_CADNO_KEY_PASSPHRASE from the environment, so the line
# above would carry it; named here instead, because a command copied out of a
# block should not depend on what came before it:
vx-cadno-ctl setup --cadir /srv/vx-cadno --encrypt-ca-key \
  --ca-key-passphrase-file /etc/vx-cadno/key-passphrase
```

### Encrypting a key that already exists

A CA key stored unencrypted works without changes. The vx-cadno server's
`--encrypt-ca-key` (`encrypt_ca_key`) affects new CA bootstraps only: it does
not re-encrypt a key that already exists. The offline `vx-cadno-ctl` commands
below can. If vx-cadno starts with `encrypt_ca_key` set and the stored key is
plaintext, it logs a warning saying so, once per start, from the process that
loads the key. A key held by OpenBao Transit is not in the store, so it never
triggers one.

To encrypt an existing key where it is, re-import the CA certificate and key
with `vx-cadno-ctl import --encrypt-ca-key`. `import` addresses a local
directory, so this is the route on the `filesystem` backend. It writes the
cadir's own key file (`ca_key.pem`) and does not read the server's
configuration. Where `ca_key_file` keeps the key somewhere else, `import` does
not reach the key the server reads.

**`import --encrypt-ca-key` encrypts only the CA key.** A stored [root
key](#while-the-root-key-is-stored) stays as it is, so a plaintext one is still
in plaintext afterwards. Take it offline with
[`vx-cadno export-root-key`](operator-cli.md#export-root-key-taking-the-root-key-offline),
or use `vx-cadno-ctl migrate` (below), which encrypts both keys.

1. Stop vx-cadno.
2. Copy the plaintext key somewhere offline. The conversion cannot be undone
   with vx-cadno's own tools, because no command writes an encrypted key back in
   plaintext. Going back to a plaintext key, or moving the key into OpenBao
   Transit (option 2 below), therefore needs that copy. So does going back to
   OpenVox Server on a cadir it shares with vx-cadno: OpenVox Server cannot sign
   with the encrypted key (see [sharing the cadir with OpenVox
   Server](storage-backends.md#sharing-the-cadir-with-openvox-server)).
3. Re-import, as the user the server runs as (`puppet` under the shipped unit),
   so the key it writes stays readable by the server; see [running
   `vx-cadno-ctl` as the service
   user](storage-backends.md#running-vx-cadno-ctl-as-the-service-user). The
   passphrase file has to be readable by that user too.

   ```bash
   sudo -u puppet vx-cadno-ctl import --cadir /srv/vx-cadno \
     --cert-bundle /srv/vx-cadno/ca_crt.pem \
     --private-key /srv/vx-cadno/ca_key.pem \
     --encrypt-ca-key --ca-key-passphrase-file /etc/vx-cadno/key-passphrase
   ```

   The key is written through the same encoder a bootstrap uses, so the result
   cannot be told apart from a key created encrypted. No `--crl-chain` is
   needed: the stored CRL is left as it is.

   If `ca_key.pem` is a symbolic link, `import` replaces the link with a regular
   file holding the encrypted key. The file the link pointed to is not touched
   and still holds the key in plaintext, so remove it yourself.
4. Set `encrypt_ca_key` and the same passphrase source on the server.
5. Start vx-cadno.
6. Keep the plaintext copy until vx-cadno has started on the encrypted key with
   its passphrase, then destroy it, or keep it as carefully as any other copy of
   the key.

Once the key is encrypted, `import` keeps it so. It accepts the encrypted key as
`--private-key`, decrypting it with the passphrase to check it against the
certificate, and writes it back encrypted. It refuses to replace it with a
plaintext key unless given one of two flags. `--encrypt-ca-key` encrypts that
key too. `--allow-plaintext-ca-key` is how to go back to a plaintext key on
purpose.

Only vx-cadno's own encrypted form is accepted as `--private-key`, the one a
bootstrap or `import --encrypt-ca-key` writes. A key encrypted by OpenSSL also
has an `ENCRYPTED PRIVATE KEY` header but a different format, and is refused:
decrypt it first (`openssl pkey -in key.enc.pem -out key.pem`) and import the
plaintext key with `--encrypt-ca-key`.

On any backend, `vx-cadno-ctl migrate` encrypts the key, and a stored root key
with it, on its way into a new store. The same works between two stores of the
same backend kind. A CA key in a database can therefore be encrypted by
migrating it into a fresh database and pointing vx-cadno at that.

1. Stop vx-cadno on both ends; see [migrating between
   backends](storage-backends/migrating.md#migrating-between-backends). On a backend with
   distributed locking nothing detects a running server.
2. Set `encrypt_ca_key` and `ca_key_passphrase_file` in `--dest-config`.
3. Run `vx-cadno-ctl migrate` with `--source-config` and `--dest-config`. The
   copy is written encrypted under the destination's passphrase.
4. Point the server at the destination and start it.
5. Remove the CA key, and the root key if one is stored, from the source, or
   remove the whole source store. `migrate` copies and never deletes, so the
   source store still holds each key as it was, in plaintext if it was
   plaintext. To find them on each backend, see [removing an orphaned CA
   key](storage-backends/ca-files.md#removing-an-orphaned-ca-key).

How `migrate` treats the key, and a stored root key in the same way:

- It keeps an encrypted key encrypted whatever the destination sets. It decrypts
  it with the source's passphrase (`ca_key_passphrase_file` in
  `--source-config`) and encrypts it again under the destination's. This is also
  the way to change the passphrase.
- It refuses, before writing anything, when either end has no passphrase it
  needs.
- Both ends fall back to `VX_CADNO_KEY_PASSPHRASE` when their file names none,
  so with only the variable set they share one passphrase.
- It reads `encrypt_ca_key` and `ca_key_passphrase_file` from the files
  themselves, not from the `VX_CADNO_ENCRYPT_CA_KEY` or
  `VX_CADNO_KEY_PASSPHRASE_FILE` variables, which could not tell the two ends
  apart.
- It honours `ca_key_file` at both ends. It is therefore also the route for a
  `filesystem` store whose CA key `ca_key_file` keeps outside the cadir, where
  `import` does not reach.

The other options are:

1. Keep the plaintext key and unset `encrypt_ca_key`. That stops the warning
   and changes nothing else.
2. Move the key into OpenBao Transit:

   - Import it there (BYOK; see [provisioning the Transit
     key](openbao-transit.md#provisioning-the-transit-key)) and set
     `ca_key_provider: openbao`. The CA certificate and every
     certificate signed by it are kept: vx-cadno checks at startup that the
     Transit key matches the CA certificate.
   - Then delete the plaintext key from the store. The server no longer reads
     it, so nothing warns about it either.
     To find it on each backend, see [removing an orphaned CA
     key](storage-backends/ca-files.md#removing-an-orphaned-ca-key). Here, unlike
     there, removing it does not retire the CA, because Transit holds the same key.
3. Bootstrap a new CA with the setting on. Its key is created encrypted, but
   every certificate the old CA signed has to be reissued.

None of the routes in this section, encrypting the key included, reaches copies
already taken. A backup, snapshot or replica made while the key was plaintext
still holds a usable CA key. Nor does deleting the key reach the store's own
history on every backend. On the filesystem, `import` replaces `ca_key.pem` by
renaming a new file over it. The plaintext file's blocks therefore stay on the
device until they are reused, and longer on a copy-on-write filesystem. etcd
keeps earlier revisions until it is compacted, and a Redis append-only file
keeps the write until it is rewritten. A database can keep a deleted row's bytes
in its log and free pages until they are reused.

Loading handles both encrypted and unencrypted PEM files, deciding from the PEM
itself rather than from the setting. An encrypted key therefore needs its
passphrase whether or not `encrypt_ca_key` is still set, and the server says so
by name if it cannot find one. If the stored key was encrypted by another tool,
no passphrase setting helps, and vx-cadno refuses to start: see the next section.

#### A stored CA key that another tool encrypted

vx-cadno cannot open a CA key that OpenSSL, for example, encrypted. Decrypt it and
store it again. Stop every vx-cadno process and [make a
backup](backup-and-restore.md#making-a-backup) first, the key included, and keep it
until vx-cadno has started.

**If the key is a file**, which is `ca_key.pem` in the cadir or the file that
`ca_key_file` names, replace that file. It must belong to the user vx-cadno runs
as, at mode 0600, which these commands give it on a package install:

```bash
KEY=/path/to/ca_key.pem
sudo -u puppet bash -c 'umask 077
  openssl pkey -in "$1" -out "$1.new" && mv -f "$1.new" "$1"' bash "$KEY"
```

`openssl` asks for the key's passphrase. If the directory is a read-only mount, such
as a Kubernetes Secret, replace the key at its source instead. The key is now in
plaintext, and `encrypt_ca_key` does not change that. To encrypt it in vx-cadno's own
form, follow the steps above.

**If the key is in a database, etcd or Redis**, `import` does not reach it, and
`migrate` refuses it as vx-cadno does. Copy the store out with the decrypted key in
place of the stored one, then copy it back. In the copy of the configuration that
`migrate` reads from, `ca_key_file` is what puts the decrypted key in place. Run
these steps in one shell, as the user vx-cadno runs as (`sudo -u puppet bash` on a
package install).

**`$WORK` holds the CA key in plaintext from step 1 until you remove it in step 3.**
Do not leave it behind, but do not remove it before step 2 has succeeded either: it
is what repairs the store if step 2 fails.

**1. Copy the store out, with the decrypted key.** Set `KEY` to the encrypted key:

```bash
KEY=/path/to/ca_key.enc.pem
CONFIG=/etc/vx-cadno/config.yaml
umask 077
WORK=$(mktemp -d -p /dev/shm)      # in memory, as it holds the key in plaintext
mkdir "$WORK/key" "$WORK/store"
{ cat "$CONFIG"; printf '\nca_key_file: %s\n' "$WORK/key/ca_key.pem"; } > "$WORK/source.yaml"
printf 'storage_backend: filesystem\ncadir: %s\n' "$WORK/store" > "$WORK/store.yaml"

openssl pkey -in "$KEY" -out "$WORK/key/ca_key.pem" &&
  vx-cadno-ctl migrate --source-config "$WORK/source.yaml" --dest-config "$WORK/store.yaml"
```

If this fails, the store has not been changed. Do step 3, then start again. Go on only
once it prints `Migration complete`.

**2. Copy it back.**

```bash
vx-cadno-ctl migrate --source-config "$WORK/store.yaml" --dest-config "$CONFIG" --force
```

**If this fails, the store may be half-written.** Fix the cause and run this command
again, and only this one: step 1 can refuse a half-written store, because its
inventory no longer matches its integrity value. Do not start vx-cadno until this
command has printed `Migration complete`.

It encrypts the key if the configuration sets `encrypt_ca_key`. Otherwise the key is
in plaintext in the store. A stored root key stays as it is. With `ca_cert_file` set,
it also rewrites that file, so the file must be writable.

**3. Once step 2 has succeeded, remove the plaintext copy.**

```bash
rm -rf "$WORK"
```

If the store holds your only copy of the encrypted key, read it out first, in a shell
with `umask 077`. The names are those in [where the keys
live](storage-backends/ca-files.md#removing-an-orphaned-ca-key). In an SQL database
the PEM is the `data` column of that row, for example on SQLite:

```bash
sqlite3 /path/to/ca.db "SELECT data FROM puppet_ca_blobs WHERE blob_key = 'ca_key'" > ca_key.enc.pem
```

In etcd and Redis, eight bytes come before the PEM, which `tail` removes:

```bash
etcdctl get --print-value-only <prefix>/ca/key | tail -c +9 > ca_key.enc.pem
redis-cli --raw GET <prefix>:ca:key | tail -c +9 > ca_key.enc.pem
```

### Security considerations

Encrypting the CA key at rest protects against **offline exfiltration**. If an attacker
obtains the key file from a backup, disk image, or volume snapshot, the key is unusable
without the passphrase. It does **not** protect against a live host compromise where the
attacker can read the passphrase source or dump the process memory.

For stronger protection, either delegate key custody to OpenBao entirely (available
today; see [OpenBao Transit-engine key custody](#openbao-transit-engine-key-custody)
below) or consider a hardware security module (HSM) via PKCS#11 (planned; see
[Planned: PKCS#11 / HSM support](#planned-pkcs11--hsm-support) below).

## OpenBao Transit-engine key custody

`--ca-key-provider openbao` delegates the CA private key entirely to an
[OpenBao](https://openbao.org/) Transit secrets engine key: the key never exists
inside any `vx-cadno` process at all, on disk or in memory. Only a digest
crosses the wire to be signed.

This works identically whether `vx-cadno` runs as a plain systemd service
(AppRole or a static token file) or as a Kubernetes pod authenticating via its
own ServiceAccount (Kubernetes auth). No Vault or OpenBao Agent sidecar is
required. `vx-cadno` maintains its own OpenBao token lifecycle, proactively
renewing it and re-authenticating from source credentials whenever renewal
fails.

Every existing storage backend keeps working unmodified in this mode. OpenBao
only ever supplants key custody, never CSR/certificate/CRL/inventory storage.
See [OpenBao Transit-engine CA key](openbao-transit.md) for full configuration
reference and setup instructions.

Whatever holds the key, the CA certificate can be an intermediate under an
external root rather than its own root. `vx-cadno csr` emits a signing request
bound to the key the configured provider holds, and `vx-cadno import-ca-cert`
installs the chain the parent signs. No key material is passed on the command
line at any point, so the same procedure works for a Transit key that never
leaves the vault. See [offline subcommands on the server
binary](operator-cli.md#offline-subcommands-on-the-server-binary).

This integration is built and tested against OpenBao specifically, against current
OpenBao releases. HashiCorp Vault is not part of the test matrix, so it is unverified;
see [Vault compatibility](openbao-transit.md#vault-compatibility).

## Planned: PKCS#11 / HSM support

A future enhancement will add PKCS#11 support so the CA private key can be held in a
hardware security module (HSM), TPM, or software token (e.g. SoftHSM2). The key would
never leave the token; only signing operations would be delegated via the PKCS#11 API.
It would slot in as a third `--ca-key-provider` value, alongside `file` (default) and
`openbao`.

PKCS#11 is not available: there is no `--ca-key-provider pkcs11` value today
([planned design](development/design-notes.md#planned-pkcs11-design)).

Contributions welcome.

## Monitoring destructive operations

vx-cadno counts the nodes revoked and cleaned through the API in
[`vx_cadno_destructive_operations_total{operation}`](metrics.md#revocation-and-cleaning),
and the shipped mixin's `VxCadnoDestructiveOperationsHigh` warns when more than
25 nodes have a certificate revoked across the replicas of one vx-cadno
deployment in five minutes. A clean counts when it revokes the certificate. That
is the signal to alert on.

To say *who*, vx-cadno also tracks the rate per authenticated client. When a
single client revokes the certificates of **more than 5 nodes in a minute**
through one replica, it logs a warning naming it:

```text
level=WARN msg="High rate of destructive operations detected" role=frontend client.cn=admin.example.com client.domain="this CA" operation=revoke
```

It counts nodes as the metric's `revoke` does, so one bulk clean (`PUT /clean`)
that revokes six nodes logs it, once.

Below that, a request to revoke or clean that revokes at least one
certificate still writes a [`certificate.revoked` audit
event](configuration.md#audit-events) when it finishes, naming the client, its address, what it
asked for and how many certificates it revoked. Search for it by `event`. What
the client asked for is in `request`, which is `clean` for a clean that revoked, where the
metric and the warning above say `operation=revoke`. A renewal that revokes the
certificate it replaces writes none. Nor does a request cut off before it
finished, or one whose CRL write took effect but was reported as failed:
[revocations without an audit
event](configuration.md#revocations-without-an-audit-event) says what to search
for instead.

The count restarts a minute after a client's first revocation, so a burst that
spans a restart can pass 5 without a warning. A missing warning does not prove
that no client was that busy.

A client is identified by its common name *and* the trust domain that vouched for
it. With [`client_ca`](configuration.md#trusting-client-certificates-from-another-ca)
configured, an `ops-admin` issued by a partner CA is therefore counted separately
from an `ops-admin` the CA certificate signed: they are different principals, so neither
can spend the other's allowance or raise an alert against it.

Every log line in the API that names a client does it the same way, as a
`client` group rendering as the two fields shown above, `client.cn` and
`client.domain` (`client` is an object under the JSON handler). Key a SIEM rule,
log-based alert or Loki selector on both fields, not on `client.cn` alone. A
common name is not an identity once more than one issuer is trusted: two CAs may
each have an `ops-admin`, and a record naming only the name cannot say which of
them acted.

> **`client.domain` takes one of three shapes.** `this CA` for a certificate
> signed by the CA certificate; `client_ca "<name>"` (quoted) for one attributed
> to a configured entry; and **`unattributed`** where the authorisation
> middleware attributed nothing, so nothing vouched for the name. That is normal
> on a deployment with no mTLS configured, and in records for public endpoints,
> which need no client certificate. With mTLS configured, it also appears on the
> `Auth: client cert verification failed` warning, where the request is
> rejected; that one is worth looking at.

This is a detective control, not a preventive one. It does not block the operation, but alerts
operators to potentially anomalous administrative activity. Operators should:

- Forward `vx-cadno` logs to a centralized log aggregator (e.g. Loki,
  Elasticsearch, Splunk)
- Alert on `vx_cadno_destructive_operations_total`, as the shipped mixin's
  `VxCadnoDestructiveOperationsHigh` does, and use the warnings above to find
  the client. Match `operation="revoke"` in a rule of your own, since a clean
  that revokes a certificate also counts one `clean`. The alert's default, more
  than 25 nodes across the replicas of one vx-cadno deployment in five minutes,
  matches the warning's rate on average but not a short burst. One client
  revoking up to 25 nodes within a minute and stopping stays under it, where the
  warning fires at the sixth node that client revokes through one replica. Lower
  `destructiveOpsThreshold` or shorten `destructiveOpsWindow` in the mixin's
  `_config` if a burst that size matters to you
- Alert on the [audit record](configuration.md#audit-events)
  `event=certificate.auth_grant_issued`. It is written by
  `vx-cadno generate --pp-cli-auth` (see
  [operator-cli.md](operator-cli.md#administrator-credentials)) and marks the
  minting of an administrator credential. It is the only log of the grant, since
  the inventory line keeps the Puppet-compatible format and says nothing about
  it. A renewal that carries a grant forward writes it too. It is the counterpart
  to the alert above: this one fires when the privilege is handed out, that one
  when it is used destructively
- Alert on the audit record `event=signer.request_refused`, which only the
  signer process writes. The frontend only ever asks for the signatures
  vx-cadno makes, so a refusal means the frontend is broken or has been
  compromised; see [Process isolation](#process-isolation). The one other cause
  is a refused root CRL re-issue from a signer started before the current
  certificate bundle was installed, which a restart ends. Neither this event
  nor `certificate.auth_grant_issued` has a metric: the offline `generate` has no
  `/metrics`, and the frontend is the party a refusal is about
- Investigate any alerts promptly. A burst of revocations may indicate a
  compromised admin certificate, an operational error or a routine clean-up of
  old nodes
- Consider whether the allow list that granted the client should be tightened if
  unexpected clients appear in these warnings. Read `client.domain` first,
  because it names which list. Tightening the wrong one changes nothing and
  leaves the grant in place.
  - `this CA` means [`--puppet-server` or
    `--puppet-server-file`](configuration.md#flags), or the `pp_cli_auth`
    extension on the certificate, which is honoured unless
    [`--no-pp-cli-auth`](configuration.md#flags) is set.
  - `client_ca "<name>"` means that entry's own `admin_cns`, or its
    `allow_pp_cli_auth` if the certificate carries the extension.

The threshold (more than 5 nodes a minute) is a sensible default for environments
where bulk revocation is uncommon. Future versions may make this configurable.

## Inventory integrity, and the key that protects it

The certificate inventory has its own integrity control, keyed by `hmac_key`. It
is an HMAC-SHA256 over the inventory, or a hash chain on backends that store it
as rows. It is documented, with its threat model, in
[inventory-store.md](development/inventory-store/integrity.md#inventory-integrity-threat-model-and-rationale).

It is a key-custody question as much as an integrity one, and the custody choice
is the opposite of the one this page makes for the CA private key. `hmac_key`
lives in the same storage backend as the inventory it protects, behind the same
permissions. An attacker who can write the inventory can usually also read the
key and recompute a valid MAC. The control is therefore aimed at accidental
corruption and at tampering that cannot reach the key, not at an adversary with
write access to the store. Unlike the CA private key, there is no option to move
`hmac_key` outside that boundary.

Whether that should change is an open question, and moving the key would close
only part of the gap: the cheaper bypass needs no key at all. The trade-offs are
set out in the threat model linked above.
