# Backing up and restoring

For operators who need to be able to get vx-cadno back after losing a disk, a
database or a host. Back to the [README](../README.md).

Three rules matter more than the rest of this page:

- **A backup holds the CA key.** Anyone who can read it can issue a certificate
  for any node. See [protecting a backup](#protecting-a-backup).
- **Never start vx-cadno on an empty store.** It takes the store for a new
  installation and creates a new CA certificate and key, which no agent trusts.
  It logs `CA certificate and key bootstrapped`, and no error. Stop vx-cadno, and
  keep it stopped, until the restore is finished.
- **A restored store has forgotten every revocation made since the backup.** Those
  certificates are accepted again. The remedy is a recent copy of the CRL, which
  is public and small, so [copy it often](#copy-the-crl-often).

The commands use the paths and the `puppet` user of the
[packages](systemd.md#installing-from-a-package). Change them if yours differ.
On EL, `etc/default/vx-cadno` is `etc/sysconfig/vx-cadno`.

On Kubernetes, or in a container, the same things need a backup: the volume that
holds the `cadir`, the Secrets that hold keys, certificates and passwords, and the
configuration. The database commands apply there too. This page has no commands for
the rest.

## What to back up

You need the store **and** the files outside it. On every backend except
`filesystem`, a dump of the database alone is not enough.

| What | Where it is |
| --- | --- |
| The store: the CA certificate and key, the CRL, the inventory and its integrity key, signed certificates, pending requests | `filesystem`: the `cadir`. `sqlite`: the database file. Otherwise: the database, etcd or Redis |
| Private keys that vx-cadno generated, its own serving key often among them | `<cadir>/private/`, on every backend |
| The CA certificate and key, if you set `ca_cert_file` or `ca_key_file` | The paths you set. They are then [not in the store](storage-backends/ca-files.md) |
| The CA key, with `ca_key_provider: openbao` | [OpenBao](#when-the-ca-key-is-in-openbao). It is in no backup you make here |
| The passphrase, with `encrypt_ca_key` | `ca_key_passphrase_file`, or wherever `VX_CADNO_KEY_PASSPHRASE` comes from. Keep it apart from the rest |
| The serving certificate and key | `tls_cert` and `tls_key`, or the files or Secret that `serving_cert` names |
| The configuration | `/etc/vx-cadno/`, `/etc/default/vx-cadno`, any drop-ins in `/etc/systemd/system/vx-cadno.service.d/` |
| Every other file the configuration names | For example `sql_dsn_file`, database and OpenBao credentials, an autosign list or script, `client_ca` files, `crl_chain.file`, and the stores of `managed_certs` |

An encrypted CA key is useless without its passphrase, and there is no way
to recover one from the other.

## Protecting a backup

- Keep it readable by root alone, and encrypt it before it leaves the host.
- Keep it out of any general backup that other people can read.
- With [`encrypt_ca_key`](ca-key-security.md), store the passphrase somewhere else.
  The archive below picks up everything under `/etc/vx-cadno`, so exclude the
  passphrase file, by the name yours has. If `VX_CADNO_KEY_PASSPHRASE` is set in
  `/etc/default/vx-cadno` or in a systemd drop-in, leave that file out too.
- A database dump carries the CA key over the network. Use the TLS options shown
  below. Without them, `pg_dump` and `mysqldump` do not check which server they have
  reached, and `redis-cli` does not encrypt.
- Delete old backups. They hold the same CA key as the newest one.
- If a backup may have been read by someone else, treat the CA key as stolen.

Encryption protects only the CA key. The other private keys in the backup, and
any database password in the configuration, are readable.

## Does vx-cadno have to stop?

| Backend | While vx-cadno runs? | Otherwise |
| --- | --- | --- |
| `filesystem` | **No, stop it** | A copy can catch the inventory and its integrity value out of step. vx-cadno then refuses to start on that copy. In a test under constant signing, 2 copies in 25 were unusable |
| `sqlite` | Yes, with `sqlite3 .backup` | **Do not copy the `.db` file by itself.** The latest changes are in the `-wal` file beside it, and the copy lacks them without an error |
| `postgres`, `mysql` | Yes, with one consistent dump | |
| `etcd` | Yes, with a snapshot | |
| `redis`, `valkey` | Yes, with an RDB file | |
| Any except `filesystem`, [as a directory](#any-backend-as-a-directory) | **No, stop every replica** | The copy can catch a change half made. Only on `sqlite` does `migrate` refuse to run beside vx-cadno |

Agents go on working with the certificates they have while vx-cadno is stopped.
They cannot get a new certificate, renew one or refresh the CRL.

## Making a backup

### The files

Do this on every backend. On `filesystem` it is the whole backup, so stop
vx-cadno first and start it again afterwards. On any other backend, leave it
running.

```bash
sudo systemctl stop vx-cadno     # filesystem only
```

```bash
sudo sh -c '
  umask 077
  mkdir -p /var/backups/vx-cadno
  tar -C / -czf "/var/backups/vx-cadno/files-$(date +%Y%m%d-%H%M%S).tar.gz" \
    --exclude="ca.db*" \
    --exclude="etc/vx-cadno/key-passphrase" \
    etc/vx-cadno etc/default/vx-cadno etc/puppetlabs/puppet/ssl \
    "$(readlink -f /etc/puppetlabs/puppet/ssl/ca | cut -c2-)"
'
```

```bash
sudo systemctl start vx-cadno    # filesystem only
```

- The last line of the `tar` command is there because `ssl/ca` is a symbolic link
  on a host that has run OpenVox Server. `tar` stores the link and not what it
  points to.
- Add every other file your configuration names, without its leading `/`.
- If you have systemd drop-ins, add `etc/systemd/system/vx-cadno.service.d` as well.
- The first `--exclude` leaves out a live SQLite database, which is copied below.

Check that the CA key is in it. On `filesystem`, this must print `ca_key.pem`,
`.inventory.hmac`, `.inventory_hmac_key` and `inventory.txt`. With `ca_key_file`,
look for that file instead of `ca_key.pem`:

```bash
sudo sh -c 'tar -tzf "$(ls -t /var/backups/vx-cadno/files-*.tar.gz | head -n 1)"' | grep -E 'key|inventory'
```

### SQLite

```bash
sudo sh -c '
  umask 077
  sqlite3 /etc/puppetlabs/puppet/ssl/ca/ca.db ".backup /var/backups/vx-cadno/ca.db"
'
sudo sqlite3 /var/backups/vx-cadno/ca.db "PRAGMA integrity_check"
```

The second command must print `ok`.

### PostgreSQL

Put the password in `~/.pgpass` with mode `0600`, not in the command. Use a
`pg_dump` at least as new as the PostgreSQL server.

```bash
umask 077
pg_dump --format=custom --file=vx-cadno.dump \
  "host=db.example.com user=puppetca dbname=puppetca sslmode=verify-full sslrootcert=/etc/vx-cadno/pg-ca.pem"
```

### MySQL and MariaDB

Put the account and password in an option file with mode `0600`:

```ini
# backup.cnf
[client]
host=db.example.com
user=backup
password=...
ssl-mode=VERIFY_IDENTITY
ssl-ca=/etc/vx-cadno/mysql-ca.pem
```

```bash
umask 077
mysqldump --defaults-extra-file=backup.cnf --single-transaction \
  --set-gtid-purged=OFF --no-tablespaces --hex-blob \
  --result-file=vx-cadno.sql puppetca
```

On MySQL, use an administrator's account. vx-cadno's own account does not have the
rights for a complete dump, and `mysqldump` can print an error and still exit 0,
so read what it prints. On MariaDB, vx-cadno's own account is enough. The command
there is `mariadb-dump`, without `--set-gtid-purged`, and the option file has
`ssl-verify-server-cert` in place of the `ssl-mode` line.

### etcd

With authentication on, this needs etcd's `root` user. Set `ETCDCTL_USER` and
`ETCDCTL_PASSWORD` in the environment.

```bash
umask 077
etcdctl --endpoints https://etcd.example.com:2379 --cacert /etc/vx-cadno/etcd-ca.pem \
  snapshot save vx-cadno-etcd.db
```

The snapshot covers the whole cluster, and so does restoring it: every other
application in that etcd goes back to the same moment. If you share the cluster,
make [a directory copy](#any-backend-as-a-directory) instead.

### Redis and Valkey

Set `REDISCLI_AUTH` in the environment for the password.

```bash
umask 077
redis-cli -h redis.example.com --tls --cacert /etc/vx-cadno/redis-ca.pem \
  --rdb vx-cadno.rdb
```

This too covers everything on that Redis server.

### Any backend, as a directory

`vx-cadno-ctl migrate` can copy the store out of any other backend into a plain
directory, and back again. It needs no database tools, and it touches only
vx-cadno's data. **Stop every replica first.**

Describe the copy in a file that `puppet` can read:

```yaml
# /etc/vx-cadno/backup.yaml
storage_backend: filesystem
cadir: /var/backups/vx-cadno-store
```

```bash
sudo install -d -o puppet -g puppet -m 0700 /var/backups/vx-cadno-store
sudo -u puppet vx-cadno-ctl migrate \
  --source-config /etc/vx-cadno/config.yaml --dest-config /etc/vx-cadno/backup.yaml
```

Use a new, empty directory every time. `migrate` never deletes, so an old copy
would be mixed into the new one. With `encrypt_ca_key`, set `encrypt_ca_key` and
`ca_key_passphrase_file` in `backup.yaml` too, or
[the copy cannot be made](storage-backends/migrating.md). It leaves out
`<cadir>/private/*_key.pem`, which the files archive has.

### Copy the CRL often

The newest CRL is what [saves your revocations](#4-put-the-newest-crl-in-place)
after a restore. It is not secret, so copy it to another host as often as you
like, hourly for example, and keep it when the backups are rotated:

```bash
curl -fsS --cacert /etc/puppetlabs/puppet/ssl/certs/ca.pem \
  -o ca_crl.pem https://ca.example.com:8141/puppet-ca/v1/certificate_revocation_list/ca
```

A [file export](file-export.md) or [Kubernetes export](kubernetes-export.md) keeps
such a copy too, but **starting vx-cadno on a restored store overwrites it with the
older CRL**. Copy it somewhere else before you start.

## Restoring

### 1. Stop vx-cadno everywhere

Do this on **every** host that uses the store. `mask` also prevents a Puppet run, a
package upgrade or a reboot from starting it:

```bash
sudo systemctl mask --now vx-cadno
```

On Kubernetes, scale the Deployment to zero, and make sure that nothing scales it
back up.

A replica that you leave running keeps the CRL it has in memory while that is
numbered higher than the restored one. In a test, such a replica went on accepting a
certificate that had been revoked after the restore. Only a restart cured it.

**On a replacement host**, mask it *before* you install the package:

```bash
sudo systemctl mask vx-cadno
```

On Debian and Ubuntu the package otherwise starts vx-cadno, which creates a new CA
certificate and key. Use the same host name as before, or the serving certificate
will not match. On any backend except `filesystem`, also
[turn off first-boot provisioning](systemd.md#configuring-another-backend) once the
package is installed, or vx-cadno will not start:

```bash
sudo systemctl disable vx-cadno-first-boot
```

### 2. Save what is left

- Move the damaged store aside; do not delete it.
- Find the newest CRL now. Look in this order: the old store's `ca_crl.pem`, your
  [regular copy](#copy-the-crl-often), an export, and `/etc/puppetlabs/puppet/ssl/crl.pem`
  on any agent. An agent refreshes its copy about once a day.

### 3. Restore the files and the store

**The files**, on every backend. On `filesystem` that restores the store too. Move the
old CA directory out of the way first, so that nothing in it is mixed with the
backup:

```bash
CADIR=$(sudo readlink -f /etc/puppetlabs/puppet/ssl/ca)
sudo mv "$CADIR" "$CADIR.lost"       # not on a new host
sudo tar -C / -xpzf files-20261226-190554.tar.gz
sudo systemctl daemon-reload         # for any systemd drop-ins
```

Run `tar` as root, so that it restores owners and modes. If you keep a passphrase or
other files apart, put those back too.

**SQLite.** Remove the old `-wal` and `-shm` files first. SQLite would apply an old
`-wal` file to the restored database, which corrupts it:

```bash
DB=/etc/puppetlabs/puppet/ssl/ca/ca.db
sudo rm -f "$DB-wal" "$DB-shm"
sudo install -o puppet -g puppet -m 0600 /var/backups/vx-cadno/ca.db "$DB"
```

**PostgreSQL.** Restore into an empty database that belongs to vx-cadno's role. Run
the first two commands as a database administrator. **`dropdb` deletes what is left
of the old database**, so dump that first if you can. If it reports that the database
`is being accessed by other users`, a replica may still be running:

```bash
dropdb puppetca
createdb --owner=puppetca puppetca
pg_restore --exit-on-error --single-transaction --no-owner \
  --dbname="host=db.example.com user=puppetca dbname=puppetca sslmode=verify-full sslrootcert=/etc/vx-cadno/pg-ca.pem" \
  vx-cadno.dump
```

**MySQL and MariaDB.** As an administrator, drop and create the database, with the
same warning. Then load the dump. `admin.cnf` is like `backup.cnf` above. On MariaDB
the client is `mariadb`:

```bash
mysql --defaults-extra-file=admin.cnf -e 'drop database puppetca; create database puppetca'
mysql --defaults-extra-file=admin.cnf puppetca < vx-cadno.sql
```

**etcd.** Follow etcd's own instructions for restoring a cluster from a snapshot.
Every member is restored from the same file into a new data directory. For a
cluster of one:

```bash
etcdutl snapshot restore vx-cadno-etcd.db --data-dir /var/lib/etcd-restored \
  --name n1 --initial-cluster n1=http://etcd.example.com:2380 \
  --initial-advertise-peer-urls http://etcd.example.com:2380
```

Then start etcd with that `--data-dir`. The snapshot also restores etcd's users and
passwords.

**Redis and Valkey.** These steps are for a single server. **A server with
`appendonly yes` ignores a restored `dump.rdb`** and starts empty, so the order
matters:

1. Stop Redis. Move `dump.rdb` and `appendonlydir` out of its data directory.
2. Copy the backup there as `dump.rdb`, owned by the user Redis runs as.
3. Start Redis with `appendonly no`. `redis-cli dbsize` must not print 0.
4. If you use `appendonly yes`, turn it on while Redis is running, and wait until
   `aof_rewrite_in_progress` is 0. Then put it back in the configuration file:

   ```bash
   redis-cli config set appendonly yes
   redis-cli info persistence | grep aof_rewrite_in_progress
   ```

**A directory copy.** The destination must be empty: a new database, or the etcd or
Redis prefix with nothing under it. Put the newest CRL into the copy first: do the
`filesystem` part of [step 4](#4-put-the-newest-crl-in-place) with `CADIR` set to the
copy, and make its two checks. An older CRL there would undo revocations without an
error. Then run this, and skip the rest of step 4:

```bash
sudo -u puppet vx-cadno-ctl migrate \
  --source-config /etc/vx-cadno/backup.yaml --dest-config /etc/vx-cadno/config.yaml
```

### 4. Put the newest CRL in place

This is what keeps a revoked certificate revoked. Do it **before** vx-cadno starts.
Once it runs, it publishes the older list, and agents that have the newer one
replace it when vx-cadno next signs a CRL.

On `filesystem`, check that the CA certificate signed your copy, and that its number
is higher than the restored one's:

```bash
CADIR=/etc/puppetlabs/puppet/ssl/ca
sudo openssl crl -in /root/newest-crl.pem -CAfile "$CADIR/ca_crt.pem" -noout -crlnumber -lastupdate
sudo openssl crl -in "$CADIR/ca_crl.pem" -noout -crlnumber
```

The first command must print `verify OK`. Then install it:

```bash
sudo install -o puppet -g puppet -m 0644 /root/newest-crl.pem "$CADIR/ca_crl.pem"
```

On any other backend, the CRL is in the store. Take the store out to an empty
directory, change the CRL there and put it back. `scratch.yaml` is like
[`backup.yaml`](#any-backend-as-a-directory), with `$SCRATCH` as its `cadir`:

```bash
SCRATCH=$(sudo -u puppet mktemp -d)   # write this path into scratch.yaml
sudo -u puppet vx-cadno-ctl migrate \
  --source-config /etc/vx-cadno/config.yaml --dest-config /etc/vx-cadno/scratch.yaml
sudo openssl crl -in /root/newest-crl.pem -CAfile "$SCRATCH/ca_crt.pem" -noout -crlnumber
sudo openssl crl -in "$SCRATCH/ca_crl.pem" -noout -crlnumber
sudo install -o puppet -g puppet -m 0644 /root/newest-crl.pem "$SCRATCH/ca_crl.pem"
sudo -u puppet vx-cadno-ctl migrate --force \
  --source-config /etc/vx-cadno/scratch.yaml --dest-config /etc/vx-cadno/config.yaml
sudo rm -rf "$SCRATCH"                # it holds the CA key
```

If you have no newer CRL, go on, and
[revoke those certificates again](#revoked-since-the-backup) in step 6.

### 5. Check it before agents use it

First, with vx-cadno still stopped:

```bash
sudo -u puppet vx-cadno rebuild-inventory-hmac
```

Without options this only reads. It must say `verifies: yes`, and the number of
entries should look right for the number of nodes you have. This finds a damaged
backup. It cannot tell you that a backup is old.

Then start vx-cadno on a port that no agent uses. Set `port: 18141` in
`/etc/vx-cadno/config.yaml`, and:

```bash
sudo systemctl unmask vx-cadno
sudo systemctl start vx-cadno
sudo vx-cadno-ctl --server-url https://ca.example.com:18141 list --all
```

Look for these in the list:

- the nodes you expect. **An empty list means that the store was not restored**;
- `revoked` beside a certificate that you know is revoked. If everything is
  `signed`, the CRL is missing from the backup. vx-cadno starts an empty one in its
  place, without a warning.

Sign and revoke a certificate for a name that no node has:

```bash
TESTDIR=$(sudo mktemp -d)
sudo vx-cadno-ctl --server-url https://ca.example.com:18141 \
  generate --certname restore-test.example.com --out-dir "$TESTDIR"
sudo vx-cadno-ctl --server-url https://ca.example.com:18141 \
  revoke --certname restore-test.example.com
sudo vx-cadno-ctl --server-url https://ca.example.com:18141 list --all
```

The list must show `restore-test.example.com` as `revoked`. Then remove it:

```bash
sudo vx-cadno-ctl --server-url https://ca.example.com:18141 \
  clean --certname restore-test.example.com
sudo rm -r "$TESTDIR" /etc/puppetlabs/puppet/ssl/ca/private/restore-test.example.com_key.pem
```

### 6. Make up for what the backup missed

Work through [the next section](#what-an-older-backup-has-missed) while agents still
cannot reach vx-cadno. Until you put the port back, add
`--server-url https://ca.example.com:18141` to its commands.

### 7. Go back into service

Put the old `port` back, and restart:

```bash
sudo systemctl restart vx-cadno
sudo systemctl enable vx-cadno       # a new host only: masking left it disabled
```

Then unmask and start the other replicas. Run an agent on one node, and make a new
backup. Once you no longer need them, delete the old CA directory and any copy you
made on the way. They hold the CA key.

## What an older backup has missed

A backup from last night knows nothing of today. The integrity check does not notice,
because the old inventory and its old value agree. New serial numbers are random, so
none is used twice.

| Since the backup | After the restore |
| --- | --- |
| A certificate was revoked or cleaned | It is listed as `signed`, and **is accepted again** |
| A certificate was signed | It works, but vx-cadno has no record of it and cannot revoke it |
| A certificate was renewed | The old one and the new one both work. vx-cadno knows only the old one, and `revoke --certname` revokes **the old one** |
| A request was signed | The request is pending again. **Do not sign it again**, and do not run `sign --all` |

### Revoked since the backup

[The newest CRL](#4-put-the-newest-crl-in-place) deals with all of these at once,
including certificates the restored inventory does not list. Without it, revoke each
one again:

```bash
sudo vx-cadno-ctl revoke --certname node1.example.com
```

If that reports `no inventory entry for this subject`, the certificate was also
signed after the backup. Import it first, as below.

### Signed or renewed since the backup

vx-cadno logs signatures at debug level only, so the usual log does not list them.
Compare the nodes you have with `list --all`. For a node that is in the list,
compare serial numbers to see whether it has renewed.

Copy the certificate from the node, where it is
`/etc/puppetlabs/puppet/ssl/certs/<certname>.pem`, and import it:

```bash
sudo vx-cadno-ctl import-cert --certname node2.example.com --cert-file node2.pem
```

vx-cadno can then list it and revoke it.

If the node's **request is pending again**, delete the request *before* you import.
Otherwise it stays in the store, hidden from `list`, and the next `sign --all` signs it
and replaces the certificate you imported:

```bash
sudo vx-cadno-ctl clean --certname node2.example.com
sudo vx-cadno-ctl import-cert --certname node2.example.com --cert-file node2.pem
```

Keep to that order: `clean` after the import would revoke the certificate.

If the node had **renewed**, the import is refused with `certificate already exists`.
Revoke the old certificate first, then import the new one:

```bash
sudo vx-cadno-ctl revoke --certname node3.example.com
sudo vx-cadno-ctl import-cert --certname node3.example.com --cert-file node3.pem
```

A node that you do not get to is recorded when it next renews its certificate.

**A certificate that you no longer have cannot be revoked** unless it is on the
newest CRL. `revoke --serial` refuses a serial number that is not in the inventory,
even with `--force`. That is one more reason to copy the CRL often.

## When the CA key is in OpenBao

With [`ca_key_provider: openbao`](openbao-transit.md), the backups on this page do
**not** contain the CA key. You need two backups: this one, and OpenBao's own.

- **You lost the store.** Restore it as above. The key is still in OpenBao. If you
  start vx-cadno on an empty store by mistake, it refuses, because it finds a key
  without a certificate. **With `ca_cert_file` set, it does start**, with an empty
  CRL.
- **You lost OpenBao.** Restore OpenBao from its own snapshot, and unseal it with
  the unseal keys from the time of the snapshot. vx-cadno then works with its store
  as it is. Without a snapshot, the key is
  [gone for good](openbao-transit.md#create-the-key), and every node needs a new
  certificate from a new CA certificate.
- Back up the credential that vx-cadno logs in to OpenBao with, or be ready to
  issue a new one.

## If vx-cadno does not start after a restore

| Message | Meaning |
| --- | --- |
| `inventory integrity check failed` | The inventory and its integrity value do not belong together, or the integrity key (`private/.inventory_hmac_key`) is missing. The usual cause is a `filesystem` copy made while vx-cadno ran. Use another backup. If there is none, read about [`rebuild-inventory-hmac`](operator-cli.md#rebuild-inventory-hmac-re-asserting-inventory-integrity) before you accept the inventory as it is |
| `a CA certificate exists but its key is missing` | `ca_key.pem`, or the file that `ca_key_file` names, was not restored |
| `a CA key already exists … but the CA certificate is missing` | The reverse: `ca_crt.pem`, or the whole store, was not restored |
| `decryption failed (wrong passphrase?)` | The passphrase is not the one from the time of the backup |
| `CA key material is world-accessible` | The copy lost its file modes. Run the `chmod` that the message shows, and consider who could read the key |

With `ca_cert_file` set, and the key in `ca_key_file` or in OpenBao, vx-cadno **does**
start on an empty store, with an empty CRL: every revoked certificate is accepted
again. Look at `list --all`.

## Practise it

Restore a backup on a spare machine that agents cannot reach, now, and again after
you change the backend or where the CA key is kept. Delete that copy afterwards: it
holds the CA key as well.
