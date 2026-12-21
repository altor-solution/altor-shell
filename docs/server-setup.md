# altor-server setup

`altor-server` is the optional self-hosted sync server for altor-shell vaults. It is a single
static binary with one SQLite file and one access token. Three ways to run it:

1. [Docker Compose + Caddy](#1-docker-compose--caddy-recommended) — recommended, TLS included.
2. [Plain Docker](#2-plain-docker) — bring your own TLS proxy.
3. [Raw binary + systemd](#3-raw-binary--systemd) — no containers.

Whatever you pick: **create the token with `init` before the first `serve`.** `serve` refuses to
start (exit 1) on a database without a token.

For several people, each with their own login and vault, run the server in
[accounts mode](#accounts-mode) instead of the single-token mode described first.

## What the server stores

- The vault document: vault id, KDF salt and parameters, the wrapped vault key and a key-check
  value. The vault key never leaves the client unwrapped.
- Items: `id`, `kind`, `rev`, `ciphertext`, `deleted`, `updated_at`. Item contents are encrypted
  client-side; `kind`, `updated_at`, `deleted`, ids and revisions are **plaintext metadata** —
  anyone with the database can see how many items of each kind you have and when they changed.
- The SHA-256 hash of the access token — never the token itself.

Deleted items stay forever as tombstones (`deleted = 1`) so every device learns about the delete.

## Network rules

- Port `1234` must **never** be reachable from the internet. Clients talk to the server only
  through a TLS proxy; the bearer token travels in every request and must not cross the network
  in plaintext.
- Open only `80/tcp` (ACME challenge + redirect), `443/tcp` and `443/udp` (HTTP/3). Example with
  ufw:

  ```bash
  sudo ufw allow OpenSSH
  sudo ufw allow 80/tcp
  sudo ufw allow 443/tcp
  sudo ufw allow 443/udp
  sudo ufw enable
  ```

  Docker-published ports bypass ufw. The compose file below publishes only Caddy's ports; never add
  `ports: ["1234:1234"]` to `altor-server`.
- Request bodies: the server accepts pushes up to 8 MiB; Caddy is set to 10 MB so the server
  answers oversized pushes itself with `413`.

## 1. Docker Compose + Caddy (recommended)

Needs: a Linux host with Docker Engine + the compose plugin, and a DNS `A`/`AAAA` record for your
sync domain (e.g. `sync.example.com`) pointing at it.

```bash
git clone <altor-shell repository> altor-shell
cd altor-shell/deploy
echo "ALTOR_DOMAIN=sync.example.com" > .env

docker compose build

# Create the access token BEFORE the first `up`. It is printed once — store it in your
# password manager now; only its hash is kept on the server.
docker compose run --rm altor-server init --data /data/altor.db

docker compose up -d
```

Check it (Caddy needs a few seconds to obtain the certificate on first start):

```bash
curl -i https://sync.example.com/v1/health                  # 200
curl -i -H "Authorization: Bearer <token>" https://sync.example.com/v1/vault
# 404 {"error":"no_vault"} until the first client uploads its vault
```

Enter `https://sync.example.com` and the token in altor-shell's sync settings.

Data lives in the `altor-sync_altor-data` volume (container path `/data/altor.db`); certificates in
`altor-sync_caddy-data`. The server runs as the distroless `nonroot` user (uid 65532).

Upgrade: `git pull && docker compose build && docker compose up -d`.

## 2. Plain Docker

```bash
docker build -t altor-server .            # from the repository root
docker volume create altor-data
docker run --rm -v altor-data:/data altor-server init --data /data/altor.db   # prints the token
docker run -d --name altor-server --restart unless-stopped \
  -v altor-data:/data -p 127.0.0.1:1234:1234 altor-server
```

`-p 127.0.0.1:1234:1234` keeps the port on loopback. Put a TLS proxy in front, e.g. Caddy on the
host with `deploy/Caddyfile`, replacing `reverse_proxy altor-server:1234` by
`reverse_proxy 127.0.0.1:1234`.

The image's entrypoint is the binary itself and its default command is
`serve --data /data/altor.db --bind 0.0.0.0 --port 1234`; any arguments you pass replace that
command (that is how `init` above works).

## 3. Raw binary + systemd

Get a static Linux binary, either by building it:

```bash
cargo zigbuild --release --locked -p altor-server --target x86_64-unknown-linux-musl
# -> target/x86_64-unknown-linux-musl/release/altor-server
# (or a plain `cargo build --release -p altor-server` on the Linux host itself)
```

or by copying it out of the image:

```bash
docker build -t altor-server .
id=$(docker create altor-server) && docker cp "$id":/altor-server ./altor-server && docker rm "$id"
```

Install and create the token as the service's dynamic user, so the database ends up owned by it:

```bash
sudo install -m 0755 altor-server /usr/local/bin/altor-server
sudo cp deploy/altor-server.service /etc/systemd/system/
sudo systemd-run --wait --pipe -p DynamicUser=yes -p StateDirectory=altor-server \
  /usr/local/bin/altor-server init --data /var/lib/altor-server/altor.db   # prints the token
sudo systemctl daemon-reload
sudo systemctl enable --now altor-server
```

The unit binds `127.0.0.1:1234`. Install Caddy from your distribution and use `deploy/Caddyfile`
with `{$ALTOR_DOMAIN}` replaced by your domain (or `ALTOR_DOMAIN` set in Caddy's environment) and
`reverse_proxy 127.0.0.1:1234`.

Without systemd the binary runs anywhere:

```bash
altor-server init --data ./altor.db
altor-server serve --data ./altor.db      # defaults: --bind 127.0.0.1 --port 1234
```

## Token rotation

`init --rotate` replaces the token and prints the new one. The old token stops working at once,
also on a running server; enter the new one on every device.

```bash
docker compose run --rm altor-server init --data /data/altor.db --rotate        # compose
docker run --rm -v altor-data:/data altor-server init --data /data/altor.db --rotate   # plain docker
sudo systemd-run --wait --pipe -p DynamicUser=yes -p StateDirectory=altor-server \
  /usr/local/bin/altor-server init --data /var/lib/altor-server/altor.db --rotate      # systemd
```

`init` without `--rotate` refuses to overwrite an existing token.

## Backup and restore

The database runs in WAL mode, so do not copy `altor.db` alone while the server runs. Take a
consistent snapshot with `sqlite3 .backup`, then copy that file off the host:

```bash
# systemd / raw binary (needs the sqlite3 CLI)
sudo sqlite3 /var/lib/altor-server/altor.db ".backup '/root/altor-$(date +%F).db'"

# compose (the distroless image has no sqlite3, so use a throwaway alpine container)
docker run --rm -v altor-sync_altor-data:/data -v "$PWD":/backup alpine:3 \
  sh -c "apk add --no-cache sqlite >/dev/null && sqlite3 /data/altor.db \".backup '/backup/altor-$(date +%F).db'\""
```

The backup contains only ciphertext, plaintext metadata (see above) and the token hash, but treat
it like the live database.

Restore: stop the server, replace `altor.db` with the backup, delete any `altor.db-wal` and
`altor.db-shm` next to it, give the file back to the server's user, start the server:

```bash
# compose (backup file in the current directory)
docker compose stop altor-server
docker run --rm -v altor-sync_altor-data:/data -v "$PWD":/backup alpine:3 \
  sh -c "rm -f /data/altor.db-wal /data/altor.db-shm && cp /backup/altor-YYYY-MM-DD.db /data/altor.db && chown 65532:65532 /data/altor.db"
docker compose start altor-server

# systemd
sudo systemctl stop altor-server
sudo rm -f /var/lib/private/altor-server/altor.db-wal /var/lib/private/altor-server/altor.db-shm
sudo cp /root/altor-YYYY-MM-DD.db /var/lib/private/altor-server/altor.db
sudo chown --reference=/var/lib/private/altor-server /var/lib/private/altor-server/altor.db
sudo systemctl start altor-server
```

Caution: a restored backup is older than what your devices have already synced. Changes made after
the backup are gone from the server, and its revision counter goes back; devices that synced past
that point must resync from scratch.

## Accounts mode

With `--data` pointing at a directory created by `init --accounts`, the server holds many
accounts: a control database (`control.sqlite`: logins, sessions, devices, vault documents) and
one SQLite file per account under `tenants/`. Each account has a login, a password and a Secret
Key; the server only ever sees a key derived from both, never the password or the Secret Key.
Token mode (`--data <file>`) is unchanged; a token-mode database cannot be converted —
devices sign in to the new server instead.

### Create the data directory and the pepper

```bash
altor-server init --accounts --data /var/lib/altor-server/accounts \
  --pepper-file /etc/altor-server/pepper.key        # default: <data>/pepper.key
```

The pepper file holds the server-side key every stored auth hash is keyed with.

- **Lose it and nobody can sign in** — every account would need a reset. Back it up.
- Keep it **out of the data directory and out of the database backup**: a stolen backup without
  the pepper cannot be used to test password guesses offline. A leaked pepper alone weakens only
  that defence-in-depth layer; the vaults stay encrypted with keys the server never holds.
- `init` refuses to overwrite an existing pepper or control database.

### Add an account

```bash
altor-server user add alice --data /var/lib/altor-server/accounts --public-url https://sync.example.com
```

prints a one-time setup code (valid 7 days) and, with `--public-url`, an
`altor://setup?server=…&login=…&code=…` link. Hand it to the user over a trusted channel; the
app creates the password, the Secret Key and the vault on first setup. Logins use `a-z 0-9 . _ @ + -`
(1–254 characters, lowercased).

Other account commands (all take `--data`):

| Command | Effect |
|---|---|
| `user list` | logins, status, creation date, device count |
| `user disable <login>` / `user enable <login>` | block sign-in and revoke every session / allow it again |
| `user setup-code <login>` | new setup code for an account still waiting for setup |
| `user totp-off <login>` | turn TOTP off when the user lost their authenticator |
| `user delete <login>` | sign-in blocked, sessions revoked, vault moved to trash |
| `user reset <login>` | forgotten password: vault and credentials wiped (moved to trash), new setup code printed |
| `admin-token [--rotate]` | create (or replace) the admin API token, printed once |
| `purge-trash [--trash-grace-days N]` | finish pending trash moves, remove entries past the grace period |

`user delete`, `user reset` and `purge-trash` refuse while `serve` runs (see
[below](#accounts-mode-commands-that-move-vault-files)).

### Serve

```bash
altor-server serve --data /var/lib/altor-server/accounts --pepper-file /etc/altor-server/pepper.key \
  --behind-proxy --public-url https://sync.example.com
```

| Flag | Meaning |
|---|---|
| `--pepper-file` | the pepper (default `<data>/pepper.key`); `serve` refuses to start without it |
| `--public-url` | stored so setup codes issued later (CLI, admin API) come with a setup link |
| `--behind-proxy` | take the client address from `X-Forwarded-For` (see below) |
| `--trusted-proxies <CIDR,…>` | with `--behind-proxy`: every proxy in front of the server (see below) |
| `--admin-bind <addr:port>` | serve the admin API there; **off by default** |
| `--trash-grace-days N` | days a deleted or reset vault stays in trash (default 30) |

`serve` takes a lock on `<data>/serve.lock`; a second server on the same directory refuses to
start.

#### Client addresses: `--behind-proxy` and `--trusted-proxies`

Sign-in is rate limited per client address (a burst of 10 requests to `/v1/auth/*`, then one per
6 seconds) and failed sign-ins back off per login **and client network** (/24 for IPv4, /56 for
IPv6). Behind Caddy every request arrives from Caddy's address, so **without `--behind-proxy`
all users share one budget** and one attacker can throttle everyone.

- `--behind-proxy` alone: the last `X-Forwarded-For` entry — the one the directly connected proxy
  appended — is the client. Right for one proxy (Caddy) in front of the server.
- **Never use `--behind-proxy` on a port clients can reach directly**: anyone connecting to it
  can write their own `X-Forwarded-For`, pick a fresh address per request and escape the limits.
- Several proxies (e.g. CDN → Caddy → server): list every one of them, the directly connected
  one included, as addresses or CIDR ranges:
  `--trusted-proxies 127.0.0.1,173.245.48.0/20,…`. The server walks `X-Forwarded-For` right to
  left, skipping trusted addresses; the first other entry is the client. A request whose direct
  peer is not in the list is keyed by that peer and its header is ignored. Caddy drops incoming
  `X-Forwarded-For` from clients it does not trust, so set Caddy's own
  [`trusted_proxies`](https://caddyserver.com/docs/caddyfile/options#trusted-proxies) global
  option to the CDN's ranges as well.
- The admin listener never reads `X-Forwarded-For`.

#### Sign-in rules worth knowing

- **Sessions** last 30 days from the last use (sliding) and at most 180 days from sign-in; then
  the device signs in again. Revoking a device, disabling, deleting or resetting an account ends
  its sessions at once.
- **Backoff**: 5 failed sign-ins for one login from one network within 15 minutes lock that
  login for that network, doubling per further failure up to 15 minutes. Failures from other
  networks never lock the owner out; past 100 failures an hour from anywhere, each attempt for
  that login is only slowed by 2 seconds. Users sharing a /24 (CGNAT) with an attacker can be
  locked out of signing in for up to 15 minutes; devices already signed in are not affected.
- **TOTP**: users turn it on and off in the app (turning it off needs the password and a current
  code). While it is on, enrolling again is refused (`409 totp_enabled`). Lost authenticator:
  `user totp-off <login>`. Besides the per-network backoff, 10 wrong codes for one account within
  24 hours, from any networks, lock its code step (1 s, doubling, at most 15 minutes) — only
  someone who already has the password and Secret Key gets that far.
- **Prelogin** answers unknown logins with made-up KDF parameters so it does not reveal which
  logins exist. It returns an account's **real** salt and Argon2 parameters, though, so an account
  created with non-default parameters, or whose Secret Key was changed (`key_version` above 1),
  is distinguishable from an unknown login.
- **Register during a pending reset**: if the old vault file of a reset account could not be
  moved yet, setup answers `503 try_again` until the move succeeds.

#### Delete, reset and trash

`user delete` / `user reset` (or the admin API) move the account's vault file to
`<data>/trash/<id>-<time>-delete|reset/`. After `--trash-grace-days` (default 30) the running
server purges it — at startup and every 24 h — or `purge-trash` does when the server is stopped.
A deleted account's control row is removed with its trash entry; a reset keeps the account (it
waits for setup with its new code), so its trash entry is the old vault file only. When the OS
refuses the move (the file is still open), the account shows `trash_pending` and the next purge
retries.

#### Admin API

Off unless `--admin-bind` is given. Bind it to `127.0.0.1` or a private network only — never a
published or public address. Requests need `Authorization: Bearer <admin token>` from
`admin-token`. Routes: `POST /admin/v1/accounts` (`{"login"}` → setup code and link),
`GET /admin/v1/accounts?login=<login>` (find an account's id, e.g. after a create whose reply was
lost and whose retry got `409 login_taken`),
`GET|PATCH|DELETE /admin/v1/accounts/{id}` (`PATCH {"status":"active"|"disabled"}`),
`POST /admin/v1/accounts/{id}/setup-code`, `POST /admin/v1/accounts/{id}/reset`,
`DELETE /admin/v1/accounts/{id}/totp` (turn TOTP off for a user who lost the authenticator:
`204`, also when it was already off; `404` for an unknown id). Turning TOTP off does not open the
vault — signing in still needs the password and Secret Key — but it removes a factor, so verify
the person's identity before you do it. The account's sessions stay as they are.

### Accounts mode with Docker Compose

`deploy/docker-compose.yml` carries a commented accounts-mode variant: the pepper created in a
host directory outside the data volume and mounted as a compose secret
(`/run/secrets/altor-pepper`), and `serve --behind-proxy --public-url https://${ALTOR_DOMAIN}`.
Run account commands with `docker compose exec altor-server /altor-server user … --data /data/accounts`
— or, for the ones that refuse while the server runs, through the admin API.

## Hardening

- **Container**: the compose file runs the server with a read-only root filesystem
  (`read_only: true`, `SQLITE_TMPDIR=/data`), no capabilities (`cap_drop: [ALL]`),
  `no-new-privileges`, as the distroless `nonroot` user, with Docker's default seccomp profile
  (keep it — do not add `seccomp=unconfined`). The data volume is the only writable mount.
- **No egress**: the server makes no outbound connections. Firewall outbound traffic from it if
  you can; only Caddy needs the internet (ACME).
- **systemd**: `deploy/altor-server.service` runs as a dynamic user with `ProtectSystem=strict`,
  `NoNewPrivileges` and an empty capability set.
- **File descriptors**: accounts mode keeps up to 256 account databases open (each with its WAL),
  so allow at least 4096 open files: `LimitNOFILE=4096` in the systemd unit (already set); Docker's
  default limit is higher.
- **Supply chain**: CI runs `cargo deny` (advisories, licences, crates.io-only sources) and
  `cargo audit` on every push and pull request.

## Backup (accounts mode)

Back up **every** SQLite file — `control.sqlite` and each `tenants/<id>.sqlite` — with
`VACUUM INTO` (a consistent copy, safe while the server runs), and the pepper file separately:

```bash
data=/var/lib/private/altor-server/accounts; out=/root/altor-$(date +%F); mkdir -p "$out/tenants"
sqlite3 "$data/control.sqlite" "VACUUM INTO '$out/control.sqlite'"
for f in "$data"/tenants/*.sqlite; do sqlite3 "$f" "VACUUM INTO '$out/tenants/$(basename "$f")'"; done
# The pepper: to a different place than the database backup.
```

Restore like token mode: stop the server, put the files back (delete stale `-wal`/`-shm` files),
fix ownership, start. A restore without the matching pepper file leaves every account unable to
sign in. The same caution as above applies: devices that synced past the backup must resync.

## Accounts mode: commands that move vault files

`altor-server user delete`, `user reset` and `purge-trash` refuse to run while `serve` is running on the
same data directory (it holds `<data>/serve.lock`). Use the admin API instead —
`DELETE /admin/v1/accounts/{id}`, `POST /admin/v1/accounts/{id}/reset` — and leave purging to the server,
which does it at startup and every 24 h. The other `user` commands work while the server runs.

## Licence

`altor-server` is licensed under the GNU Affero General Public License v3.0 only (see `server/LICENSE`);
the rest of Altor Shell is MIT. Running the unmodified server needs nothing beyond keeping the licence texts
that ship in the image (`/licenses`) and the release tarball. If you modify the server and let others use it
over a network, AGPL section 13 requires you to offer those users the corresponding source of your modified
version.
