# altor-server setup

`altor-server` is the optional self-hosted sync server for altor-shell vaults. It is a single
static binary with one SQLite file and one access token. Three ways to run it:

1. [Docker Compose + Caddy](#1-docker-compose--caddy-recommended) — recommended, TLS included.
2. [Plain Docker](#2-plain-docker) — bring your own TLS proxy.
3. [Raw binary + systemd](#3-raw-binary--systemd) — no containers.

Whatever you pick: **create the token with `init` before the first `serve`.** `serve` refuses to
start (exit 1) on a database without a token.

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
