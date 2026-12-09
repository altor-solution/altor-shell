# Security policy

## Supported versions

Altor Shell is pre-1.0. Only the latest release (and `main`) receives security fixes; there are
no backports to older versions. Server operators should run the latest `altor-server` image or
binary.

## Reporting a vulnerability

Report privately through GitHub's security advisories:
<https://github.com/altor-solution/altor-shell/security/advisories/new>.
Please do **not** open a public issue for a vulnerability. Include the affected version, a
description, and steps or a proof of concept if you have one. We aim to acknowledge a report
within 7 days and will agree a disclosure date with you once a fix is ready.

## Scope

In scope:

- `altor-server` (token mode and accounts mode): authentication, sessions, rate limits, tenant
  isolation, the admin API, and anything that lets a client read or change another account's data.
- The vault cryptography in `core/` (key derivation, Secret Key, key wrapping, item encryption,
  the vault document MAC) and the sync protocol in `proto/`.
- The desktop app's handling of secrets (master password, Secret Key, session tokens, SSH keys).

Out of scope: denial of service by sheer request volume against a self-hosted server, findings
that need an already-compromised client device, and vulnerabilities in third-party
dependencies without an exploitable path in Altor Shell (report those upstream; our CI runs
`cargo deny` and `cargo audit`).

## Threat model summary

Vaults are end-to-end encrypted. Item contents are encrypted on the device with a random vault
key; the vault key is stored on the server only wrapped by a key derived from the user's master
password and (accounts mode) their 128-bit Secret Key, which never leaves the user's devices.
The server receives an authentication key derived from the same secrets, never the password or
the Secret Key, and stores only a keyed hash of it (keyed with a pepper file kept outside the
database).

**A compromised server, or a stolen server backup, cannot decrypt vaults.** Offline guessing of a
password is not possible from server data alone, because the Secret Key is part of the key.

Residual risks — what a server compromise or a malicious operator **can** do:

- **Metadata**: see item ids, kinds, revisions, timestamps and deletion flags, account logins,
  device names and platforms, sign-in times and client addresses.
- **Deletion and rollback**: delete or withhold data, or serve an older copy of it. Devices keep
  their local copy, but cannot recover what the server never received.
- **Denial of service**: refuse sign-ins or sync, lock or reset accounts.
- **Credential changes do not contain an earlier compromise**: **a password or Secret Key change
  does not rotate the vault key.** It rewraps the same vault key under the new credentials.
  Anyone who already opened the vault with the old credentials keeps what they downloaded, still
  holds the vault key, and can read later syncs if they also obtain server data. Rotating the
  vault key (re-encrypting every item) is future work. Until then, after a suspected compromise,
  create a new vault and move your data into it.
- **Account existence**: prelogin hides which logins exist, but returns an existing account's real
  KDF parameters, so an account created with non-default parameters, or whose Secret Key was
  changed (its `key_version` is above 1), is distinguishable.
- **Self-hosting configuration**: running `--behind-proxy` on a directly reachable port, exposing
  the admin listener, or storing the pepper file with the database backup weakens the server's
  defences; see `docs/server-setup.md`.
