# macOS signing and notarization

For maintainers. macOS refuses to open a downloaded app unless it is **signed** with an Apple Developer ID
and **notarized** (scanned and approved by Apple). The release workflow does both, but only in builds of a
`v*` tag and only after the one-time setup below.

| Build | Result |
|---|---|
| Push of a `v*` tag | Signed, notarized `.dmg`. Fails if a secret is missing; it never falls back to unsigned. |
| `workflow_dispatch` from a branch (dry run) | Unsigned `.dmg`, no secrets used, nothing published |
| `cargo packager` on your own machine | Unsigned `.dmg`, unless you [sign locally](#sign-a-local-build) |

**Until the setup is finished, tag builds stop at the macOS job and no GitHub Release is published.** The
server image is pushed by a separate job, so it can be published even when the macOS job fails.

## One-time setup

You need a Mac for the steps below (or [OpenSSL](#without-a-mac) for the certificate), and the
[GitHub CLI](https://cli.github.com) signed in with admin rights on this repository.

Never commit any file, password or ID from these steps. Keep them in the organization's password manager:
the `.p12` with its password, and the `.p8`.

### 1. Enrol the organization

1. Enrol at <https://developer.apple.com/programs/enroll/> as an **Organization**, not as an individual:
   the organization's legal name is what users see as the developer.
2. Apple asks for the organization's D-U-N-S number. The enrolment page links to the lookup and request
   form. A new number and Apple's own check can take days to weeks, so start early.
3. The person who enrols becomes the **Account Holder**. Steps 2 and 3 need that role.

### 2. Create the Developer ID certificate

1. On the Mac, open **Keychain Access** → menu **Keychain Access → Certificate Assistant → Request a
   Certificate From a Certificate Authority**. Enter an email address, choose **Saved to disk**, and save
   the `.certSigningRequest` file. The matching private key stays in your login keychain.
2. At <https://developer.apple.com/account/resources/certificates/list>, press **+** and choose
   **Developer ID Application** (not *Developer ID Installer*, not *Apple Distribution*). If asked, choose
   the **G2 Sub-CA**. Upload the request and download the `.cer` file.
3. Double-click the `.cer` to add it to the login keychain.
4. In Keychain Access → **login** → **My Certificates**, find *Developer ID Application: …*. It must have
   a private key under it when expanded. Right-click it → **Export**, format **.p12**, and set a strong
   password.
5. Print the signing identity, which is the text between the quotes:

   ```bash
   security find-identity -v -p codesigning
   # 1) 0123…  "Developer ID Application: <organization name> (<team id>)"
   ```

No App ID, provisioning profile or entitlements file is needed: the app uses no restricted capability.

#### Without a Mac

```bash
openssl req -new -newkey rsa:2048 -nodes -keyout developer-id.key -out developer-id.csr -subj "/CN=Developer ID"
# Upload developer-id.csr in step 2.2 and download the certificate as developer-id.cer. Then:
curl -fO https://www.apple.com/certificateauthority/DeveloperIDG2CA.cer
openssl x509 -inform der -in developer-id.cer -out developer-id.pem
openssl x509 -inform der -in DeveloperIDG2CA.cer -out intermediate.pem
# -legacy (OpenSSL 3): macOS cannot import the newer .p12 encryption.
openssl pkcs12 -export -legacy -inkey developer-id.key -in developer-id.pem -certfile intermediate.pem -out developer-id.p12
# The identity is the CN value:
openssl x509 -in developer-id.pem -noout -subject
```

In Git Bash, write the subject as `-subj "//CN=Developer ID"`. Delete `developer-id.key` when the `.p12`
is stored safely.

### 3. Create the notarization API key

1. Open <https://appstoreconnect.apple.com> → **Users and Access** → **Integrations** → **App Store
   Connect API** → **Team Keys**. The first time, the Account Holder has to request access there.
2. Generate a key with the role **Developer**. Use a *team* key: an individual key has no issuer ID and is
   tied to one person.
3. Download `AuthKey_<key id>.p8`. **Apple lets you download it only once.**
4. Note the **Key ID** (in the key's row) and the **Issuer ID** (above the list).

### 4. Create the GitHub environment

Repository → **Settings** → **Environments** → **New environment**, named exactly `release`:

- **Deployment branches and tags** → *Selected branches and tags* → add a **tag** rule `v*`.
- **Required reviewers** → add the maintainers. Each tag build then waits for an approval before the macOS
  job starts.

Create it before the first tag. GitHub creates a missing environment by itself, without any protection.

### 5. Add the secrets

Add them to the `release` **environment**, not as repository secrets, which a workflow on
any branch of this repository could read.

| Secret | Value | Used for |
|---|---|---|
| `APPLE_CERTIFICATE` | The `.p12`, base64-encoded | Signing; `cargo packager` imports it into a temporary keychain |
| `APPLE_CERTIFICATE_PASSWORD` | The password of the `.p12` | Opening the `.p12` |
| `APPLE_SIGNING_IDENTITY` | The full identity, without the quotes | Written as `signing-identity` into the runner's copy of `Cargo.toml` |
| `APPLE_API_KEY` | The Key ID (not the key file) | Notarization |
| `APPLE_API_ISSUER` | The Issuer ID | Notarization |
| `APPLE_API_KEY_P8_B64` | The `.p8` file, base64-encoded | Notarization; deleted from the runner at the end of the job |

Run these in the folder that holds the two files, **outside** any clone of this repository:

```bash
export GH_REPO=altor-solution/altor-shell
base64 < developer-id.p12 | tr -d '\n' | gh secret set APPLE_CERTIFICATE --env release
base64 < AuthKey_XXXXXXXXXX.p8 | tr -d '\n' | gh secret set APPLE_API_KEY_P8_B64 --env release
# These ask for the value, so it does not end up in the shell history:
gh secret set APPLE_CERTIFICATE_PASSWORD --env release
gh secret set APPLE_SIGNING_IDENTITY --env release
gh secret set APPLE_API_KEY --env release
gh secret set APPLE_API_ISSUER --env release

gh secret list --env release    # must list all six names
```

## First signed release

1. **Dry run.** Actions → **Release** → **Run workflow** on `main`. It must be green; its `macos` artifact
   is an unsigned `.dmg`.
2. **Release candidate.** Push a tag such as `v<version>-rc.1`, where `<version>` is the workspace version
   in `Cargo.toml`. This publishes a GitHub prerelease. Approve the `release` environment when asked.
   The macOS job waits for Apple twice (app, then `.dmg`). That usually takes minutes, but the first
   submissions of a new account can take hours.
3. **Clean Mac.** Download the `.dmg` **with a browser** on a Mac that has never run a development build,
   ideally one Apple Silicon and one Intel. Open it, drag the app to Applications and launch it. macOS may
   ask once whether to open an app downloaded from the internet; it must not say that the developer cannot
   be verified or that the app is damaged. Check that the window opens and a connection works: some
   signing problems appear only at launch, not in the workflow's checks.
4. Only then push the final tag.

## Verify a download

```bash
spctl -a -vvv -t install altor-shell_<version>_universal.dmg   # accepted, source=Notarized Developer ID
xcrun stapler validate altor-shell_<version>_universal.dmg     # The validate action worked!
codesign -dv --verbose=4 /Applications/altor-shell.app         # Authority=Developer ID Application: …
                                                               # flags=0x10000(runtime)
```

`stapler` needs the Xcode command line tools (`xcode-select --install`).

## Sign a local build

Not needed for releases. With the certificate in your login keychain, add this line under
`[package.metadata.packager.macos]` in your own copy of `Cargo.toml`, then run `cargo packager` as described
in the README:

```toml
signing-identity = "Developer ID Application: <organization name> (<team id>)"
```

**Do not commit it.** Dry runs and everyone else's local packaging would fail. Without the `APPLE_API_*`
variables the build is signed but not notarized, so it is only for your own testing.

## Rotate

- **API key:** create a new team key, update `APPLE_API_KEY` and `APPLE_API_KEY_P8_B64`, run a release
  candidate, then revoke the old key in App Store Connect. Released apps are not affected.
- **Certificate, before it expires** (the date is in the developer portal): create a new one (step 2),
  update `APPLE_CERTIFICATE`, `APPLE_CERTIFICATE_PASSWORD` and `APPLE_SIGNING_IDENTITY`, and run a release
  candidate. Let the old one expire and **do not revoke it**: releases signed while it was valid keep
  working after it expires, but not after it is revoked.
- **Leaked `.p12` or `.p8`:** revoke a leaked API key at once. For a leaked certificate, follow Apple's
  revocation instructions at <https://developer.apple.com/support/certificates/>. Revoking it blocks
  existing downloads too, so publish a release signed with a new certificate right away.

## Troubleshooting

| Message in the macOS job | Cause and fix |
|---|---|
| `secret … is not set in the 'release' environment` | Missing secret, or it was added at repository level under another name. Repeat step 5. |
| `APPLE_SIGNING_IDENTITY must look like …` | Copied with the quotes or a line break, or the wrong certificate type |
| `[package.metadata.packager.macos] not found` | That table was removed or renamed in `Cargo.toml`. Restore it. |
| `no identity found` | The identity does not match the certificate, or the `.p12` was exported without its private key |
| `unable to build chain to self-signed root` | The `.p12` lacks Apple's intermediate certificate. In Keychain Access select it (*Developer ID Certification Authority*) together with yours and export both. |
| `MAC verification failed` during import | Wrong `.p12` password, or a `.p12` made by OpenSSL 3 without `-legacy` |
| `HTTP status code: 401` from `notarytool` | Key ID, issuer ID and `.p8` do not belong together, or the key was revoked |
| `HTTP status code: 403` from `notarytool` | An Apple agreement is waiting: the Account Holder accepts it in the developer portal |
| Job cancelled after 6 hours | Apple held the submission longer than a GitHub runner may wait. Re-run the job later. |
| `notarization of the .dmg was not accepted` | Apple's log is printed above the message and names the file and the reason |

After fixing a secret, use **Re-run failed jobs** on the same run; no new tag is needed.
