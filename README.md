# forge-proxy

Forge Utah Foundation auth proxy. A single Go binary that sits in front of
every `*.forgeutah.tech` app, authenticates users via Slack OpenID Connect,
and forwards a small set of trusted `X-Forge-*` identity headers to the
upstream apps. Upstream apps validate a shared proxy secret and trust the
forwarded headers; direct browser access to the upstream origins is blocked
at the network layer (Tailscale ACLs).

The full design lives in
[`docs/plans/2026-05-20-001-feat-forge-auth-proxy-plan.md`](docs/plans/2026-05-20-001-feat-forge-auth-proxy-plan.md);
the originating requirements live in
[`docs/brainstorms/forge-auth-proxy-requirements.md`](docs/brainstorms/forge-auth-proxy-requirements.md).
This README is the operator-facing runbook — first deploy, env-var
reference, role admin, incident response.

---

## Architecture

```mermaid
flowchart LR
    subgraph Public[Public Internet]
        U[User browser]
    end
    subgraph VM[exe.dev VM with persistent disk]
        Forge[forge-proxy binary]
        TS[Tailscale daemon]
        Disk[(SQLite + WAL on /data)]
        LS[Litestream WAL shipper]
    end
    subgraph Tailnet[Tailscale tailnet]
        Deuce[Deuce]
        Platform[Platform]
        Future[Future apps]
    end
    R2[(Cloudflare R2 bucket)]

    U <-->|HTTPS| Forge
    Forge --- Disk
    Forge -->|"http://deuce, http://platform"| TS
    TS -.->|Tailscale ACL: tag:forge-proxy only| Deuce
    TS -.-> Platform
    TS -.-> Future
    Disk --> LS
    LS -->|continuous WAL stream| R2
```

The trust model has two layers:

1. **Network path.** Upstream apps are only reachable over the tailnet, and
   Tailscale ACLs allow only the `tag:forge-proxy` node to reach them.
2. **Application-layer secret.** Every outbound request from the proxy carries
   `X-Forge-Proxy-Secret`. Upstream apps reject any request that lacks it or
   has a wrong value. Either layer alone keeps the apps safe; both must
   fail before identity headers can be spoofed.

---

## Upstream-app contract

If you're building an app that lives behind forge-proxy, this is the
contract you implement. The proxy injects nine `X-Forge-*` headers on
every authenticated request. Your app validates the shared secret, then
treats the other headers as the authoritative identity of the caller —
no separate auth, no session cookies, no token exchange.

### Headers your app receives

| Header | Type | Example | Notes |
| --- | --- | --- | --- |
| `X-Forge-Proxy-Secret` | string | `9f3a…` (hex) | Validate this first; reject the request if missing or wrong. Compare in constant time. |
| `X-Forge-Contract-Version` | int | `1` | Bumped on a breaking change to this table. Apps may pin a major version. |
| `X-Forge-User-Id` | int | `42` | Stable integer primary key. Survives email and Slack workspace changes. Use this as the foreign key in your DB, not the email. |
| `X-Forge-Email` | string | `alice@example.com` | Slack-verified. Refreshed on every sign-in. For a member who signed in with LinkKeys alone it is the address their LinkKeys home domain verified, and empty when there is none. |
| `X-Forge-Name` | string | `Alice` or `UTF-8''Al%C3%ADce` | Display name. Pure-ASCII passes through verbatim. Non-ASCII (emoji, accents) is RFC 8187 encoded as `UTF-8''<percent-encoded>`. Most apps can display either form as-is; if you need to decode, the standard "strip the `UTF-8''` prefix and percent-decode" pipeline works. |
| `X-Forge-Avatar` | URL | `https://avatars.slack-edge.com/…` | Slack profile image. Safe to render directly. |
| `X-Forge-Roles` | csv | `admin,founder` | Comma-separated. Empty string means no roles. Roles are user-defined — managed via `forge-proxy admin set-roles`. Treat as opaque tags and define your own authorization rules on top. The proxy may also refuse before your app is reached if its `UPSTREAMS` entry declares required roles (see [restricting an app by role](#restricting-an-app-by-role)) — that gate is additive, so keep enforcing your own rules regardless. |
| `X-Forge-Slack-User-Id` | string | `U0R7G…` | The Slack user ID. Useful if you call the Slack API on the user's behalf. Empty for a member who [signed in with LinkKeys alone](#signing-in-with-linkkeys-alone). |
| `X-Forge-Slack-Team-Id` | string | `T0R7G…` | The Slack workspace ID. The proxy already enforces a single configured workspace, but apps can double-check. Empty for a member who signed in with LinkKeys alone, so an app that insists on it turns those members away. |

### Validating in your app

Minimal middleware shape, in any language:

```text
secret := request.header("X-Forge-Proxy-Secret")
if secret == "" || !constantTimeEqual(secret, env.PROXY_SECRET):
    return 401  // or 403, or hang up — your call

user := {
    id:    int(request.header("X-Forge-User-Id")),
    email: request.header("X-Forge-Email"),
    name:  request.header("X-Forge-Name"),
    roles: request.header("X-Forge-Roles").split(","),
    // etc.
}
// Now proceed; user is authenticated.
```

Use a constant-time comparison (`hmac.Equal` in Go, `secrets.compare_digest` in Python, `crypto.timingSafeEqual` in Node) — a regular string `==` leaks the secret one byte at a time under timing attack.

### Why you don't have to defend against spoofed headers

Before injection, the proxy performs a three-layer strip on every inbound request:

1. Everything listed in the client's `Connection:` header (RFC hop-by-hop)
2. Everything listed in `X-Forwarded-Forge-Headers` (explicit denylist hook)
3. *Any* header whose canonical name starts with `X-Forge-` (catch-all)

So a client that sends `X-Forge-Roles: admin` from their browser has those bytes deleted before your app ever sees them. The nine values your app receives come from the proxy's authenticated session lookup, not from the client.

The Tailscale network layer means a client also can't bypass the proxy and hit your app directly with handcrafted headers — the upstream origin isn't reachable from the public internet. The `X-Forge-Proxy-Secret` check is belt-and-braces against a future ACL misconfiguration.

### Logging out

The proxy owns sessions. To sign a user out from your app's perspective, link or redirect to `https://auth.<base-domain>/` and have them click "Sign out" in the portal. There's no `/logout` for upstream apps to call — sessions are server-side and opaque to your app.

### Versioning

`X-Forge-Contract-Version` is `1` today. Future bumps stay additive unless this header changes — apps that want to pin can branch on it. The full contract is normative: apps that deviate break the trust model.

---

## First-time deploy

Forge runs the proxy on Fly.io: see [`deploy/FLY.md`](deploy/FLY.md).
Merging to `main` deploys it there; nothing is deployed by hand.

The steps below put the proxy on an exe.dev VM instead and are kept for
reference. They install from GitHub releases and a ghcr.io image, and
neither is published any more: the existing ones stay where they are, and
a newer build means building from source.

### 1. Slack app

1. Create a new Slack app in the `forgeutah.slack.com` workspace.
2. Enable **Sign in with Slack** with scopes `openid profile email`.
3. Set the redirect URI to `https://auth.forgeutah.tech/auth/callback`.
4. Record the **Client ID** and **Client Secret** for the env-var step below.

### 2. exe.dev VM

1. Provision a VM with a public IP and a persistent disk.
2. Mount the persistent disk at `/data`. The proxy writes `/data/forge.db`
   (the SQLite file) and Litestream reads it from the same path.
3. The container runs as uid 65532 (the distroless `nonroot` user); make
   `/data` writable by that uid (`chown 65532:65532 /data`).

### 3. Tailscale on the VM

```sh
curl -fsSL https://tailscale.com/install.sh | sh
```

Authenticate the VM as a tagged node using an auth key generated from a
Tailscale OAuth client (so the auth survives VM rebuilds):

```sh
tailscale up --authkey=tskey-client-... --advertise-tags=tag:forge-proxy
```

Update tailnet ACLs so only `tag:forge-proxy` can reach the upstream-app
nodes on their HTTP ports — every other tailnet member (laptops, admin
tooling) is explicitly denied. This is the network half of the trust model;
the proxy secret is the application half.

### 4. Install the binary

Install with the one-liner — the script detects OS + arch, fetches the
latest release tarball, verifies the SHA-256 against the published
`checksums.txt`, puts the binary at `/usr/local/bin/forge-proxy`, AND
drops `.env.example` at `/etc/forge-proxy.env` (mode `0600`, ready to
edit). Existing env files are never overwritten, so re-running the
script after editing is safe.

```sh
curl -fsSL https://raw.githubusercontent.com/forgeutah/forge-proxy/main/install.sh | sh
```

Pin a version, install user-locally, override the env-file path, or
skip the checksum verify by setting env vars before piping:

```sh
# Pin a version
curl -fsSL https://raw.githubusercontent.com/forgeutah/forge-proxy/main/install.sh | FORGE_PROXY_VERSION=v0.1.0 sh

# Install to ~/.local/bin + ~/.config/forge-proxy.env (no sudo)
curl -fsSL https://raw.githubusercontent.com/forgeutah/forge-proxy/main/install.sh | \
  FORGE_PROXY_INSTALL_DIR="$HOME/.local/bin" \
  FORGE_PROXY_ENV_FILE="$HOME/.config/forge-proxy.env" \
  sh
```

(If you'd rather not run a `curl | sh`, the [Releases page](https://github.com/forgeutah/forge-proxy/releases)
lists each platform's tarball and `checksums.txt` for manual install.)

### 5. Configure the environment

`/etc/forge-proxy.env` exists already (install.sh copied it from
`.env.example`). Edit in your secrets:

```sh
sudo $EDITOR /etc/forge-proxy.env
```

You'll need: the Slack client ID + secret from step 1, your workspace's
`SLACK_TEAM_ID`, the `UPSTREAMS` mapping for each Forge app, and a
freshly-generated `PROXY_SECRET`:

```sh
openssl rand -hex 32   # paste into /etc/forge-proxy.env
```

See the [environment variables](#environment-variables) section below
for the full reference.

The binary auto-discovers its env file from this search path (first
existing wins):

1. `$FORGE_PROXY_ENV_FILE` (explicit override)
2. `/etc/forge-proxy.env` (system-wide install, recommended)
3. `$XDG_CONFIG_HOME/forge-proxy.env`
4. `$HOME/.config/forge-proxy.env` (user-level)
5. `./forge-proxy.env` (CWD, development convenience)

`--env-file <path>` still works for explicit overrides; the auto
discovery only fires when the flag is absent.

### 6. Run the binary

**Run as a daemon under systemd (one command):**

```sh
sudo forge-proxy setup systemd
```

The `setup systemd` subcommand creates the `forge-proxy` user + group,
creates `/var/lib/forge-proxy/` with the right ownership and mode,
writes a systemd unit at `/etc/systemd/system/forge-proxy.service` with
the binary path resolved from the running executable, then runs
`systemctl daemon-reload && systemctl enable --now forge-proxy` and
prints the status. The unit applies the hardening directives
(`ProtectSystem=strict`, `NoNewPrivileges`, `PrivateTmp`, etc.).

Re-running `setup systemd` is idempotent — existing user/group/dir are
left in place; the unit file is overwritten (so don't hand-edit it,
edit `cmd/forge-proxy/setup.go` and re-run).

**Or run it directly** as a foreground process — testing, debugging, or
hosts without systemd:

```sh
# Auto-discovers /etc/forge-proxy.env per the search path above
forge-proxy

# One-off admin commands from the same env file
forge-proxy admin list-users
forge-proxy admin set-roles user@example.com admin,organizer
```

**Or run it as a detached daemon without systemd** (e.g. on BSD or
Alpine OpenRC, or when you just want `forge-proxy --daemon &`-style
backgrounding):

```sh
sudo forge-proxy --daemon
# forge-proxy: daemonized as pid 12345
#   log file: /var/log/forge-proxy.log
#   pid file: /var/run/forge-proxy.pid
# stop with: kill $(cat /var/run/forge-proxy.pid)
```

The `--daemon` flag re-execs the binary with `setsid`, redirects
stdout/stderr to a log file, writes a PID file, and returns. Override
paths with `--pid-file` and `--log-file`; defaults fall back to `/tmp`
if `/var/run` and `/var/log` aren't writable (so `--daemon` works for
non-root testing too). If a PID file already exists and the recorded
PID is alive, `--daemon` refuses to start — preventing accidental
double-launches.

Values already in the process environment win over the file (shell
beats file), so you can override individual keys for debugging without
editing `/etc/forge-proxy.env`:

```sh
LOG_LEVEL=debug forge-proxy admin list-users
```

**Manual systemd install** — if you'd rather see what `setup systemd`
does before running it, [`deploy/forge-proxy.service`](deploy/forge-proxy.service)
is the equivalent hand-installed unit; copy it to `/etc/systemd/system/`
after creating the user + dir yourself.

This is enough to run the proxy. The SQLite file at
`/var/lib/forge-proxy/forge.db` is the source of truth; the persistent
disk's own snapshot/backup story (whatever your host provides) is your
recovery boundary. If the disk fails and you have no off-host backup,
you lose every user record and active session — fresh sign-ins
re-provision users from Slack, and roles you'd manually granted are
gone.

If that's an acceptable risk for now, you're done. Skip to **7. Verify**
below. Add Litestream later (see
[off-host backup](#off-host-backup-optional-litestream--cloudflare-r2))
when the data-loss surface grows.

#### Alternative: Docker

If your host runs containers and you'd rather not manage a systemd unit,
pull the published image from
[GitHub Container Registry](https://github.com/forgeutah/forge-proxy/pkgs/container/forge-proxy)
and run it. The image is multi-arch (linux/amd64 + linux/arm64); docker
selects the right one automatically.

```sh
docker pull ghcr.io/forgeutah/forge-proxy:latest

docker run -d \
  --name forge-proxy \
  --restart=unless-stopped \
  -p 8080:8080 \
  -v /var/lib/forge-proxy:/data \
  --env-file /etc/forge-proxy.env \
  ghcr.io/forgeutah/forge-proxy:latest
```

Set `DB_PATH=/data/forge.db` in `/etc/forge-proxy.env` to match the
volume mount. Everything else is identical.

**Pinning to a specific version** (recommended for production — `latest`
moves with every merge to `main`):

```sh
docker pull ghcr.io/forgeutah/forge-proxy:v0.1.0   # exact release
docker pull ghcr.io/forgeutah/forge-proxy:v0       # rolling major
docker pull ghcr.io/forgeutah/forge-proxy:sha-abc1234   # exact commit
```

The [Releases page](https://github.com/forgeutah/forge-proxy/releases)
also publishes a `checksums.txt` for each tagged release; the image
digest in `docker pull` output is the equivalent integrity check for
the container path.

**Building locally** (if you need to customise the image or are working
air-gapped from GHCR):

```sh
docker build -t forge-proxy:local .
# substitute forge-proxy:local for ghcr.io/forgeutah/forge-proxy:latest above
```

**One-time package visibility** — the first push to GHCR creates the
package as **private** by default. To make it pullable without
authentication, the org owner needs to go to
**Packages → forge-proxy → Package settings → Change visibility →
Public** once. After that the workflow keeps pushing to the same
package and visibility stays public.

### 7. Verify

```sh
# Liveness — should print "ok"
curl https://auth.forgeutah.tech/healthz

# Readiness — should print "ready" once Slack's JWKS has been fetched
# (usually within a second or two of startup).
curl https://auth.forgeutah.tech/readyz
```

---

## Environment variables

| Name | Required | Description |
| --- | --- | --- |
| `LISTEN_ADDR` | optional | Defaults to `:8080`. |
| `BASE_DOMAIN` | yes | `forgeutah.tech`. The cookie domain is derived as `.forgeutah.tech`. |
| `AUTH_HOST` | yes | `auth.forgeutah.tech`. Must be a subdomain of `BASE_DOMAIN`. |
| `SLACK_CLIENT_ID` | yes | From the Slack app. |
| `SLACK_CLIENT_SECRET` | yes | From the Slack app. |
| `SLACK_TEAM_ID` | yes | The `T`-prefixed workspace ID (e.g. `T0R7GR`). |
| `DB_PATH` | yes | Path to the SQLite file (e.g. `/data/forge.db`). Parent directory must exist and be writable by the running user. |
| `UPSTREAMS` | yes | Semicolon-separated `host=url` pairs, each with an optional `\|role1,role2` allowlist. Example: `deuce.forgeutah.tech=http://deuce:8080\|ai-dev,admin;platform.forgeutah.tech=http://platform:8080`. An entry with a role list is reachable only by users holding at least one of those roles; an entry without one is reachable by any signed-in member. A third segment, `\|human`, adds the [LinkKeys human check](#linkkeys-human-check). See [restricting an app by role](#restricting-an-app-by-role). |
| `PROXY_SECRET` | yes | At least 32 characters of random. Generate with `openssl rand -hex 32`. Same value must be configured on every upstream app. |
| `SESSION_LIFETIME` | optional | Absolute cap on session age. Defaults to `720h` (30 days). |
| `SESSION_IDLE_TIMEOUT` | optional | Sliding idle timeout. Defaults to `336h` (14 days). Must be ≤ `SESSION_LIFETIME`. |
| `DEFAULT_LANDING_URL` | optional | Where signed-in users land when they hit the auth host root without an explicit `return_to`. Defaults to `https://<AUTH_HOST>/`. |
| `LOG_LEVEL` | optional | One of `debug`, `info`, `warn`, `error`. Defaults to `info`. |
| `SSH_UPSTREAMS` | optional | Enables the [SSH proxy](#ssh-proxy). `;`-separated `port=host:port\|roles` entries, or `lowPort-highPort=host\|roles` for a [port range](#port-ranges-one-vm-many-containers). `*` as the role list admits every member, and a third segment `\|reconnect` is for [applications behind the bastion](#applications-behind-the-bastion). Leave empty to disable SSH entirely. |
| `SSH_HOST_KEY_PATH` | required when SSH is enabled | Ed25519 host key the listeners present. Generated on first start; keep it on a persistent volume or clients will warn about a changed host key. |
| `SSH_CA_KEY_PATH` | required when SSH is enabled | Ed25519 CA key used to sign short-TTL certificates for the outbound leg. Generated on first start. Its public half goes in each upstream's `TrustedUserCAKeys`. |
| `SSH_KNOWN_HOSTS_PATH` | required when SSH is enabled | OpenSSH `known_hosts` used to verify upstream host keys. Missing or unreadable is a **startup failure** — without it the outbound leg would be trust-on-first-use. |
| `SSH_LISTEN_ADDR` | optional | Bind address for the SSH listeners. Defaults to `0.0.0.0`. |
| `SSH_PROXY_PROTOCOL` | optional | Set to `1` when every SSH connection arrives through a TCP forwarder that sends a PROXY protocol header (Fly's `proxy_proto` handler). The listeners then require the header and log the address in it as the client's. Leave unset when members connect directly: with it on, a connection with no header is refused. |
| `CLIENT_IP_HEADER` | optional | Name of a request header in which a trusted proxy in front of this one reports the client's address (`Fly-Client-IP` on Fly.io). When set, that address is used for the per-address sign-in rate limits, the session record, the access log and the `X-Forwarded-For` sent upstream. Leave unset when nothing sits in front: anything that can connect directly could otherwise claim any address. |
| `SSH_SERVICE_TOKENS` | optional | Enables the [SSH service API](#ssh-service-api-apps-that-run-their-own-ssh-server). `;`-separated `name=token` entries, one per app. Each token must be at least 32 characters and unique. Independent of `SSH_UPSTREAMS`. |
| `APP_SIGNIN_CLIENTS` | optional | Apps that may sign a member in through their browser and take a session back: `name=uri;name=uri`. See [App sign-in](#app-sign-in-apps-that-are-not-a-browser). Unset, the `/auth/app` routes are not served. |
| `LINKKEYS_RP_ADDR`, `LINKKEYS_RP_DOMAIN`, `LINKKEYS_RP_API_KEY`, `LINKKEYS_APP_ID` | optional, all four together | Enable the [LinkKeys human check](#linkkeys-human-check). `LINKKEYS_RP_ADDR` switches it on and makes the rest required. An `UPSTREAMS` entry with `\|human` is a startup failure without them. |
| `LINKKEYS_APP_ACCOUNT_ID` | optional | The permanent ID of the proxy's application account. Normally read from the token, which starts with it; needed only with an old short-prefix token. |
| `LINKKEYS_RP_FINGERPRINTS` | optional | Fixes the fingerprints of the LinkKeys domain's signing keys instead of reading them from its `_linkkeys` TXT record. See [the pins](#linkkeys-human-check). |
| `LINKKEYS_SIGN_IN` | optional | Set to `1` to let people [sign in with LinkKeys alone](#signing-in-with-linkkeys-alone), with no Slack account. Needs the four variables above. |
| `R2_ACCOUNT_ID`, `R2_BUCKET`, `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY` | optional (Litestream backup only) | The write-only R2 credential. Consumed by the Litestream sidecar's `litestream.yml`, not by the proxy binary. Omit entirely if you're not running Litestream. See [off-host backup](#off-host-backup-optional-litestream--cloudflare-r2). |

---

## Adding a new upstream app

The full cutover sequence (with rollback) is documented in the plan's
[Migration & Cutover](docs/plans/2026-05-20-001-feat-forge-auth-proxy-plan.md#migration--cutover)
section. The operator-facing summary:

1. Confirm the new app implements the [Upstream-App Contract](#upstream-app-contract):
   reads `X-Forge-*` headers, rejects requests missing
   `X-Forge-Proxy-Secret`, and has the proxy secret configured in its own
   deployment.
2. Add the app's tailnet hostname to the tailnet, tagged so the
   `tag:forge-proxy` ACL grant covers it.
3. Append the app to the `UPSTREAMS` env var, separating entries with `;`
   (`;new-app.forgeutah.tech=http://new-app:8080`) and restart the proxy.
   To restrict it to certain roles, append `|role1,role2` — but read
   [restricting an app by role](#restricting-an-app-by-role) first, because
   the order of operations matters.
4. Smoke-test from a signed-in browser before the DNS swing: hit
   `new-app.forgeutah.tech` via the proxy and confirm headers arrive.
5. Lower the DNS TTL on `new-app.forgeutah.tech` to 60s, then swing it from
   the app's direct origin to the exe.dev VM.
6. Observe for 24 hours, then tighten the Tailscale ACL as the final step —
   block direct (non-proxy) access to the app's tailnet hostname.

Cut over one app at a time. Each cutover takes ~24-48 hours of observation
before ACL tightening.

---

## Restricting an app by role

By default every signed-in workspace member can reach every configured app,
and each app decides for itself what to do with `X-Forge-Roles`. Adding a
role list to an app's `UPSTREAMS` entry makes the proxy refuse first — a user
without a matching role gets a 403 page naming the roles they'd need, and the
app never sees the request.

This is defense in depth, not a replacement: apps still receive
`X-Forge-Roles` and should keep enforcing their own rules.

**Grant the roles before you add the list.** The proxy has no self-serve
access request yet, so anyone who does not already hold a listed role is
locked out until an admin grants it by hand:

```sh
# 1. Grant first — everyone who should keep access.
forge-proxy admin set-roles alice@example.com ai-dev
forge-proxy admin set-roles bob@example.com ai-dev

# 2. Then gate, and restart.
#    UPSTREAMS=deuce.forgeutah.tech=http://deuce:8080|ai-dev;...
```

Matching is "any one of" — a user holding any single listed role gets in.
Role names are compared exactly, and no name is special: `admin` grants
nothing unless the entry lists it.

To reopen an app, drop the `|role1,role2` suffix and restart.

**The gate is per inbound hostname, not per upstream.** If two entries point
at the same upstream URL, each needs its own role list — otherwise the
un-listed hostname is an open side door to the same app:

```sh
# WRONG — deuce-legacy reaches the same app with no gate
UPSTREAMS=deuce.forgeutah.tech=http://deuce:8080|ai-dev;deuce-legacy.forgeutah.tech=http://deuce:8080

# RIGHT — both hostnames carry the list
UPSTREAMS=deuce.forgeutah.tech=http://deuce:8080|ai-dev;deuce-legacy.forgeutah.tech=http://deuce:8080|ai-dev
```

### Migrating `UPSTREAMS` to the new format

Role lists made `,` ambiguous, so entries are now separated by `;`:

```sh
# Old
UPSTREAMS=deuce.forgeutah.tech=http://deuce:8080,platform.forgeutah.tech=http://platform:8080

# New — same behaviour, both apps still open to any signed-in member
UPSTREAMS=deuce.forgeutah.tech=http://deuce:8080;platform.forgeutah.tech=http://platform:8080
```

The proxy refuses to start on the old format rather than guessing, so **edit
the env file before restarting** — on a systemd host that is
`/etc/forge-proxy.env`, read via `EnvironmentFile`. Restarting first leaves
every app behind the proxy unreachable until the file is fixed.

Validation is all-or-nothing: one bad entry rejects the whole map, so a single
typo takes down every app, not just the one you edited. Check the edit before
you restart — any `admin` subcommand loads and validates config first, so it
doubles as a config linter:

```sh
set -a; . /etc/forge-proxy.env; set +a
forge-proxy admin list-users >/dev/null && echo "UPSTREAMS OK"
```

A grammar mistake prints the same error the proxy would fail to start with,
without touching the running service.

---

## Managing roles

Three approaches, in order of preference:

### 1. `list-users` to find the user

```sh
docker exec forge-proxy forge-proxy admin list-users --match clint
```

Prints a tab-separated table: `id  email  name  roles  last_login_at`.
Omit `--match` to list everyone (capped at 100 rows; if you need more, use
direct SQL).

### 2. `set-roles` to assign roles

```sh
docker exec forge-proxy forge-proxy admin set-roles clint@example.com admin,organizer
```

Roles are validated against `[A-Za-z0-9_-]+` (no commas, no spaces, no
other separators). To clear all roles, pass an empty string:

```sh
docker exec forge-proxy forge-proxy admin set-roles clint@example.com ""
```

### 3. Direct SQL fallback

```sh
docker exec forge-proxy /usr/local/bin/forge-proxy admin set-roles ...
# or, with the distroless image, a separate sqlite3 container:
docker run --rm -v /data:/data keinos/sqlite3 \
  sqlite3 /data/forge.db \
  "UPDATE users SET roles='admin,organizer' WHERE email='clint@example.com';"
```

The distroless image has no shell or `sqlite3` binary; the SQL fallback
runs from a sidecar. Role-name constraint (`[A-Za-z0-9_-]+` per role,
comma-separated overall) still applies — the proxy reads back the column
on every request and a corrupted value fails the request with HTTP 500.

---

## Off-boarding a user

**Slack workspace membership is verified only at sign-in.** When someone is
removed from the Slack workspace, their existing proxy sessions do NOT
auto-expire. Operator must run, as part of off-boarding:

```sh
docker exec forge-proxy forge-proxy admin force-logout user@example.com
```

This covers HTTP sessions only. If the user also has SSH access, follow
[Off-boarding a user (SSH)](#off-boarding-a-user-ssh) as well — SSH keys are
tracked separately and `force-logout` does not touch them.

If this step is skipped, the user retains access for up to 30 days (the
absolute session lifetime cap). The plan's
[Risks & Dependencies](docs/plans/2026-05-20-001-feat-forge-auth-proxy-plan.md#risks--dependencies)
section documents this as an explicit trade-off: hitting Slack on every
request would buy marginal benefit at this scale.

---

## SSH proxy

The proxy can also front SSH. Each configured port is a separate SSH
listener that authenticates the connection against a public key registered
to a Slack-identified user, checks that user's roles, and then opens a
*fresh* outbound SSH connection to the mapped upstream. It is a
session-forwarding bastion, not a TCP tunnel: the proxy terminates the
inbound session and proxies every channel and request between the two ends,
which is what lets VSCode Remote SSH and SFTP work through it.

The subsystem is off unless `SSH_UPSTREAMS` is set. Port 22 on the proxy VM
is untouched — it stays owned by the cloud provider for host administration.

### Setup

1. **Allocate ports and open the firewall.** Pick ports outside the
   ephemeral range; one per upstream box (or a contiguous range — see
   below). Open them to the internet on the exe.dev VM. (On Fly.io each
   port is a `[[services]]` block in `fly.toml` instead; see
   [`deploy/FLY.md`](deploy/FLY.md).)

2. **Configure the listeners.** `SSH_UPSTREAMS` maps each inbound port to
   one upstream and the roles allowed to reach it:

   ```sh
   SSH_UPSTREAMS=2222=deuce.tailnet:22|ai-dev;2223=platform.tailnet:22|admin,ops
   ```

   Entries are separated by `;` (so role lists can use `,`), and the target
   is separated from the role list by `|` (so the port assignment can use
   `=`).

3. **Set the key paths.** `SSH_HOST_KEY_PATH` and `SSH_CA_KEY_PATH` are
   generated on first start if absent. Put them on a persistent volume — a
   regenerated host key makes every client print the large
   `REMOTE HOST IDENTIFICATION HAS CHANGED` warning.

4. **Distribute the CA public key.** The proxy authenticates to upstreams
   with short-TTL certificates it signs itself, so each upstream must trust
   the CA. The public key is logged at startup:

   ```sh
   docker logs forge-proxy | grep ssh_ca_public_key
   ```

   On every upstream box, add it to sshd:

   ```sh
   # /etc/ssh/sshd_config
   TrustedUserCAKeys /etc/ssh/forge_ca.pub
   AuthorizedPrincipalsCommand /usr/local/bin/forge-principal %u
   AuthorizedPrincipalsCommandUser nobody
   ```

   The proxy presents the user's Slack email as the certificate principal,
   so `forge-principal` maps that email to the local account the user should
   land in. The simplest version prints the local username when the email is
   allowed and exits non-zero otherwise.

5. **Populate known_hosts.** The proxy verifies each upstream's host key on
   the way out, and a missing or unreadable file is a **startup failure** —
   without it the outbound leg would be trust-on-first-use.

   ```sh
   ssh-keyscan -p 22 deuce.tailnet >> /var/lib/forge-proxy/ssh/known_hosts
   ```

   Run this for every `host:port` in `SSH_UPSTREAMS`, then restart.

### Port ranges: one VM, many containers

When a single VM runs several containers each with its own sshd on its own
port, a range exposes them all in one entry. The mapping is
**port-preserving** — inbound port N forwards to the same host on port N:

```sh
SSH_UPSTREAMS=2300-2310=deuce.tailnet|ai-dev
#   proxy :2300  ->  deuce.tailnet:2300
#   proxy :2301  ->  deuce.tailnet:2301   ... through :2310
```

Three constraints:

- **The target is a bare host.** The upstream port is always the inbound
  port, so writing `deuce.tailnet:22` with a range is rejected rather than
  silently reinterpreted.
- **One role list governs the whole range.** Split into several entries if
  different ports need different roles.
- **Ranges are capped at 256 ports**, because each port binds its own
  listener with its own accept loop.

Both forms can appear in one value:

```sh
SSH_UPSTREAMS=2222=box.tailnet:22|ops;2300-2310=deuce.tailnet|ai-dev
```

Two things that scale with the range and are easy to miss: open the **whole
range** on the firewall, and keyscan **every port** into `known_hosts` — the
proxy verifies each `host:port` it dials, so scanning only the first port
produces failures on every other port that look like a broken forwarder.

```sh
for port in $(seq 2300 2310); do
  ssh-keyscan -p "$port" deuce.tailnet >> /var/lib/forge-proxy/ssh/known_hosts
done
```

### Applications behind the bastion

A shell box is not the only thing the bastion can front. An application
that speaks SSH itself (forge-bbs) can sit behind it too, which is how such
an app is reached when its own host has no public SSH port. Two additions
to the `SSH_UPSTREAMS` grammar exist for this:

```sh
SSH_UPSTREAMS=22=forge-bbs:23234|*|reconnect;2222-2241=deuce|deuce,admin
```

- **`*` as the role list** admits every signed-in member. It must be the
  whole list; `*,admin` is an error.
- **`reconnect`**, in an optional third `|` segment, keeps a member's
  session open when the app restarts. The member's SSH connection ends at
  the proxy, so it survives the upstream one: when the app drops, the proxy
  tells the member, redials once a second for up to two minutes, and starts
  their session again with their terminal at its current size. They see the
  app redraw from its first screen; anything they were typing is lost. A
  restart of forge-proxy itself still disconnects everyone.

Only interactive sessions (ones that asked for a terminal) are started
again, and on a `reconnect` port only sessions are allowed: no port
forwards. Do not put `reconnect` on a shell upstream: a shell that dies
should end the session, not be replaced with an empty one.

What the application has to do:

| | |
|---|---|
| **Trust the proxy's CA** | Accept only user certificates signed by the proxy's CA key (`ssh_ca_public_key` in the proxy's log, or `ca_ed25519_key.pub`). Refuse plain public keys: nothing else should be signing in. |
| **Read who it is** | The certificate's key ID and only principal are the member's email. The extension `forge-fingerprint@forgeut.dev` holds the SHA256 fingerprint of the key the member signed in to the proxy with, so an app that already looks members up with `GET /internal/ssh/identity?fingerprint=...` keeps doing that, with the fingerprint from the extension instead of from the connection. |
| **Check the certificate at sign-in only** | It is valid for two minutes, enough for the handshake. |
| **Ask for a reconnect when restarting** | End each session with exit status **75**. The proxy reconnects on that, and on a connection that drops with no exit status at all (a crash). Any other exit status means the member left, and ends their session. |
| **Leave enrollment to the proxy** | A member with an unknown key gets the sign-in link from the proxy, before the app is ever dialed. The app does not need `POST /internal/ssh/enroll`. |
| **Stay off the internet** | Reachable only from the proxy (tailnet ACL: `tag:forge-proxy` to the app's SSH port). |

What changes for members: the host key they see is forge-proxy's, not the
app's, and the app sees the proxy's address, not theirs. The app's own host
key goes in the proxy's `known_hosts` like any other upstream's.

### First-time enrollment

Users register a key by connecting once with stock `ssh`:

```sh
ssh deuce.forgeut.dev -p 2222
```

The proxy does not recognise the key, so it prints a one-time enrollment
URL bound to that key's fingerprint and waits. The user opens the link,
signs in if they are not signed in already (with Slack, or with LinkKeys
where [that is on](#signing-in-with-linkkeys-alone)), checks the
fingerprint, and presses **Register this key**. The waiting `ssh` then
carries on by itself, signed in. Subsequent connections authenticate
normally, and VSCode Remote SSH works from then on.

The connection waits up to five minutes. After that, or if too many
connections are already waiting, it ends, and the user runs `ssh` again
once the key is registered; the link itself is good for ten minutes.

Two things keep this from being a way in:

- A link is made only for a key the client has signed with on that
  connection. Naming somebody's public key, which is no secret, gets
  neither a link nor a wait. The cost is one signature for each
  unregistered key a client offers before a registered one: a tap, for a
  key on a security token.
- Opening the link registers nothing. Only the button does, on the page
  that shows the fingerprint, to the member who is signed in. A link
  somebody sends you cannot put their key on your account unless you
  press it.

**Do the first connection with stock `ssh`, not VSCode.** The enrollment
prompt arrives as a keyboard-interactive challenge, and VSCode's SSH client
does not display those reliably — the user would see a failed connection
with no URL.

### Verification run-book (first deploy)

There is no automated end-to-end test for VSCode Remote SSH. Walk this once
after the first deploy:

1. Enroll a key per the flow above; confirm `ssh_enroll_completed` appears
   in the logs.
2. `ssh deuce.forgeut.dev -p 2222` — confirm you land on the upstream as the
   right local user, and that `ssh_session_opened` logs with your email.
3. Run something that writes to stderr (`ls /nonexistent`) and confirm the
   error text reaches your terminal.
4. `sftp -P 2222 deuce.forgeut.dev`, then `put` and `get` a small file.
5. Connect with VSCode Remote SSH; confirm the server installs and a folder
   opens.
6. Open a terminal in VSCode, resize the pane, and confirm the shell
   reflows.
7. Disconnect and confirm `ssh_session_closed` logs.

### SSH service API: apps that run their own SSH server

Some Forge apps are SSH servers themselves (forge-bbs is the first). They do
not sit behind the bastion above. Members connect to the app directly, and
the app uses the proxy as its identity provider through two endpoints on the
auth host:

| Endpoint | Purpose |
| --- | --- |
| `GET /internal/ssh/identity?fingerprint=SHA256:…` | Who owns this key? `200` with the member, or `404 {"error":"unknown_key"}`. |
| `POST /internal/ssh/enroll` with `{"public_key":"ssh-ed25519 AAAA…"}` | Start linking a new key. `201` with `enroll_url`, `fingerprint` and `expires_in`, or `409 {"error":"already_registered"}`. |

Both require `Authorization: Bearer <token>`, where the token is one of the
`SSH_SERVICE_TOKENS` entries:

```sh
SSH_SERVICE_TOKENS=bbs=$(openssl rand -hex 32)
```

The flow, from the member's side:

1. They SSH to the app with a key the proxy has never seen.
2. The app calls `enroll` and shows them the `enroll_url`. It is the same
   one-time, ten-minute link the bastion prints, served by the same pages.
3. They open it, check the fingerprint, and sign in with Slack. The key is
   now bound to their account.
4. The app, which has been polling `identity`, gets a `200` and lets them in.
   Every later connection is one `identity` call.

A successful `identity` response carries the same facts as the `X-Forge-*`
headers:

```json
{"user_id":42,"email":"alice@example.com","name":"Alice","avatar_url":"https://…",
 "slack_user_id":"U0R7G…","slack_team_id":"T0R7G…","roles":["admin"]}
```

What an app must do, and what the proxy does not do for it:

- **Verify key possession.** The proxy only reports what `ssh_keys` says
  about a fingerprint. The app must have completed SSH public-key
  authentication for that exact key before asking, and must send `enroll`
  the key the client proved it holds, never one it was merely told about.
- **Look up on every connection, and do not cache across them.** That is
  what makes `ssh-remove-key` (below) take effect on the app's next
  connection.
- **Keep the token off the member's side.** It goes in the app's env file
  and travels only between the app and the proxy. Prefer calling the proxy
  over the tailnet, with the `Host` header set to the auth host.

Keys enrolled through an app land in the same `ssh_keys` table as keys
enrolled through the bastion, so a key linked for forge-bbs also
authenticates to any bastion port the member's roles allow, and the reverse.

### Off-boarding a user (SSH)

The HTTP `force-logout` above does not touch SSH. To revoke SSH access:

```sh
# 1. List the user's registered keys.
docker exec forge-proxy forge-proxy admin ssh-list-keys user@example.com

# 2. Remove each fingerprint. This blocks all future connections.
docker exec forge-proxy forge-proxy admin ssh-remove-key SHA256:...

# 3. Drop sessions that are still open.
docker restart forge-proxy
```

Step 3 is a restart because `ssh-remove-key` prevents *future*
authentication but does not reach connections that are already established.
Those live in the running server's memory, and `admin` runs as a separate
process with no channel to it — `ssh-force-logout` exists but reports this
rather than pretending to work. Restarting is the only way to drop live SSH
sessions today.

### Rotating the SSH CA key

The CA signs the short-lived certificates the proxy presents upstream.
Rotate without downtime by trusting both keys during the swap:

1. Generate the new CA key at a new path:
   ```sh
   ssh-keygen -t ed25519 -N "" -f /var/lib/forge-proxy/ssh/ca_ed25519_key.new
   ```
2. Append the **new** public key to every upstream's `TrustedUserCAKeys`
   file, keeping the old one. Reload sshd on each. Both CAs are now trusted.
3. Point `SSH_CA_KEY_PATH` at the new key and restart the proxy.
4. Confirm connections still work through every configured port.
5. Remove the old public key from each upstream's `TrustedUserCAKeys` and
   reload sshd.

Doing step 3 before step 2 locks every user out until the upstreams catch
up, since certificates signed by the new CA would be rejected everywhere.

---

## App sign-in: apps that are not a browser

A desktop or phone app that shows a Forge site in a window of its own
cannot run the Slack sign-in itself: Slack and Google refuse to sign anyone
in from an embedded web view. Such an app sends the member to their own
browser and takes the result back. forge-bbs's desktop app is the first.

It is off until `APP_SIGNIN_CLIENTS` lists at least one app:

```text
APP_SIGNIN_CLIENTS=Forge BBS=forgebbs://signed-in
```

Entries are `name=uri`, separated by semicolons. The name is shown to the
member. The URI is where the app is handed its one-time code; it must be in
a scheme of the app's own (not `http` or `https`), and a code is never sent
anywhere else.

The exchange, on the auth host:

| | |
|---|---|
| `GET /auth/app/start?redirect_uri=…&code_challenge=…&state=…` | Where the app sends the browser. `code_challenge` is the SHA-256, base64url without padding, of a random `code_verifier` the app keeps. A browser that is not signed in goes through the ordinary sign-in and comes back. A signed-in one is shown who it is signed in as and a Continue button. |
| `POST /auth/app/start` | The button. Answers with a page that opens `redirect_uri?code=…&state=…`. The code lasts two minutes and is spent once. |
| `POST /auth/app/token` | The app spending the code: a form with `code` and `code_verifier`. With `return_to` (a Forge site) the answer sets the session cookie and redirects there, for an app whose window is a web view and posts the form from it. Without it the answer is JSON, `{"session": "…", "expires_at": "…"}`, for an app that sends the cookie itself. Limited to 10 a minute per address. |

This is OAuth's authorization code flow with PKCE (RFC 7636, RFC 8252), cut
down to one proxy and one kind of session. What it rests on:

- Only a listed `redirect_uri` is ever sent a code.
- The code is useless without the verifier, which never leaves the app, so
  another program that claims the same link scheme cannot spend it.
- The member presses a button each time. A program on their computer could
  otherwise run the exchange silently off the session in their browser.
- The app gets a session of its own, an ordinary one: [force-logout](#force-logout)
  ends it with the member's others, and signing out of the app or the
  browser leaves the other signed in.

## LinkKeys human check

A second gate, for the apps that ask for it. Slack still signs members in
and roles still decide who reaches an app. An app with the `human` option
also needs the member to be vouched for as a human, by a person Forge
trusts, in [LinkKeys](https://github.com/catalystcommunity/linkkeys).

The proxy does not decide who is human. Forge's LinkKeys domain does, from
its endorsement graph: its admins name seed accounts, people vouch for
people, and a path from a seed makes a human. The proxy is an application
of that domain. It gets a signed `is_human` claim good for at most five
minutes and a ticket that renews it for a day, and it enforces what they
say. It never sees the graph.

### Setup

1. **The LinkKeys server.** Forge's combined IDP and RP on `forgeutah.tech`
   (`https://linkkeys.forgeutah.tech`, RP address
   `linkkeys.forgeutah.tech:4987`) must run LinkKeys 0.18.7 or later, with
   `ENABLE_HUMAN_ENDORSEMENTS` and `ENABLE_TRUST_ADMIN` on. Seeds and the
   trust policy are set there, under **Human trust**; see LinkKeys'
   `docs/social-trust.md`.
2. **An application for the proxy.** In **Admin > Applications** on that
   server, create an application for Forge Proxy alone (application ID
   `forge-proxy`, say), then open **Manage application and tokens** and
   select **Grant API access**. Without that the server answers every call
   with `Forbidden`. Save the token it shows: it is shown once. Anything
   else holding the token can pass for the proxy, so do not share the
   application with another app.

   The token is the account's ID, a dot and 43 characters, 80 in all. The
   proxy reads the account ID from it, so the application ID is the only
   other thing to note.
3. **The pins.** The server must prove one of the domain's signing keys on
   every connection before the proxy sends it anything, the token included.
   By default the proxy reads which keys those are from the `fp=` values of
   the domain's TXT record, as every LinkKeys peer does, re-reads them
   every ten minutes, and follows a key rotation by itself:

   ```sh
   dig +short TXT _linkkeys.forgeutah.tech
   ```

   That makes the domain's DNS part of what the proxy trusts: whoever can
   answer that lookup and the connection to the server can receive the
   token. To take DNS out of it, set `LINKKEYS_RP_FINGERPRINTS` to the
   values, confirmed with the server's operator. They are then fixed, and
   must be updated at every rotation; until they are, every check answers
   503.
4. **The environment.**

   ```text
   LINKKEYS_RP_ADDR=linkkeys.forgeutah.tech:4987
   LINKKEYS_RP_DOMAIN=forgeutah.tech
   LINKKEYS_RP_API_KEY=<the application's token>
   LINKKEYS_APP_ID=<the application's ID>
   ```

   The proxy needs outbound TCP to `LINKKEYS_RP_ADDR`. Nothing new is
   exposed inbound: the check's pages are on the auth host.
5. **The apps.** Add `human` as a third segment of an `UPSTREAMS` entry.
   Use `*` for the role list when the app has no role restriction:

   ```text
   UPSTREAMS=deuce.forgeutah.tech=http://deuce:8080|ai-dev|human;wiki.forgeutah.tech=http://wiki:8080|*|human
   ```

   Try it on a staging host first. A member who lacks the role is refused
   as before, and is never sent through the check.

### What a member sees

The first request to a `human` app in a session goes to the auth host,
which sends the member to their LinkKeys home domain to sign in. A member
whose account is elsewhere (say `catalystlinkkeys.com`) is asked for it
once, as `name@domain`; their home domain sends Forge the path of
endorsements, with their permission.

The first time, the member is then shown the LinkKeys account they signed
in to and asked to link it to their Forge account. That link is permanent.
From then on no other LinkKeys account counts for that member, and that
account counts for no other member. Nothing is matched by email or name.

After that the app opens. The check repeats once a day per session.

A member nobody trusted has vouched for gets a page saying so. They need a
Forge member who knows them to vouch for them in LinkKeys (**Vouch**, with
**Let other sites see** when the two are on different domains).

### What is enforced

| When | Answer |
|---|---|
| The session holds a decision that has not run out | The request goes upstream. |
| The decision ran out and the ticket has not | The proxy asks the RP server to renew it, then decides. A decision is used for five minutes at most, whatever expiry it carries. |
| The RP domain no longer vouches for the member | 403. Nothing goes upstream. If the domain's admins lift the exclusion, the next request passes without another sign-in. |
| The RP server cannot be reached or fails | 503. A decision that ran out is never used in place of an answer. |
| No decision, or the ticket ran out (24 hours) | A page load is sent through the check. Any other request gets 403, since a script's request cannot be walked through a sign-in. |

A decision is accepted only when the RP domain itself signed it. A member's
home domain calling them human is not enough. The decision and ticket live
with the session and are deleted with it: sign-out, expiry and
[force-logout](#force-logout) all end them. The ticket never reaches a
browser, a log or an upstream app, and upstream apps receive no new
headers.

A change in the graph reaches the proxy at the next renewal, so within
five minutes. The RP domain checks its own graph; a change on another
domain does not travel on its own, so cut a path with an exclusion on
Forge's domain.

The check covers HTTP requests only. It cannot end a connection that is
already open (a WebSocket, a long download), and it does not apply to the
[SSH proxy](#ssh-proxy) or to [app sign-in](#app-sign-in-apps-that-are-not-a-browser).

### Signing in with LinkKeys alone

By default LinkKeys is only the extra check above, and Slack is the only
way to get a session. Set `LINKKEYS_SIGN_IN=1` and the sign-in page also
offers **Continue with LinkKeys**: a person enters their LinkKeys account
as `name@domain`, signs in at their home domain, and comes back signed in.
No Slack account is involved.

Who gets in is decided by the same thing as the human check: Forge's
LinkKeys domain must vouch for the account as human. Being in the Slack
workspace admits a person on the Slack path; a path from one of Forge's
seeds admits them on this one. A LinkKeys account that nobody Forge trusts
has vouched for gets no session, whatever its home domain says about it.

What the member is, afterwards:

- **Someone who linked this account for the human check** signs in as that
  same member: same ID, roles and Slack profile.
- **Anyone else** becomes a new member, known by the LinkKeys account alone.
  They start with no roles. `X-Forge-Name` is the display name their home
  domain gave. `X-Forge-Email` is the address that domain verified, left
  empty if it verified none or if another member already has that address.
  `X-Forge-Slack-User-Id`, `X-Forge-Slack-Team-Id` and `X-Forge-Avatar` are
  empty. Check that each upstream app copes with that before turning this
  on: forge-bbs, for one, refuses everyone without the team ID when its own
  `SlackTeamID` setting is on.

A new session starts out holding the human decision the sign-in earned, so
`human` apps open without a second trip.

The sign-in page remembers the account a browser last signed in with and
starts the box out holding it. Only a sign-in that worked is remembered.
The account is kept for a year in a cookie, `__Host-forge_lk_account`, that
only the auth host receives and no script can read; the page gets the name
from `/auth/me`. Signing out does not forget it, so on a shared computer the
next person sees the last one's account name in the box. The name gets
nobody in.

Things to know before turning it on:

- **The vouching is checked at sign-in**, as Slack membership is. Apps
  without `human` stay open to the member until the session ends, even if
  Forge excludes them from the graph the next minute. To cut someone off:
  exclude them on Forge's LinkKeys domain, which stops new sign-ins and
  `human` apps, then `forge-proxy admin force-logout`.
- **The same person can end up as two members**, one from each way in, if
  they sign in with LinkKeys first and Slack later, or use Slack without
  ever linking. The two are not merged. Linking from a Slack session first
  (open any `human` app) avoids it.
- **The admin commands take a member's ID** wherever they take an email
  (`forge-proxy admin set-roles 57 ai-dev`), since a member from this path
  may have no email on file. `list-users` shows the ID.
- **The email is only as good as the home domain.** It is what that
  domain says it verified. Keep using `X-Forge-User-Id` as the key.

### Changing a member's linked account

A member cannot unlink their own account: one who could might borrow an
account somebody else was vouched for. An operator can:

```sh
forge-proxy admin linkkeys-show alice@example.com
forge-proxy admin linkkeys-unlink alice@example.com
```

Unlinking also ends the decision of each of the member's sessions. Their
next request to a `human` app goes through the check and can link another
account.

## Slack guest audit

Slack's OIDC payload does not distinguish guest accounts from full
workspace members. The workspace admin must audit the guest list
periodically and remove anyone who shouldn't have continued access (which
triggers the off-boarding step above).

A future bot-install upgrade (deferred — would add a `users.info` API
dependency) can filter guests automatically. Until then, this is a manual
responsibility.

---

## Rotating the proxy secret

The same `PROXY_SECRET` value must be configured on the proxy and on every
upstream app. Rotation is a coordinated redeploy:

1. Generate a new secret: `openssl rand -hex 32`.
2. Update the env var on every upstream app and redeploy them. (If the
   apps support a comma-separated `current,previous` list — recommended in
   the Upstream-App Contract — they can accept both values during the
   window, making the rotation staged rather than synchronous.)
3. Update `PROXY_SECRET` on the proxy and redeploy.
4. Once every app is redeployed, drop the old value from any app that
   accepts both.

This is acceptable at v1's two-app scale. If the upstream count grows past
5, revisit by either adding the dual-secret path on the proxy side as well
or moving to short-lived asymmetric signatures.

---

## Off-host backup (optional: Litestream + Cloudflare R2)

The default deploy has no off-host backup — your data lives wherever your
persistent disk lives. If you need point-in-time recovery, continuous
replication, or protection against disk failure, the standard answer is
[Litestream](https://litestream.io/) streaming the SQLite WAL to a
Cloudflare R2 bucket as a sidecar process.

Skip this section if you're fine with disk-level snapshots (or no backup
at all) for now.

### Set up the R2 bucket

1. Create a bucket (e.g. `forge-proxy-backups`).
2. Generate a **write-only** R2 credential for the proxy: `PutObject`
   only, no `GetObject` or `ListBucket`. This is what Litestream uses.
3. Generate a separate **read-only** credential for operator-initiated
   restore. Store it in a password manager — do NOT deploy it to the VM.
4. Enable bucket access logging and configure an alert on unexpected
   `GetObject` calls (the read-only credential is the only legitimate
   reader). Any other read triggers the
   [bucket-compromise incident response](#incident-response-backup-bucket-compromise)
   below.

### Run the Litestream sidecar

Set the R2 env vars in `/etc/forge-r2.env`
(`R2_ACCOUNT_ID`, `R2_BUCKET`, `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY`).
The repo's `litestream.yml` consumes them via env-var substitution.

```sh
docker run -d \
  --name forge-litestream \
  --restart=unless-stopped \
  -v /data:/data \
  -v /etc/litestream.yml:/etc/litestream.yml:ro \
  --env-file /etc/forge-r2.env \
  litestream/litestream:latest \
  replicate -config /etc/litestream.yml
```

The sidecar shares the `/data` volume with the proxy container — that's
how it sees the SQLite file and its WAL.

### Restore

```sh
litestream restore -o /data/forge.db \
  s3://${R2_BUCKET}/forge.db
```

(With `LITESTREAM_ACCESS_KEY_ID` / `LITESTREAM_SECRET_ACCESS_KEY` set to
the **read-only** restore credential — never the proxy's write-only one.)

Verify the restored DB by row equivalence, NOT byte-identity (Litestream
replicates WAL frames; page layout may differ):

```sh
sqlite3 /data/forge.db 'SELECT COUNT(*) FROM users;'
sqlite3 /data/forge.db 'SELECT COUNT(*) FROM sessions;'
```

After a restore, every active session continues to work (their IDs are in
the restored sessions table). If the restore is part of recovering from a
bucket compromise, force-logout-all *before* serving traffic from the
restored DB.

---

## Force-logout

```sh
# Single user (off-boarding):
docker exec forge-proxy forge-proxy admin force-logout user@example.com

# Everyone (incident response):
docker exec forge-proxy forge-proxy admin force-logout-all
```

Both subcommands are idempotent — re-running on an already-empty target is
a no-op that prints a 0-row deletion.

---

## Incident response: backup-bucket compromise

*Applies only if you're running the optional Litestream + R2 backup. If
you have no off-host backup, skip this section — there's no bucket to
compromise.*

The R2 bucket contains the entire SQLite database, including the active
sessions table. **Any unauthorized read of the bucket grants temporary
impersonation of every active session.** Bucket access logging + the
unexpected-GetObject alert is the detection mechanism.

When the alert fires:

1. **Immediately** run `forge-proxy admin force-logout-all` to invalidate
   every session ID. This is the only response that revokes the
   impersonation window.
2. **Notify users.** The bucket also contains every user's email, Slack
   user ID, display name, and avatar URL — a privacy disclosure separate
   from session theft. The exact notification text and audience are the
   workspace admin's call; document the incident in the team's
   communication channel either way.
3. **Rotate the Litestream R2 credential.** The compromise vector may be
   the write-only credential being leaked into a credential dump; rotate
   it as a precaution.

---

## Disk-usage monitoring

The `sessions` table grows with active usage; the persistent disk is
finite. The hourly sweeper goroutine deletes expired session rows to bound
growth, but operator responsibility includes:

- Monitoring `/data` free space (any standard host metric works).
- Alerting when free space drops below ~20% (gives time to act before the
  disk fills).

Disk-full does NOT break inbound requests immediately: `Touch` failures
(disk-full or other write errors) are logged but the request continues to
serve. Once the disk is genuinely full, new sign-in writes (OIDC upsert,
session insert) start failing — that's the user-visible breaking point.

---

## HSTS preload submission

Once `auth.forgeutah.tech` (and the app subdomains) are stable, submit the
apex domain to <https://hstspreload.org/>. This hard-codes HTTPS-only in
browsers and removes the first-connection downgrade window. The proxy
already sends `Strict-Transport-Security` on every response — preload
submission is the next step that makes the header effective on the very
first visit.

This is a one-time operational step; track it in the deployment ticket.

---

## Cross-tab login note

A user who opens the login flow in two tabs sees the second tab succeed
and the first tab land on `?error=auth_failed`. This is a documented
consequence of the single-value pre-auth cookie (state + nonce + return_to
all pinned to one cookie), not a bug. Operators should expect occasional
"I got an `auth_failed` error" support questions; the resolution is "try
again in the same tab."

---

## Tailscale auth-key renewal

OAuth-client auth keys have a configurable expiry (default 90 days). The
VM's `tailscale up` reconnect will start failing once the key expires;
calendar-reminder the renewal at the 60-day mark.

A re-issued key carries the same `tag:forge-proxy` tag and slots in as a
drop-in replacement.

---

## Limitations and known issues

- **Single-VM blast radius.** The proxy is the front door for every
  `*.forgeutah.tech` app. A VM outage takes them all down simultaneously.
  HA is deferred; operator monitors `/healthz` externally.
- **Slack guests get baseline access.** OIDC can't distinguish them;
  periodic workspace audit is the gap-filler. (See
  [Slack guest audit](#slack-guest-audit).)
- **`@handle` field absent from forwarded headers.** Requires a Slack bot
  install — deferred. `X-Forge-Name` covers display labeling; deep-links
  use `X-Forge-Slack-User-Id`.
- **Babel-standalone CDN cold-load latency on the login page.** The login
  page transpiles JSX in the browser to keep the Go repo free of a JS
  toolchain. Cold loads include a one-time CDN fetch; subsequent loads
  are cached. Esbuild bundling is deferred.
