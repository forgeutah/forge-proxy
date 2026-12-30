# forge-proxy on Fly.io

forge-proxy runs as one Fly machine with one volume. Fly's proxy terminates
TLS for the web side (`auth.forgeut.dev` and every app host) and passes the
SSH ports through as raw TCP, so forge-proxy is the SSH endpoint and its
host key is the one members see. The machine joins the tailnet as
`tag:iap` to reach the upstream apps. (The README calls this tag
`tag:forge-proxy`; in the Forge Utah tailnet it is `tag:iap`, and the apps
are `tag:iap-client`.)

The files: `fly.toml` and `Dockerfile.fly` at the top of the repo, and
`deploy/fly-entrypoint.sh`. The rest of the README still applies; this page
covers only what is different on Fly.

## What you need first

- **The current environment file** from the exe.dev VM
  (`/etc/forge-proxy.env`), copied to your machine as `forge-proxy.env`.
  Delete the copy when you are done: it holds the Slack client secret and
  the proxy secret.
- **A Tailscale auth key** for `tag:iap`, made from the OAuth client
  the VM already uses (README, "Tailscale on the VM"). Use the client secret
  with these parameters, or the node disappears from the tailnet whenever
  the machine restarts:

  ```
  tskey-client-...?ephemeral=false&preauthorized=true
  ```

- **Tailnet ACLs** that let `tag:iap` reach each upstream on its web
  port and, for the SSH proxy, on its SSH port.
- **Cloudflare DNS** access for `forgeut.dev`.

## First deploy

```sh
fly auth login
fly apps create forgeutah-proxy --org forge-utah
fly volumes create forge_proxy_data --region sjc --size 1 --yes
fly ips allocate-v4 --yes                  # dedicated IPv4, billed monthly
fly ips allocate-v6
```

The app is named `forgeutah-proxy` because `forge-proxy` was already taken
on Fly; app names are unique across all of Fly.

Raw TCP on the SSH ports needs the **dedicated** IPv4. A shared one will not
carry it.

Set the secrets. Take only these names from the VM's file; `fly.toml` sets
the paths and addresses, and a secret with the same name would override it:

```sh
grep -E '^(SLACK_CLIENT_ID|SLACK_CLIENT_SECRET|SLACK_TEAM_ID|PROXY_SECRET|UPSTREAMS|SSH_UPSTREAMS|SSH_SERVICE_TOKENS|SESSION_LIFETIME|SESSION_IDLE_TIMEOUT|DEFAULT_LANDING_URL|LOG_LEVEL)=' forge-proxy.env \
  | fly secrets import --stage
fly secrets set --stage TS_AUTHKEY='tskey-client-...?ephemeral=false&preauthorized=true'
```

If `SSH_UPSTREAMS` is not in the VM's file, add it now (README, "SSH
proxy"), for example:

```sh
fly secrets set --stage 'SSH_UPSTREAMS=2222-2241=deuce|ai-dev'
```

Every port in `SSH_UPSTREAMS` needs its own `[[services]]` block in
`fly.toml`, with the same port outside and inside. `fly.toml` ships with
ports 2222 to 2241, the range the VM used.

Deploy:

```sh
fly deploy --ha=false --build-arg VERSION=$(git describe --tags --always --dirty)
fly logs
```

`--ha=false` matters on the first deploy: sessions in progress and the
sign-in rate limits live in memory, so there must be exactly one machine.
Never `fly scale count` above 1.

The log should show:

- `fly-entrypoint: tailscale up as 100.x.y.z`
- `"msg":"forge-proxy listening","addr":":8080"`
- `"msg":"ssh_listener_bound","port":2222, ... "proxy_protocol":true`

## Certificates

Fly needs a certificate for the auth host and for every host in `UPSTREAMS`:

```sh
fly certs add auth.forgeut.dev
fly certs add deuce.forgeut.dev            # repeat for each app host
```

Each command prints an `_acme-challenge` CNAME. Add those in Cloudflare
(**DNS only**, grey cloud) and wait for `fly certs check <host>` to report
the certificate as issued. This gets the certificates ready while the names
still point at the VM, so the switch has no certificate gap.

Check the new proxy before any member can reach it (`fly ips list` has the
address):

```sh
curl -s --resolve auth.forgeut.dev:443:<fly IPv4> https://auth.forgeut.dev/auth/me
```

It prints `{"signed_in":false,"build":{"version":"..."}}` with the version
you deployed.

## Moving from the exe.dev VM

The database holds users, their roles, sessions and enrolled SSH keys.
Without it everyone signs in again, role-gated apps lock everyone out until
roles are granted again, and every SSH key is enrolled again. With it,
members stay signed in across the move.

1. **Stop the proxy on the VM**, so nothing is written after the copy:

   ```sh
   sudo systemctl stop forge-proxy
   ```

   Sign-in and every app are down from here until step 5.

2. **Copy the data to your machine.** From `/var/lib/forge-proxy/` on the VM
   (or the directory `DB_PATH` names), take `forge.db`. If a `forge.db-wal`
   file is still there after the stop, the copy is incomplete: make it with
   `sqlite3 forge.db "VACUUM INTO '/tmp/forge-export.db'"` and take that
   file instead. If the VM ran the SSH proxy, also take
   `ssh/host_ed25519_key`, `ssh/ca_ed25519_key` and `ssh/known_hosts`.

3. **Upload it.** Files in `/data/import` are moved into place the next
   time the machine starts:

   ```sh
   fly ssh console -C "mkdir -p /data/import"
   fly ssh sftp put forge.db /data/import/forge.db
   fly ssh sftp put host_ed25519_key /data/import/host_ed25519_key   # if you have it
   fly ssh sftp put ca_ed25519_key /data/import/ca_ed25519_key       # if you have it
   fly ssh sftp put known_hosts /data/import/known_hosts             # if you have it
   fly apps restart forgeutah-proxy
   fly logs                                # "fly-entrypoint: importing forge.db"
   ```

4. **Check the import.** This lists the users you had on the VM:

   ```sh
   fly ssh console -C "forge-proxy admin list-users"
   ```

5. **Switch DNS.** In Cloudflare, for `auth` and each app host, replace the
   record that points at `forge-proxy.exe.xyz` with an `A` record (the v4
   address from `fly ips list`) and an `AAAA` record (the v6 address), both
   **DNS only** (grey cloud). Cloudflare's proxy does not carry SSH.

6. **Check it** from a browser: open an app, confirm you are still signed
   in, sign out and in again. Then the SSH side, below.

To go back: point the DNS records at `forge-proxy.exe.xyz` again and
`sudo systemctl start forge-proxy` on the VM. Anything that changed on Fly
after step 1 (new users, roles, enrolled keys) is not on the VM.

Once Fly has run for a few days, shut the VM down, remove its node from the
tailnet, and delete the local copies of the database, the keys and
`forge-proxy.env`.

## SSH

Upstream host keys go in `/data/ssh/known_hosts`; the proxy refuses any
upstream that is not in it. The machine can scan them itself, over the
tailnet. Use the host and port exactly as they appear in `SSH_UPSTREAMS`:

```sh
fly ssh console -C 'sh -c "ssh-keyscan -p 22 deuce >> /data/ssh/known_hosts"'
fly apps restart forgeutah-proxy
```

Check the fingerprint against the upstream's own
(`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on that box) before you
rely on it.

The CA public key that each upstream's `TrustedUserCAKeys` needs:

```sh
fly ssh console -C "cat /data/ssh/ca_ed25519_key.pub"
```

If you did not bring `ca_ed25519_key` from the VM, this is a new key and
every upstream needs it installed (README, "SSH proxy", step 3).

Then, from your own machine:

```sh
ssh-keyscan -p 2222 deuce.forgeut.dev | ssh-keygen -lf -   # the host key fingerprint to publish
ssh -p 2222 deuce.forgeut.dev                             # a new key gets the sign-in link
```

To add a port: add it to `SSH_UPSTREAMS` (`fly secrets set --stage`), add a
`[[services]]` block for it to `fly.toml`, scan its host key as above, and
deploy.

## Putting an application behind the bastion

For an app that speaks SSH itself and has no public port of its own
(forge-bbs on an exe.dev VM). README, "Applications behind the bastion",
has what the app must do; this is the proxy's side.

1. Put the app on the tailnet and allow `tag:iap` to reach its SSH
   port.
2. Add its entry to `SSH_UPSTREAMS`, keeping what is already there. The
   port is the one **inside** the machine:

   ```sh
   fly secrets set --stage 'SSH_UPSTREAMS=2022=forge-bbs:23234|*|reconnect;2222-2241=...'
   ```

3. Add a `[[services]]` block for it to `fly.toml`. To give members the
   standard port 22, map it to another port inside (`port = 22`,
   `internal_port = 2022`): Fly's own `fly ssh` service owns port 22 inside
   the machine. forge-bbs is set up this way already.
4. Scan the app's host key and deploy:

   ```sh
   fly ssh console -C 'sh -c "ssh-keyscan -p 23234 forge-bbs >> /data/ssh/known_hosts"'
   fly deploy --build-arg VERSION=$(git describe --tags --always --dirty)
   ```

5. Point the app's name at forge-proxy: in Cloudflare, `bbs` as an `A` and
   an `AAAA` record with forge-proxy's addresses, **DNS only**.

Members who connected to the app directly before will get a host-key
warning once: the key they now see is forge-proxy's.

## Upgrades

Merging to `main` deploys it. The `deploy` workflow
(`.github/workflows/deploy.yml`) runs `go vet` and the tests, then
`fly deploy` from that commit. A failing test stops the deploy. Watch it in
the repository's Actions tab; the same page has a **Run workflow** button
that redeploys `main` without a merge.

The machine is replaced in place: the web side is down for a few seconds
and open SSH sessions are closed. The volume stays, and with it the
database, the keys and the tailnet identity.

Two things follow from every merge being a deploy:

- **Staged secrets go live with the next merge**, whoever merges it. Stage
  a secret (`fly secrets set --stage`) only when it is ready to go out, and
  a setting the new code needs before the code that needs it is merged.
- **Do not remove a secret the running build still needs.** `fly secrets
  unset` without `--stage` restarts the machine at once on the build that
  is running, not on the one about to be merged.

The workflow signs in to Fly with the repository secret `FLY_API_TOKEN`, a
deploy token that can deploy this app and nothing else. To replace it:

```sh
fly tokens create deploy -a forgeutah-proxy --name github-actions \
  | gh secret set FLY_API_TOKEN --repo forgeutah/forge-proxy
fly tokens list -a forgeutah-proxy      # then revoke the old one
```

To deploy by hand all the same, from an up-to-date checkout of `main`
(`git pull` first: a stale checkout deploys a stale build):

```sh
fly deploy --ha=false --build-arg VERSION=$(git describe --tags --always --dirty)
```

## Everyday operations

| Task | Command |
|---|---|
| Logs | `fly logs` |
| Which version is running | `curl -s https://auth.forgeut.dev/auth/me` |
| Admin commands | `fly ssh console -C "forge-proxy admin list-users"` (any `admin` subcommand) |
| Change a secret or a routing table | `fly secrets set NAME=value` (restarts the machine) |
| Change another setting | edit `[env]` in `fly.toml`, then deploy |
| Tailnet state | `fly ssh console -C "tailscale status"` |
| List volume snapshots | `fly volumes snapshots list <volume id>` |

Fly snapshots the volume daily and `fly.toml` keeps them for 14 days. That
replaces the VM's disk as the recovery point; Litestream (README, "Off-host
backup") is not set up here.

## Things to know

- **Client addresses.** Fly's proxy is the TCP peer of every connection.
  `CLIENT_IP_HEADER=Fly-Client-IP` and `SSH_PROXY_PROTOCOL=1` in `fly.toml`
  make forge-proxy use the member's own address instead, which the sign-in
  rate limits depend on: without the first, all members share one
  five-per-minute bucket for sign-in callbacks. `SSH_PROXY_PROTOCOL` and the
  `proxy_proto` handler in `fly.toml` go together. With only one of them no
  one can connect over SSH.
- **Who can claim an address.** Anything that reaches port 8080 or an SSH
  port directly can send its own header. On Fly that is other apps in the
  same organization, over the private network. Keep forge-proxy in an
  organization whose other apps you trust.
- **TLS ends at Fly's edge.** Requests travel from Fly's proxy to the
  machine inside Fly's network as plain HTTP. SSH is encrypted end to end
  between the member and forge-proxy.
- **The tailnet key is used once.** The node's identity is stored on the
  volume, so `TS_AUTHKEY` only matters the first time, or after the volume
  is replaced. If the tailnet is unreachable at start, the proxy starts
  anyway: sign-in works and apps answer 502 until Tailscale connects.
- **Dropped SSH sessions.** Fly restarts its proxies from time to time and
  every deploy closes open sessions. A member who is cut off reconnects.
- **Health checks are in the log.** Fly requests `/healthz` every 15
  seconds and each one is an `http_request` line.
