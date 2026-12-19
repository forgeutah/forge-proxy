#!/bin/sh
# Entrypoint of the Fly.io image (Dockerfile.fly). Before starting
# forge-proxy it:
#   1. moves files waiting in /data/import into place (deploy/FLY.md,
#      "Moving from the exe.dev VM");
#   2. joins the tailnet, so upstream names like "deuce" resolve and route.
set -eu

DATA=/data
mkdir -p "$DATA/ssh" "$DATA/tailscale"
chmod 700 "$DATA/ssh" "$DATA/tailscale"

# --- 1. One-time import -----------------------------------------------------
# The database cannot be swapped while the proxy has it open, so uploads go
# to /data/import and are moved here, before the proxy starts.
if [ -d "$DATA/import" ]; then
  if [ -f "$DATA/import/forge.db" ]; then
    echo "fly-entrypoint: importing forge.db"
    rm -f "$DATA/forge.db-wal" "$DATA/forge.db-shm"
    mv "$DATA/import/forge.db" "$DATA/forge.db"
  fi
  for f in host_ed25519_key ca_ed25519_key known_hosts; do
    if [ -f "$DATA/import/$f" ]; then
      echo "fly-entrypoint: importing ssh/$f"
      mv "$DATA/import/$f" "$DATA/ssh/$f"
      # A .pub beside it belongs to the key this one replaces.
      rm -f "$DATA/ssh/$f.pub"
    fi
  done
  rmdir "$DATA/import" 2>/dev/null || echo "fly-entrypoint: /data/import has files that were not imported"
fi
[ -f "$DATA/forge.db" ] && chmod 600 "$DATA/forge.db"
for f in host_ed25519_key ca_ed25519_key; do
  [ -f "$DATA/ssh/$f" ] || continue
  chmod 600 "$DATA/ssh/$f"
  # Keep the .pub in step with the private key: operators read the CA's
  # public half from it.
  if pub=$(ssh-keygen -y -f "$DATA/ssh/$f" 2>/dev/null); then
    [ "$(cat "$DATA/ssh/$f.pub" 2>/dev/null)" = "$pub" ] || echo "$pub" > "$DATA/ssh/$f.pub"
  fi
done

# The proxy refuses to start without a known_hosts file. An empty one is
# safe: it trusts no upstream, so every SSH forward fails until the
# operator adds host keys.
if [ -n "${SSH_KNOWN_HOSTS_PATH:-}" ] && [ ! -e "$SSH_KNOWN_HOSTS_PATH" ]; then
  echo "fly-entrypoint: creating empty $SSH_KNOWN_HOSTS_PATH"
  : > "$SSH_KNOWN_HOSTS_PATH"
fi

# --- 2. Tailscale -----------------------------------------------------------
# The node state is on the volume, so the machine keeps its tailnet identity
# across deploys and TS_AUTHKEY is only used the first time.
if [ -n "${TS_AUTHKEY:-}" ]; then
  mkdir -p /var/run/tailscale
  tailscaled --statedir="$DATA/tailscale" --socket=/var/run/tailscale/tailscaled.sock &

  i=0
  while [ ! -S /var/run/tailscale/tailscaled.sock ] && [ "$i" -lt 50 ]; do
    i=$((i + 1))
    sleep 0.2
  done

  # A tailnet problem must not take sign-in down with it: on failure the
  # proxy still starts, upstream requests answer 502, and tailscaled keeps
  # retrying in the background.
  if tailscale up \
      --authkey="$TS_AUTHKEY" \
      --hostname="${TS_HOSTNAME:-forge-proxy-fly}" \
      ${TS_TAGS:+--advertise-tags="$TS_TAGS"} \
      --timeout=30s; then
    echo "fly-entrypoint: tailscale up as $(tailscale ip -4 2>/dev/null || echo '?')"
  else
    echo "fly-entrypoint: WARNING: tailscale up failed; upstreams will be unreachable until it connects"
  fi
else
  echo "fly-entrypoint: WARNING: TS_AUTHKEY is not set; not joining the tailnet"
fi

exec /usr/local/bin/forge-proxy "$@"
