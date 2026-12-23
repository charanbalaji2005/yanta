#!/bin/sh
# First start: create /data/hub.toml and the repository key. Subsequent starts: serve.
set -eu
if [ ! -f /data/hub.toml ]; then
  yanta-hub init --data /data --name "${HUB_NAME:-hub}" --listen "0.0.0.0:8440"
  echo "Create publisher tokens with:"
  echo "  docker compose exec hub yanta-hub token --config /data/hub.toml --name NAME --namespace 'prefix-*' --publisher-key /data/keys/NAME.pub"
fi
exec yanta-hub serve --config /data/hub.toml
