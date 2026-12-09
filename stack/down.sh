#!/usr/bin/env bash
# Stops and removes the stack's containers and network — deliberately
# WITHOUT -v: the named volumes (the databases, the JetStream state, the
# object store) survive, so a down/up cycle loses nothing. Destroying the
# data is a separate, explicit gesture (see README, "Destroying the
# stack").
set -euo pipefail

STACK_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$STACK_DIR"

docker compose -f compose.yml down --remove-orphans
