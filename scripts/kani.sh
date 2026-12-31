#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail
cd "$(dirname "$0")/.."

# Use the workflow's pin for local runs. Reject missing or ambiguous references.
workflow=.github/workflows/full.yml
ref=$(awk '$1 == "uses:" && index($2, "jg-byte/actions/kani@") == 1 {print $2}' "$workflow")
if [[ ! $ref =~ ^jg-byte/actions/kani@([0-9a-f]{40})$ ]]; then
    echo "Expected one pinned Kani action in $workflow" >&2
    exit 1
fi

revision=${BASH_REMATCH[1]}
cache="${XDG_CACHE_HOME:-$HOME/.cache}/jg-byte/actions/$revision"
if [[ ! -d "$cache/.git" ]] ||
    [[ $(git -C "$cache" rev-parse --verify HEAD 2>/dev/null) != "$revision" ]]; then
    git init -q "$cache"
    git -C "$cache" fetch -q --depth=1 https://github.com/jg-byte/actions.git "$revision"
    git -C "$cache" checkout -q --detach "$revision"
fi
exec "$cache/kani/run.sh" "$@"
