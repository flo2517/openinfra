#!/bin/sh
# Refuses a build that would carry a test stack's shortened clocks
# (`fast-governance`, `fast-challenges`), however the feature got enabled: asked
# for, a default, or switched on by another crate. The arguments go to
# `cargo tree` and name what is built. Run from blockchain/.
#
# Exit 3: a test clock would be in the build.
set -eu
tree="$(cargo tree --locked --prefix none -f '{p}|{f}' "$@")"
if found="$(printf '%s\n' "$tree" | grep -E '[|,]fast-(governance|challenges)(,| |$)')"; then
    printf '%s\n' "$found" | sort -u >&2
    echo "test clocks are enabled: they are for test stacks only" >&2
    exit 3
fi
