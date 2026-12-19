#!/bin/sh
# Exercise both sibling checkouts without changing the release dependency graph.
set -eu
unset CDPATH
cd "$(dirname "$0")/.."
export GOWORK=off
go=${GO:-go}
quic=$(cd "${QUIC_GO_DIR:-../quic-go}" && pwd -P)
utls=$(cd "${UTLS_DIR:-../utls}" && pwd -P)
work=$(mktemp -d "${TMPDIR:-/tmp}/moto-forks.XXXXXXXX")
trap 'rm -f "$work/local.mod" "$work/local.sum" && rmdir "$work"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
cp go.mod "$work/local.mod"
cp go.sum "$work/local.sum"
"$go" mod edit -modfile="$work/local.mod" \
    -replace="github.com/apernet/quic-go=$quic" \
    -replace="github.com/refraction-networking/utls=$utls"
command=$1
shift
"$go" "$command" -mod=readonly -modfile="$work/local.mod" "$@"
