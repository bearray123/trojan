#!/bin/sh
set -eu
# A local compiler must already exist; checking this gate must not install one.
export GOTOOLCHAIN=local
release_go_version=$(go env GOVERSION)
case "$release_go_version" in
 go1.26.*) release_go_patch=${release_go_version#go1.26.}; release_go_minimum=10 ;;
 go1.27.*) release_go_patch=${release_go_version#go1.27.}; release_go_minimum=3 ;;
 *) echo "Release blocked: select a maintained Go patch version and update this policy ($release_go_version)." >&2; exit 2 ;;
esac
case "$release_go_patch" in ''|*[!0-9]*) echo 'Release blocked: stable Go version required.' >&2; exit 2 ;; esac
if [ "$release_go_patch" -lt "$release_go_minimum" ]; then
 echo "Release blocked: $release_go_version lacks required security patches." >&2
 exit 2
fi
echo "Release toolchain accepted: $release_go_version"
