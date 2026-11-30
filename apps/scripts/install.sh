#!/bin/sh
# Wraps a built app bundle into a disk image beside an Applications link and opens it (not in CI),
# so Finder offers to install the app (drag it into Applications). Gradle's own disk-image task
# opens a Finder window of its own while it lays the image out, so `make` builds the bundle only.
#
#   install.sh <app bundle> <disk image>
set -eu
app="$1"
dmg="$2"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
ditto "$app" "$stage/$(basename "$app")"
ln -s /Applications "$stage/Applications"
hdiutil create -quiet -ov -fs HFS+ -format UDZO -volname "$(basename "$app" .app)" -srcfolder "$stage" "$dmg"
[ -n "${CI:-}" ] || open "$dmg"
