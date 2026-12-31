#!/bin/bash
# Makes Bitoxide.app for both kinds of Mac and puts it in a .zip. It uploads nothing.
# It must run on a Mac. Usage: packaging/macos/build.sh [destination folder]
set -euo pipefail
cd "$(dirname "$0")/../.."
version=$(sed -n 's/^version = "\(.*\)"/\1/p' app/Cargo.toml | head -1)
destination=${1:-dist/$version}
target=${CARGO_TARGET_DIR:-$PWD/app/target}
mkdir -p "$destination"

export MACOSX_DEPLOYMENT_TARGET=11.0
# So that the name of whoever builds it is not left inside the program.
export RUSTFLAGS="--remap-path-prefix=$HOME=/home"
parts=()
for arch in aarch64 x86_64; do
    # Inside app/, where the Rust version is pinned.
    (cd app && rustup target add "$arch-apple-darwin" && CARGO_TARGET_DIR=$target cargo build --release --locked --target "$arch-apple-darwin")
    parts+=("$target/$arch-apple-darwin/release/bitoxide")
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
contents=$work/Bitoxide.app/Contents
mkdir -p "$contents/MacOS" "$contents/Resources" "$work/bitoxide.iconset"
lipo -create -output "$contents/MacOS/bitoxide" "${parts[@]}"
sed "s/VERSION/$version/" packaging/macos/Info.plist > "$contents/Info.plist"
for t in 16 32 128 256 512; do
    sips -z $t $t assets/bitoxide-icon.png --out "$work/bitoxide.iconset/icon_${t}x$t.png" >/dev/null
done
iconutil -c icns -o "$contents/Resources/bitoxide.icns" "$work/bitoxide.iconset"
cp LICENSE THIRD-PARTY-LICENSES.txt "$contents/Resources/"
# No Apple certificate: signed this way it can be opened, but macOS warns the first time.
codesign --force --sign - "$work/Bitoxide.app"
codesign --verify --strict "$work/Bitoxide.app"
ditto -c -k --keepParent "$work/Bitoxide.app" "$destination/bitoxide-macos.zip"
ls -l "$destination"
