#!/bin/bash
# Hace Bitoxide.app para los dos tipos de Mac y lo mete en un .zip. No sube nada.
# Hay que lanzarlo en un Mac. Uso: paquetes/mac/hacer.sh [carpeta de destino]
set -euo pipefail
cd "$(dirname "$0")/../.."
version=$(sed -n 's/^version = "\(.*\)"/\1/p' app/Cargo.toml | head -1)
destino=${1:-programa/publicar/$version}
compilado=${CARGO_TARGET_DIR:-$PWD/app/target}
mkdir -p "$destino"

export MACOSX_DEPLOYMENT_TARGET=11.0
# Que dentro del programa no quede el nombre de quien lo compila.
export RUSTFLAGS="--remap-path-prefix=$HOME=/casa"
partes=()
for cual in aarch64 x86_64; do
    # Dentro de app/, que es donde esta fijada la version de Rust.
    (cd app && rustup target add "$cual-apple-darwin" && CARGO_TARGET_DIR=$compilado cargo build --release --locked --target "$cual-apple-darwin")
    partes+=("$compilado/$cual-apple-darwin/release/app")
done

obra=$(mktemp -d)
trap 'rm -rf "$obra"' EXIT
dentro=$obra/Bitoxide.app/Contents
mkdir -p "$dentro/MacOS" "$dentro/Resources" "$obra/bitoxide.iconset"
lipo -create -output "$dentro/MacOS/bitoxide" "${partes[@]}"
sed "s/VERSION/$version/" paquetes/mac/Info.plist > "$dentro/Info.plist"
for t in 16 32 128 256 512; do
    sips -z $t $t arte/bitoxide-icono.png --out "$obra/bitoxide.iconset/icon_${t}x$t.png" >/dev/null
done
iconutil -c icns -o "$dentro/Resources/bitoxide.icns" "$obra/bitoxide.iconset"
cp LICENSE THIRD-PARTY-LICENSES.txt "$dentro/Resources/"
# Sin certificado de Apple: con esta firma se puede abrir, pero macOS avisa la primera vez.
codesign --force --sign - "$obra/Bitoxide.app"
codesign --verify --strict "$obra/Bitoxide.app"
ditto -c -k --keepParent "$obra/Bitoxide.app" "$destino/bitoxide-macos.zip"
ls -l "$destino"
