#!/bin/bash
# Hace el .deb y el AppImage. No sube nada.
# Compilar en el Ubuntu mas antiguo que se quiera admitir: el programa no abre en uno anterior.
# Uso: paquetes/linux/hacer.sh [carpeta de destino]
set -euo pipefail
cd "$(dirname "$0")/../.."
version=$(sed -n 's/^version = "\(.*\)"/\1/p' app/Cargo.toml | head -1)
destino=${1:-programa/publicar/$version}
compilado=${CARGO_TARGET_DIR:-$PWD/app/target}
nombre=io.github.crazyro6.bitoxide
mkdir -p "$destino"
destino=$(realpath "$destino")

# Que dentro del programa no quede el nombre de quien lo compila.
(cd app && RUSTFLAGS="--remap-path-prefix=$HOME=/casa" CARGO_TARGET_DIR=$compilado cargo build --release --locked)

obra=$(mktemp -d)
trap 'rm -rf "$obra"' EXIT
usr=$obra/usr
install -Dm755 "$compilado/release/app" "$usr/bin/bitoxide"
install -Dm644 -t "$usr/share/applications" "paquetes/linux/$nombre.desktop"
install -Dm644 -t "$usr/share/polkit-1/actions" "paquetes/linux/$nombre.policy"
install -Dm644 arte/bitoxide-icono.svg "$usr/share/icons/hicolor/scalable/apps/$nombre.svg"
install -Dm644 arte/bitoxide-icono.png "$usr/share/icons/hicolor/512x512/apps/$nombre.png"
install -Dm644 LICENSE "$usr/share/doc/bitoxide/copyright"
install -Dm644 -t "$usr/share/doc/bitoxide" THIRD-PARTY-LICENSES.txt

# El paquete de Debian, Ubuntu y parecidos.
glibc=$(objdump -T "$usr/bin/bitoxide" | grep -oP 'GLIBC_\K[0-9.]+' | sort -uV | tail -1)
deb=$obra/deb
mkdir -p "$deb/DEBIAN"
cp -r "$usr" "$deb/usr"
cat > "$deb/DEBIAN/control" <<FIN
Package: bitoxide
Version: $version
Architecture: amd64
Maintainer: crazyro6 <crazyro6@users.noreply.github.com>
Section: utils
Priority: optional
Installed-Size: $(du -sk "$deb/usr" | cut -f1)
Depends: libc6 (>= $glibc), libgcc-s1, libfontconfig1, libudev1, libdbus-1-3, libxkbcommon0, libxkbcommon-x11-0, libx11-6, libx11-xcb1, libxcursor1, libxi6, libwayland-client0, xdg-utils
Recommends: polkitd | policykit-1, gnome-keyring | kwalletmanager | keepassxc, xdg-desktop-portal
Homepage: https://github.com/crazyro6/rustwarden
Description: Unofficial desktop client for Bitwarden
 Password manager for Bitwarden and compatible servers, written in Rust.
 Not affiliated with Bitwarden, Inc.
FIN
dpkg-deb --root-owner-group -Zxz --build "$deb" "$destino/bitoxide_${version}_amd64.deb"

# El AppImage: un solo archivo para los demas. Es un arranque ya hecho seguido de la carpeta comprimida.
arranque=$compilado/arranque-appimage
suma=2fca8b443c92510f1483a883f60061ad09b46b978b2631c807cd873a47ec260d
if ! echo "$suma  $arranque" | sha256sum --check --status 2>/dev/null; then
    curl -fsSL -o "$arranque" https://github.com/AppImage/type2-runtime/releases/download/20251108/runtime-x86_64
    echo "$suma  $arranque" | sha256sum --check --quiet
fi
dir=$obra/AppDir
mkdir "$dir"
mv "$usr" "$dir/usr"
ln -s usr/bin/bitoxide "$dir/AppRun"
cp "paquetes/linux/$nombre.desktop" "$dir/"
cp arte/bitoxide-icono.svg "$dir/$nombre.svg"
ln -s "$nombre.svg" "$dir/.DirIcon"
mksquashfs "$dir" "$obra/dentro" -root-owned -noappend -comp zstd -quiet -no-progress
appimage=$destino/bitoxide-x86_64.AppImage
cat "$arranque" "$obra/dentro" > "$appimage"
chmod +x "$appimage"
ls -l "$destino"
