#!/bin/bash
# Makes the .deb and the AppImage. It uploads nothing.
# Build on the oldest Ubuntu to be supported: the program does not open on an older one.
# Usage: packaging/linux/build.sh [destination folder]
set -euo pipefail
cd "$(dirname "$0")/../.."
version=$(sed -n 's/^version = "\(.*\)"/\1/p' app/Cargo.toml | head -1)
destination=${1:-dist/$version}
target=${CARGO_TARGET_DIR:-$PWD/app/target}
name=io.github.crazyro6.bitoxide
mkdir -p "$destination"
destination=$(realpath "$destination")

# So that the name of whoever builds it is not left inside the program.
(cd app && RUSTFLAGS="--remap-path-prefix=$HOME=/home" CARGO_TARGET_DIR=$target cargo build --release --locked)

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
usr=$work/usr
install -Dm755 "$target/release/bitoxide" "$usr/bin/bitoxide"
install -Dm644 -t "$usr/share/applications" "packaging/linux/$name.desktop"
install -Dm644 -t "$usr/share/polkit-1/actions" "packaging/linux/$name.policy"
install -Dm644 assets/bitoxide-icon.svg "$usr/share/icons/hicolor/scalable/apps/$name.svg"
install -Dm644 assets/bitoxide-icon.png "$usr/share/icons/hicolor/512x512/apps/$name.png"
install -Dm644 LICENSE "$usr/share/doc/bitoxide/copyright"
install -Dm644 -t "$usr/share/doc/bitoxide" THIRD-PARTY-LICENSES.txt

# The package for Debian, Ubuntu and the like.
glibc=$(objdump -T "$usr/bin/bitoxide" | grep -oP 'GLIBC_\K[0-9.]+' | sort -uV | tail -1)
deb=$work/deb
mkdir -p "$deb/DEBIAN"
cp -r "$usr" "$deb/usr"
cat > "$deb/DEBIAN/control" <<END
Package: bitoxide
Version: $version
Architecture: amd64
Maintainer: crazyro6 <crazyro6@users.noreply.github.com>
Section: utils
Priority: optional
Installed-Size: $(du -sk "$deb/usr" | cut -f1)
Depends: libc6 (>= $glibc), libgcc-s1, libfontconfig1, libudev1, libdbus-1-3, libxkbcommon0, libxkbcommon-x11-0, libx11-6, libx11-xcb1, libxcursor1, libxi6, libwayland-client0, xdg-utils
Recommends: polkitd | policykit-1, gnome-keyring | kwalletmanager | keepassxc, xdg-desktop-portal
Homepage: https://github.com/crazyro6/bitoxide
Description: Unofficial desktop client for Bitwarden
 Password manager for Bitwarden and compatible servers, written in Rust.
 Not affiliated with Bitwarden, Inc.
END
dpkg-deb --root-owner-group -Zxz --build "$deb" "$destination/bitoxide_${version}_amd64.deb"

# The AppImage: a single file for the rest. It is a ready-made launcher followed by the compressed folder.
launcher=$target/appimage-runtime
checksum=2fca8b443c92510f1483a883f60061ad09b46b978b2631c807cd873a47ec260d
if ! echo "$checksum  $launcher" | sha256sum --check --status 2>/dev/null; then
    curl -fsSL -o "$launcher" https://github.com/AppImage/type2-runtime/releases/download/20251108/runtime-x86_64
    echo "$checksum  $launcher" | sha256sum --check --quiet
fi
dir=$work/AppDir
mkdir "$dir"
mv "$usr" "$dir/usr"
ln -s usr/bin/bitoxide "$dir/AppRun"
cp "packaging/linux/$name.desktop" "$dir/"
cp assets/bitoxide-icon.svg "$dir/$name.svg"
ln -s "$name.svg" "$dir/.DirIcon"
mksquashfs "$dir" "$work/inside" -root-owned -noappend -comp zstd -quiet -no-progress
appimage=$destination/bitoxide-x86_64.AppImage
cat "$launcher" "$work/inside" > "$appimage"
chmod +x "$appimage"
ls -l "$destination"
