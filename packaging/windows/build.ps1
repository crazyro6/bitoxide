# Prepares a version for release: the installer, which also serves to update, the portable version
# and, with -Key, the signature. It uploads nothing.
#
# The key is created once, with a password, and kept outside this repository:
#   ssh-keygen -t ed25519 -f C:\safe\path\signing
# and the content of signing.pub goes in app\signing.pub before building.
param(
    [string]$Key,
    [string]$Destination,
    # Where Cargo builds, if not in app\target.
    [string]$Target
)
$ErrorActionPreference = 'Stop'
$root = Split-Path (Split-Path $PSScriptRoot)
if (-not $Destination) { $Destination = "$root\dist" }
if (-not $Target) { $Target = "$root\app\target" }
$cargo = Get-Content "$root\app\Cargo.toml" -Raw
$version = [regex]::Match($cargo, '(?m)^version = "([\d.]+)"').Groups[1].Value
if ($Key -and -not (Get-Content "$root\app\signing.pub" -Raw)) {
    throw 'app\signing.pub is empty: the programs already installed could not check the signature.'
}

# So that the name of whoever builds it is not left inside the program.
$env:CARGO_TARGET_DIR = $Target
$env:RUSTFLAGS = "--remap-path-prefix=$env:USERPROFILE=/home"
Push-Location "$root\app"
try { cargo build --release --locked } finally { Pop-Location }
if ($LASTEXITCODE) { throw 'It does not build.' }

$folder = Join-Path $Destination $version
New-Item -ItemType Directory -Force $folder | Out-Null
$program = Join-Path $folder 'bitoxide-setup.exe'
Copy-Item "$Target\release\bitoxide.exe" $program -Force

# The portable one is the same program with a "data" folder next to it.
$portable = Join-Path $folder 'portable'
New-Item -ItemType Directory -Force "$portable\data" | Out-Null
Copy-Item $program "$portable\bitoxide.exe" -Force
Set-Content "$portable\data\README.txt" 'Your accounts are stored here, encrypted. Keep this folder next to the program.'
Copy-Item "$root\LICENSE", "$root\THIRD-PARTY-LICENSES.txt" $portable
Copy-Item "$root\LICENSE", "$root\THIRD-PARTY-LICENSES.txt" $folder
Compress-Archive "$portable\*" (Join-Path $folder 'bitoxide-portable.zip') -Force
Remove-Item $portable -Recurse -Force

$manifest = Join-Path $folder 'version.json'
$hash = (Get-FileHash $program -Algorithm SHA256).Hash.ToLower()
$text = '{{"version":"{0}","file":"bitoxide-setup.exe","sha256":"{1}"}}' -f $version, $hash
[IO.File]::WriteAllText($manifest, $text)
Remove-Item "$manifest.sig" -ErrorAction SilentlyContinue
if ($Key) {
    ssh-keygen -Y sign -n update -f $Key $manifest
    if ($LASTEXITCODE) { throw 'It could not be signed.' }
}
Get-ChildItem $folder | Select-Object Name, Length
