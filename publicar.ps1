# Prepara una version para publicar: el instalador, que tambien sirve para actualizar, la version
# portatil y, con -Clave, la firma. No sube nada.
#
# La clave se crea una vez, con contrasena, y se guarda fuera de este repositorio:
#   ssh-keygen -t ed25519 -f C:\ruta\segura\firma
# y el contenido de firma.pub va en app\firma.pub antes de compilar.
param(
    [string]$Clave,
    [string]$Destino = "$PSScriptRoot\programa\publicar",
    # Donde compila Cargo, si no es en app\target.
    [string]$Compilado = "$PSScriptRoot\app\target"
)
$ErrorActionPreference = 'Stop'
$cargo = Get-Content "$PSScriptRoot\app\Cargo.toml" -Raw
$version = [regex]::Match($cargo, '(?m)^version = "([\d.]+)"').Groups[1].Value
if ($Clave -and -not (Get-Content "$PSScriptRoot\app\firma.pub" -Raw)) {
    throw 'app\firma.pub esta vacio: los programas ya instalados no sabrian comprobar la firma.'
}

# Que dentro del programa no quede el nombre de quien lo compila.
$env:CARGO_TARGET_DIR = $Compilado
$env:RUSTFLAGS = "--remap-path-prefix=$env:USERPROFILE=/casa"
Push-Location "$PSScriptRoot\app"
try { cargo build --release } finally { Pop-Location }
if ($LASTEXITCODE) { throw 'No compila.' }

$sitio = Join-Path $Destino $version
New-Item -ItemType Directory -Force $sitio | Out-Null
$programa = Join-Path $sitio 'bitoxide-setup.exe'
Copy-Item "$Compilado\release\app.exe" $programa -Force

# La portatil es el mismo programa con una carpeta "data" al lado.
$portatil = Join-Path $sitio 'portatil'
New-Item -ItemType Directory -Force "$portatil\data" | Out-Null
Copy-Item $programa "$portatil\bitoxide.exe" -Force
Set-Content "$portatil\data\README.txt" 'Your accounts are stored here, encrypted. Keep this folder next to the program.'
Copy-Item "$PSScriptRoot\LICENSE", "$PSScriptRoot\THIRD-PARTY-LICENSES.txt" $portatil
Copy-Item "$PSScriptRoot\LICENSE", "$PSScriptRoot\THIRD-PARTY-LICENSES.txt" $sitio
Compress-Archive "$portatil\*" (Join-Path $sitio 'bitoxide-portable.zip') -Force
Remove-Item $portatil -Recurse -Force

$ficha = Join-Path $sitio 'version.json'
$resumen = (Get-FileHash $programa -Algorithm SHA256).Hash.ToLower()
$texto = '{{"version":"{0}","archivo":"bitoxide-setup.exe","sha256":"{1}"}}' -f $version, $resumen
[IO.File]::WriteAllText($ficha, $texto)
Remove-Item "$ficha.sig" -ErrorAction SilentlyContinue
if ($Clave) {
    ssh-keygen -Y sign -n actualizacion -f $Clave $ficha
    if ($LASTEXITCODE) { throw 'No se ha podido firmar.' }
}
Get-ChildItem $sitio | Select-Object Name, Length
