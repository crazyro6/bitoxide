"""Rehace THIRD-PARTY-LICENSES.txt con las bibliotecas que van dentro del programa.

Uso: python licencias.py   (desde la raiz, con cargo en el PATH)
"""
import json, pathlib, subprocess

meta = json.loads(subprocess.run(
    ["cargo", "metadata", "--manifest-path", "app/Cargo.toml", "--format-version", "1", "--locked",
     "--filter-platform", "x86_64-pc-windows-msvc", "--filter-platform", "x86_64-unknown-linux-gnu",
     "--filter-platform", "aarch64-apple-darwin"],
    check=True, capture_output=True).stdout)
paquetes = {p["id"]: p for p in meta["packages"]}
nodos = {n["id"]: n for n in meta["resolve"]["nodes"]}

dentro, cola = set(), [meta["resolve"]["root"]]
while cola:
    uno = cola.pop()
    if uno not in dentro:
        dentro.add(uno)
        # Sin las que solo sirven para compilar o probar.
        cola += [d["pkg"] for d in nodos[uno]["deps"] if any(k["kind"] is None for k in d["dep_kinds"])]

lista, textos, sin_texto = [], {}, []
for p in sorted((paquetes[i] for i in dentro), key=lambda p: (p["name"], p["version"])):
    if p["source"] is None:
        continue  # lo nuestro
    nombre = f'{p["name"]} {p["version"]}'
    lista.append(f'{nombre} | {p["license"] or p["license_file"]} | {p["repository"] or ""}')
    carpeta = pathlib.Path(p["manifest_path"]).parent
    archivos = [f for f in sorted(carpeta.iterdir()) if f.is_file() and f.name.upper().startswith(
        ("LICENSE", "LICENCE", "COPYING", "NOTICE", "COPYRIGHT", "UNLICENSE"))]
    for f in archivos:
        texto = "\n".join(f.read_text("utf-8", "replace").strip().splitlines())
        textos.setdefault(texto, []).append(nombre)
    if not archivos:
        sin_texto.append(nombre)

linea = "=" * 80
partes = ["Third-party software included in Bitoxide\n\nName | Licence | Source\n" + "\n".join(lista)]
if sin_texto:
    partes.append("Packages that ship no licence file of their own (see the licence named above):\n" + "\n".join(sin_texto))
partes += [", ".join(quien) + "\n\n" + texto for texto, quien in textos.items()]
pathlib.Path("THIRD-PARTY-LICENSES.txt").write_text(f"\n\n{linea}\n\n".join(partes) + "\n", "utf-8", newline="\n")
print(len(lista), "bibliotecas,", len(textos), "textos,", len(sin_texto), "sin texto propio")
