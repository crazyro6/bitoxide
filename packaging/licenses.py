"""Rebuilds THIRD-PARTY-LICENSES.txt with the libraries that go inside the program.

Usage: python packaging/licenses.py   (from the root, with cargo in the PATH)
"""
import json, pathlib, subprocess

meta = json.loads(subprocess.run(
    ["cargo", "metadata", "--manifest-path", "app/Cargo.toml", "--format-version", "1", "--locked",
     "--filter-platform", "x86_64-pc-windows-msvc", "--filter-platform", "x86_64-unknown-linux-gnu",
     "--filter-platform", "aarch64-apple-darwin"],
    check=True, capture_output=True).stdout)
packages = {p["id"]: p for p in meta["packages"]}
nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}

inside, queue = set(), [meta["resolve"]["root"]]
while queue:
    one = queue.pop()
    if one not in inside:
        inside.add(one)
        # Without those only needed to build or test.
        queue += [d["pkg"] for d in nodes[one]["deps"] if any(k["kind"] is None for k in d["dep_kinds"])]

listed, texts, without_text = [], {}, []
for p in sorted((packages[i] for i in inside), key=lambda p: (p["name"], p["version"])):
    if p["source"] is None:
        continue  # our own
    name = f'{p["name"]} {p["version"]}'
    listed.append(f'{name} | {p["license"] or p["license_file"]} | {p["repository"] or ""}')
    folder = pathlib.Path(p["manifest_path"]).parent
    files = [f for f in sorted(folder.iterdir()) if f.is_file() and f.name.upper().startswith(
        ("LICENSE", "LICENCE", "COPYING", "NOTICE", "COPYRIGHT", "UNLICENSE"))]
    for f in files:
        text = "\n".join(f.read_text("utf-8", "replace").strip().splitlines())
        texts.setdefault(text, []).append(name)
    if not files:
        without_text.append(name)

line = "=" * 80
parts = ["Third-party software included in Bitoxide\n\nName | Licence | Source\n" + "\n".join(listed)]
if without_text:
    parts.append("Packages that ship no licence file of their own (see the licence named above):\n" + "\n".join(without_text))
parts += [", ".join(who) + "\n\n" + text for text, who in texts.items()]
pathlib.Path("THIRD-PARTY-LICENSES.txt").write_text(f"\n\n{line}\n\n".join(parts) + "\n", "utf-8", newline="\n")
print(len(listed), "libraries,", len(texts), "texts,", len(without_text), "without a text of their own")
