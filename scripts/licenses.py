"""Include Go and module copyright/license texts in a distributable package."""
import json
from pathlib import Path
import shutil
import subprocess
import sys

stage = Path(sys.argv[1])
licenses = stage / "docs" / "licenses"
licenses.mkdir(parents=True, exist_ok=True)
for source in Path("docs/licenses").iterdir():
    if source.is_file():
        shutil.copy2(source, licenses / source.name)
goroot = Path(subprocess.check_output(["go", "env", "GOROOT"], text=True).strip())
shutil.copy2(goroot / "LICENSE", licenses / "Go-LICENSE")
raw = subprocess.check_output(["go", "list", "-deps", "-json", "./cmd/muse-helper"], text=True)
decoder = json.JSONDecoder()
modules = {}
while raw.strip():
    module, end = decoder.raw_decode(raw.lstrip())
    raw = raw.lstrip()[end:]
    dependency = module.get("Module", {})
    if dependency and not dependency.get("Main"):
        modules[dependency["Path"]] = dependency
for module in modules.values():
    directory = Path(module["Dir"])
    name = module["Path"].replace("/", "_") + "@" + module["Version"]
    found = False
    for source in sorted(directory.iterdir()):
        if source.is_file() and source.name.upper().startswith(("LICENSE", "COPYING", "NOTICE", "AUTHORS", "COPYRIGHT")):
            shutil.copy2(source, licenses / (name + "-" + source.name))
            found = True
    if not found:
        raise SystemExit("Module license text not found: " + module["Path"])
print(f"Included Go and {len(modules)} module license sets")
