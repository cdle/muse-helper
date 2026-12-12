"""Package one target and write a SHA256 sidecar; no runtime state is included."""
import hashlib
from pathlib import Path
import sys
import tarfile
import zipfile

stage = Path(sys.argv[1])
target = sys.argv[2]
archive = stage.parent / (stage.name + (".zip" if target == "windows" else ".tar.gz"))
if target == "windows":
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as output:
        for source in sorted(stage.rglob("*")):
            if source.is_file():
                output.write(source, source.relative_to(stage.parent))
else:
    with tarfile.open(archive, "w:gz") as output:
        output.add(stage, arcname=stage.name)
digest = hashlib.sha256(archive.read_bytes()).hexdigest()
archive.with_name(archive.name + ".sha256").write_text(f"{digest}  {archive.name}\n")
print(f"{archive}: {archive.stat().st_size} bytes, SHA256 {digest}")
