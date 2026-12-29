"""Locally link the published TenLives v1.0 i386 kernel with the upstream linker."""
import hashlib
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
B = ROOT / "build/c600"
ZIP = B / "kit.zip"
URL = "https://github.com/Jab-Bonstein/TenLives/releases/download/v1.0/TenLives-1.0.zip"
DIGEST = "07f4a60c9be67595350aa7240989a953c4c16590fe2269d440257b5caadf27f9"
PREFIX = "TenLives.app/Contents/Resources/Kit/prebuilt/kernel/"


def main():
    B.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=B) as work:
        d = Path(work)
        source = ZIP
        if not source.exists():
            source = d / "kit.zip"
            urllib.request.urlretrieve(URL, source)
        if hashlib.sha256(source.read_bytes()).hexdigest() != DIGEST:
            sys.exit("Unexpected TenLives archive. Check build/c600/kit.zip")
        if source != ZIP:
            source.rename(ZIP)
        with zipfile.ZipFile(ZIP) as z:
            for name in ("kernel.sha1", "darwin-1.a.xz", "darwin-2.a.xz", "wifi-gpl.a.xz"):
                (d / name).write_bytes(z.read(PREFIX+name))
        kernel = d / "mach_kernel"
        subprocess.run([sys.executable, "-I", ROOT / "cheetah/release/kernel_parts.py",
                        "join", d, kernel], check=True)
        out = B / kernel.name
        if out.exists():
            if out.read_bytes() != kernel.read_bytes():
                sys.exit(f"Refusing to overwrite a different kernel at {out}")
        else:
            kernel.rename(out)
        print("Verified", out, (d / "kernel.sha1").read_text().strip())


if __name__ == "__main__":
    main()
