# -*- mode: python ; coding: utf-8 -*-
from pathlib import Path

from PyInstaller.utils.hooks import collect_submodules

ROOT = Path(SPECPATH).resolve().parent
SKIP_DIRS = {".git", ".venv", "__pycache__", "dist", "node_modules", "runs", "target", "tests"}
HIDDEN_TEMPLATES = {".gitignore", ".injection.md"}


def data_files(source, destination):
    if not source.is_dir():
        raise FileNotFoundError(source)
    files = []
    for directory, subdirs, filenames in source.walk():
        subdirs[:] = sorted(name for name in subdirs if name not in SKIP_DIRS and not name.startswith("."))
        for name in sorted(filenames):
            path = directory / name
            if (name.startswith(".") and name not in HIDDEN_TEMPLATES) or path.is_symlink():
                continue
            if path.suffix in {".pyc", ".pem", ".key", ".p12", ".pfx"}:
                continue
            files.append((str(path), str(destination / directory.relative_to(source))))
    return files


if not (ROOT / "ui/dist/index.html").is_file():
    raise FileNotFoundError("Build the frontend in ui/dist before freezing the backend")

datas = []
for source, destination in (
    ("ui/dist", "sgdemo/static"),
    ("scenarios", "sgdemo/templates"),
    ("relay-plugin", "sgdemo/relay_plugin"),
    ("sgdemo/showcase", "sgdemo/showcase"),
):
    datas.extend(data_files(ROOT / source, Path(destination)))

hiddenimports = collect_submodules("sgdemo") + ["dotenv", "fastapi", "rustworkx"]
for module in ("uvicorn.loops", "uvicorn.protocols", "uvicorn.lifespan"):
    hiddenimports.extend(collect_submodules(module))

a = Analysis(
    [str(ROOT / "packaging/backend_entry.py")],
    pathex=[str(ROOT)],
    datas=datas,
    hiddenimports=hiddenimports,
    # rustworkx depends on NumPy. The optional ONNX classifier falls back to heuristics.
    excludes=["torch", "transformers", "matplotlib", "tkinter", "onnxruntime", "tokenizers"],
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="sgdemo-backend",
    console=True,
    upx=False,
)
