"""Build a native SpecGraph Monitor installer on macOS arm64 or Windows x64."""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TAURI = ROOT / "src-tauri"
PYINSTALLER = "pyinstaller==6.20.0"
PNPM = "pnpm@10.34.9"
TARGETS = {
    "macos-arm64": ("Darwin", "arm64", "aarch64-apple-darwin", "app"),
    "windows-x64": ("Windows", "amd64", "x86_64-pc-windows-msvc", "nsis"),
}


def run(*command: str | Path, env: dict[str, str] | None = None) -> None:
    argv = [str(part) for part in command]
    print("+ " + subprocess.list2cmdline(argv), flush=True)
    subprocess.run(argv, cwd=ROOT, env=env, check=True)


def frontend_command(windows: bool) -> list[str]:
    if pnpm := shutil.which("pnpm"):
        try:
            version = subprocess.run(
                [pnpm, "--version"], cwd=ROOT, capture_output=True, text=True, check=True, timeout=10
            ).stdout.strip()
        except (OSError, subprocess.SubprocessError, UnicodeError):
            pass
        else:
            if version.startswith("10."):
                return [pnpm]
    return ["npx.cmd" if windows else "npx", "--yes", PNPM]


def build(target: str, output_dir: Path) -> Path:
    system, machine, triple, bundle = TARGETS[target]
    if (platform.system(), platform.machine().lower()) != (system, machine):
        raise SystemExit(f"{target} requires a native {system} {machine} build host")

    config = json.loads((TAURI / "tauri.conf.json").read_text(encoding="utf-8"))
    product, version = config["productName"], config["version"]
    suffix = ".exe" if system == "Windows" else ""
    frontend = frontend_command(system == "Windows")

    run(*frontend, "--dir", "ui", "install", "--frozen-lockfile")
    run(*frontend, "--dir", "ui", "build")
    run("uv", "sync", "--locked", "--python", "3.12")

    frozen = ROOT / "dist" / "backend" / target
    run(
        "uv",
        "run",
        "--locked",
        "--no-env-file",
        "--with",
        PYINSTALLER,
        "pyinstaller",
        "--noconfirm",
        "--distpath",
        frozen,
        "--workpath",
        ROOT / "build" / "pyinstaller" / target,
        ROOT / "packaging" / "sgdemo-backend.spec",
    )
    sidecar = TAURI / "binaries" / f"sgdemo-backend-{triple}{suffix}"
    sidecar.parent.mkdir(exist_ok=True)
    shutil.copy2(frozen / f"sgdemo-backend{suffix}", sidecar)
    if not suffix:
        sidecar.chmod(0o755)
        run("codesign", "--force", "--sign", "-", sidecar)

    cli = ROOT / "ui" / "node_modules" / "@tauri-apps" / "cli"
    cli_bin = json.loads((cli / "package.json").read_text(encoding="utf-8"))["bin"]["tauri"]
    cargo_target_dir = TAURI / "target"
    bundles = cargo_target_dir / triple / "release" / "bundle"
    output_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".sgdemo-installer-", dir=output_dir) as scratch:
        work = Path(scratch)
        override = {
            "build": {"beforeBuildCommand": ""},
            "bundle": {"externalBin": ["binaries/sgdemo-backend"]},
        }
        override_path = work / "tauri-build.json"
        override_path.write_text(json.dumps(override), encoding="utf-8")
        # Tauri's hardened signature is incompatible with the ad-hoc PyInstaller dylibs.
        signing_args = ["--no-sign"] if system == "Darwin" else []
        run(
            "node",
            cli / cli_bin,
            "build",
            "--bundles",
            bundle,
            "--target",
            triple,
            "--config",
            override_path,
            *signing_args,
            env={**os.environ, "CARGO_TARGET_DIR": str(cargo_target_dir)},
        )
        if suffix:
            installer = work / f"{product}-{version}-Windows-x64-setup.exe"
            shutil.copy2(bundles / "nsis" / f"{product}_{version}_x64-setup.exe", installer)
        else:
            app = bundles / "macos" / f"{product}.app"
            # Sign the app while preserving the sidecar's own signature.
            run("codesign", "--force", "--sign", "-", app)
            run("codesign", "--verify", "--deep", "--strict", app)
            run(app / "Contents" / "MacOS" / "sgdemo-backend", "--version")
            staging = work / "dmg"
            staging.mkdir()
            run("ditto", app, staging / app.name)
            (staging / "Applications").symlink_to("/Applications", target_is_directory=True)
            macos_assets = ROOT / "packaging" / "macos"
            command = staging / "双击安装并打开.command"
            shutil.copy2(macos_assets / command.name, command)
            command.chmod(0o755)
            shutil.copy2(macos_assets / "使用说明.txt", staging)
            installer = work / f"{product}-{version}-macOS-arm64.dmg"
            run(
                "hdiutil",
                "create",
                "-volname",
                "SpecGraph Monitor",
                "-srcfolder",
                staging,
                "-ov",
                "-format",
                "UDZO",
                installer,
            )
            run("hdiutil", "verify", installer)
        return installer.replace(output_dir / installer.name)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, choices=TARGETS)
    parser.add_argument("--output-dir", type=Path, default=ROOT / "dist" / "installers")
    args = parser.parse_args()
    print(build(args.target, args.output_dir.resolve()))


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as exc:
        sys.exit(exc.returncode)
