#!/usr/bin/env python3
"""Compute a deterministic toolchain fingerprint for CI vcpkg cache keys.

Covers the toolchain inputs that vcpkg hashes into package ABIs on Linux,
macOS, and Windows so runner image toolchain updates automatically rotate
the cache key instead of hitting a stale cache indefinitely.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import ntpath
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import TextIO

_HASH_LENGTH = 16
_READ_CHUNK_SIZE = 65536
_WIN_SDK_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+\.\d+$")


class FingerprintError(RuntimeError):
    """Raised when any required toolchain component cannot be inspected."""


class Platform(str, Enum):
    """Supported CI target platforms."""

    LINUX = "linux"
    MACOS = "macos"
    WINDOWS = "windows"


@dataclass(frozen=True)
class ToolchainEnv:
    """Injectable environment seam for OS, filesystem, and process queries."""

    run_cmd: Callable[[Sequence[str]], str]
    which: Callable[[str], str | None]
    realpath: Callable[[str], str]
    sha256_file: Callable[[str], str]
    path_exists: Callable[[str], bool]
    is_file: Callable[[str], bool]
    read_text: Callable[[str], str]
    list_dirs: Callable[[str], Sequence[str]]
    environ: Mapping[str, str]


@dataclass(frozen=True)
class ToolchainFingerprint:
    """Structured result of toolchain fingerprint computation."""

    platform: Platform
    details: dict[str, str]
    digest: str


def _default_run_cmd(argv: Sequence[str]) -> str:
    cmd = list(argv)
    try:
        proc = subprocess.run(
            cmd,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    except OSError as exc:
        raise FingerprintError(f"Failed to execute {cmd!r}: {exc}") from exc

    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip()
        msg = f"Command {cmd!r} failed with exit code {proc.returncode}"
        if detail:
            msg = f"{msg}: {detail}"
        raise FingerprintError(msg)

    return proc.stdout


def _default_sha256_file(path: str) -> str:
    hasher = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            while True:
                chunk = fh.read(_READ_CHUNK_SIZE)
                if not chunk:
                    break
                hasher.update(chunk)
    except OSError as exc:
        raise FingerprintError(f"Failed to hash file {path!r}: {exc}") from exc
    return hasher.hexdigest()


def _default_read_text(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8-sig") as fh:
            return fh.read()
    except OSError as exc:
        raise FingerprintError(f"Failed to read file {path!r}: {exc}") from exc


def _default_list_dirs(path: str) -> list[str]:
    try:
        with os.scandir(path) as entries:
            return [entry.name for entry in entries if entry.is_dir()]
    except OSError as exc:
        raise FingerprintError(f"Failed to list directory {path!r}: {exc}") from exc


def default_env() -> ToolchainEnv:
    """Create a ToolchainEnv backed by the real host OS."""
    return ToolchainEnv(
        run_cmd=_default_run_cmd,
        which=shutil.which,
        realpath=os.path.realpath,
        sha256_file=_default_sha256_file,
        path_exists=os.path.exists,
        is_file=os.path.isfile,
        read_text=_default_read_text,
        list_dirs=_default_list_dirs,
        environ=os.environ,
    )


def detect_platform(sys_platform: str = sys.platform) -> Platform:
    """Map sys.platform to a supported Platform enum."""
    if sys_platform.startswith("linux"):
        return Platform.LINUX
    if sys_platform == "darwin":
        return Platform.MACOS
    if sys_platform in ("win32", "cygwin"):
        return Platform.WINDOWS
    raise FingerprintError(f"Unsupported platform: {sys_platform!r}")


def _first_non_empty_line(text: str, description: str) -> str:
    for line in text.splitlines():
        stripped = line.strip()
        if stripped:
            return stripped
    raise FingerprintError(f"{description} produced empty output")


def _require_non_empty(value: str | None, description: str) -> str:
    if value is None or not value.strip():
        raise FingerprintError(f"{description} is missing or empty")
    return value.strip()


def _get_env_case_insensitive(environ: Mapping[str, str], name: str) -> str | None:
    value = environ.get(name)
    if value is not None:
        return value
    target = name.casefold()
    for key, val in environ.items():
        if key.casefold() == target:
            return val
    return None


def _resolve_verified_file(env: ToolchainEnv, candidate: str, description: str) -> str:
    resolved = _require_non_empty(env.realpath(candidate), f"Resolved path for {description}")
    if not env.is_file(resolved):
        raise FingerprintError(f"{description} file not found: {resolved!r}")
    return resolved


def _hash_details(platform: Platform, details: dict[str, str]) -> str:
    payload = json.dumps(
        {"platform": platform.value, "details": details},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:_HASH_LENGTH]


def _collect_linux(env: ToolchainEnv) -> dict[str, str]:
    clang_found = _require_non_empty(env.which("clang"), "clang executable")
    clang_bin = _resolve_verified_file(env, clang_found, "clang")
    clang_ver = _first_non_empty_line(env.run_cmd([clang_bin, "--version"]), "clang --version")
    clang_sha = _require_non_empty(env.sha256_file(clang_bin), f"SHA-256 of {clang_bin!r}")

    clangxx_found = _require_non_empty(env.which("clang++"), "clang++ executable")
    clangxx_bin = _resolve_verified_file(env, clangxx_found, "clang++")
    clangxx_ver = _first_non_empty_line(
        env.run_cmd([clangxx_bin, "--version"]), "clang++ --version"
    )
    clangxx_sha = _require_non_empty(env.sha256_file(clangxx_bin), f"SHA-256 of {clangxx_bin!r}")

    cmake_ver = _first_non_empty_line(env.run_cmd(["cmake", "--version"]), "cmake --version")

    return {
        "c_compiler_version": clang_ver,
        "c_compiler_sha256": clang_sha,
        "cxx_compiler_version": clangxx_ver,
        "cxx_compiler_sha256": clangxx_sha,
        "cmake_version": cmake_ver,
    }


def _collect_macos(env: ToolchainEnv) -> dict[str, str]:
    clang_found = _first_non_empty_line(
        env.run_cmd(["xcrun", "--find", "clang"]), "xcrun --find clang"
    )
    clang_bin = _resolve_verified_file(env, clang_found, "macOS clang")
    clang_ver = _first_non_empty_line(env.run_cmd([clang_bin, "--version"]), "macOS clang --version")
    clang_sha = _require_non_empty(env.sha256_file(clang_bin), f"SHA-256 of {clang_bin!r}")

    clangxx_found = _first_non_empty_line(
        env.run_cmd(["xcrun", "--find", "clang++"]), "xcrun --find clang++"
    )
    clangxx_bin = _resolve_verified_file(env, clangxx_found, "macOS clang++")
    clangxx_ver = _first_non_empty_line(
        env.run_cmd([clangxx_bin, "--version"]), "macOS clang++ --version"
    )
    clangxx_sha = _require_non_empty(env.sha256_file(clangxx_bin), f"SHA-256 of {clangxx_bin!r}")

    sdk_ver = _first_non_empty_line(
        env.run_cmd(["xcrun", "--show-sdk-version"]), "xcrun --show-sdk-version"
    )
    sdk_build = _first_non_empty_line(
        env.run_cmd(["xcrun", "--show-sdk-build-version"]), "xcrun --show-sdk-build-version"
    )
    cmake_ver = _first_non_empty_line(env.run_cmd(["cmake", "--version"]), "cmake --version")

    return {
        "c_compiler_version": clang_ver,
        "c_compiler_sha256": clang_sha,
        "cxx_compiler_version": clangxx_ver,
        "cxx_compiler_sha256": clangxx_sha,
        "sdk_version": sdk_ver,
        "sdk_build_version": sdk_build,
        "cmake_version": cmake_ver,
    }


def _select_latest_windows_sdk(dir_names: Sequence[str], sdk_include_dir: str) -> str:
    versions: list[tuple[tuple[int, ...], str]] = []
    for name in dir_names:
        if _WIN_SDK_VERSION_RE.fullmatch(name):
            parsed = tuple(int(part) for part in name.split("."))
            versions.append((parsed, name))
    if not versions:
        raise FingerprintError(
            f"No numeric Windows SDK version directories found under {sdk_include_dir!r}"
        )
    versions.sort(key=lambda item: item[0])
    return versions[-1][1]


def _get_windows_powershell_version(env: ToolchainEnv) -> str:
    errors: list[str] = []
    try:
        return _first_non_empty_line(env.run_cmd(["pwsh", "--version"]), "pwsh --version")
    except FingerprintError as exc:
        errors.append(str(exc))

    try:
        return _first_non_empty_line(
            env.run_cmd(
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    "$PSVersionTable.PSVersion.ToString()",
                ]
            ),
            "powershell PSVersion",
        )
    except FingerprintError as exc:
        errors.append(str(exc))

    raise FingerprintError(
        "Failed to determine PowerShell version using pwsh or powershell: " + "; ".join(errors)
    )


def _collect_windows(env: ToolchainEnv) -> dict[str, str]:
    program_files_x86 = _require_non_empty(
        _get_env_case_insensitive(env.environ, "ProgramFiles(x86)"),
        "ProgramFiles(x86) environment variable",
    )

    vswhere = ntpath.join(
        program_files_x86, "Microsoft Visual Studio", "Installer", "vswhere.exe"
    )
    if not env.is_file(vswhere):
        raise FingerprintError(f"vswhere.exe not found at {vswhere!r}")

    vs_path = _first_non_empty_line(
        env.run_cmd(
            [
                vswhere,
                "-latest",
                "-prerelease",
                "-products",
                "*",
                "-requires",
                "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
                "-property",
                "installationPath",
            ]
        ),
        "vswhere.exe installationPath",
    )

    vc_default_file = ntpath.join(
        vs_path, "VC", "Auxiliary", "Build", "Microsoft.VCToolsVersion.default.txt"
    )
    if not env.is_file(vc_default_file):
        raise FingerprintError(f"MSVC version file not found at {vc_default_file!r}")
    vc_ver = _first_non_empty_line(
        env.read_text(vc_default_file), "Microsoft.VCToolsVersion.default.txt"
    )

    cl_exe = ntpath.join(vs_path, "VC", "Tools", "MSVC", vc_ver, "bin", "Hostx64", "x64", "cl.exe")
    if not env.is_file(cl_exe):
        raise FingerprintError(f"MSVC cl.exe not found at {cl_exe!r}")
    cl_sha = _require_non_empty(env.sha256_file(cl_exe), f"SHA-256 of {cl_exe!r}")

    sdk_include_dir = ntpath.join(program_files_x86, "Windows Kits", "10", "Include")
    if not env.path_exists(sdk_include_dir):
        raise FingerprintError(f"Windows SDK Include directory not found at {sdk_include_dir!r}")
    sdk_ver = _select_latest_windows_sdk(env.list_dirs(sdk_include_dir), sdk_include_dir)

    cmake_ver = _first_non_empty_line(env.run_cmd(["cmake", "--version"]), "cmake --version")
    ps_ver = _get_windows_powershell_version(env)

    return {
        "msvc_version": vc_ver,
        "cl_sha256": cl_sha,
        "windows_sdk_version": sdk_ver,
        "cmake_version": cmake_ver,
        "powershell_version": ps_ver,
    }


def compute_fingerprint(platform: Platform, env: ToolchainEnv) -> ToolchainFingerprint:
    """Compute a deterministic toolchain fingerprint for the given platform."""
    if platform is Platform.LINUX:
        details = _collect_linux(env)
    elif platform is Platform.MACOS:
        details = _collect_macos(env)
    elif platform is Platform.WINDOWS:
        details = _collect_windows(env)
    else:
        raise FingerprintError(f"Unsupported platform: {platform!r}")

    digest = _hash_details(platform, details)
    return ToolchainFingerprint(platform=platform, details=details, digest=digest)


def write_github_output(output_path: str, digest: str) -> None:
    """Append hash=<digest> as BOM-less UTF-8 with LF newline."""
    try:
        with open(output_path, "a+b") as fh:
            prefix = b""
            if fh.seekable():
                fh.seek(0, os.SEEK_END)
                if fh.tell() > 0:
                    fh.seek(-1, os.SEEK_END)
                    if fh.read(1) != b"\n":
                        prefix = b"\n"
                fh.seek(0, os.SEEK_END)
            fh.write(prefix + f"hash={digest}\n".encode("utf-8"))
    except OSError as exc:
        raise FingerprintError(f"Failed to write GITHUB_OUTPUT {output_path!r}: {exc}") from exc


def format_summary(fp: ToolchainFingerprint) -> str:
    """Format a human-readable summary for CI logs."""
    lines = [f"Toolchain fingerprint ({fp.platform.value}): {fp.digest}"]
    for key in sorted(fp.details):
        lines.append(f"  {key}: {fp.details[key]}")
    return "\n".join(lines) + "\n"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Compute a deterministic CI toolchain fingerprint for vcpkg cache keys."
    )
    parser.add_argument(
        "--platform",
        choices=[p.value for p in Platform],
        default=None,
        help="Target platform (defaults to auto-detected host platform).",
    )
    parser.add_argument(
        "--github-output",
        default=None,
        help="Path to GITHUB_OUTPUT file (defaults to GITHUB_OUTPUT env var).",
    )
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    env: ToolchainEnv | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    host_platform: str = sys.platform,
) -> int:
    """CLI entrypoint returning process exit status."""
    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr
    active_env = env if env is not None else default_env()

    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        platform = (
            Platform(args.platform)
            if args.platform is not None
            else detect_platform(host_platform)
        )
        fp = compute_fingerprint(platform, active_env)
        github_output = (
            args.github_output
            if args.github_output is not None
            else (_get_env_case_insensitive(active_env.environ, "GITHUB_OUTPUT") or "")
        )
        if github_output:
            write_github_output(github_output, fp.digest)
    except FingerprintError as exc:
        err.write(f"Error: {exc}\n")
        return 1

    out.write(format_summary(fp))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
