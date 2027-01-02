#!/usr/bin/env python3
"""Unit tests for scripts/ci_toolchain_fingerprint.py."""

from __future__ import annotations

import hashlib
import io
import ntpath
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from collections.abc import Callable, Sequence
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import ci_toolchain_fingerprint as fp_mod  # noqa: E402

HEX16_RE = re.compile(r"^[0-9a-f]{16}$")


class FakeToolchain:
    """In-memory fake backing ToolchainEnv for deterministic cross-platform tests."""

    def __init__(
        self,
        *,
        commands: dict[tuple[str, ...], str | Exception] | None = None,
        which_map: dict[str, str] | None = None,
        realpath_map: dict[str, str] | None = None,
        files: dict[str, str] | None = None,
        file_hashes: dict[str, str] | None = None,
        dirs: dict[str, list[str]] | None = None,
        environ: dict[str, str] | None = None,
    ) -> None:
        self.commands: dict[tuple[str, ...], str | Exception] = dict(commands or {})
        self.which_map: dict[str, str] = dict(which_map or {})
        self.realpath_map: dict[str, str] = dict(realpath_map or {})
        self.files: dict[str, str] = dict(files or {})
        self.file_hashes: dict[str, str] = dict(file_hashes or {})
        self.dirs: dict[str, list[str]] = {k: list(v) for k, v in (dirs or {}).items()}
        self.environ: dict[str, str] = dict(environ or {})
        self.invoked_commands: list[list[str]] = []

    def to_env(self) -> fp_mod.ToolchainEnv:
        return fp_mod.ToolchainEnv(
            run_cmd=self._run_cmd,
            which=lambda name: self.which_map.get(name),
            realpath=lambda path: self.realpath_map.get(path, path),
            sha256_file=self._sha256_file,
            path_exists=lambda path: path in self.dirs or path in self.files or path in self.file_hashes,
            is_file=lambda path: path in self.files or path in self.file_hashes,
            read_text=self._read_text,
            list_dirs=self._list_dirs,
            environ=self.environ,
        )

    def _run_cmd(self, argv: Sequence[str]) -> str:
        cmd = list(argv)
        self.invoked_commands.append(cmd)
        key = tuple(cmd)
        if key not in self.commands:
            raise fp_mod.FingerprintError(f"Unexpected or missing command: {cmd!r}")
        result = self.commands[key]
        if isinstance(result, Exception):
            raise result
        return result

    def _sha256_file(self, path: str) -> str:
        if path not in self.file_hashes:
            raise fp_mod.FingerprintError(f"Cannot hash missing file: {path!r}")
        return self.file_hashes[path]

    def _read_text(self, path: str) -> str:
        if path not in self.files:
            raise fp_mod.FingerprintError(f"Cannot read missing file: {path!r}")
        return self.files[path]

    def _list_dirs(self, path: str) -> list[str]:
        if path not in self.dirs:
            raise fp_mod.FingerprintError(f"Cannot list missing directory: {path!r}")
        return list(self.dirs[path])


def make_linux_fake() -> FakeToolchain:
    clang_real = "/usr/lib/llvm-21/bin/clang"
    clangxx_real = "/usr/lib/llvm-21/bin/clang++"
    return FakeToolchain(
        which_map={"clang": "/usr/bin/clang", "clang++": "/usr/bin/clang++"},
        realpath_map={"/usr/bin/clang": clang_real, "/usr/bin/clang++": clangxx_real},
        file_hashes={
            clang_real: "11" * 32,
            clangxx_real: "22" * 32,
        },
        commands={
            (clang_real, "--version"): "Ubuntu clang version 21.1.8\nTarget: x86_64-pc-linux-gnu\n",
            (clangxx_real, "--version"): "Ubuntu clang version 21.1.8\nTarget: x86_64-pc-linux-gnu\n",
            ("cmake", "--version"): "cmake version 3.31.6\n\nCMake suite maintained by Kitware.\n",
        },
    )


def make_macos_fake() -> FakeToolchain:
    xcode_bin = "/Applications/Xcode_16.2.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin"
    clang_real = f"{xcode_bin}/clang"
    clangxx_real = f"{xcode_bin}/clang++"
    return FakeToolchain(
        realpath_map={f"{xcode_bin}/clang": clang_real, f"{xcode_bin}/clang++": clangxx_real},
        file_hashes={
            clang_real: "aa" * 32,
            clangxx_real: "bb" * 32,
        },
        commands={
            ("xcrun", "--find", "clang"): f"{xcode_bin}/clang\n",
            ("xcrun", "--find", "clang++"): f"{xcode_bin}/clang++\n",
            (clang_real, "--version"): "Apple clang version 16.0.0 (clang-1600.0.26.6)\nTarget: arm64-apple-darwin24.3.0\n",
            (clangxx_real, "--version"): "Apple clang version 16.0.0 (clang-1600.0.26.6)\nTarget: arm64-apple-darwin24.3.0\n",
            ("xcrun", "--show-sdk-version"): "15.2\n",
            ("xcrun", "--show-sdk-build-version"): "24C94\n",
            ("cmake", "--version"): "cmake version 3.31.5\n",
        },
    )


def make_windows_fake(
    *,
    sdk_dirs: list[str] | None = None,
    pwsh_result: str | Exception = "PowerShell 7.4.6\r\n",
    powershell_result: str | Exception = "5.1.20348.2849\r\n",
) -> FakeToolchain:
    pf86 = r"C:\Program Files (x86)"
    vswhere = ntpath.join(pf86, "Microsoft Visual Studio", "Installer", "vswhere.exe")
    vs_path = r"C:\Program Files\Microsoft Visual Studio\2022\Enterprise"
    vc_ver = "14.42.34433"
    vc_default = ntpath.join(vs_path, "VC", "Auxiliary", "Build", "Microsoft.VCToolsVersion.default.txt")
    cl_exe = ntpath.join(vs_path, "VC", "Tools", "MSVC", vc_ver, "bin", "Hostx64", "x64", "cl.exe")
    sdk_include = ntpath.join(pf86, "Windows Kits", "10", "Include")
    vswhere_cmd = (
        vswhere,
        "-latest",
        "-prerelease",
        "-products",
        "*",
        "-requires",
        "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
        "-property",
        "installationPath",
    )
    return FakeToolchain(
        environ={"ProgramFiles(x86)": pf86},
        files={
            vswhere: "",
            vc_default: f"{vc_ver}\r\n",
        },
        file_hashes={
            cl_exe: "cc" * 32,
        },
        dirs={
            sdk_include: sdk_dirs
            if sdk_dirs is not None
            else ["10.0.22621.0", "10.0.26100.0", "10.0.9999.0", "shared", "wdf"],
        },
        commands={
            vswhere_cmd: f"{vs_path}\r\n",
            ("cmake", "--version"): "cmake version 3.31.6\r\n",
            ("pwsh", "--version"): pwsh_result,
            (
                "powershell",
                "-NoProfile",
                "-Command",
                "$PSVersionTable.PSVersion.ToString()",
            ): powershell_result,
        },
    )


class TestPlatformDetection(unittest.TestCase):
    def test_known_platforms(self) -> None:
        self.assertEqual(fp_mod.detect_platform("linux"), fp_mod.Platform.LINUX)
        self.assertEqual(fp_mod.detect_platform("linux2"), fp_mod.Platform.LINUX)
        self.assertEqual(fp_mod.detect_platform("darwin"), fp_mod.Platform.MACOS)
        self.assertEqual(fp_mod.detect_platform("win32"), fp_mod.Platform.WINDOWS)
        self.assertEqual(fp_mod.detect_platform("cygwin"), fp_mod.Platform.WINDOWS)

    def test_unknown_platform_fails_fast(self) -> None:
        for unsupported in ("freebsd14", "sunos5", ""):
            with self.subTest(platform=unsupported):
                with self.assertRaises(fp_mod.FingerprintError):
                    fp_mod.detect_platform(unsupported)


class TestLinuxFingerprint(unittest.TestCase):
    def test_deterministic_and_hex16(self) -> None:
        fake1 = make_linux_fake()
        fake2 = make_linux_fake()
        res1 = fp_mod.compute_fingerprint(fp_mod.Platform.LINUX, fake1.to_env())
        res2 = fp_mod.compute_fingerprint(fp_mod.Platform.LINUX, fake2.to_env())
        self.assertRegex(res1.digest, HEX16_RE)
        self.assertEqual(res1.digest, res2.digest)
        self.assertIn(["/usr/lib/llvm-21/bin/clang", "--version"], fake1.invoked_commands)
        self.assertIn(["/usr/lib/llvm-21/bin/clang++", "--version"], fake1.invoked_commands)

    def test_sensitivity_to_each_input(self) -> None:
        base = fp_mod.compute_fingerprint(fp_mod.Platform.LINUX, make_linux_fake().to_env()).digest

        def mutate_and_hash(mutator: Callable[[FakeToolchain], None]) -> str:
            fake = make_linux_fake()
            mutator(fake)
            return fp_mod.compute_fingerprint(fp_mod.Platform.LINUX, fake.to_env()).digest

        cases: list[tuple[str, Callable[[FakeToolchain], None]]] = [
            ("c_sha", lambda f: f.file_hashes.__setitem__("/usr/lib/llvm-21/bin/clang", "ff" * 32)),
            ("cxx_sha", lambda f: f.file_hashes.__setitem__("/usr/lib/llvm-21/bin/clang++", "ee" * 32)),
            (
                "c_ver",
                lambda f: f.commands.__setitem__(
                    ("/usr/lib/llvm-21/bin/clang", "--version"), "Ubuntu clang version 21.1.9\n"
                ),
            ),
            (
                "cxx_ver",
                lambda f: f.commands.__setitem__(
                    ("/usr/lib/llvm-21/bin/clang++", "--version"), "Ubuntu clang version 21.1.9\n"
                ),
            ),
            (
                "cmake_ver",
                lambda f: f.commands.__setitem__(("cmake", "--version"), "cmake version 4.0.0\n"),
            ),
        ]
        for label, mutator in cases:
            with self.subTest(input=label):
                self.assertNotEqual(mutate_and_hash(mutator), base)

    def test_fail_fast_cases(self) -> None:
        mutations: list[tuple[str, Callable[[FakeToolchain], None]]] = [
            ("missing_clang", lambda f: f.which_map.pop("clang")),
            ("missing_clangxx", lambda f: f.which_map.pop("clang++")),
            ("missing_clang_file", lambda f: f.file_hashes.pop("/usr/lib/llvm-21/bin/clang")),
            ("empty_clang_sha", lambda f: f.file_hashes.__setitem__("/usr/lib/llvm-21/bin/clang", "")),
            (
                "empty_clang_version",
                lambda f: f.commands.__setitem__(("/usr/lib/llvm-21/bin/clang", "--version"), "   \n"),
            ),
            (
                "failed_cmake",
                lambda f: f.commands.__setitem__(
                    ("cmake", "--version"), fp_mod.FingerprintError("cmake failed")
                ),
            ),
            (
                "empty_cmake",
                lambda f: f.commands.__setitem__(("cmake", "--version"), ""),
            ),
        ]
        for label, mutator in mutations:
            with self.subTest(case=label):
                fake = make_linux_fake()
                mutator(fake)
                with self.assertRaises(fp_mod.FingerprintError):
                    fp_mod.compute_fingerprint(fp_mod.Platform.LINUX, fake.to_env())


class TestMacosFingerprint(unittest.TestCase):
    def test_deterministic_and_uses_xcrun_resolved_binaries(self) -> None:
        fake = make_macos_fake()
        res = fp_mod.compute_fingerprint(fp_mod.Platform.MACOS, fake.to_env())
        self.assertRegex(res.digest, HEX16_RE)
        self.assertEqual(res.details["sdk_version"], "15.2")
        self.assertEqual(res.details["sdk_build_version"], "24C94")
        # Ensure we invoked the xcrun-resolved absolute binary, not bare PATH names
        self.assertNotIn(["clang", "--version"], fake.invoked_commands)
        self.assertNotIn(["clang++", "--version"], fake.invoked_commands)
        self.assertNotIn(["c++", "--version"], fake.invoked_commands)

    def test_sensitivity_to_each_input(self) -> None:
        base = fp_mod.compute_fingerprint(fp_mod.Platform.MACOS, make_macos_fake().to_env()).digest
        xcode_bin = "/Applications/Xcode_16.2.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin"

        def mutate_and_hash(mutator: Callable[[FakeToolchain], None]) -> str:
            fake = make_macos_fake()
            mutator(fake)
            return fp_mod.compute_fingerprint(fp_mod.Platform.MACOS, fake.to_env()).digest

        cases: list[tuple[str, Callable[[FakeToolchain], None]]] = [
            ("c_sha", lambda f: f.file_hashes.__setitem__(f"{xcode_bin}/clang", "01" * 32)),
            ("cxx_sha", lambda f: f.file_hashes.__setitem__(f"{xcode_bin}/clang++", "02" * 32)),
            (
                "c_ver",
                lambda f: f.commands.__setitem__(
                    (f"{xcode_bin}/clang", "--version"), "Apple clang version 17.0.0\n"
                ),
            ),
            (
                "cxx_ver",
                lambda f: f.commands.__setitem__(
                    (f"{xcode_bin}/clang++", "--version"), "Apple clang version 17.0.0\n"
                ),
            ),
            (
                "sdk_ver",
                lambda f: f.commands.__setitem__(("xcrun", "--show-sdk-version"), "15.3\n"),
            ),
            (
                "sdk_build",
                lambda f: f.commands.__setitem__(("xcrun", "--show-sdk-build-version"), "24D10\n"),
            ),
            (
                "cmake_ver",
                lambda f: f.commands.__setitem__(("cmake", "--version"), "cmake version 3.32.0\n"),
            ),
        ]
        for label, mutator in cases:
            with self.subTest(input=label):
                self.assertNotEqual(mutate_and_hash(mutator), base)

    def test_fail_fast_cases(self) -> None:
        xcode_bin = "/Applications/Xcode_16.2.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin"
        mutations: list[tuple[str, Callable[[FakeToolchain], None]]] = [
            (
                "xcrun_find_clang_fails",
                lambda f: f.commands.__setitem__(
                    ("xcrun", "--find", "clang"), fp_mod.FingerprintError("xcrun error")
                ),
            ),
            (
                "xcrun_find_clangxx_empty",
                lambda f: f.commands.__setitem__(("xcrun", "--find", "clang++"), "\n"),
            ),
            ("missing_resolved_clang", lambda f: f.file_hashes.pop(f"{xcode_bin}/clang")),
            (
                "empty_sdk_version",
                lambda f: f.commands.__setitem__(("xcrun", "--show-sdk-version"), "  \n"),
            ),
            (
                "failed_sdk_build",
                lambda f: f.commands.__setitem__(
                    ("xcrun", "--show-sdk-build-version"), fp_mod.FingerprintError("no sdk")
                ),
            ),
            (
                "failed_cmake",
                lambda f: f.commands.__setitem__(
                    ("cmake", "--version"), fp_mod.FingerprintError("no cmake")
                ),
            ),
        ]
        for label, mutator in mutations:
            with self.subTest(case=label):
                fake = make_macos_fake()
                mutator(fake)
                with self.assertRaises(fp_mod.FingerprintError):
                    fp_mod.compute_fingerprint(fp_mod.Platform.MACOS, fake.to_env())


class TestWindowsFingerprint(unittest.TestCase):
    def test_numeric_sdk_sorting_and_vswhere_prerelease_flag(self) -> None:
        fake = make_windows_fake(
            sdk_dirs=["10.0.9999.0", "10.0.26100.0", "10.0.22621.0", "shared", "10.0.abc.0", "10.0.1.2.3"]
        )
        res = fp_mod.compute_fingerprint(fp_mod.Platform.WINDOWS, fake.to_env())
        self.assertRegex(res.digest, HEX16_RE)
        # 26100 > 9999 numerically (lexicographical sort would wrongly pick 9999)
        self.assertEqual(res.details["windows_sdk_version"], "10.0.26100.0")
        self.assertEqual(res.details["msvc_version"], "14.42.34433")
        self.assertEqual(res.details["powershell_version"], "PowerShell 7.4.6")

        vswhere_calls = [c for c in fake.invoked_commands if c and c[0].endswith("vswhere.exe")]
        self.assertEqual(len(vswhere_calls), 1)
        self.assertIn("-prerelease", vswhere_calls[0])
        self.assertIn("-latest", vswhere_calls[0])

    def test_case_insensitive_programfiles_env_lookup(self) -> None:
        fake = make_windows_fake()
        pf86 = fake.environ.pop("ProgramFiles(x86)")
        fake.environ["PROGRAMFILES(X86)"] = pf86

        res = fp_mod.compute_fingerprint(fp_mod.Platform.WINDOWS, fake.to_env())
        base = fp_mod.compute_fingerprint(fp_mod.Platform.WINDOWS, make_windows_fake().to_env())
        self.assertEqual(res.digest, base.digest)

    def test_powershell_fallback_when_pwsh_missing(self) -> None:
        fake = make_windows_fake(
            pwsh_result=fp_mod.FingerprintError("pwsh not found"),
            powershell_result="5.1.20348.2849\r\n",
        )
        res = fp_mod.compute_fingerprint(fp_mod.Platform.WINDOWS, fake.to_env())
        self.assertRegex(res.digest, HEX16_RE)
        self.assertEqual(res.details["powershell_version"], "5.1.20348.2849")

        base = fp_mod.compute_fingerprint(fp_mod.Platform.WINDOWS, make_windows_fake().to_env())
        self.assertNotEqual(res.digest, base.digest)

    def test_sensitivity_to_each_input(self) -> None:
        base = fp_mod.compute_fingerprint(fp_mod.Platform.WINDOWS, make_windows_fake().to_env()).digest
        pf86 = r"C:\Program Files (x86)"
        vs_path = r"C:\Program Files\Microsoft Visual Studio\2022\Enterprise"
        vc_default = ntpath.join(vs_path, "VC", "Auxiliary", "Build", "Microsoft.VCToolsVersion.default.txt")
        cl_exe = ntpath.join(vs_path, "VC", "Tools", "MSVC", "14.42.34433", "bin", "Hostx64", "x64", "cl.exe")
        sdk_include = ntpath.join(pf86, "Windows Kits", "10", "Include")

        def mutate_and_hash(mutator: Callable[[FakeToolchain], None]) -> str:
            fake = make_windows_fake()
            mutator(fake)
            return fp_mod.compute_fingerprint(fp_mod.Platform.WINDOWS, fake.to_env()).digest

        def change_msvc_ver(f: FakeToolchain) -> None:
            new_ver = "14.52.37025"
            f.files[vc_default] = f"{new_ver}\r\n"
            new_cl = ntpath.join(vs_path, "VC", "Tools", "MSVC", new_ver, "bin", "Hostx64", "x64", "cl.exe")
            f.file_hashes[new_cl] = "cc" * 32

        cases: list[tuple[str, Callable[[FakeToolchain], None]]] = [
            ("msvc_version", change_msvc_ver),
            ("cl_sha256", lambda f: f.file_hashes.__setitem__(cl_exe, "dd" * 32)),
            ("windows_sdk", lambda f: f.dirs.__setitem__(sdk_include, ["10.0.26200.0"])),
            ("cmake", lambda f: f.commands.__setitem__(("cmake", "--version"), "cmake version 4.0.1\r\n")),
            ("powershell", lambda f: f.commands.__setitem__(("pwsh", "--version"), "PowerShell 7.5.0\r\n")),
        ]
        for label, mutator in cases:
            with self.subTest(input=label):
                self.assertNotEqual(mutate_and_hash(mutator), base)

    def test_fail_fast_cases(self) -> None:
        pf86 = r"C:\Program Files (x86)"
        vswhere = ntpath.join(pf86, "Microsoft Visual Studio", "Installer", "vswhere.exe")
        vs_path = r"C:\Program Files\Microsoft Visual Studio\2022\Enterprise"
        vc_default = ntpath.join(vs_path, "VC", "Auxiliary", "Build", "Microsoft.VCToolsVersion.default.txt")
        cl_exe = ntpath.join(vs_path, "VC", "Tools", "MSVC", "14.42.34433", "bin", "Hostx64", "x64", "cl.exe")
        sdk_include = ntpath.join(pf86, "Windows Kits", "10", "Include")
        vswhere_cmd = (
            vswhere,
            "-latest",
            "-prerelease",
            "-products",
            "*",
            "-requires",
            "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
            "-property",
            "installationPath",
        )

        mutations: list[tuple[str, Callable[[FakeToolchain], None]]] = [
            ("missing_programfiles_x86", lambda f: f.environ.pop("ProgramFiles(x86)")),
            ("missing_vswhere", lambda f: f.files.pop(vswhere)),
            (
                "vswhere_nonzero",
                lambda f: f.commands.__setitem__(vswhere_cmd, fp_mod.FingerprintError("exit 1")),
            ),
            ("vswhere_empty", lambda f: f.commands.__setitem__(vswhere_cmd, "\r\n")),
            ("missing_vc_default_txt", lambda f: f.files.pop(vc_default)),
            ("empty_vc_default_txt", lambda f: f.files.__setitem__(vc_default, "  \r\n")),
            ("missing_cl_exe", lambda f: f.file_hashes.pop(cl_exe)),
            ("missing_sdk_dir", lambda f: f.dirs.pop(sdk_include)),
            ("no_numeric_sdk_dirs", lambda f: f.dirs.__setitem__(sdk_include, ["shared", "um", "10.0.1"])),
            (
                "failed_cmake",
                lambda f: f.commands.__setitem__(("cmake", "--version"), fp_mod.FingerprintError("no cmake")),
            ),
            (
                "both_powershells_fail",
                lambda f: (
                    f.commands.__setitem__(("pwsh", "--version"), fp_mod.FingerprintError("no pwsh")),
                    f.commands.__setitem__(
                        ("powershell", "-NoProfile", "-Command", "$PSVersionTable.PSVersion.ToString()"),
                        fp_mod.FingerprintError("no powershell"),
                    ),
                ),
            ),
        ]
        for label, mutator in mutations:
            with self.subTest(case=label):
                fake = make_windows_fake()
                mutator(fake)
                with self.assertRaises(fp_mod.FingerprintError):
                    fp_mod.compute_fingerprint(fp_mod.Platform.WINDOWS, fake.to_env())


class TestGithubOutputAndCli(unittest.TestCase):
    def test_write_github_output_bomless_utf8_and_appends(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "github_output.txt"
            out_path.write_bytes(b"existing=value\n")

            fp_mod.write_github_output(str(out_path), "0123456789abcdef")

            raw = out_path.read_bytes()
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), "GITHUB_OUTPUT must not have UTF-8 BOM")
            self.assertNotIn(b"\r\n", raw)
            self.assertEqual(raw, b"existing=value\nhash=0123456789abcdef\n")

    def test_write_github_output_edge_cases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)

            # Appending to an existing file without a trailing newline inserts LF separator
            no_nl = tmp_path / "no_trailing_newline.txt"
            no_nl.write_bytes(b"existing=value")
            fp_mod.write_github_output(str(no_nl), "0123456789abcdef")
            self.assertEqual(no_nl.read_bytes(), b"existing=value\nhash=0123456789abcdef\n")

            # Appending to an existing file with CRLF does not double-insert newline
            crlf = tmp_path / "crlf.txt"
            crlf.write_bytes(b"existing=value\r\n")
            fp_mod.write_github_output(str(crlf), "fedcba9876543210")
            self.assertEqual(crlf.read_bytes(), b"existing=value\r\nhash=fedcba9876543210\n")

            # Writing to a path containing spaces
            spaced_dir = tmp_path / "dir with spaces"
            spaced_dir.mkdir()
            spaced_out = spaced_dir / "github output.txt"
            fp_mod.write_github_output(str(spaced_out), "abcdef0123456789")
            raw = spaced_out.read_bytes()
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"))
            self.assertEqual(raw, b"hash=abcdef0123456789\n")

            # Failing fast when output_path points to a directory (both helper and CLI)
            with self.assertRaises(fp_mod.FingerprintError):
                fp_mod.write_github_output(str(spaced_dir), "abcdef0123456789")

            stderr = io.StringIO()
            rc = fp_mod.main(
                ["--platform", "linux", "--github-output", str(spaced_dir)],
                env=make_linux_fake().to_env(),
                stdout=io.StringIO(),
                stderr=stderr,
            )
            self.assertEqual(rc, 1)
            self.assertIn("Error:", stderr.getvalue())

    def test_cli_main_writes_output_and_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "out.txt"
            fake = make_linux_fake()
            stdout = io.StringIO()
            stderr = io.StringIO()

            rc = fp_mod.main(
                ["--platform", "linux", "--github-output", str(out_path)],
                env=fake.to_env(),
                stdout=stdout,
                stderr=stderr,
            )

            self.assertEqual(rc, 0)
            self.assertEqual(stderr.getvalue(), "")
            raw = out_path.read_bytes()
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"))
            text = raw.decode("utf-8")
            self.assertTrue(text.startswith("hash=") and text.endswith("\n"))
            digest = text[len("hash=") :].strip()
            self.assertRegex(digest, HEX16_RE)
            self.assertIn(f"Toolchain fingerprint (linux): {digest}", stdout.getvalue())

    def test_cli_main_uses_env_github_output_and_handles_empty(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_out = Path(tmp) / "env_out.txt"
            fake = make_macos_fake()
            fake.environ["GITHUB_OUTPUT"] = str(env_out)

            rc = fp_mod.main(
                [],
                env=fake.to_env(),
                stdout=io.StringIO(),
                stderr=io.StringIO(),
                host_platform="darwin",
            )
            self.assertEqual(rc, 0)
            self.assertTrue(env_out.exists())
            self.assertRegex(env_out.read_text(encoding="utf-8").strip(), r"^hash=[0-9a-f]{16}$")

            # Explicit empty --github-output suppresses writing even if env var is set
            env_out2 = Path(tmp) / "env_out2.txt"
            fake2 = make_macos_fake()
            fake2.environ["GITHUB_OUTPUT"] = str(env_out2)
            rc2 = fp_mod.main(
                ["--platform", "macos", "--github-output", ""],
                env=fake2.to_env(),
                stdout=io.StringIO(),
                stderr=io.StringIO(),
            )
            self.assertEqual(rc2, 0)
            self.assertFalse(env_out2.exists())

            # Unset / empty GITHUB_OUTPUT succeeds without error
            fake3 = make_linux_fake()
            fake3.environ["GITHUB_OUTPUT"] = ""
            rc3 = fp_mod.main(
                ["--platform", "linux"],
                env=fake3.to_env(),
                stdout=io.StringIO(),
                stderr=io.StringIO(),
            )
            self.assertEqual(rc3, 0)

    def test_cli_main_error_returns_nonzero_and_does_not_write_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "should_not_exist.txt"
            fake = make_linux_fake()
            fake.which_map.pop("clang")
            stdout = io.StringIO()
            stderr = io.StringIO()

            rc = fp_mod.main(
                ["--platform", "linux", "--github-output", str(out_path)],
                env=fake.to_env(),
                stdout=stdout,
                stderr=stderr,
            )
            self.assertEqual(rc, 1)
            self.assertEqual(stdout.getvalue(), "")
            self.assertIn("Error:", stderr.getvalue())
            self.assertFalse(out_path.exists())

    def test_cli_main_unsupported_host_platform(self) -> None:
        stderr = io.StringIO()
        rc = fp_mod.main(
            [],
            env=make_linux_fake().to_env(),
            stdout=io.StringIO(),
            stderr=stderr,
            host_platform="freebsd14",
        )
        self.assertEqual(rc, 1)
        self.assertIn("Unsupported platform", stderr.getvalue())

    def test_real_host_linux_smoke_if_tools_available(self) -> None:
        if not sys.platform.startswith("linux"):
            self.skipTest("Linux-only real-seam smoke test")
        if not (shutil.which("clang") and shutil.which("clang++") and shutil.which("cmake")):
            self.skipTest("clang/clang++/cmake not installed on host")

        script = SCRIPTS_DIR / "ci_toolchain_fingerprint.py"
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "github_output.txt"
            proc1 = subprocess.run(
                [sys.executable, str(script), "--platform", "linux", "--github-output", str(out_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc1.returncode, 0, proc1.stderr)
            raw = out_path.read_bytes()
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"))
            m = re.fullmatch(r"hash=([0-9a-f]{16})\n", raw.decode("utf-8"))
            self.assertIsNotNone(m, f"Unexpected GITHUB_OUTPUT: {raw!r}")

            out_path2 = Path(tmp) / "github_output2.txt"
            proc2 = subprocess.run(
                [sys.executable, str(script), "--platform", "linux", "--github-output", str(out_path2)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc2.returncode, 0, proc2.stderr)
            self.assertEqual(raw, out_path2.read_bytes())


class TestDefaultEnvHelpers(unittest.TestCase):
    def test_default_sha256_and_read_text_and_list_dirs(self) -> None:
        env = fp_mod.default_env()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sample = tmp_path / "sample.bin"
            payload = b"hello securefs\n"
            sample.write_bytes(payload)
            self.assertEqual(env.sha256_file(str(sample)), hashlib.sha256(payload).hexdigest())

            bom_file = tmp_path / "bom.txt"
            bom_file.write_bytes(b"\xef\xbb\xbf14.42.34433\r\n")
            self.assertEqual(env.read_text(str(bom_file)).strip(), "14.42.34433")

            (tmp_path / "10.0.26100.0").mkdir()
            (tmp_path / "10.0.9999.0").mkdir()
            (tmp_path / "not_a_dir.txt").write_text("x", encoding="utf-8")
            dirs = sorted(env.list_dirs(str(tmp_path)))
            self.assertEqual(dirs, ["10.0.26100.0", "10.0.9999.0"])

            with self.assertRaises(fp_mod.FingerprintError):
                env.sha256_file(str(tmp_path / "missing"))
            with self.assertRaises(fp_mod.FingerprintError):
                env.read_text(str(tmp_path / "missing"))
            with self.assertRaises(fp_mod.FingerprintError):
                env.list_dirs(str(tmp_path / "missing_dir"))

    def test_default_run_cmd(self) -> None:
        env = fp_mod.default_env()
        out = env.run_cmd([sys.executable, "-c", "print('ok')"])
        self.assertEqual(out.strip(), "ok")

        with self.assertRaises(fp_mod.FingerprintError):
            env.run_cmd([sys.executable, "-c", "import sys; sys.exit(3)"])

        with self.assertRaises(fp_mod.FingerprintError):
            env.run_cmd(["definitely-not-a-real-binary-securefs-test-12345"])


if __name__ == "__main__":
    unittest.main()
