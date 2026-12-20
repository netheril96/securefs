#!/usr/bin/env python3
# coding: utf-8
import json
import os
import shlex
import shutil
import subprocess
import sys
import unittest
import xml.etree.ElementTree as ET
from typing import Dict, List, Optional, Set


def _get_source_dir() -> str:
    env_dir = os.environ.get("SECUREFS_SOURCE_DIR")
    if env_dir:
        return env_dir
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read_strict_utf8_no_bom(path: str) -> str:
    with open(path, "rb") as f:
        raw = f.read()
    if raw.startswith(b"\xef\xbb\xbf"):
        raise AssertionError(f"{path} must not contain a UTF-8 BOM")
    return raw.decode("utf-8")


def _extract_clang_format_globs(cmd_line: str) -> List[str]:
    tokens = shlex.split(cmd_line)
    if "clang-format" not in tokens:
        raise AssertionError(f"Expected clang-format in command: {cmd_line}")
    idx = tokens.index("clang-format")
    return [tok for tok in tokens[idx + 1 :] if not tok.startswith("-")]


def _check_inherits(
    test_case: unittest.TestCase,
    presets: List[Dict],
    known_names: Set[str],
    kind: str,
) -> None:
    for preset in presets:
        inherits = preset.get("inherits")
        if inherits is None:
            continue
        targets = [inherits] if isinstance(inherits, str) else list(inherits)
        for target in targets:
            test_case.assertIn(
                target,
                known_names,
                f"{kind} preset {preset.get('name')!r} inherits unknown target {target!r}",
            )


class StaticBundlesTestCase(unittest.TestCase):
    source_dir: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.source_dir = _get_source_dir()

    def test_cmake_presets_json_valid(self) -> None:
        path = os.path.join(self.source_dir, "CMakePresets.json")
        data = json.loads(_read_strict_utf8_no_bom(path))
        self.assertIsInstance(data, dict)

        configure_presets = data.get("configurePresets")
        build_presets = data.get("buildPresets")
        test_presets = data.get("testPresets")
        self.assertIsInstance(configure_presets, list)
        self.assertTrue(configure_presets)
        self.assertIsInstance(build_presets, list)
        self.assertTrue(build_presets)
        self.assertIsInstance(test_presets, list)
        self.assertTrue(test_presets)

        configure_names = {p["name"] for p in configure_presets}
        build_names = {p["name"] for p in build_presets}
        test_names = {p["name"] for p in test_presets}

        _check_inherits(self, configure_presets, configure_names, "configure")
        _check_inherits(self, build_presets, build_names, "build")
        _check_inherits(self, test_presets, test_names, "test")

        for preset in build_presets:
            if not preset.get("hidden", False) or "configurePreset" in preset:
                self.assertIn(preset.get("configurePreset"), configure_names)
        for preset in test_presets:
            if not preset.get("hidden", False) or "configurePreset" in preset:
                self.assertIn(preset.get("configurePreset"), configure_names)

    def test_vcpkg_json_valid(self) -> None:
        path = os.path.join(self.source_dir, "vcpkg.json")
        data = json.loads(_read_strict_utf8_no_bom(path))
        self.assertIsInstance(data, dict)
        deps = data.get("dependencies")
        self.assertIsInstance(deps, list)
        self.assertTrue(deps)

    def test_securefs_manifest_xml_valid(self) -> None:
        path = os.path.join(self.source_dir, "securefs.manifest")
        text = _read_strict_utf8_no_bom(path)
        root = ET.fromstring(text)
        self.assertTrue(root.tag.endswith("assembly"))

    def test_format_sh_matches_podman_dev(self) -> None:
        format_sh_path = os.path.join(self.source_dir, "format.sh")
        podman_dev_path = os.path.join(self.source_dir, "scripts", "podman-dev.sh")

        format_sh_lines = _read_strict_utf8_no_bom(format_sh_path).splitlines()
        format_sh_cmds = [
            line.strip()
            for line in format_sh_lines
            if line.strip().startswith("clang-format")
        ]
        self.assertEqual(len(format_sh_cmds), 1)
        format_sh_globs = _extract_clang_format_globs(format_sh_cmds[0])

        podman_dev_lines = _read_strict_utf8_no_bom(podman_dev_path).splitlines()
        format_cmd_line: Optional[str] = None
        for line in podman_dev_lines:
            if line.startswith("FORMAT_CMD="):
                format_cmd_line = line[len("FORMAT_CMD=") :].strip().strip("'\"")
                break
        self.assertIsNotNone(format_cmd_line)
        assert format_cmd_line is not None
        clang_part = next(
            part.strip()
            for part in format_cmd_line.split("&&")
            if "clang-format" in part
        )
        podman_globs = _extract_clang_format_globs(clang_part)

        expected_globs = [
            "sources/*.h",
            "sources/*.cpp",
            "test/*.h",
            "test/*.cpp",
            "protos/*.proto",
        ]
        self.assertEqual(format_sh_globs, expected_globs)
        self.assertEqual(podman_globs, expected_globs)

    def test_shell_scripts_bash_syntax(self) -> None:
        if sys.platform == "win32":
            self.skipTest("bash syntax check runs on POSIX platforms")
        bash = shutil.which("bash")
        self.assertIsNotNone(bash)
        assert bash is not None
        scripts = [
            os.path.join(self.source_dir, "format.sh"),
            os.path.join(self.source_dir, "scripts", "podman-dev.sh"),
            os.path.join(self.source_dir, "scripts", "podman-build.sh"),
        ]
        for script in scripts:
            res = subprocess.run(
                [bash, "-n", script],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(
                res.returncode, 0, f"bash -n failed for {script}: {res.stderr}"
            )

    def test_doc_matches_usage_md(self) -> None:
        securefs_binary = os.environ.get("SECUREFS_BINARY", "")
        self.assertTrue(
            securefs_binary and os.path.isfile(securefs_binary),
            f"SECUREFS_BINARY must point to an existing executable, got {securefs_binary!r}",
        )
        res = subprocess.run(
            [securefs_binary, "doc"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        doc_output = res.stdout.replace("\r\n", "\n")
        if sys.platform == "darwin":
            doc_output = doc_output.replace(
                "Defaults to nfc on macOS and none on other platforms. *Default: nfc.*",
                "Defaults to nfc on macOS and none on other platforms. *Default: none.*",
            )
        usage_md = _read_strict_utf8_no_bom(
            os.path.join(self.source_dir, "docs", "usage.md")
        ).replace("\r\n", "\n")
        self.assertEqual(doc_output, usage_md)


if __name__ == "__main__":
    unittest.main()
