#!/usr/bin/python3
# coding: utf-8
import atexit
import contextlib
import ctypes
import ctypes.util
import errno
import faulthandler
import functools
import inspect
import json
import logging
import os
import platform
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from typing import Any, Dict, Iterator, List, Optional, Protocol, Sequence, Set, Tuple, Type
import enum
import unicodedata
from collections import namedtuple
import multiprocessing
import random
import io


faulthandler.enable()


SECUREFS_BINARY = os.environ["SECUREFS_BINARY"]
if not os.path.isfile(SECUREFS_BINARY):
    raise ValueError(f"{repr(SECUREFS_BINARY)} is not a file!")

if sys.platform != "win32":
    try:
        import xattr
    except ImportError:
        if os.getenv("SECUREFS_TEST_FORCE_XATTR") in ("1", "true", "yes", "on"):
            raise ValueError("SECUREFS_TEST_FORCE_XATTR is on but xattr import fails")
        sys.stderr.write(
            'Importing module "xattr" failed. Testing for extended attribute support is skipped\n'
        )
        xattr = None
else:
    xattr = None


if sys.platform == "win32":

    def ismount(path):
        # Not all reparse points are mounts, but in our test, that is close enough
        attribute = ctypes.windll.kernel32.GetFileAttributesW(path.rstrip("/\\"))
        return attribute != -1 and (attribute & 0x400) == 0x400

    def statvfs(path):
        if not ctypes.windll.kernel32.GetDiskFreeSpaceExW(path, None, None, None):
            raise ctypes.WinError()

else:
    ismount = os.path.ismount
    statvfs = os.statvfs

if sys.platform != "win32":
    _LSAN_SUPP_PATH = os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "lsan.supp"
    )
    _existing_lsan = os.environ.get("LSAN_OPTIONS", "").strip()
    if "suppressions=" not in _existing_lsan:
        _supp_opt = f"suppressions='{_LSAN_SUPP_PATH}'"
        os.environ["LSAN_OPTIONS"] = (
            f"{_existing_lsan}:{_supp_opt}" if _existing_lsan else _supp_opt
        )


@functools.lru_cache(maxsize=1)
def get_libfuse_version() -> Optional[int]:
    """Parses `libfuse <N>` from `securefs version` (None on Windows WinFsp)."""
    res = subprocess.run(
        [SECUREFS_BINARY, "version"],
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    )
    match = re.search(r"^libfuse\s+(\d+)\b", res.stdout, re.MULTILINE)
    if match is None:
        return None
    return int(match.group(1))


class Waitable(Protocol):
    def wait(self, timeout: Optional[float] = None) -> Any: ...


class PidFileWaitable:
    def __init__(self, pid_file_name: str):
        self.pid_file_name = pid_file_name

    def wait(self, timeout: Optional[float] = None) -> int:
        """
        Waits for the PID file to not exist.

        Args:
            timeout: Maximum time in seconds to wait. If None, waits indefinitely.

        Returns:
            0 if the file exists.

        Raises:
            TimeoutError: If the timeout is reached before the file exists.
        """
        start_time = time.monotonic()
        polling_interval = 0.032  # 32ms

        while True:
            if not os.path.exists(self.pid_file_name):
                return 0

            if timeout is not None:
                if time.monotonic() - start_time >= timeout:
                    raise TimeoutError(
                        f"Timeout waiting for PID file '{self.pid_file_name}' after {timeout:.3f} seconds"
                    )

            time.sleep(polling_interval)


# Never use the system temp directory (TMPDIR / /tmp), which is typically
# tmpfs and hides real disk filesystem behavior. Isolate every test in its
# own unique subdirectory under <cwd>/tmp instead.
TEST_TEMP_BASE_DIR = os.path.abspath("tmp")


def _ensure_temp_base_dir() -> str:
    os.makedirs(TEST_TEMP_BASE_DIR, exist_ok=True)
    return TEST_TEMP_BASE_DIR


def _cleanup_empty_temp_base_dir() -> None:
    try:
        os.rmdir(TEST_TEMP_BASE_DIR)
    except OSError:
        pass


atexit.register(_cleanup_empty_temp_base_dir)


def make_temp_dir(prefix: str) -> tempfile.TemporaryDirectory:
    for _ in range(8):
        try:
            return tempfile.TemporaryDirectory(
                prefix=prefix, dir=_ensure_temp_base_dir()
            )
        except FileNotFoundError:
            # A concurrent process's atexit handler may have removed an empty
            # TEST_TEMP_BASE_DIR between makedirs() and TemporaryDirectory().
            continue
    return tempfile.TemporaryDirectory(prefix=prefix, dir=_ensure_temp_base_dir())


def _create_pid_file() -> str:
    for _ in range(8):
        try:
            pid_fd, pid_file = tempfile.mkstemp(
                prefix="pidfile", suffix=".pid", dir=_ensure_temp_base_dir()
            )
            os.close(pid_fd)
            return pid_file
        except FileNotFoundError:
            continue
    pid_fd, pid_file = tempfile.mkstemp(
        prefix="pidfile", suffix=".pid", dir=_ensure_temp_base_dir()
    )
    os.close(pid_fd)
    return pid_file


def _remove_file_if_exists(path: str) -> None:
    try:
        os.remove(path)
    except FileNotFoundError:
        pass


def _terminate_process(p: subprocess.Popen, timeout: float = 5.0) -> None:
    if p.poll() is not None:
        return
    try:
        p.terminate()
    except ProcessLookupError:
        p.wait()
        return
    try:
        p.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            p.kill()
        except ProcessLookupError:
            pass
        p.wait()


def _cleanup_failed_mount(
    p: Optional[subprocess.Popen],
    mount_point: str,
    background: bool,
    pid_file: Optional[str],
) -> None:
    if background:
        if p is not None:
            _terminate_process(p)
        if pid_file is not None:
            _remove_file_if_exists(pid_file)
        return
    if p is None:
        return
    if p.poll() is None:
        try:
            securefs_unmount(p=p, mount_point=mount_point)
        except Exception:
            logging.exception("Cleanup unmount failed during mount error")
    else:
        p.wait()


def securefs_mount(
    data_dir: str,
    mount_point: str,
    password: Optional[str],
    keyfile: Optional[str] = None,
    config_filename: Optional[str] = None,
    plain_text_names: bool = False,
    background: bool = False,
    extra_args: Sequence[str] = (),
    normalization: Optional[str] = "none",
) -> Waitable:
    env = os.environ.copy()
    pid_file: Optional[str] = None
    command = [
        SECUREFS_BINARY,
        "mount",
        data_dir,
        mount_point,
    ]
    if normalization is not None:
        command.extend(["--normalization", normalization])
    if background:
        command.append("-b")
        pid_file = _create_pid_file()
        env["SECUREFS_PID_FILE"] = pid_file
    if password:
        command.append("--pass")
        command.append(password)
    if keyfile:
        command.append("--keyfile")
        command.append(keyfile)
    if config_filename:
        command.append("--config")
        command.append(config_filename)
    if plain_text_names:
        command.append("--plain-text-names")
    if extra_args:
        command.extend(extra_args)
    logging.info("Start mounting, command:\n%s", " ".join(command))
    p: Optional[subprocess.Popen] = None
    try:
        p = subprocess.Popen(command, env=env)
        if background:
            if p.wait(timeout=10):
                raise subprocess.CalledProcessError(p.returncode, p.args)
            assert pid_file is not None
            return PidFileWaitable(pid_file_name=pid_file)

        for _ in range(600):
            try:
                p.wait(timeout=0.01)
            except subprocess.TimeoutExpired:
                pass
            if p.returncode is not None:
                raise subprocess.CalledProcessError(p.returncode, p.args)
            if subprocess.call([SECUREFS_BINARY, "ismount", mount_point]) == 0:
                return p

        raise TimeoutError(f"Failed to mount {repr(mount_point)} after many attempts")
    except BaseException:
        _cleanup_failed_mount(p, mount_point, background, pid_file)
        raise


def _cleanup_mounted_repo(
    p: Waitable, mount_point: str, check_returncode: bool = True
) -> None:
    if isinstance(p, subprocess.Popen):
        if p.poll() is not None:
            if check_returncode and p.returncode:
                raise subprocess.CalledProcessError(p.returncode, p.args)
            return
        if subprocess.call([SECUREFS_BINARY, "ismount", mount_point]) == 0:
            try:
                securefs_unmount(p, mount_point)
            except Exception:
                if check_returncode:
                    raise
                logging.exception("Cleanup unmount failed after test exception")
            return
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            _terminate_process(p)
            if check_returncode:
                raise
            return
        if check_returncode and p.returncode:
            raise subprocess.CalledProcessError(p.returncode, p.args)
        return

    if isinstance(p, PidFileWaitable):
        try:
            if subprocess.call([SECUREFS_BINARY, "ismount", mount_point]) == 0:
                try:
                    securefs_unmount(p, mount_point)
                except Exception:
                    if check_returncode:
                        raise
                    logging.exception("Cleanup unmount failed after test exception")
            elif os.path.exists(p.pid_file_name):
                try:
                    p.wait(timeout=5)
                except Exception:
                    if check_returncode:
                        raise
                    logging.exception("Cleanup pid wait failed after test exception")
        finally:
            _remove_file_if_exists(p.pid_file_name)
        return

    try:
        securefs_unmount(p, mount_point)
    except Exception:
        if check_returncode:
            raise
        logging.exception("Cleanup unmount failed after test exception")


@contextlib.contextmanager
def mounted_repo(
    data_dir: str,
    mount_point: str,
    password: Optional[str],
    keyfile: Optional[str] = None,
    config_filename: Optional[str] = None,
    plain_text_names: bool = False,
    background: bool = False,
    extra_args: Sequence[str] = (),
    normalization: Optional[str] = "none",
) -> Iterator[Waitable]:
    p = securefs_mount(
        data_dir,
        mount_point,
        password=password,
        keyfile=keyfile,
        config_filename=config_filename,
        plain_text_names=plain_text_names,
        background=background,
        extra_args=extra_args,
        normalization=normalization,
    )
    succeeded = False
    try:
        yield p
        succeeded = True
    finally:
        _cleanup_mounted_repo(p, mount_point, check_returncode=succeeded)


def securefs_unmount(p: Waitable, mount_point: str):
    logging.info("Unmounting %s", mount_point)
    unmount_err: Optional[BaseException] = None
    try:
        subprocess.check_call([SECUREFS_BINARY, "unmount", mount_point])
    except BaseException as exc:
        unmount_err = exc
    try:
        p.wait(timeout=5)
    except BaseException as exc:
        if isinstance(p, subprocess.Popen):
            _terminate_process(p)
        if unmount_err is None:
            raise
        raise unmount_err from exc
    finally:
        if isinstance(p, PidFileWaitable):
            _remove_file_if_exists(p.pid_file_name)
    if unmount_err is not None:
        raise unmount_err
    if isinstance(p, subprocess.Popen) and p.returncode:
        raise subprocess.CalledProcessError(p.returncode, p.args)


class RepoFormat(enum.Enum):
    LITE = 4
    FULL = 2


class Sensitivity(enum.Enum):
    SENSITIVE = "sensitive"
    INSENSITIVE = "insensitive"


def securefs_create(
    data_dir: str,
    fmt: RepoFormat,
    password: Optional[str],
    keyfile: Optional[str] = None,
    max_padding: int = 0,
    config_destination: Optional[str] = None,
    case: Sensitivity = Sensitivity.SENSITIVE,
    uninorm: Sensitivity = Sensitivity.SENSITIVE,
):
    if config_destination:
        _remove_file_if_exists(config_destination)
    command = [
        SECUREFS_BINARY,
        "create",
        data_dir,
        "--max-padding",
        str(max_padding),
        "--argon2-t",
        "2",
        "--argon2-m",
        "16",
        "--argon2-p",
        "2",
        "-f",
        fmt.name,
        "--case",
        case.value,
        "--uninorm",
        uninorm.value,
    ]
    if password:
        command.append("--pass")
        command.append(password)
    if keyfile:
        command.append("--keyfile")
        command.append(keyfile)
    if config_destination:
        command.append("--config")
        command.append(config_destination)
    logging.info("Creating securefs repo with command %s", command)
    subprocess.check_call(command)


def securefs_chpass(
    data_dir,
    old_pass: Optional[str] = None,
    new_pass: Optional[str] = None,
    old_keyfile: Optional[str] = None,
    new_keyfile: Optional[str] = None,
    use_stdin: bool = True,
):
    if not old_pass and not old_keyfile:
        raise ValueError("At least one of old_pass and old_keyfile must be specified")
    if not new_pass and not new_keyfile:
        raise ValueError("At least one of new_pass and new_keyfile must be specified")

    args = [
        SECUREFS_BINARY,
        "chpass",
        data_dir,
        "--argon2-t",
        "3",
        "--argon2-m",
        "16",
        "--argon2-p",
        "2",
    ]
    if old_pass:
        if use_stdin:
            args.append("--askoldpass")
        else:
            args.append("--oldpass")
            args.append(old_pass)
    if new_pass:
        if use_stdin:
            args.append("--asknewpass")
        else:
            args.append("--newpass")
            args.append(new_pass)
    if old_keyfile:
        args.append("--oldkeyfile")
        args.append(old_keyfile)
    if new_keyfile:
        args.append("--newkeyfile")
        args.append(new_keyfile)
    logging.info("Executing command: %s", args)
    with subprocess.Popen(
        args,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
    ) as p:
        input = ""
        if use_stdin:
            if old_pass:
                input += old_pass + "\n"
            if new_pass:
                input += (new_pass + "\n") * 2
        out, err = p.communicate(input=input, timeout=30)
        if p.returncode:
            raise subprocess.CalledProcessError(p.returncode, args, out, err)


def get_data_dir(fmt: RepoFormat, parent_dir: Optional[str] = None):
    return tempfile.mkdtemp(
        prefix=f"securefs.{fmt}.data🔐", dir=parent_dir or _ensure_temp_base_dir()
    )


def get_mount_point(parent_dir: Optional[str] = None):
    result = tempfile.mkdtemp(
        prefix="securefs.mount🔓", dir=parent_dir or _ensure_temp_base_dir()
    )
    os.rmdir(result)
    return result


@enum.unique
class SecretInputMode(enum.IntEnum):
    PASSWORD = 0b1
    KEYFILE = 0b10
    PASSWORD_WITH_KEYFILE = PASSWORD | KEYFILE
    KEYFILE2 = KEYFILE | 0b1000
    PASSWORD_WITH_KEYFILE2 = PASSWORD | KEYFILE2


def parametrize(possible_args: Sequence[Sequence]):
    def real_parametrize(func):
        sig = inspect.signature(func)
        for l in possible_args:
            if len(l) != len(sig.parameters):
                raise ValueError(
                    "The possible arguments list does not match the parameters"
                )
        for l in possible_args:
            cls = func(*l)
            if cls is None:
                continue
            assert isinstance(cls, type)
            kwargs = {}
            for l, p in zip(l, sig.parameters.keys()):
                kwargs[p] = l
            cls_name = cls.__name__ + repr(kwargs)
            globals()[cls_name] = type(cls_name, (cls,), {})  # type: ignore
        return func

    return real_parametrize


def is_freebsd():
    return sys.platform.startswith("freebsd")


@parametrize(
    [
        (
            RepoFormat.LITE,
            SecretInputMode.PASSWORD,
            0,
            False,
            Sensitivity.SENSITIVE,
            Sensitivity.SENSITIVE,
            False,
        ),
        (
            RepoFormat.LITE,
            SecretInputMode.KEYFILE,
            15,
            False,
            Sensitivity.SENSITIVE,
            Sensitivity.SENSITIVE,
            True,
        ),
        (
            RepoFormat.LITE,
            SecretInputMode.PASSWORD_WITH_KEYFILE,
            3,
            True,
            Sensitivity.SENSITIVE,
            Sensitivity.SENSITIVE,
            False,
        ),
        (
            RepoFormat.LITE,
            SecretInputMode.KEYFILE2,
            0,
            False,
            Sensitivity.SENSITIVE,
            Sensitivity.SENSITIVE,
            False,
        ),
        (
            RepoFormat.LITE,
            SecretInputMode.PASSWORD_WITH_KEYFILE2,
            17,
            False,
            Sensitivity.SENSITIVE,
            Sensitivity.SENSITIVE,
            False,
        ),
        (
            RepoFormat.FULL,
            SecretInputMode.PASSWORD,
            0,
            False,
            Sensitivity.SENSITIVE,
            Sensitivity.SENSITIVE,
            False,
        ),
        (
            RepoFormat.FULL,
            SecretInputMode.KEYFILE,
            15,
            False,
            Sensitivity.SENSITIVE,
            Sensitivity.SENSITIVE,
            True,
        ),
        (
            RepoFormat.FULL,
            SecretInputMode.PASSWORD_WITH_KEYFILE,
            3,
            True,
            Sensitivity.SENSITIVE,
            Sensitivity.SENSITIVE,
            False,
        ),
        (
            RepoFormat.FULL,
            SecretInputMode.KEYFILE2,
            0,
            False,
            Sensitivity.INSENSITIVE,
            Sensitivity.SENSITIVE,
            False,
        ),
        (
            RepoFormat.FULL,
            SecretInputMode.PASSWORD_WITH_KEYFILE2,
            15,
            False,
            Sensitivity.SENSITIVE,
            Sensitivity.INSENSITIVE,
            False,
        ),
    ]
)
def make_test_case(
    fmt: RepoFormat,
    mode: SecretInputMode,
    max_padding: int,
    plain_text_names: bool,
    case: Sensitivity = Sensitivity.SENSITIVE,
    uninorm: Sensitivity = Sensitivity.SENSITIVE,
    background: bool = False,
):
    class SimpleSecureFSTestBase(unittest.TestCase):
        temp_dir: tempfile.TemporaryDirectory
        data_dir: str
        password: Optional[str]
        keyfile: Optional[str]
        mount_point: str
        securefs_process: Optional[Waitable]
        config_file: Optional[str]
        has_mounted: bool = False

        @classmethod
        def setUpClass(cls):
            cls.temp_dir = make_temp_dir(prefix=f"securefs.{fmt.name}.")
            cls.addClassCleanup(cls.temp_dir.cleanup)
            cls.data_dir = get_data_dir(fmt, cls.temp_dir.name)
            cls.mount_point = get_mount_point(cls.temp_dir.name)
            cls.password = "pvj8lRgrrsqzlr" if mode & SecretInputMode.PASSWORD else None
            cls.keyfile = (
                generate_keyfile(cls.temp_dir.name)
                if mode & SecretInputMode.KEYFILE
                else None
            )
            cls.config_file = (
                generate_keyfile(cls.temp_dir.name) if plain_text_names else None
            )
            securefs_create(
                data_dir=cls.data_dir,
                password=cls.password,
                fmt=fmt,
                keyfile=cls.keyfile,
                max_padding=max_padding,
                config_destination=cls.config_file,
                case=case,
                uninorm=uninorm,
            )
            cls.mount()

        @classmethod
        def tearDownClass(cls):
            cls.unmount()

        @classmethod
        def mount(cls):
            cls.securefs_process = securefs_mount(
                cls.data_dir,
                cls.mount_point,
                password=cls.password,
                keyfile=cls.keyfile,
                config_filename=cls.config_file,
                plain_text_names=plain_text_names,
                background=background,
            )
            cls.has_mounted = True

        @classmethod
        def unmount(cls):
            if not cls.has_mounted:
                return
            assert cls.securefs_process
            try:
                securefs_unmount(cls.securefs_process, cls.mount_point)
            finally:
                cls.securefs_process = None
                cls.has_mounted = False

        if fmt == RepoFormat.LITE and not plain_text_names and not is_freebsd():

            def test_long_name(self):
                dir_path = os.path.join(self.mount_point, "k" * 200)
                balloon_path = os.path.join(self.mount_point, "🎈" * 70)
                try:
                    os.mkdir(dir_path)
                    with open(os.path.join(dir_path, "✅" * 70), "w") as f:
                        f.write("test" * 70)
                    os.rename(
                        os.path.join(dir_path, "✅" * 70),
                        os.path.join(dir_path, "d" * 222),
                    )
                    self.assertSetEqual(
                        set(os.listdir(dir_path)),
                        {"d" * 222},
                    )
                    os.rename(
                        os.path.join(dir_path, "d" * 222),
                        balloon_path,
                    )
                    self.assertIn(
                        "🎈" * 70,
                        set(os.listdir(os.path.join(self.mount_point))),
                    )
                    st = os.stat(balloon_path)
                    self.assertEqual(st.st_size, 4 * 70)
                    os.rename(
                        balloon_path,
                        os.path.join(dir_path, "🎈" * 2),
                    )
                    self.assertSetEqual(
                        set(os.listdir(dir_path)),
                        {"🎈" * 2},
                    )

                    if sys.platform != "win32":
                        os.symlink(
                            "b🔼🎈" * 30,
                            os.path.join(dir_path, "🔼" * 64),
                        )
                        self.assertEqual(
                            "b🔼🎈" * 30,
                            os.readlink(os.path.join(dir_path, "🔼" * 64)),
                        )
                        os.link(
                            os.path.join(dir_path, "🎈" * 2),
                            os.path.join(dir_path, "✅" * 60),
                        )
                        self.assertEqual(
                            os.stat(os.path.join(dir_path, "✅" * 60)).st_nlink,
                            2,
                        )
                    all_names = os.listdir(dir_path)
                    if sys.platform != "win32":
                        self.assertIn("🔼" * 64, all_names)
                        self.assertIn("✅" * 60, all_names)
                    self.assertIn("🎈" * 2, all_names)
                finally:
                    shutil.rmtree(dir_path, ignore_errors=True)
                    try:
                        os.remove(balloon_path)
                    except FileNotFoundError:
                        pass

        if xattr is not None:

            def test_xattr(self):
                assert xattr is not None
                golden_mapping = {
                    "user.abc": b"def",
                    "user.123": b"456",
                    "user.AbCdeEf_kkGh": os.urandom(65),
                }
                if sys.platform == "darwin":
                    golden_mapping["com.apple.FinderInfo"] = os.urandom(32)
                fn = os.path.join(self.mount_point, str(uuid.uuid4()))
                try:
                    with open(fn, "wt") as f:
                        f.write("hello\n")
                    x = xattr.xattr(fn)
                    for k, v in golden_mapping.items():
                        x.set(k, v)
                    self.unmount()
                    self.mount()

                    x = xattr.xattr(fn)
                    self.assertSetEqual(
                        frozenset(x.list()), frozenset(golden_mapping.keys())
                    )
                    for k, v in golden_mapping.items():
                        self.assertEqual(x.get(k), v)

                    for k in golden_mapping.keys():
                        x.remove(k)
                        self.assertNotIn(k, x.list())
                    self.assertSetEqual(frozenset(x.list()), frozenset())

                finally:
                    try:
                        os.remove(fn)
                    except EnvironmentError:
                        pass

        if sys.platform != "win32" and not is_freebsd():

            def test_hardlink(self):
                data = os.urandom(16)
                source = os.path.join(self.mount_point, str(uuid.uuid4()))
                dest = os.path.join(self.mount_point, str(uuid.uuid4()))
                try:
                    with open(source, "wb") as f:
                        f.write(data)
                    os.link(source, dest)
                    source_stat = os.stat(source)
                    dest_stat = os.stat(dest)
                    self.assertEqual(source_stat.st_mode, dest_stat.st_mode)
                    self.assertEqual(source_stat.st_mtime, dest_stat.st_mtime)
                    self.assertEqual(source_stat.st_size, dest_stat.st_size)
                    self.assertEqual(source_stat.st_nlink, 2)
                    with open(dest, "rb") as f:
                        self.assertEqual(data, f.read())
                    # Moving hard links onto each other is a no-op
                    os.rename(dest, source)
                    self.assertTrue(os.path.isfile(dest) and os.path.isfile(source))
                finally:
                    try:
                        os.remove(source)
                    except EnvironmentError:
                        pass
                    try:
                        os.remove(dest)
                    except EnvironmentError:
                        pass

        if sys.platform != "win32" or fmt == RepoFormat.FULL:

            def test_symlink(self):
                data = os.urandom(16)
                source = str(uuid.uuid4())
                source_path = os.path.join(self.mount_point, source)
                dest = str(uuid.uuid4())
                dest_path = os.path.join(self.mount_point, dest)
                try:
                    with open(source_path, "wb") as f:
                        f.write(data)
                    os.symlink(source, dest_path)
                    dir_entries = list(os.scandir(self.mount_point))
                    self.assertIn(dest, [d.name for d in dir_entries])
                    self.assertTrue(
                        next(d for d in dir_entries if d.name == dest).is_symlink()
                    )
                    self.assertEqual(os.readlink(dest_path), source)
                    with open(dest_path, "rb") as f:
                        self.assertEqual(data, f.read())

                    ccc_dir = os.path.join(self.mount_point, "ccc")
                    os.makedirs(ccc_dir, exist_ok=True)
                    dest2_name = str(uuid.uuid4())
                    dest2_path = os.path.join(ccc_dir, dest2_name)
                    os.rename(dest_path, dest2_path)
                    dir_entries = list(os.scandir(ccc_dir))
                    self.assertIn(dest2_name, [d.name for d in dir_entries])
                    self.assertTrue(
                        next(
                            d for d in dir_entries if d.name == dest2_name
                        ).is_symlink()
                    )
                    self.assertEqual(os.readlink(dest2_path), source)
                    with self.assertRaises(EnvironmentError):
                        with open(dest2_path, "rb") as f:
                            f.read()
                    os.rename(source_path, os.path.join(ccc_dir, source))
                    with open(dest2_path, "rb") as f:
                        self.assertEqual(data, f.read())

                    dest3 = "📚🔐🔓📗😂🤣❤️😍😶‍🌫️"
                    dest3_path = os.path.join(self.mount_point, dest3)
                    os.symlink("ccc", dest3_path, target_is_directory=True)
                    dir_entries = list(os.scandir(self.mount_point))
                    self.assertIn(dest3, [d.name for d in dir_entries])
                    self.assertTrue(
                        next(d for d in dir_entries if d.name == dest3).is_symlink()
                    )
                    self.assertTrue(
                        next(d for d in dir_entries if d.name == dest3).is_dir()
                    )
                    with open(os.path.join(dest3_path, dest2_name), "rb") as f:
                        self.assertEqual(data, f.read())
                finally:
                    with os.scandir(self.mount_point) as entries:
                        for d in entries:
                            if d.is_dir(follow_symlinks=False):
                                shutil.rmtree(d.path, ignore_errors=True)
                            else:
                                try:
                                    os.remove(d.path)
                                except OSError:
                                    try:
                                        os.rmdir(d.path)
                                    except OSError:
                                        pass

        if sys.platform == "win32":

            def test_win_long_path(self):
                long_mount_point = rf"\\?\{os.path.abspath(self.mount_point)}"
                long_dir = os.path.join(long_mount_point, *(["🐋🐳" * 10] * 40))
                os.makedirs(long_dir)
                shutil.rmtree(os.path.join(long_mount_point, "🐋🐳" * 10))

        def test_rename(self):
            data = os.urandom(32)
            source = os.path.join(self.mount_point, str(uuid.uuid4()))
            dest = os.path.join(self.mount_point, str(uuid.uuid4()))
            try:
                with open(source, "wb") as f:
                    f.write(data)
                source_stat = os.stat(source)
                self.assertFalse(os.path.isfile(dest))
                os.rename(source, dest)
                self.assertFalse(os.path.isfile(source))
                self.assertTrue(os.path.isfile(dest))
                dest_stat = os.stat(dest)
                self.assertEqual(source_stat.st_ino, dest_stat.st_ino)
                self.assertEqual(source_stat.st_size, dest_stat.st_size)
            finally:
                try:
                    os.remove(source)
                except EnvironmentError:
                    pass
                try:
                    os.remove(dest)
                except EnvironmentError:
                    pass

        def test_rename_dir(self):
            a_name = str(uuid.uuid4())
            a = os.path.join(self.mount_point, a_name)
            b = str(uuid.uuid4())
            c = os.path.join(self.mount_point, str(uuid.uuid4()))
            try:
                os.mkdir(a)
                os.mkdir(os.path.join(a, b))
                os.mkdir(c)
                dest = os.path.join(c, a_name)
                os.rename(a, dest)
                self.assertTrue(os.path.isdir(os.path.join(dest, b)))
            finally:
                try:
                    shutil.rmtree(a)
                except EnvironmentError:
                    pass
                try:
                    shutil.rmtree(c)
                except EnvironmentError:
                    pass

        def test_read_write_mkdir_listdir_remove(self):
            dir_names = set(str(i) for i in range(3))
            random_data = os.urandom(11111)
            rng_filename = os.path.join(self.mount_point, "rng")
            with open(rng_filename, "wb") as f:
                f.write(random_data)
            self.unmount()

            self.mount()
            st = os.lstat(rng_filename)
            self.assertEqual(st.st_size, len(random_data))
            self.assertEqual(stat.S_IFMT(st.st_mode), stat.S_IFREG)

            with open(rng_filename, "rb") as f:
                self.assertEqual(f.read(), random_data)
                fst = os.fstat(f.fileno())
                self.assertEqual(st.st_ino, fst.st_ino)
                self.assertEqual(st.st_size, fst.st_size)

            if sys.platform != "win32":
                os.chmod(rng_filename, 0o620)
                self.assertEqual(os.lstat(rng_filename).st_mode, 0o100620)

            os.utime(rng_filename, times=(1713274809, 1713274821))
            self.assertEqual(os.lstat(rng_filename).st_mtime, 1713274821)

            now = time.time()
            os.utime(rng_filename)
            tolerance = 1.5  # Safe on coarse 1-second filesystems
            self.assertGreaterEqual(os.lstat(rng_filename).st_mtime + tolerance, now)

            data = b"\0" * len(random_data) + b"0"
            with open(rng_filename, "wb") as f:
                f.write(data)
            with open(rng_filename, "rb") as f:
                self.assertEqual(f.read(), data)
            os.remove(rng_filename)
            for n in dir_names:
                os.mkdir(os.path.join(self.mount_point, n))
                st = os.lstat(os.path.join(self.mount_point, n))
                self.assertEqual(stat.S_IFMT(st.st_mode), stat.S_IFDIR)
            for n in dir_names:
                os.mkdir(os.path.join(self.mount_point, "0", n))
            for n in dir_names:
                os.mkdir(os.path.join(self.mount_point, "0", "1", n))
            self.unmount()

            self.mount()
            self.assertEqual(set(os.listdir(self.mount_point)), dir_names)
            self.assertEqual(
                set(os.listdir(os.path.join(self.mount_point, "0"))), dir_names
            )
            self.assertEqual(
                set(os.listdir(os.path.join(self.mount_point, "0", "1"))), dir_names
            )
            for dn in dir_names:
                try:
                    shutil.rmtree(os.path.join(self.mount_point, dn))
                except EnvironmentError:
                    pass

        if not plain_text_names and case == Sensitivity.INSENSITIVE:

            def test_case_insensitive(self):
                try:
                    os.mkdir(os.path.join(self.mount_point, "AbcDefG"))
                    os.mkdir(os.path.join(self.mount_point, "abcdefg", "777GGg"))
                    os.mkdir(os.path.join(self.mount_point, "aBCdEFG", "888llM"))
                    with open(
                        os.path.join(
                            self.mount_point, "abcDefG", "888LLM", "System.txt"
                        ),
                        "w",
                    ) as f:
                        f.write("hello\n")
                    self.assertSetEqual(
                        frozenset(
                            os.listdir(os.path.join(self.mount_point, "abCdefg"))
                        ),
                        {"777GGg", "888llM"},
                    )
                    with open(
                        os.path.join(
                            self.mount_point, "abcDefg", "888llm", "SYSTEM.txt"
                        ),
                        "r",
                    ) as f:
                        self.assertEqual(f.read(), "hello\n")
                finally:
                    shutil.rmtree(os.path.join(self.mount_point, "AbcDefG"))

        if (
            not plain_text_names
            and uninorm == Sensitivity.INSENSITIVE
            and sys.platform != "darwin"
        ):
            # FUSE-T has its own normalization handling so we don't test this
            def test_uninorm_insensitive(self):
                names = ["\u212bABV\u212b", "\u2126666", "333\u1e69", "\u1e0b\u0323..."]

                nfd_names: List[str] = [unicodedata.normalize("NFD", n) for n in names]
                for n, nn in zip(names, nfd_names):
                    self.assertNotEqual(n, nn)

                try:
                    os.mkdir(os.path.join(self.mount_point, names[0]))
                    os.mkdir(os.path.join(self.mount_point, names[0], names[1]))
                    os.mkdir(os.path.join(self.mount_point, nfd_names[0], names[2]))
                    with open(
                        os.path.join(
                            self.mount_point, nfd_names[0], nfd_names[2], names[3]
                        ),
                        "w",
                    ) as f:
                        f.write("hello\n")
                    self.assertSetEqual(
                        frozenset(
                            os.listdir(os.path.join(self.mount_point, nfd_names[0]))
                        ),
                        {names[1], names[2]},
                    )
                    with open(
                        os.path.join(
                            self.mount_point, names[0], nfd_names[2], nfd_names[3]
                        ),
                        "r",
                    ) as f:
                        self.assertEqual(f.read(), "hello\n")
                finally:
                    shutil.rmtree(os.path.join(self.mount_point, names[0]))

    return SimpleSecureFSTestBase


# Checked-in reference repositories used by regression and migration tests.
# Ideally securefs would work against a read-only underlying directory when no
# writes occur, but it currently requires a mutable directory (e.g., creating
# `.securefs.lock` in full format and mutating files in place during
# `migrate-long-name`), so each test copies its fixture into a per-test temp
# directory under TEST_TEMP_BASE_DIR.
REFERENCE_SOURCE_DIR = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "reference"
)


def _compare_directory(self: unittest.TestCase, dir1: str, dir2: str) -> None:
    listing1 = list_dir_recursive(dir1, relpath=True)
    listing2 = list_dir_recursive(dir2, relpath=True)

    self.assertEqual(
        listing1,
        listing2,
        f"{dir1} and {dir2} differ in file names",
    )

    for fn in listing1:
        fn1 = os.path.join(dir1, fn)
        fn2 = os.path.join(dir2, fn)

        if os.path.isdir(fn1) and os.path.isdir(fn2):
            continue

        with open(fn1, "rb") as f:
            data1 = f.read()
        with open(fn2, "rb") as f:
            data2 = f.read()
        self.assertEqual(data1, data2, f"{fn1} and {fn2} differ in contents")


@parametrize(
    [
        (1, "scrypt", SecretInputMode.PASSWORD, False),
        (1, "pkcs5-pbkdf2-hmac-sha256", SecretInputMode.KEYFILE, True),
        (2, "pkcs5-pbkdf2-hmac-sha256", SecretInputMode.PASSWORD_WITH_KEYFILE, False),
        (2, "argon2id", SecretInputMode.KEYFILE2, True),
        (3, "argon2id", SecretInputMode.PASSWORD_WITH_KEYFILE2, False),
        (3, "scrypt", SecretInputMode.PASSWORD, True),
        (4, "scrypt", SecretInputMode.KEYFILE2, False),
        (4, "argon2id", SecretInputMode.PASSWORD, True),
    ]
)
def make_regression_test(version: int, pbkdf: str, mode: SecretInputMode, padded: bool):
    class RegressionTestBase(unittest.TestCase):
        """
        Ensures that future versions of securefs can read old versions just fine.
        """

        def test_regression(self):
            with make_temp_dir(prefix="securefs_reg_") as tmp_root:
                mount_point = get_mount_point(tmp_root)
                if padded:
                    data_dir_name = f"{version}-padded"
                else:
                    data_dir_name = str(version)
                local_data_dir = os.path.join(tmp_root, data_dir_name)
                shutil.copytree(
                    os.path.join(REFERENCE_SOURCE_DIR, data_dir_name),
                    local_data_dir,
                )
                config_filename = os.path.join(
                    local_data_dir, f".securefs.{pbkdf}.{mode.name}.json"
                )

                p = securefs_mount(
                    local_data_dir,
                    mount_point,
                    password="abc" if mode & SecretInputMode.PASSWORD else None,
                    keyfile=(
                        os.path.join(REFERENCE_SOURCE_DIR, "keyfile")
                        if mode & SecretInputMode.KEYFILE
                        else None
                    ),
                    config_filename=config_filename,
                )
                try:
                    _compare_directory(
                        self,
                        os.path.join(REFERENCE_SOURCE_DIR, "plain"),
                        mount_point,
                    )
                finally:
                    securefs_unmount(p, mount_point)

    return RegressionTestBase


@parametrize(
    [
        (RepoFormat.LITE, SecretInputMode.PASSWORD, False),
        (RepoFormat.LITE, SecretInputMode.KEYFILE, True),
        (RepoFormat.FULL, SecretInputMode.PASSWORD_WITH_KEYFILE, False),
        (RepoFormat.FULL, SecretInputMode.PASSWORD, True),
    ]
)
def make_new_regression_test(
    repo_format: RepoFormat, mode: SecretInputMode, padded: bool
) -> Type[unittest.TestCase]:
    class NewRegressionTestBase(unittest.TestCase):
        """
        Ensures that future versions of securefs can read old versions just fine.
        """

        def test_regression(self):
            with make_temp_dir(prefix="securefs_new_reg_") as tmp_root:
                mount_point = get_mount_point(tmp_root)
                if repo_format == RepoFormat.LITE:
                    data_dir_name = "new-lite"
                elif repo_format == RepoFormat.FULL:
                    data_dir_name = "new-full"
                else:
                    raise ValueError(f"Unknown repo format: {repo_format}")
                if padded:
                    data_dir_name += "-padded"
                local_data_dir = os.path.join(tmp_root, data_dir_name)
                shutil.copytree(
                    os.path.join(REFERENCE_SOURCE_DIR, data_dir_name),
                    local_data_dir,
                )
                config_filename = os.path.join(
                    local_data_dir, f".config.{mode.name}.pb"
                )

                p = securefs_mount(
                    local_data_dir,
                    mount_point,
                    password="abc" if mode & SecretInputMode.PASSWORD else None,
                    keyfile=(
                        os.path.join(REFERENCE_SOURCE_DIR, "keyfile")
                        if mode & SecretInputMode.KEYFILE
                        else None
                    ),
                    config_filename=config_filename,
                )
                try:
                    _compare_directory(
                        self,
                        os.path.join(REFERENCE_SOURCE_DIR, "new-plain"),
                        mount_point,
                    )
                finally:
                    securefs_unmount(p, mount_point)

    return NewRegressionTestBase


def _run_migrate_long_name_test(
    test_case: unittest.TestCase,
    ref_dir_name: str,
    config_basename: str,
    plain_dir_name: str,
    extra_migrate_args: Sequence[str] = (),
) -> None:
    """Runs migrate-long-name on a reference repo copy and verifies mount/long-name ops."""
    with make_temp_dir(prefix="securefs_mig_") as tmp_root:
        mount_point = get_mount_point(tmp_root)
        local_data_dir = os.path.join(tmp_root, ref_dir_name)
        shutil.copytree(
            os.path.join(REFERENCE_SOURCE_DIR, ref_dir_name),
            local_data_dir,
        )
        config_filename = os.path.join(local_data_dir, config_basename)
        subprocess.check_call(
            [
                SECUREFS_BINARY,
                "migrate-long-name",
                "--config",
                config_filename,
                local_data_dir,
                "--pass",
                "abc",
                *extra_migrate_args,
                "--argon2-m",
                "32",
                "--argon2-t",
                "2",
                "--argon2-p",
                "1",
            ]
        )
        p = securefs_mount(
            local_data_dir,
            mount_point,
            password="abc",
            config_filename=config_filename,
        )
        try:
            long_name = "k" * 217
            os.mkdir(os.path.join(mount_point, long_name))
            os.rmdir(os.path.join(mount_point, long_name))
            _compare_directory(
                test_case,
                os.path.join(REFERENCE_SOURCE_DIR, plain_dir_name),
                mount_point,
            )
        finally:
            securefs_unmount(p, mount_point)


class LegacyMigrateLongNameTestCase(unittest.TestCase):
    def test_migrate_long_name(self):
        _run_migrate_long_name_test(
            self,
            ref_dir_name="4",
            config_basename=".securefs.argon2id.PASSWORD.json",
            plain_dir_name="plain",
        )


class NewLiteMigrateLongNameTestCase(unittest.TestCase):
    def test_migrate_long_name(self):
        _run_migrate_long_name_test(
            self,
            ref_dir_name="new-lite",
            config_basename=".config.PASSWORD.pb",
            plain_dir_name="new-plain",
            extra_migrate_args=("--long-name-suffix", ".long"),
        )


class PlainTextNamesRegressionTestCase(unittest.TestCase):
    def test_regression(self):
        with make_temp_dir(prefix="securefs_ptn_") as tmp_root:
            mount_point = get_mount_point(tmp_root)
            local_data_dir = os.path.join(tmp_root, "4-plain-text-names")
            shutil.copytree(
                os.path.join(REFERENCE_SOURCE_DIR, "4-plain-text-names"),
                local_data_dir,
            )
            config_filename = os.path.join(
                REFERENCE_SOURCE_DIR, "4", ".securefs.argon2id.KEYFILE2.json"
            )
            p = securefs_mount(
                local_data_dir,
                mount_point,
                password=None,
                keyfile=os.path.join(REFERENCE_SOURCE_DIR, "keyfile"),
                config_filename=config_filename,
                plain_text_names=True,
            )
            try:
                _compare_directory(
                    self,
                    os.path.join(REFERENCE_SOURCE_DIR, "plain"),
                    mount_point,
                )
            finally:
                securefs_unmount(p, mount_point)


class RepoLockerTestCase(unittest.TestCase):
    def test_locked(self):
        with make_temp_dir(prefix="securefs_locker_") as tmp_root:
            data_dir = get_data_dir(fmt=RepoFormat.FULL, parent_dir=tmp_root)
            securefs_create(data_dir=data_dir, fmt=RepoFormat.FULL, password="123")
            mount_point = get_mount_point(tmp_root)
            with open(os.path.join(data_dir, ".securefs.lock"), "w") as f:
                f.write(str(os.getpid()))
            with self.assertRaises(subprocess.CalledProcessError):
                securefs_mount(
                    data_dir=data_dir, mount_point=mount_point, password="123"
                )

    def test_locker_died(self):
        with make_temp_dir(prefix="securefs_locker_") as tmp_root:
            data_dir: str = get_data_dir(fmt=RepoFormat.FULL, parent_dir=tmp_root)
            securefs_create(data_dir=data_dir, fmt=RepoFormat.FULL, password="123")
            mount_point = get_mount_point(tmp_root)
            with open(os.path.join(data_dir, ".securefs.lock"), "w") as f:
                f.write(str(2**31 - 1))
            p = securefs_mount(
                data_dir=data_dir, mount_point=mount_point, password="123"
            )
            assert isinstance(p, subprocess.Popen)
            assert p
            try:
                with open(os.path.join(data_dir, ".securefs.lock"), "r") as f:
                    self.assertEqual(f.read(), str(p.pid))
            finally:
                securefs_unmount(p, mount_point)


def list_dir_recursive(dirname: str, relpath=False) -> Set[str]:
    # Note: os.walk does not work on Windows when crossing filesystem boundary.
    # So we use this crude version instead.
    try:
        sub_filenames = os.listdir(dirname)
    except OSError:
        return set()
    result = set()
    for fn in sub_filenames:
        fn = os.path.join(dirname, fn)
        result.add(fn)
        result.update(list_dir_recursive(fn))
    if relpath:
        return set(os.path.relpath(f, dirname) for f in result)
    return result


def generate_keyfile(parent_dir: Optional[str] = None):
    with tempfile.NamedTemporaryFile(
        dir=parent_dir or _ensure_temp_base_dir(), mode="wb", delete=False, prefix="key"
    ) as f:
        f.write(os.urandom(9))
        return f.name


@parametrize([[1], [2], [3], [4]])
def make_size_test(version):
    """Ensures that padding actually increases the underlying file sizes."""

    class SizeTestBase(unittest.TestCase):
        def test_size(self):
            nonpadded_data_dir = os.path.join(REFERENCE_SOURCE_DIR, str(version))
            padded_data_dir = os.path.join(REFERENCE_SOURCE_DIR, f"{version}-padded")
            nonpadded_fs = compute_file_statistics(
                nonpadded_data_dir, exclude_securefs_json=True
            )
            padded_fs = compute_file_statistics(
                padded_data_dir, exclude_securefs_json=True
            )
            self.assertEqual(nonpadded_fs.count, padded_fs.count)
            self.assertGreater(
                padded_fs.total_size - nonpadded_fs.total_size, padded_fs.count * 32
            )

    return SizeTestBase


FileStatistics = namedtuple("FileStatistics", ("total_size", "count"))


def compute_file_statistics(
    base_dir: str, exclude_securefs_json: bool
) -> FileStatistics:
    size = 0
    count = 0
    with os.scandir(base_dir) as it:
        for entry in it:
            name: str = entry.name
            if entry.is_dir():
                fs = compute_file_statistics(
                    os.path.join(base_dir, name), exclude_securefs_json
                )
                size += fs.total_size
                count += fs.count
            elif (
                entry.is_file()
                and not name.startswith(".securefs")
                and not name.endswith(".json")
            ):
                size += entry.stat().st_size
                count += 1
    return FileStatistics(total_size=size, count=count)


@parametrize(
    [
        ("abc", "def", False, False, False, RepoFormat.LITE, 0),
        ("abc", None, False, True, True, RepoFormat.FULL, 32),
        (None, "xyz", True, True, False, RepoFormat.LITE, 32),
        ("abc", "def", True, False, True, RepoFormat.FULL, 0),
        (None, None, True, True, False, RepoFormat.FULL, 0),
        ("abc", "xyz", False, True, True, RepoFormat.LITE, 0),
    ]
)
def make_chpass_test(
    old_pass,
    new_pass,
    use_old_keyfile,
    use_new_keyfile,
    use_stdin,
    fmt,
    max_padding,
):
    class ChpassTestBase(unittest.TestCase):
        def test_chpass(self):
            with make_temp_dir(prefix="securefs_chpass_") as tmp_root:
                old_keyfile = generate_keyfile(tmp_root) if use_old_keyfile else None
                new_keyfile = generate_keyfile(tmp_root) if use_new_keyfile else None
                data_dir = get_data_dir(fmt, tmp_root)
                mount_point = get_mount_point(tmp_root)
                test_dir_path = os.path.join(mount_point, "test")
                test_file_path = os.path.join(mount_point, "aaa")

                securefs_create(
                    data_dir=data_dir,
                    password=old_pass,
                    keyfile=old_keyfile,
                    fmt=fmt,
                    max_padding=max_padding,
                )

                self.assertFalse(os.path.exists(test_dir_path))

                p = securefs_mount(data_dir, mount_point, old_pass, old_keyfile)
                try:
                    os.mkdir(test_dir_path)
                    with open(test_file_path, "xb") as f:
                        f.write(b"x" * 10)
                finally:
                    securefs_unmount(p, mount_point)

                self.assertFalse(os.path.exists(test_dir_path))

                securefs_chpass(
                    data_dir,
                    old_pass=old_pass,
                    new_pass=new_pass,
                    old_keyfile=old_keyfile,
                    new_keyfile=new_keyfile,
                    use_stdin=use_stdin,
                )

                p = securefs_mount(data_dir, mount_point, new_pass, new_keyfile)
                try:
                    self.assertTrue(os.path.isdir(test_dir_path))
                    self.assertEqual(os.lstat(test_file_path).st_size, 10)
                    with open(test_file_path, "rb") as f:
                        self.assertEqual(f.read(), b"x" * 10)
                finally:
                    securefs_unmount(p, mount_point)

    return ChpassTestBase


class ChpassWrongPasswordTestCase(unittest.TestCase):
    def test_wrong_old_password_rejected(self):
        with make_temp_dir(prefix="securefs_chpass_neg_") as tmp_root:
            data_dir = get_data_dir(RepoFormat.LITE, tmp_root)
            mount_point = get_mount_point(tmp_root)
            securefs_create(
                data_dir=data_dir,
                password="abc",
                fmt=RepoFormat.LITE,
            )
            with self.assertRaises(subprocess.CalledProcessError):
                securefs_chpass(
                    data_dir,
                    old_pass="wrong",
                    new_pass="def",
                    use_stdin=False,
                )
            securefs_chpass(
                data_dir,
                old_pass="abc",
                new_pass="def",
                use_stdin=False,
            )
            try:
                p = securefs_mount(data_dir, mount_point, "abc")
            except subprocess.CalledProcessError:
                pass
            else:
                securefs_unmount(p, mount_point)
                self.fail("Expected mounting with old password after chpass to fail")
            p = securefs_mount(data_dir, mount_point, "def")
            try:
                pass
            finally:
                securefs_unmount(p, mount_point)


def _wait_for_mount_ready(
    p: subprocess.Popen, mount_point: str, timeout_seconds: float = 15.0
) -> None:
    """Polls until mount_point is mounted or raises if the child process exits early."""
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        try:
            p.wait(timeout=0.01)
        except subprocess.TimeoutExpired:
            pass
        if p.returncode is not None:
            raise subprocess.CalledProcessError(p.returncode, p.args)
        if subprocess.call([SECUREFS_BINARY, "ismount", mount_point]) == 0:
            return
    raise TimeoutError(f"Failed to mount {repr(mount_point)} within {timeout_seconds}s")


class CLIContractTestCase(unittest.TestCase):
    def test_version(self):
        res = subprocess.run(
            [SECUREFS_BINARY, "version"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("securefs", res.stdout)
        self.assertRegex(res.stdout, r"(?m)^Unicode: (uni-algo|ICU [0-9]+)")

    def test_doc(self):
        res = subprocess.run(
            [SECUREFS_BINARY, "doc"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("# securefs", res.stdout)
        self.assertIn("## mount", res.stdout)
        self.assertIn("## create", res.stdout)

    def test_info_masked_and_unmask(self):
        with make_temp_dir(prefix="securefs_cli_info_") as tmp_root:
            data_dir = get_data_dir(RepoFormat.FULL, tmp_root)
            securefs_create(
                data_dir=data_dir,
                fmt=RepoFormat.FULL,
                password="abc",
            )
            masked = subprocess.run(
                [SECUREFS_BINARY, "info", "--pass", "abc", data_dir],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(masked.returncode, 0, masked.stderr)
            masked_json = json.loads(masked.stdout)
            self.assertEqual(masked_json["full_format_params"]["master_key"], "")

            unmasked = subprocess.run(
                [SECUREFS_BINARY, "info", "--unmask", "--pass", "abc", data_dir],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(unmasked.returncode, 0, unmasked.stderr)
            unmasked_json = json.loads(unmasked.stdout)
            raw_master_key = unmasked_json["full_format_params"]["master_key"]
            self.assertTrue(raw_master_key)
            self.assertNotIn(raw_master_key, masked.stdout)
            self.assertNotEqual(masked.stdout, unmasked.stdout)

    def test_ismount_and_unmount_error(self):
        with make_temp_dir(prefix="securefs_cli_ismount_") as tmp_root:
            nonexistent_dir = os.path.join(tmp_root, "nonexistent")
            unmount_missing = subprocess.run(
                [SECUREFS_BINARY, "unmount", nonexistent_dir],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertNotEqual(unmount_missing.returncode, 0)

            plain_dir = os.path.join(tmp_root, "plain")
            os.mkdir(plain_dir)
            self.assertEqual(
                subprocess.call([SECUREFS_BINARY, "ismount", plain_dir]),
                1,
            )
            if sys.platform != "darwin":
                # On macOS FUSE-T, trigger_unmount_by_fuse removes a special file ignoring ENOENT.
                unmount_res = subprocess.run(
                    [SECUREFS_BINARY, "unmount", plain_dir],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertNotEqual(unmount_res.returncode, 0)

            data_dir = get_data_dir(RepoFormat.LITE, tmp_root)
            mount_point = get_mount_point(tmp_root)
            securefs_create(data_dir=data_dir, fmt=RepoFormat.LITE, password="abc")
            p = securefs_mount(data_dir, mount_point, password="abc")
            try:
                self.assertEqual(
                    subprocess.call([SECUREFS_BINARY, "ismount", mount_point]),
                    0,
                )
            finally:
                securefs_unmount(p, mount_point)
            self.assertEqual(
                subprocess.call([SECUREFS_BINARY, "ismount", mount_point]),
                1,
            )

    def test_invalid_subcommand_and_flags(self):
        bogus_cmd = subprocess.run(
            [SECUREFS_BINARY, "bogus-subcommand"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(bogus_cmd.returncode, 1)

        with make_temp_dir(prefix="securefs_cli_flags_") as tmp_root:
            data_dir = get_data_dir(RepoFormat.LITE, tmp_root)
            mount_point = get_mount_point(tmp_root)
            bad_norm = subprocess.run(
                [
                    SECUREFS_BINARY,
                    "mount",
                    "--normalization",
                    "bogus",
                    data_dir,
                    mount_point,
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(bad_norm.returncode, 5)

            bad_ino = subprocess.run(
                [
                    SECUREFS_BINARY,
                    "mount",
                    "--use-ino",
                    "bogus",
                    data_dir,
                    mount_point,
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(bad_ino.returncode, 5)

    def test_piped_stdin_create_and_mount(self):
        with make_temp_dir(prefix="securefs_cli_stdin_") as tmp_root:
            data_dir = get_data_dir(RepoFormat.LITE, tmp_root)
            mount_point = get_mount_point(tmp_root)
            create_res = subprocess.run(
                [
                    SECUREFS_BINARY,
                    "create",
                    "--format",
                    "lite",
                    "--argon2-m",
                    "32",
                    "--argon2-t",
                    "2",
                    "--argon2-p",
                    "1",
                    data_dir,
                ],
                input="secret_stdin_pw\n",
                text=True,
                capture_output=True,
                timeout=30,
            )
            self.assertEqual(create_res.returncode, 0, create_res.stderr)

            p = subprocess.Popen(
                [
                    SECUREFS_BINARY,
                    "mount",
                    data_dir,
                    mount_point,
                    "--normalization",
                    "none",
                ],
                stdin=subprocess.PIPE,
            )
            try:
                assert p.stdin is not None
                p.stdin.write(b"secret_stdin_pw\n")
                p.stdin.close()
                _wait_for_mount_ready(p, mount_point)
                sample = os.path.join(mount_point, "stdin_test.txt")
                with open(sample, "wb") as f:
                    f.write(b"hello stdin")
                with open(sample, "rb") as f:
                    self.assertEqual(f.read(), b"hello stdin")
            finally:
                if p.stdin:
                    try:
                        p.stdin.close()
                    except OSError:
                        pass
                if p.poll() is None:
                    securefs_unmount(p, mount_point)
                else:
                    p.wait()

            bad_p = subprocess.Popen(
                [
                    SECUREFS_BINARY,
                    "mount",
                    data_dir,
                    mount_point,
                    "--normalization",
                    "none",
                ],
                stdin=subprocess.PIPE,
            )
            try:
                assert bad_p.stdin is not None
                bad_p.stdin.write(b"wrong_stdin_pw\n")
                bad_p.stdin.close()
                rc = bad_p.wait(timeout=15)
                self.assertNotEqual(rc, 0)
            finally:
                if bad_p.stdin:
                    try:
                        bad_p.stdin.close()
                    except OSError:
                        pass
                if bad_p.poll() is None:
                    securefs_unmount(bad_p, mount_point)

    def test_max_idle_seconds_auto_unmount(self):
        with make_temp_dir(prefix="securefs_cli_idle_") as tmp_root:
            data_dir = get_data_dir(RepoFormat.LITE, tmp_root)
            mount_point = get_mount_point(tmp_root)
            securefs_create(data_dir=data_dir, fmt=RepoFormat.LITE, password="abc")
            p = subprocess.Popen(
                [
                    SECUREFS_BINARY,
                    "mount",
                    data_dir,
                    mount_point,
                    "--normalization",
                    "none",
                    "--pass",
                    "abc",
                    "--max-idle-seconds",
                    "2",
                ]
            )
            try:
                _wait_for_mount_ready(p, mount_point)
                self.assertEqual(
                    subprocess.call([SECUREFS_BINARY, "ismount", mount_point]),
                    0,
                )
                sample = os.path.join(mount_point, "idle.txt")
                with open(sample, "wb") as f:
                    f.write(b"active")
                with open(sample, "rb") as f:
                    self.assertEqual(f.read(), b"active")

                rc = p.wait(timeout=15)
                self.assertEqual(rc, 0)

                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    if subprocess.call([SECUREFS_BINARY, "ismount", mount_point]) != 0:
                        break
                    time.sleep(0.05)
                self.assertEqual(
                    subprocess.call([SECUREFS_BINARY, "ismount", mount_point]),
                    1,
                )
            finally:
                if p.poll() is None:
                    securefs_unmount(p, mount_point)


class SpacesInPathTestCase(unittest.TestCase):
    def test_spaces_in_paths(self):
        for fmt in (RepoFormat.LITE, RepoFormat.FULL):
            with self.subTest(fmt=fmt):
                with make_temp_dir(
                    prefix="securefs spaces root "
                ) as tmp_root:
                    data_dir = os.path.join(tmp_root, f"my data dir {fmt.name}")
                    mount_point = os.path.join(tmp_root, f"my mount point {fmt.name}")
                    securefs_create(
                        data_dir=data_dir,
                        fmt=fmt,
                        password="abc",
                    )
                    info_res = subprocess.run(
                        [SECUREFS_BINARY, "info", "--pass", "abc", data_dir],
                        capture_output=True,
                        text=True,
                        timeout=10,
                    )
                    self.assertEqual(info_res.returncode, 0, info_res.stderr)

                    p = securefs_mount(data_dir, mount_point, password="abc")
                    try:
                        self.assertEqual(
                            subprocess.call([SECUREFS_BINARY, "ismount", mount_point]),
                            0,
                        )
                        sub_dir = os.path.join(mount_point, "sub dir")
                        os.mkdir(sub_dir)
                        file_a = os.path.join(sub_dir, "hello world.txt")
                        file_b = os.path.join(sub_dir, "renamed file.txt")
                        with open(file_a, "wb") as f:
                            f.write(b"spaces payload")
                        self.assertEqual(os.listdir(sub_dir), ["hello world.txt"])
                        os.rename(file_a, file_b)
                        with open(file_b, "rb") as f:
                            self.assertEqual(f.read(), b"spaces payload")
                        os.remove(file_b)
                        os.rmdir(sub_dir)
                    finally:
                        securefs_unmount(p, mount_point)

                    self.assertEqual(
                        subprocess.call([SECUREFS_BINARY, "ismount", mount_point]),
                        1,
                    )


def randomly_act_on_file(
    filename: str, barrier, seed: Optional[str] = None, worker_idx: int = 0
) -> None:
    effective_seed = (
        seed or os.environ.get("SECUREFS_TEST_SEED") or os.urandom(16).hex()
    )
    logging.info(
        "randomly_act_on_file worker %d seed (SECUREFS_TEST_SEED): %s",
        worker_idx,
        effective_seed,
    )
    rng = random.Random(f"{effective_seed}:{worker_idx}")

    def run_once(f: io.FileIO):
        action = rng.randrange(0, 5)
        if action == 0:
            f.read(rng.randrange(5000))
        elif action == 1:
            n = rng.randrange(1, 5000)
            f.write(rng.getrandbits(8 * n).to_bytes(n, "little"))
        elif action == 2:
            f.seek(rng.randrange(0, 1 << 20))
        elif action == 3:
            os.ftruncate(f.fileno(), rng.randrange(0, 1 << 20))
            f.seek(0)
        elif action == 4:
            os.fsync(f.fileno())

    barrier.wait()
    for _ in range(3):
        with open(filename, "r+b", buffering=0) as f:
            for _ in range(rng.randrange(10, 30)):
                run_once(f)


@parametrize([[RepoFormat.LITE], [RepoFormat.FULL]])
def make_concurrency_test(fmt: RepoFormat):
    class ConcurrencyTestBase(unittest.TestCase):
        def test_concurrent_access(self):
            with make_temp_dir(prefix="securefs_conc_") as tmp_root:
                data_dir = get_data_dir(fmt, tmp_root)
                mount_point = get_mount_point(tmp_root)
                base_seed = os.environ.get("SECUREFS_TEST_SEED") or os.urandom(16).hex()
                logging.info("Concurrency test SECUREFS_TEST_SEED=%s", base_seed)

                securefs_create(data_dir=data_dir, password="xxxx", fmt=fmt)
                test_filename = os.path.join(mount_point, "a" * 10)
                p = securefs_mount(data_dir, mount_point, "xxxx")
                try:
                    with open(test_filename, "xb") as f:
                        pass
                    count = multiprocessing.cpu_count()
                    barrier = multiprocessing.Barrier(count)
                    processes = [
                        multiprocessing.Process(
                            target=randomly_act_on_file,
                            args=(test_filename, barrier, base_seed, idx),
                        )
                        for idx in range(count)
                    ]
                    for proc in processes:
                        proc.start()
                    for proc in processes:
                        proc.join()
                    for proc in processes:
                        if proc.exitcode != 0:
                            raise ValueError(
                                "A process that reads/writes test file has failed"
                            )
                finally:
                    securefs_unmount(p, mount_point)

    return ConcurrencyTestBase


def _wait_until_unmounted(mount_point: str, timeout: float = 5.0) -> int:
    deadline = time.monotonic() + timeout
    rc = subprocess.call([SECUREFS_BINARY, "ismount", mount_point])
    while rc == 0 and time.monotonic() < deadline:
        time.sleep(0.03)
        rc = subprocess.call([SECUREFS_BINARY, "ismount", mount_point])
    return rc


def _assert_no_full_lock(
    test_case: unittest.TestCase, data_dir: str, fmt: RepoFormat
) -> None:
    if fmt == RepoFormat.FULL:
        test_case.assertFalse(
            os.path.exists(os.path.join(data_dir, ".securefs.lock")),
            "Expected .securefs.lock to be removed after unmount",
        )


def _make_deterministic_bytes(size: int, seed: int = 0x5EED1234) -> bytes:
    """Fast Python 3.8-compatible deterministic non-repeating payload."""
    chunks: List[bytes] = []
    remaining = size
    state = seed
    while remaining > 0:
        block_len = min(remaining, 4096)
        state = (state * 6364136223846793005 + 1442695040888963407) & ((1 << 64) - 1)
        unit = state.to_bytes(8, "little")
        chunks.append((unit * ((block_len + 7) // 8))[:block_len])
        remaining -= block_len
    return b"".join(chunks)


def _read_all_pread(fd: int, length: int, offset: int = 0) -> bytes:
    buf = bytearray()
    pos = offset
    remaining = length
    while remaining > 0:
        chunk = os.pread(fd, remaining, pos)
        if not chunk:
            break
        buf.extend(chunk)
        pos += len(chunk)
        remaining -= len(chunk)
    return bytes(buf)


def _write_all_pwrite(fd: int, data: bytes, offset: int = 0) -> None:
    view = memoryview(data)
    written = 0
    while written < len(data):
        n = os.pwrite(fd, view[written:], offset + written)
        if n <= 0:
            raise OSError("Short pwrite returned non-positive byte count")
        written += n


def _unescape_mountinfo_path(raw: str) -> str:
    return (
        raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
    )


@unittest.skipIf(sys.platform == "win32", "Unix-only mount lifecycle and signal tests")
class MountLifecycleAndSignalsTestCase(unittest.TestCase):
    def test_single_threaded_mount_and_unmount(self):
        for fmt in (RepoFormat.FULL, RepoFormat.LITE):
            with self.subTest(fmt=fmt):
                with make_temp_dir(prefix=f"securefs_single_{fmt.name}_") as tmp_root:
                    data_dir = get_data_dir(fmt, tmp_root)
                    mount_point = get_mount_point(tmp_root)
                    securefs_create(data_dir=data_dir, fmt=fmt, password="abc")

                    p = securefs_mount(
                        data_dir,
                        mount_point,
                        password="abc",
                        extra_args=["-s"],
                    )
                    assert isinstance(p, subprocess.Popen)
                    try:
                        src = os.path.join(mount_point, "single_a.txt")
                        dst = os.path.join(mount_point, "single_b.txt")
                        with open(src, "wb") as f:
                            f.write(b"single-threaded payload")
                        with open(src, "rb") as f:
                            self.assertEqual(f.read(), b"single-threaded payload")
                        self.assertEqual(os.listdir(mount_point), ["single_a.txt"])
                        os.rename(src, dst)
                        self.assertEqual(os.listdir(mount_point), ["single_b.txt"])
                    finally:
                        securefs_unmount(p, mount_point)

                    self.assertEqual(p.returncode, 0)
                    self.assertEqual(_wait_until_unmounted(mount_point), 1)
                    _assert_no_full_lock(self, data_dir, fmt)

                    with mounted_repo(data_dir, mount_point, password="abc"):
                        dst = os.path.join(mount_point, "single_b.txt")
                        self.assertEqual(os.listdir(mount_point), ["single_b.txt"])
                        with open(dst, "rb") as f:
                            self.assertEqual(f.read(), b"single-threaded payload")

    def test_single_threaded_max_idle_auto_unmount(self):
        for fmt in (RepoFormat.FULL, RepoFormat.LITE):
            with self.subTest(fmt=fmt):
                with make_temp_dir(
                    prefix=f"securefs_single_idle_{fmt.name}_"
                ) as tmp_root:
                    data_dir = get_data_dir(fmt, tmp_root)
                    mount_point = get_mount_point(tmp_root)
                    securefs_create(data_dir=data_dir, fmt=fmt, password="abc")

                    with mounted_repo(
                        data_dir,
                        mount_point,
                        password="abc",
                        extra_args=["--single", "--max-idle-seconds", "2"],
                    ) as p:
                        assert isinstance(p, subprocess.Popen)
                        sample = os.path.join(mount_point, "idle_single.txt")
                        with open(sample, "wb") as f:
                            f.write(b"single idle io")
                        with open(sample, "rb") as f:
                            self.assertEqual(f.read(), b"single idle io")
                        rc = p.wait(timeout=15)
                        self.assertEqual(rc, 0)

                    self.assertEqual(_wait_until_unmounted(mount_point), 1)
                    _assert_no_full_lock(self, data_dir, fmt)

    def test_signals_clean_shutdown(self):
        signals_to_test: Tuple[int, ...] = (
            signal.SIGINT,
            signal.SIGTERM,
            signal.SIGHUP,
        )
        for fmt in (RepoFormat.FULL, RepoFormat.LITE):
            with self.subTest(fmt=fmt):
                with make_temp_dir(prefix=f"securefs_sig_{fmt.name}_") as tmp_root:
                    data_dir = get_data_dir(fmt, tmp_root)
                    mount_point = get_mount_point(tmp_root)
                    securefs_create(data_dir=data_dir, fmt=fmt, password="abc")

                    expected_files: List[Tuple[str, bytes]] = []
                    for single in (False, True):
                        extra = ["--single"] if single else []
                        for sig in signals_to_test:
                            sig_name = signal.Signals(sig).name
                            mode_name = "single" if single else "mt"
                            fname = f"sig_{mode_name}_{sig_name}.txt"
                            payload = f"data-{fmt.name}-{mode_name}-{sig_name}".encode()
                            with self.subTest(
                                fmt=fmt, single=single, signal=sig_name
                            ):
                                with mounted_repo(
                                    data_dir,
                                    mount_point,
                                    password="abc",
                                    extra_args=extra,
                                ) as p:
                                    assert isinstance(p, subprocess.Popen)
                                    # Verify previous signal shutdown persisted cleanly.
                                    if expected_files:
                                        prev_name, prev_payload = expected_files[-1]
                                        with open(
                                            os.path.join(mount_point, prev_name), "rb"
                                        ) as f:
                                            self.assertEqual(f.read(), prev_payload)

                                    with open(
                                        os.path.join(mount_point, fname), "wb"
                                    ) as f:
                                        f.write(payload)
                                    expected_files.append((fname, payload))

                                    p.send_signal(sig)
                                    rc = p.wait(timeout=5)
                                    self.assertEqual(rc, 0)

                                self.assertEqual(_wait_until_unmounted(mount_point), 1)
                                _assert_no_full_lock(self, data_dir, fmt)

                    # Final remount verifies the last (and all) signal-shutdown files persisted.
                    with mounted_repo(data_dir, mount_point, password="abc"):
                        for fname, payload in expected_files:
                            with open(os.path.join(mount_point, fname), "rb") as f:
                                self.assertEqual(f.read(), payload)

    @unittest.skipUnless(
        sys.platform.startswith("linux"), "Linux fusermount external unmount test"
    )
    def test_external_unmount(self):
        fusermount = shutil.which("fusermount3") or shutil.which("fusermount")
        if fusermount is None:
            self.skipTest("Neither fusermount3 nor fusermount found in PATH")

        for fmt in (RepoFormat.FULL, RepoFormat.LITE):
            with self.subTest(fmt=fmt):
                with make_temp_dir(prefix=f"securefs_extumount_{fmt.name}_") as tmp_root:
                    data_dir = get_data_dir(fmt, tmp_root)
                    mount_point = get_mount_point(tmp_root)
                    securefs_create(data_dir=data_dir, fmt=fmt, password="abc")

                    with mounted_repo(data_dir, mount_point, password="abc") as p:
                        assert isinstance(p, subprocess.Popen)
                        with open(os.path.join(mount_point, "ext.txt"), "wb") as f:
                            f.write(b"external unmount data")
                        subprocess.check_call(
                            [fusermount, "-u", mount_point], timeout=10
                        )
                        rc = p.wait(timeout=10)
                        self.assertEqual(rc, 0)

                    self.assertEqual(_wait_until_unmounted(mount_point), 1)
                    _assert_no_full_lock(self, data_dir, fmt)

                    with mounted_repo(data_dir, mount_point, password="abc"):
                        with open(os.path.join(mount_point, "ext.txt"), "rb") as f:
                            self.assertEqual(f.read(), b"external unmount data")

    def test_background_single_max_idle_auto_unmount(self):
        for fmt in (RepoFormat.FULL, RepoFormat.LITE):
            with self.subTest(fmt=fmt):
                with make_temp_dir(prefix=f"securefs_bg_idle_{fmt.name}_") as tmp_root:
                    data_dir = get_data_dir(fmt, tmp_root)
                    mount_point = get_mount_point(tmp_root)
                    securefs_create(data_dir=data_dir, fmt=fmt, password="abc")

                    with mounted_repo(
                        data_dir,
                        mount_point,
                        password="abc",
                        background=True,
                        extra_args=["--single", "--max-idle-seconds", "2"],
                    ) as p:
                        self.assertIsInstance(p, PidFileWaitable)
                        sample = os.path.join(mount_point, "bg_idle.txt")
                        with open(sample, "wb") as f:
                            f.write(b"background idle data")
                        with open(sample, "rb") as f:
                            self.assertEqual(f.read(), b"background idle data")
                        rc = p.wait(timeout=15)
                        self.assertEqual(rc, 0)

                    self.assertEqual(_wait_until_unmounted(mount_point), 1)
                    _assert_no_full_lock(self, data_dir, fmt)

                    with mounted_repo(data_dir, mount_point, password="abc"):
                        with open(os.path.join(mount_point, "bg_idle.txt"), "rb") as f:
                            self.assertEqual(f.read(), b"background idle data")

    def test_background_trace_logging(self):
        for fmt in (RepoFormat.FULL, RepoFormat.LITE):
            with self.subTest(fmt=fmt):
                with make_temp_dir(prefix=f"securefs_bg_log_{fmt.name}_") as tmp_root:
                    data_dir = get_data_dir(fmt, tmp_root)
                    mount_point = get_mount_point(tmp_root)
                    log_file = os.path.join(tmp_root, f"bg_trace_{fmt.name}.log")
                    securefs_create(data_dir=data_dir, fmt=fmt, password="abc")

                    with mounted_repo(
                        data_dir,
                        mount_point,
                        password="abc",
                        background=True,
                        extra_args=["--trace", "--log", log_file],
                    ):
                        sample = os.path.join(mount_point, "bg_traced.txt")
                        with open(sample, "wb") as f:
                            f.write(b"trace me")
                        with open(sample, "rb") as f:
                            self.assertEqual(f.read(), b"trace me")

                    self.assertTrue(os.path.isfile(log_file))
                    with open(log_file, "r", encoding="utf-8", errors="replace") as f:
                        log_text = f.read()
                    self.assertIn("Function starts with arguments", log_text)
                    self.assertIn("bg_traced.txt", log_text)

    def test_fail_fast_invalid_fuse_option(self):
        for fmt in (RepoFormat.FULL, RepoFormat.LITE):
            with self.subTest(fmt=fmt):
                with make_temp_dir(prefix=f"securefs_badopt_{fmt.name}_") as tmp_root:
                    data_dir = get_data_dir(fmt, tmp_root)
                    mount_point = get_mount_point(tmp_root)
                    securefs_create(data_dir=data_dir, fmt=fmt, password="abc")

                    res = subprocess.run(
                        [
                            SECUREFS_BINARY,
                            "mount",
                            data_dir,
                            mount_point,
                            "--normalization",
                            "none",
                            "--pass",
                            "abc",
                            "-o",
                            "nonexistent_fuse_option_xyz",
                        ],
                        capture_output=True,
                        text=True,
                        timeout=10,
                    )
                    self.assertNotEqual(res.returncode, 0)
                    self.assertEqual(
                        subprocess.call([SECUREFS_BINARY, "ismount", mount_point]),
                        1,
                    )
                    _assert_no_full_lock(self, data_dir, fmt)


class MountOptionsContractTestCase(unittest.TestCase):
    def test_get_libfuse_version_helper(self):
        ver = get_libfuse_version()
        if sys.platform == "win32":
            self.assertIsNone(ver)
        else:
            self.assertIsInstance(ver, int)
            assert ver is not None
            self.assertGreaterEqual(ver, 300)

    def test_attr_timeout_zero(self):
        for fmt in (RepoFormat.FULL, RepoFormat.LITE):
            with self.subTest(fmt=fmt):
                with make_temp_dir(prefix=f"securefs_attr0_{fmt.name}_") as tmp_root:
                    data_dir = get_data_dir(fmt, tmp_root)
                    mount_point = get_mount_point(tmp_root)
                    securefs_create(data_dir=data_dir, fmt=fmt, password="abc")

                    with mounted_repo(
                        data_dir,
                        mount_point,
                        password="abc",
                        extra_args=["--attr-timeout", "0"],
                    ):
                        f1 = os.path.join(mount_point, "attr_file.txt")
                        f2 = os.path.join(mount_point, "attr_renamed.txt")
                        with open(f1, "wb") as f:
                            f.write(b"0123456789abcdef")

                        if sys.platform != "win32":
                            os.chmod(f1, 0o640)
                            self.assertEqual(
                                stat.S_IMODE(os.lstat(f1).st_mode), 0o640
                            )
                            os.chmod(f1, 0o600)
                            self.assertEqual(
                                stat.S_IMODE(os.lstat(f1).st_mode), 0o600
                            )

                        os.utime(f1, (1700000000, 1700000100))
                        self.assertEqual(int(os.lstat(f1).st_mtime), 1700000100)

                        os.truncate(f1, 5)
                        self.assertEqual(os.lstat(f1).st_size, 5)

                        os.rename(f1, f2)
                        self.assertFalse(os.path.exists(f1))
                        self.assertTrue(os.path.exists(f2))
                        self.assertEqual(os.lstat(f2).st_size, 5)

    def test_trace_log_redaction_and_sensitive_logging(self):
        for fmt in (RepoFormat.FULL, RepoFormat.LITE):
            with self.subTest(fmt=fmt):
                with make_temp_dir(prefix=f"securefs_trace_{fmt.name}_") as tmp_root:
                    data_dir = get_data_dir(fmt, tmp_root)
                    mount_point = get_mount_point(tmp_root)
                    redacted_log = os.path.join(tmp_root, f"redacted_{fmt.name}.log")
                    sensitive_log = os.path.join(tmp_root, f"sensitive_{fmt.name}.log")
                    securefs_create(data_dir=data_dir, fmt=fmt, password="abc")

                    # Pre-create readonly_secret.bin on a clean mount before tracing.
                    with mounted_repo(data_dir, mount_point, password="abc"):
                        rpath_init = os.path.join(mount_point, "readonly_secret.bin")
                        with open(rpath_init, "wb") as f:
                            f.write(b"READ_SECRET_MARKER")
                        if xattr is not None:
                            xattr.xattr(rpath_init).set(
                                "user.readonly_key", b"XATTR_READ_SECRET_MARKER"
                            )

                    # 1. Default redaction: neither write/setxattr nor read/getxattr buffers appear in log.
                    with mounted_repo(
                        data_dir,
                        mount_point,
                        password="abc",
                        extra_args=["--trace", "--log", redacted_log],
                    ):
                        wpath = os.path.join(mount_point, "write_secret.bin")
                        rpath = os.path.join(mount_point, "readonly_secret.bin")
                        renamed = os.path.join(mount_point, "renamed_secret.bin")

                        with open(wpath, "wb") as f:
                            f.write(b"WRITE_SECRET_MARKER")
                            f.flush()
                            os.fsync(f.fileno())
                        with open(rpath, "rb") as f:
                            self.assertEqual(f.read(), b"READ_SECRET_MARKER")

                        self.assertIn("write_secret.bin", os.listdir(mount_point))
                        os.rename(wpath, renamed)
                        os.lstat(renamed)
                        os.utime(renamed, (1700000000, 1700000000))
                        if sys.platform != "win32":
                            os.chmod(renamed, 0o640)
                        os.truncate(renamed, 10)
                        if sys.platform != "win32":
                            dfd = os.open(mount_point, os.O_RDONLY | os.O_DIRECTORY)
                            try:
                                os.fsync(dfd)
                            finally:
                                os.close(dfd)
                        if xattr is not None:
                            xa = xattr.xattr(renamed)
                            xa.set("user.trace_key", b"XATTR_SECRET_MARKER")
                            self.assertEqual(
                                xa.get("user.trace_key"), b"XATTR_SECRET_MARKER"
                            )
                            self.assertIn("user.trace_key", xa.list())
                            xa.remove("user.trace_key")
                            self.assertEqual(
                                xattr.xattr(rpath).get("user.readonly_key"),
                                b"XATTR_READ_SECRET_MARKER",
                            )

                    with open(
                        redacted_log, "r", encoding="utf-8", errors="replace"
                    ) as f:
                        redacted_text = f.read()
                    self.assertIn("Function starts with arguments", redacted_text)
                    self.assertNotIn("WRITE_SECRET_MARKER", redacted_text)
                    self.assertNotIn("READ_SECRET_MARKER", redacted_text)
                    if xattr is not None:
                        self.assertNotIn("XATTR_SECRET_MARKER", redacted_text)
                        self.assertNotIn("XATTR_READ_SECRET_MARKER", redacted_text)

                    # 2. --allow-sensitive-logging: write & setxattr buffers appear,
                    #    while read & getxattr output buffers stay redacted.
                    with mounted_repo(
                        data_dir,
                        mount_point,
                        password="abc",
                        extra_args=[
                            "--trace",
                            "--allow-sensitive-logging",
                            "--log",
                            sensitive_log,
                        ],
                    ):
                        wpath2 = os.path.join(mount_point, "write_secret2.bin")
                        rpath = os.path.join(mount_point, "readonly_secret.bin")
                        with open(wpath2, "wb") as f:
                            f.write(b"WRITE_SECRET_MARKER")
                            f.flush()
                            os.fsync(f.fileno())
                        with open(rpath, "rb") as f:
                            self.assertEqual(f.read(), b"READ_SECRET_MARKER")
                        if xattr is not None:
                            xattr.xattr(wpath2).set(
                                "user.trace_key2", b"XATTR_SECRET_MARKER"
                            )
                            self.assertEqual(
                                xattr.xattr(rpath).get("user.readonly_key"),
                                b"XATTR_READ_SECRET_MARKER",
                            )

                    with open(
                        sensitive_log, "r", encoding="utf-8", errors="replace"
                    ) as f:
                        sensitive_text = f.read()
                    self.assertIn("WRITE_SECRET_MARKER", sensitive_text)
                    self.assertNotIn("READ_SECRET_MARKER", sensitive_text)
                    if xattr is not None:
                        self.assertIn("XATTR_SECRET_MARKER", sensitive_text)
                        self.assertNotIn("XATTR_READ_SECRET_MARKER", sensitive_text)

    @unittest.skipUnless(
        sys.platform.startswith("linux"), "Linux /proc/self/mountinfo test"
    )
    def test_fsname_and_fssubtype(self):
        for fmt in (RepoFormat.FULL, RepoFormat.LITE):
            with self.subTest(fmt=fmt):
                with make_temp_dir(prefix=f"securefs_fsname_{fmt.name}_") as tmp_root:
                    data_dir = get_data_dir(fmt, tmp_root)
                    mount_point = get_mount_point(tmp_root)
                    securefs_create(data_dir=data_dir, fmt=fmt, password="abc")

                    custom_fsname = f"sfs_name_{fmt.name.lower()}"
                    custom_subtype = f"sfs_sub_{fmt.name.lower()}"
                    with mounted_repo(
                        data_dir,
                        mount_point,
                        password="abc",
                        extra_args=[
                            "--fsname",
                            custom_fsname,
                            "--fssubtype",
                            custom_subtype,
                        ],
                    ):
                        real_mp = os.path.realpath(mount_point)
                        matched_line: Optional[str] = None
                        with open("/proc/self/mountinfo", "r", encoding="utf-8") as f:
                            for line in f:
                                if " - " not in line:
                                    continue
                                left, right = line.split(" - ", 1)
                                left_fields = left.split()
                                if (
                                    len(left_fields) >= 5
                                    and _unescape_mountinfo_path(left_fields[4])
                                    == real_mp
                                ):
                                    matched_line = right.strip()
                                    break
                        self.assertIsNotNone(
                            matched_line,
                            f"Mount point {real_mp} not found in /proc/self/mountinfo",
                        )
                        assert matched_line is not None
                        right_fields = matched_line.split()
                        self.assertGreaterEqual(len(right_fields), 2)
                        self.assertEqual(right_fields[0], f"fuse.{custom_subtype}")
                        self.assertEqual(right_fields[1], custom_fsname)

    @unittest.skipIf(sys.platform == "win32", "Unix-only uid/gid override test")
    def test_uid_and_gid_override_full(self):
        with make_temp_dir(prefix="securefs_uidgid_") as tmp_root:
            data_dir = get_data_dir(RepoFormat.FULL, tmp_root)
            mount_point = get_mount_point(tmp_root)
            securefs_create(data_dir=data_dir, fmt=RepoFormat.FULL, password="abc")

            with mounted_repo(
                data_dir,
                mount_point,
                password="abc",
                extra_args=["--uid-override", "12345", "--gid-override", "23456"],
            ):
                f_path = os.path.join(mount_point, "owned.txt")
                d_path = os.path.join(mount_point, "owned_dir")
                with open(f_path, "wb") as f:
                    f.write(b"uid gid override")
                os.mkdir(d_path)

                for path in (mount_point, f_path, d_path):
                    st = os.lstat(path)
                    self.assertEqual(st.st_uid, 12345, path)
                    self.assertEqual(st.st_gid, 23456, path)

    @unittest.skipIf(
        sys.platform == "win32" or xattr is None, "Unix xattr-dependent --noxattr test"
    )
    def test_noxattr(self):
        assert xattr is not None
        expected_errnos = (errno.ENOTSUP, errno.EOPNOTSUPP, errno.ENOSYS)
        for fmt in (RepoFormat.FULL, RepoFormat.LITE):
            with self.subTest(fmt=fmt):
                with make_temp_dir(prefix=f"securefs_noxattr_{fmt.name}_") as tmp_root:
                    data_dir = get_data_dir(fmt, tmp_root)
                    mount_point = get_mount_point(tmp_root)
                    securefs_create(data_dir=data_dir, fmt=fmt, password="abc")

                    with mounted_repo(
                        data_dir,
                        mount_point,
                        password="abc",
                        extra_args=["--noxattr"],
                    ):
                        f_path = os.path.join(mount_point, "noxattr.txt")
                        with open(f_path, "wb") as f:
                            f.write(b"no xattr")
                        xa = xattr.xattr(f_path)
                        with self.assertRaises(OSError) as set_cm:
                            xa.set("user.test", b"val")
                        self.assertIn(set_cm.exception.errno, expected_errnos)
                        with self.assertRaises(OSError) as list_cm:
                            xa.list()
                        self.assertIn(list_cm.exception.errno, expected_errnos)

    def test_noflock_single(self):
        for fmt in (RepoFormat.FULL, RepoFormat.LITE):
            with self.subTest(fmt=fmt):
                with make_temp_dir(prefix=f"securefs_noflock_{fmt.name}_") as tmp_root:
                    data_dir = get_data_dir(fmt, tmp_root)
                    mount_point = get_mount_point(tmp_root)
                    securefs_create(data_dir=data_dir, fmt=fmt, password="abc")

                    with mounted_repo(
                        data_dir,
                        mount_point,
                        password="abc",
                        extra_args=["--noflock", "--single"],
                    ):
                        a_path = os.path.join(mount_point, "a.txt")
                        b_path = os.path.join(mount_point, "b.txt")
                        with open(a_path, "wb") as f:
                            f.write(b"noflock data")
                        with open(a_path, "rb") as f:
                            self.assertEqual(f.read(), b"noflock data")
                        os.rename(a_path, b_path)

                    with mounted_repo(data_dir, mount_point, password="abc"):
                        with open(os.path.join(mount_point, "b.txt"), "rb") as f:
                            self.assertEqual(f.read(), b"noflock data")

    @unittest.skipIf(
        sys.platform == "darwin",
        "FUSE-T applies its own Unicode normalization on macOS",
    )
    def test_lite_normalization_modes(self):
        nfd_upper = "Cafe\u0301"
        nfc_upper = "Caf\u00e9"
        nfd_lower = "cafe\u0301"
        nfc_lower = "caf\u00e9"
        self.assertEqual(unicodedata.normalize("NFC", nfd_upper), nfc_upper)
        self.assertNotEqual(nfd_upper, nfc_upper)

        cases: List[Tuple[str, str, Tuple[str, ...], Tuple[str, ...]]] = [
            (
                "nfc",
                nfc_upper,
                (nfd_upper, nfc_upper),
                (nfd_lower, nfc_lower),
            ),
            (
                "casefold",
                nfd_lower,
                (nfd_upper, nfd_lower, "CAFE\u0301"),
                (nfc_upper, nfc_lower),
            ),
            (
                "casefold+nfc",
                nfc_lower,
                (nfd_upper, nfc_upper, nfd_lower, nfc_lower, "CAF\u00c9"),
                (),
            ),
        ]

        for mode, expected_listed, should_exist, should_not_exist in cases:
            with self.subTest(normalization=mode):
                with make_temp_dir(prefix=f"securefs_norm_{mode}_") as tmp_root:
                    data_dir = get_data_dir(RepoFormat.LITE, tmp_root)
                    mount_point = get_mount_point(tmp_root)
                    securefs_create(
                        data_dir=data_dir, fmt=RepoFormat.LITE, password="abc"
                    )

                    with mounted_repo(
                        data_dir,
                        mount_point,
                        password="abc",
                        normalization=mode,
                    ):
                        with open(os.path.join(mount_point, nfd_upper), "wb") as f:
                            f.write(b"norm-payload")

                        self.assertEqual(os.listdir(mount_point), [expected_listed])
                        for name in should_exist:
                            with open(os.path.join(mount_point, name), "rb") as f:
                                self.assertEqual(f.read(), b"norm-payload", name)
                        for name in should_not_exist:
                            with self.assertRaises(FileNotFoundError, msg=name):
                                open(os.path.join(mount_point, name), "rb").close()

        # Also verify normalization=None omits --normalization and mounts cleanly.
        with make_temp_dir(prefix="securefs_norm_default_") as tmp_root:
            data_dir = get_data_dir(RepoFormat.LITE, tmp_root)
            mount_point = get_mount_point(tmp_root)
            securefs_create(data_dir=data_dir, fmt=RepoFormat.LITE, password="abc")
            with mounted_repo(
                data_dir, mount_point, password="abc", normalization=None
            ):
                p = os.path.join(mount_point, "default_norm.txt")
                with open(p, "wb") as f:
                    f.write(b"ok")
                with open(p, "rb") as f:
                    self.assertEqual(f.read(), b"ok")

    @unittest.skipIf(sys.platform == "win32", "Unix-only read-only FUSE mount test")
    def test_readonly_mount(self):
        for fmt in (RepoFormat.FULL, RepoFormat.LITE):
            with self.subTest(fmt=fmt):
                with make_temp_dir(prefix=f"securefs_ro_{fmt.name}_") as tmp_root:
                    data_dir = get_data_dir(fmt, tmp_root)
                    mount_point = get_mount_point(tmp_root)
                    securefs_create(data_dir=data_dir, fmt=fmt, password="abc")

                    with mounted_repo(data_dir, mount_point, password="abc"):
                        with open(os.path.join(mount_point, "existing.txt"), "wb") as f:
                            f.write(b"readonly payload")

                    with mounted_repo(
                        data_dir,
                        mount_point,
                        password="abc",
                        extra_args=["-o", "ro"],
                    ):
                        existing = os.path.join(mount_point, "existing.txt")
                        self.assertEqual(os.listdir(mount_point), ["existing.txt"])
                        with open(existing, "rb") as f:
                            self.assertEqual(f.read(), b"readonly payload")

                        with self.assertRaises(OSError) as cm_create:
                            open(os.path.join(mount_point, "new.txt"), "wb").close()
                        self.assertEqual(cm_create.exception.errno, errno.EROFS)

                        with self.assertRaises(OSError) as cm_write:
                            open(existing, "r+b").close()
                        self.assertEqual(cm_write.exception.errno, errno.EROFS)

                        with self.assertRaises(OSError) as cm_unlink:
                            os.unlink(existing)
                        self.assertEqual(cm_unlink.exception.errno, errno.EROFS)

                        with self.assertRaises(OSError) as cm_mkdir:
                            os.mkdir(os.path.join(mount_point, "ro_dir"))
                        self.assertEqual(cm_mkdir.exception.errno, errno.EROFS)

                    _assert_no_full_lock(self, data_dir, fmt)


@unittest.skipIf(
    sys.platform == "win32" or is_freebsd(),
    "Unix non-FreeBSD inode and hardlink tests",
)
class InodeAndHardlinkTestCase(unittest.TestCase):
    def test_hardlink_inode_and_remount_persistence_full_stack(self):
        for fmt in (RepoFormat.FULL, RepoFormat.LITE):
            with self.subTest(fmt=fmt):
                with make_temp_dir(prefix=f"securefs_ino_{fmt.name}_") as tmp_root:
                    data_dir = get_data_dir(fmt, tmp_root)
                    mount_point = get_mount_point(tmp_root)
                    securefs_create(data_dir=data_dir, fmt=fmt, password="abc")

                    stack_args = [
                        "--use-ino",
                        "true",
                        "--max-idle-seconds",
                        "60",
                        "--allow-sensitive-logging",
                    ]
                    with mounted_repo(
                        data_dir, mount_point, password="abc", extra_args=stack_args
                    ):
                        src = os.path.join(mount_point, "src.txt")
                        dst = os.path.join(mount_point, "dst.txt")
                        with open(src, "wb") as f:
                            f.write(b"inode persistence")
                        os.link(src, dst)

                        st_src = os.stat(src)
                        st_dst = os.stat(dst)
                        self.assertEqual(st_src.st_ino, st_dst.st_ino)
                        self.assertEqual(st_src.st_nlink, 2)
                        self.assertEqual(st_dst.st_nlink, 2)
                        expected_ino = st_src.st_ino

                        with os.scandir(mount_point) as it:
                            entries = {e.name: e.inode() for e in it}
                        self.assertEqual(entries["src.txt"], expected_ino)
                        self.assertEqual(entries["dst.txt"], expected_ino)

                    # Cold remount: st_ino and scandir entry.inode() must persist.
                    with mounted_repo(
                        data_dir, mount_point, password="abc", extra_args=stack_args
                    ):
                        src = os.path.join(mount_point, "src.txt")
                        dst = os.path.join(mount_point, "dst.txt")
                        self.assertEqual(os.stat(src).st_ino, expected_ino)
                        self.assertEqual(os.stat(dst).st_ino, expected_ino)
                        with os.scandir(mount_point) as it:
                            entries = {e.name: e.inode() for e in it}
                        self.assertEqual(entries["src.txt"], expected_ino)
                        self.assertEqual(entries["dst.txt"], expected_ino)

    def test_hardlink_data_coherence_and_unlink(self):
        for fmt in (RepoFormat.FULL, RepoFormat.LITE):
            with self.subTest(fmt=fmt):
                with make_temp_dir(prefix=f"securefs_hlink_{fmt.name}_") as tmp_root:
                    data_dir = get_data_dir(fmt, tmp_root)
                    mount_point = get_mount_point(tmp_root)
                    securefs_create(data_dir=data_dir, fmt=fmt, password="abc")

                    with mounted_repo(
                        data_dir,
                        mount_point,
                        password="abc",
                        extra_args=["--use-ino", "true", "--attr-timeout", "0"],
                    ):
                        src = os.path.join(mount_point, "src.bin")
                        dst = os.path.join(mount_point, "dst.bin")
                        sub = os.path.join(mount_point, "subdir")
                        cross = os.path.join(sub, "cross.bin")
                        os.mkdir(sub)

                        with open(src, "wb") as f:
                            f.write(b"initial-data")
                        os.link(src, dst)

                        # Write via src, immediately read via dst.
                        with open(src, "r+b") as f:
                            f.write(b"UPDATED")
                            f.flush()
                        with open(dst, "rb") as f:
                            self.assertEqual(f.read(), b"UPDATED-data")

                        # Cross-directory hardlink.
                        os.link(src, cross)
                        self.assertEqual(os.stat(src).st_nlink, 3)
                        self.assertEqual(os.stat(src).st_ino, os.stat(cross).st_ino)
                        with open(cross, "rb") as f:
                            self.assertEqual(f.read(), b"UPDATED-data")

                        # Linking onto an existing target raises FileExistsError.
                        with self.assertRaises(FileExistsError):
                            os.link(src, dst)

                        # Unlinking src & cross leaves dst with st_nlink == 1 and intact data.
                        os.unlink(src)
                        os.unlink(cross)
                        self.assertFalse(os.path.exists(src))
                        self.assertFalse(os.path.exists(cross))
                        st_dst = os.stat(dst)
                        self.assertEqual(st_dst.st_nlink, 1)
                        with open(dst, "rb") as f:
                            self.assertEqual(f.read(), b"UPDATED-data")

    def test_use_ino_false_and_auto(self):
        for fmt in (RepoFormat.FULL, RepoFormat.LITE):
            with self.subTest(fmt=fmt):
                with make_temp_dir(prefix=f"securefs_ino_mode_{fmt.name}_") as tmp_root:
                    data_dir = get_data_dir(fmt, tmp_root)
                    mount_point = get_mount_point(tmp_root)
                    securefs_create(data_dir=data_dir, fmt=fmt, password="abc")

                    with mounted_repo(
                        data_dir,
                        mount_point,
                        password="abc",
                        extra_args=["--use-ino", "false"],
                    ):
                        f_path = os.path.join(mount_point, "f.txt")
                        with open(f_path, "wb") as f:
                            f.write(b"use-ino-false")
                        with open(f_path, "rb") as f:
                            self.assertEqual(f.read(), b"use-ino-false")
                        self.assertGreater(os.stat(f_path).st_ino, 0)

                    with mounted_repo(
                        data_dir,
                        mount_point,
                        password="abc",
                        extra_args=["--use-ino", "auto"],
                    ):
                        f_path = os.path.join(mount_point, "f.txt")
                        with open(f_path, "rb") as f:
                            self.assertEqual(f.read(), b"use-ino-false")
                        ino_first = os.stat(f_path).st_ino

                    with mounted_repo(
                        data_dir,
                        mount_point,
                        password="abc",
                        extra_args=["--use-ino", "auto"],
                    ):
                        f_path = os.path.join(mount_point, "f.txt")
                        ino_second = os.stat(f_path).st_ino
                        if fmt == RepoFormat.FULL:
                            self.assertEqual(ino_first, ino_second)


class OpenFdAndMetadataTestCase(unittest.TestCase):
    @unittest.skipIf(sys.platform == "win32", "Unix-only open-then-unlink test")
    def test_open_then_unlink_hard_remove_and_nullpath(self):
        for fmt in (RepoFormat.FULL, RepoFormat.LITE):
            with self.subTest(fmt=fmt):
                with make_temp_dir(prefix=f"securefs_openunlink_{fmt.name}_") as tmp_root:
                    data_dir = get_data_dir(fmt, tmp_root)
                    mount_point = get_mount_point(tmp_root)
                    securefs_create(data_dir=data_dir, fmt=fmt, password="abc")

                    with mounted_repo(
                        data_dir,
                        mount_point,
                        password="abc",
                        extra_args=["--attr-timeout", "0"],
                    ):
                        sub = os.path.join(mount_point, "sub")
                        os.mkdir(sub)
                        f_path = os.path.join(sub, "f")
                        fd = os.open(
                            f_path, os.O_CREAT | os.O_RDWR | os.O_TRUNC, 0o644
                        )
                        try:
                            _write_all_pwrite(fd, b"hello-unlinked", 0)
                            os.unlink(f_path)

                            # hard_remove: no .fuse_hidden* file remains in sub.
                            self.assertEqual(os.listdir(sub), [])
                            with self.assertRaises(FileNotFoundError):
                                os.lstat(f_path)

                            # Operations via open FD continue to work via nullpath_ok.
                            self.assertEqual(
                                _read_all_pread(fd, 100, 0), b"hello-unlinked"
                            )
                            _write_all_pwrite(fd, b"WORLD", 6)
                            self.assertEqual(
                                _read_all_pread(fd, 100, 0), b"hello-WORLDked"
                            )

                            # Shrink via ftruncate.
                            os.ftruncate(fd, 5)
                            self.assertEqual(_read_all_pread(fd, 100, 0), b"hello")

                            # Grow across block boundary via ftruncate (zero-filled).
                            os.ftruncate(fd, 5000)
                            grown = _read_all_pread(fd, 6000, 0)
                            self.assertEqual(len(grown), 5000)
                            self.assertEqual(grown[:5], b"hello")
                            self.assertEqual(grown[5:], b"\x00" * 4995)

                            os.fsync(fd)

                            # Removing parent dir succeeds while unlinked FD is still open.
                            os.rmdir(sub)
                            self.assertFalse(os.path.exists(sub))
                            self.assertEqual(_read_all_pread(fd, 5, 0), b"hello")
                        finally:
                            os.close(fd)

    @unittest.skipIf(sys.platform == "win32", "Unix-only open-then-rename test")
    def test_open_then_rename_file_and_dir_fd(self):
        for fmt in (RepoFormat.FULL, RepoFormat.LITE):
            with self.subTest(fmt=fmt):
                with make_temp_dir(prefix=f"securefs_openren_{fmt.name}_") as tmp_root:
                    data_dir = get_data_dir(fmt, tmp_root)
                    mount_point = get_mount_point(tmp_root)
                    securefs_create(data_dir=data_dir, fmt=fmt, password="abc")

                    with mounted_repo(
                        data_dir,
                        mount_point,
                        password="abc",
                        extra_args=["--attr-timeout", "0"],
                    ):
                        # 1. File FD: same-dir & cross-dir rename.
                        f1 = os.path.join(mount_point, "f1.bin")
                        f2 = os.path.join(mount_point, "f2.bin")
                        sub = os.path.join(mount_point, "sub")
                        f3 = os.path.join(sub, "f3.bin")
                        os.mkdir(sub)

                        fd = os.open(f1, os.O_CREAT | os.O_RDWR | os.O_TRUNC, 0o644)
                        try:
                            _write_all_pwrite(fd, b"original", 0)
                            os.rename(f1, f2)

                            self.assertEqual(os.fstat(fd).st_size, 8)
                            os.fchmod(fd, 0o640)
                            os.fchown(fd, os.getuid(), os.getgid())
                            if os.utime in os.supports_fd:
                                os.utime(fd, (1700001000, 1700002000))
                                self.assertEqual(
                                    int(os.fstat(fd).st_mtime), 1700002000
                                )
                            os.ftruncate(fd, 4)
                            _write_all_pwrite(fd, b"XYZ", 4)
                            self.assertEqual(_read_all_pread(fd, 100, 0), b"origXYZ")
                            os.fsync(fd)

                            # Cross-dir rename while FD stays open.
                            os.rename(f2, f3)
                            _write_all_pwrite(fd, b"!", 7)
                            self.assertEqual(_read_all_pread(fd, 100, 0), b"origXYZ!")
                            if os.utime in os.supports_fd:
                                os.utime(fd, (1700001500, 1700002500))
                                self.assertEqual(
                                    int(os.fstat(fd).st_mtime), 1700002500
                                )
                            os.fsync(fd)
                        finally:
                            os.close(fd)

                        st_f3 = os.lstat(f3)
                        self.assertEqual(st_f3.st_size, 8)
                        self.assertEqual(stat.S_IMODE(st_f3.st_mode), 0o640)
                        if os.utime in os.supports_fd:
                            self.assertEqual(int(st_f3.st_mtime), 1700002500)
                        with open(f3, "rb") as f:
                            self.assertEqual(f.read(), b"origXYZ!")

                        # 2. Lite short <-> long open-then-rename.
                        if fmt == RepoFormat.LITE and not is_freebsd():
                            short1 = os.path.join(mount_point, "short1.bin")
                            long_name = os.path.join(mount_point, "L" * 180)
                            short2 = os.path.join(mount_point, "short2.bin")
                            lfd = os.open(
                                short1, os.O_CREAT | os.O_RDWR | os.O_TRUNC, 0o644
                            )
                            try:
                                _write_all_pwrite(lfd, b"short-to-long", 0)
                                os.rename(short1, long_name)
                                self.assertEqual(
                                    _read_all_pread(lfd, 100, 0), b"short-to-long"
                                )
                                os.ftruncate(lfd, 5)
                                _write_all_pwrite(lfd, b"-LONG", 5)
                                self.assertEqual(os.fstat(lfd).st_size, 10)
                                os.fsync(lfd)

                                os.rename(long_name, short2)
                                _write_all_pwrite(lfd, b"-short", 10)
                                self.assertEqual(
                                    _read_all_pread(lfd, 100, 0), b"short-LONG-short"
                                )
                                os.fsync(lfd)
                            finally:
                                os.close(lfd)
                            with open(short2, "rb") as f:
                                self.assertEqual(f.read(), b"short-LONG-short")

                        # 3. Open directory FD rename.
                        d1 = os.path.join(mount_point, "d1")
                        d2 = os.path.join(mount_point, "d2")
                        os.mkdir(d1)
                        dfd = os.open(d1, os.O_RDONLY | os.O_DIRECTORY)
                        try:
                            os.rename(d1, d2)
                            self.assertTrue(stat.S_ISDIR(os.fstat(dfd).st_mode))
                            os.fchmod(dfd, 0o750)
                            if os.utime in os.supports_fd:
                                os.utime(dfd, (1700003000, 1700004000))
                            os.fsync(dfd)
                        finally:
                            os.close(dfd)

                        st_d2 = os.lstat(d2)
                        self.assertTrue(stat.S_ISDIR(st_d2.st_mode))
                        self.assertEqual(stat.S_IMODE(st_d2.st_mode), 0o750)
                        if os.utime in os.supports_fd:
                            self.assertEqual(int(st_d2.st_mtime), 1700004000)

    def test_truncate_and_ftruncate(self):
        initial_data = _make_deterministic_bytes(5000, seed=0x123456)
        for fmt in (RepoFormat.FULL, RepoFormat.LITE):
            with self.subTest(fmt=fmt):
                with make_temp_dir(prefix=f"securefs_trunc_{fmt.name}_") as tmp_root:
                    data_dir = get_data_dir(fmt, tmp_root)
                    mount_point = get_mount_point(tmp_root)
                    securefs_create(data_dir=data_dir, fmt=fmt, password="abc")

                    with mounted_repo(
                        data_dir,
                        mount_point,
                        password="abc",
                        extra_args=["--attr-timeout", "0"],
                    ):
                        # Path-based os.truncate()
                        p_file = os.path.join(mount_point, "path_trunc.bin")
                        with open(p_file, "wb") as f:
                            f.write(initial_data)

                        os.truncate(p_file, 3000)
                        self.assertEqual(os.lstat(p_file).st_size, 3000)
                        with open(p_file, "rb") as f:
                            self.assertEqual(f.read(), initial_data[:3000])

                        # Grow across 4096-byte cipher block boundaries.
                        os.truncate(p_file, 9000)
                        self.assertEqual(os.lstat(p_file).st_size, 9000)
                        with open(p_file, "rb") as f:
                            self.assertEqual(
                                f.read(), initial_data[:3000] + b"\x00" * 6000
                            )

                        os.truncate(p_file, 0)
                        self.assertEqual(os.lstat(p_file).st_size, 0)
                        with open(p_file, "rb") as f:
                            self.assertEqual(f.read(), b"")

                        # FD-based os.ftruncate()
                        fd_file = os.path.join(mount_point, "fd_trunc.bin")
                        with open(fd_file, "w+b") as f:
                            f.write(initial_data)
                            f.flush()
                            os.ftruncate(f.fileno(), 3000)
                            self.assertEqual(os.lstat(fd_file).st_size, 3000)
                            f.seek(0)
                            self.assertEqual(f.read(), initial_data[:3000])

                            os.ftruncate(f.fileno(), 9000)
                            self.assertEqual(os.lstat(fd_file).st_size, 9000)
                            f.seek(0)
                            self.assertEqual(
                                f.read(), initial_data[:3000] + b"\x00" * 6000
                            )

                            os.ftruncate(f.fileno(), 0)
                            self.assertEqual(os.lstat(fd_file).st_size, 0)
                            f.seek(0)
                            self.assertEqual(f.read(), b"")

                        # Error cases: missing path and directory.
                        with self.assertRaises(FileNotFoundError):
                            os.truncate(os.path.join(mount_point, "missing.bin"), 10)

                        dir_path = os.path.join(mount_point, "a_dir")
                        os.mkdir(dir_path)
                        if sys.platform == "win32":
                            with self.assertRaises(PermissionError):
                                os.truncate(dir_path, 0)
                        else:
                            with self.assertRaises(OSError) as dir_cm:
                                os.truncate(dir_path, 0)
                            self.assertEqual(dir_cm.exception.errno, errno.EISDIR)

    def test_metadata_completeness(self):
        for fmt in (RepoFormat.FULL, RepoFormat.LITE):
            with self.subTest(fmt=fmt):
                with make_temp_dir(prefix=f"securefs_meta_{fmt.name}_") as tmp_root:
                    data_dir = get_data_dir(fmt, tmp_root)
                    mount_point = get_mount_point(tmp_root)
                    securefs_create(data_dir=data_dir, fmt=fmt, password="abc")

                    with mounted_repo(
                        data_dir,
                        mount_point,
                        password="abc",
                        extra_args=["--attr-timeout", "0"],
                    ):
                        f_path = os.path.join(mount_point, "meta_file.txt")
                        d_path = os.path.join(mount_point, "meta_dir")
                        with open(f_path, "wb") as f:
                            f.write(b"metadata")
                        os.mkdir(d_path)

                        # Dir utime (cross-platform).
                        os.utime(d_path, (1700005000, 1700006000))
                        self.assertEqual(int(os.lstat(d_path).st_mtime), 1700006000)

                        if sys.platform != "win32":
                            # chmod on file & dir.
                            os.chmod(f_path, 0o640)
                            os.chmod(d_path, 0o750)
                            st_f = os.lstat(f_path)
                            st_d = os.lstat(d_path)
                            self.assertEqual(stat.S_IFMT(st_f.st_mode), stat.S_IFREG)
                            self.assertEqual(stat.S_IMODE(st_f.st_mode), 0o640)
                            self.assertEqual(stat.S_IFMT(st_d.st_mode), stat.S_IFDIR)
                            self.assertEqual(stat.S_IMODE(st_d.st_mode), 0o750)

                            # chown (root & non-root safe).
                            uid = os.getuid()
                            gid = os.getgid()
                            for target in (f_path, d_path):
                                os.chown(target, uid, gid)
                                os.chown(target, -1, -1)
                                os.chown(target, -1, gid)
                                st_t = os.lstat(target)
                                self.assertEqual(st_t.st_uid, uid)
                                self.assertEqual(st_t.st_gid, gid)

                            # utime on symlink with follow_symlinks=False.
                            if os.utime in os.supports_follow_symlinks:
                                sym_path = os.path.join(mount_point, "meta_sym")
                                os.symlink("meta_file.txt", sym_path)
                                os.utime(f_path, (1700001000, 1700001000))
                                os.utime(
                                    sym_path,
                                    (1700007000, 1700008000),
                                    follow_symlinks=False,
                                )
                                self.assertEqual(
                                    int(os.lstat(sym_path).st_mtime), 1700008000
                                )
                                self.assertEqual(
                                    int(os.lstat(f_path).st_mtime), 1700001000
                                )

                    # Remount and verify S_IFMT and mode preserved on Unix.
                    if sys.platform != "win32":
                        with mounted_repo(
                            data_dir,
                            mount_point,
                            password="abc",
                            extra_args=["--attr-timeout", "0"],
                        ):
                            st_f = os.lstat(os.path.join(mount_point, "meta_file.txt"))
                            st_d = os.lstat(os.path.join(mount_point, "meta_dir"))
                            self.assertEqual(stat.S_IFMT(st_f.st_mode), stat.S_IFREG)
                            self.assertEqual(stat.S_IMODE(st_f.st_mode), 0o640)
                            self.assertEqual(stat.S_IFMT(st_d.st_mode), stat.S_IFDIR)
                            self.assertEqual(stat.S_IMODE(st_d.st_mode), 0o750)

    @unittest.skipIf(sys.platform == "win32", "Unix-only fsyncdir test")
    def test_fsyncdir(self):
        for fmt in (RepoFormat.FULL, RepoFormat.LITE):
            with self.subTest(fmt=fmt):
                with make_temp_dir(prefix=f"securefs_fsyncdir_{fmt.name}_") as tmp_root:
                    data_dir = get_data_dir(fmt, tmp_root)
                    mount_point = get_mount_point(tmp_root)
                    securefs_create(data_dir=data_dir, fmt=fmt, password="abc")

                    with mounted_repo(
                        data_dir,
                        mount_point,
                        password="abc",
                        extra_args=["--attr-timeout", "0"],
                    ):
                        # 1. Mount root fsyncdir.
                        root_fd = os.open(mount_point, os.O_RDONLY | os.O_DIRECTORY)
                        try:
                            os.fsync(root_fd)
                        finally:
                            os.close(root_fd)

                        # 2. Nested subdir after create and unlink.
                        dir_a = os.path.join(mount_point, "a")
                        dir_b = os.path.join(dir_a, "b")
                        os.makedirs(dir_b)
                        b_fd = os.open(dir_b, os.O_RDONLY | os.O_DIRECTORY)
                        try:
                            child = os.path.join(dir_b, "child.txt")
                            with open(child, "wb") as f:
                                f.write(b"child")
                            os.fsync(b_fd)
                            os.unlink(child)
                            os.fsync(b_fd)
                        finally:
                            os.close(b_fd)

                        # 3. Renamed open dir FD.
                        dir_a2 = os.path.join(mount_point, "a_renamed")
                        a_fd = os.open(dir_a, os.O_RDONLY | os.O_DIRECTORY)
                        try:
                            os.rename(dir_a, dir_a2)
                            os.fsync(a_fd)
                        finally:
                            os.close(a_fd)


class OpenFlagsAndIOTestCase(unittest.TestCase):
    _CONFIGS: Tuple[Tuple[RepoFormat, int], ...] = (
        (RepoFormat.FULL, 0),
        (RepoFormat.LITE, 0),
        (RepoFormat.LITE, 32),
    )
    _O_BINARY: int = getattr(os, "O_BINARY", 0)

    def test_open_flags(self):
        for fmt, max_padding in self._CONFIGS:
            with self.subTest(fmt=fmt, max_padding=max_padding):
                with make_temp_dir(
                    prefix=f"securefs_flags_{fmt.name}_{max_padding}_"
                ) as tmp_root:
                    data_dir = get_data_dir(fmt, tmp_root)
                    mount_point = get_mount_point(tmp_root)
                    securefs_create(
                        data_dir=data_dir,
                        fmt=fmt,
                        password="abc",
                        max_padding=max_padding,
                    )

                    with mounted_repo(data_dir, mount_point, password="abc"):
                        # O_CREAT | O_EXCL (short name)
                        short_p = os.path.join(mount_point, "excl.bin")
                        fd = os.open(
                            short_p,
                            os.O_CREAT | os.O_EXCL | os.O_RDWR | self._O_BINARY,
                            0o644,
                        )
                        try:
                            os.write(fd, b"original")
                        finally:
                            os.close(fd)

                        with self.assertRaises(FileExistsError):
                            os.close(
                                os.open(
                                    short_p,
                                    os.O_CREAT | os.O_EXCL | os.O_RDWR | self._O_BINARY,
                                    0o644,
                                )
                            )
                        with open(short_p, "rb") as f:
                            self.assertEqual(f.read(), b"original")

                        # O_CREAT | O_EXCL (Lite long name)
                        if fmt == RepoFormat.LITE and not is_freebsd():
                            long_p = os.path.join(mount_point, "e" * 140)
                            lfd = os.open(
                                long_p,
                                os.O_CREAT | os.O_EXCL | os.O_RDWR | self._O_BINARY,
                                0o644,
                            )
                            try:
                                os.write(lfd, b"long-original")
                            finally:
                                os.close(lfd)
                            with self.assertRaises(FileExistsError):
                                os.close(
                                    os.open(
                                        long_p,
                                        os.O_CREAT
                                        | os.O_EXCL
                                        | os.O_RDWR
                                        | self._O_BINARY,
                                        0o644,
                                    )
                                )
                            with open(long_p, "rb") as f:
                                self.assertEqual(f.read(), b"long-original")

                        # O_CREAT without O_EXCL does not truncate existing file.
                        fd = os.open(
                            short_p, os.O_CREAT | os.O_RDWR | self._O_BINARY, 0o644
                        )
                        try:
                            self.assertEqual(os.read(fd, 64), b"original")
                        finally:
                            os.close(fd)

                        # O_WRONLY | O_TRUNC truncates existing file.
                        fd = os.open(
                            short_p, os.O_WRONLY | os.O_TRUNC | self._O_BINARY
                        )
                        try:
                            os.write(fd, b"abc")
                        finally:
                            os.close(fd)
                        with open(short_p, "rb") as f:
                            self.assertEqual(f.read(), b"abc")

                        # O_WRONLY | O_APPEND always appends even after lseek(0).
                        fd = os.open(
                            short_p, os.O_WRONLY | os.O_APPEND | self._O_BINARY
                        )
                        try:
                            os.lseek(fd, 0, os.SEEK_SET)
                            os.write(fd, b"def")
                        finally:
                            os.close(fd)
                        with open(short_p, "rb") as f:
                            self.assertEqual(f.read(), b"abcdef")

                        # O_RDONLY: read succeeds, write raises EBADF.
                        fd = os.open(short_p, os.O_RDONLY | self._O_BINARY)
                        try:
                            self.assertEqual(os.read(fd, 64), b"abcdef")
                            with self.assertRaises(OSError) as w_cm:
                                os.write(fd, b"x")
                            self.assertEqual(w_cm.exception.errno, errno.EBADF)
                        finally:
                            os.close(fd)

                        # O_CREAT | O_RDWR with mode 0o444 (Unix).
                        if sys.platform != "win32":
                            ro_mode_p = os.path.join(mount_point, "mode0444.bin")
                            fd = os.open(
                                ro_mode_p, os.O_CREAT | os.O_RDWR, 0o444
                            )
                            try:
                                os.write(fd, b"created-0444")
                                self.assertEqual(
                                    _read_all_pread(fd, 64, 0), b"created-0444"
                                )
                            finally:
                                os.close(fd)
                            st_ro = os.lstat(ro_mode_p)
                            self.assertEqual(stat.S_IMODE(st_ro.st_mode) & 0o222, 0)
                            with open(ro_mode_p, "rb") as f:
                                self.assertEqual(f.read(), b"created-0444")

    def test_large_empty_and_sparse_io(self):
        two_mib = 2 * 1024 * 1024
        payload = _make_deterministic_bytes(two_mib, seed=0xCAFEBABE)
        patch = b"CROSS_BLOCK_PATCH_20"
        self.assertEqual(len(patch), 20)
        patched_expected = bytearray(payload)
        patched_expected[4090:4110] = patch
        patched_expected_bytes = bytes(patched_expected)

        sparse_offset = 64 * 1024 + 13
        sparse_tail = b"S" * 32
        sparse_expected = b"\x00" * sparse_offset + sparse_tail

        for fmt, max_padding in self._CONFIGS:
            with self.subTest(fmt=fmt, max_padding=max_padding):
                with make_temp_dir(
                    prefix=f"securefs_io_{fmt.name}_{max_padding}_"
                ) as tmp_root:
                    data_dir = get_data_dir(fmt, tmp_root)
                    mount_point = get_mount_point(tmp_root)
                    securefs_create(
                        data_dir=data_dir,
                        fmt=fmt,
                        password="abc",
                        max_padding=max_padding,
                    )

                    with mounted_repo(data_dir, mount_point, password="abc"):
                        # 2 MiB write + readback + cross-block partial overwrite.
                        large_p = os.path.join(mount_point, "large.bin")
                        with open(large_p, "wb") as f:
                            f.write(payload)
                        self.assertEqual(os.lstat(large_p).st_size, two_mib)
                        with open(large_p, "rb") as f:
                            self.assertEqual(f.read(), payload)

                        with open(large_p, "r+b") as f:
                            f.seek(4090)
                            f.write(patch)
                        with open(large_p, "rb") as f:
                            self.assertEqual(f.read(), patched_expected_bytes)

                        # 0-byte empty file.
                        empty_p = os.path.join(mount_point, "empty.bin")
                        with open(empty_p, "wb"):
                            pass
                        self.assertEqual(os.lstat(empty_p).st_size, 0)

                        # Sparse hole.
                        sparse_p = os.path.join(mount_point, "sparse.bin")
                        fd = os.open(
                            sparse_p,
                            os.O_CREAT | os.O_RDWR | os.O_TRUNC | self._O_BINARY,
                            0o644,
                        )
                        try:
                            os.lseek(fd, sparse_offset, os.SEEK_SET)
                            os.write(fd, sparse_tail)
                        finally:
                            os.close(fd)
                        self.assertEqual(
                            os.lstat(sparse_p).st_size, len(sparse_expected)
                        )
                        with open(sparse_p, "rb") as f:
                            self.assertEqual(f.read(), sparse_expected)

                    # Remount and verify persistence of all three files.
                    with mounted_repo(data_dir, mount_point, password="abc"):
                        with open(os.path.join(mount_point, "large.bin"), "rb") as f:
                            self.assertEqual(f.read(), patched_expected_bytes)

                        empty_p = os.path.join(mount_point, "empty.bin")
                        self.assertEqual(os.lstat(empty_p).st_size, 0)
                        with open(empty_p, "rb") as f:
                            self.assertEqual(f.read(), b"")

                        sparse_p = os.path.join(mount_point, "sparse.bin")
                        self.assertEqual(
                            os.lstat(sparse_p).st_size, len(sparse_expected)
                        )
                        with open(sparse_p, "rb") as f:
                            self.assertEqual(f.read(), sparse_expected)

    @unittest.skipIf(sys.platform == "win32", "Unix-only dup/flush/fdatasync test")
    def test_dup_flush_and_fsync_fdatasync(self):
        for fmt, max_padding in self._CONFIGS:
            with self.subTest(fmt=fmt, max_padding=max_padding):
                with make_temp_dir(
                    prefix=f"securefs_dup_{fmt.name}_{max_padding}_"
                ) as tmp_root:
                    data_dir = get_data_dir(fmt, tmp_root)
                    mount_point = get_mount_point(tmp_root)
                    securefs_create(
                        data_dir=data_dir,
                        fmt=fmt,
                        password="abc",
                        max_padding=max_padding,
                    )

                    with mounted_repo(data_dir, mount_point, password="abc"):
                        f_path = os.path.join(mount_point, "dup.bin")
                        fd1 = os.open(
                            f_path, os.O_CREAT | os.O_RDWR | os.O_TRUNC, 0o644
                        )
                        fd2: Optional[int] = None
                        try:
                            fd2 = os.dup(fd1)
                            os.write(fd1, b"part1-")
                            # Closing dup triggers FLUSH without RELEASE.
                            os.close(fd2)
                            fd2 = None
                            os.write(fd1, b"part2")
                            os.fsync(fd1)
                            if hasattr(os, "fdatasync"):
                                os.fdatasync(fd1)
                            self.assertEqual(
                                _read_all_pread(fd1, 64, 0), b"part1-part2"
                            )
                        finally:
                            if fd2 is not None:
                                os.close(fd2)
                            os.close(fd1)

                        with open(f_path, "rb") as f:
                            self.assertEqual(f.read(), b"part1-part2")

    def test_statvfs(self):
        for fmt, max_padding in self._CONFIGS:
            with self.subTest(fmt=fmt, max_padding=max_padding):
                with make_temp_dir(
                    prefix=f"securefs_statvfs_{fmt.name}_{max_padding}_"
                ) as tmp_root:
                    data_dir = get_data_dir(fmt, tmp_root)
                    mount_point = get_mount_point(tmp_root)
                    securefs_create(
                        data_dir=data_dir,
                        fmt=fmt,
                        password="abc",
                        max_padding=max_padding,
                    )

                    with mounted_repo(data_dir, mount_point, password="abc"):
                        if sys.platform == "win32":
                            statvfs(mount_point)
                        else:
                            sv = statvfs(mount_point)
                            self.assertGreater(sv.f_bsize, 0)
                            self.assertGreater(sv.f_frsize, 0)
                            self.assertGreater(sv.f_blocks, 0)
                            self.assertGreater(sv.f_namemax, 0)


def _verify_tree_readable(test_case: unittest.TestCase, root_dir: str) -> None:
    """Recursively scans root_dir via os.scandir, verifying lstat and file readability."""
    with os.scandir(root_dir) as it:
        entries = list(it)
    for entry in entries:
        st = os.lstat(entry.path)
        if stat.S_ISDIR(st.st_mode):
            _verify_tree_readable(test_case, entry.path)
        elif stat.S_ISREG(st.st_mode):
            with open(entry.path, "rb") as f:
                data = f.read()
            test_case.assertEqual(len(data), st.st_size, entry.path)


class DirectoryListingAndReaddirPlusTestCase(unittest.TestCase):
    _MIXED_CONFIGS: Tuple[Tuple[RepoFormat, int], ...] = (
        (RepoFormat.FULL, 0),
        (RepoFormat.LITE, 0),
        (RepoFormat.LITE, 32),
    )

    def test_cold_remount_large_mixed_directory(self):
        # Expected metadata tuple: (kind, expected_size, expected_nlink, expected_imode, symlink_target)
        for fmt, max_padding in self._MIXED_CONFIGS:
            with self.subTest(fmt=fmt, max_padding=max_padding):
                with make_temp_dir(
                    prefix=f"sfs_rdp_{fmt.name}_{max_padding}_"
                ) as tmp_root:
                    data_dir = get_data_dir(fmt, tmp_root)
                    mount_point = get_mount_point(tmp_root)
                    securefs_create(
                        data_dir=data_dir,
                        fmt=fmt,
                        password="abc",
                        max_padding=max_padding,
                    )

                    expected: Dict[
                        str,
                        Tuple[
                            str,
                            Optional[int],
                            Optional[int],
                            Optional[int],
                            Optional[str],
                        ],
                    ] = {}

                    with mounted_repo(data_dir, mount_point, password="abc"):
                        # 1. Exact size boundary files.
                        boundary_sizes = (0, 1, 4096, 8192, 13000)
                        for sz in boundary_sizes:
                            name = f"size_{sz}.bin"
                            path = os.path.join(mount_point, name)
                            with open(path, "wb") as f:
                                if sz:
                                    f.write(_make_deterministic_bytes(sz, seed=sz + 1))
                            mode = 0o644
                            if sys.platform != "win32":
                                os.chmod(path, mode)
                            expected[name] = ("file", sz, 1, mode, None)

                        # 2. 225 varied regular files to push total > 250 entries.
                        for i in range(225):
                            name = f"file_{i:03d}.dat"
                            sz = (i * 37) % 5000
                            path = os.path.join(mount_point, name)
                            with open(path, "wb") as f:
                                if sz:
                                    f.write(bytes([i & 0xFF]) * sz)
                            mode: Optional[int] = None
                            if sys.platform != "win32" and i < 10:
                                mode = 0o640 if (i % 2 == 0) else 0o644
                                os.chmod(path, mode)
                            expected[name] = ("file", sz, 1, mode, None)

                        # 3. 15 subdirectories.
                        for i in range(15):
                            name = f"dir_{i:02d}"
                            path = os.path.join(mount_point, name)
                            os.mkdir(path)
                            mode = None
                            if sys.platform != "win32" and i < 6:
                                mode = 0o750 if (i % 2 == 0) else 0o755
                                os.chmod(path, mode)
                            expected[name] = ("dir", None, None, mode, None)

                        # 4. Unicode filenames.
                        unicode_names = (
                            "caf\u00e9_\u00fcnicode.txt",
                            "\u65e5\u672c\u8a9e\u30d5\u30a1\u30a4\u30eb.txt",
                            "\u043a\u0438\u0440\u0438\u043b\u043b\u0438\u0446\u0430.txt",
                            "\U0001f510emoji_file.txt",
                            "\u03b1\u03b2\u03b3\u03b4.txt",
                        )
                        for idx, uname in enumerate(unicode_names):
                            sz = 17 + idx * 100
                            path = os.path.join(mount_point, uname)
                            with open(path, "wb") as f:
                                f.write(b"u" * sz)
                            expected[uname] = ("file", sz, 1, None, None)

                        # 5. Long filenames (> 128 bytes for Lite, Windows MAX_PATH safe).
                        if not is_freebsd():
                            for i in range(4):
                                lname = f"L{i:02d}_" + ("x" * 132)
                                sz = 50 + i * 13
                                path = os.path.join(mount_point, lname)
                                with open(path, "wb") as f:
                                    f.write(b"L" * sz)
                                expected[lname] = ("file", sz, 1, None, None)

                        # 6. Unix hardlinks, valid symlinks, and dangling symlinks.
                        if sys.platform != "win32":
                            if not is_freebsd():
                                hl_src = os.path.join(mount_point, "hl_src.bin")
                                hl_dst1 = os.path.join(mount_point, "hl_dst1.bin")
                                hl_dst2 = os.path.join(mount_point, "hl_dst2.bin")
                                with open(hl_src, "wb") as f:
                                    f.write(b"hardlink-target-data")
                                os.chmod(hl_src, 0o640)
                                os.link(hl_src, hl_dst1)
                                os.link(hl_src, hl_dst2)
                                for hl_name in ("hl_src.bin", "hl_dst1.bin", "hl_dst2.bin"):
                                    expected[hl_name] = ("file", 20, 3, 0o640, None)

                            symlink_specs = (
                                ("sym_file", "size_13000.bin"),
                                ("sym_dir", "dir_00"),
                                ("sym_unicode", "caf\u00e9_\u00fcnicode.txt"),
                                ("sym_dangling_1", "nonexistent_target_1"),
                                ("sym_dangling_2", "missing/nested/target_\U0001f510"),
                            )
                            for sname, starget in symlink_specs:
                                os.symlink(starget, os.path.join(mount_point, sname))
                                expected[sname] = (
                                    "symlink",
                                    len(starget.encode("utf-8")),
                                    1,
                                    None,
                                    starget,
                                )

                    self.assertGreaterEqual(len(expected), 250)

                    # Cold remount with default attr_timeout=30.
                    with mounted_repo(data_dir, mount_point, password="abc"):
                        st_root = os.stat(mount_point)
                        self.assertTrue(stat.S_ISDIR(st_root.st_mode))
                        st_dotdot = os.lstat(os.path.join(mount_point, ".."))
                        self.assertTrue(stat.S_ISDIR(st_dotdot.st_mode))
                        if sys.platform != "win32":
                            self.assertGreater(st_root.st_ino, 0)
                            self.assertGreater(st_dotdot.st_ino, 0)

                        seen: Set[str] = set()
                        with os.scandir(mount_point) as it:
                            for entry in it:
                                seen.add(entry.name)
                                self.assertIn(entry.name, expected)
                                kind, exp_size, exp_nlink, exp_mode, exp_target = (
                                    expected[entry.name]
                                )

                                est = entry.stat(follow_symlinks=False)
                                lst = os.lstat(entry.path)
                                self.assertEqual(est.st_mode, lst.st_mode, entry.name)
                                self.assertEqual(est.st_size, lst.st_size, entry.name)
                                if sys.platform != "win32":
                                    self.assertEqual(
                                        est.st_nlink, lst.st_nlink, entry.name
                                    )
                                    self.assertEqual(est.st_ino, lst.st_ino, entry.name)
                                else:
                                    self.assertGreaterEqual(lst.st_nlink, 1, entry.name)

                                if kind == "file":
                                    self.assertTrue(
                                        entry.is_file(follow_symlinks=False), entry.name
                                    )
                                    self.assertEqual(
                                        stat.S_IFMT(est.st_mode), stat.S_IFREG
                                    )
                                    self.assertEqual(est.st_size, exp_size, entry.name)
                                    if sys.platform != "win32":
                                        self.assertEqual(
                                            est.st_nlink, exp_nlink, entry.name
                                        )
                                        if exp_mode is not None:
                                            self.assertEqual(
                                                stat.S_IMODE(est.st_mode),
                                                exp_mode,
                                                entry.name,
                                            )
                                elif kind == "dir":
                                    self.assertTrue(
                                        entry.is_dir(follow_symlinks=False), entry.name
                                    )
                                    self.assertEqual(
                                        stat.S_IFMT(est.st_mode), stat.S_IFDIR
                                    )
                                    if sys.platform != "win32":
                                        if fmt == RepoFormat.FULL:
                                            self.assertEqual(
                                                est.st_nlink, 1, entry.name
                                            )
                                        else:
                                            self.assertGreaterEqual(
                                                est.st_nlink, 2, entry.name
                                            )
                                        if exp_mode is not None:
                                            self.assertEqual(
                                                stat.S_IMODE(est.st_mode),
                                                exp_mode,
                                                entry.name,
                                            )
                                elif kind == "symlink":
                                    self.assertTrue(entry.is_symlink(), entry.name)
                                    self.assertEqual(
                                        stat.S_IFMT(est.st_mode), stat.S_IFLNK
                                    )
                                    self.assertEqual(est.st_size, exp_size, entry.name)
                                    self.assertEqual(est.st_nlink, 1, entry.name)
                                    self.assertEqual(
                                        os.readlink(entry.path), exp_target, entry.name
                                    )
                                else:
                                    self.fail(f"Unexpected kind: {kind}")

                        self.assertEqual(seen, set(expected.keys()))

    def test_lite_corrupted_and_foreign_backing_entries_fail_closed(self):
        with make_temp_dir(prefix="sfs_corrupt_lite_") as tmp_root:
            data_dir = get_data_dir(RepoFormat.LITE, tmp_root)
            mount_point = get_mount_point(tmp_root)
            securefs_create(
                data_dir=data_dir,
                fmt=RepoFormat.LITE,
                password="abc",
                max_padding=0,
            )

            good_payload = b"good-plaintext-payload-0123456789"
            corrupt_seed_payload = b"corrupt-me-0123456789abcdef" * 4
            backing_map: Dict[str, str] = {}

            with mounted_repo(data_dir, mount_point, password="abc"):
                for vname, data in (
                    ("good.txt", good_payload),
                    ("corrupt0.txt", corrupt_seed_payload),
                    ("corrupt10.txt", corrupt_seed_payload),
                    ("corrupt_trail.txt", corrupt_seed_payload),
                ):
                    before = set(os.listdir(data_dir))
                    with open(os.path.join(mount_point, vname), "wb") as f:
                        f.write(data)
                        f.flush()
                    after = set(os.listdir(data_dir))
                    created = after - before
                    self.assertEqual(len(created), 1, f"Backing diff for {vname}: {created}")
                    backing_map[vname] = os.path.join(data_dir, next(iter(created)))

            # Truncate the 3 corrupted backing files to 0 B, 10 B (< 16 B ID), and 16+5 B
            # (truncated trailing partial block < IV+MAC overhead).
            os.truncate(backing_map["corrupt0.txt"], 0)
            os.truncate(backing_map["corrupt10.txt"], 10)
            os.truncate(backing_map["corrupt_trail.txt"], 16 + 5)

            # Plant foreign entries directly in data_dir.
            with open(os.path.join(data_dir, ".foreign"), "wb") as f:
                f.write(b"foreign dotfile")
            with open(os.path.join(data_dir, "not_valid_base32!!!"), "wb") as f:
                f.write(b"not valid base32")

            corrupt_names = ("corrupt0.txt", "corrupt10.txt", "corrupt_trail.txt")

            # Remount with default attr_timeout=30 and scan via os.scandir().
            with mounted_repo(data_dir, mount_point, password="abc"):
                with os.scandir(mount_point) as it:
                    entries = {e.name: e for e in it}

                self.assertNotIn(".foreign", entries)
                self.assertNotIn("not_valid_base32!!!", entries)
                self.assertIn("good.txt", entries)
                self.assertEqual(
                    entries["good.txt"].stat(follow_symlinks=False).st_size,
                    len(good_payload),
                )
                with open(os.path.join(mount_point, "good.txt"), "rb") as f:
                    self.assertEqual(f.read(), good_payload)

                for cname in corrupt_names:
                    self.assertIn(cname, entries)
                    cpath = entries[cname].path
                    if sys.platform != "win32":
                        with self.assertRaises(OSError) as cm_entry:
                            entries[cname].stat(follow_symlinks=False)
                        self.assertEqual(cm_entry.exception.errno, errno.EPERM, cname)

                        with self.assertRaises(OSError) as cm_lstat:
                            os.lstat(cpath)
                        self.assertEqual(cm_lstat.exception.errno, errno.EPERM, cname)

                        with self.assertRaises(OSError) as cm_open:
                            open(cpath, "rb").close()
                        self.assertEqual(cm_open.exception.errno, errno.EPERM, cname)
                    else:
                        with self.assertRaises(OSError):
                            open(cpath, "rb").close()

            if sys.platform != "win32":
                # Remount with --insecure: os.lstat returns st_size == 0 on corrupted files.
                with mounted_repo(
                    data_dir,
                    mount_point,
                    password="abc",
                    extra_args=["--insecure"],
                ):
                    for cname in corrupt_names:
                        self.assertEqual(
                            os.lstat(os.path.join(mount_point, cname)).st_size,
                            0,
                            cname,
                        )
                    with open(os.path.join(mount_point, "good.txt"), "rb") as f:
                        self.assertEqual(f.read(), good_payload)
            else:
                # Windows: os.lstat fails closed on a separate --attr-timeout 0 mount.
                with mounted_repo(
                    data_dir,
                    mount_point,
                    password="abc",
                    extra_args=["--attr-timeout", "0"],
                ):
                    for cname in corrupt_names:
                        with self.assertRaises(OSError):
                            os.lstat(os.path.join(mount_point, cname))


class RenameAndErrorPathTestCase(unittest.TestCase):
    _ALL_CONFIGS: Tuple[Tuple[RepoFormat, Sensitivity], ...] = (
        (RepoFormat.FULL, Sensitivity.SENSITIVE),
        (RepoFormat.FULL, Sensitivity.INSENSITIVE),
        (RepoFormat.LITE, Sensitivity.SENSITIVE),
    )

    @unittest.skipIf(sys.platform == "win32", "Unix-only open-FD atomic replace test")
    def test_atomic_overwrite_existing_and_open_file(self):
        for fmt, case in self._ALL_CONFIGS:
            with self.subTest(fmt=fmt, case=case):
                with make_temp_dir(
                    prefix=f"sfs_renopen_{fmt.name}_{case.value}_"
                ) as tmp_root:
                    data_dir = get_data_dir(fmt, tmp_root)
                    mount_point = get_mount_point(tmp_root)
                    securefs_create(
                        data_dir=data_dir, fmt=fmt, password="abc", case=case
                    )

                    with mounted_repo(
                        data_dir,
                        mount_point,
                        password="abc",
                        extra_args=["--use-ino", "true", "--attr-timeout", "0"],
                    ):
                        src = os.path.join(mount_point, "src.bin")
                        dst = os.path.join(mount_point, "dst.bin")
                        with open(dst, "wb") as f:
                            f.write(b"old-dst-content")
                        with open(src, "wb") as f:
                            f.write(b"new-src-content")
                        src_ino = os.lstat(src).st_ino

                        fd_old = os.open(dst, os.O_RDONLY)
                        try:
                            os.replace(src, dst)
                            self.assertFalse(os.path.exists(src))
                            self.assertEqual(
                                _read_all_pread(fd_old, 100, 0), b"old-dst-content"
                            )
                            self.assertEqual(os.lstat(dst).st_ino, src_ino)
                            with open(dst, "rb") as f:
                                self.assertEqual(f.read(), b"new-src-content")
                        finally:
                            os.close(fd_old)

    def test_directory_rename_edge_cases(self):
        for fmt, case in self._ALL_CONFIGS:
            with self.subTest(fmt=fmt, case=case):
                with make_temp_dir(
                    prefix=f"sfs_rendir_{fmt.name}_{case.value}_"
                ) as tmp_root:
                    data_dir = get_data_dir(fmt, tmp_root)
                    mount_point = get_mount_point(tmp_root)
                    securefs_create(
                        data_dir=data_dir, fmt=fmt, password="abc", case=case
                    )

                    with mounted_repo(
                        data_dir,
                        mount_point,
                        password="abc",
                        extra_args=["--attr-timeout", "0"],
                    ):
                        # 1. dir -> empty dir (Unix only).
                        if sys.platform != "win32":
                            d_src = os.path.join(mount_point, "d_src")
                            d_empty = os.path.join(mount_point, "d_empty")
                            os.mkdir(d_src)
                            os.mkdir(d_empty)
                            with open(os.path.join(d_src, "moved.txt"), "wb") as f:
                                f.write(b"moved-child")
                            os.rename(d_src, d_empty)
                            self.assertFalse(os.path.exists(d_src))
                            with open(os.path.join(d_empty, "moved.txt"), "rb") as f:
                                self.assertEqual(f.read(), b"moved-child")

                        # 2. dir -> non-empty dir must fail and preserve both trees.
                        d_a = os.path.join(mount_point, "dir_a")
                        d_b = os.path.join(mount_point, "dir_b")
                        os.mkdir(d_a)
                        os.mkdir(d_b)
                        with open(os.path.join(d_a, "a.txt"), "wb") as f:
                            f.write(b"from-a")
                        with open(os.path.join(d_b, "b.txt"), "wb") as f:
                            f.write(b"from-b")
                        with self.assertRaises(OSError) as cm_nonempty:
                            os.rename(d_a, d_b)
                        if sys.platform != "win32":
                            self.assertIn(
                                cm_nonempty.exception.errno,
                                (errno.ENOTEMPTY, errno.EEXIST),
                            )
                        with open(os.path.join(d_a, "a.txt"), "rb") as f:
                            self.assertEqual(f.read(), b"from-a")
                        with open(os.path.join(d_b, "b.txt"), "rb") as f:
                            self.assertEqual(f.read(), b"from-b")

                        # 3. file -> dir, dir -> file, dir -> own descendant, missing source.
                        reg = os.path.join(mount_point, "reg.txt")
                        with open(reg, "wb") as f:
                            f.write(b"regular")
                        tdir = os.path.join(mount_point, "tdir")
                        os.mkdir(tdir)

                        with self.assertRaises(OSError) as cm_f2d:
                            os.rename(reg, tdir)
                        if sys.platform != "win32":
                            self.assertEqual(cm_f2d.exception.errno, errno.EISDIR)

                        with self.assertRaises(OSError) as cm_d2f:
                            os.rename(tdir, reg)
                        if sys.platform != "win32":
                            self.assertEqual(cm_d2f.exception.errno, errno.ENOTDIR)

                        parent = os.path.join(mount_point, "parent")
                        child = os.path.join(parent, "child")
                        os.makedirs(child)
                        with self.assertRaises(OSError) as cm_desc:
                            os.rename(parent, os.path.join(child, "nested"))
                        if sys.platform != "win32":
                            self.assertEqual(cm_desc.exception.errno, errno.EINVAL)

                        with self.assertRaises(FileNotFoundError):
                            os.rename(
                                os.path.join(mount_point, "no_such_src"),
                                os.path.join(mount_point, "dst_unused"),
                            )

                    # Remount and verify dir_a and dir_b children persisted intact.
                    with mounted_repo(data_dir, mount_point, password="abc"):
                        with open(os.path.join(mount_point, "dir_a", "a.txt"), "rb") as f:
                            self.assertEqual(f.read(), b"from-a")
                        with open(os.path.join(mount_point, "dir_b", "b.txt"), "rb") as f:
                            self.assertEqual(f.read(), b"from-b")

    def test_full_case_insensitive_rename(self):
        with make_temp_dir(prefix="sfs_ciren_") as tmp_root:
            data_dir = get_data_dir(RepoFormat.FULL, tmp_root)
            mount_point = get_mount_point(tmp_root)
            securefs_create(
                data_dir=data_dir,
                fmt=RepoFormat.FULL,
                password="abc",
                case=Sensitivity.INSENSITIVE,
            )

            with mounted_repo(
                data_dir,
                mount_point,
                password="abc",
                extra_args=["--attr-timeout", "0"],
            ):
                foo_upper = os.path.join(mount_point, "Foo")
                foo_lower = os.path.join(mount_point, "foo")
                bar_lower = os.path.join(mount_point, "bar")
                bar_upper = os.path.join(mount_point, "BAR")

                with open(foo_upper, "wb") as f:
                    f.write(b"foo-content")
                os.rename(foo_upper, foo_lower)
                self.assertEqual(os.listdir(mount_point), ["foo"])
                with open(foo_lower, "rb") as f:
                    self.assertEqual(f.read(), b"foo-content")

                with open(bar_lower, "wb") as f:
                    f.write(b"bar-content")
                os.replace(foo_lower, bar_upper)
                self.assertEqual(os.listdir(mount_point), ["BAR"])
                with open(bar_upper, "rb") as f:
                    self.assertEqual(f.read(), b"foo-content")

            with mounted_repo(data_dir, mount_point, password="abc"):
                self.assertEqual(os.listdir(mount_point), ["BAR"])
                with open(os.path.join(mount_point, "BAR"), "rb") as f:
                    self.assertEqual(f.read(), b"foo-content")

    @unittest.skipIf(is_freebsd(), "Lite long-name rename test skipped on FreeBSD")
    def test_lite_long_name_rename_and_db_rollback(self):
        with make_temp_dir(prefix="sfs_lren_") as tmp_root:
            data_dir = get_data_dir(RepoFormat.LITE, tmp_root)
            mount_point = get_mount_point(tmp_root)
            securefs_create(data_dir=data_dir, fmt=RepoFormat.LITE, password="abc")

            long_a = "A" * 140
            long_b = "B" * 140
            long_c = "C" * 140
            long_dir_src = "D" * 140
            long_dir_dst = "E" * 140
            src_child = "S" * 135
            dst_child = "T" * 135

            with mounted_repo(
                data_dir,
                mount_point,
                password="abc",
                extra_args=["--attr-timeout", "0"],
            ):
                p_la = os.path.join(mount_point, long_a)
                p_lb = os.path.join(mount_point, long_b)
                p_s1 = os.path.join(mount_point, "s1.txt")
                p_s2 = os.path.join(mount_point, "s2.txt")

                # Same-dir: long -> long overwrite.
                with open(p_la, "wb") as f:
                    f.write(b"from-long-a")
                with open(p_lb, "wb") as f:
                    f.write(b"old-long-b")
                os.replace(p_la, p_lb)
                self.assertFalse(os.path.exists(p_la))
                with open(p_lb, "rb") as f:
                    self.assertEqual(f.read(), b"from-long-a")

                # Same-dir: short -> long overwrite.
                with open(p_s1, "wb") as f:
                    f.write(b"from-short-1")
                os.replace(p_s1, p_lb)
                self.assertFalse(os.path.exists(p_s1))
                with open(p_lb, "rb") as f:
                    self.assertEqual(f.read(), b"from-short-1")

                # Same-dir: long -> short overwrite.
                with open(p_s2, "wb") as f:
                    f.write(b"old-short-2")
                os.replace(p_lb, p_s2)
                self.assertFalse(os.path.exists(p_lb))
                with open(p_s2, "rb") as f:
                    self.assertEqual(f.read(), b"from-short-1")

                # Cross-dir: long->long, short->long, long->short overwrites.
                sub = os.path.join(mount_point, "sub")
                os.mkdir(sub)
                sub_lc = os.path.join(sub, long_c)
                sub_s3 = os.path.join(sub, "s3.txt")

                with open(p_la, "wb") as f:
                    f.write(b"xdir-long-a")
                with open(sub_lc, "wb") as f:
                    f.write(b"old-sub-c")
                os.replace(p_la, sub_lc)
                self.assertFalse(os.path.exists(p_la))
                with open(sub_lc, "rb") as f:
                    self.assertEqual(f.read(), b"xdir-long-a")

                os.replace(p_s2, sub_lc)
                self.assertFalse(os.path.exists(p_s2))
                with open(sub_lc, "rb") as f:
                    self.assertEqual(f.read(), b"from-short-1")

                with open(sub_s3, "wb") as f:
                    f.write(b"old-sub-s3")
                os.replace(sub_lc, sub_s3)
                self.assertFalse(os.path.exists(sub_lc))
                with open(sub_s3, "rb") as f:
                    self.assertEqual(f.read(), b"from-short-1")

                # Long-name dir -> non-empty long-name dir (triggers .long_names.db rollback).
                p_dsrc = os.path.join(mount_point, long_dir_src)
                p_ddst = os.path.join(mount_point, long_dir_dst)
                os.mkdir(p_dsrc)
                os.mkdir(p_ddst)
                with open(os.path.join(p_dsrc, src_child), "wb") as f:
                    f.write(b"src-long-child")
                with open(os.path.join(p_ddst, dst_child), "wb") as f:
                    f.write(b"dst-long-child")

                with self.assertRaises(OSError) as cm_rb:
                    os.rename(p_dsrc, p_ddst)
                if sys.platform != "win32":
                    self.assertIn(
                        cm_rb.exception.errno, (errno.ENOTEMPTY, errno.EEXIST)
                    )

                self.assertSetEqual(
                    set(os.listdir(mount_point)), {"sub", long_dir_src, long_dir_dst}
                )
                self.assertEqual(os.listdir(p_dsrc), [src_child])
                self.assertEqual(os.listdir(p_ddst), [dst_child])

            # Remount and verify .long_names.db & directory listing integrity persisted.
            with mounted_repo(data_dir, mount_point, password="abc"):
                self.assertSetEqual(
                    set(os.listdir(mount_point)), {"sub", long_dir_src, long_dir_dst}
                )
                self.assertEqual(
                    os.listdir(os.path.join(mount_point, long_dir_src)), [src_child]
                )
                self.assertEqual(
                    os.listdir(os.path.join(mount_point, long_dir_dst)), [dst_child]
                )
                with open(
                    os.path.join(mount_point, long_dir_src, src_child), "rb"
                ) as f:
                    self.assertEqual(f.read(), b"src-long-child")
                with open(
                    os.path.join(mount_point, long_dir_dst, dst_child), "rb"
                ) as f:
                    self.assertEqual(f.read(), b"dst-long-child")

    def test_rmdir_nonempty_and_lite_long_names_db_cleanup(self):
        for fmt, case in self._ALL_CONFIGS:
            with self.subTest(fmt=fmt, case=case):
                with make_temp_dir(
                    prefix=f"sfs_rmdir_{fmt.name}_{case.value}_"
                ) as tmp_root:
                    data_dir = get_data_dir(fmt, tmp_root)
                    mount_point = get_mount_point(tmp_root)
                    securefs_create(
                        data_dir=data_dir, fmt=fmt, password="abc", case=case
                    )

                    with mounted_repo(data_dir, mount_point, password="abc"):
                        d_path = os.path.join(mount_point, "nonempty_dir")
                        os.mkdir(d_path)
                        child_name = (
                            "c" * 140
                            if (fmt == RepoFormat.LITE and not is_freebsd())
                            else "child.txt"
                        )
                        child_path = os.path.join(d_path, child_name)
                        with open(child_path, "wb") as f:
                            f.write(b"stay-alive")

                        with self.assertRaises(OSError) as cm:
                            os.rmdir(d_path)
                        if sys.platform != "win32":
                            self.assertIn(
                                cm.exception.errno, (errno.ENOTEMPTY, errno.EEXIST)
                            )
                        with open(child_path, "rb") as f:
                            self.assertEqual(f.read(), b"stay-alive")

                        os.unlink(child_path)
                        # Must succeed even when Lite .long_names.db exists inside backing dir.
                        os.rmdir(d_path)
                        self.assertEqual(os.listdir(mount_point), [])

    def test_symlink_edge_cases(self):
        configs = [
            (fmt, case)
            for fmt, case in self._ALL_CONFIGS
            if (sys.platform != "win32" or fmt == RepoFormat.FULL)
        ]
        for fmt, case in configs:
            with self.subTest(fmt=fmt, case=case):
                with make_temp_dir(
                    prefix=f"sfs_sym_{fmt.name}_{case.value}_"
                ) as tmp_root:
                    data_dir = get_data_dir(fmt, tmp_root)
                    mount_point = get_mount_point(tmp_root)
                    securefs_create(
                        data_dir=data_dir, fmt=fmt, password="abc", case=case
                    )

                    long_target = "dir/" * 70 + "end.txt"
                    self.assertGreater(len(long_target), 255)

                    with mounted_repo(data_dir, mount_point, password="abc"):
                        # 1. Dangling symlink.
                        dangling = os.path.join(mount_point, "dangling_sym")
                        os.symlink("does_not_exist_target", dangling)
                        self.assertTrue(stat.S_ISLNK(os.lstat(dangling).st_mode))
                        self.assertEqual(
                            os.readlink(dangling), "does_not_exist_target"
                        )
                        with self.assertRaises(FileNotFoundError):
                            open(dangling, "rb").close()

                        # 2. Long target > 255 B (Unix).
                        if sys.platform != "win32":
                            long_sym = os.path.join(mount_point, "long_target_sym")
                            os.symlink(long_target, long_sym)
                            self.assertEqual(os.readlink(long_sym), long_target)

                        # 3. readlink on regular file & dir raises EINVAL (Unix) / OSError.
                        reg = os.path.join(mount_point, "plain.txt")
                        with open(reg, "wb") as f:
                            f.write(b"chain-payload")
                        d_path = os.path.join(mount_point, "plain_dir")
                        os.mkdir(d_path)
                        for non_sym in (reg, d_path):
                            with self.assertRaises(OSError) as cm:
                                os.readlink(non_sym)
                            if sys.platform != "win32":
                                self.assertEqual(cm.exception.errno, errno.EINVAL)

                        # 4. Symlink-to-symlink chain.
                        sym1 = os.path.join(mount_point, "sym1")
                        sym2 = os.path.join(mount_point, "sym2")
                        os.symlink("plain.txt", sym1)
                        os.symlink("sym1", sym2)
                        self.assertEqual(os.readlink(sym2), "sym1")
                        with open(sym2, "rb") as f:
                            self.assertEqual(f.read(), b"chain-payload")

                    # Verify long symlink target persists across remount.
                    if sys.platform != "win32":
                        with mounted_repo(data_dir, mount_point, password="abc"):
                            self.assertEqual(
                                os.readlink(
                                    os.path.join(mount_point, "long_target_sym")
                                ),
                                long_target,
                            )

    @unittest.skipIf(
        sys.platform == "win32" or xattr is None,
        "Unix xattr-dependent edge case tests",
    )
    def test_xattr_edge_cases(self):
        assert xattr is not None
        missing_errnos = tuple(
            e
            for e in (getattr(errno, "ENODATA", None), getattr(errno, "ENOATTR", None))
            if e is not None
        )
        # Use 2048 bytes rather than 4096 so value + AES-GCM IV/MAC + encrypted xattr
        # name + sibling user.k1 fit comfortably within ext4's single 4 KiB xattr block.
        big_val = _make_deterministic_bytes(2048, seed=0x2048)

        for fmt, case in self._ALL_CONFIGS:
            with self.subTest(fmt=fmt, case=case):
                with make_temp_dir(
                    prefix=f"sfs_xattr_{fmt.name}_{case.value}_"
                ) as tmp_root:
                    data_dir = get_data_dir(fmt, tmp_root)
                    mount_point = get_mount_point(tmp_root)
                    securefs_create(
                        data_dir=data_dir, fmt=fmt, password="abc", case=case
                    )

                    long_file_name = "x" * 140
                    with mounted_repo(data_dir, mount_point, password="abc"):
                        # 1. Xattr on directory.
                        xdir = os.path.join(mount_point, "xdir")
                        os.mkdir(xdir)
                        xattr.xattr(xdir).set("user.dir_key", b"dir-xattr-value")

                        # 2. XATTR_CREATE, XATTR_REPLACE, missing get, 2 KiB value.
                        xfile = os.path.join(mount_point, "xfile.bin")
                        with open(xfile, "wb") as f:
                            f.write(b"xattr-host")
                        xa = xattr.xattr(xfile)

                        with self.assertRaises(OSError) as cm_get:
                            xa.get("user.missing")
                        self.assertIn(cm_get.exception.errno, missing_errnos)

                        with self.assertRaises(OSError) as cm_rep:
                            xa.set(
                                "user.missing", b"val", options=xattr.XATTR_REPLACE
                            )
                        self.assertIn(cm_rep.exception.errno, missing_errnos)

                        xa.set("user.k1", b"v1", options=xattr.XATTR_CREATE)
                        with self.assertRaises(OSError) as cm_cre:
                            xa.set("user.k1", b"v2", options=xattr.XATTR_CREATE)
                        self.assertEqual(cm_cre.exception.errno, errno.EEXIST)

                        xa.set("user.k1", b"v2", options=xattr.XATTR_REPLACE)
                        self.assertEqual(xa.get("user.k1"), b"v2")

                        xa.set("user.big2k", big_val)
                        self.assertEqual(xa.get("user.big2k"), big_val)

                        # 3. Xattr on Lite long-name file.
                        if fmt == RepoFormat.LITE and not is_freebsd():
                            xlpath = os.path.join(mount_point, long_file_name)
                            with open(xlpath, "wb") as f:
                                f.write(b"long-xattr-host")
                            xattr.xattr(xlpath).set(
                                "user.long_key", b"long-xattr-val"
                            )

                    # Verify persistence across remount.
                    with mounted_repo(data_dir, mount_point, password="abc"):
                        self.assertEqual(
                            xattr.xattr(os.path.join(mount_point, "xdir")).get(
                                "user.dir_key"
                            ),
                            b"dir-xattr-value",
                        )
                        xa2 = xattr.xattr(os.path.join(mount_point, "xfile.bin"))
                        self.assertEqual(xa2.get("user.k1"), b"v2")
                        self.assertEqual(xa2.get("user.big2k"), big_val)
                        if fmt == RepoFormat.LITE and not is_freebsd():
                            self.assertEqual(
                                xattr.xattr(
                                    os.path.join(mount_point, long_file_name)
                                ).get("user.long_key"),
                                b"long-xattr-val",
                            )

    @unittest.skipUnless(
        sys.platform == "win32", "Windows-only case-insensitive Full getpath test"
    )
    def test_windows_case_insensitive_full_getpath(self):
        import msvcrt

        # FILE_INFO_BY_HANDLE_CLASS: FileNameInfo = 2, FileNormalizedNameInfo = 24.
        # typedef struct _FILE_NAME_INFO { DWORD FileNameLength; WCHAR FileName[1]; } FILE_NAME_INFO;
        FILE_NAME_INFO_CLASS = 2
        FILE_NORMALIZED_NAME_INFO_CLASS = 24
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        get_file_info_ex = kernel32.GetFileInformationByHandleEx
        get_file_info_ex.argtypes = [
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.c_uint32,
        ]
        get_file_info_ex.restype = ctypes.c_int

        with make_temp_dir(prefix="sfs_win_getpath_") as tmp_root:
            data_dir = get_data_dir(RepoFormat.FULL, tmp_root)
            mount_point = get_mount_point(tmp_root)
            trace_log = os.path.join(tmp_root, "getpath_trace.log")
            securefs_create(
                data_dir=data_dir,
                fmt=RepoFormat.FULL,
                password="abc",
                case=Sensitivity.INSENSITIVE,
            )

            with mounted_repo(
                data_dir,
                mount_point,
                password="abc",
                extra_args=["--trace", "--log", trace_log],
            ):
                nested_dir = os.path.join(mount_point, "AbcDefG", "888llM")
                os.makedirs(nested_dir)
                with open(os.path.join(nested_dir, "System.txt"), "wb") as f:
                    f.write(b"getpath-payload")

                query = os.path.join(mount_point, "abcdefg", "888llm", "system.txt")
                # WinFsp directory mounts are not registered with Windows Mount Manager, so
                # GetFinalPathNameByHandleW fails with ERROR_UNRECOGNIZED_VOLUME (1005).
                # GetFileInformationByHandleEx(FileNormalizedNameInfo / FileNameInfo) queries
                # WinFsp's FSD directly for the canonical path populated by securefs getpath.
                with open(query, "rb") as f:
                    self.assertEqual(f.read(), b"getpath-payload")
                    handle = msvcrt.get_osfhandle(f.fileno())
                    buf = ctypes.create_string_buffer(4096)
                    ok = get_file_info_ex(
                        handle, FILE_NORMALIZED_NAME_INFO_CLASS, buf, len(buf)
                    )
                    if not ok:
                        ok = get_file_info_ex(
                            handle, FILE_NAME_INFO_CLASS, buf, len(buf)
                        )
                    self.assertNotEqual(
                        ok,
                        0,
                        f"GetFileInformationByHandleEx failed with WinError {ctypes.get_last_error()}",
                    )
                    name_byte_len = int.from_bytes(buf.raw[:4], "little")
                    self.assertGreater(name_byte_len, 0)
                    self.assertLessEqual(4 + name_byte_len, len(buf))
                    resolved = buf.raw[4 : 4 + name_byte_len].decode("utf-16-le")

                expected_suffix = os.path.join("AbcDefG", "888llM", "System.txt")
                self.assertTrue(
                    resolved.endswith(expected_suffix),
                    f"Expected normalized path {resolved!r} to end with {expected_suffix!r}",
                )

            with open(trace_log, "r", encoding="utf-8", errors="replace") as f:
                log_text = f.read()
            self.assertRegex(
                log_text,
                r"\[getpath:\d+\]\s+Function ends with arguments .* and return code 0",
                "Expected WinFsp to invoke securefs getpath and succeed",
            )


def _parallel_dir_ops_worker(
    shared_dir: str,
    barrier: Any,
    seed: str,
    worker_idx: int,
    use_long_names: bool,
    iterations: int,
) -> None:
    o_binary = getattr(os, "O_BINARY", 0)
    allowed_errnos: Set[int] = {
        errno.ENOENT,
        errno.EEXIST,
        errno.ENOTEMPTY,
        errno.ENOTDIR,
        errno.EISDIR,
    }
    if sys.platform == "win32":
        allowed_errnos.add(errno.EACCES)

    names: List[str] = [f"item_{i:02d}" for i in range(12)]
    if use_long_names:
        names.extend(f"long_{i:02d}_" + ("n" * 132) for i in range(6))

    rng = random.Random(f"{seed}:samedir:{worker_idx}")
    barrier.wait(timeout=30)

    for step in range(iterations):
        op = rng.randrange(7)
        name1 = rng.choice(names)
        p1 = os.path.join(shared_dir, name1)
        try:
            if op == 0:
                fd = os.open(p1, os.O_CREAT | os.O_EXCL | os.O_WRONLY | o_binary, 0o644)
                try:
                    os.write(fd, f"w{worker_idx}-s{step}".encode())
                finally:
                    os.close(fd)
            elif op == 1:
                try:
                    os.unlink(p1)
                except OSError as unlink_exc:
                    # POSIX permits EPERM when unlinking a directory on macOS/FreeBSD.
                    if (
                        unlink_exc.errno == errno.EPERM
                        and (sys.platform == "darwin" or is_freebsd())
                    ):
                        continue
                    raise
            elif op == 2:
                name2 = rng.choice(names)
                if name2 != name1:
                    os.replace(p1, os.path.join(shared_dir, name2))
            elif op == 3:
                os.mkdir(p1)
            elif op == 4:
                os.rmdir(p1)
            elif op == 5:
                os.lstat(p1)
            else:
                with os.scandir(shared_dir) as it:
                    for entry in it:
                        _ = entry.name
        except OSError as exc:
            if exc.errno not in allowed_errnos:
                raise


def _bidirectional_rename_worker(
    dir_a: str,
    dir_b: str,
    barrier: Any,
    seed: str,
    worker_idx: int,
    use_long_names: bool,
    iterations: int,
) -> None:
    o_binary = getattr(os, "O_BINARY", 0)
    allowed_errnos: Set[int] = {
        errno.ENOENT,
        errno.EEXIST,
        errno.ENOTEMPTY,
        errno.ENOTDIR,
        errno.EISDIR,
    }
    if sys.platform == "win32":
        allowed_errnos.add(errno.EACCES)

    names: List[str] = [f"x_{i:02d}.bin" for i in range(10)]
    if use_long_names:
        names.extend(f"xl_{i:02d}_" + ("m" * 132) for i in range(6))

    src_dir, dst_dir = (dir_a, dir_b) if (worker_idx % 2 == 0) else (dir_b, dir_a)
    rng = random.Random(f"{seed}:bidir:{worker_idx}")
    barrier.wait(timeout=30)

    for step in range(iterations):
        src_name = rng.choice(names)
        dst_name = rng.choice(names)
        src_path = os.path.join(src_dir, src_name)
        dst_path = os.path.join(dst_dir, dst_name)
        try:
            os.replace(src_path, dst_path)
        except OSError as exc:
            if exc.errno == errno.ENOENT:
                # Replenish missing slot so cross-directory rename contention stays active.
                try:
                    fd = os.open(
                        src_path,
                        os.O_CREAT | os.O_EXCL | os.O_WRONLY | o_binary,
                        0o644,
                    )
                    try:
                        os.write(fd, f"bidir-w{worker_idx}-s{step}".encode())
                    finally:
                        os.close(fd)
                except OSError as create_exc:
                    if create_exc.errno not in allowed_errnos:
                        raise
            elif exc.errno not in allowed_errnos:
                raise


class DirectoryConcurrencyTestCase(unittest.TestCase):
    def _get_seed_and_workers(self) -> Tuple[str, int]:
        seed = os.environ.get("SECUREFS_TEST_SEED") or "20261226"
        worker_count = 4
        logging.info(
            "DirectoryConcurrencyTestCase seed=%s workers=%d", seed, worker_count
        )
        return seed, worker_count

    def _run_workers(
        self, processes: Sequence[multiprocessing.Process], seed: str
    ) -> None:
        for proc in processes:
            proc.start()
        try:
            deadline = time.monotonic() + 60.0
            for idx, proc in enumerate(processes):
                remaining = max(0.0, deadline - time.monotonic())
                proc.join(timeout=remaining)
                if proc.is_alive():
                    self.fail(
                        f"Worker {idx} (pid={proc.pid}) timed out (possible deadlock); "
                        f"SECUREFS_TEST_SEED={seed}"
                    )
            for idx, proc in enumerate(processes):
                self.assertEqual(
                    proc.exitcode,
                    0,
                    f"Worker {idx} exited with code {proc.exitcode}; "
                    f"SECUREFS_TEST_SEED={seed}",
                )
        finally:
            for proc in processes:
                if proc.is_alive():
                    proc.terminate()
                    proc.join(timeout=5)
                if proc.is_alive():
                    proc.kill()
                    proc.join(timeout=5)

    def test_same_directory_parallel_ops(self):
        seed, worker_count = self._get_seed_and_workers()
        for fmt in (RepoFormat.FULL, RepoFormat.LITE):
            with self.subTest(fmt=fmt):
                with make_temp_dir(prefix=f"sfs_dirconc_{fmt.name}_") as tmp_root:
                    data_dir = get_data_dir(fmt, tmp_root)
                    mount_point = get_mount_point(tmp_root)
                    securefs_create(data_dir=data_dir, fmt=fmt, password="abc")
                    use_long = fmt == RepoFormat.LITE and not is_freebsd()

                    with mounted_repo(data_dir, mount_point, password="abc"):
                        shared_dir = os.path.join(mount_point, "shared")
                        os.mkdir(shared_dir)
                        barrier = multiprocessing.Barrier(worker_count)
                        processes = [
                            multiprocessing.Process(
                                target=_parallel_dir_ops_worker,
                                args=(shared_dir, barrier, seed, idx, use_long, 50),
                            )
                            for idx in range(worker_count)
                        ]
                        self._run_workers(processes, seed)

                    with mounted_repo(data_dir, mount_point, password="abc"):
                        _verify_tree_readable(self, mount_point)

    def test_bidirectional_cross_directory_concurrent_replace(self):
        seed, worker_count = self._get_seed_and_workers()
        # Ensure even number of workers (4 or 6) for balanced bidirectional pressure.
        if worker_count % 2 != 0:
            worker_count -= 1
        for fmt in (RepoFormat.FULL, RepoFormat.LITE):
            with self.subTest(fmt=fmt):
                with make_temp_dir(prefix=f"sfs_bidir_{fmt.name}_") as tmp_root:
                    data_dir = get_data_dir(fmt, tmp_root)
                    mount_point = get_mount_point(tmp_root)
                    securefs_create(data_dir=data_dir, fmt=fmt, password="abc")
                    use_long = fmt == RepoFormat.LITE and not is_freebsd()

                    with mounted_repo(data_dir, mount_point, password="abc"):
                        dir_a = os.path.join(mount_point, "dir_a")
                        dir_b = os.path.join(mount_point, "dir_b")
                        os.mkdir(dir_a)
                        os.mkdir(dir_b)

                        seed_names: List[str] = [f"x_{i:02d}.bin" for i in range(10)]
                        if use_long:
                            seed_names.extend(
                                f"xl_{i:02d}_" + ("m" * 132) for i in range(6)
                            )
                        for idx, name in enumerate(seed_names):
                            target_dir = dir_a if (idx % 2 == 0) else dir_b
                            with open(os.path.join(target_dir, name), "wb") as f:
                                f.write(f"init-{idx}".encode())

                        barrier = multiprocessing.Barrier(worker_count)
                        processes = [
                            multiprocessing.Process(
                                target=_bidirectional_rename_worker,
                                args=(dir_a, dir_b, barrier, seed, idx, use_long, 25),
                            )
                            for idx in range(worker_count)
                        ]
                        self._run_workers(processes, seed)

                    with mounted_repo(data_dir, mount_point, password="abc"):
                        _verify_tree_readable(self, mount_point)


class _CTimespec(ctypes.Structure):
    _fields_ = [("tv_sec", ctypes.c_long), ("tv_nsec", ctypes.c_long)]


def _load_libc() -> ctypes.CDLL:
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        if hasattr(libc, "utimensat"):
            return libc
    except OSError:
        pass
    libc_name = ctypes.util.find_library("c")
    if not libc_name:
        raise RuntimeError("Unable to locate libc for utimensat")
    return ctypes.CDLL(libc_name, use_errno=True)


def _get_utimensat_constants() -> Tuple[int, int, int]:
    """Returns (AT_FDCWD, UTIME_NOW, UTIME_OMIT) for the current Unix platform."""
    if sys.platform == "darwin":
        return (-2, -1, -2)
    if is_freebsd():
        return (-100, -1, -2)
    # Linux (glibc & musl)
    return (-100, (1 << 30) - 1, (1 << 30) - 2)


def _utimensat_raw(
    path: str, atime: Tuple[int, int], mtime: Tuple[int, int]
) -> None:
    at_fdcwd, _, _ = _get_utimensat_constants()
    libc = _load_libc()
    utimensat_fn = libc.utimensat
    utimensat_fn.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.POINTER(_CTimespec),
        ctypes.c_int,
    ]
    utimensat_fn.restype = ctypes.c_int
    times = (_CTimespec * 2)(
        _CTimespec(atime[0], atime[1]),
        _CTimespec(mtime[0], mtime[1]),
    )
    ctypes.set_errno(0)
    rc = utimensat_fn(at_fdcwd, os.fsencode(path), times, 0)
    if rc != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err), path)


@unittest.skipUnless(
    sys.platform != "win32"
    and get_libfuse_version() is not None
    and get_libfuse_version() >= 300,
    "FUSE 3 single-timestamp UTIME_OMIT / UTIME_NOW test",
)
class Fuse3UtimensTestCase(unittest.TestCase):
    def _exercise_utimens(
        self,
        data_dir: str,
        mount_point: str,
        trace_log: str,
        config_filename: Optional[str] = None,
    ) -> None:
        _, utime_now, utime_omit = _get_utimensat_constants()
        secret_marker = b"UTIME_SECRET_PAYLOAD_DO_NOT_LEAK"

        with mounted_repo(
            data_dir,
            mount_point,
            password="abc",
            config_filename=config_filename,
            extra_args=[
                "--attr-timeout",
                "0",
                "--trace",
                "--log",
                trace_log,
            ],
        ):
            target = os.path.join(mount_point, "ts_target.bin")
            with open(target, "wb") as f:
                f.write(secret_marker)

            # Seed distinct initial atime and mtime.
            os.utime(target, (1700000100, 1700000200))
            st0 = os.lstat(target)
            self.assertEqual(int(st0.st_atime), 1700000100)
            self.assertEqual(int(st0.st_mtime), 1700000200)

            # Omit atime, update mtime only.
            _utimensat_raw(target, (0, utime_omit), (1700000500, 0))
            st1 = os.lstat(target)
            self.assertEqual(int(st1.st_atime), 1700000100)
            self.assertEqual(int(st1.st_mtime), 1700000500)

            # Update atime only, omit mtime.
            _utimensat_raw(target, (1700000600, 0), (0, utime_omit))
            st2 = os.lstat(target)
            self.assertEqual(int(st2.st_atime), 1700000600)
            self.assertEqual(int(st2.st_mtime), 1700000500)

            # Set atime to UTIME_NOW, omit mtime.
            before_now = int(time.time()) - 2
            _utimensat_raw(target, (0, utime_now), (0, utime_omit))
            after_now = int(time.time()) + 2
            st3 = os.lstat(target)
            self.assertGreaterEqual(int(st3.st_atime), before_now)
            self.assertLessEqual(int(st3.st_atime), after_now)
            self.assertEqual(int(st3.st_mtime), 1700000500)

        with open(trace_log, "r", encoding="utf-8", errors="replace") as f:
            log_text = f.read()
        self.assertIn("UTIME_OMIT", log_text)
        self.assertIn("UTIME_NOW", log_text)
        self.assertNotIn(secret_marker.decode("ascii"), log_text)

    def test_single_timestamp_utime_omit_and_now_with_trace(self):
        for fmt in (RepoFormat.FULL, RepoFormat.LITE):
            with self.subTest(fmt=fmt.name):
                with make_temp_dir(
                    prefix=f"sfs_fuse3_utimens_{fmt.name}_"
                ) as tmp_root:
                    data_dir = get_data_dir(fmt, tmp_root)
                    mount_point = get_mount_point(tmp_root)
                    trace_log = os.path.join(tmp_root, "utimens_trace.log")
                    securefs_create(data_dir=data_dir, fmt=fmt, password="abc")
                    self._exercise_utimens(data_dir, mount_point, trace_log)

        # Also exercise Full format version 3 (store_time=true) so FileBase::utimens()'s
        # internal UTIME_OMIT / UTIME_NOW handling is covered over a real FUSE 3 mount.
        with self.subTest(fmt="FULL_STORE_TIME_V3"):
            with make_temp_dir(prefix="sfs_fuse3_utimens_V3_") as tmp_root:
                data_dir = os.path.join(tmp_root, "3")
                shutil.copytree(
                    os.path.join(REFERENCE_SOURCE_DIR, "3"),
                    data_dir,
                )
                config_filename = os.path.join(
                    data_dir, ".securefs.argon2id.PASSWORD.json"
                )
                mount_point = get_mount_point(tmp_root)
                trace_log = os.path.join(tmp_root, "utimens_trace.log")
                self._exercise_utimens(
                    data_dir,
                    mount_point,
                    trace_log,
                    config_filename=config_filename,
                )


@unittest.skipUnless(
    sys.platform != "win32"
    and get_libfuse_version() is not None
    and get_libfuse_version() >= 300,
    "FUSE 3 nullpath_ok open-unlinked FD test",
)
class Fuse3NullpathOpenUnlinkedTestCase(unittest.TestCase):
    def test_open_unlinked_fd_nullpath_and_trace(self):
        for fmt in (RepoFormat.FULL, RepoFormat.LITE):
            with self.subTest(fmt=fmt.name):
                with make_temp_dir(
                    prefix=f"sfs_fuse3_nullpath_{fmt.name}_"
                ) as tmp_root:
                    data_dir = get_data_dir(fmt, tmp_root)
                    mount_point = get_mount_point(tmp_root)
                    trace_log = os.path.join(tmp_root, "nullpath_trace.log")
                    securefs_create(data_dir=data_dir, fmt=fmt, password="abc")

                    with mounted_repo(
                        data_dir,
                        mount_point,
                        password="abc",
                        extra_args=[
                            "--attr-timeout",
                            "0",
                            "--trace",
                            "--log",
                            trace_log,
                        ],
                    ):
                        sub = os.path.join(mount_point, "sub")
                        os.mkdir(sub)
                        victim = os.path.join(sub, "victim.bin")
                        fd = os.open(
                            victim, os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o644
                        )
                        try:
                            os.write(fd, b"0123456789ABCDEF")
                            os.unlink(victim)
                            self.assertEqual(os.listdir(sub), [])
                            with self.assertRaises(FileNotFoundError):
                                os.lstat(victim)

                            # Under libfuse3 nullpath_ok=1, read/write/ftruncate/fsync on an
                            # open-unlinked file pass path=nullptr + info->fh directly.
                            self.assertEqual(
                                os.pread(fd, 16, 0), b"0123456789ABCDEF"
                            )
                            os.pwrite(fd, b"XYZ", 0)
                            os.ftruncate(fd, 10)
                            self.assertEqual(
                                os.pread(fd, 16, 0), b"XYZ3456789"
                            )
                            os.ftruncate(fd, 14)
                            self.assertEqual(
                                os.pread(fd, 16, 0), b"XYZ3456789\x00\x00\x00\x00"
                            )
                            os.fsync(fd)

                            # Linux FUSE does not attach FUSE_GETATTR_FH / FATTR_FH to
                            # fstat/fchmod/fchown/futimens (only ftruncate sets ATTR_FILE), so
                            # libfuse3 returns ESTALE before calling into securefs once the inode
                            # is unlinked under hard_remove=1. Kernels that do attach FH succeed
                            # through our FD-based handlers; neither may ever fail with EINVAL.
                            try:
                                st0 = os.fstat(fd)
                                self.assertEqual(st0.st_size, 14)
                                os.fchmod(fd, 0o600)
                                self.assertEqual(
                                    stat.S_IMODE(os.fstat(fd).st_mode), 0o600
                                )
                                os.fchown(fd, -1, -1)
                                os.fchown(fd, os.getuid(), os.getgid())
                                os.utime(fd, (1700000300, 1700000400))
                                st1 = os.fstat(fd)
                                self.assertEqual(int(st1.st_atime), 1700000300)
                                self.assertEqual(int(st1.st_mtime), 1700000400)
                            except OSError as exc:
                                # libfuse3 >= 3.12 returns ESTALE when getattr arrives without
                                # FUSE_GETATTR_FH for an open-unlinked inode under hard_remove=1;
                                # older libfuse3 (e.g. 3.10.5 on Ubuntu 22.04) returns ENOENT.
                                # Neither may ever fail with EINVAL.
                                self.assertIn(exc.errno, (errno.ESTALE, errno.ENOENT))

                            # Parent dir can be removed while unlinked child FD is still open.
                            os.rmdir(sub)
                        finally:
                            os.close(fd)

                    with open(
                        trace_log, "r", encoding="utf-8", errors="replace"
                    ) as f:
                        log_text = f.read()
                    # Verify libfuse3 genuinely dispatched nullpath_ok FD calls (path=(nil) + fh).
                    for op in ("truncate", "getattr", "read", "write", "fsync"):
                        pattern = (
                            rf"\[{op}:\d+\]\s+Function starts with arguments "
                            r"\(path=\(nil\), .*info=\{fh=0x"
                        )
                        self.assertRegex(
                            log_text,
                            pattern,
                            f"Expected nullpath_ok {op} call with path=(nil) and info.fh",
                        )


def _get_rename_flag_constants() -> Optional[Tuple[int, int, int]]:
    """Returns (noreplace_flag, exchange_flag, unsupported_flag) on Linux/macOS, else None."""
    if sys.platform.startswith("linux"):
        return (1, 2, 4)  # RENAME_NOREPLACE, RENAME_EXCHANGE, RENAME_WHITEOUT
    if sys.platform == "darwin":
        return (4, 2, 1)  # RENAME_EXCL, RENAME_SWAP, RENAME_SECLUDE
    return None


def _rename_with_flags(src: str, dst: str, flags: int) -> None:
    libc = _load_libc()
    src_b = os.fsencode(src)
    dst_b = os.fsencode(dst)
    ctypes.set_errno(0)
    if sys.platform == "darwin":
        fn = libc.renameatx_np
        fn.argtypes = [
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_uint,
        ]
        fn.restype = ctypes.c_int
        rc = fn(-2, src_b, -2, dst_b, flags)
    elif sys.platform.startswith("linux"):
        if hasattr(libc, "renameat2"):
            fn = libc.renameat2
            fn.argtypes = [
                ctypes.c_int,
                ctypes.c_char_p,
                ctypes.c_int,
                ctypes.c_char_p,
                ctypes.c_uint,
            ]
            fn.restype = ctypes.c_int
            rc = fn(-100, src_b, -100, dst_b, flags)
        else:
            arch = platform.machine().lower()
            sysno_map = {
                "x86_64": 316,
                "amd64": 316,
                "aarch64": 276,
                "arm64": 276,
            }
            if arch not in sysno_map:
                raise unittest.SkipTest(
                    f"Unsupported Linux architecture for SYS_renameat2: {arch}"
                )
            syscall_fn = libc.syscall
            syscall_fn.argtypes = [
                ctypes.c_long,
                ctypes.c_int,
                ctypes.c_char_p,
                ctypes.c_int,
                ctypes.c_char_p,
                ctypes.c_uint,
            ]
            syscall_fn.restype = ctypes.c_long
            rc = syscall_fn(sysno_map[arch], -100, src_b, -100, dst_b, flags)
    else:
        raise unittest.SkipTest(f"rename with flags unsupported on {sys.platform}")

    if rc != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err), src, None, dst)


@unittest.skipUnless(
    sys.platform != "win32"
    and get_libfuse_version() is not None
    and get_libfuse_version() >= 300,
    "FUSE 3 rename flags and fsyncdir integration tests",
)
class Fuse3RenameFlagsAndFsyncdirTestCase(unittest.TestCase):
    def _assert_rename_errno(
        self, src: str, dst: str, flags: int, expected: Tuple[int, ...]
    ) -> None:
        with self.assertRaises(OSError) as cm:
            _rename_with_flags(src, dst, flags)
        self.assertIn(
            cm.exception.errno,
            expected,
            f"Unexpected errno {cm.exception.errno} for rename({src}, {dst}, {flags})",
        )

    def test_rename_flags_full_and_lite(self):
        flag_consts = _get_rename_flag_constants()
        if flag_consts is None:
            self.skipTest("Platform lacks atomic rename flags")
        noreplace, exchange, unsupported = flag_consts

        configs = [
            ("FULL_SENSITIVE", RepoFormat.FULL, Sensitivity.SENSITIVE, False),
            ("FULL_INSENSITIVE", RepoFormat.FULL, Sensitivity.INSENSITIVE, False),
            ("LITE_LONG", RepoFormat.LITE, Sensitivity.SENSITIVE, True),
        ]

        for label, fmt, case_sens, test_long_names in configs:
            with self.subTest(config=label):
                with make_temp_dir(prefix=f"sfs_fuse3_ren_{label}_") as tmp_root:
                    data_dir = get_data_dir(fmt, tmp_root)
                    mount_point = get_mount_point(tmp_root)
                    securefs_create(
                        data_dir=data_dir,
                        fmt=fmt,
                        password="abc",
                        case=case_sens,
                    )

                    long_a = "a" * 140 + ".txt"
                    long_b = "b" * 140 + ".txt"
                    long_c = "c" * 140 + ".txt"
                    long_missing = "z" * 140 + ".txt"

                    with mounted_repo(data_dir, mount_point, password="abc"):
                        src = os.path.join(mount_point, "src.txt")
                        dst = os.path.join(mount_point, "dst.txt")
                        moved = os.path.join(mount_point, "moved.txt")
                        missing = os.path.join(mount_point, "no_such.txt")

                        with open(src, "wb") as f:
                            f.write(b"alpha")
                        with open(dst, "wb") as f:
                            f.write(b"beta")

                        # RENAME_NOREPLACE / RENAME_EXCL: existing -> EEXIST, same-path -> EEXIST (Linux) or no-op (macOS), missing -> ENOENT, absent -> ok
                        self._assert_rename_errno(src, dst, noreplace, (errno.EEXIST,))
                        if sys.platform == "darwin":
                            _rename_with_flags(src, src, noreplace)
                        else:
                            self._assert_rename_errno(src, src, noreplace, (errno.EEXIST,))
                        self._assert_rename_errno(
                            missing, moved, noreplace, (errno.ENOENT,)
                        )
                        _rename_with_flags(src, moved, noreplace)
                        self.assertFalse(os.path.exists(src))
                        with open(moved, "rb") as f:
                            self.assertEqual(f.read(), b"alpha")

                        # RENAME_EXCHANGE: file <-> file
                        _rename_with_flags(moved, dst, exchange)
                        with open(moved, "rb") as f:
                            self.assertEqual(f.read(), b"beta")
                        with open(dst, "rb") as f:
                            self.assertEqual(f.read(), b"alpha")

                        # RENAME_EXCHANGE: file <-> dir, dir <-> dir, cross-dir
                        d1 = os.path.join(mount_point, "d1")
                        d2 = os.path.join(mount_point, "d2")
                        d2_sub = os.path.join(d2, "sub")
                        os.mkdir(d1)
                        os.mkdir(d2)
                        os.mkdir(d2_sub)
                        with open(os.path.join(d1, "in_d1.txt"), "wb") as f:
                            f.write(b"d1_data")
                        with open(os.path.join(d2_sub, "in_sub.txt"), "wb") as f:
                            f.write(b"sub_data")

                        _rename_with_flags(moved, d1, exchange)
                        self.assertTrue(os.path.isdir(moved))
                        self.assertTrue(os.path.isfile(d1))
                        with open(os.path.join(moved, "in_d1.txt"), "rb") as f:
                            self.assertEqual(f.read(), b"d1_data")
                        with open(d1, "rb") as f:
                            self.assertEqual(f.read(), b"beta")

                        _rename_with_flags(moved, d2_sub, exchange)
                        with open(os.path.join(moved, "in_sub.txt"), "rb") as f:
                            self.assertEqual(f.read(), b"sub_data")
                        with open(os.path.join(d2_sub, "in_d1.txt"), "rb") as f:
                            self.assertEqual(f.read(), b"d1_data")

                        # Missing target -> ENOENT; dir <-> descendant -> EINVAL
                        self._assert_rename_errno(
                            dst, missing, exchange, (errno.ENOENT,)
                        )
                        self._assert_rename_errno(
                            d2, d2_sub, exchange, (errno.EINVAL,)
                        )
                        self._assert_rename_errno(
                            d2_sub, d2, exchange, (errno.EINVAL,)
                        )

                        # Conflicting & declined flags
                        self._assert_rename_errno(
                            dst, d1, noreplace | exchange, (errno.EINVAL,)
                        )
                        unsupported_errnos = (
                            (errno.EINVAL,)
                            if (sys.platform == "darwin" or os.geteuid() == 0)
                            else (errno.EINVAL, errno.EPERM)
                        )
                        self._assert_rename_errno(
                            dst,
                            os.path.join(mount_point, "wo_dst"),
                            unsupported,
                            unsupported_errnos,
                        )

                        # Full case-insensitive "Foo" -> "foo"
                        if case_sens == Sensitivity.INSENSITIVE:
                            foo_upper = os.path.join(mount_point, "Foo")
                            foo_lower = os.path.join(mount_point, "foo")
                            with open(foo_upper, "wb") as f:
                                f.write(b"case_payload")
                            self._assert_rename_errno(
                                foo_upper, foo_lower, noreplace, (errno.EEXIST,)
                            )
                            _rename_with_flags(foo_upper, foo_lower, exchange)
                            with open(foo_upper, "rb") as f:
                                self.assertEqual(f.read(), b"case_payload")

                        # Lite long names (~140 chars): rollback on EEXIST + short<->long & long<->long exchange
                        if test_long_names:
                            pa = os.path.join(mount_point, long_a)
                            pb = os.path.join(mount_point, long_b)
                            pc = os.path.join(mount_point, long_c)
                            pmiss = os.path.join(mount_point, long_missing)
                            with open(pa, "wb") as f:
                                f.write(b"long_a_data")
                            with open(pb, "wb") as f:
                                f.write(b"long_b_data")

                            self._assert_rename_errno(
                                pa, pb, noreplace, (errno.EEXIST,)
                            )
                            _rename_with_flags(pa, pc, noreplace)
                            self.assertFalse(os.path.exists(pa))

                            # short <-> long exchange
                            _rename_with_flags(dst, pb, exchange)
                            with open(dst, "rb") as f:
                                self.assertEqual(f.read(), b"long_b_data")
                            with open(pb, "rb") as f:
                                self.assertEqual(f.read(), b"alpha")

                            # long <-> long exchange
                            _rename_with_flags(pb, pc, exchange)
                            with open(pb, "rb") as f:
                                self.assertEqual(f.read(), b"long_a_data")
                            with open(pc, "rb") as f:
                                self.assertEqual(f.read(), b"alpha")

                            # missing long-name target -> ENOENT without creating stale DB rows
                            self._assert_rename_errno(
                                dst, pmiss, exchange, (errno.ENOENT,)
                            )

                    # Cold remount: verify persisted state (and Lite .long_names.db integrity)
                    with mounted_repo(data_dir, mount_point, password="abc"):
                        if test_long_names:
                            names = set(os.listdir(mount_point))
                            self.assertIn(long_b, names)
                            self.assertIn(long_c, names)
                            self.assertNotIn(long_a, names)
                            self.assertNotIn(long_missing, names)
                            with open(os.path.join(mount_point, long_b), "rb") as f:
                                self.assertEqual(f.read(), b"long_a_data")
                            with open(os.path.join(mount_point, long_c), "rb") as f:
                                self.assertEqual(f.read(), b"alpha")
                        else:
                            with open(os.path.join(mount_point, "dst.txt"), "rb") as f:
                                self.assertEqual(f.read(), b"alpha")

    def test_fsyncdir_with_trace(self):
        for fmt in (RepoFormat.FULL, RepoFormat.LITE):
            with self.subTest(fmt=fmt.name):
                with make_temp_dir(prefix=f"sfs_fuse3_fsyncdir_{fmt.name}_") as tmp_root:
                    data_dir = get_data_dir(fmt, tmp_root)
                    mount_point = get_mount_point(tmp_root)
                    trace_log = os.path.join(tmp_root, "fsyncdir_trace.log")
                    securefs_create(data_dir=data_dir, fmt=fmt, password="abc")

                    with mounted_repo(
                        data_dir,
                        mount_point,
                        password="abc",
                        extra_args=["--trace", "--log", trace_log],
                    ):
                        sub = os.path.join(mount_point, "sync_sub")
                        os.mkdir(sub)
                        with open(os.path.join(sub, "f.txt"), "wb") as f:
                            f.write(b"durable")
                        for dpath in (mount_point, sub):
                            dfd = os.open(dpath, os.O_RDONLY | os.O_DIRECTORY)
                            try:
                                os.fsync(dfd)
                            finally:
                                os.close(dfd)

                    with open(trace_log, "r", encoding="utf-8", errors="replace") as f:
                        log_text = f.read()
                    self.assertRegex(
                        log_text,
                        r"\[fsyncdir:\d+\]\s+Function ends with arguments .* and return code 0",
                    )


if __name__ == "__main__":
    logging.getLogger().setLevel(logging.INFO)
    unittest.main()
