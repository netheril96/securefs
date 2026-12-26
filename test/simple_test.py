#!/usr/bin/python3
# coding: utf-8
import atexit
import contextlib
import ctypes
import errno
import faulthandler
import functools
import inspect
import json
import logging
import os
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
from typing import Any, Iterator, List, Optional, Protocol, Sequence, Set, Tuple, Type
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
            self.assertGreater(ver, 0)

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


if __name__ == "__main__":
    logging.getLogger().setLevel(logging.INFO)
    unittest.main()
