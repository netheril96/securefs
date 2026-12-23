#!/usr/bin/python3
# coding: utf-8
import atexit
import ctypes
import faulthandler
import json
import logging
import os
import inspect
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import traceback
import unittest
import uuid
from typing import Any, List, Optional, Sequence, Protocol, Set, Type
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


def is_mount_then_statvfs(mount_point: str) -> bool:
    try:
        ismounted: bool = ismount(mount_point)
        if not ismounted:
            return False
        # This forces initialization of FUSE
        statvfs(mount_point)
        return True
    except EnvironmentError:
        traceback.print_exc()
        return False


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
) -> Waitable:
    env = os.environ.copy()
    pid_file: Optional[str] = None
    command = [
        SECUREFS_BINARY,
        "mount",
        data_dir,
        mount_point,
        "--normalization",
        "none",
    ]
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


if __name__ == "__main__":
    logging.getLogger().setLevel(logging.INFO)
    unittest.main()
