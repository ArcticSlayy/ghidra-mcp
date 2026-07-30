"""Helpers for resolving a usable WinDbg runtime for pybag."""

from __future__ import annotations

import os
import platform
import re
import shutil
from pathlib import Path
from typing import Iterable, MutableMapping, Optional

try:
    import winreg
except ImportError:  # pragma: no cover - non-Windows test environments
    winreg = None  # type: ignore[assignment]


_REQUIRED_DLLS = ("dbgeng.dll", "dbghelp.dll", "dbgmodel.dll")
_PACKAGE_REPOSITORY = (
    r"Local Settings\Software\Microsoft\Windows\CurrentVersion" r"\AppModel\PackageRepository\Packages"
)


def _sdk_arch_dir() -> str:
    return "x64" if platform.architecture()[0] == "64bit" else "x86"


def _store_arch_dir() -> str:
    return "amd64" if platform.architecture()[0] == "64bit" else "x86"


def has_required_dbgeng_dlls(path: Optional[Path | str]) -> bool:
    if not path:
        return False
    candidate = Path(path)
    return candidate.is_dir() and all((candidate / dll_name).is_file() for dll_name in _REQUIRED_DLLS)


def _iter_sdk_candidates() -> Iterable[Path]:
    seen: set[Path] = set()

    def add(candidate: Optional[Path]) -> Iterable[Path]:
        if candidate and candidate not in seen:
            seen.add(candidate)
            yield candidate

    if winreg is not None:
        try:
            roots_key = winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows Kits\Installed Roots",
            )
            try:
                kits_root = Path(winreg.QueryValueEx(roots_key, "KitsRoot10")[0])
            finally:
                winreg.CloseKey(roots_key)
            yield from add(kits_root / "Debuggers" / _sdk_arch_dir())
        except FileNotFoundError:
            pass

    for base in (
        Path(r"C:\Program Files\Windows Kits\10"),
        Path(r"C:\Program Files (x86)\Windows Kits\10"),
    ):
        yield from add(base / "Debuggers" / _sdk_arch_dir())


def _find_store_install() -> Optional[Path]:
    if winreg is None:
        return None

    packages_key = winreg.OpenKey(winreg.HKEY_CLASSES_ROOT, _PACKAGE_REPOSITORY)
    candidates: list[tuple[tuple[int, ...], Path]] = []
    try:
        index = 0
        while True:
            try:
                package_name = winreg.EnumKey(packages_key, index)
            except OSError:
                break
            index += 1
            if not package_name.lower().startswith("microsoft.windbg_") or "_neutral_" in package_name.lower():
                continue
            candidate = Path(r"C:\Program Files\WindowsApps") / package_name / _store_arch_dir()
            if has_required_dbgeng_dlls(candidate):
                version_match = re.search(
                    r"Microsoft\.WinDbg_([0-9.]+)_",
                    package_name,
                    re.IGNORECASE,
                )
                version = tuple(int(part) for part in version_match.group(1).split(".")) if version_match else ()
                candidates.append((version, candidate))
    finally:
        winreg.CloseKey(packages_key)
    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0], reverse=True)
    return candidates[0][1]


def _cache_store_install(store_dir: Path, localappdata: Optional[Path | str] = None) -> Path:
    if localappdata:
        local_root = Path(localappdata)
    else:
        configured_root = os.environ.get("LOCALAPPDATA", "").strip()
        local_root = Path(configured_root) if configured_root else Path.home() / "AppData" / "Local"

    package_key = re.sub(
        r"[^A-Za-z0-9._-]+",
        "_",
        store_dir.parent.name or "current",
    )
    cache_dir = local_root / "GhidraMCP" / "windbg" / package_key
    cache_dir.mkdir(parents=True, exist_ok=True)

    for dll_name in _REQUIRED_DLLS:
        source = store_dir / dll_name
        destination = cache_dir / dll_name
        source_stat = source.stat()
        needs_copy = (
            not destination.is_file()
            or destination.stat().st_size != source_stat.st_size
            or destination.stat().st_mtime_ns != source_stat.st_mtime_ns
        )
        if needs_copy:
            temporary = cache_dir / f".{dll_name}.{os.getpid()}.tmp"
            shutil.copy2(source, temporary)
            os.replace(temporary, destination)

    if not has_required_dbgeng_dlls(cache_dir):
        raise RuntimeError(f"Cached WinDbg runtime is incomplete: {cache_dir}")

    return cache_dir


def resolve_windbg_dir(
    env: Optional[MutableMapping[str, str]] = None,
    sdk_candidates: Optional[Iterable[Path]] = None,
    store_install: Optional[Path] = None,
    localappdata: Optional[Path | str] = None,
) -> Optional[Path]:
    runtime_env = env if env is not None else os.environ

    explicit = runtime_env.get("WINDBG_DIR")
    if has_required_dbgeng_dlls(explicit):
        return Path(explicit)

    candidates = list(sdk_candidates) if sdk_candidates is not None else list(_iter_sdk_candidates())
    for candidate in candidates:
        if has_required_dbgeng_dlls(candidate):
            return candidate

    discovered_store = store_install if store_install is not None else _find_store_install()
    if discovered_store and has_required_dbgeng_dlls(discovered_store):
        return _cache_store_install(discovered_store, localappdata=localappdata)

    return None


def ensure_windbg_dir(
    env: Optional[MutableMapping[str, str]] = None,
    sdk_candidates: Optional[Iterable[Path]] = None,
    store_install: Optional[Path] = None,
    localappdata: Optional[Path | str] = None,
) -> Optional[Path]:
    runtime_env = env if env is not None else os.environ
    resolved = resolve_windbg_dir(
        env=runtime_env,
        sdk_candidates=sdk_candidates,
        store_install=store_install,
        localappdata=localappdata,
    )
    if resolved is not None:
        runtime_env["WINDBG_DIR"] = str(resolved)
    return resolved
