"""The external tools zkit runs, fetched on request into a repository's build/ folder (never committed).

`zkit build --download` (and `zkit configure --download`) fetches each tool a target needs that is found nowhere
else. Every target: objdiff-cli (the report). GameCube: wibo (runs the Windows CodeWarrior compilers on Linux and
macOS), GNU binutils for powerpc-eabi (disassembly), m2c (the seed to match from) and decomp-permuter
(register-allocation near-misses). Switch: LLVM's llvm-objdump and llvm-cxxfilt (disassembly and demangling), and
the matching clang when the project pins its archive (`build.compiler_download`: the exact toolchain a game was
built with is the project's evidence, so zkit never picks one). A tool set in the project file, or already on PATH,
is used as it is and never fetched.

Every download is pinned: a release asset is refused unless its SHA-256 is the one recorded here (the digest GitHub
publishes for the asset) or in the project file, and a source checkout is refused unless git resolves it to the
pinned commit. `build/tools/versions.json` records what was fetched, so a newer zkit that pins a newer version
fetches it again. Each archive fetched is also kept in zkit's cache folder by its SHA-256 (`download_cache`), so a
fresh checkout or an emptied build/ folder (every CI run) unpacks it again without fetching it; the copy is checked
against its SHA-256 on every use, like a download.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

TOOLS_DIR = "build/tools"
BINUTILS_DIR = "build/binutils"
LLVM_DIR = "build/llvm"
VERSIONS = f"{TOOLS_DIR}/versions.json"
CACHE_DAYS = 90  # a cached archive that no fetch has used for this long is removed


@dataclass(frozen=True)
class Tool:
    """One pinned tool. kind 'file' (a single executable), 'archive' (a zip or tarball unpacked into `folder`,
    only the `members` it lists when it lists some) or 'git' (a source checkout at `version`, a commit). `assets`
    maps a host (`host()`) to (asset name, SHA-256)."""
    name: str
    kind: str
    version: str
    source: str  # release download base (file, zip) or git repository URL
    assets: dict[str, tuple[str, str]] = field(default_factory=dict)
    marker: str = ""  # git, archive: the file a usable copy has
    folder: str = ""  # archive: where it is unpacked
    members: tuple[str, ...] = ()  # archive: glob patterns of the files to keep (top folder stripped)

    def destination(self, root: Path) -> Path:
        if self.kind == "archive":
            return root / self.folder
        suffix = ".exe" if self.kind == "file" and os.name == "nt" else ""
        return root / TOOLS_DIR / (self.name + suffix)


TOOLS: dict[str, Tool] = {tool.name: tool for tool in (
    Tool("wibo", "file", "1.2.0", "https://github.com/decompals/wibo/releases/download/1.2.0", {
        "linux-x86_64": ("wibo-x86_64", "13f86a2d618f0dbe67179d349625345eabf9b46450295cb4c904e49f6aff85af"),
        "linux-i686": ("wibo-i686", "2575d3b0a2f408b2c2b0850db56f1af5d005a138394a6774eba77b6708ecc304"),
        "macos-arm64": ("wibo-macos", "2b3000ef6a7a490c24ccd71967735ae0005e218922e51806cca1b8d77fd3cf7c"),
        "macos-x86_64": ("wibo-macos", "2b3000ef6a7a490c24ccd71967735ae0005e218922e51806cca1b8d77fd3cf7c")}),
    Tool("objdiff-cli", "file", "v3.8.2", "https://github.com/encounter/objdiff/releases/download/v3.8.2", {
        "linux-x86_64": ("objdiff-cli-linux-x86_64",
                         "e5445089a6f707e30cb5e02992451b604619cedfd2660ee2373a86bfefd9e718"),
        "linux-i686": ("objdiff-cli-linux-i686", "95430defe6e4a8b12553d823f88b34fa451e504cfb1a2f25d28ace0d464aeabc"),
        "linux-aarch64": ("objdiff-cli-linux-aarch64",
                          "087516e73e1b3223b39974f00bc2810fea5c3dc2c93a8e1f06442ec68acaacb4"),
        "macos-arm64": ("objdiff-cli-macos-arm64", "767c67e13b7b5e6ca545e7d2235e47c7bceac07d47a52776f74a52914cb4085a"),
        "macos-x86_64": ("objdiff-cli-macos-x86_64",
                         "2cfe0f46fc84cef7d96813f100a0f01fbf99ac7e423b7fda1d314aada4d5ff72"),
        "windows-x86_64": ("objdiff-cli-windows-x86_64.exe",
                           "36d229ac6ce74a26b47f42cf86ea8e808d8cd834a54aa62d7ed3f47b765d971b"),
        "windows-arm64": ("objdiff-cli-windows-arm64.exe",
                          "c4fed8851366859e69499bfd1fed7f026169602833d3032708329809f307f7d0")}),
    Tool("binutils", "archive", "2.42-2", "https://github.com/encounter/gc-wii-binutils/releases/download/2.42-2", {
        "linux-x86_64": ("linux-x86_64.zip", "64e4bf7aee5c06075d8fa818ebd2a0a3a72e0eeef3896bdec2f198b0e950fe63"),
        "linux-i686": ("linux-i686.zip", "4a7f728db87e71917326e6a416298a506b3360837b3fd6ed6223393bb2557207"),
        "linux-aarch64": ("linux-aarch64.zip", "41e70c39adf0dc588d5909691f9b9f1c0372002be485191eda581bf498866723"),
        "macos-arm64": ("macos-universal.zip", "c40bad23fd7d9eb22d4533875922fc19785ed067978b605804e345bc6e62449d"),
        "macos-x86_64": ("macos-universal.zip", "c40bad23fd7d9eb22d4533875922fc19785ed067978b605804e345bc6e62449d"),
        "windows-x86_64": ("windows-x86_64.zip",
                           "bd95bd57607efb45c437e97b77ec199073e242869027eb72196b0720611bb1c1")},
         folder=BINUTILS_DIR),
    # The full LLVM release (1.5-2 GB to download); only the tools zkit runs and the libraries they load are kept.
    Tool("llvm", "archive", "23.1.3", "https://github.com/llvm/llvm-project/releases/download/llvmorg-23.1.3", {
        "linux-x86_64": ("LLVM-23.1.3-Linux-X64.tar.xz",
                         "ca9fe385a5d9e2d88132dc0e23a00e9f87f38fa75f67207b5e457d208e71d013"),
        "linux-aarch64": ("LLVM-23.1.3-Linux-ARM64.tar.xz",
                          "56d005e339c979a696ed6c244e6472e16f3b1371e48987a07e6145bda7ee0d03"),
        "macos-arm64": ("LLVM-23.1.3-macOS-ARM64.tar.xz",
                        "3dcfd88aec10be204a24037bcb0dc0ad777882e9dbe8ac60e2639060d8a794b1"),
        "windows-x86_64": ("clang+llvm-23.1.3-x86_64-pc-windows-msvc.tar.xz",
                           "9ee6a2192fbb30c776415af529927f76ca6b5d1d55699bb1315f9878e610b5b8"),
        "windows-arm64": ("clang+llvm-23.1.3-aarch64-pc-windows-msvc.tar.xz",
                          "4a42903db59f990a10c245eb32999f1e3247c37ba66de87f8f8dc2338ed9a79b")},
         folder=LLVM_DIR, marker="bin/llvm-objdump",
         members=("bin/llvm-objdump*", "bin/llvm-cxxfilt*", "lib/libLLVM*", "lib/*/libLLVM*", "bin/*.dll")),
    Tool("m2c", "git", "708d2d2cb2698f091a92492b328f73b24209f72d", "https://github.com/matt-kempster/m2c.git",
         marker="m2c.py"),
    Tool("decomp-permuter", "git", "8556c81d80d1c1af98a858c8f4dc951357f29139",
         "https://github.com/simonlindholm/decomp-permuter.git", marker="permuter.py"),
)}


def host() -> str:
    """This machine as the release assets name it: linux-x86_64, macos-arm64, windows-x86_64, ..."""
    system = {"linux": "linux", "darwin": "macos", "win32": "windows"}.get(sys.platform, sys.platform)
    machine = platform.machine().lower()
    machine = {"amd64": "x86_64", "x64": "x86_64", "i386": "i686", "i586": "i686", "x86": "i686",
               "arm64": "arm64" if system != "linux" else "aarch64", "aarch64": "aarch64" if system == "linux"
               else "arm64"}.get(machine, machine)
    return f"{system}-{machine}"


def managed(root: Path, name: str) -> Path | None:
    """The executable (file), folder (zip) or checkout (git) of a tool fetched into root, if it is there."""
    tool = TOOLS[name]
    path = tool.destination(root)
    if tool.kind == "file":
        return path if path.is_file() else None
    if tool.marker:
        marker = path / tool.marker
        return path if marker.is_file() or marker.with_suffix(".exe").is_file() else None
    return path if path.is_dir() and any(path.iterdir()) else None


def _versions(root: Path) -> dict[str, str]:
    try:
        return json.loads((root / VERSIONS).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def current(root: Path, name: str) -> bool:
    """The tool is fetched into root at the version this zkit pins."""
    return managed(root, name) is not None and _versions(root).get(name) == TOOLS[name].version


def download_cache() -> Path:
    """Where fetched archives are kept, each named by its SHA-256: the downloads folder of zkit's cache folder."""
    from .paths import cache_home
    return cache_home() / "downloads"


def download(url: str, sha256: str, directory: Path) -> Path:
    """Fetch url into a temporary file in directory; refuse it (and remove it) unless its SHA-256 is sha256. The
    download cache's copy is taken instead when it still has that SHA-256 (anything that can write the cache could
    have changed it), and a fresh download is kept there."""
    return download_verified(url, directory, sha256=sha256)


def download_verified(url: str, directory: Path, *, sha256: str = "", sha1: str = "") -> Path:
    """Fetch url into a temporary file in directory; verify its pinned SHA-256 (or SHA-1 fallback) and cache it."""
    algo, expected, cache_key = _hash_spec(sha256=sha256, sha1=sha1)
    directory.mkdir(parents=True, exist_ok=True)
    cached = _cached_algo(cache_key, algo, expected, directory)
    if cached is not None:
        return cached
    with tempfile.NamedTemporaryFile(dir=directory, suffix=".part", delete=False) as stream:
        temporary = Path(stream.name)
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "zkit"})
            with urllib.request.urlopen(request, timeout=300) as response:
                digest = _copy(response, stream, algo)
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise
    if digest != expected:
        temporary.unlink(missing_ok=True)
        raise ValueError(f"{url} has {algo.upper()} {digest}, not {expected}: refusing it")
    _keep(temporary, cache_key)
    return temporary


def _hash_spec(*, sha256: str = "", sha1: str = "") -> tuple[str, str, str]:
    clean256 = sha256.lower().removeprefix("sha256:").strip()
    if clean256:
        return "sha256", clean256, clean256
    clean1 = sha1.lower().removeprefix("sha1:").strip()
    if clean1:
        return "sha1", clean1, f"sha1-{clean1}"
    raise ValueError("Pinned download requires `sha256` (or `sha1`)")


def _copy(source, destination, algo: str = "sha256") -> str:
    """Copy one open file into another in blocks; the hex digest of what was copied."""
    digest = hashlib.new(algo)
    for block in iter(lambda: source.read(1 << 20), b""):
        digest.update(block)
        destination.write(block)
    return digest.hexdigest()


def _cache_entry(cache_key: str) -> Path | None:
    """The cache file for an archive with this pinned digest; None unless valid hex."""
    body = cache_key.removeprefix("sha1-")
    expected_len = 40 if cache_key.startswith("sha1-") else 64
    if len(body) != expected_len or any(c not in "0123456789abcdef" for c in body):
        return None
    return download_cache() / cache_key


def _cached(sha256: str, directory: Path) -> Path | None:
    return _cached_algo(sha256, "sha256", sha256, directory)


def _cached_algo(cache_key: str, algo: str, expected: str, directory: Path) -> Path | None:
    """The cached archive with this pinned digest, copied into a temporary file in directory; None when absent
    or corrupted."""
    entry = _cache_entry(cache_key)
    if entry is None or not entry.is_file():
        return None
    temporary = None
    try:
        with entry.open("rb") as source, \
                tempfile.NamedTemporaryFile(dir=directory, suffix=".part", delete=False) as stream:
            temporary = Path(stream.name)
            digest = _copy(source, stream, algo)
    except BaseException as error:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
        if isinstance(error, OSError):
            return None
        raise
    if digest != expected:
        for path in (temporary, entry):
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass
        return None
    try:
        os.utime(entry)  # used now: kept another CACHE_DAYS
    except OSError:
        pass
    return temporary


def _keep(path: Path, sha256: str) -> None:
    """Copy a checked download into the cache, then remove the archives no fetch has used for CACHE_DAYS. Never an
    error: a cache that cannot be written only means fetching again next time."""
    entry = _cache_entry(sha256)
    if entry is None:
        return
    part = None
    try:
        entry.parent.mkdir(parents=True, exist_ok=True)
        with path.open("rb") as source, tempfile.NamedTemporaryFile(dir=entry.parent, prefix=".", suffix=".part",
                                                                     delete=False) as stream:
            part = Path(stream.name)
            shutil.copyfileobj(source, stream, 1 << 20)
        os.replace(part, entry)  # whole or not at all, even with another fetch of it running
    except OSError:
        if part is not None:
            part.unlink(missing_ok=True)
        return
    _prune(entry.parent)


def _prune(folder: Path) -> None:
    """Remove the cached archives unused for CACHE_DAYS, and copies a stopped fetch left half written."""
    import time
    now = time.time()
    for path in folder.iterdir():
        try:
            age = now - path.stat().st_mtime
            if (path.name.startswith(".") and path.name.endswith(".part") and age > 86400) or \
                    (_cache_entry(path.name) is not None and age > CACHE_DAYS * 86400):
                path.unlink()
        except OSError:
            continue


def unpack(archive_path: Path, folder: Path, source: str, members: tuple[str, ...] = (), strip: int = 0) -> int:
    """Unpack a zip, tarball, Debian package (its data) or NSIS installer (the files it installs, read without
    running it) into folder (never outside it), every file executable; the number of files. `strip` drops that many
    leading folders from each path (tar's --strip-components); with `members`, only the files matching those globs
    (after stripping) are kept. A tarball is read once, in order (an xz stream)."""
    from . import nsis
    folder.mkdir(parents=True, exist_ok=True)
    count = 0
    if zipfile.is_zipfile(archive_path):
        with zipfile.ZipFile(archive_path) as archive:
            for member in archive.infolist():
                destination = _destination(folder, member.filename, strip, members, source)
                if destination is None or member.is_dir():
                    continue
                with archive.open(member) as stream, destination.open("wb") as out:
                    shutil.copyfileobj(stream, out, 1 << 20)
                destination.chmod(0o755)
                count += 1
        return count
    if nsis.is_installer(archive_path):
        return nsis.Installer(archive_path).extract(lambda name: _destination(folder, name, strip, members, source))
    data = _deb_data(archive_path)
    try:
        return _untar(data or archive_path, folder, source, members, strip)
    finally:
        if data:
            data.unlink(missing_ok=True)


def _untar(archive_path: Path, folder: Path, source: str, members: tuple[str, ...], strip: int) -> int:
    count = 0
    with tarfile.open(archive_path, "r:*") as archive:
        for member in archive:
            destination = _destination(folder, member.name, strip, members, source)
            if destination is None or not (member.isfile() or member.issym()):
                continue
            if member.issym():
                if not (destination.parent / member.linkname).resolve().is_relative_to(folder.resolve()):
                    raise ValueError(f"{source}: {member.name} links outside {folder}")
                destination.unlink(missing_ok=True)
                destination.symlink_to(member.linkname)
            else:
                with archive.extractfile(member) as stream, destination.open("wb") as out:
                    shutil.copyfileobj(stream, out, 1 << 20)
                destination.chmod(0o755)
            count += 1
    return count


def _deb_data(path: Path) -> Path | None:
    """A Debian package's data.tar.* copied beside it (a temporary file), or None when path is no package (an ar
    archive: "!<arch>\\n", then members of a 60-byte header and their bytes, each padded to an even size)."""
    with path.open("rb") as file:
        if file.read(8) != b"!<arch>\n":
            return None
        while len(header := file.read(60)) == 60:
            name, size = header[:16].decode("ascii", "replace").strip().rstrip("/"), int(header[48:58])
            if not name.startswith("data.tar"):
                file.seek(size + size % 2, 1)
                continue
            with tempfile.NamedTemporaryFile(dir=path.parent, suffix=f".{name}", delete=False) as out:
                left = size
                while left and (block := file.read(min(left, 1 << 20))):
                    out.write(block)
                    left -= len(block)
            return Path(out.name)
    raise ValueError(f"{path}: a Debian package without data.tar")


def _destination(folder: Path, name: str, strip: int, members: tuple[str, ...], source: str) -> Path | None:
    """Where an archive member goes (its parent folder made), or None when it is stripped away or not kept."""
    parts = [part for part in name.replace("\\", "/").split("/") if part not in ("", ".")][strip:]
    if not parts or (members and not any(fnmatchcase("/".join(parts), pattern) for pattern in members)):
        return None
    destination = folder.joinpath(*parts)
    if not destination.resolve().is_relative_to(folder.resolve()):
        raise ValueError(f"{source}: {name} would land outside {folder}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    return destination


def unzip(archive_path: Path, folder: Path, source: str) -> int:
    """A zip unpacked as it is (the compiler bundle's layout)."""
    return unpack(archive_path, folder, source)


def _checkout(tool: Tool, destination: Path) -> int:
    """A shallow checkout of the pinned commit, refused unless git resolves it to that commit."""
    git = shutil.which("git")
    if git is None:
        raise ValueError(f"{tool.name}: git is not installed (https://git-scm.com)")
    destination.parent.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(dir=destination.parent, prefix=f".{tool.name}-"))
    try:
        for argv in (["init", "-q"], ["fetch", "-q", "--depth", "1", tool.source, tool.version],
                     ["-c", "advice.detachedHead=false", "checkout", "-q", "FETCH_HEAD"]):
            result = subprocess.run([git, "-C", str(work), *argv], capture_output=True, text=True, timeout=600)
            if result.returncode:
                raise ValueError(f"{tool.name}: git {' '.join(argv[:2])} failed: {result.stderr.strip()}")
        head = subprocess.run([git, "-C", str(work), "rev-parse", "HEAD"], capture_output=True, text=True,
                              check=True).stdout.strip()
        if head != tool.version or not (work / tool.marker).is_file():
            raise ValueError(f"{tool.source} gave {head}, not {tool.version}: refusing it")
        if destination.exists():
            shutil.rmtree(destination)
        work.rename(destination)
    finally:
        if work.exists():
            shutil.rmtree(work, ignore_errors=True)
    return sum(1 for path in destination.rglob("*") if path.is_file() and ".git" not in path.parts)


def _record(root: Path, name: str, version: str) -> None:
    versions = {**_versions(root), name: version}
    (root / VERSIONS).parent.mkdir(parents=True, exist_ok=True)
    (root / VERSIONS).write_text(json.dumps(versions, indent=1, sort_keys=True) + "\n", encoding="utf-8")


def fetch(root: Path, name: str, place: str | None = None) -> dict[str, Any]:
    """Fetch one pinned tool into root's build folder (replacing an older fetched version)."""
    tool = TOOLS[name]
    destination = tool.destination(root)
    if tool.kind == "git":
        files, url = _checkout(tool, destination), f"{tool.source}@{tool.version[:12]}"
    else:
        place = place or host()
        if place not in tool.assets:
            raise ValueError(f"{tool.name} {tool.version} has no build for {place}: install it yourself (on PATH, "
                             "or set it in the project file)")
        asset, sha256 = tool.assets[place]
        url = f"{tool.source}/{asset}"
        temporary = download(url, sha256, destination.parent)
        try:
            if tool.kind == "file":
                temporary.chmod(0o755)
                temporary.replace(destination)
                files = 1
            else:
                if destination.exists():
                    shutil.rmtree(destination)
                files = unpack(temporary, destination, url, tool.members, strip=1 if tool.members else 0)
        finally:
            temporary.unlink(missing_ok=True)
        if tool.marker and managed(root, name) is None:
            raise ValueError(f"{url} unpacked without {tool.marker}")
    _record(root, name, tool.version)
    if name == "llvm":
        saved_llvm_path().parent.mkdir(parents=True, exist_ok=True)
        saved_llvm_path().write_text(str(destination / "bin") + "\n", encoding="utf-8")
    return {"tool": name, "version": tool.version, "url": url, "folder": str(destination), "files": files}


def saved_llvm_path() -> Path:
    """Where the bin folder of the last LLVM fetched is recorded, for tools that run without a project."""
    from .paths import config_home
    return config_home() / "llvm"


def llvm_tool(name: str) -> str | None:
    """An LLVM tool (llvm-objdump, llvm-cxxfilt): on PATH, else in the LLVM `--download` fetched."""
    found = shutil.which(name)
    if found:
        return found
    try:
        folder = Path(saved_llvm_path().read_text(encoding="utf-8").strip())
    except OSError:
        return None
    for candidate in (folder / name, folder / f"{name}.exe"):
        if candidate.is_file():
            return str(candidate)
    return None


# A host with no archive of its own runs this one's (Rosetta 2 on an Arm Mac, x64 emulation on Arm Windows).
EMULATES = {"macos-arm64": "macos-x86_64", "windows-arm64": "windows-x86_64"}


def compiler_archives(spec: Any, place: str | None = None) -> tuple[str | None, list[dict[str, Any]]]:
    """(folder, the archives to fetch on this host) of `build.compiler_download`."""
    def checked(archive: Any) -> dict[str, Any]:
        if not isinstance(archive, dict) or not archive.get("url") or not (archive.get("sha256") or archive.get("sha1")):
            raise ValueError("build.compiler_download: each archive needs `url` and `sha256` (or `sha1`)")
        return archive
    if isinstance(spec, list):
        return None, [checked(archive) for archive in spec]
    if not isinstance(spec, dict):
        raise ValueError("build.compiler_download is {url, sha256, ...}, [{...}, ...], or {folder, \"<host>\": archive, ...}")
    if "url" in spec:
        return spec.get("folder"), [checked(spec)]
    if not spec.get("folder"):
        raise ValueError("build.compiler_download: archives per host need `folder` (one place for build.compiler "
                         "to name on every host)")
    place = place or host()
    hosts = sorted(key for key in spec if key != "folder")
    chosen = spec.get(place) or spec.get(EMULATES.get(place, ""))
    if not chosen:
        raise ValueError(f"build.compiler_download has no archive for {place} (it has: {', '.join(hosts)})")
    return spec["folder"], [checked(archive) for archive in (chosen if isinstance(chosen, list) else [chosen])]


def _archive_folder(root: Path, default: str | None, archive: dict[str, Any]) -> Path:
    stem = archive["url"].rstrip("/").rsplit("/", 1)[-1]
    for suffix in (".tar.xz", ".tar.gz", ".tar.bz2", ".tgz", ".zip", ".deb", ".exe", ".7z", ".iso"):
        stem = stem.removesuffix(suffix)
    folder = Path(archive.get("folder") or default or f"build/compilers/{stem}").expanduser()
    return folder if folder.is_absolute() else root / folder


def _has_marker(folder: Path, marker: str) -> bool:
    """True when `folder` contains `marker` (exact or case-insensitive path match)."""
    if not folder.is_dir():
        return False
    direct = folder / marker
    if direct.is_file():
        return True
    parts = [p for p in marker.replace("\\", "/").split("/") if p not in ("", ".")]
    cur = folder
    for part in parts:
        if not cur.is_dir():
            return False
        hit = None
        part_low = part.lower()
        for child in cur.iterdir():
            if child.name.lower() == part_low:
                hit = child
                break
        if hit is None:
            return False
        cur = hit
    return cur.is_file()


def pending_archives(root: Path, config: dict[str, Any], place: str | None = None) -> list[tuple[dict[str, Any], Path]]:
    """The `build.compiler_download` archives of this host still to unpack, with their folders: skip any archive
    whose compiler/marker is already present in `build/compilers/`."""
    spec = config.get("compiler_download")
    if not spec:
        return []
    default, archives = compiler_archives(spec, place)
    from .build import compiler
    have = compiler(root, config)[0] is not None
    pending: list[tuple[dict[str, Any], Path]] = []
    for archive in archives:
        folder = _archive_folder(root, default, archive)
        marker = archive.get("marker", "")
        non_empty = folder.is_dir() and any(folder.iterdir())
        if marker and _has_marker(folder, marker):
            continue
        if archive.get("sdk"):
            if non_empty and not marker:
                continue
            pending.append((archive, folder))
            continue
        if have and non_empty:
            continue
        pending.append((archive, folder))
    return pending


def _unpack_special(archive_path: Path, folder: Path, archive: dict[str, Any], source: str) -> int:
    """Unpack Windows compiler archives requiring 7z, ISO/MDF, or MSI extraction."""
    from . import iso, msi

    fmt = (archive.get("format") or "").lower()
    folder.mkdir(parents=True, exist_ok=True)

    if fmt == "7z":
        sevenz = msi.find_7z()
        members = tuple(archive.get("members", ()))
        strip = int(archive.get("strip", 0))
        with tempfile.TemporaryDirectory(prefix="zkit-7z-", dir=folder.parent) as tmp:
            tmp_path = Path(tmp)
            cmd = [sevenz, "x", "-y", f"-o{tmp_path}", str(archive_path)]
            res = subprocess.run(cmd, capture_output=True, text=True)
            if res.returncode != 0:
                raise ValueError(f"7z failed extracting {source}: {res.stderr.strip()}")
            count = 0
            for src in sorted(tmp_path.rglob("*")):
                if not src.is_file():
                    continue
                rel = src.relative_to(tmp_path).as_posix()
                dst = _destination(folder, rel, strip, members, source)
                if dst is None:
                    continue
                shutil.copy2(src, dst)
                dst.chmod(0o755)
                count += 1
            return count

    if fmt == "icl_msi":
        sevenz = msi.find_7z()
        sfx_member = archive["sfx_member"]
        msi_rel = archive["msi"]
        cab_rel = archive["cab"]
        prefix = archive["prefix"]
        lic_member = archive.get("license_member")
        with tempfile.TemporaryDirectory(prefix="zkit-icl-", dir=folder.parent) as tmp:
            tmp_path = Path(tmp)
            sfx_path = tmp_path / "installer.exe"
            lic_path = tmp_path / "intel.lic"
            with zipfile.ZipFile(archive_path) as zf:
                sfx_path.write_bytes(zf.read(sfx_member))
                if lic_member:
                    lic_path.write_bytes(zf.read(lic_member))
            sfx_dir = tmp_path / "sfx"
            sfx_dir.mkdir()
            res = subprocess.run([sevenz, "x", "-y", f"-o{sfx_dir}", str(sfx_path)],
                                 capture_output=True, text=True)
            if res.returncode != 0:
                raise ValueError(f"7z failed extracting SFX {sfx_member}: {res.stderr.strip()}")
            count = msi.extract_msi(sfx_dir / msi_rel, sfx_dir / cab_rel, prefix, folder)
            if lic_member and lic_path.is_file():
                dst_lic = folder / "BIN" / "intel.lic"
                dst_lic.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(lic_path, dst_lic)
                count += 1
            return count

    if fmt in ("iso", "iso_7z"):
        members = tuple(archive.get("members", ()))
        strip = int(archive.get("strip", 0))
        layout = archive.get("layout")
        msi_name = archive.get("msi")
        msi_prefixes = archive.get("msi_prefixes") or []
        with tempfile.TemporaryDirectory(prefix="zkit-iso-", dir=folder.parent) as tmp:
            tmp_path = Path(tmp)
            if fmt == "iso_7z":
                sevenz = msi.find_7z()
                pattern = archive.get("iso_member")
                cmd = [sevenz, "x", "-y", f"-o{tmp_path}", str(archive_path)]
                if pattern:
                    cmd.append(pattern)
                res = subprocess.run(cmd, capture_output=True, text=True)
                if res.returncode != 0:
                    raise ValueError(f"7z failed extracting ISO from {source}: {res.stderr.strip()}")
                candidates = sorted(
                    p for p in tmp_path.rglob("*")
                    if p.is_file() and p.suffix.lower() in (".mdf", ".iso", ".bin")
                )
                if not candidates:
                    raise ValueError(f"{source}: no .mdf/.iso image found inside 7z archive")
                iso_path = candidates[0]
            else:
                iso_path = archive_path
            count = iso.extract_iso(iso_path, folder, source=source, members=members, strip=strip, layout=layout)
            if msi_name and msi_prefixes:
                msi_low = msi_name.replace("\\", "/").strip("/").lower()
                msi_dst = tmp_path / "setup.msi"
                with iso.Iso(iso_path) as image:
                    found_msi = False
                    for rel, ext, sz in image.walk():
                        if rel.lower() == msi_low:
                            image.extract_file(ext, sz, msi_dst)
                            found_msi = True
                            break
                if not found_msi:
                    raise ValueError(f"{source}: MSI {msi_name!r} not found in ISO image")
                count += msi.extract_embedded_cabs(msi_dst, msi_prefixes, folder)
            return count

    raise ValueError(f"Unknown compiler_download format {fmt!r}")


def compiler_archive(root: Path, config: dict[str, Any], place: str | None = None) -> dict[str, Any] | None:
    """`build.compiler_download`: the project's own pinned compiler/SDK archives, fetched when missing.
    Accepts one archive dict, a list of archive dicts, or per-host archives. Supports zip, tarball, Debian package,
    NSIS installer, 7z SFX (`format: "7z"`), Intel C++ MSI zip (`format: "icl_msi"`), ISO / raw 2448-byte MDF ISO
    (`format: "iso"`), and `.7z`-wrapped ISO/MDF (`format: "iso_7z"`)."""
    pending = pending_archives(root, config, place)
    if not pending:
        return None
    from . import nsis
    from .build import compiler
    files, urls, top, checked_compiler = 0, [], None, False
    for archive, folder in pending:
        url = archive["url"]
        top = top or folder
        temporary = download_verified(
            url, folder.parent, sha256=archive.get("sha256", ""), sha1=archive.get("sha1", "")
        )
        try:
            if archive.get("format"):
                files += _unpack_special(temporary, folder, archive, url)
            else:
                strip = int(archive.get("strip", 0 if nsis.is_installer(temporary) else 1))
                files += unpack(temporary, folder, url, tuple(archive.get("members", ())), strip)
        finally:
            temporary.unlink(missing_ok=True)
        marker = archive.get("marker", "")
        if marker and not _has_marker(folder, marker):
            raise ValueError(f"{url} unpacked into {folder}, but expected marker {marker!r} is missing")
        if not archive.get("sdk"):
            checked_compiler = True
        urls.append(url)
    if checked_compiler and compiler(root, config)[0] is None:
        raise ValueError(f"{urls[0]} unpacked into {top}, but the configured compiler {config['compiler']} is still "
                         "not there: point build.compiler at it")
    return {"tool": "compiler", "url": " ".join(urls), "folder": str(top), "files": files}


def needed(project, name: str, analysis: bool = True) -> list[str]:
    """The tools a target needs that are found nowhere else (or were fetched at an older version); without
    `analysis`, only those building needs (objdiff-cli, wibo), not the disassemblers, m2c or the permuter."""
    from . import build
    from .platform import for_target
    target = project.target(name)
    config = build.settings(target)
    root = project.root(target["repository"])
    found: dict[str, Any] = {}
    if config is not None and not config.get("objdiff_cli"):
        found["objdiff-cli"] = build.objdiff_cli(root, config)
    plat = for_target(target).name
    if plat in ("gamecube", "win32") and config is not None and os.name != "nt" and config.get("wrapper") in (None, "wibo"):
        found["wibo"] = build.wrapper(root, config)[0]
    if analysis and plat == "switch":
        mine = managed(root, "llvm")
        for program in ("llvm-objdump", "llvm-cxxfilt"):
            path = shutil.which(program) or (str(mine / "bin" / program) if mine else None)
            found.setdefault("llvm", path if path and Path(path).exists() else None)
    elif analysis and plat == "gamecube":
        from .asmfile import find_m2c
        from .inspect_dol import _objdump
        from .permute import find_permuter
        found["binutils"] = _objdump(project)
        found["m2c"] = find_m2c(project)
        found["decomp-permuter"] = find_permuter(project)
    wanted = []
    for tool, path in found.items():
        mine = managed(root, tool)
        if path is None or (mine is not None and not current(root, tool) and _same(path, mine)):
            wanted.append(tool)
    return wanted


def _same(found: Any, mine: Path) -> bool:
    """The located tool is the fetched copy (m2c is located as an argv, binutils as the objdump inside)."""
    text = found[-1] if isinstance(found, list) else str(found)
    try:
        return Path(text).resolve().is_relative_to(mine.resolve())
    except OSError:
        return False


def ensure(project, names: list[str], analysis: bool = True) -> list[dict[str, Any]]:
    """--download: each target's own pinned compiler archive (and each `build.units` override's) when its compiler
    is missing, then every missing tool (only those building needs without `analysis`), once per repository."""
    from .build import settings
    fetched, done = [], set()
    for name in names:
        target = project.target(name)
        root = project.root(target["repository"])
        config = settings(target)
        if config is not None and config["platform"] in ("switch", "win32"):
            seen_compilers: set[tuple[str, str]] = set()
            for own in [config, *({**config, **o} for o in config.get("units", {}).values() if "compiler_download" in o)]:
                spec = own.get("compiler_download")
                key = (str(own.get("compiler") or ""), json.dumps(spec, sort_keys=True) if spec else "")
                if not spec or key in seen_compilers:
                    continue
                seen_compilers.add(key)
                result = compiler_archive(root, own)
                fetched += [result] if result else []
        for tool in needed(project, name, analysis):
            if (root, tool) in done:
                continue
            fetched.append(fetch(root, tool))
            done.add((root, tool))
    return fetched
