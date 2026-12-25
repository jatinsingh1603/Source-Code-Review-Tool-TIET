"""Safe intake of untrusted project sources into a scan workspace.

Owning epic: E32.

Three routes bring code into ``<workspace>/src``: a copy of a local directory (or the bundled
sample), the extraction of an uploaded zip or tar archive, and a shallow ``git clone`` of an
allow-listed https URL. The archive route rejects, each with its own error code, an entry that
escapes the extraction root (``../`` or an absolute name), a symbolic or hard link, a device or
FIFO, too many entries, too many extracted bytes and a compression ratio that marks a
decompression bomb. The clone route refuses credentials in the URL, plain http, hosts outside the
allow-list and hosts that resolve to loopback, private, link-local or reserved addresses, and runs
git without submodules, hooks, symlinks or interactive prompts.
"""

import base64
import ipaddress
import os
import re
import shutil
import stat
import subprocess
import tarfile
import zipfile
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Final
from urllib.parse import urlsplit

from pydantic import SecretStr

from codekavach.config.paths import DEFAULT_STATE_DIR
from codekavach.ingest.gitmeta import GitMetadata, read_git_metadata

COPY_IGNORE: Final = (".git", ".codekavach", "node_modules", ".venv", "__pycache__", "ground-truth")
SAMPLE_IGNORE: Final = (*COPY_IGNORE, "cassettes")
GIT_TIMEOUT_SECONDS: Final = 300
RULE_FILES: Final = ("suppressions.yaml", "baseline.json")
MAX_RULE_BYTES: Final = 16 * 1024 * 1024
BASE_REF: Final = "refs/codekavach/base"
"""Where ``clone_git`` puts the commit a diff scan compares the clone with."""
FETCHED_REF: Final = "refs/codekavach/fetched"
ARCHIVE_SUFFIXES: Final = (".zip", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz")
MAX_COPY_BYTES: Final = 1024 * 1024 * 1024


class IntakeError(Exception):
    """The source was refused; ``code`` says why."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class ArchiveLimits:
    """Bounds of one archive extraction."""

    max_entries: int = 50_000
    max_bytes: int = 1024 * 1024 * 1024
    max_ratio: int = 200
    max_depth: int = 64


def _ignore(names: Iterable[str]) -> Callable[[str, list[str]], set[str]]:
    blocked = set(names)

    def ignore(_directory: str, entries: list[str]) -> set[str]:
        return {entry for entry in entries if entry in blocked}

    return ignore


def copy_tree(source: Path, destination: Path, *, ignore: Iterable[str] = COPY_IGNORE) -> Path:
    """Copy ``source`` into ``destination`` without VCS metadata, dependencies or symlinks."""
    if not source.is_dir():
        raise IntakeError("source_not_found", f"the source directory does not exist: {source}")
    shutil.copytree(source, destination, ignore=_ignore(ignore), symlinks=True)
    total = 0
    for path in destination.rglob("*"):
        if path.is_symlink():
            path.unlink()
        elif path.is_file():
            total += path.stat().st_size
            if total > MAX_COPY_BYTES:
                raise IntakeError("source_too_large", "the source is larger than 1 GiB")
    return destination


def keep_rule_files(root: Path, original: Path | None = None) -> None:
    """Leave only the suppressions and the baseline in ``root/.codekavach``.

    Those two belong to the client's code. Everything else there is the state of a scan: it is made
    by this one, and what a source brings along, such as a cache, must not take its place.
    ``original`` is where ``copy_tree`` read, which leaves the directory out.
    """
    state = root / DEFAULT_STATE_DIR
    found = (original or root) / DEFAULT_STATE_DIR
    kept: dict[str, bytes] = {}
    if found.is_dir() and not found.is_symlink():
        for name in RULE_FILES:
            path = found / name
            if path.is_file() and not path.is_symlink() and path.stat().st_size <= MAX_RULE_BYTES:
                kept[name] = path.read_bytes()
    if state.is_symlink() or state.is_file():
        state.unlink()
    shutil.rmtree(state, ignore_errors=True)
    for name, content in kept.items():
        state.mkdir(mode=0o700, exist_ok=True)
        (state / name).write_bytes(content)


def _safe_name(name: str, depth_limit: int) -> PurePosixPath:
    normalised = name.replace("\\", "/")
    path = PurePosixPath(normalised)
    if normalised.startswith("/") or path.is_absolute() or (path.parts and ":" in path.parts[0]):
        raise IntakeError("archive_absolute_path", f"archive entry has an absolute path: {name}")
    if any(part == ".." for part in path.parts):
        raise IntakeError("archive_path_traversal", f"archive entry escapes the root: {name}")
    if len(path.parts) > depth_limit:
        raise IntakeError("archive_too_deep", f"archive entry is nested too deeply: {name}")
    return path


def _inside(root: Path, relative: PurePosixPath) -> Path:
    target = (root / relative).resolve()
    if target != root and root not in target.parents:
        raise IntakeError("archive_path_traversal", f"archive entry escapes the root: {relative}")
    return target


def _write(handle: object, target: Path, budget: list[int], limits: ArchiveLimits) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    reader = handle
    with target.open("wb") as out:
        while True:
            chunk = reader.read(1024 * 1024)  # type: ignore[attr-defined]
            if not chunk:
                break
            budget[0] += len(chunk)
            if budget[0] > limits.max_bytes:
                raise IntakeError("archive_too_large", "the archive expands beyond the size limit")
            out.write(chunk)


def _check_ratio(compressed: int, expanded: int, limits: ArchiveLimits) -> None:
    if expanded > 1024 * 1024 and expanded > max(compressed, 1) * limits.max_ratio:
        raise IntakeError(
            "archive_compression_ratio",
            "the archive's compression ratio marks it as a decompression bomb",
        )


def _extract_zip(archive: Path, root: Path, limits: ArchiveLimits) -> None:
    with zipfile.ZipFile(archive) as bundle:
        members = bundle.infolist()
        if len(members) > limits.max_entries:
            raise IntakeError("archive_too_many_entries", "the archive has too many entries")
        declared = sum(member.file_size for member in members)
        if declared > limits.max_bytes:
            raise IntakeError("archive_too_large", "the archive expands beyond the size limit")
        _check_ratio(archive.stat().st_size, declared, limits)
        budget = [0]
        for member in members:
            relative = _safe_name(member.filename, limits.max_depth)
            mode = (member.external_attr >> 16) & 0xFFFF
            if stat.S_ISLNK(mode):
                raise IntakeError("archive_link", f"archive entry is a link: {member.filename}")
            if member.flag_bits & 0x1:
                raise IntakeError(
                    "archive_encrypted", "the archive has a password; pack it without one"
                )
            target = _inside(root, relative)
            if member.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            with bundle.open(member) as handle:
                _write(handle, target, budget, limits)


def _extract_tar(archive: Path, root: Path, limits: ArchiveLimits) -> None:
    with tarfile.open(archive) as bundle:
        budget = [0]
        count = 0
        for member in bundle:
            count += 1
            if count > limits.max_entries:
                raise IntakeError("archive_too_many_entries", "the archive has too many entries")
            relative = _safe_name(member.name, limits.max_depth)
            if member.issym() or member.islnk():
                raise IntakeError("archive_link", f"archive entry is a link: {member.name}")
            if not (member.isfile() or member.isdir()):
                raise IntakeError(
                    "archive_special_file", f"archive entry is special: {member.name}"
                )
            target = _inside(root, relative)
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            _check_ratio(archive.stat().st_size, budget[0] + member.size, limits)
            handle = bundle.extractfile(member)
            if handle is None:
                continue
            with handle:
                _write(handle, target, budget, limits)


def extract_archive(archive: Path, destination: Path, limits: ArchiveLimits | None = None) -> Path:
    """Extract ``archive`` (zip or tar, optionally compressed) into ``destination`` safely.

    A single top-level directory is unwrapped, so ``project.zip`` holding ``project/...`` scans
    as the project itself. On refusal the partial output is removed.

    Raises:
        IntakeError: with one of the ``archive_*`` codes.
    """
    limits = limits or ArchiveLimits()
    destination.mkdir(parents=True, exist_ok=True)
    root = destination.resolve()
    try:
        if zipfile.is_zipfile(archive):
            _extract_zip(archive, root, limits)
        elif tarfile.is_tarfile(archive):
            _extract_tar(archive, root, limits)
        else:
            raise IntakeError("archive_unsupported", "the upload is not a zip or tar archive")
    except IntakeError:
        shutil.rmtree(destination, ignore_errors=True)
        raise
    except Exception as error:  # noqa: BLE001 - each compression module has errors of its own
        shutil.rmtree(destination, ignore_errors=True)
        raise IntakeError(
            "archive_corrupt", f"the archive cannot be read: {type(error).__name__}"
        ) from None
    if not any(item.is_file() for item in destination.rglob("*")):
        shutil.rmtree(destination, ignore_errors=True)
        raise IntakeError("archive_empty", "the archive holds no files; there is nothing to scan")
    entries = [entry for entry in destination.iterdir() if entry.name != "__MACOSX"]
    if len(entries) == 1 and entries[0].is_dir():
        inner = entries[0]
        staging = destination.with_name(destination.name + ".unwrap")
        inner.rename(staging)
        shutil.rmtree(destination)
        staging.rename(destination)
    return destination


# NAT64 (RFC 6052): the last 32 bits are an IPv4 address that the network connects to.
_NAT64: Final = ipaddress.ip_network("64:ff9b::/96")


def _blocked_address(address: str) -> bool:
    """Whether ``address`` is anything but one public host, whatever form it is written in.

    ``is_global`` also refuses what ``is_private`` leaves out: the shared range 100.64.0.0/10,
    where some clouds answer for the instance's credentials.
    """
    ip = ipaddress.ip_address(address)
    if isinstance(ip, ipaddress.IPv6Address):
        inner = ip.ipv4_mapped or ip.sixtofour
        if inner is None and ip in _NAT64:
            inner = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        ip = inner or ip
    return not ip.is_global or ip.is_multicast or ip.is_reserved


Resolver = Callable[[str], list[str]]


def _system_resolver(host: str) -> list[str]:
    """The addresses of ``host`` from ``getent ahosts`` (no socket is opened in this process)."""
    getent = shutil.which("getent")
    if getent is None:
        raise OSError("getent is not available")
    try:
        result = subprocess.run(
            [getent, "ahosts", host], check=True, capture_output=True, text=True, timeout=10
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        raise OSError("name resolution failed") from error
    return sorted({line.split()[0] for line in result.stdout.splitlines() if line.strip()})


def assert_safe_clone_url(
    url: str, allowed_hosts: Iterable[str], resolver: Resolver | None = None
) -> str:
    """``url`` when it may be cloned; ``IntakeError`` otherwise.

    Rules: https only, no user information, host on the allow-list, every resolved address
    public. A host given as an IP literal (decimal, octal or mapped forms included) is judged by
    its address and must also be listed.
    """
    # urlsplit drops tabs and newlines before parsing, so they are refused here: the stored URL
    # must be the one that was checked.
    if any(char.isspace() or not char.isprintable() for char in url):
        raise IntakeError("git_url_invalid", "the git URL holds white space or control characters")
    try:
        parts = urlsplit(url)
    except ValueError:
        raise IntakeError("git_url_invalid", "the git URL cannot be parsed") from None
    if parts.scheme != "https":
        raise IntakeError("git_url_scheme", "only https git URLs are accepted")
    if parts.username or parts.password or "@" in parts.netloc:
        raise IntakeError("git_url_credentials", "the git URL must not carry credentials")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise IntakeError("git_url_invalid", "the git URL has no host")
    allowed = {item.lower() for item in allowed_hosts}
    if host not in allowed:
        raise IntakeError("git_host_not_allowed", f"the git host {host} is not on the allow-list")
    try:
        addresses = (resolver or _system_resolver)(host)
    except OSError:
        raise IntakeError(
            "git_host_unresolvable", f"the git host {host} cannot be resolved"
        ) from None
    for address in addresses:
        try:
            if _blocked_address(address):
                raise IntakeError(
                    "git_host_private", f"the git host {host} resolves to a non-public address"
                )
        except ValueError:
            raise IntakeError("git_host_unresolvable", "the git host resolved to junk") from None
    return url


# A quoted span and the blank run before it; starting only where a blank run starts keeps a long
# run of blanks linear.
_QUOTED: Final = re.compile(r"(?<!\s)\s*'[^']*'")


def _git_reason(stderr: bytes | str | None, *, token: bool = False) -> str:
    """Git's own ``fatal:`` line, without a URL (which could carry a token), cut to 160 chars."""
    text = stderr.decode("utf-8", "replace") if isinstance(stderr, bytes) else stderr or ""
    for line in text.splitlines():
        if line.startswith("fatal:") and "could not read Username" in line:
            if token:
                return "GitHub refused the server's token for this repository"
            return "the repository is private or does not exist (no credentials are sent)"
        if line.startswith("fatal:"):
            unquoted = _QUOTED.sub("", line[6:].strip())
            reason = " ".join(word for word in unquoted.split() if "://" not in word)
            return reason[:160]
    return ""


def assert_safe_git_ref(ref: str) -> str:
    """``ref`` when it cannot be read as a git option; ``IntakeError`` otherwise."""
    if ref.startswith("-") or any(char.isspace() or not char.isprintable() for char in ref):
        raise IntakeError("git_ref_invalid", "the git ref is not valid")
    return ref


def mark_revision(root: Path, revision: GitMetadata) -> None:
    """Make ``root`` a project root whose ``.git`` names ``revision`` and nothing else.

    The marker keeps the configuration loader from climbing into the server's data directory. The
    real ``.git`` of a source is never kept: it holds the remote URL, and an uploaded one could
    hold commands. The commit and the branch are enough for the scan record.
    """
    marker = root / ".git"
    if marker.is_dir() and not marker.is_symlink():
        shutil.rmtree(marker)
    else:
        marker.unlink(missing_ok=True)
    marker.mkdir()
    if revision.commit is None:
        return
    if revision.branch is None:
        (marker / "HEAD").write_text(f"{revision.commit}\n", encoding="utf-8")
        return
    ref = f"refs/heads/{revision.branch}"
    (marker / "HEAD").write_text(f"ref: {ref}\n", encoding="utf-8")
    (marker / "packed-refs").write_text(f"{revision.commit} {ref}\n", encoding="utf-8")


def _token_header(token: SecretStr, host: str = "https://github.com") -> dict[str, str]:
    """Git settings that send ``token`` to ``host`` only.

    They travel in the environment: an argument is visible to every user of the host, and git
    writes neither of the two into the clone.
    """
    basic = base64.b64encode(f"x-access-token:{token.get_secret_value()}".encode()).decode()
    return {
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": f"http.{host}/.extraHeader",
        "GIT_CONFIG_VALUE_0": f"Authorization: Basic {basic}",
    }


def _hardened_git() -> list[str]:
    git = shutil.which("git")
    if git is None:
        raise IntakeError("git_unavailable", "git is not installed on the server")
    return [
        git,
        "-c", "core.symlinks=false",
        "-c", "core.hooksPath=/dev/null",
        "-c", "protocol.file.allow=never",
        "-c", "protocol.ext.allow=never",
        "-c", "http.followRedirects=false",
        "-c", "submodule.recurse=false",
    ]  # fmt: skip


def _git_env(home: Path, header: dict[str, str]) -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_ASKPASS": "/bin/false",
        **header,
    }


_NARROW: Final = ("--depth", "1", "--no-tags", "--no-recurse-submodules")


def _without_links(root: Path) -> None:
    for path in root.rglob("*"):
        if path.is_symlink():
            path.unlink()


def fetch_commits(
    host: str, repo: str, destination: Path, *, commit: str, base: str | None, token: SecretStr
) -> None:
    """Check out ``commit`` of ``repo`` (``owner/name``) with ``base`` as ``BASE_REF``.

    For the GitHub App: ``host`` is the operator's GitHub server, which may have a private address,
    and the commits are the ones GitHub named. ``.git`` stays for the comparison with the base; it
    holds neither the token nor the address.
    """
    git = [*_hardened_git(), "-C", str(destination)]
    wanted = [f"+{commit}:{FETCHED_REF}", *([f"+{base}:{BASE_REF}"] if base else [])]
    destination.mkdir(parents=True)
    env = _git_env(destination.parent, _token_header(token, host))
    try:
        for step in (
            ["init", "--quiet"],
            ["fetch", *_NARROW, "--", f"{host}/{repo}", *wanted],
            ["checkout", "--quiet", "--detach", FETCHED_REF],
        ):
            subprocess.run(
                [*git, *step], check=True, capture_output=True, timeout=GIT_TIMEOUT_SECONDS,
                env=env,
            )  # fmt: skip
    except subprocess.TimeoutExpired:
        raise IntakeError("git_timeout", "the git fetch took too long") from None
    except subprocess.CalledProcessError as error:
        reason = _git_reason(error.stderr, token=True)
        raise IntakeError("git_fetch_failed", f"the git fetch failed: {reason}") from None
    _without_links(destination)


def clone_git(
    url: str,
    destination: Path,
    *,
    ref: str | None = None,
    token: SecretStr | None = None,
    base: str | None = None,
) -> GitMetadata:
    """Shallow-clone ``url`` (already checked) into ``destination``; returns what was cloned.

    ``token`` opens a private repository on github.com and is sent to no other host. ``base`` is a
    branch, tag or commit to compare the clone with: it is fetched as ``BASE_REF``, and the
    ``.git`` directory then stays for the caller, who removes it (``mark_revision``).
    """
    hardened = _hardened_git()
    command = [*hardened, "clone", "--single-branch", *_NARROW]
    if ref:
        command += ["--branch", assert_safe_git_ref(ref)]
    command += ["--", url, str(destination)]
    env = _git_env(destination.parent, _token_header(token) if token is not None else {})
    try:
        subprocess.run(
            command, check=True, capture_output=True, timeout=GIT_TIMEOUT_SECONDS, env=env
        )
    except subprocess.TimeoutExpired:
        shutil.rmtree(destination, ignore_errors=True)
        raise IntakeError("git_timeout", "the git clone took too long") from None
    except subprocess.CalledProcessError as error:
        shutil.rmtree(destination, ignore_errors=True)
        reason = _git_reason(error.stderr, token=token is not None)
        message = f"the git clone failed: {reason}" if reason else "the git clone failed"
        raise IntakeError("git_clone_failed", message) from None
    revision = read_git_metadata(destination)
    if base is None:
        shutil.rmtree(destination / ".git", ignore_errors=True)
    else:
        spec = f"+{assert_safe_git_ref(base)}:{BASE_REF}"
        fetch = [*hardened, "-C", str(destination), "fetch", *_NARROW, "--", "origin", spec]
        try:
            subprocess.run(
                fetch, check=True, capture_output=True, timeout=GIT_TIMEOUT_SECONDS, env=env
            )
        except (subprocess.TimeoutExpired, subprocess.CalledProcessError):
            shutil.rmtree(destination, ignore_errors=True)
            raise IntakeError(
                "diff_base_unresolved",
                f"the repository has no branch, tag or commit named {base} to compare with",
            ) from None
    _without_links(destination)
    return revision.model_copy(update={"dirty": None if revision.commit is None else False})
