"""Resolve reviewed native source identities from verified local Cargo archives."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import tarfile


@dataclass(frozen=True)
class SourceRule:
    """Describe a known native source layout, not a claim about linker inclusion."""

    crate: str
    name: str
    path: str
    header: str | None
    macros: tuple[str, ...] = ()
    subset: bool = False


RULES = {
    "aws-lc": SourceRule(
        "aws-lc-sys",
        "AWS-LC",
        "aws-lc",
        "include/openssl/base.h",
        ("AWSLC_VERSION_NUMBER_STRING",),
    ),
    "zstd": SourceRule(
        "zstd-sys",
        "Zstandard",
        "zstd",
        "lib/zstd.h",
        ("ZSTD_VERSION_MAJOR", "ZSTD_VERSION_MINOR", "ZSTD_VERSION_RELEASE"),
    ),
    "git2": SourceRule(
        "libgit2-sys",
        "libgit2",
        "libgit2",
        "include/git2/version.h",
        ("LIBGIT2_VERSION",),
    ),
    "ssh2": SourceRule(
        "libssh2-sys", "libssh2", "libssh2", "include/libssh2.h", ("LIBSSH2_VERSION",)
    ),
    "lzma": SourceRule(
        "liblzma-sys",
        "XZ/liblzma",
        "xz",
        "src/liblzma/api/lzma/version.h",
        ("LZMA_VERSION_MAJOR", "LZMA_VERSION_MINOR", "LZMA_VERSION_PATCH"),
    ),
    "pcre2": SourceRule(
        "libgit2-sys",
        "PCRE2",
        "libgit2/deps/pcre2",
        "pcre2.h",
        ("PCRE2_MAJOR", "PCRE2_MINOR"),
    ),
    "llhttp": SourceRule(
        "libgit2-sys",
        "llhttp",
        "libgit2/deps/llhttp",
        "llhttp.h",
        ("LLHTTP_VERSION_MAJOR", "LLHTTP_VERSION_MINOR", "LLHTTP_VERSION_PATCH"),
    ),
    "zlib": SourceRule("libz-sys", "zlib", "src/zlib", "zlib.h", ("ZLIB_VERSION",)),
    "git2-zlib": SourceRule(
        "libgit2-sys", "zlib", "libgit2/deps/zlib", "zlib.h", ("ZLIB_VERSION",), True
    ),
    "xxhash": SourceRule(
        "zstd-sys",
        "xxHash (Zstandard subset)",
        "zstd/lib/common",
        "xxhash.h",
        ("XXH_VERSION_MAJOR", "XXH_VERSION_MINOR", "XXH_VERSION_RELEASE"),
        True,
    ),
    "xdiff": SourceRule(
        "libgit2-sys", "xdiff (libgit2 subset)", "libgit2/deps/xdiff", None, subset=True
    ),
    "ring": SourceRule(
        "ring", "ring (BoringSSL-derived native code)", "crypto", None, subset=True
    ),
    "fiat": SourceRule(
        "aws-lc-sys",
        "Fiat Cryptography (AWS-LC subset)",
        "aws-lc/third_party/fiat",
        None,
        subset=True,
    ),
    "s2n-bignum": SourceRule(
        "aws-lc-sys",
        "s2n-bignum (AWS-LC subset)",
        "aws-lc/third_party/s2n-bignum",
        None,
        subset=True,
    ),
    "jitterentropy": SourceRule(
        "aws-lc-sys",
        "jitterentropy (AWS-LC subset)",
        "aws-lc/third_party/jitterentropy",
        None,
        subset=True,
    ),
}


def sha256(path: Path) -> str:
    """Hash a source archive or binary without loading it into memory."""
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def live_elf_inputs(map_file: Path) -> set[str]:
    """Read objects and archive members with retained bytes in an ELF LLD map."""
    inputs = set()
    output_section = None
    with map_file.open(encoding="utf-8") as stream:
        if stream.readline().split() != "VMA LMA Size Align Out In Symbol".split():
            raise ValueError(f"{map_file}: expected a 64-bit ELF LLD link map")
        for line_number, line in enumerate(stream, start=2):
            # LLD's four numeric columns and following separator occupy 49
            # characters. Input sections then have eight spaces, symbols 16.
            address, size, row = line[:16], line[34:42], line[49:].rstrip("\n")
            if not row or not re.fullmatch(r"[0-9a-f]+", size.strip()):
                raise ValueError(f"{map_file}:{line_number}: malformed ELF LLD row")
            if not row.startswith(" "):
                output_section = row
                continue
            if (
                not row.startswith("        ")
                or row[8:].startswith(" ")
                or not output_section
                or output_section.startswith((".debug", ".zdebug", ".rel", ".eh_frame"))
                or not int(size, 16)
                or not int(address, 16)
            ):
                continue
            match = re.fullmatch(r"(.+):\(\.[^)]+\)", row[8:])
            if match and match[1] != "<internal>":
                inputs.add(match[1])
    if not inputs:
        raise ValueError(f"{map_file}: no retained ELF LLD input sections")
    return inputs


def _macro(text: str, name: str, pattern: str) -> str:
    lines = re.findall(
        rf"^\s*#[ \t]*define[ \t]+{name}(?=[ \t]|$)([^\n]*)$", text, re.MULTILINE
    )
    if len(lines) == 1:
        candidate = lines[0].split("/*", 1)[0].split("//", 1)[0].strip()
        match = re.fullmatch(pattern, candidate)
        if match:
            return match.group(1)
    raise ValueError(
        f"unrecognized source layout for {name}: expected exactly one supported definition"
    )


def _version(key: str, rule: SourceRule, header: str) -> tuple[str, bool]:
    if len(rule.macros) == 1:
        version = _macro(
            header, rule.macros[0], r'"(\d+(?:\.\d+){1,3}(?:[-_+][0-9A-Za-z.-]+)?)"'
        )
    else:
        version = ".".join(_macro(header, name, r"([0-9]+)") for name in rule.macros)
    if key == "lzma":
        stability = _macro(
            header,
            "LZMA_VERSION_STABILITY",
            r"LZMA_VERSION_STABILITY_(ALPHA|BETA|STABLE)",
        )
        if stability != "STABLE":
            version += f"-{stability.lower()}"
    elif key == "git2":
        tag = _macro(header, "LIBGIT2_VERSION_PRERELEASE", r'(NULL|"[0-9A-Za-z.-]+")')
        if tag != "NULL" and not re.search(r"[-_+]", version):
            version += f"-{tag.strip(chr(34))}"
    elif key == "pcre2":
        tag = _macro(header, "PCRE2_PRERELEASE", r"(-?[0-9A-Za-z.-]*)")
        if tag:
            version += f"-{tag.lstrip('-')}"
    return version, bool(re.search(r"[-_+]", version))


def resolve_source(
    rule_id: str, crate_version: str, checksum: str, archive: Path, source: Path
) -> dict:
    """Resolve a rule against the checksum-verified crate and byte-matched local source.

    The caller must obtain the expected checksum from the build's Cargo.lock
    and independently prove that target linker members actually use this source.
    """
    rule = RULES.get(rule_id)
    if rule is None:
        raise ValueError(f"unknown native source rule: {rule_id}")
    if (
        not isinstance(checksum, str)
        or not re.fullmatch(r"[0-9a-f]{64}", checksum)
        or sha256(archive) != checksum
    ):
        raise ValueError(f"Cargo.lock source checksum mismatch for {archive}")
    if not re.fullmatch(r"[0-9A-Za-z.+-]+", crate_version):
        raise ValueError(f"invalid Cargo package version for {rule.crate}")
    crate = f"{rule.crate}-{crate_version}"
    prefix = f"{crate}/{rule.path}/"
    header_path = f"{prefix}{rule.header}"
    matched = set()
    header = None
    vcs = {}
    with tarfile.open(archive, "r:gz") as package:
        for member in package:
            if member.name == f"{crate}/.cargo_vcs_info.json":
                if not member.isfile():
                    raise ValueError(f"invalid crate revision entry in {archive}")
                with package.extractfile(member) as stream:
                    vcs = json.load(stream)
                continue
            if not member.name.startswith(prefix) or member.isdir():
                continue
            path = Path(member.name.removeprefix(f"{crate}/"))
            if (
                not member.isfile()
                or path.is_absolute()
                or ".." in path.parts
                or path in matched
                or "\\" in member.name
            ):
                raise ValueError(f"unsupported source archive entry: {member.name}")
            local = source / path
            if (
                not local.resolve().is_relative_to(source.resolve())
                or not local.is_file()
            ):
                raise ValueError(f"missing or invalid build source file: {local}")
            with package.extractfile(member) as stream:
                if member.name == header_path:
                    data = stream.read()
                    header = data.decode("utf-8")
                    published = hashlib.sha256(data).hexdigest()
                else:
                    published = hashlib.file_digest(stream, "sha256").hexdigest()
            if sha256(local) != published:
                raise ValueError(f"build source differs from verified crate: {local}")
            matched.add(path)
    if not matched or (rule.header and header is None):
        raise ValueError(
            f"unsupported {rule_id} source layout in {archive}: expected {rule.path}/{rule.header or ''}"
        )
    if not isinstance(vcs, dict) or not isinstance(vcs.get("git", {}), dict):
        raise ValueError(f"malformed crate revision information in {archive}")
    local_files = {
        path.relative_to(source)
        for path in (source / rule.path).rglob("*")
        if path.is_file()
    }
    if local_files != matched:
        raise ValueError(
            f"unexpected build source files for {rule_id}: {sorted(local_files - matched)}"
        )
    version, snapshot = (
        _version(rule_id, rule, header) if rule.header else (None, False)
    )
    return {
        "name": rule.name,
        "version": version,
        "source_path": f"{crate}/{rule.path}",
        "source_sha256": checksum,
        "source_qualified": rule.subset or snapshot,
        "crate_vcs": vcs.get("git", {}),
        "description": f"Bundled native code from {crate}/{rule.path}; not the Cargo adapter.",
    }
