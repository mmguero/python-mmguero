"""Safe archive extraction with limits against archive-bomb DoS (entry count, nesting depth, total size) and path-traversal validation."""

import sys
import os
import gzip
import bz2
import lzma
import re
import shutil
import subprocess

from .filesystem import pushd
from .system import dynamic_import

try:
    from compression import zstd as _zstd
except ImportError:
    _zstd = None

magic = dynamic_import("magic", "python-magic")
if libarchive := dynamic_import("libarchive", "libarchive-c"):
    ARCHIVE_EXTRACT_FLAGS = (
        libarchive.extract.EXTRACT_SECURE_NODOTDOT
        | libarchive.extract.EXTRACT_SECURE_NOABSOLUTEPATHS
        | libarchive.extract.EXTRACT_SECURE_SYMLINKS
    )
else:
    ARCHIVE_EXTRACT_FLAGS = None

# Archive bomb limits — override via environment variables
ARCHIVE_EXTRACT_MAX_ENTRIES = int(os.environ.get('SAFE_EXTRACT_MAX_ENTRIES', 5000))
ARCHIVE_EXTRACT_MAX_DEPTH = int(os.environ.get('SAFE_EXTRACT_MAX_DEPTH', 20))
ARCHIVE_EXTRACT_MAX_TOTAL_BYTES = int(os.environ.get('SAFE_EXTRACT_MAX_BYTES', 4 * 1024**3))


# Raw single-stream compression formats: no container, no member paths.
# Decompress to a single output file via stdlib.
ARCHIVE_RAW_STREAM_MIMES = {
    'application/gzip': gzip.open,
    'application/x-gzip': gzip.open,
    'application/x-bzip2': bz2.open,
    'application/x-xz': lzma.open,
    'application/x-lzma': lzma.open,
}
if _zstd:
    ARCHIVE_RAW_STREAM_MIMES['application/zstd'] = _zstd.open
    ARCHIVE_RAW_STREAM_MIMES['application/x-zstd'] = _zstd.open


TAR_COMPRESSED_EXTS = re.compile(
    r'\.(tgz|tbz2?|txz|tlz|tzst|tar\.(gz|bz2|xz|lz|lzma|zst))$',
    flags=re.IGNORECASE,
)


class UnsafeArchiveError(Exception):
    """Raised when an archive entry would extract outside dest or is otherwise unsafe
    (absolute or empty paths, links pointing outside dest, device nodes, FIFOs, sockets)."""

    pass


class ArchiveBombError(UnsafeArchiveError):
    """Raised when an archive exceeds configured extraction limits."""

    pass


def _is_within(path, root):
    """Check whether a path is root itself or lies underneath it.

    Args:
        path (str): Path to check, already resolved with os.path.realpath.
        root (str): Directory to check against, already resolved with os.path.realpath.

    Returns:
        bool: True if path is root or a descendant of it.
    """
    try:
        return os.path.commonpath([path, root]) == root
    except ValueError:
        return False


def _validate_libarchive_entry(entry, pathname, real_dest):
    """Check that a single archive entry extracts safely under real_dest.

    This must be called immediately before the entry is extracted (not in a pre-pass over
    the whole archive), so that symlinks created by earlier entries already exist on disk
    and are followed by realpath(). Validating every entry up front resolves those paths
    lexically and can be bypassed with chained relative symlinks.

    libarchive's EXTRACT_SECURE_* flags keep entries from being written outside dest, but they
    don't stop a symlink pointing outside dest from being created, and they don't stop device
    nodes or FIFOs from being created when running as root. Those are checked here, along with
    the path checks the flags already do, so safety doesn't hinge on libarchive's behavior alone.

    Args:
        entry (libarchive.entry.ArchiveEntry): The entry about to be extracted.
        pathname (str): The entry's pathname ('' if it has none).
        real_dest (str): Destination directory, already resolved with os.path.realpath.

    Returns:
        str: The entry's resolved target path under real_dest.

    Raises:
        UnsafeArchiveError: If the entry is unsafe to extract.
    """
    if (not pathname) or os.path.isabs(pathname) or pathname.startswith(('/', '\\')):
        raise UnsafeArchiveError(f"entry has an absolute or empty path: {pathname!r}")

    if entry.isblk or entry.ischr or entry.isfifo or entry.issock:
        raise UnsafeArchiveError(f"entry is a device node, FIFO, or socket: {pathname!r}")

    target = os.path.realpath(os.path.join(real_dest, pathname))
    if not _is_within(target, real_dest):
        raise UnsafeArchiveError(f"directory traversal detected: {pathname!r} resolves outside dest")

    if entry.issym or entry.islnk:
        linkpath = getattr(entry, 'linkpath', None) or getattr(entry, 'linkname', None) or ''
        if (not linkpath) or os.path.isabs(linkpath) or linkpath.startswith(('/', '\\')):
            raise UnsafeArchiveError(f"entry has an absolute or empty link target: {pathname!r} -> {linkpath!r}")
        # symlink targets are relative to the directory containing the link,
        # hardlink targets are relative to the archive root
        link_base = os.path.dirname(pathname) if entry.issym else ''
        link_target = os.path.realpath(os.path.join(real_dest, link_base, linkpath))
        if not _is_within(link_target, real_dest):
            raise UnsafeArchiveError(f"link target resolves outside dest: {pathname!r} -> {linkpath!r}")

    return target


def _strip_compression_ext(path):
    """Strip a single-stage compression extension from a path's basename.

    Args:
        path (str): Path of a compressed file.

    Returns:
        str: The basename with the compression extension removed, or 'decompressed' if nothing was stripped.
    """
    return (
        re.sub(
            r'\.(gz|bz2|xz|lz|lzma|zst)$',
            '',
            os.path.basename(path),
            flags=re.IGNORECASE,
        )
        or 'decompressed'
    )


def _extract_raw_stream(archive, dest, archive_mime=None):
    """Decompress a single-stream-compressed archive to a single output file.

    Args:
        archive (str): Path to the compressed file.
        dest (str): Destination directory.
        archive_mime (str, optional): Pre-determined MIME type; detected via `magic` if omitted.
    """
    if not magic:
        raise ImportError('Could not dynamically import magic')

    open_fn = ARCHIVE_RAW_STREAM_MIMES[archive_mime if archive_mime else magic.from_file(archive, mime=True)]
    outname = _strip_compression_ext(archive)
    outpath = os.path.join(dest, outname)
    total_bytes = 0
    with open_fn(archive, 'rb') as src, open(outpath, 'wb') as dst:
        while chunk := src.read(65536):
            total_bytes += len(chunk)
            if total_bytes > ARCHIVE_EXTRACT_MAX_TOTAL_BYTES:
                raise ArchiveBombError(
                    f"archive exceeds size limit ({ARCHIVE_EXTRACT_MAX_TOTAL_BYTES} bytes) "
                    f"during decompression of {os.path.basename(archive)!r}"
                )
            dst.write(chunk)


def _extract_lzip(archive, dest):
    """Decompress an lzip-compressed archive by shelling out to the `lzip` command.

    Args:
        archive (str): Path to the .lz file.
        dest (str): Destination directory.
    """
    outname = _strip_compression_ext(archive)
    outpath = os.path.join(dest, outname)
    total_bytes = 0
    with subprocess.Popen(['lzip', '-d', '-c', archive], stdout=subprocess.PIPE) as proc:
        try:
            with open(outpath, 'wb') as dst:
                while chunk := proc.stdout.read(65536):
                    total_bytes += len(chunk)
                    if total_bytes > ARCHIVE_EXTRACT_MAX_TOTAL_BYTES:
                        raise ArchiveBombError(
                            f"archive exceeds size limit ({ARCHIVE_EXTRACT_MAX_TOTAL_BYTES} bytes) "
                            f"during decompression of {os.path.basename(archive)!r}"
                        )
                    dst.write(chunk)
            if proc.wait() != 0:
                raise subprocess.CalledProcessError(proc.returncode, 'lzip')
        except BaseException:
            # kill() is a no-op if the child has already exited and been reaped
            proc.kill()
            raise


def _extract_libarchive(archive, dest):
    """Extract an archive using libarchive with security flags.
    Iterates entries manually to skip directory entries that some
    formats (e.g. RAR) mark in a way that confuses extract_file.
    Enforces limits on entry count, nesting depth, and total
    uncompressed bytes to prevent archive bomb DoS.
    Validates each entry (see _validate_libarchive_entry) right before
    extracting it.

    Args:
        archive (str): Path to the archive file.
        dest (str): Destination directory to extract into.

    Raises:
        ArchiveBombError: If the archive exceeds the configured entry count, nesting depth, or total uncompressed size limits.
        UnsafeArchiveError: If an entry is unsafe to extract (see _validate_libarchive_entry).
    """
    if not libarchive:
        raise ImportError('Could not dynamically import libarchive')

    count = 0
    total_bytes = 0
    real_source = os.path.realpath(archive)
    real_dest = os.path.realpath(dest)

    with pushd(dest):
        with libarchive.read.file_reader(real_source) as a:
            for entry in a:
                pathname = entry.pathname or ''
                count += 1
                total_bytes += getattr(entry, 'size', 0) or 0
                depth = pathname.rstrip('/').count('/')

                if count > ARCHIVE_EXTRACT_MAX_ENTRIES:
                    raise ArchiveBombError(
                        f"archive exceeds entry limit ({ARCHIVE_EXTRACT_MAX_ENTRIES}): "
                        f"stopped at entry {count} ({pathname!r})"
                    )
                if depth > ARCHIVE_EXTRACT_MAX_DEPTH:
                    raise ArchiveBombError(
                        f"archive exceeds depth limit ({ARCHIVE_EXTRACT_MAX_DEPTH}): {pathname!r} is {depth} levels deep"
                    )
                if total_bytes > ARCHIVE_EXTRACT_MAX_TOTAL_BYTES:
                    raise ArchiveBombError(
                        f"archive exceeds size limit ({ARCHIVE_EXTRACT_MAX_TOTAL_BYTES} bytes): "
                        f"stopped at entry {count} ({pathname!r})"
                    )

                target = _validate_libarchive_entry(entry, pathname, real_dest)

                if entry.isdir:
                    # create from the validated resolved path; os.makedirs with a raw
                    # entry.pathname wouldn't get the protection ARCHIVE_EXTRACT_FLAGS gives
                    os.makedirs(target, exist_ok=True)
                    continue

                libarchive.extract.extract_entries([entry], flags=ARCHIVE_EXTRACT_FLAGS)


def safe_extract(archive, dest):
    """Extract an archive into a destination directory, choosing the appropriate extraction method.

    dest must not already exist. If extraction fails for any reason, dest is removed before
    the exception propagates.

    Args:
        archive (str): Path to the archive or compressed file.
        dest (str): Destination directory to create and extract into.

    Raises:
        UnsafeArchiveError: If the archive is unsafe to extract or exceeds extraction limits (ArchiveBombError).
        ImportError: If python-magic is needed to identify the archive and isn't available.
    """
    os.makedirs(dest, exist_ok=False)
    try:
        if TAR_COMPRESSED_EXTS.search(archive):
            _extract_libarchive(archive, dest)
        else:
            if not magic:
                raise ImportError(
                    f"python-magic is required to identify {os.path.basename(archive)!r} "
                    "(only compressed tarballs with a recognized extension can be extracted without it)"
                )
            file_mime_type = magic.from_file(archive, mime=True)
            if file_mime_type in ARCHIVE_RAW_STREAM_MIMES:
                _extract_raw_stream(archive, dest, file_mime_type)
            elif file_mime_type == 'application/x-lzip':
                _extract_lzip(archive, dest)
            else:
                _extract_libarchive(archive, dest)
    except Exception:
        # This call created dest, so remove incomplete output on any extraction
        # failure before a caller can mistake partial logs for a valid archive.
        shutil.rmtree(dest, ignore_errors=True)
        raise
