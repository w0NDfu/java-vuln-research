"""Fail-closed output sealing; recovery never replaces a historical manifest."""
from pathlib import Path, PurePosixPath
import hashlib
import json
import os
import time


CONTROL_FILES = {'OUTPUT_FREEZE.json', 'SHA256SUMS'}


def file_hash(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def snapshot(root):
    root = Path(root).resolve(strict=True)
    files = {}
    for path in sorted(root.rglob('*')):
        if path.is_symlink():
            raise RuntimeError('SYMLINK_IN_OUTPUT:' + str(path))
        if path.is_file():
            name = path.relative_to(root).as_posix()
            if name not in CONTROL_FILES:
                files[name] = file_hash(path)
    return files


def active_writers(scope):
    """Inspect this user's Linux processes; ignore only this process and parents."""
    if not Path('/proc/self/status').is_file():
        raise RuntimeError('PROCESS_QUIESCENCE_UNAVAILABLE')
    ignored = set()
    pid = os.getpid()
    while pid and pid not in ignored:
        ignored.add(pid)
        stat = Path('/proc') / str(pid) / 'stat'
        try:
            pid = int(stat.read_text().rsplit(')', 1)[1].split()[1])
        except FileNotFoundError:
            break
    needle = os.fsencode(str(Path(scope).resolve()))
    found = []
    for directory in Path('/proc').iterdir():
        if not directory.name.isdecimal() or int(directory.name) in ignored:
            continue
        try:
            if directory.stat().st_uid != os.getuid():
                continue
            args = (directory / 'cmdline').read_bytes().split(b'\0')
            if any(needle in arg for arg in args):
                # Do not persist command lines, which may contain credentials.
                found.append(int(directory.name))
        except FileNotFoundError:
            continue
    return sorted(found)


def stable_snapshot(root, scope, *, settle_seconds=0.25, probe=active_writers):
    if probe(scope):
        raise RuntimeError('OUTPUT_WRITERS_STILL_ACTIVE')
    first = snapshot(root)
    time.sleep(settle_seconds)
    if probe(scope):
        raise RuntimeError('OUTPUT_WRITERS_STILL_ACTIVE')
    second = snapshot(root)
    if first != second:
        raise RuntimeError('OUTPUT_CHANGED_DURING_FREEZE')
    if probe(scope):
        raise RuntimeError('OUTPUT_WRITERS_STILL_ACTIVE')
    return second


def compare_original(root, files):
    original = Path(root) / 'OUTPUT_FREEZE.json'
    expected = json.loads(original.read_text(encoding='utf-8'))['files']
    for name, digest in expected.items():
        path = PurePosixPath(name)
        if (not name or path.is_absolute() or '..' in path.parts or
                '\\' in name or ':' in name or path.as_posix() != name):
            raise ValueError('UNSAFE_MANIFEST_PATH')
        if not isinstance(digest, str) or len(digest) != 64 or any(
                c not in '0123456789abcdef' for c in digest):
            raise ValueError('INVALID_MANIFEST_HASH')
    changed = sorted(n for n in expected.keys() & files.keys() if expected[n] != files[n])
    missing = sorted(expected.keys() - files.keys())
    added = sorted(files.keys() - expected.keys())
    return {'original_manifest_sha256': file_hash(original),
            'original_freeze_valid': not (changed or missing or added),
            'changed': changed, 'missing': missing, 'added': added}


def freeze_new_output(root, scope, *, metadata=None):
    root = Path(root)
    if any((root / name).exists() for name in CONTROL_FILES):
        raise FileExistsError('HISTORICAL_FREEZE_MUST_NOT_BE_REPLACED')
    files = stable_snapshot(root, scope)
    with (root / 'SHA256SUMS').open('x', encoding='utf-8') as stream:
        stream.write(''.join(h + '  ' + n + '\n' for n, h in sorted(files.items())))
    with (root / 'OUTPUT_FREEZE.json').open('x', encoding='utf-8') as stream:
        json.dump({**(metadata or {}), 'files': files,
                   'quiescence_check': 'NO_SCOPE_PROCESSES_AND_TWO_IDENTICAL_HASH_SNAPSHOTS'},
                  stream, indent=2)
        stream.write('\n')
    return files
