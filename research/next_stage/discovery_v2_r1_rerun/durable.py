"""Atomic durable metadata and nonempty, fully checked experiment manifests."""
import hashlib
import json
import os
from pathlib import Path
import re
import uuid


def sync_directory(path):
    if os.name == 'nt':
        return
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_bytes(path, payload):
    path = Path(path)
    temporary = path.with_name(path.name+'.pending-'+uuid.uuid4().hex)
    try:
        with temporary.open('xb') as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        sync_directory(path.parent)
    finally:
        if temporary.exists():
            temporary.unlink()


def write(path, value):
    write_bytes(path, (json.dumps(value, ensure_ascii=False, sort_keys=True,
                                 allow_nan=False, separators=(',', ':'))+'\n').encode())


def verify(manifest, root):
    root = Path(root).resolve()
    lines = Path(manifest).read_text(encoding='utf-8').splitlines()
    if not lines:
        raise ValueError('Empty frozen manifest '+str(manifest))
    seen = set()
    for line in lines:
        parts = line.split('  ', 1)
        if len(parts) != 2 or not re.fullmatch('[0-9a-f]{64}', parts[0]):
            raise ValueError('Malformed frozen manifest')
        expected, relative = parts
        path = (root/relative).resolve()
        if (not relative or relative in seen or Path(relative).is_absolute()
                or not path.is_relative_to(root) or not path.is_file()):
            raise ValueError('Invalid frozen manifest path '+relative)
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise ValueError('Frozen manifest mismatch '+relative)
        seen.add(relative)
    return len(seen)


def seal(directory, name):
    directory = Path(directory)
    paths = sorted(p for p in directory.rglob('*') if p.is_file() and p.name != name)
    if not paths:
        raise ValueError('Cannot seal an empty directory')
    lines = []
    for path in paths:
        if not path.resolve().is_relative_to(directory.resolve()):
            raise ValueError('Frozen output escapes directory')
        with path.open('r+b') as stream:
            os.fsync(stream.fileno())
            digest = hashlib.sha256(stream.read()).hexdigest()
        lines.append(f'{digest}  {path.relative_to(directory).as_posix()}\n')
    for child in sorted((p for p in directory.rglob('*') if p.is_dir()), reverse=True):
        sync_directory(child)
    write_bytes(directory/name, ''.join(lines).encode())
    verify(directory/name, directory)


def freeze(output):
    output = Path(output)
    for name, kind in (('run.json', dict), ('integrity.json', dict),
                       ('workers.json', list), ('budget-events.json', list)):
        if not isinstance(json.loads((output/name).read_bytes()), kind):
            raise ValueError('Invalid detector metadata '+name)
    seal(output, 'detector.sha256')
