"""Publish complete local files without overwriting an existing identity/snapshot."""
import os
from pathlib import Path
import tempfile
from uuid import uuid4

from .models import canonical_uuid


def publish_exclusive(path: Path, content: bytes) -> None:
    path = Path(path)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix='.sentinel-agent-', delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        # Windows rename refuses existing targets; POSIX rename would overwrite, so use link.
        if os.name == 'nt':
            os.rename(temporary, path)
        else:
            os.link(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def load_existing_identity(path: Path) -> str:
    """Read only: never create, replace, or recover an installation identity."""
    path = Path(path)
    if path.is_symlink():
        raise ValueError('Identity cannot be a symlink')
    with path.open('rb') as stream:
        content = stream.read(37)
    if len(content) != 36:
        raise ValueError('Invalid identity file length')
    return canonical_uuid(content.decode('ascii'))


def load_or_create_identity(path: Path) -> str:
    path = Path(path)
    if path.is_symlink():
        raise ValueError('Identity cannot be a symlink')
    if not path.exists():
        try:
            publish_exclusive(path, str(uuid4()).encode('ascii'))
        except FileExistsError:
            pass  # A concurrent first run published a complete identity.
    with path.open('rb') as stream:
        content = stream.read(37)
    if len(content) != 36:
        raise ValueError('Invalid identity file length')
    return canonical_uuid(content.decode('ascii'))
