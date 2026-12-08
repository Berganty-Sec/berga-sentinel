"""Publish complete local files without overwriting an existing identity/snapshot."""
import os
from pathlib import Path
import tempfile
import time
from uuid import uuid4

from .models import canonical_uuid

# Windows briefly holds a just-renamed file open, so a concurrent first run can
# see a sharing violation (PermissionError) on a complete identity. POSIX has no
# such window: there a PermissionError is a real permission problem.
_SHARING_VIOLATIONS = os.name == 'nt'
_SHARING_ATTEMPTS = 20
_SHARING_DELAY = 0.05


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
    content = _read_published(path)
    if len(content) != 36:
        raise ValueError('Invalid identity file length')
    return canonical_uuid(content.decode('ascii'))


def _read_published(path: Path) -> bytes:
    attempts = _SHARING_ATTEMPTS if _SHARING_VIOLATIONS else 1
    for attempt in range(attempts):
        try:
            with path.open('rb') as stream:
                return stream.read(37)
        except PermissionError:
            if attempt + 1 == attempts:
                raise
            time.sleep(_SHARING_DELAY)
