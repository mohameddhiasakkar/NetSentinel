"""Per-user storage locations for NetSentinel runtime data."""
import os
import sys
from pathlib import Path


def get_data_dir() -> Path:
    """Return a private, per-OS-user directory for local NetSentinel data."""
    override = os.environ.get("NETSENTINEL_DATA_DIR")
    if override:
        data_dir = Path(override).expanduser()
    elif os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
        data_dir = base / "NetSentinel"
    elif sys.platform == "darwin":
        data_dir = Path.home() / "Library" / "Application Support" / "NetSentinel"
    else:
        base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
        data_dir = base / "netsentinel"

    data_dir.mkdir(parents=True, exist_ok=True)
    ensure_private_directory(data_dir)
    return data_dir


def ensure_private_directory(path: Path) -> None:
    """Restrict a local data directory to its owning OS user where supported."""
    if os.name != "nt":
        try:
            path.chmod(0o700)
        except OSError:
            pass


def ensure_private_file(path: Path) -> None:
    """Restrict a local data file to its owning OS user where supported."""
    if os.name != "nt" and path.exists():
        try:
            path.chmod(0o600)
        except OSError:
            pass
