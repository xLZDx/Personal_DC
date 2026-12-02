"""Process-start helpers for the extension's background processes (they run under ``pythonw``).

``pythonw`` has no console: ``sys.stdout`` and ``sys.stderr`` are ``None``, so ``print(..., flush=True)`` and
uvicorn's default log configuration (it calls ``sys.stdout.isatty()``) raise at start and the process dies without
a visible trace. These helpers give the process harmless streams and a rotating log file in the state directory.
Nothing here logs request data, headers or tokens.
"""
from __future__ import annotations

import logging
import logging.handlers
import os
import sys
import tempfile
from pathlib import Path
from typing import Iterable


def ensure_std_streams() -> None:
    """Replace a missing stdout/stderr (pythonw) with a null stream; real streams are left alone."""
    for name in ("stdout", "stderr"):
        if getattr(sys, name, None) is None:
            setattr(sys, name, open(os.devnull, "w", encoding="utf-8"))


def setup_file_log(names: Iterable[str], path: Path, tag: str, level: int = logging.INFO) -> None:
    """Attach one rotating file handler (1 MB x 3 backups) to the named loggers; idempotent per ``tag``."""
    path.parent.mkdir(parents=True, exist_ok=True)
    handler = logging.handlers.RotatingFileHandler(path, maxBytes=1_000_000, backupCount=3, encoding="utf-8")
    handler.setLevel(level)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    setattr(handler, tag, True)
    for name in names:
        logger = logging.getLogger(name)
        for old in [h for h in logger.handlers if getattr(h, tag, False)]:
            logger.removeHandler(old)
            old.close()
        logger.addHandler(handler)


def write_startup_error(process: str, message: str) -> None:
    """Best effort: leave one line where the owner can find it when the log file itself cannot be created."""
    try:
        target = Path(tempfile.gettempdir()) / f"pdc_ext_{process}_startup_error.txt"
        target.write_text(message[:500] + "\n", encoding="utf-8")
    except Exception:
        pass
