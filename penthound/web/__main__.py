"""Entry point: penthound-web"""

import logging
import os

import uvicorn

from penthound.config import apply_saved_config


logger = logging.getLogger(__name__)


def main() -> None:
    apply_saved_config()
    data_dir = os.environ.get("PENTHOUND_DATA_DIR")
    if data_dir:
        os.chdir(data_dir)
    host = os.environ.get("PENTHOUND_WEB_HOST", "0.0.0.0")
    port = int(os.environ.get("PENTHOUND_WEB_PORT", "8080"))

    # The scan manager and event bus are in-process singletons, and each scan
    # runs in a worker thread inside this process. Multiple uvicorn workers would
    # each hold their own copies, so a REST/WebSocket request landing on a worker
    # other than the one running a scan would see no live events and no in-memory
    # scan state. penthound-web is single-worker by design — warn if asked otherwise.
    workers = os.environ.get("PENTHOUND_WEB_WORKERS", "").strip()
    if workers and workers != "1":
        logger.warning(
            "PENTHOUND_WEB_WORKERS=%s ignored: penthound-web only supports a single "
            "worker (in-process scan state). Running with 1 worker.",
            workers,
        )

    uvicorn.run(
        "penthound.web.app:app",
        host=host,
        port=port,
        reload=os.environ.get("PENTHOUND_WEB_RELOAD", "").lower() in ("1", "true", "yes"),
    )


if __name__ == "__main__":
    main()
