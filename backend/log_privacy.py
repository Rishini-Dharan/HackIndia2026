"""
Keeps session credentials out of the server log.

The WebSocket URL carries the visitor's client id, which is all it takes to open their
session, and the optional QG_WS_TOKEN. Uvicorn logs full URLs, so the query is hidden.
"""

import logging
import re

_QUERY = re.compile(r"\?\S*")


class HideQueryStrings(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.args, tuple):
            record.args = tuple(_QUERY.sub("?[hidden]", arg) if isinstance(arg, str) else arg for arg in record.args)
        return True


def hide_query_strings() -> None:
    for name in ("uvicorn.access", "uvicorn.error"):  # HTTP requests, WebSocket connections
        logging.getLogger(name).addFilter(HideQueryStrings())
