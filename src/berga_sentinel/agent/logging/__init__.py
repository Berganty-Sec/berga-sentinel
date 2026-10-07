"""Agent logging never includes command output, inventory values or errors from OS."""
import logging

LOG = logging.getLogger('berga_sentinel.agent')
LOG.addHandler(logging.NullHandler())


def collection_status(name: str, status: str) -> None:
    LOG.info('collector=%s status=%s', name, status)
