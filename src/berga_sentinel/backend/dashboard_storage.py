"""Runtime dashboard connections are SQLite mode=ro and query_only."""
from contextlib import contextmanager
import sqlite3

from .models import StorageUnavailable
from .storage import SQLiteSnapshotRepository


class DashboardRepository(SQLiteSnapshotRepository):
    @contextmanager
    def _connection(self):
        connection = None
        try:
            connection = sqlite3.connect(self.path.resolve().as_uri() + '?mode=ro', uri=True,
                                         timeout=self.limits.busy_timeout_seconds, isolation_level=None)
            connection.row_factory = sqlite3.Row
            connection.execute('PRAGMA query_only=ON')
            connection.execute('PRAGMA foreign_keys=ON')
            connection.execute('PRAGMA trusted_schema=OFF')
            yield connection
        except sqlite3.Error:
            raise StorageUnavailable('Dashboard storage unavailable') from None
        finally:
            if connection is not None:
                connection.close()
