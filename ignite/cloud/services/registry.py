"""
AppRegistry — SQLite-backed registry of tested applications.

Stores test results, verdicts, and exe hashes for deduplication.
"""

import json
import os
from typing import Dict, List, Optional

import aiosqlite

from ignite.common.constants import REGISTRY_DB_PATH
from ignite.common.models import AppTestResult
from ignite.common.utils import ensure_directory


class AppRegistry:
    """Tracks which apps have been tested and their results."""

    def __init__(self, db_path: str = REGISTRY_DB_PATH):
        self.db_path = db_path
        self._db: Optional[aiosqlite.Connection] = None

    async def initialize(self) -> None:
        """Create the database and tables if they don't exist."""
        ensure_directory(os.path.dirname(self.db_path))
        self._db = await aiosqlite.connect(self.db_path)
        self._db.row_factory = aiosqlite.Row

        await self._db.execute("""
            CREATE TABLE IF NOT EXISTS test_results (
                test_id TEXT PRIMARY KEY,
                app_name TEXT NOT NULL,
                exe_hash TEXT,
                status TEXT NOT NULL,
                verdict TEXT,
                result_json TEXT,
                started_at TEXT,
                completed_at TEXT,
                error TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        await self._db.execute(
            "CREATE INDEX IF NOT EXISTS idx_exe_hash ON test_results(exe_hash)"
        )
        await self._db.execute(
            "CREATE INDEX IF NOT EXISTS idx_app_name ON test_results(app_name)"
        )
        await self._db.commit()

    async def save_result(self, result: AppTestResult) -> None:
        """Insert or update a test result."""
        result_json = result.model_dump_json()
        await self._db.execute(
            """
            INSERT INTO test_results (test_id, app_name, exe_hash, status, verdict,
                                      result_json, started_at, completed_at, error)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(test_id) DO UPDATE SET
                status = excluded.status,
                verdict = excluded.verdict,
                result_json = excluded.result_json,
                completed_at = excluded.completed_at,
                error = excluded.error
            """,
            (
                result.test_id,
                result.app_name,
                result.exe_hash,
                result.status.value,
                result.verdict.value if result.verdict else None,
                result_json,
                result.started_at.isoformat() if result.started_at else None,
                result.completed_at.isoformat() if result.completed_at else None,
                result.error,
            ),
        )
        await self._db.commit()

    async def get_result(self, test_id: str) -> Optional[Dict]:
        """Get a test result summary by test_id."""
        cursor = await self._db.execute(
            "SELECT test_id, app_name, status, verdict, started_at, completed_at, error "
            "FROM test_results WHERE test_id = ?",
            (test_id,),
        )
        row = await cursor.fetchone()
        if row:
            return dict(row)
        return None

    async def get_full_result(self, test_id: str) -> Optional[Dict]:
        """Get the full result JSON by test_id."""
        cursor = await self._db.execute(
            "SELECT result_json FROM test_results WHERE test_id = ?",
            (test_id,),
        )
        row = await cursor.fetchone()
        if row and row["result_json"]:
            return json.loads(row["result_json"])
        return None

    async def get_by_hash(self, exe_hash: str) -> Optional[Dict]:
        """Check if an exe with this hash has already been tested."""
        cursor = await self._db.execute(
            "SELECT test_id, app_name, status, verdict FROM test_results "
            "WHERE exe_hash = ? AND status = 'completed' LIMIT 1",
            (exe_hash,),
        )
        row = await cursor.fetchone()
        if row:
            return dict(row)
        return None

    async def list_results(self, page: int = 1, per_page: int = 20) -> List[Dict]:
        """List test results with pagination."""
        offset = (page - 1) * per_page
        cursor = await self._db.execute(
            "SELECT test_id, app_name, status, verdict, started_at, completed_at "
            "FROM test_results ORDER BY created_at DESC LIMIT ? OFFSET ?",
            (per_page, offset),
        )
        rows = await cursor.fetchall()
        return [dict(row) for row in rows]

    async def count_results(self) -> int:
        """Count total test results."""
        cursor = await self._db.execute("SELECT COUNT(*) as cnt FROM test_results")
        row = await cursor.fetchone()
        return row["cnt"] if row else 0

    async def close(self) -> None:
        """Close the database connection."""
        if self._db:
            await self._db.close()
