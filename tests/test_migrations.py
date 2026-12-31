from __future__ import annotations

import stat
import tempfile
import unittest
from pathlib import Path

from sqlalchemy import create_engine, inspect, text

from app.db import SCHEMA_ADDITIONS, SCHEMA_INDEXES, _secure_sqlite_files, upgrade_schema


class AdditiveMigrationTests(unittest.TestCase):
    def test_existing_sqlite_files_are_made_private(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "private.db"
            candidates = (database, Path(f"{database}-wal"), Path(f"{database}-shm"))
            for candidate in candidates:
                candidate.write_bytes(b"test")
                candidate.chmod(0o644)
            _secure_sqlite_files(f"sqlite+pysqlite:///{database}")
            for candidate in candidates:
                self.assertEqual(stat.S_IMODE(candidate.stat().st_mode), 0o600)

    def test_upgrade_adds_scanner_columns_and_is_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            engine = create_engine(
                f"sqlite+pysqlite:///{Path(directory) / 'legacy.db'}",
                future=True,
            )
            with engine.begin() as connection:
                connection.execute(text("CREATE TABLE jobs (id VARCHAR(36) PRIMARY KEY)"))
                connection.execute(text("INSERT INTO jobs (id) VALUES ('legacy-job')"))
                connection.execute(text("CREATE TABLE scan_runs (job_id VARCHAR(36) PRIMARY KEY)"))
                connection.execute(
                    text(
                        "CREATE TABLE scan_files ("
                        "id INTEGER PRIMARY KEY, job_id VARCHAR(36), "
                        "status VARCHAR(16), scanned_at DATETIME)"
                    )
                )
                connection.execute(
                    text(
                        "CREATE TABLE scanner_control ("
                        "id INTEGER PRIMARY KEY, requested_slots INTEGER NOT NULL)"
                    )
                )

            upgrade_schema(engine)
            upgrade_schema(engine)

            inspector = inspect(engine)
            for table_name, expected in SCHEMA_ADDITIONS.items():
                columns = {column["name"] for column in inspector.get_columns(table_name)}
                self.assertTrue(set(expected).issubset(columns))
            for index_name, (table_name, _) in SCHEMA_INDEXES.items():
                indexes = {index["name"] for index in inspector.get_indexes(table_name)}
                self.assertIn(index_name, indexes)
            with engine.connect() as connection:
                custom_tags_json = connection.execute(
                    text("SELECT custom_tags_json FROM jobs WHERE id = 'legacy-job'")
                ).scalar_one()
            self.assertEqual(custom_tags_json, "[]")
            with engine.connect() as connection:
                self.assertIsNone(connection.execute(text(
                    "SELECT review_status FROM jobs WHERE id='legacy-job'"
                )).scalar_one())
                self.assertEqual(connection.execute(text(
                    "SELECT nas_staging_id,nas_staging_path,hook_status,hook_attempts FROM jobs WHERE id='legacy-job'"
                )).one(), (None, None, None, 0))
                self.assertEqual(connection.execute(text(
                    "SELECT hook_kind,hook_destination FROM jobs WHERE id='legacy-job'"
                )).one(), (None, None))
                self.assertEqual(connection.execute(text(
                    "SELECT hook_copy_source_root,hook_copy_relative_path FROM jobs WHERE id='legacy-job'"
                )).one(), (None, None))
            with engine.begin() as connection:
                self.assertEqual(connection.execute(text(
                    "SELECT torrent_file_name,torrent_file_data FROM jobs WHERE id = 'legacy-job'"
                )).one(), (None, None))
                connection.execute(text("UPDATE jobs SET torrent_file_data = :data"), {"data": b"original metadata"})
            upgrade_schema(engine)
            with engine.connect() as connection:
                self.assertEqual(connection.execute(text("SELECT torrent_file_data FROM jobs")).scalar_one(), b"original metadata")
            engine.dispose()


if __name__ == "__main__":
    unittest.main()
