import os
import tempfile

_database_fd, _database_path = tempfile.mkstemp(prefix="aegis-test-", suffix=".db")
os.close(_database_fd)
os.environ["DATABASE_URL"] = f"sqlite+pysqlite:///{_database_path}"
os.environ["APP_ENV"] = "testing"
os.environ["JWT_SECRET"] = "test-only-signing-key-that-is-at-least-32-bytes"
os.environ["ADMIN_EMAIL"] = "admin@local.invalid"
os.environ["ADMIN_PASSWORD"] = "test-password"
