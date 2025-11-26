from peewee import *
import os
import sys

# Try to import pysqlcipher3, fall back to sqlite3 if not available (for dev/testing)
try:
    from pysqlcipher3 import dbapi2 as sqlite3
except ImportError:
    import sqlite3

# Database configuration
DB_PATH = os.path.join(os.path.dirname(__file__), 'auth.db')
DB_PASSWORD = os.environ.get('DB_PASSWORD', 'secure_password_placeholder') # In prod, this should be injected securely

# Custom Database class to handle SQLCipher encryption
class EncryptedDatabase(SqliteDatabase):
    def _connect(self):
        conn = super()._connect()
        # If using pysqlcipher3, we can set the key. 
        # If standard sqlite3 is used (fallback), this pragma might fail or do nothing, 
        # but it allows us to proceed in dev environments without the specific lib.
        try:
            conn.execute(f"PRAGMA key = '{DB_PASSWORD}'")
        except Exception as e:
            print(f"Warning: Could not set encryption key: {e}", file=sys.stderr)
        return conn

db = EncryptedDatabase(DB_PATH)
