import sqlite3
from pathlib import Path

# Store the database in the project folder
DATABASE = Path(__file__).resolve().parent / "sentinel.db"


def get_db():
    """Open a connection to the SQLite database."""
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    """Create the tables if they do not already exist."""
    with get_db() as db:

        # User accounts
        db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                is_active INTEGER NOT NULL DEFAULT 1
            )
        """)

        # Password reset tokens
        db.execute("""
            CREATE TABLE IF NOT EXISTS password_reset_tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                expires_at TEXT NOT NULL,
                used INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id)
            )
        """)

        # Login history and risk signals
        db.execute("""
            CREATE TABLE IF NOT EXISTS login_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                email TEXT,
                event_type TEXT NOT NULL,
                risk_score REAL,
                risk_level TEXT,
                ip_address TEXT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id)
            )
        """)

        # OTP verification records
        db.execute("""
            CREATE TABLE IF NOT EXISTS otp_codes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                code_hash TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                used INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id)
            )
        """)

        # Behaviour samples: one row per password-verified login attempt.
        # This is the dataset the ML models learn from.
        #   outcome: pending | allowed | otp_required | otp_passed
        #   label:   0 = confirmed legitimate, 1 = confirmed attack, NULL = unknown
        # Columns for later phases (ml_score, model_used, reasons) are
        # created now so we never need to alter the table.
        db.execute("""
            CREATE TABLE IF NOT EXISTS behaviour_samples (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                login_hour INTEGER,
                typing_speed REAL,
                mouse_speed REAL,
                is_new_ip INTEGER,
                is_new_device INTEGER,
                failed_recent INTEGER,
                hours_since_last REAL,
                device_hash TEXT,
                device_label TEXT,
                risk_score REAL,
                risk_level TEXT,
                ml_score REAL,
                model_used TEXT,
                reasons TEXT,
                outcome TEXT NOT NULL DEFAULT 'pending',
                label INTEGER,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id)
            )
        """)


if __name__ == "__main__":
    init_db()
    print(f"Database initialized at: {DATABASE}")