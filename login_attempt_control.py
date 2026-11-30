
import sqlite3
import hashlib
import secrets
import hmac
import logging
import argparse
from datetime import datetime, timedelta
from getpass import getpass

DB_NAME = "login_security.db"
MAX_ATTEMPTS = 5
LOCKOUT_MINUTES = 15


# Configure audit logging
logging.basicConfig(
    filename="security_audit.log",
    level=logging.INFO,
    format="%(asctime)s - %(message)s"
)


def hash_password(password, salt):
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        salt,
        200000
    )


def initialize_database():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY,
            salt BLOB NOT NULL,
            password_hash BLOB NOT NULL,
            failed_attempts INTEGER DEFAULT 0,
            locked_until TEXT
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS login_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT,
            ip_address TEXT,
            status TEXT,
            event_time TEXT
        )
    """)

    # Create demo accounts if they do not exist
    for username, password in [
        ("admin", "Admin@123"),
        ("testuser", "Test@12345")
    ]:
        cursor.execute(
            "SELECT username FROM users WHERE username = ?",
            (username,)
        )

        if cursor.fetchone() is None:
            salt = secrets.token_bytes(16)
            password_hash = hash_password(password, salt)

            cursor.execute("""
                INSERT INTO users
                (username, salt, password_hash)
                VALUES (?, ?, ?)
            """, (username, salt, password_hash))

    conn.commit()
    conn.close()


def record_event(username, ip_address, status):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    event_time = datetime.now().isoformat(timespec="seconds")

    cursor.execute("""
        INSERT INTO login_events
        (username, ip_address, status, event_time)
        VALUES (?, ?, ?, ?)
    """, (username, ip_address, status, event_time))

    conn.commit()
    conn.close()

    logging.info(
        "Username=%s | IP=%s | Status=%s",
        username, ip_address, status
    )


def authenticate(username, password, ip_address):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute("""
        SELECT salt, password_hash, failed_attempts, locked_until
        FROM users WHERE username = ?
    """, (username,))

    user = cursor.fetchone()

    if user is None:
        conn.close()
        record_event(username, ip_address, "UNKNOWN_USER")
        print("Invalid username or password.")
        return

    salt, stored_hash, failed_attempts, locked_until = user
    now = datetime.now()

    # Check account lockout
    if locked_until:
        lock_time = datetime.fromisoformat(locked_until)

        if now < lock_time:
            remaining = int((lock_time - now).total_seconds())
            minutes = remaining // 60
            seconds = remaining % 60

            conn.close()
            record_event(username, ip_address, "LOCKED_ATTEMPT")

            print(
                f"Account locked. Try again in "
                f"{minutes}m {seconds}s."
            )
            return

        # Lockout period has expired
        failed_attempts = 0

    # Verify password
    entered_hash = hash_password(password, salt)

    if hmac.compare_digest(entered_hash, stored_hash):
        cursor.execute("""
            UPDATE users
            SET failed_attempts = 0, locked_until = NULL
            WHERE username = ?
        """, (username,))

        conn.commit()
        conn.close()

        record_event(username, ip_address, "LOGIN_SUCCESS")
        print("Login successful!")
        return

    # Incorrect password
    failed_attempts += 1

    if failed_attempts >= MAX_ATTEMPTS:
        lock_time = now + timedelta(minutes=LOCKOUT_MINUTES)

        cursor.execute("""
            UPDATE users
            SET failed_attempts = ?, locked_until = ?
            WHERE username = ?
        """, (
            failed_attempts,
            lock_time.isoformat(timespec="seconds"),
            username
        ))

        conn.commit()
        conn.close()

        record_event(username, ip_address, "ACCOUNT_LOCKED")
        print("Account locked for 15 minutes!")
        return

    cursor.execute("""
        UPDATE users
        SET failed_attempts = ?, locked_until = NULL
        WHERE username = ?
    """, (failed_attempts, username))

    conn.commit()
    conn.close()

    record_event(username, ip_address, "FAILED_LOGIN")

    print(
        f"Invalid password! "
        f"Failed attempts: {failed_attempts}/{MAX_ATTEMPTS}"
    )


def simulate_brute_force():
    print("\nStarting brute-force simulation...")
    print("Target account: testuser")

    for attempt in range(1, MAX_ATTEMPTS + 1):
        print(f"\nAttempt {attempt}:")
        authenticate(
            "testuser",
            "WrongPassword123",
            "192.168.1.100"
        )

    print("\nSimulation completed.")


def main():
    parser = argparse.ArgumentParser(
        description="Login Attempt Control System"
    )

    parser.add_argument(
        "--simulate",
        action="store_true",
        help="Simulate repeated failed login attempts"
    )

    args = parser.parse_args()

    initialize_database()

    if args.simulate:
        simulate_brute_force()
    else:
        print("\n===== LOGIN ATTEMPT CONTROL SYSTEM =====")

        username = input("Enter username: ")
        password = getpass("Enter password: ")
        ip_address = input("Enter IP address: ")

        authenticate(username, password, ip_address)


if __name__ == "__main__":
    main()
