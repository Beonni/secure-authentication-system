import sqlite3
from getpass import getpass

from database import init_db, get_db_connection
from security import hash_password


def create_admin():

    init_db()

    username = "admin"
    email = "admin@example.com"

    password = getpass("Enter admin password: ")
    confirm_password = getpass("Confirm admin password: ")

    if not 12 <= len(password) <= 128:
        print("Password must contain 12-128 characters.")
        return

    if password != confirm_password:
        print("Passwords do not match.")
        return

    conn = get_db_connection()

    try:

        conn.execute("""
            INSERT INTO Users
            (username, email, password_hash, role)
            VALUES (?, ?, ?, ?)
        """, (
            username,
            email,
            hash_password(password),
            "Admin"
        ))

        conn.commit()

        print("Admin account created successfully.")
        print("Username:", username)
        print("Email:", email)
        print("Role: Admin")

    except sqlite3.IntegrityError:

        conn.rollback()

        print("Username or email already exists.")

    finally:

        conn.close()


if __name__ == "__main__":
    create_admin()