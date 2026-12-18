import os
import secrets
import sqlite3
import re

from pathlib import Path
from datetime import datetime, timedelta, timezone

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    flash,
    session
)

from flask_wtf.csrf import CSRFProtect

from database import init_db, get_db_connection
from security import hash_password, verify_password


# ==========================================
# APPLICATION CONFIGURATION
# ==========================================

app = Flask(__name__)

secret_path = Path(app.instance_path) / "secret_key"
secret_path.parent.mkdir(parents=True, exist_ok=True)

if not secret_path.exists():
    secret_path.write_text(secrets.token_hex(32))
    secret_path.chmod(0o600)

app.config["SECRET_KEY"] = (
    os.environ.get("SECRET_KEY")
    or secret_path.read_text().strip()
)

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = True
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024

CSRFProtect(app)

init_db()


# ==========================================
# ACCOUNT LOCKOUT CONFIGURATION
# ==========================================

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 15

DUMMY_PASSWORD_HASH = hash_password(
    secrets.token_hex(32)
)


# ==========================================
# HOME PAGE
# ==========================================

@app.route("/")
def index():

    if "user_id" in session:
        return redirect(url_for("dashboard"))

    return redirect(url_for("login"))


# ==========================================
# USER REGISTRATION
# ==========================================

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        username = request.form.get(
            "username", ""
        ).strip()

        email = request.form.get(
            "email", ""
        ).strip().lower()

        password = request.form.get(
            "password", ""
        )

        confirm_password = request.form.get(
            "confirm_password", ""
        )

        if not re.fullmatch(
            r"[A-Za-z0-9_]{3,30}", username
        ):
            flash(
                "Username must contain 3-30 letters, "
                "numbers or underscores.",
                "error"
            )
            return render_template("register.html")

        if len(email) > 254 or not re.fullmatch(
            r"[^@\s]+@[^@\s]+\.[^@\s]+", email
        ):
            flash(
                "Please enter a valid email.",
                "error"
            )
            return render_template("register.html")

        if not 12 <= len(password) <= 128:
            flash(
                "Password must contain 12-128 characters.",
                "error"
            )
            return render_template("register.html")

        if password != confirm_password:
            flash(
                "Passwords do not match.",
                "error"
            )
            return render_template("register.html")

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
                "User"
            ))

            conn.commit()

            flash(
                "Registration successful!",
                "success"
            )

            return redirect(url_for("login"))

        except sqlite3.IntegrityError:

            conn.rollback()

            flash(
                "Username or email already exists.",
                "error"
            )

        finally:

            conn.close()

    return render_template("register.html")


# ==========================================
# USER LOGIN AND ACCOUNT LOCKOUT
# ==========================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if "user_id" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":

        username = request.form.get(
            "username", ""
        ).strip()

        password = request.form.get(
            "password", ""
        )

        if not 3 <= len(username) <= 30:
            flash(
                "Invalid username or password.",
                "error"
            )
            return render_template("login.html")

        if not 1 <= len(password) <= 128:
            flash(
                "Invalid username or password.",
                "error"
            )
            return render_template("login.html")

        conn = get_db_connection()

        try:

            conn.execute("BEGIN IMMEDIATE")

            user = conn.execute("""
                SELECT *
                FROM Users
                WHERE username = ?
            """, (username,)).fetchone()

            if user is None:

                conn.rollback()

                verify_password(
                    password,
                    DUMMY_PASSWORD_HASH
                )

                flash(
                    "Invalid username or password.",
                    "error"
                )

                return render_template("login.html")

            now = datetime.now(timezone.utc)

            failed_attempts = user["failed_attempts"]

            # Check whether account is locked
            if user["locked_until"]:

                locked_until = datetime.fromisoformat(
                    user["locked_until"]
                )

                if locked_until.tzinfo is None:

                    locked_until = locked_until.replace(
                        tzinfo=timezone.utc
                    )

                if now < locked_until:

                    conn.rollback()

                    flash(
                        "Account is locked. "
                        "Please try again later.",
                        "error"
                    )

                    return render_template("login.html")

                # Reset expired account lockout
                conn.execute("""
                    UPDATE Users
                    SET failed_attempts = 0,
                        locked_until = NULL
                    WHERE user_id = ?
                """, (user["user_id"],))

                failed_attempts = 0

            # Verify password
            if verify_password(
                password,
                user["password_hash"]
            ):

                conn.execute("""
                    UPDATE Users
                    SET failed_attempts = 0,
                        locked_until = NULL
                    WHERE user_id = ?
                """, (user["user_id"],))

                conn.commit()

                session.clear()

                session["user_id"] = user["user_id"]

                flash(
                    "Login successful!",
                    "success"
                )

                # Redirect according to user role
                if user["role"] == "Admin":

                    return redirect(
                        url_for("admin_dashboard")
                    )

                return redirect(url_for("dashboard"))

            # Incorrect password
            failed_attempts += 1

            if failed_attempts >= MAX_FAILED_ATTEMPTS:

                locked_until = (
                    datetime.now(timezone.utc)
                    + timedelta(minutes=LOCKOUT_MINUTES)
                )

                conn.execute("""
                    UPDATE Users
                    SET failed_attempts = ?,
                        locked_until = ?
                    WHERE user_id = ?
                """, (
                    failed_attempts,
                    locked_until.isoformat(),
                    user["user_id"]
                ))

                conn.commit()

                flash(
                    "Account locked for 15 minutes "
                    "due to 5 failed login attempts.",
                    "error"
                )

            else:

                conn.execute("""
                    UPDATE Users
                    SET failed_attempts = ?
                    WHERE user_id = ?
                """, (
                    failed_attempts,
                    user["user_id"]
                ))

                conn.commit()

                remaining_attempts = (
                    MAX_FAILED_ATTEMPTS
                    - failed_attempts
                )

                flash(
                    "Invalid username or password. "
                    f"Remaining attempts: "
                    f"{remaining_attempts}",
                    "error"
                )

        except sqlite3.Error:

            conn.rollback()

            app.logger.exception(
                "Database error during login"
            )

            flash(
                "Unable to log in. Please try again.",
                "error"
            )

        finally:

            conn.close()

    return render_template("login.html")


# ==========================================
# ROLE-BASED ACCESS CONTROL
# ==========================================

def get_current_user():

    if "user_id" not in session:

        return None

    conn = get_db_connection()

    try:

        return conn.execute("""
            SELECT user_id, username, email, role
            FROM Users
            WHERE user_id = ?
        """, (
            session["user_id"],
        )).fetchone()

    finally:

        conn.close()


# ==========================================
# USER DASHBOARD
# ==========================================

@app.route("/dashboard")
def dashboard():

    user = get_current_user()

    if user is None:

        session.clear()

        flash(
            "Please log in first.",
            "error"
        )

        return redirect(url_for("login"))

    return render_template(
        "dashboard.html",
        user=user
    )


# ==========================================
# ADMIN DASHBOARD
# ==========================================

@app.route("/admin")
def admin_dashboard():

    current_user = get_current_user()

    if current_user is None:

        session.clear()

        flash(
            "Please log in first.",
            "error"
        )

        return redirect(url_for("login"))

    # Check administrator privileges
    if current_user["role"] != "Admin":

        flash(
            "Access denied. "
            "Administrator privileges required.",
            "error"
        )

        return redirect(url_for("dashboard"))

    conn = get_db_connection()

    try:

        users = conn.execute("""
            SELECT user_id,
                   username,
                   email,
                   role,
                   failed_attempts,
                   locked_until
            FROM Users
            ORDER BY user_id
        """).fetchall()

    finally:

        conn.close()

    now = datetime.now(timezone.utc)

    user_list = []

    for row in users:

        account = dict(row)

        account["is_locked"] = False

        if account["locked_until"]:

            locked_until = datetime.fromisoformat(
                account["locked_until"]
            )

            if locked_until.tzinfo is None:

                locked_until = locked_until.replace(
                    tzinfo=timezone.utc
                )

            account["is_locked"] = now < locked_until

        user_list.append(account)

    total_users = len(user_list)

    total_admins = sum(
        1 for user in user_list
        if user["role"] == "Admin"
    )

    total_regular_users = sum(
        1 for user in user_list
        if user["role"] == "User"
    )

    total_locked = sum(
        1 for user in user_list
        if user["is_locked"]
    )

    return render_template(
        "admin.html",
        users=user_list,
        current_user=current_user,
        total_users=total_users,
        total_admins=total_admins,
        total_regular_users=total_regular_users,
        total_locked=total_locked
    )


# ==========================================
# ADMIN ROLE MANAGEMENT
# ==========================================

@app.route(
    "/admin/update_role/<int:user_id>",
    methods=["POST"]
)
def update_role(user_id):

    current_user = get_current_user()

    if current_user is None:

        session.clear()

        flash(
            "Please log in first.",
            "error"
        )

        return redirect(url_for("login"))

    if current_user["role"] != "Admin":

        flash(
            "Access denied. "
            "Administrator privileges required.",
            "error"
        )

        return redirect(url_for("dashboard"))

    new_role = request.form.get("role", "")

    # Validate role
    if new_role not in ("Admin", "User"):

        flash(
            "Invalid role.",
            "error"
        )

        return redirect(url_for("admin_dashboard"))

    # Prevent administrators from changing their own role
    if user_id == current_user["user_id"]:

        flash(
            "You cannot change your own role.",
            "error"
        )

        return redirect(url_for("admin_dashboard"))

    conn = get_db_connection()

    try:

        conn.execute("BEGIN IMMEDIATE")

        # Recheck administrator privileges
        admin = conn.execute("""
            SELECT role
            FROM Users
            WHERE user_id = ?
        """, (
            current_user["user_id"],
        )).fetchone()

        if admin is None or admin["role"] != "Admin":

            conn.rollback()

            flash(
                "Access denied.",
                "error"
            )

            return redirect(url_for("dashboard"))

        target_user = conn.execute("""
            SELECT user_id, username, role
            FROM Users
            WHERE user_id = ?
        """, (user_id,)).fetchone()

        if target_user is None:

            conn.rollback()

            flash(
                "User not found.",
                "error"
            )

            return redirect(url_for("admin_dashboard"))

        # Update user role
        conn.execute("""
            UPDATE Users
            SET role = ?
            WHERE user_id = ?
        """, (
            new_role,
            user_id
        ))

        conn.commit()

        flash(
            "User role updated successfully.",
            "success"
        )

    except sqlite3.Error:

        conn.rollback()

        app.logger.exception(
            "Database error during role update"
        )

        flash(
            "Unable to update user role.",
            "error"
        )

    finally:

        conn.close()

    return redirect(url_for("admin_dashboard"))


# ==========================================
# USER LOGOUT
# ==========================================

@app.route("/logout", methods=["POST"])
def logout():

    session.clear()

    flash(
        "You have been logged out successfully.",
        "success"
    )

    return redirect(url_for("login"))


# ==========================================
# SECURITY HEADERS
# ==========================================

@app.after_request
def security_headers(response):

    response.headers["Cache-Control"] = "no-store"

    response.headers["X-Content-Type-Options"] = "nosniff"

    response.headers["X-Frame-Options"] = "DENY"

    response.headers["Referrer-Policy"] = "same-origin"

    return response


# ==========================================
# START APPLICATION
# ==========================================

if __name__ == "__main__":

    app.run(
        host="0.0.0.0",
        port=5000,
        debug=False
    )