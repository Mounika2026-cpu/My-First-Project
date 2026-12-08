import os
import json
import hmac
import re
import secrets
import sqlite3
import time
import uuid
from contextlib import contextmanager
from datetime import date
from functools import wraps
from math import isfinite
from pathlib import Path
from urllib.parse import urlsplit

from flask import (
    Flask,
    abort,
    flash,
    redirect,
    render_template,
    request,
    send_from_directory,
    session,
    url_for,
)
from itsdangerous import BadSignature, URLSafeTimedSerializer
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.utils import secure_filename


BASE_DIR = Path(__file__).resolve().parent
PERSISTENT_DATA_DIR = Path("/var/data")
DATA_DIR = PERSISTENT_DATA_DIR if PERSISTENT_DATA_DIR.is_dir() else BASE_DIR
DATABASE = Path(
    os.environ.get("DATABASE_PATH", str(DATA_DIR / "scholarship.db"))
).expanduser()
UPLOAD_FOLDER = Path(
    os.environ.get("UPLOAD_FOLDER", str(DATA_DIR / "uploads"))
).expanduser()
ALLOWED_EXTENSIONS = {"pdf", "jpg", "jpeg"}
MAX_SINGLE_FILE_BYTES = 8 * 1024 * 1024
ADMIN_REGISTRATION_CODE = os.environ.get("ADMIN_REGISTRATION_CODE")
ROLE_VALUES = frozenset({"student", "officer", "hod", "admin"})
SEED_USERS = (
    ("student", "student123", "student", "K. Karthik"),
    ("officer", "officer123", "officer", "Dr. R. Sharma"),
    ("committee", "committee123", "hod", "Prof. S. Rao"),
    ("admin", "admin123", "admin", "System Administrator"),
)
ROLE_LABELS = {
    "student": "Student",
    "officer": "Verification Officer",
    "hod": "Committee / HOD",
    "admin": "Administrator",
}
ROLE_DASHBOARD_ENDPOINTS = {
    "student": "student_dashboard",
    "officer": "officer_dashboard",
    "hod": "hod_dashboard",
    "admin": "admin_dashboard",
}
PASSWORD_RESET_SALT = "scholarship-password-reset"
PASSWORD_RESET_MAX_AGE = 30 * 60

app = Flask(__name__)
APP_ENV = os.environ.get("APP_ENV", "development").strip().lower()
SECRET_KEY = os.environ.get("SECRET_KEY")
if APP_ENV == "production" and (not SECRET_KEY or len(SECRET_KEY) < 32):
    raise RuntimeError(
        "Production requires a SECRET_KEY with at least 32 characters."
    )
app.config["SECRET_KEY"] = SECRET_KEY or os.urandom(32)
app.config["DEBUG"] = APP_ENV != "production"
app.config["MAX_CONTENT_LENGTH"] = 25 * 1024 * 1024
app.config["UPLOAD_FOLDER"] = str(UPLOAD_FOLDER)


@app.context_processor
def provide_academic_year():
    today = date.today()
    start_year = today.year if today.month >= 4 else today.year - 1
    return {"academic_year": f"{start_year}-{str(start_year + 1)[-2:]}"}


@contextmanager
def get_db():
    DATABASE.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    try:
        with connection:
            yield connection
    finally:
        connection.close()


def migrate_users(connection):
    schema = connection.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'users'"
    ).fetchone()
    schema_sql = schema["sql"].lower() if schema else ""
    if (
        schema
        and all(f"'{role}'" in schema_sql for role in ROLE_VALUES)
        and "email text not null unique" in schema_sql
        and "phone text not null" in schema_sql
    ):
        return

    role_aliases = {
        "student": "student",
        "officer": "officer",
        "committee": "hod",
        "committee/hod": "hod",
        "committee / hod": "hod",
        "hod": "hod",
        "admin": "admin",
        "administrator": "admin",
    }
    columns = {
        row["name"] for row in connection.execute("PRAGMA table_info(users)")
    }
    users = connection.execute("SELECT * FROM users").fetchall()
    unknown_roles = sorted(
        {
            str(user["role"])
            for user in users
            if str(user["role"]).strip().lower() not in role_aliases
        }
    )
    if unknown_roles:
        raise ValueError(
            "Cannot migrate unknown user roles: " + ", ".join(unknown_roles)
        )

    used_emails = set()
    migrated_users = []
    for user in users:
        legacy_email = (
            str(user["email"]).strip().lower()
            if "email" in columns and user["email"]
            else str(user["username"]).strip().lower()
        )
        if not legacy_email or "@" not in legacy_email or legacy_email in used_emails:
            legacy_email = f"legacy-{user['id']}@legacy.invalid"
        used_emails.add(legacy_email)
        phone = (
            str(user["phone"]).strip()
            if "phone" in columns and user["phone"]
            else "Not provided"
        )
        migrated_users.append(
            (
                user["id"],
                user["username"],
                legacy_email,
                phone,
                user["password_hash"],
                role_aliases[str(user["role"]).strip().lower()],
                user["full_name"],
            )
        )

    connection.execute("PRAGMA foreign_keys = OFF")
    try:
        connection.execute("BEGIN IMMEDIATE")
        connection.execute("DROP TABLE IF EXISTS users_role_migration")
        connection.execute(
            """
            CREATE TABLE users_role_migration (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                email TEXT NOT NULL UNIQUE,
                phone TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role IN ('student', 'officer', 'hod', 'admin')),
                full_name TEXT NOT NULL
            )
            """
        )
        connection.executemany(
            """
            INSERT INTO users_role_migration
                (id, username, email, phone, password_hash, role, full_name)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            migrated_users,
        )
        connection.execute("DROP TABLE users")
        connection.execute("ALTER TABLE users_role_migration RENAME TO users")
        connection.commit()
    except sqlite3.Error:
        connection.rollback()
        raise
    finally:
        connection.execute("PRAGMA foreign_keys = ON")


def password_reset_serializer():
    return URLSafeTimedSerializer(
        app.config["SECRET_KEY"],
        salt=PASSWORD_RESET_SALT,
    )


def load_password_reset_token(token):
    try:
        payload = password_reset_serializer().loads(
            token,
            max_age=PASSWORD_RESET_MAX_AGE,
        )
    except BadSignature:
        return None
    if (
        not isinstance(payload, dict)
        or type(payload.get("user_id")) is not int
        or not isinstance(payload.get("token_id"), str)
        or not payload["token_id"]
    ):
        return None
    return payload


def migrate_application_columns(connection):
    existing = {
        row["name"]
        for row in connection.execute("PRAGMA table_info(applications)").fetchall()
    }
    columns = {
        "date_of_birth": "TEXT",
        "mobile_number": "TEXT",
        "email_id": "TEXT",
        "college_name": "TEXT",
        "course_and_branch": "TEXT",
        "current_year_semester": "TEXT",
        "tenth_percentage": "REAL",
        "intermediate_percentage": "REAL",
        "previous_cgpa": "REAL",
        "bank_account_number": "TEXT",
        "ifsc_code": "TEXT",
        "account_holder_name": "TEXT",
        "bank_name": "TEXT",
        "branch_name": "TEXT",
        "account_number": "TEXT",
        "extra_details": "TEXT NOT NULL DEFAULT '{}'",
        "marksheets_name": "TEXT",
        "marksheets_original_name": "TEXT",
        "college_id_name": "TEXT",
        "college_id_original_name": "TEXT",
        "income_certificate_name": "TEXT",
        "income_certificate_original_name": "TEXT",
        "photograph_name": "TEXT",
        "photograph_original_name": "TEXT",
    }
    for name, data_type in columns.items():
        if name not in existing:
            connection.execute(
                f"ALTER TABLE applications ADD COLUMN {name} {data_type}"
            )


def init_db():
    os.makedirs(UPLOAD_FOLDER, exist_ok=True)
    with get_db() as connection:
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                email TEXT NOT NULL UNIQUE,
                phone TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role IN ('student', 'officer', 'hod', 'admin')),
                full_name TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS schemes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                description TEXT NOT NULL,
                minimum_percentage REAL NOT NULL,
                income_limit REAL NOT NULL,
                amount REAL NOT NULL,
                deadline TEXT NOT NULL,
                active INTEGER NOT NULL DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS applications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                student_id INTEGER NOT NULL REFERENCES users(id),
                student_name TEXT NOT NULL,
                roll_number TEXT NOT NULL,
                course TEXT NOT NULL,
                scheme_id INTEGER NOT NULL REFERENCES schemes(id),
                marks_obtained REAL NOT NULL,
                total_marks REAL NOT NULL,
                eligibility_percentage REAL NOT NULL,
                family_income REAL NOT NULL,
                document_name TEXT,
                document_original_name TEXT,
                submitted_on TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'Submitted',
                officer_remarks TEXT NOT NULL DEFAULT '',
                committee_decision TEXT NOT NULL DEFAULT '',
                sanctioned_amount REAL NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS application_documents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                application_id INTEGER NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
                document_type TEXT NOT NULL,
                document_label TEXT NOT NULL,
                stored_name TEXT NOT NULL,
                original_name TEXT NOT NULL
            );
            """
        )
        migrate_users(connection)
        migrate_application_columns(connection)
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS password_reset_tokens (
                token_id TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                created_at INTEGER NOT NULL,
                used_at INTEGER
            )
            """
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS password_reset_tokens_user_id "
            "ON password_reset_tokens (user_id)"
        )

        connection.executemany(
            "INSERT OR IGNORE INTO users "
            "(username, email, phone, password_hash, role, full_name) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            [
                (
                    username,
                    f"{username}@legacy.invalid",
                    "Not provided",
                    generate_password_hash(password),
                    role,
                    name,
                )
                for username, password, role, name in SEED_USERS
            ],
        )

        default_schemes = (
            (
                "Merit Scholarship",
                "Awarded to students scoring 75% and above in academics.",
                75,
                500000,
                20000,
                "2027-03-31",
            ),
            (
                "Need-Based Scholarship",
                "Financial assistance for economically weaker students.",
                60,
                250000,
                15000,
                "2027-04-15",
            ),
            (
                "Technical Excellence Grant",
                "For students with strong academic standing in technical courses.",
                80,
                400000,
                25000,
                "2027-05-01",
            ),
        )
        for scheme in default_schemes:
            exists = connection.execute(
                "SELECT 1 FROM schemes WHERE name = ?", (scheme[0],)
            ).fetchone()
            if exists is None:
                connection.execute(
                    """
                    INSERT INTO schemes
                        (name, description, minimum_percentage, income_limit, amount, deadline)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    scheme,
                )

        sample_exists = connection.execute(
            "SELECT 1 FROM applications WHERE roll_number = ?",
            ("2025DAMBT11854",),
        ).fetchone()
        if sample_exists is None:
            student = connection.execute(
                "SELECT id FROM users WHERE username = 'student'"
            ).fetchone()
            merit_scheme = connection.execute(
                "SELECT id FROM schemes WHERE name = 'Merit Scholarship'"
            ).fetchone()
            connection.execute(
                """
                INSERT INTO applications (
                    student_id, student_name, roll_number, course, scheme_id,
                    marks_obtained, total_marks, eligibility_percentage, family_income,
                    submitted_on, status, officer_remarks, committee_decision,
                    sanctioned_amount
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    student["id"],
                    "K. Karthik",
                    "2025DAMBT11854",
                    "CSM-23",
                    merit_scheme["id"],
                    450,
                    500,
                    90,
                    180000,
                    date.today().isoformat(),
                    "Approved",
                    "All documents verified and marks confirmed.",
                    "Approved by Committee",
                    20000,
                ),
            )


def login_required(view):
    @wraps(view)
    def wrapped_view(*args, **kwargs):
        role = session.get("role", "")
        normalized_role = role.strip().lower() if isinstance(role, str) else ""
        if (
            session.get("user_id") is None
            or not session.get("username")
            or normalized_role not in ROLE_VALUES
        ):
            session.clear()
            return redirect(url_for("login"))
        session["role"] = normalized_role
        return view(*args, **kwargs)

    return wrapped_view


def role_required(*allowed_roles):
    allowed = {role.strip().lower() for role in allowed_roles}

    def decorator(view):
        @wraps(view)
        def wrapped_view(*args, **kwargs):
            if session.get("user_id") is None or not session.get("username"):
                session.clear()
                return redirect(url_for("login"))
            role = session.get("role", "")
            normalized_role = role.strip().lower() if isinstance(role, str) else ""
            if normalized_role not in ROLE_VALUES:
                session.clear()
                return redirect(url_for("login"))
            session["role"] = normalized_role
            if normalized_role not in allowed:
                flash("Access denied: unauthorized role", "danger")
                return redirect(url_for(ROLE_DASHBOARD_ENDPOINTS[normalized_role]))
            return view(*args, **kwargs)

        return wrapped_view

    return decorator


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def validate_uploaded_file(file_storage):
    if not file_storage or not file_storage.filename:
        return False, "No file selected."

    filename = secure_filename(file_storage.filename)
    if not allowed_file(filename):
        return False, "Only PDF, JPG, or JPEG files are allowed."

    file_storage.stream.seek(0, os.SEEK_END)
    size = file_storage.stream.tell()
    file_storage.stream.seek(0)
    if size > MAX_SINGLE_FILE_BYTES:
        return False, "Each file must be no larger than 8 MB."

    header = file_storage.stream.read(4)
    file_storage.stream.seek(0)
    extension = filename.rsplit(".", 1)[1].lower()
    if extension == "pdf" and not header.startswith(b"%PDF"):
        return False, "Invalid file content. Upload a genuine PDF file."
    if extension in {"jpg", "jpeg"} and not header.startswith(b"\xff\xd8\xff"):
        return False, "Invalid file content. Upload a genuine JPG or JPEG file."

    return True, filename


def scholarship_category(scheme_name):
    name = scheme_name.casefold()
    if "need" in name or "income" in name or "financial aid" in name:
        return "need_based"
    if "sports" in name or "technical" in name:
        return "sports_technical"
    return "merit"


def fetch_applications(connection, role):
    query = """
        SELECT a.*, s.name AS scheme_name, s.amount AS scheme_amount,
               s.minimum_percentage, s.income_limit
        FROM applications AS a
        JOIN schemes AS s ON s.id = a.scheme_id
    """
    parameters = ()
    if role == "student":
        query += " WHERE a.student_id = ?"
        parameters = (session["user_id"],)
    elif role == "officer":
        query += " WHERE a.status IN ('Submitted', 'Under Verification')"
    elif role == "hod":
        query += " WHERE a.status = 'Forwarded to Committee'"
    query += " ORDER BY a.id DESC"
    applications = []
    for row in connection.execute(query, parameters).fetchall():
        application = dict(row)
        application["extra_details"] = json.loads(
            application.get("extra_details") or "{}"
        )
        application["documents"] = connection.execute(
            """
            SELECT id, document_type, document_label, original_name
            FROM application_documents
            WHERE application_id = ?
            ORDER BY id
            """,
            (application["id"],),
        ).fetchall()
        applications.append(application)
    return applications


@app.route("/")
def home():
    return render_template("index.html", page="home")


@app.route("/schemes")
def schemes_page():
    with get_db() as connection:
        schemes = connection.execute(
            "SELECT * FROM schemes WHERE active = 1 ORDER BY deadline"
        ).fetchall()
    return render_template(
        "index.html",
        page="schemes",
        schemes=schemes,
    )


@app.route("/login", methods=["GET", "POST"])
def login():
    wrong_password = False
    if request.method == "POST":
        session.clear()
        identifier = request.form.get(
            "identifier", request.form.get("username", "")
        ).strip().lower()
        password = request.form.get("password", "")
        if not identifier or not password:
            wrong_password = True
            flash("Both username/email and password are required.", "danger")
            return render_template(
                "index.html",
                page="login",
                wrong_password=wrong_password,
            )

        with get_db() as connection:
            user = connection.execute(
                """
                SELECT * FROM users
                WHERE lower(email) = ? OR lower(username) = ?
                ORDER BY CASE WHEN lower(email) = ? THEN 0 ELSE 1 END
                LIMIT 1
                """,
                (identifier, identifier, identifier),
            ).fetchone()

        # Never establish a session unless the submitted password matches this account's stored hash.
        password_matches = bool(
            user
            and user["password_hash"]
            and check_password_hash(user["password_hash"], password)
        )
        if not password_matches:
            # Do not fall back to another user or set a user_id after failed verification.
            wrong_password = True
            flash(
                "Login failed: the entered username/email and password must match the registered account credentials.",
                "danger",
            )
            return render_template(
                "index.html",
                page="login",
                wrong_password=wrong_password,
            )

        if user["role"].strip().lower() not in ROLE_VALUES:
            wrong_password = True
            flash(
                "Login failed: the entered username/email and password must match the registered account credentials.",
                "danger",
            )
            return render_template(
                "index.html",
                page="login",
                wrong_password=wrong_password,
            )

        start_session(user)
        return redirect(url_for(ROLE_DASHBOARD_ENDPOINTS[session["role"]]))
    return render_template(
        "index.html",
        page="login",
        wrong_password=wrong_password,
    )


def start_session(user):
    session.clear()
    role = user["role"].strip().lower()
    session["user_id"] = user["id"]
    session["username"] = user["username"]
    session["role"] = role
    session["role_label"] = ROLE_LABELS[role]
    session["full_name"] = user["full_name"]


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "GET":
        return render_template(
            "index.html",
            page="register",
            admin_registration_enabled=bool(ADMIN_REGISTRATION_CODE),
        )

    full_name = request.form.get("full_name", "").strip()
    username = request.form.get("username", "").strip()
    email = request.form.get("email", "").strip().lower()
    phone = request.form.get("phone", "").strip()
    password = request.form.get("password", "")
    role = request.form.get("role", "").strip().lower()
    if role not in ROLE_VALUES:
        flash("Choose a valid account role.", "danger")
        return redirect(url_for("register"))
    if role == "admin" and (
        not ADMIN_REGISTRATION_CODE
        or not hmac.compare_digest(
            request.form.get("admin_registration_code", ""),
            ADMIN_REGISTRATION_CODE,
        )
    ):
        flash(
            "Admin registration requires a valid administrator invite code.",
            "danger",
        )
        return redirect(url_for("register"))
    if (
        not full_name
        or not username
        or not email
        or not phone
        or not password
        or len(full_name) > 120
        or len(username) > 80
        or len(email) > 254
        or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email)
        or len(phone) > 32
        or len(password) < 8
    ):
        flash(
            "Complete all fields with a valid email, choose a valid role, and use a password of at least 8 characters.",
            "danger",
        )
        return redirect(url_for("register"))
    try:
        with get_db() as connection:
            existing_email = connection.execute(
                "SELECT 1 FROM users WHERE lower(email) = ?", (email,)
            ).fetchone()
            if existing_email:
                flash("That email address is already registered.", "danger")
                return redirect(url_for("register"))
            cursor = connection.execute(
                "INSERT INTO users "
                "(username, email, phone, password_hash, role, full_name) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    username,
                    email,
                    phone,
                    generate_password_hash(password),
                    role,
                    full_name,
                ),
            )
            user = connection.execute(
                "SELECT * FROM users WHERE id = ?", (cursor.lastrowid,)
            ).fetchone()
    except sqlite3.IntegrityError:
        flash("That username or email is already in use.", "danger")
        return redirect(url_for("register"))
    start_session(user)
    flash("Your account has been created.", "success")
    return redirect(url_for(ROLE_DASHBOARD_ENDPOINTS[role]))


@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "GET":
        return render_template("index.html", page="forgot_password")

    email = request.form.get("email", "").strip().lower()
    phone = request.form.get("phone", "").strip()
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        flash("Enter a valid email address.", "danger")
        return redirect(url_for("forgot_password"))

    now = int(time.time())
    token_id = secrets.token_urlsafe(32)
    with get_db() as connection:
        connection.execute(
            "DELETE FROM password_reset_tokens WHERE created_at < ? OR used_at IS NOT NULL",
            (now - PASSWORD_RESET_MAX_AGE,),
        )
        if phone:
            user = connection.execute(
                "SELECT id FROM users WHERE lower(email) = ? AND phone = ?",
                (email, phone),
            ).fetchone()
        else:
            user = connection.execute(
                "SELECT id FROM users WHERE lower(email) = ?", (email,)
            ).fetchone()
        if user:
            connection.execute(
                "DELETE FROM password_reset_tokens WHERE user_id = ?",
                (user["id"],),
            )
            connection.execute(
                """
                INSERT INTO password_reset_tokens (token_id, user_id, created_at)
                VALUES (?, ?, ?)
                """,
                (token_id, user["id"], now),
            )

    token = password_reset_serializer().dumps(
        {"user_id": user["id"] if user else 0, "token_id": token_id}
    )
    reset_url = url_for("reset_password", token=token)
    return render_template(
        "index.html",
        page="forgot_password",
        reset_url=reset_url,
    )


@app.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):
    payload = load_password_reset_token(token)
    if payload is None:
        flash("This password reset link is invalid or has expired.", "danger")
        return redirect(url_for("forgot_password"))

    with get_db() as connection:
        reset_token = connection.execute(
            """
            SELECT token_id FROM password_reset_tokens
            WHERE token_id = ? AND user_id = ? AND used_at IS NULL
            """,
            (payload["token_id"], payload["user_id"]),
        ).fetchone()
    if reset_token is None:
        flash("This password reset link is invalid or has expired.", "danger")
        return redirect(url_for("forgot_password"))

    if request.method == "GET":
        return render_template(
            "index.html",
            page="reset_password",
            token=token,
        )

    password = request.form.get("password", "")
    confirm_password = request.form.get("confirm_password", "")
    if len(password) < 8 or password != confirm_password:
        flash(
            "Passwords must match and contain at least 8 characters.",
            "danger",
        )
        return render_template(
            "index.html",
            page="reset_password",
            token=token,
        )

    now = int(time.time())
    with get_db() as connection:
        result = connection.execute(
            """
            UPDATE password_reset_tokens SET used_at = ?
            WHERE token_id = ? AND user_id = ? AND used_at IS NULL
            """,
            (now, payload["token_id"], payload["user_id"]),
        )
        if result.rowcount != 1:
            flash("This password reset link is invalid or has expired.", "danger")
            return redirect(url_for("forgot_password"))
        connection.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (generate_password_hash(password), payload["user_id"]),
        )

    flash("Your password has been reset. Please sign in with your new password.", "success")
    return redirect(url_for("login"))


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    return redirect(url_for(ROLE_DASHBOARD_ENDPOINTS[session["role"]]))


def render_role_dashboard():
    role = session["role"]
    with get_db() as connection:
        schemes = connection.execute(
            "SELECT * FROM schemes WHERE active = 1 ORDER BY deadline"
        ).fetchall()
        applications = fetch_applications(connection, role)
        if role == "student":
            all_applications = connection.execute(
                "SELECT status, sanctioned_amount FROM applications WHERE student_id = ?",
                (session["user_id"],),
            ).fetchall()
        else:
            all_applications = connection.execute(
                "SELECT status, sanctioned_amount FROM applications"
            ).fetchall()

    stats = {
        "total": len(all_applications),
        "pending": sum(
            row["status"]
            in (
                "Submitted",
                "Under Verification",
                "Forwarded to Committee",
                "Clarification Required",
            )
            for row in all_applications
        ),
        "approved": sum(
            row["status"] in ("Approved", "Sanctioned") for row in all_applications
        ),
        "sanctioned": sum(row["sanctioned_amount"] for row in all_applications),
    }
    return render_template(
        "index.html",
        page="dashboard",
        role=role,
        role_label=session["role_label"],
        full_name=session["full_name"],
        schemes=schemes,
        applications=applications,
        stats=stats,
    )


@app.route("/student/dashboard")
@role_required("student")
def student_dashboard():
    return render_role_dashboard()


@app.route("/officer/dashboard")
@role_required("officer")
def officer_dashboard():
    return render_role_dashboard()


@app.route("/hod/dashboard")
@role_required("hod")
def hod_dashboard():
    return render_role_dashboard()


@app.route("/admin/dashboard")
@role_required("admin")
def admin_dashboard():
    return render_role_dashboard()


@app.route("/my-applications")
@role_required("student")
def my_applications():
    with get_db() as connection:
        applications = connection.execute(
            """
            SELECT a.id, a.submitted_on, a.status, a.officer_remarks,
                   s.name AS scheme_name
            FROM applications AS a
            JOIN schemes AS s ON s.id = a.scheme_id
            WHERE a.student_id = ?
            ORDER BY a.id DESC
            """,
            (session["user_id"],),
        ).fetchall()
    return render_template(
        "index.html",
        page="my_applications",
        applications=applications,
    )


@app.route("/apply/<int:scheme_id>")
@role_required("student")
def application_form(scheme_id):
    with get_db() as connection:
        scheme = connection.execute(
            "SELECT * FROM schemes WHERE id = ? AND active = 1", (scheme_id,)
        ).fetchone()
    if scheme is None:
        abort(404)
    return render_template(
        "index.html",
        page="apply",
        selected_scheme=scheme,
        scholarship_category=scholarship_category(scheme["name"]),
    )


@app.route("/apply", methods=["POST"])
@app.route("/apply/<int:scheme_id>", methods=["POST"])
@role_required("student")
def apply_scholarship(scheme_id=None):
    if scheme_id is None:
        try:
            scheme_id = int(request.form["scheme_id"])
        except (KeyError, ValueError):
            flash("Select an active scholarship scheme.", "danger")
            return redirect(url_for("dashboard"))

    with get_db() as connection:
        scheme = connection.execute(
            "SELECT * FROM schemes WHERE id = ? AND active = 1", (scheme_id,)
        ).fetchone()
    if scheme is None:
        flash("Select an active scholarship scheme.", "danger")
        return redirect(url_for("dashboard"))
    form_url = url_for("application_form", scheme_id=scheme_id)
    category = scholarship_category(scheme["name"])

    def required_text(field_name):
        value = request.form.get(field_name, "").strip()
        if not value:
            raise ValueError
        return value

    try:
        student_name = required_text("student_name")
        roll_number = required_text("roll_number")
        date_of_birth = required_text("date_of_birth")
        date.fromisoformat(date_of_birth)
        mobile_number = required_text("mobile_number")
        email_id = required_text("email_id")
        college_name = required_text("college_name")
        course_and_branch = required_text("course_and_branch")
        current_year_semester = required_text("current_year_semester")
        account_holder_name = required_text("account_holder_name")
        bank_name = required_text("bank_name")
        branch_name = required_text("branch_name")
        account_number = required_text("account_number")
        ifsc_code = required_text("ifsc_code").upper()
    except (ValueError, TypeError):
        flash("Enter valid values in all required application fields.", "danger")
        return redirect(form_url)

    if not re.fullmatch(r"[6-9][0-9]{9}", mobile_number):
        flash("Enter a valid 10-digit Indian mobile number.", "danger")
        return redirect(form_url)
    if not re.fullmatch(r"[A-Za-z]{4}0[A-Z0-9]{6}", ifsc_code):
        flash("Enter a valid 11-character IFSC code.", "danger")
        return redirect(form_url)
    if not re.fullmatch(r"[0-9]{10,16}", account_number):
        flash("Enter a valid bank account number.", "danger")
        return redirect(form_url)
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email_id):
        flash("Enter a valid email address.", "danger")
        return redirect(form_url)

    extra_fields = {}
    family_income = 0.0
    percentage = 0.0
    previous_cgpa = None
    if category == "merit":
        score_type = request.form.get("previous_score_type", "")
        try:
            previous_score = float(request.form["previous_score"])
            board_university = required_text("board_university")
            passing_year = int(request.form["passing_year"])
            academic_achievements = required_text("academic_achievements")
        except (KeyError, ValueError):
            flash("Complete all merit scholarship academic details.", "danger")
            return redirect(form_url)
        score_limit = 10 if score_type == "cgpa" else 100
        if (
            score_type not in {"cgpa", "percentage"}
            or not isfinite(previous_score)
            or not 0 <= previous_score <= score_limit
            or not 1950 <= passing_year <= date.today().year + 1
        ):
            flash("Enter a valid previous score and passing year.", "danger")
            return redirect(form_url)
        percentage = round(
            previous_score * 10 if score_type == "cgpa" else previous_score,
            2,
        )
        previous_cgpa = previous_score if score_type == "cgpa" else None
        extra_fields = {
            "Previous score type": score_type.upper(),
            "Previous CGPA/Percentage": previous_score,
            "Board/University": board_university,
            "Passing year": passing_year,
            "Academic rank/achievements": academic_achievements,
        }
    elif category == "need_based":
        try:
            family_income = float(request.form["family_income"])
            income_certificate_number = required_text("income_certificate_number")
            guardian_occupation = required_text("guardian_occupation")
        except (KeyError, ValueError):
            flash("Complete all need-based scholarship details.", "danger")
            return redirect(form_url)
        if not isfinite(family_income) or family_income < 0:
            flash("Enter a valid annual family income.", "danger")
            return redirect(form_url)
        extra_fields = {
            "Annual family income": family_income,
            "Income certificate number": income_certificate_number,
            "Guardian occupation": guardian_occupation,
        }
    else:
        try:
            event_name = required_text("event_name")
            event_level = request.form["event_level"]
            achievement_rank = required_text("achievement_rank")
        except (KeyError, ValueError):
            flash("Complete all sports/technical scholarship details.", "danger")
            return redirect(form_url)
        if event_level not in {"University", "State", "National"}:
            flash("Select a valid event level.", "danger")
            return redirect(form_url)
        extra_fields = {
            "Event/competition name": event_name,
            "Level": event_level,
            "Achievement/rank": achievement_rank,
        }

    required_uploads = {
        "merit": (
            ("marks_memo", "Marks Memo"),
            ("college_id_bonafide", "College ID / Bonafide"),
            ("bank_passbook", "Bank Passbook"),
        ),
        "need_based": (
            ("income_certificate", "Income Certificate"),
            ("ration_id_card", "Ration / ID Card"),
            ("bank_passbook", "Bank Passbook"),
        ),
        "sports_technical": (
            ("participation_certificate", "Participation / Merit Certificate"),
            ("college_id_card", "College ID"),
            ("bank_passbook", "Bank Passbook"),
        ),
    }[category]
    allowed_upload_fields = {field_name for field_name, _ in required_uploads}
    for field_name in request.files:
        if field_name not in allowed_upload_fields and any(
            upload.filename for upload in request.files.getlist(field_name)
        ):
            flash("This scholarship does not accept that document type.", "danger")
            return redirect(form_url)

    validated_uploads = []
    for field_name, label in required_uploads:
        uploads = [
            upload
            for upload in request.files.getlist(field_name)
            if upload.filename
        ]
        if not uploads:
            flash(f"Upload the required document: {label}.", "danger")
            return redirect(form_url)
        for upload in uploads:
            valid, result = validate_uploaded_file(upload)
            if not valid:
                flash(result, "danger")
                return redirect(form_url)
            validated_uploads.append((field_name, label, upload, result))

    stored_documents = []
    stored_names_to_cleanup = []
    os.makedirs(UPLOAD_FOLDER, exist_ok=True)
    try:
        for field_name, label, upload, safe_filename in validated_uploads:
            stored_name = f"{uuid.uuid4().hex}_{safe_filename}"
            stored_names_to_cleanup.append(stored_name)
            upload.save(UPLOAD_FOLDER / stored_name)
            stored_documents.append(
                (field_name, label, stored_name, safe_filename)
            )
    except OSError:
        for stored_name in stored_names_to_cleanup:
            (UPLOAD_FOLDER / stored_name).unlink(missing_ok=True)
        flash("Could not save an uploaded document. Please try again.", "danger")
        return redirect(form_url)

    extra_details = json.dumps(
        {
            "category": category,
            "fields": extra_fields,
        },
        ensure_ascii=False,
    )
    try:
        with get_db() as connection:
            cursor = connection.execute(
                """
                INSERT INTO applications (
                    student_id, student_name, roll_number, course, scheme_id,
                    marks_obtained, total_marks, eligibility_percentage, family_income,
                    submitted_on, date_of_birth, mobile_number, email_id,
                    college_name, course_and_branch, current_year_semester,
                    previous_cgpa, bank_account_number, ifsc_code,
                    account_holder_name, bank_name, branch_name, account_number,
                    extra_details
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    session["user_id"],
                    student_name,
                    roll_number,
                    course_and_branch,
                    scheme_id,
                    percentage,
                    100,
                    percentage,
                    family_income,
                    date.today().isoformat(),
                    date_of_birth,
                    mobile_number,
                    email_id,
                    college_name,
                    course_and_branch,
                    current_year_semester,
                    previous_cgpa,
                    account_number,
                    ifsc_code,
                    account_holder_name,
                    bank_name,
                    branch_name,
                    account_number,
                    extra_details,
                ),
            )
            application_id = cursor.lastrowid
            connection.executemany(
                """
                INSERT INTO application_documents (
                    application_id, document_type, document_label,
                    stored_name, original_name
                ) VALUES (?, ?, ?, ?, ?)
                """,
                [
                    (application_id, field_name, label, stored_name, original_name)
                    for field_name, label, stored_name, original_name
                    in stored_documents
                ],
            )
    except sqlite3.Error:
        for stored_name in stored_names_to_cleanup:
            (UPLOAD_FOLDER / stored_name).unlink(missing_ok=True)
        raise

    flash("Scholarship application submitted successfully.", "success")
    return redirect(url_for("dashboard"))


@app.route("/verify/<int:application_id>", methods=["POST"])
@role_required("officer")
def verify_application(application_id):
    action = request.form.get("action", "")
    remarks = request.form.get("remarks", "").strip()
    allowed_actions = {
        "Under Verification",
        "Forwarded to Committee",
        "Clarification Required",
        "Rejected",
    }
    if action not in allowed_actions:
        abort(400)
    if action == "Rejected" and not remarks:
        flash("Remarks are required when rejecting an application.", "danger")
        return redirect(url_for("dashboard"))
    with get_db() as connection:
        result = connection.execute(
            """
            UPDATE applications SET status = ?, officer_remarks = ?
            WHERE id = ? AND status IN ('Submitted', 'Under Verification')
            """,
            (action, remarks, application_id),
        )
    if result.rowcount == 0:
        abort(404)
    flash(f"Application #{application_id} updated.", "success")
    return redirect(url_for("dashboard"))


@app.route("/decide/<int:application_id>", methods=["POST"])
@role_required("hod")
def decide_application(application_id):
    decision = request.form.get("decision", "")
    if decision not in ("Approved", "Rejected"):
        abort(400)
    with get_db() as connection:
        application = connection.execute(
            """
            SELECT a.id, s.amount FROM applications AS a
            JOIN schemes AS s ON s.id = a.scheme_id
            WHERE a.id = ? AND a.status = 'Forwarded to Committee'
            """,
            (application_id,),
        ).fetchone()
        if application is None:
            abort(404)
        amount = application["amount"] if decision == "Approved" else 0
        connection.execute(
            """
            UPDATE applications SET status = ?, committee_decision = ?,
                                    sanctioned_amount = ?
            WHERE id = ?
            """,
            (decision, decision, amount, application_id),
        )
    flash(f"Committee decision recorded for application #{application_id}.", "success")
    return redirect(url_for("dashboard"))


@app.route("/schemes", methods=["POST"])
@role_required("admin")
def add_scheme():
    name = request.form.get("name", "").strip()
    description = request.form.get("description", "").strip()
    deadline = request.form.get("deadline", "").strip()
    try:
        minimum_percentage = float(request.form["minimum_percentage"])
        income_limit = float(request.form["income_limit"])
        amount = float(request.form["amount"])
        date.fromisoformat(deadline)
    except (KeyError, ValueError):
        flash("Enter valid scheme thresholds, amount, and deadline.", "danger")
        return redirect(url_for("dashboard"))
    if (
        not name
        or not description
        or not all(
            isfinite(value) for value in (minimum_percentage, income_limit, amount)
        )
        or not 0 <= minimum_percentage <= 100
        or income_limit < 0
        or amount <= 0
    ):
        flash("Scheme fields must be complete and within valid ranges.", "danger")
        return redirect(url_for("dashboard"))
    with get_db() as connection:
        connection.execute(
            """
            INSERT INTO schemes
                (name, description, minimum_percentage, income_limit, amount, deadline)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (name, description, minimum_percentage, income_limit, amount, deadline),
        )
    flash("Scholarship scheme added.", "success")
    return redirect(url_for("dashboard"))


@app.route("/documents/<int:application_id>")
@role_required(*ROLE_VALUES)
def download_document(application_id):
    with get_db() as connection:
        application = connection.execute(
            "SELECT student_id, document_name, document_original_name "
            "FROM applications WHERE id = ?",
            (application_id,),
        ).fetchone()
    if application is None or not application["document_name"]:
        abort(404)
    if (
        session["role"] == "student"
        and application["student_id"] != session["user_id"]
    ):
        abort(403)
    return send_from_directory(
        app.config["UPLOAD_FOLDER"],
        application["document_name"],
        as_attachment=True,
        download_name=application["document_original_name"],
    )


@app.route("/applications/<int:application_id>/documents/<int:document_id>")
@role_required(*ROLE_VALUES)
def download_application_document(application_id, document_id):
    return serve_application_document(
        application_id,
        document_id,
        as_attachment=True,
    )


@app.route(
    "/applications/<int:application_id>/documents/<int:document_id>/view"
)
@role_required(*ROLE_VALUES)
def view_application_document(application_id, document_id):
    return serve_application_document(
        application_id,
        document_id,
        as_attachment=False,
    )


def serve_application_document(application_id, document_id, as_attachment):
    with get_db() as connection:
        document = connection.execute(
            """
            SELECT d.stored_name, d.original_name, a.student_id
            FROM application_documents AS d
            JOIN applications AS a ON a.id = d.application_id
            WHERE a.id = ? AND d.id = ?
            """,
            (application_id, document_id),
        ).fetchone()
    if document is None:
        abort(404)
    if (
        session["role"] == "student"
        and document["student_id"] != session["user_id"]
    ):
        abort(403)
    return send_from_directory(
        app.config["UPLOAD_FOLDER"],
        document["stored_name"],
        as_attachment=as_attachment,
        download_name=document["original_name"],
    )


@app.errorhandler(RequestEntityTooLarge)
def file_too_large(_error):
    flash(
        "Upload rejected: the complete request must not exceed the 25 MB limit.",
        "danger",
    )
    referrer = request.referrer
    if referrer and urlsplit(referrer).netloc == request.host:
        return redirect(referrer)
    return redirect(url_for("dashboard"))


if __name__ == "__main__":
    init_db()
    app.run(
        host="127.0.0.1",
        port=int(os.environ.get("PORT", "5000")),
        debug=app.config["DEBUG"],
    )
