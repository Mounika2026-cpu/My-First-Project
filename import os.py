import os
import sqlite3
from datetime import date
from flask import Flask, render_template, request, redirect, url_for, session, flash

app = Flask(__name__)
APP_ENV = os.environ.get("APP_ENV", "development").strip().lower()
SECRET_KEY = os.environ.get("SECRET_KEY")
if APP_ENV == "production" and (not SECRET_KEY or len(SECRET_KEY) < 32):
    raise RuntimeError(
        "Production requires a SECRET_KEY with at least 32 characters."
    )
app.config["SECRET_KEY"] = SECRET_KEY or os.urandom(32)
UPLOAD_FOLDER = "uploads"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
DB_NAME = "scholarship.db"


def get_db():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    cur = conn.cursor()

    # Entities matching Section 4.9 of SDLC Report
    cur.executescript("""
    CREATE TABLE IF NOT EXISTS Users (
        User_ID INTEGER PRIMARY KEY AUTOINCREMENT,
        Username TEXT UNIQUE NOT NULL,
        Password TEXT NOT NULL,
        Role TEXT NOT NULL,
        Full_Name TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS Scholarship_Scheme (
        Scheme_ID INTEGER PRIMARY KEY AUTOINCREMENT,
        Scheme_Name TEXT NOT NULL,
        Description TEXT,
        Minimum_Marks REAL NOT NULL,
        Income_Limit REAL NOT NULL,
        Amount REAL NOT NULL,
        End_Date TEXT NOT NULL,
        Status TEXT DEFAULT 'Active'
    );

    CREATE TABLE IF NOT EXISTS Application (
        Application_ID INTEGER PRIMARY KEY AUTOINCREMENT,
        Student_Name TEXT NOT NULL,
        Roll_Number TEXT NOT NULL,
        Course TEXT NOT NULL,
        Scheme_ID INTEGER NOT NULL,
        Marks_Obtained REAL NOT NULL,
        Total_Marks REAL NOT NULL,
        Eligibility_Percentage REAL NOT NULL,
        Family_Income REAL NOT NULL,
        Document_Name TEXT,
        Submission_Date TEXT NOT NULL,
        Status TEXT DEFAULT 'Submitted',
        Officer_Remarks TEXT DEFAULT '',
        Approver_Decision TEXT DEFAULT '',
        Sanctioned_Amount REAL DEFAULT 0,
        FOREIGN KEY (Scheme_ID) REFERENCES Scholarship_Scheme(Scheme_ID)
    );
    """)

    # Seed default users for all 4 roles if empty
    if cur.execute("SELECT COUNT(*) FROM Users").fetchone()[0] == 0:
        users = [
            ("student1", "pass123", "Student", "K. Karthik (2025DAMBT11854)"),
            ("officer1", "pass123", "Officer", "Dr. R. Sharma (Verification Officer)"),
            ("committee1", "pass123", "Committee", "Prof. S. Rao (HOD / Committee)"),
            ("admin1", "pass123", "Administrator", "System Administrator")
        ]
        cur.executemany(
            "INSERT INTO Users (Username, Password, Role, Full_Name) VALUES (?, ?, ?, ?)",
            users
        )

    # Seed sample scholarship schemes
    if cur.execute("SELECT COUNT(*) FROM Scholarship_Scheme").fetchone()[0] == 0:
        schemes = [
            ("Merit Scholarship", "Awarded to students scoring 75% and above in academics.", 75.0, 500000, 20000, "2027-03-31", "Active"),
            ("Post-Matric Financial Aid", "Financial support for economically weaker students.", 60.0, 250000, 15000, "2027-04-15", "Active"),
            ("Technical Excellence Grant", "For CSM/CSE students with strong academic standing.", 80.0, 400000, 25000, "2027-05-01", "Active")
        ]
        cur.executemany(
            "INSERT INTO Scholarship_Scheme (Scheme_Name, Description, Minimum_Marks, Income_Limit, Amount, End_Date, Status) VALUES (?, ?, ?, ?, ?, ?, ?)",
            schemes
        )

    # Seed illustrative example from Section 5.9 of the report
    if cur.execute("SELECT COUNT(*) FROM Application").fetchone()[0] == 0:
        cur.execute("""
            INSERT INTO Application
            (Student_Name, Roll_Number, Course, Scheme_ID, Marks_Obtained, Total_Marks,
             Eligibility_Percentage, Family_Income, Document_Name, Submission_Date, Status,
             Officer_Remarks, Approver_Decision, Sanctioned_Amount)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            "ABC (Sample Student)", "2025DAMBT11854", "CSM-23", 1,
            450, 500, 90.0, 180000, "marks_memo_income.pdf",
            str(date.today()), "Approved",
            "All documents verified and marks confirmed.", "Approved by Committee", 20000
        ))

    conn.commit()
    conn.close()


def calculate_eligibility(marks_obtained, total_marks, family_income, min_marks, income_limit):
    """Section 5.8: Eligibility Calculation Formula"""
    if total_marks <= 0:
        return 0.0, False
    percentage = round((marks_obtained / total_marks) * 100, 2)
    is_eligible = (percentage >= min_marks) and (family_income <= income_limit)
    return percentage, is_eligible


@app.route("/", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()
        conn = get_db()
        user = conn.execute(
            "SELECT * FROM Users WHERE Username = ? AND Password = ?",
            (username, password)
        ).fetchone()
        conn.close()

        if user:
            session["user_id"] = user["User_ID"]
            session["role"] = user["Role"]
            session["full_name"] = user["Full_Name"]
            return redirect(url_for("dashboard"))
        else:
            flash("Invalid username or password.", "danger")
    return render_template("index.html", page="login")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/dashboard")
def dashboard():
    if "role" not in session:
        return redirect(url_for("login"))

    conn = get_db()
    schemes = conn.execute("SELECT * FROM Scholarship_Scheme").fetchall()
    applications = conn.execute("""
        SELECT a.*, s.Scheme_Name, s.Minimum_Marks, s.Income_Limit, s.Amount AS Scheme_Amount
        FROM Application a
        JOIN Scholarship_Scheme s ON a.Scheme_ID = s.Scheme_ID
        ORDER BY a.Application_ID DESC
    """).fetchall()

    # Summary statistics for Admin / Committee Reports (Section 5.10)
    stats = {
        "total": len(applications),
        "pending": sum(1 for a in applications if a["Status"] in ("Submitted", "Under Verification")),
        "forwarded": sum(1 for a in applications if a["Status"] == "Forwarded to Committee"),
        "approved": sum(1 for a in applications if a["Status"] in ("Approved", "Sanctioned")),
        "sanctioned_total": sum(a["Sanctioned_Amount"] for a in applications)
    }
    conn.close()
    return render_template(
        "index.html",
        page="dashboard",
        role=session["role"],
        full_name=session["full_name"],
        schemes=schemes,
        applications=applications,
        stats=stats
    )


@app.route("/apply", methods=["POST"])
def apply_scholarship():
    if session.get("role") != "Student":
        return redirect(url_for("login"))

    student_name = request.form["student_name"]
    roll_number = request.form["roll_number"]
    course = request.form["course"]
    scheme_id = int(request.form["scheme_id"])
    marks_obtained = float(request.form["marks_obtained"])
    total_marks = float(request.form["total_marks"])
    family_income = float(request.form["family_income"])

    if marks_obtained > total_marks or marks_obtained < 0:
        flash("Marks obtained cannot exceed total marks or be negative.", "danger")
        return redirect(url_for("dashboard"))

    uploaded_file = request.files.get("document")
    filename = "supporting_doc.pdf"
    if uploaded_file and uploaded_file.filename:
        filename = uploaded_file.filename
        uploaded_file.save(os.path.join(UPLOAD_FOLDER, filename))

    conn = get_db()
    scheme = conn.execute("SELECT * FROM Scholarship_Scheme WHERE Scheme_ID = ?", (scheme_id,)).fetchone()
    percentage, is_eligible = calculate_eligibility(
        marks_obtained, total_marks, family_income,
        scheme["Minimum_Marks"], scheme["Income_Limit"]
    )

    conn.execute("""
        INSERT INTO Application
        (Student_Name, Roll_Number, Course, Scheme_ID, Marks_Obtained, Total_Marks,
         Eligibility_Percentage, Family_Income, Document_Name, Submission_Date, Status)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Submitted')
    """, (
        student_name, roll_number, course, scheme_id,
        marks_obtained, total_marks, percentage, family_income,
        filename, str(date.today())
    ))
    conn.commit()
    conn.close()

    status_note = "Eligible based on criteria" if is_eligible else "Below scheme threshold (subject to review)"
    flash(f"Application submitted! Calculated Eligibility: {percentage}% ({status_note}).", "success")
    return redirect(url_for("dashboard"))


@app.route("/verify/<int:app_id>", methods=["POST"])
def verify_application(app_id):
    if session.get("role") != "Officer":
        return redirect(url_for("login"))

    action = request.form["action"]
    remarks = request.form.get("remarks", "").strip()

    if action in ("Rejected", "Clarification Required") and not remarks:
        flash("Remarks are mandatory when rejecting or requesting clarification.", "danger")
        return redirect(url_for("dashboard"))

    conn = get_db()
    conn.execute(
        "UPDATE Application SET Status = ?, Officer_Remarks = ? WHERE Application_ID = ?",
        (action, remarks, app_id)
    )
    conn.commit()
    conn.close()
    flash(f"Application #{app_id} updated to '{action}'.", "info")
    return redirect(url_for("dashboard"))


@app.route("/approve/<int:app_id>", methods=["POST"])
def approve_application(app_id):
    if session.get("role") != "Committee":
        return redirect(url_for("login"))

    decision = request.form["decision"]
    conn = get_db()
    app_row = conn.execute("""
        SELECT a.*, s.Amount FROM Application a
        JOIN Scholarship_Scheme s ON a.Scheme_ID = s.Scheme_ID
        WHERE a.Application_ID = ?
    """, (app_id,)).fetchone()

    sanctioned = app_row["Amount"] if decision == "Approved" else 0
    conn.execute("""
        UPDATE Application
        SET Status = ?, Approver_Decision = ?, Sanctioned_Amount = ?
        WHERE Application_ID = ?
    """, (decision, f"{decision} by Committee", sanctioned, app_id))
    conn.commit()
    conn.close()
    flash(f"Final decision recorded for Application #{app_id}: {decision}.", "success")
    return redirect(url_for("dashboard"))


@app.route("/add_scheme", methods=["POST"])
def add_scheme():
    if session.get("role") != "Administrator":
        return redirect(url_for("login"))

    conn = get_db()
    conn.execute("""
        INSERT INTO Scholarship_Scheme
        (Scheme_Name, Description, Minimum_Marks, Income_Limit, Amount, End_Date, Status)
        VALUES (?, ?, ?, ?, ?, ?, 'Active')
    """, (
        request.form["scheme_name"],
        request.form["description"],
        float(request.form["minimum_marks"]),
        float(request.form["income_limit"]),
        float(request.form["amount"]),
        request.form["end_date"]
    ))
    conn.commit()
    conn.close()
    flash("New scholarship scheme added successfully.", "success")
    return redirect(url_for("dashboard"))


if __name__ == "__main__":
    init_db()
    app.run(debug=True)