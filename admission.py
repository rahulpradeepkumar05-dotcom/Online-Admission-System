from flask import Flask, render_template, request, redirect, url_for, flash, session, Response
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
import sqlite3
import csv
import io

app = Flask(__name__)
app.secret_key = "change-this-secret-key"
DB = "admission.db"

ADMIN_USERNAME = "admin"
ADMIN_PASSWORD_HASH = generate_password_hash("admin123")


def get_db():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS applicants (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL,
                phone TEXT NOT NULL,
                course TEXT NOT NULL,
                percentage REAL NOT NULL,
                status TEXT DEFAULT 'Pending',
                docs_verified INTEGER DEFAULT 0,
                FOREIGN KEY (user_id) REFERENCES users (id)
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS courses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                fee REAL DEFAULT 0
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS payments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                applicant_id INTEGER NOT NULL,
                amount REAL NOT NULL,
                status TEXT DEFAULT 'Paid',
                created TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (applicant_id) REFERENCES applicants (id)
            )
        """)
        # Migrate databases created by older versions without losing records.
        applicant_columns = {
            row[1] for row in conn.execute("PRAGMA table_info(applicants)")
        }
        if "user_id" not in applicant_columns:
            conn.execute("ALTER TABLE applicants ADD COLUMN user_id INTEGER")
        if "docs_verified" not in applicant_columns:
            conn.execute(
                "ALTER TABLE applicants ADD COLUMN docs_verified INTEGER DEFAULT 0"
            )

        # Add default courses the first time
        if conn.execute("SELECT COUNT(*) FROM courses").fetchone()[0] == 0:
            conn.executemany(
                "INSERT INTO courses (name, fee) VALUES (?, ?)",
                [("B.Tech", 80000), ("MBA", 120000), ("BBA", 60000), ("B.Sc", 50000)],
            )


# ---------- DECORATORS ----------
def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if not session.get("user_id"):
            flash("Please log in to continue.")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return wrapper


def admin_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if not session.get("admin"):
            flash("Please log in as admin first.")
            return redirect(url_for("admin_login"))
        return f(*args, **kwargs)
    return wrapper


# ---------- PUBLIC ----------
@app.route("/")
def home():
    return render_template("index.html")


# ---------- USER AUTH ----------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form["name"].strip()
        email = request.form["email"].strip().lower()
        password = request.form["password"]
        confirm = request.form["confirm"]

        if password != confirm:
            flash("Passwords do not match.")
            return render_template("register.html")
        if len(password) < 6:
            flash("Password must be at least 6 characters.")
            return render_template("register.html")

        try:
            with get_db() as conn:
                conn.execute(
                    "INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)",
                    (name, email, generate_password_hash(password)),
                )
        except sqlite3.IntegrityError:
            flash("This email is already registered. Please log in.")
            return render_template("register.html")

        flash("Registration successful! Please log in.")
        return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form["email"].strip().lower()
        password = request.form["password"]

        with get_db() as conn:
            user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()

        if user and check_password_hash(user["password_hash"], password):
            session.pop("admin", None)
            session["user_id"] = user["id"]
            session["user_name"] = user["name"]
            flash(f"Welcome back, {user['name']}!")
            return redirect(url_for("apply"))
        flash("Invalid email or password.")
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.pop("user_id", None)
    session.pop("user_name", None)
    flash("Logged out successfully.")
    return redirect(url_for("home"))


# ---------- USER PAGES ----------
@app.route("/apply", methods=["GET", "POST"])
def apply():
    if not session.get("user_id"):
        return render_template("apply_choice.html")

    if request.method == "POST":
        with get_db() as conn:
            conn.execute(
                "INSERT INTO applicants (user_id, full_name, email, phone, course, percentage) VALUES (?, ?, ?, ?, ?, ?)",
                (
                    session["user_id"],
                    request.form["full_name"],
                    request.form["email"],
                    request.form["phone"],
                    request.form["course"],
                    request.form["percentage"],
                ),
            )
        flash("Application submitted successfully!")
        return redirect(url_for("my_applications"))

    with get_db() as conn:
        courses = conn.execute("SELECT * FROM courses ORDER BY name").fetchall()
    return render_template("apply.html", courses=courses)


@app.route("/my-applications")
@login_required
def my_applications():
    with get_db() as conn:
        rows = conn.execute(
            "SELECT * FROM applicants WHERE user_id = ? ORDER BY id DESC",
            (session["user_id"],),
        ).fetchall()
    return render_template("my_applications.html", applications=rows)


# ---------- ADMIN LOGIN / LOGOUT ----------
@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        if username == ADMIN_USERNAME and check_password_hash(ADMIN_PASSWORD_HASH, password):
            session.pop("user_id", None)
            session.pop("user_name", None)
            session["admin"] = True
            return redirect(url_for("admin_dashboard"))
        flash("Invalid username or password.")
    return render_template("admin_login.html")


@app.route("/admin/logout")
def admin_logout():
    session.pop("admin", None)
    flash("Logged out successfully.")
    return redirect(url_for("admin_login"))


# ---------- ADMIN: DASHBOARD ----------
@app.route("/admin")
@admin_required
def admin_dashboard():
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM applicants ORDER BY id DESC").fetchall()
        stats = {
            "total": len(rows),
            "pending": sum(1 for r in rows if r["status"] == "Pending"),
            "approved": sum(1 for r in rows if r["status"] == "Approved"),
            "rejected": sum(1 for r in rows if r["status"] == "Rejected"),
            "students": conn.execute("SELECT COUNT(*) FROM users").fetchone()[0],
            "courses": conn.execute("SELECT COUNT(*) FROM courses").fetchone()[0],
        }
    return render_template("admin_dashboard.html", recent=rows[:5], stats=stats)


# ---------- ADMIN: APPLICATIONS ----------
@app.route("/admin/applications")
@admin_required
def admin_applications():
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM applicants ORDER BY id DESC").fetchall()
    return render_template("admin_applications.html", title="View Applications",
                           mode="view", applicants=rows)


@app.route("/admin/search")
@admin_required
def admin_search():
    q = request.args.get("q", "").strip()
    status = request.args.get("status", "").strip()

    sql = "SELECT * FROM applicants WHERE 1=1"
    params = []
    if q:
        sql += " AND (full_name LIKE ? OR email LIKE ? OR phone LIKE ? OR course LIKE ? OR CAST(id AS TEXT) = ?)"
        like = f"%{q}%"
        params += [like, like, like, like, q]
    if status:
        sql += " AND status = ?"
        params.append(status)
    sql += " ORDER BY id DESC"

    with get_db() as conn:
        rows = conn.execute(sql, params).fetchall()
    return render_template("admin_applications.html", title="Search Application",
                           mode="search", applicants=rows, q=q, status=status)


@app.route("/admin/verify")
@admin_required
def admin_verify():
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM applicants ORDER BY docs_verified, id DESC").fetchall()
    return render_template("admin_applications.html", title="Verify Documents",
                           mode="verify", applicants=rows)


@app.route("/admin/verify/<int:applicant_id>/<int:value>", methods=["POST"])
@admin_required
def verify_docs(applicant_id, value):
    with get_db() as conn:
        conn.execute("UPDATE applicants SET docs_verified = ? WHERE id = ?",
                     (1 if value else 0, applicant_id))
    flash(f"Documents for application #{applicant_id} marked as "
          f"{'verified' if value else 'not verified'}.")
    return redirect(url_for("admin_verify"))


@app.route("/admin/approve")
@admin_required
def admin_approve():
    with get_db() as conn:
        rows = conn.execute(
            "SELECT * FROM applicants WHERE status = 'Pending' ORDER BY id DESC").fetchall()
    return render_template("admin_applications.html", title="Approve Application",
                           mode="approve", applicants=rows)


@app.route("/admin/reject")
@admin_required
def admin_reject():
    with get_db() as conn:
        rows = conn.execute(
            "SELECT * FROM applicants WHERE status = 'Pending' ORDER BY id DESC").fetchall()
    return render_template("admin_applications.html", title="Reject Application",
                           mode="reject", applicants=rows)


@app.route("/admin/update/<int:applicant_id>/<status>", methods=["POST"])
@admin_required
def update_status(applicant_id, status):
    if status not in ("Approved", "Rejected", "Pending"):
        return redirect(url_for("admin_dashboard"))

    with get_db() as conn:
        row = conn.execute("SELECT docs_verified FROM applicants WHERE id = ?",
                           (applicant_id,)).fetchone()
        if row is None:
            flash("Application not found.")
        elif status == "Approved" and not row["docs_verified"]:
            flash("Verify the documents before approving.")
        else:
            conn.execute("UPDATE applicants SET status = ? WHERE id = ?", (status, applicant_id))
            flash(f"Application #{applicant_id} marked as {status}.")
    return redirect(request.referrer or url_for("admin_dashboard"))


@app.route("/admin/delete/<int:applicant_id>", methods=["POST"])
@admin_required
def delete_applicant(applicant_id):
    with get_db() as conn:
        conn.execute("DELETE FROM payments WHERE applicant_id = ?", (applicant_id,))
        conn.execute("DELETE FROM applicants WHERE id = ?", (applicant_id,))
    flash(f"Application #{applicant_id} deleted.")
    return redirect(request.referrer or url_for("admin_applications"))


# ---------- ADMIN: STUDENTS ----------
@app.route("/admin/students")
@admin_required
def admin_students():
    with get_db() as conn:
        rows = conn.execute("""
            SELECT u.*, (SELECT COUNT(*) FROM applicants a WHERE a.user_id = u.id) AS app_count
            FROM users u ORDER BY u.id DESC
        """).fetchall()
    return render_template("admin_students.html", students=rows)


@app.route("/admin/students/delete/<int:user_id>", methods=["POST"])
@admin_required
def delete_student(user_id):
    with get_db() as conn:
        conn.execute("DELETE FROM payments WHERE applicant_id IN "
                     "(SELECT id FROM applicants WHERE user_id = ?)", (user_id,))
        conn.execute("DELETE FROM applicants WHERE user_id = ?", (user_id,))
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
    flash("Student and their applications deleted.")
    return redirect(url_for("admin_students"))


# ---------- ADMIN: COURSES ----------
@app.route("/admin/courses", methods=["GET", "POST"])
@admin_required
def admin_courses():
    if request.method == "POST":
        name = request.form["name"].strip()
        fee = request.form["fee"] or 0
        try:
            with get_db() as conn:
                conn.execute("INSERT INTO courses (name, fee) VALUES (?, ?)", (name, fee))
            flash(f"Course '{name}' added.")
        except sqlite3.IntegrityError:
            flash("That course already exists.")
        return redirect(url_for("admin_courses"))

    with get_db() as conn:
        rows = conn.execute("SELECT * FROM courses ORDER BY name").fetchall()
    return render_template("admin_courses.html", courses=rows)


@app.route("/admin/courses/delete/<int:course_id>", methods=["POST"])
@admin_required
def delete_course(course_id):
    with get_db() as conn:
        conn.execute("DELETE FROM courses WHERE id = ?", (course_id,))
    flash("Course deleted.")
    return redirect(url_for("admin_courses"))


# ---------- ADMIN: PAYMENTS ----------
@app.route("/admin/payments", methods=["GET", "POST"])
@admin_required
def admin_payments():
    if request.method == "POST":
        with get_db() as conn:
            conn.execute(
                "INSERT INTO payments (applicant_id, amount, status) VALUES (?, ?, ?)",
                (request.form["applicant_id"], request.form["amount"], request.form["status"]),
            )
        flash("Payment recorded.")
        return redirect(url_for("admin_payments"))

    with get_db() as conn:
        payments = conn.execute("""
            SELECT p.*, a.full_name, a.course FROM payments p
            JOIN applicants a ON a.id = p.applicant_id ORDER BY p.id DESC
        """).fetchall()
        approved = conn.execute(
            "SELECT id, full_name, course FROM applicants WHERE status = 'Approved'").fetchall()
        collected = conn.execute(
            "SELECT COALESCE(SUM(amount), 0) FROM payments WHERE status = 'Paid'").fetchone()[0]
    return render_template("admin_payments.html", payments=payments,
                           approved=approved, collected=collected)


@app.route("/admin/payments/delete/<int:payment_id>", methods=["POST"])
@admin_required
def delete_payment(payment_id):
    with get_db() as conn:
        conn.execute("DELETE FROM payments WHERE id = ?", (payment_id,))
    flash("Payment deleted.")
    return redirect(url_for("admin_payments"))


# ---------- ADMIN: REPORTS ----------
def report_rows():
    with get_db() as conn:
        return conn.execute("""
            SELECT course,
                   COUNT(*) AS total,
                   SUM(status = 'Approved') AS approved,
                   SUM(status = 'Rejected') AS rejected,
                   SUM(status = 'Pending')  AS pending
            FROM applicants GROUP BY course ORDER BY course
        """).fetchall()


@app.route("/admin/reports")
@admin_required
def admin_reports():
    rows = report_rows()
    with get_db() as conn:
        collected = conn.execute(
            "SELECT COALESCE(SUM(amount), 0) FROM payments WHERE status = 'Paid'").fetchone()[0]
    totals = {
        "total": sum(r["total"] for r in rows),
        "approved": sum(r["approved"] for r in rows),
        "rejected": sum(r["rejected"] for r in rows),
        "pending": sum(r["pending"] for r in rows),
        "collected": collected,
    }
    return render_template("admin_reports.html", rows=rows, totals=totals)


@app.route("/admin/reports/download")
@admin_required
def download_report():
    with get_db() as conn:
        rows = conn.execute(
            "SELECT id, full_name, email, phone, course, percentage, status, docs_verified "
            "FROM applicants ORDER BY id").fetchall()

    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["ID", "Name", "Email", "Phone", "Course", "Percentage", "Status", "Docs Verified"])
    for r in rows:
        writer.writerow([r["id"], r["full_name"], r["email"], r["phone"], r["course"],
                         r["percentage"], r["status"], "Yes" if r["docs_verified"] else "No"])

    return Response(out.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=applications_report.csv"})


# Initialize and migrate the database for both `python app.py` and `flask run`.
init_db()

if __name__ == "__main__":
    app.run(debug=True)
