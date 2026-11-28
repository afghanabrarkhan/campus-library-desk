"""Campus Library Desk - a simple Flask web app for issuing/returning books.

Rules implemented:
  * Login with 3-failed-attempt block, session based access, logout
  * Catalogue (0 copies -> "Not available")
  * Issue: max 3 books per student, no duplicate book, due date = +7 days
  * Return: fine Rs.2/day after due date, capped at Rs.50 per book
  * Student and Librarian dashboards
"""
import sqlite3
from datetime import date, datetime, timedelta
from functools import wraps

from flask import (Flask, flash, g, redirect, render_template, request,
                   session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.secret_key = "change-this-secret-key"
DB_FILE = "library.db"

MAX_BOOKS = 3          # max books a student can hold
LOAN_DAYS = 7          # due date = issue date + 7 days
MAX_ATTEMPTS = 3       # failed logins before block
FINE_PER_DAY = 2       # Rs per late day
MAX_FINE = 50          # Rs cap per book


# ---------------------------------------------------------------- database
def get_db():
    """Return one SQLite connection per request."""
    if "db" not in g:
        g.db = sqlite3.connect(DB_FILE)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    """Create tables and seed sample users and books (only first time)."""
    db = sqlite3.connect(DB_FILE)
    db.executescript("""
        CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            full_name TEXT NOT NULL,
            role TEXT NOT NULL,
            failed_attempts INTEGER DEFAULT 0,
            blocked INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS books(
            book_id INTEGER PRIMARY KEY,
            title TEXT NOT NULL,
            author TEXT NOT NULL,
            copies INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS issues(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            book_id INTEGER NOT NULL,
            issue_date TEXT NOT NULL,
            due_date TEXT NOT NULL,
            return_date TEXT,
            fine INTEGER DEFAULT 0);
    """)
    if db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        users = [("student1", "pass123", "Ravi Kumar", "student"),
                 ("student2", "pass123", "Anita Sharma", "student"),
                 ("librarian", "admin123", "Mrs. Meena", "librarian")]
        for u, p, n, r in users:
            db.execute("INSERT INTO users(username,password,full_name,role) "
                       "VALUES(?,?,?,?)", (u, generate_password_hash(p), n, r))
        books = [(101, "Python Crash Course", "Eric Matthes", 3),
                 (102, "Learning Python", "Mark Lutz", 2),
                 (103, "Database System Concepts", "Silberschatz", 1),
                 (104, "Operating System Concepts", "Galvin", 0),
                 (105, "Computer Networks", "Tanenbaum", 4),
                 (106, "Introduction to Algorithms", "Cormen", 2)]
        db.executemany("INSERT INTO books VALUES(?,?,?,?)", books)
    db.commit()
    db.close()


# ------------------------------------------------------------ access control
def login_required(role=None):
    """Decorator: only logged-in users (optionally of a given role)."""
    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            if "user_id" not in session:
                flash("Please log in first.", "error")
                return redirect(url_for("login"))
            if role and session.get("role") != role:
                flash("You are not allowed to open that page.", "error")
                return redirect(url_for("catalogue"))
            return view(*args, **kwargs)
        return wrapper
    return decorator


# ------------------------------------------------------------------ helpers
def calculate_fine(due_date, return_date):
    """Rs.2 per day after due date, maximum Rs.50."""
    late_days = (return_date - due_date).days
    if late_days <= 0:
        return 0
    return min(late_days * FINE_PER_DAY, MAX_FINE)


def parse_date(text):
    return datetime.strptime(text, "%Y-%m-%d").date()


def active_issues(user_id=None):
    """Books currently issued (not yet returned), with overdue flag."""
    sql = ("SELECT i.id, i.book_id, b.title, u.full_name, u.username, "
           "i.issue_date, i.due_date FROM issues i "
           "JOIN books b ON b.book_id=i.book_id "
           "JOIN users u ON u.id=i.user_id WHERE i.return_date IS NULL")
    args = ()
    if user_id:
        sql += " AND i.user_id=?"
        args = (user_id,)
    rows = get_db().execute(sql + " ORDER BY i.due_date", args).fetchall()
    today = date.today()
    return [dict(r, overdue=parse_date(r["due_date"]) < today) for r in rows]


# ------------------------------------------------------------------- routes
@app.route("/")
def home():
    return redirect(url_for("catalogue" if "user_id" in session else "login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE username=?",
                          (username,)).fetchone()
        if user is None:
            flash("Wrong username or password.", "error")
        elif user["blocked"]:
            flash("Account blocked after 3 failed attempts. "
                  "Contact the librarian.", "error")
        elif check_password_hash(user["password"], password):
            db.execute("UPDATE users SET failed_attempts=0 WHERE id=?",
                       (user["id"],))
            db.commit()
            session.clear()
            session["user_id"] = user["id"]
            session["name"] = user["full_name"]
            session["role"] = user["role"]
            return redirect(url_for("catalogue"))
        else:
            attempts = user["failed_attempts"] + 1
            blocked = 1 if attempts >= MAX_ATTEMPTS else 0
            db.execute("UPDATE users SET failed_attempts=?, blocked=? "
                       "WHERE id=?", (attempts, blocked, user["id"]))
            db.commit()
            if blocked:
                flash("Account blocked after 3 failed attempts.", "error")
            else:
                flash(f"Wrong username or password. "
                      f"{MAX_ATTEMPTS - attempts} attempt(s) left.", "error")
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("login"))


@app.route("/catalogue")
@login_required()
def catalogue():
    books = get_db().execute("SELECT * FROM books ORDER BY book_id").fetchall()
    return render_template("catalogue.html", books=books)


@app.route("/issue/<int:book_id>", methods=["POST"])
@login_required("student")
def issue_book(book_id):
    db = get_db()
    uid = session["user_id"]
    book = db.execute("SELECT * FROM books WHERE book_id=?",
                      (book_id,)).fetchone()
    held = db.execute("SELECT COUNT(*) FROM issues WHERE user_id=? "
                      "AND return_date IS NULL", (uid,)).fetchone()[0]
    same = db.execute("SELECT COUNT(*) FROM issues WHERE user_id=? AND "
                      "book_id=? AND return_date IS NULL",
                      (uid, book_id)).fetchone()[0]
    if book is None:
        flash("Book not found.", "error")
    elif book["copies"] <= 0:
        flash("Book not available.", "error")
    elif held >= MAX_BOOKS:
        flash(f"You already hold {MAX_BOOKS} books (maximum).", "error")
    elif same:
        flash("You already have this book. Same book cannot be issued twice.",
              "error")
    else:
        today = date.today()
        due = today + timedelta(days=LOAN_DAYS)
        db.execute("INSERT INTO issues(user_id,book_id,issue_date,due_date) "
                   "VALUES(?,?,?,?)", (uid, book_id, today.isoformat(),
                                       due.isoformat()))
        db.execute("UPDATE books SET copies=copies-1 WHERE book_id=?",
                   (book_id,))
        db.commit()
        flash(f"Issued '{book['title']}'. Due date: {due}.", "success")
    return redirect(url_for("catalogue"))


@app.route("/return/<int:issue_id>", methods=["POST"])
@login_required("student")
def return_book(issue_id):
    db = get_db()
    issue = db.execute("SELECT * FROM issues WHERE id=? AND user_id=? "
                       "AND return_date IS NULL",
                       (issue_id, session["user_id"])).fetchone()
    if issue is None:
        flash("Issue record not found.", "error")
        return redirect(url_for("student_dashboard"))
    try:
        return_date = parse_date(request.form["return_date"])
    except (ValueError, KeyError):
        flash("Enter a valid return date.", "error")
        return redirect(url_for("student_dashboard"))
    if return_date < parse_date(issue["issue_date"]):
        flash("Return date cannot be before the issue date.", "error")
        return redirect(url_for("student_dashboard"))
    fine = calculate_fine(parse_date(issue["due_date"]), return_date)
    db.execute("UPDATE issues SET return_date=?, fine=? WHERE id=?",
               (return_date.isoformat(), fine, issue_id))
    db.execute("UPDATE books SET copies=copies+1 WHERE book_id=?",
               (issue["book_id"],))
    db.commit()
    flash(f"Book returned. Fine: Rs. {fine}.", "success")
    return redirect(url_for("student_dashboard"))


@app.route("/dashboard")
@login_required()
def dashboard():
    target = "librarian_dashboard" if session["role"] == "librarian" \
        else "student_dashboard"
    return redirect(url_for(target))


@app.route("/student")
@login_required("student")
def student_dashboard():
    history = get_db().execute(
        "SELECT b.title, i.issue_date, i.return_date, i.fine FROM issues i "
        "JOIN books b ON b.book_id=i.book_id WHERE i.user_id=? AND "
        "i.return_date IS NOT NULL ORDER BY i.return_date DESC",
        (session["user_id"],)).fetchall()
    return render_template("student_dashboard.html",
                           issues=active_issues(session["user_id"]),
                           history=history, today=date.today().isoformat())


@app.route("/librarian")
@login_required("librarian")
def librarian_dashboard():
    return render_template("librarian_dashboard.html", issues=active_issues())


if __name__ == "__main__":
    init_db()
    app.run(debug=True)
