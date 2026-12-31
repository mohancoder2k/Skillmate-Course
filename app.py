import os
import smtplib
import hmac
import hashlib
import tempfile
import secrets
from datetime import date, timedelta, datetime
from email.message import EmailMessage
import mysql.connector
from reportlab.pdfgen import canvas
from reportlab.lib.utils import ImageReader
from config import Config
from flask import (
    Flask, render_template, request,
    redirect, url_for, flash, session
)
from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)
from database import get_db_connection
from units import UNITS

app = Flask(__name__)
app.secret_key = "course_completion_secret"


@app.route("/")
def home():
    return render_template("index.html")



@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        name = request.form.get("name", "").strip()
        college_register_no = request.form.get(
            "college_register_no", ""
        ).strip().upper()

        department = request.form.get("department", "").strip()
        year = request.form.get("year", "").strip()
        section = request.form.get("section", "").strip()

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not all([
            name, college_register_no, department,
            year, section, email, password
        ]):
            flash("All fields are required!", "error")
            return redirect(url_for("register"))

        if not year.isdigit() or int(year) not in (1, 2, 3, 4):
            flash("Please select a valid year.", "error")
            return redirect(url_for("register"))

        if password != confirm_password:
            flash("Passwords do not match!", "error")
            return redirect(url_for("register"))

        if len(password) < 8:
            flash("Password must contain at least 8 characters!", "error")
            return redirect(url_for("register"))

        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)

        try:
            cursor.execute("""
                SELECT id FROM users
                WHERE email = %s OR college_register_no = %s
            """, (email, college_register_no))

            if cursor.fetchone():
                flash(
                    "Email or college register number is already registered!",
                    "error"
                )
                return redirect(url_for("register"))

            otp = f"{secrets.randbelow(1000000):06d}"
            otp_hash = hash_registration_otp(otp)

            hashed_password = generate_password_hash(password)

            cursor.execute("""
                DELETE FROM pending_registrations
                WHERE email = %s OR college_register_no = %s
            """, (email, college_register_no))

            cursor.execute("""
                INSERT INTO pending_registrations
                (
                    name, college_register_no, department,
                    year, section, email, password_hash,
                    otp_hash, otp_expires_at, attempts
                )
                VALUES (
                    %s, %s, %s, %s, %s, %s, %s, %s,
                    DATE_ADD(NOW(), INTERVAL 5 MINUTE), 0
                )
            """, (
                name, college_register_no, department,
                int(year), section, email, hashed_password,
                otp_hash
            ))

            conn.commit()

            try:
                send_registration_otp(email, name, otp)

            except Exception:
                app.logger.exception("Registration OTP email failed")

                cursor.execute("""
                    DELETE FROM pending_registrations
                    WHERE email = %s
                """, (email,))
                conn.commit()

                flash(
                    "Unable to send verification email. Please try again.",
                    "error"
                )
                return redirect(url_for("register"))

            flash("OTP sent to your email address!", "success")
            return redirect(url_for("verify_registration"))

        except Exception:
            conn.rollback()
            app.logger.exception("Registration error")
            flash("Registration failed. Please try again.", "error")

        finally:
            cursor.close()
            conn.close()

    return render_template("register.html")


@app.route("/verify-registration", methods=["GET", "POST"])
def verify_registration():

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()
        otp = request.form.get("otp", "").strip()

        if not email or not otp.isdigit() or len(otp) != 6:
            flash("Enter a valid 6-digit OTP.", "error")
            return redirect(url_for("verify_registration"))

        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)

        try:
            cursor.execute("""
                SELECT *,
                       (otp_expires_at <= NOW()) AS is_expired
                FROM pending_registrations
                WHERE email = %s
            """, (email,))

            pending = cursor.fetchone()

            if not pending:
                flash(
                    "Registration not found. Please register again.",
                    "error"
                )
                return redirect(url_for("register"))

            # Check expiry using MySQL's own clock.
            if pending["is_expired"]:
                cursor.execute("""
                    DELETE FROM pending_registrations
                    WHERE email = %s
                """, (email,))
                conn.commit()

                flash("OTP expired. Please register again.", "error")
                return redirect(url_for("register"))

            if pending["attempts"] >= 5:
                cursor.execute("""
                    DELETE FROM pending_registrations
                    WHERE email = %s
                """, (email,))
                conn.commit()

                flash(
                    "Too many incorrect attempts. Please register again.",
                    "error"
                )
                return redirect(url_for("register"))

            submitted_hash = hash_registration_otp(otp)

            if not hmac.compare_digest(
                submitted_hash,
                pending["otp_hash"]
            ):
                cursor.execute("""
                    UPDATE pending_registrations
                    SET attempts = attempts + 1
                    WHERE email = %s
                """, (email,))
                conn.commit()

                flash("Incorrect OTP. Please try again.", "error")
                return redirect(url_for("verify_registration"))

            # Create the actual student account.
            cursor.execute("""
                INSERT INTO users
                (
                    name, college_register_no, department,
                    year, section, email, password_hash
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s)
            """, (
                pending["name"],
                pending["college_register_no"],
                pending["department"],
                pending["year"],
                pending["section"],
                pending["email"],
                pending["password_hash"]
            ))

            cursor.execute("""
                DELETE FROM pending_registrations
                WHERE email = %s
            """, (email,))

            conn.commit()

            flash(
                "Email verified! Registration successful. Please login.",
                "success"
            )
            return redirect(url_for("login"))

        except Exception:
            conn.rollback()
            app.logger.exception("OTP verification error")

            flash("Verification failed. Please try again.", "error")

        finally:
            cursor.close()
            conn.close()

    return render_template("verify_registration.html")


# STUDENT LOGIN
@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)

        try:
            cursor.execute(
                "SELECT * FROM users WHERE email = %s",
                (email,)
            )

            user = cursor.fetchone()

        finally:
            cursor.close()
            conn.close()

        if user and check_password_hash(
            user["password_hash"], password
        ):

            if user["is_admin"]:
                flash("Please use the admin login.", "error")
                return redirect(url_for("login"))

            session.clear()
            session["user_id"] = user["id"]
            session["user_name"] = user["name"]

            return redirect(url_for("dashboard"))

        flash("Invalid email or password!", "error")

    return render_template("login.html")


# UNITS, VIDEOS AND QUIZZES
def get_progress(user_id):
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    try:
        cursor.execute("SELECT unit, answers, score, passed FROM unit_progress WHERE user_id = %s", (user_id,))
        return {row["unit"]: row for row in cursor.fetchall()}
    finally:
        cursor.close()
        conn.close()


def run_sql(sql, params):
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        cursor.execute(sql, params)
        conn.commit()
        return cursor.rowcount
    finally:
        cursor.close()
        conn.close()


def all_cleared(progress):
    return all(progress.get(n, {}).get("passed") for n in UNITS)


def is_open(unit, progress):
    return unit in UNITS and (unit == 1 or bool(progress.get(unit - 1, {}).get("passed")))


def quiz_state(unit, row):
    if row is None:
        return {"started": False}
    done = len(row["answers"])
    questions = UNITS[unit]["questions"]
    if done == len(questions):
        return {"started": True, "finished": True, "score": row["score"],
                "total": done, "passed": bool(row["passed"])}
    text, options, _ = questions[done]
    return {"started": True, "finished": False, "questionNo": done + 1,
            "total": len(questions), "question": text, "options": options}


@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        return redirect(url_for("login"))
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    try:
        cursor.execute("SELECT certificate_status FROM users WHERE id = %s", (session["user_id"],))
        student = cursor.fetchone()
    finally:
        cursor.close()
        conn.close()
    if not student:
        session.clear()
        return redirect(url_for("login"))
    progress = get_progress(session["user_id"])
    return render_template("dashboard.html", name=session["user_name"], units=UNITS,
                           progress=progress, open_units=[n for n in UNITS if is_open(n, progress)],
                           cleared=all_cleared(progress),
                           certificate_status=student["certificate_status"])


@app.route("/unit/<int:unit>")
def unit_page(unit):
    if "user_id" not in session:
        return redirect(url_for("login"))
    if not is_open(unit, get_progress(session["user_id"])):
        flash("Clear the previous unit first.", "error")
        return redirect(url_for("dashboard"))
    return render_template("unit.html", unit=unit, info=UNITS[unit], has_next=unit + 1 in UNITS)


@app.route("/api/units/<int:unit>/current")
def current_question(unit):
    if "user_id" not in session:
        return {"error": "Please login again."}, 401
    progress = get_progress(session["user_id"])
    if not is_open(unit, progress):
        return {"error": "This unit is locked."}, 403
    return quiz_state(unit, progress.get(unit))


@app.route("/api/units/<int:unit>/start", methods=["POST"])
def start_quiz(unit):
    if "user_id" not in session or not request.is_json:
        return {"error": "Please login again."}, 401
    user_id = session["user_id"]
    progress = get_progress(user_id)
    if not is_open(unit, progress):
        return {"error": "This unit is locked."}, 403
    row = progress.get(unit)
    if row is None:
        run_sql("INSERT IGNORE INTO unit_progress (user_id, unit) VALUES (%s, %s)", (user_id, unit))
    elif len(row["answers"]) == len(UNITS[unit]["questions"]) and not row["passed"]:
        # Retake is allowed only after a failed attempt.
        run_sql("UPDATE unit_progress SET answers = '', score = 0 WHERE user_id = %s AND unit = %s",
                (user_id, unit))
    return quiz_state(unit, get_progress(user_id)[unit])


@app.route("/api/units/<int:unit>/answer", methods=["POST"])
def save_answer(unit):
    if "user_id" not in session:
        return {"error": "Please login again."}, 401
    data = request.get_json(silent=True) or {}
    user_id = session["user_id"]
    progress = get_progress(user_id)
    row = progress.get(unit)
    if not is_open(unit, progress) or row is None:
        return {"error": "Start the quiz first."}, 403
    questions = UNITS[unit]["questions"]
    done = len(row["answers"])
    choice = data.get("choice")
    if done >= len(questions) or data.get("questionNo") != done + 1 or choice not in ("A", "B", "C", "D"):
        return {"error": "That is not the current question."}, 409

    answers = row["answers"] + choice
    score = passed = 0
    if len(answers) == len(questions):
        score = sum(a == q[2] for a, q in zip(answers, questions))
        passed = int(score * 100 > 60 * len(questions))  # at least 13 of 20
    changed = run_sql(
        "UPDATE unit_progress SET answers = %s, score = %s, passed = %s "
        "WHERE user_id = %s AND unit = %s AND answers = %s",
        (answers, score, passed, user_id, unit, row["answers"]))
    if changed != 1:
        return {"error": "That answer was already saved."}, 409

    progress = get_progress(user_id)
    if passed and all_cleared(progress):
        total = sum(len(u["questions"]) for u in UNITS.values())
        percent = sum(p["score"] for p in progress.values()) * 100 / total
        run_sql("UPDATE users SET test_score = %s WHERE id = %s", (percent, user_id))
    return quiz_state(unit, progress[unit])


# PAYMENT ACCESS
@app.route("/payment", methods=["GET", "POST"])
def payment():
    if "user_id" not in session:
        return redirect(url_for("login"))

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    try:
        cursor.execute(
            "SELECT test_score FROM users WHERE id = %s",
            (session["user_id"],)
        )
        student = cursor.fetchone()

        if not student or not all_cleared(get_progress(session["user_id"])):
            flash("Clear all 5 units before applying.", "error")
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            transaction_id = request.form.get(
                "transaction_id", ""
            ).strip()

            if not transaction_id:
                flash("Please enter your UPI transaction ID.", "error")
            else:
                # Do not allow another submission while one is pending
                # or already verified.
                cursor.execute(
                    """
                    SELECT id, status FROM payments
                    WHERE user_id = %s
                    AND status IN ('Pending', 'Verified')
                    """,
                    (session["user_id"],)
                )
                existing = cursor.fetchone()

                if existing:
                    flash(
                        "You already have a pending or verified payment.",
                        "error"
                    )
                else:
                    cursor.execute(
                        """
                        INSERT INTO payments (user_id, transaction_id)
                        VALUES (%s, %s)
                        """,
                        (session["user_id"], transaction_id)
                    )
                    conn.commit()
                    flash(
                        "Payment submitted! Waiting for admin verification.",
                        "success"
                    )
                    return redirect(url_for("dashboard"))

        cursor.execute(
            """
            SELECT status, transaction_id
            FROM payments
            WHERE user_id = %s
            ORDER BY id DESC LIMIT 1
            """,
            (session["user_id"],)
        )
        payment_record = cursor.fetchone()

    except mysql.connector.IntegrityError:
        conn.rollback()
        flash("This transaction ID has already been submitted.", "error")
        payment_record = None

    finally:
        cursor.close()
        conn.close()

    return render_template(
        "payment.html",
        payment_record=payment_record
    )

@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)

        try:
            cursor.execute(
                "SELECT * FROM users WHERE email = %s AND is_admin = TRUE",
                (email,)
            )
            admin = cursor.fetchone()
        finally:
            cursor.close()
            conn.close()

        if admin and check_password_hash(
            admin["password_hash"], password
        ):
            session.clear()
            session["admin_id"] = admin["id"]
            session["admin_name"] = admin["name"]
            return redirect(url_for("admin_dashboard"))

        flash("Invalid admin email or password.", "error")

    return render_template("admin_login.html")


@app.route("/admin/logout")
def admin_logout():
    session.pop("admin_id", None)
    session.pop("admin_name", None)
    return redirect(url_for("admin_login"))


@app.route("/admin/dashboard")
def admin_dashboard():
    if "admin_id" not in session:
        return redirect(url_for("admin_login"))

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT
                payments.id AS payment_id,
                users.id AS user_id,
                users.name,
                users.college_register_no,
                users.department,
                users.year,
                users.section,
                users.email,
                users.test_score,
                users.certificate_status,
                payments.transaction_id,
                payments.status,
                payments.submitted_at

            FROM payments
            JOIN users ON payments.user_id = users.id

            ORDER BY payments.submitted_at DESC
        """)

        payments = cursor.fetchall()

    finally:
        cursor.close()
        conn.close()

    return render_template(
        "admin_dashboard.html",
        payments=payments
    )


@app.route(
    "/admin/payment/<int:payment_id>/<action>",
    methods=["POST"]
)
def review_payment(payment_id, action):
    if "admin_id" not in session:
        return redirect(url_for("admin_login"))

    if action not in ("verify", "reject"):
        flash("Invalid payment action.", "error")
        return redirect(url_for("admin_dashboard"))

    new_status = "Verified" if action == "verify" else "Rejected"

    conn = get_db_connection()
    cursor = conn.cursor()

    try:
        cursor.execute("""
            UPDATE payments
            SET status = %s,
                reviewed_at = NOW(),
                reviewed_by = %s
            WHERE id = %s AND status = 'Pending'
        """, (new_status, session["admin_id"], payment_id))

        conn.commit()
        updated = cursor.rowcount == 1

    except Exception:
        conn.rollback()
        raise

    finally:
        cursor.close()
        conn.close()

    if not updated:
        flash("Payment not found or already reviewed.", "error")
        return redirect(url_for("admin_dashboard"))

    if action == "reject":
        flash("Payment rejected.", "success")
        return redirect(url_for("admin_dashboard"))

    try:
        create_and_send_certificate(payment_id)
        flash(
            "Payment verified! Certificate generated and emailed.",
            "success"
        )
    except Exception as error:
        print("Certificate email error:", error)

        # Payment stays Verified. Only certificate delivery failed.
        conn = get_db_connection()
        cursor = conn.cursor()
        try:
            cursor.execute("""
                UPDATE users
                JOIN payments ON users.id = payments.user_id
                SET users.certificate_status = 'Email Failed'
                WHERE payments.id = %s
            """, (payment_id,))
            conn.commit()
        finally:
            cursor.close()
            conn.close()

        flash(
            "Payment verified, but certificate email failed. "
            "Please check email settings and retry.",
            "error"
        )

    return redirect(url_for("admin_dashboard"))

@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()

        if not email:
            flash("Please enter your registered email.", "error")
            return redirect(url_for("forgot_password"))

        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)

        try:
            cursor.execute("""
                SELECT id FROM users
                WHERE email = %s
            """, (email,))

            user = cursor.fetchone()

            if not user:
                flash(
                    "No account found with this email address.",
                    "error"
                )
                return redirect(url_for("forgot_password"))

            otp = f"{secrets.randbelow(1000000):06d}"
            otp_hash = hash_registration_otp(otp)

            cursor.execute("""
                DELETE FROM password_resets
                WHERE email = %s
            """, (email,))

            cursor.execute("""
                INSERT INTO password_resets
                (email, otp_hash, otp_expires_at, attempts)
                VALUES (
                    %s, %s,
                    DATE_ADD(NOW(), INTERVAL 5 MINUTE),
                    0
                )
            """, (email, otp_hash))

            conn.commit()

            try:
                send_password_reset_otp(email, otp)

            except Exception:
                app.logger.exception("Password reset OTP email failed")

                cursor.execute("""
                    DELETE FROM password_resets
                    WHERE email = %s
                """, (email,))
                conn.commit()

                flash(
                    "Unable to send OTP. Please try again.",
                    "error"
                )
                return redirect(url_for("forgot_password"))

            session["password_reset_email"] = email

            flash("Password reset OTP sent to your email!", "success")
            return redirect(url_for("reset_password"))

        except Exception:
            conn.rollback()
            app.logger.exception("Forgot password error")

            flash("Something went wrong. Please try again.", "error")

        finally:
            cursor.close()
            conn.close()

    return render_template("forgot_password.html")

@app.route("/reset-password", methods=["GET", "POST"])
def reset_password():

    email = session.get("password_reset_email")

    if not email:
        flash("Please request a password reset OTP first.", "error")
        return redirect(url_for("forgot_password"))

    if request.method == "POST":

        otp = request.form.get("otp", "").strip()
        new_password = request.form.get("new_password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not otp.isdigit() or len(otp) != 6:
            flash("Enter a valid 6-digit OTP.", "error")
            return redirect(url_for("reset_password"))

        if len(new_password) < 8:
            flash(
                "Password must contain at least 8 characters.",
                "error"
            )
            return redirect(url_for("reset_password"))

        if new_password != confirm_password:
            flash("Passwords do not match!", "error")
            return redirect(url_for("reset_password"))

        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)

        try:
            cursor.execute("""
                SELECT *,
                       (otp_expires_at <= NOW()) AS is_expired
                FROM password_resets
                WHERE email = %s
            """, (email,))

            reset = cursor.fetchone()

            if not reset:
                session.pop("password_reset_email", None)
                flash("Reset request not found. Please try again.", "error")
                return redirect(url_for("forgot_password"))

            if reset["is_expired"]:
                cursor.execute("""
                    DELETE FROM password_resets
                    WHERE email = %s
                """, (email,))
                conn.commit()

                session.pop("password_reset_email", None)

                flash("OTP expired. Please request a new OTP.", "error")
                return redirect(url_for("forgot_password"))

            if reset["attempts"] >= 5:
                cursor.execute("""
                    DELETE FROM password_resets
                    WHERE email = %s
                """, (email,))
                conn.commit()

                session.pop("password_reset_email", None)

                flash(
                    "Too many incorrect attempts. Request a new OTP.",
                    "error"
                )
                return redirect(url_for("forgot_password"))

            submitted_hash = hash_registration_otp(otp)

            if not hmac.compare_digest(
                submitted_hash,
                reset["otp_hash"]
            ):
                cursor.execute("""
                    UPDATE password_resets
                    SET attempts = attempts + 1
                    WHERE email = %s
                """, (email,))
                conn.commit()

                flash("Incorrect OTP. Please try again.", "error")
                return redirect(url_for("reset_password"))

            hashed_password = generate_password_hash(new_password)

            cursor.execute("""
                UPDATE users
                SET password_hash = %s
                WHERE email = %s
            """, (hashed_password, email))

            cursor.execute("""
                DELETE FROM password_resets
                WHERE email = %s
            """, (email,))

            conn.commit()

            session.pop("password_reset_email", None)

            flash(
                "Password reset successful! Please login with your new password.",
                "success"
            )

            return redirect(url_for("login"))

        except Exception:
            conn.rollback()
            app.logger.exception("Password reset error")

            flash("Password reset failed. Please try again.", "error")

        finally:
            cursor.close()
            conn.close()

    return render_template("reset_password.html")


# LOGOUT
@app.route("/logout")
def logout():

    session.clear()

    flash("You have logged out successfully.", "success")

    return redirect(url_for("login"))



def generate_certificate(student_name, certificate_id):

    # Save the temporary PDF in Vercel's writable directory.
    file_path = os.path.join(
        "/tmp",
        f"certificate_{certificate_id}.pdf"
    )

    template_path = os.path.join(
        "static", "images", "certificate_template.png"
    )

    # Match the PDF page to the template image dimensions.
    page_width = 1152
    page_height = 864

    pdf = canvas.Canvas(
        file_path,
        pagesize=(page_width, page_height)
    )

    # Draw the original certificate design.
    pdf.drawImage(
        ImageReader(template_path),
        0, 0,
        width=page_width,
        height=page_height
    )

    pdf.setFillColorRGB(0.08, 0.12, 0.22)

    # Student's name.
    pdf.setFont("Times-Bold", 30)
    pdf.drawCentredString(
        page_width / 2,
        405,
        student_name
    )

    # Course name.
    course_name = os.getenv(
        "COURSE_NAME",
        "Computer Fundamentals"
    )

    pdf.setFont("Times-Bold", 22)
    pdf.drawCentredString(
        page_width / 2,
        300,
        course_name
    )

    # Completion date.
    pdf.setFont("Times-Roman", 15)
    pdf.drawCentredString(
        page_width / 2,
        165,
        date.today().strftime("%d-%m-%Y")
    )

    pdf.save()

    return file_path

def send_password_reset_otp(student_email, otp):

    sender_email = os.getenv("SMTP_EMAIL")
    app_password = os.getenv("SMTP_APP_PASSWORD")

    if not sender_email or not app_password:
        raise ValueError("Email settings are missing.")

    message = EmailMessage()

    message["Subject"] = "Skillmate - Password Reset OTP"
    message["From"] = sender_email
    message["To"] = student_email

    message.set_content(f"""Hello,

We received a request to reset your Skillmate account password.

Your password reset OTP is:

{otp}

This OTP is valid for 5 minutes.

Do not share this OTP with anyone.

If you did not request this password reset, please ignore this email.

Regards,
Skillmate Software Solutions
""")

    with smtplib.SMTP_SSL("smtp.gmail.com", 465) as smtp:
        smtp.login(sender_email, app_password)
        smtp.send_message(message)


def send_registration_otp(student_email, student_name, otp):

    sender_email = os.getenv("SMTP_EMAIL")
    app_password = os.getenv("SMTP_APP_PASSWORD")

    if not sender_email or not app_password:
        raise ValueError("Email settings are missing.")

    message = EmailMessage()
    message["Subject"] = "Skillmate - Email Verification OTP"
    message["From"] = sender_email
    message["To"] = student_email

    message.set_content(f"""
Hello {student_name},

Welcome to Skillmate Software Solutions!

Your email verification OTP is:

{otp}

This OTP is valid for 5 minutes.

Do not share this OTP with anyone.

Regards,
Skillmate Software Solutions
""")

    with smtplib.SMTP_SSL("smtp.gmail.com", 465) as smtp:
        smtp.login(sender_email, app_password)
        smtp.send_message(message)

def hash_registration_otp(otp):
    secret = app.secret_key.encode("utf-8")

    return hmac.new(
        secret,
        otp.encode("utf-8"),
        hashlib.sha256
    ).hexdigest()

def send_certificate_email(student_email, student_name, pdf_path):
    sender_email = os.getenv("SMTP_EMAIL")
    app_password = os.getenv("SMTP_APP_PASSWORD")

    if not sender_email or not app_password:
        raise ValueError("Email settings are missing in .env")

    message = EmailMessage()
    message["Subject"] = "Your Course Completion Certificate"
    message["From"] = sender_email
    message["To"] = student_email

    message.set_content(
        f"""Hello {student_name},

Congratulations!

Your payment has been verified and your course completion certificate
is attached to this email.

Thank you for completing the course.

Regards,
Skillmate Software Solution
"""
    )

    with open(pdf_path, "rb") as certificate:
        message.add_attachment(
            certificate.read(),
            maintype="application",
            subtype="pdf",
            filename=os.path.basename(pdf_path)
        )

    with smtplib.SMTP_SSL("smtp.gmail.com", 465) as smtp:
        smtp.login(sender_email, app_password)
        smtp.send_message(message)


def create_and_send_certificate(payment_id):

    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)

    pdf_path = None

    try:
        # Fetch student and payment details
        cursor.execute("""
            SELECT
                users.id AS user_id,
                users.name,
                users.email,
                payments.status
            FROM payments
            JOIN users ON payments.user_id = users.id
            WHERE payments.id = %s
        """, (payment_id,))

        student = cursor.fetchone()

        if not student:
            raise ValueError("Payment record not found.")

        if student["status"] != "Verified":
            raise ValueError("Payment is not verified.")

        # Generate certificate PDF
        pdf_path = generate_certificate(
            student["name"],
            payment_id
        )

        # Email certificate to student
        send_certificate_email(
            student["email"],
            student["name"],
            pdf_path
        )

        # Update certificate status after successful email
        cursor.execute("""
            UPDATE users
            SET certificate_status = 'Generated',
                certificate_file = NULL,
                certificate_sent_at = NOW()
            WHERE id = %s
        """, (student["user_id"],))

        conn.commit()

        print("Certificate generated and emailed successfully!")

    except Exception:
        conn.rollback()
        raise

    finally:
        # Remove temporary PDF whether email succeeds or fails
        if pdf_path and os.path.exists(pdf_path):
            try:
                os.remove(pdf_path)
                print("Temporary certificate PDF deleted.")
            except OSError as error:
                print("Certificate cleanup error:", error)

        cursor.close()
        conn.close()


@app.route(
    "/admin/resend-certificate/<int:payment_id>",
    methods=["POST"]
)
def resend_certificate(payment_id):
    if "admin_id" not in session:
        return redirect(url_for("admin_login"))

    try:
        create_and_send_certificate(payment_id)
        flash("Certificate emailed successfully!", "success")

    except Exception as error:
        print("Certificate resend error:", error)
        flash("Email failed again. Check your SMTP settings.", "error")

    return redirect(url_for("admin_dashboard"))

if __name__ == "__main__":
    app.run(debug=True)
