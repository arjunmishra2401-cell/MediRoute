from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    flash,
    jsonify,
)
from werkzeug.security import generate_password_hash, check_password_hash
import mysql.connector
import os
import re
import logging
import secrets
import hmac
import uuid
from datetime import datetime, timedelta
from dotenv import load_dotenv
from werkzeug.utils import secure_filename
from werkzeug.middleware.proxy_fix import ProxyFix
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

load_dotenv()  # Load local .env for development; production uses the systemd EnvironmentFile.

app = Flask(__name__)

# Login throttling. Use shared Redis storage in multi-instance production;
# memory:// is intended only for local development and single-process testing.
limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=[],
    storage_uri=os.environ.get("RATELIMIT_STORAGE_URI", "memory://"),
    headers_enabled=True,
)

# Trust exactly one reverse proxy only when the EC2 app is reachable exclusively
# through the ALB security group. Never enable this for a directly exposed app.
if os.environ.get("TRUST_PROXY", "false").lower() == "true":
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024 + 256 * 1024
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
app.config["SESSION_REFRESH_EACH_REQUEST"] = True
try:
    _session_timeout = int(os.environ.get("SESSION_TIMEOUT_MINUTES", "30"))
except ValueError as exc:
    raise RuntimeError("SESSION_TIMEOUT_MINUTES must be an integer.") from exc
if _session_timeout < 5 or _session_timeout > 720:
    raise RuntimeError("SESSION_TIMEOUT_MINUTES must be between 5 and 720.")
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=_session_timeout)

# ------------------------------------------
# Flask Session Configuration
# ------------------------------------------

app.secret_key = os.environ.get("FLASK_SECRET_KEY")

if not app.secret_key:
    raise RuntimeError(
        "FLASK_SECRET_KEY is not set. Set it in your terminal before running Flask."
    )

APP_ENV = os.environ.get("APP_ENV", "development").lower()
if APP_ENV == "production":
    if os.environ.get("FLASK_DEBUG", "false").lower() == "true":
        raise RuntimeError("FLASK_DEBUG must be false in production.")
    if not app.config["SESSION_COOKIE_SECURE"]:
        raise RuntimeError("COOKIE_SECURE=true is required in production HTTPS deployments.")
    if os.environ.get("TRUST_PROXY", "false").lower() != "true":
        raise RuntimeError("TRUST_PROXY=true is required behind the configured Application Load Balancer.")
    if os.environ.get("RATELIMIT_STORAGE_URI", "memory://").startswith("memory://"):
        raise RuntimeError("Production must use shared Redis rate-limit storage; memory:// is not safe across workers/instances.")
    if os.environ.get("DB_USER", "").strip().lower() in {"", "root"}:
        raise RuntimeError("Production must use a dedicated non-root DB_USER.")
    if not os.environ.get("DB_PASSWORD"):
        raise RuntimeError("DB_PASSWORD must be supplied through the production secret configuration.")


# ------------------------------------------
# MySQL Database Connection
# ------------------------------------------

def get_db_connection():
    # Local defaults support the existing WAMP development setup. Production
    # requires explicit RDS credentials and never falls back to MySQL root.
    if APP_ENV == "production":
        required = ("DB_HOST", "DB_USER", "DB_PASSWORD", "DB_NAME")
        missing = [key for key in required if not os.environ.get(key)]
        if missing:
            raise RuntimeError("Missing production database settings: " + ", ".join(missing))
    return mysql.connector.connect(
        host=os.environ.get("DB_HOST", "localhost"),
        user=os.environ.get("DB_USER", "root"),
        password=os.environ.get("DB_PASSWORD", ""),
        database=os.environ.get("DB_NAME", "medi_route"),
        port=int(os.environ.get("DB_PORT", "3306")),
        connection_timeout=10,
        autocommit=False
    )


# ------------------------------------------
# Optional AWS integrations (RDS via DB_* env vars,
# S3 for emergency attachments, CloudWatch for logs)
# ------------------------------------------
ALLOWED_ATTACHMENT_EXTENSIONS = {"jpg", "jpeg", "png", "pdf"}
MAX_ATTACHMENT_BYTES = 5 * 1024 * 1024


def configure_cloudwatch_logging():
    """Enable CloudWatch Logs when configured; local development stays simple."""
    log_group = os.environ.get("CLOUDWATCH_LOG_GROUP")
    if not log_group:
        return
    try:
        import watchtower
        handler = watchtower.CloudWatchLogHandler(
            log_group=log_group,
            stream_name=os.environ.get("CLOUDWATCH_LOG_STREAM", "mediroute-{strftime:%Y-%m-%d}"),
            create_log_group=os.environ.get("CLOUDWATCH_CREATE_LOG_GROUP", "false").lower() == "true",
        )
        handler.setLevel(logging.INFO)
        app.logger.addHandler(handler)
        app.logger.setLevel(logging.INFO)
        app.logger.info("MediRoute CloudWatch logging initialized")
    except Exception:
        app.logger.exception("CloudWatch logging could not be initialized")


configure_cloudwatch_logging()


@app.before_request
def protect_state_changing_requests():
    """Create a per-session CSRF token and validate every state-changing POST."""
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    if request.method == "POST":
        supplied = request.form.get("csrf_token") or request.headers.get("X-CSRFToken", "")
        expected = session.get("csrf_token", "")
        if not supplied or not expected or not hmac.compare_digest(supplied, expected):
            return jsonify({"error": "Your session token is missing or expired. Refresh the page and try again."}), 400


@app.context_processor
def inject_csrf_token():
    return {"csrf_token": session.get("csrf_token", "")}


@app.after_request
def add_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "geolocation=(self), camera=(), microphone=()")
    if app.config["SESSION_COOKIE_SECURE"]:
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    if session.get("role") in {"patient", "driver", "admin"}:
        response.headers.setdefault("Cache-Control", "no-store, private")
    return response


def validate_emergency_attachment(file_storage):
    """Validate attachment name, size and file signature before creating a request."""
    if not file_storage or not file_storage.filename:
        return
    filename = secure_filename(file_storage.filename)
    if not filename or "." not in filename:
        raise ValueError("Choose a JPG, PNG, or PDF attachment.")
    extension = filename.rsplit(".", 1)[1].lower()
    if extension not in ALLOWED_ATTACHMENT_EXTENSIONS:
        raise ValueError("Only JPG, PNG, and PDF attachments are allowed.")
    content = file_storage.read(MAX_ATTACHMENT_BYTES + 1)
    file_storage.stream.seek(0)
    if len(content) > MAX_ATTACHMENT_BYTES:
        raise ValueError("Attachment must be 5 MB or smaller.")
    signatures = {
        "jpg": content.startswith(b"\xff\xd8\xff"),
        "jpeg": content.startswith(b"\xff\xd8\xff"),
        "png": content.startswith(b"\x89PNG\r\n\x1a\n"),
        "pdf": content.startswith(b"%PDF-"),
    }
    if not signatures.get(extension, False):
        raise ValueError("The file content does not match its extension. Upload a valid JPG, PNG, or PDF.")


def upload_emergency_attachment(file_storage, emergency_id):
    """Upload an optional attachment to a private S3 bucket; return its object key."""
    if not file_storage or not file_storage.filename:
        return None
    filename = secure_filename(file_storage.filename)
    if not filename or "." not in filename:
        raise ValueError("Choose a JPG, PNG, or PDF attachment.")
    extension = filename.rsplit(".", 1)[1].lower()
    if extension not in ALLOWED_ATTACHMENT_EXTENSIONS:
        raise ValueError("Only JPG, PNG, and PDF attachments are allowed.")
    content = file_storage.read(MAX_ATTACHMENT_BYTES + 1)
    if len(content) > MAX_ATTACHMENT_BYTES:
        raise ValueError("Attachment must be 5 MB or smaller.")
    # Do not trust the filename extension or browser-supplied Content-Type.
    signatures = {
        "jpg": content.startswith(b"\xff\xd8\xff"),
        "jpeg": content.startswith(b"\xff\xd8\xff"),
        "png": content.startswith(b"\x89PNG\r\n\x1a\n"),
        "pdf": content.startswith(b"%PDF-"),
    }
    if not signatures.get(extension, False):
        raise ValueError("The file content does not match its extension. Upload a valid JPG, PNG, or PDF.")
    bucket = os.environ.get("S3_BUCKET")
    if not bucket:
        raise RuntimeError("S3_BUCKET is not configured. Remove the attachment or configure S3.")
    import boto3
    from io import BytesIO
    key = f"emergency-attachments/{emergency_id}/{uuid.uuid4().hex}-{filename}"
    content_type = "application/pdf" if extension == "pdf" else f"image/{'jpeg' if extension in ('jpg','jpeg') else 'png'}"
    boto3.client("s3", region_name=os.environ.get("AWS_REGION") or None).upload_fileobj(
        BytesIO(content), bucket, key,
        ExtraArgs={"ContentType": content_type, "ServerSideEncryption": "AES256"}
    )
    return key


# Lightweight ALB health check. It deliberately does not expose DB or AWS
# diagnostics; deeper dependency checks belong in monitoring, not public output.
@app.route("/health", methods=["GET"])
def health_check():
    return jsonify({"status": "ok", "service": "mediroute"}), 200


# ------------------------------------------
# Home Page
# ------------------------------------------

@app.route("/")
def home():
    return render_template("home.html")


# ------------------------------------------
# Patient Registration
# ------------------------------------------

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "GET":
        return render_template("register.html")

    name = request.form.get("name", "").strip()
    email = request.form.get("email", "").strip().lower()
    phone = request.form.get("phone", "").strip()
    password = request.form.get("password", "")

    # Validate submitted information
    if not name or not email or not password:
        return "Name, email, and password are required.", 400

    if len(name) > 100 or len(email) > 150:
        return "One or more fields exceed the allowed length.", 400
    if phone and not re.fullmatch(r"[6-9]\d{9}", phone):
        return "Enter a valid 10-digit Indian mobile number starting with 6, 7, 8, or 9.", 400

    if len(password) < 8 or len(password) > 128:
        return "Password must contain between 8 and 128 characters.", 400

    # Hash the password before storing it
    hashed_password = generate_password_hash(password)

    db = get_db_connection()
    cursor = db.cursor()

    try:
        query = """
            INSERT INTO users
                (name, email, password, phone, role)
            VALUES (%s, %s, %s, %s, %s)
        """

        values = (
            name,
            email,
            hashed_password,
            phone or None,
            "patient"
        )

        cursor.execute(query, values)
        db.commit()

        flash("Registration successful! Please login.", "success")
        return redirect(url_for("login"))
    
    except mysql.connector.IntegrityError as error:
        db.rollback()

        if error.errno == 1062:
            return "This email is already registered.", 409

        app.logger.exception("Registration integrity error")
        return "Unable to register this account.", 500

    except mysql.connector.Error:
        db.rollback()
        app.logger.exception("Database error during registration")
        return "Unable to complete registration due to a database error.", 500

    finally:
        cursor.close()
        db.close()


# ------------------------------------------
# Patient Login
# ------------------------------------------

@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def login():

    if request.method == "GET":
        return render_template("login.html")

    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "")

    if not email or not password:
        return render_template(
            "login.html",
            error="Please enter your email and password."
        ), 400

    db = get_db_connection()
    cursor = db.cursor(dictionary=True)

    try:
        cursor.execute(
            """
            SELECT id, name, email, password, role
            FROM users
            WHERE email = %s
            """,
            (email,)
        )

        user = cursor.fetchone()

        # Verify the stored password hash
        if (
            not user
            or not check_password_hash(user["password"], password)
        ):
            return render_template(
                "login.html",
                error="Invalid email or password."
            ), 401

        # This login route is for patients only
        if user["role"] != "patient":
            return render_template(
                "login.html",
                error="This login page is for patients."
            ), 403

        # Start a new authenticated session
        session.clear()
        session.permanent = True
        session["user_id"] = user["id"]
        session["user_name"] = user["name"]
        session["role"] = user["role"]

        return redirect(url_for("patient_dashboard"))

    finally:
        cursor.close()
        db.close()


# ------------------------------------------
# Protected Patient Dashboard
# ------------------------------------------

@app.route("/patient/dashboard")
def patient_dashboard():

    if (
        "user_id" not in session
        or session.get("role") != "patient"
    ):
        return redirect(url_for("login"))

    return render_template(
        "patient_dashboard.html",
        name=session["user_name"]
    )

# ------------------------------------------
# Emergency Ambulance Request
# ------------------------------------------

@app.route("/emergency/request", methods=["GET", "POST"])
def emergency_request():

    # Only logged-in patients can submit requests
    if (
        "user_id" not in session
        or session.get("role") != "patient"
    ):
        return redirect(url_for("login"))

    if request.method == "GET":
        return render_template("emergency_request.html")

    # Get form data
    pickup_address = request.form.get("pickup_address", "").strip()
    emergency_type = request.form.get("emergency_type", "").strip()
    description = request.form.get("description", "").strip()
    priority = request.form.get("priority", "normal").strip().lower()
    emergency_contact_name = request.form.get("emergency_contact_name", "").strip()
    emergency_contact_phone = request.form.get("emergency_contact_phone", "").strip()
    if priority not in {"critical", "high", "normal"}:
        return render_template("emergency_request.html", error="Please select a valid emergency priority."), 400
    if len(emergency_contact_name) > 100:
        return render_template("emergency_request.html", error="Emergency contact name is too long."), 400
    if emergency_contact_phone and not re.fullmatch(r"[6-9]\d{9}", emergency_contact_phone):
        return render_template("emergency_request.html", error="Enter a valid 10-digit Indian emergency contact number."), 400
    try:
        patient_latitude = float(request.form.get("latitude", ""))
        patient_longitude = float(request.form.get("longitude", ""))
        if not (-90 <= patient_latitude <= 90 and -180 <= patient_longitude <= 180):
            raise ValueError()
    except (TypeError, ValueError):
        return render_template(
            "emergency_request.html",
            error="Please allow location access and capture your current GPS location before submitting."
        ), 400

    # Validate required fields
    allowed_types = {
        "Accident",
        "Medical Emergency",
        "Other"
    }

    if not pickup_address or len(pickup_address) > 255:
        return render_template(
            "emergency_request.html",
            error="Please enter a valid pickup address."
        ), 400

    if emergency_type not in allowed_types:
        return render_template(
            "emergency_request.html",
            error="Please select a valid emergency type."
        ), 400

    if len(description) > 2000:
        return render_template(
            "emergency_request.html",
            error="Description must be 2000 characters or fewer."
        ), 400

    attachment = request.files.get("attachment")
    if attachment and attachment.filename and not os.environ.get("S3_BUCKET"):
        return render_template(
            "emergency_request.html",
            error="Attachment upload is not configured. Remove the attachment or ask the administrator to configure S3."
        ), 503
    try:
        validate_emergency_attachment(attachment)
    except ValueError as validation_error:
        return render_template("emergency_request.html", error=str(validation_error)), 400

    # Connect to MySQL
    db = get_db_connection()
    cursor = db.cursor()

    try:
        query = """
            INSERT INTO emergency_requests
            (patient_id, pickup_address, latitude, longitude, emergency_type, description,
             priority, emergency_contact_name, emergency_contact_phone)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
        """

        values = (
            session["user_id"],
            pickup_address,
            patient_latitude,
            patient_longitude,
            emergency_type,
            description or None,
            priority,
            emergency_contact_name or None,
            emergency_contact_phone or None
        )

        cursor.execute(query, values)
        db.commit()

        request_id = cursor.lastrowid
        record_emergency_event(cursor, request_id, "request_created",
                               f"Emergency request created with {priority} priority.",
                               session["user_id"])
        db.commit()
        attachment = request.files.get("attachment")
        if attachment and attachment.filename:
            try:
                object_key = upload_emergency_attachment(attachment, request_id)
                cursor.execute("UPDATE emergency_requests SET attachment_key=%s WHERE id=%s", (object_key, request_id))
                db.commit()
            except (ValueError, RuntimeError) as upload_error:
                app.logger.warning("Emergency attachment was not uploaded: %s", upload_error)
                return str(upload_error), 400
            except Exception:
                app.logger.exception("Emergency attachment upload failed")
                return render_template(
                    "request_submitted.html",
                    message=f"Request #{request_id} was saved, but its attachment could not be uploaded. Please continue without the attachment.",
                    request_id=request_id
                ), 201

        try:
            assignment = assign_nearest_ambulance(request_id, patient_latitude, patient_longitude)
        except mysql.connector.Error:
            app.logger.exception("Request saved, but automatic assignment could not be completed.")
            assignment = None
        if assignment:
            message = f"Request #{request_id} submitted. A nearby ambulance has been notified; waiting for driver acceptance."
        else:
            message = f"Request #{request_id} submitted, but no eligible online ambulance is available yet. Your request remains pending."

        return render_template("request_submitted.html", message=message, request_id=request_id), 201

    except mysql.connector.Error:
        db.rollback()
        app.logger.exception("Failed to save emergency request")

        return (
            "Unable to submit your request right now. Please try again."
        ), 500

    finally:
        cursor.close()
        db.close()



# ------------------------------------------
# Automatic nearest-ambulance dispatch
# ------------------------------------------

def assign_nearest_ambulance(emergency_id, patient_lat, patient_lon, exclude_driver_ids=None):
    exclude_driver_ids = exclude_driver_ids or []
    db = get_db_connection()
    cursor = db.cursor(dictionary=True)
    try:
        exclusion = (" AND d.id NOT IN (" + ",".join(["%s"] * len(exclude_driver_ids)) + ")") if exclude_driver_ids else ""
        params = [patient_lat, patient_lon, patient_lat] + list(exclude_driver_ids)
        cursor.execute("""
            SELECT d.id AS driver_id, a.id AS ambulance_id,
              (6371 * ACOS(LEAST(1, GREATEST(-1,
                COS(RADIANS(%s))*COS(RADIANS(l.latitude))*
                COS(RADIANS(l.longitude)-RADIANS(%s)) +
                SIN(RADIANS(%s))*SIN(RADIANS(l.latitude))
              )))) AS distance_km
            FROM drivers d
            JOIN users u ON u.id=d.user_id AND u.role='driver'
            JOIN ambulances a ON a.driver_id=d.id AND a.status='available'
            JOIN ambulance_locations l ON l.driver_id=d.id
            WHERE d.availability='available'
              AND l.is_online=1
              AND l.updated_at >= NOW() - INTERVAL 2 MINUTE
              AND NOT EXISTS (
                SELECT 1 FROM ambulance_assignments aa
                WHERE aa.ambulance_id=a.id AND aa.completed_at IS NULL
                  AND COALESCE(aa.response_status,'pending') IN ('pending','accepted')
              )
        """ + exclusion + " ORDER BY distance_km ASC LIMIT 1", tuple(params))
        candidate = cursor.fetchone()
        if not candidate:
            return None
        cursor.execute("""
            INSERT INTO ambulance_assignments
              (emergency_id, ambulance_id, assigned_at, response_status)
            VALUES (%s,%s,CURRENT_TIMESTAMP,'pending')
        """, (emergency_id, candidate["ambulance_id"]))
        assignment_id = cursor.lastrowid
        cursor.execute("UPDATE emergency_requests SET status='assigned' WHERE id=%s", (emergency_id,))
        cursor.execute("UPDATE ambulances SET status='busy' WHERE id=%s", (candidate["ambulance_id"],))
        cursor.execute("UPDATE drivers SET availability='busy' WHERE id=%s", (candidate["driver_id"],))
        record_emergency_event(cursor, emergency_id, "ambulance_assigned",
                               f"Ambulance #{candidate['ambulance_id']} assigned; awaiting driver response.")
        db.commit()
        return {"assignment_id": assignment_id, "driver_id": candidate["driver_id"],
                "ambulance_id": candidate["ambulance_id"], "distance_km": float(candidate["distance_km"])}
    except mysql.connector.Error:
        db.rollback()
        app.logger.exception("Automatic ambulance assignment failed")
        raise
    finally:
        cursor.close()
        db.close()


@app.route("/api/driver/assignments")
def driver_assignments_api():
    if not driver_login_required():
        return jsonify({"error": "Driver login required."}), 401
    db = get_db_connection()
    cursor = db.cursor(dictionary=True)
    try:
        cursor.execute("""
            SELECT aa.id AS assignment_id, aa.response_status, er.status AS request_status,
              er.id AS emergency_id, er.pickup_address, er.latitude, er.longitude,
              er.emergency_type, er.description, er.created_at,
              er.priority, er.emergency_contact_name, er.emergency_contact_phone,
              er.attachment_key,
              u.name AS patient_name, u.phone AS patient_phone, a.vehicle_number
            FROM ambulance_assignments aa
            JOIN ambulances a ON a.id=aa.ambulance_id
            JOIN emergency_requests er ON er.id=aa.emergency_id
            JOIN users u ON u.id=er.patient_id
            WHERE a.driver_id=%s AND aa.completed_at IS NULL
              AND COALESCE(aa.response_status,'pending') IN ('pending','accepted')
            ORDER BY aa.assigned_at DESC
        """, (session["driver_id"],))
        assignments = cursor.fetchall()
        # Never expose the private S3 object key to the browser.
        for assignment in assignments:
            assignment["has_attachment"] = bool(assignment.pop("attachment_key", None))
        return jsonify({"assignments": assignments})
    except mysql.connector.Error:
        app.logger.exception("Could not load driver assignments")
        return jsonify({"error": "Could not load assignments."}), 500
    finally:
        cursor.close()
        db.close()


@app.route("/driver/assignment/<int:assignment_id>/attachment")
def driver_assignment_attachment(assignment_id):
    """Allow only the driver assigned to this active request to view its attachment."""
    if not driver_login_required():
        return redirect(url_for("driver_login"))

    db = get_db_connection()
    cursor = db.cursor(dictionary=True)
    try:
        cursor.execute("""
            SELECT er.attachment_key
            FROM ambulance_assignments aa
            JOIN ambulances a ON a.id = aa.ambulance_id
            JOIN emergency_requests er ON er.id = aa.emergency_id
            WHERE aa.id = %s
              AND a.driver_id = %s
              AND aa.completed_at IS NULL
              AND COALESCE(aa.response_status, 'pending') IN ('pending', 'accepted')
            LIMIT 1
        """, (assignment_id, session["driver_id"]))
        row = cursor.fetchone()
        if not row:
            return "This assignment is not available to your driver account.", 403
        if not row.get("attachment_key"):
            return "No attachment was uploaded for this emergency.", 404

        bucket = os.environ.get("S3_BUCKET")
        if not bucket:
            return "Attachment storage is not configured.", 503

        import boto3
        client = boto3.client("s3", region_name=os.environ.get("AWS_REGION") or None)
        signed_url = client.generate_presigned_url(
            "get_object",
            Params={
                "Bucket": bucket,
                "Key": row["attachment_key"],
                "ResponseContentDisposition": "inline"
            },
            ExpiresIn=300
        )
        return redirect(signed_url)
    except Exception:
        app.logger.exception("Could not create driver attachment link")
        return "Unable to retrieve emergency attachment.", 500
    finally:
        cursor.close()
        db.close()


@app.route("/driver/assignment/<int:assignment_id>/<action>", methods=["POST"])
def respond_to_assignment(assignment_id, action):
    if not driver_login_required():
        return redirect(url_for("driver_login"))
    if action not in ("accept", "reject"):
        return "Invalid action.", 400
    db = get_db_connection()
    cursor = db.cursor(dictionary=True)
    try:
        cursor.execute("""
            SELECT aa.id, aa.emergency_id, aa.ambulance_id, er.latitude, er.longitude
            FROM ambulance_assignments aa
            JOIN ambulances a ON a.id=aa.ambulance_id
            JOIN emergency_requests er ON er.id=aa.emergency_id
            WHERE aa.id=%s AND a.driver_id=%s AND aa.completed_at IS NULL
              AND COALESCE(aa.response_status,'pending')='pending'
            LIMIT 1
        """, (assignment_id, session["driver_id"]))
        item = cursor.fetchone()
        if not item:
            return redirect(url_for("driver_dashboard"))

        # Serialize driver accept/reject against patient cancellation.
        cursor.execute(
            "SELECT status FROM emergency_requests WHERE id=%s FOR UPDATE",
            (item["emergency_id"],)
        )
        emergency_state = cursor.fetchone()
        cursor.execute("""
            SELECT aa.id, aa.emergency_id, aa.ambulance_id, er.latitude, er.longitude
            FROM ambulance_assignments aa
            JOIN ambulances a ON a.id=aa.ambulance_id
            JOIN emergency_requests er ON er.id=aa.emergency_id
            WHERE aa.id=%s AND a.driver_id=%s AND aa.completed_at IS NULL
              AND COALESCE(aa.response_status,'pending')='pending'
            FOR UPDATE
        """, (assignment_id, session["driver_id"]))
        item = cursor.fetchone()
        if not item or not emergency_state or emergency_state["status"] not in ("assigned", "requested"):
            db.rollback()
            return redirect(url_for("driver_dashboard"))

        if action == "accept":
            cursor.execute("UPDATE ambulance_assignments SET response_status='accepted', accepted_at=CURRENT_TIMESTAMP WHERE id=%s", (assignment_id,))
            cursor.execute("UPDATE emergency_requests SET status='accepted' WHERE id=%s", (item["emergency_id"],))
            cursor.execute("SELECT patient_id FROM emergency_requests WHERE id=%s", (item["emergency_id"],))
            patient = cursor.fetchone()
            create_notification(cursor, patient["patient_id"] if patient else None,
                                "Ambulance accepted", f"A driver accepted emergency request #{item['emergency_id']}.")
            record_emergency_event(cursor, item["emergency_id"], "driver_accepted",
                                   "Assigned driver accepted the ambulance request.", session.get("user_id"))
            db.commit()
            return redirect(url_for("driver_dashboard"))

        cursor.execute("UPDATE ambulance_assignments SET response_status='rejected', completed_at=CURRENT_TIMESTAMP WHERE id=%s", (assignment_id,))
        cursor.execute("UPDATE ambulances SET status='available' WHERE id=%s", (item["ambulance_id"],))
        cursor.execute("UPDATE drivers SET availability='available' WHERE id=%s", (session["driver_id"],))
        cursor.execute("UPDATE emergency_requests SET status='requested' WHERE id=%s", (item["emergency_id"],))
        record_emergency_event(cursor, item["emergency_id"], "driver_rejected",
                               "A driver declined the assignment; MediRoute is searching for another available ambulance.",
                               session.get("user_id"))
        db.commit()
        cursor.execute("""
            SELECT a.driver_id FROM ambulance_assignments aa
            JOIN ambulances a ON a.id=aa.ambulance_id
            WHERE aa.emergency_id=%s AND aa.response_status='rejected'
        """, (item["emergency_id"],))
        excluded = [r["driver_id"] for r in cursor.fetchall()]
        emergency_id, lat, lon = item["emergency_id"], float(item["latitude"]), float(item["longitude"])
        cursor.close()
        db.close()
        assign_nearest_ambulance(emergency_id, lat, lon, excluded)
        return redirect(url_for("driver_dashboard"))
    except mysql.connector.Error:
        db.rollback()
        app.logger.exception("Assignment response failed")
        return "Unable to process assignment response.", 500
    finally:
        try:
            cursor.close()
            db.close()
        except Exception:
            pass


# ------------------------------------------
# Assignment lifecycle + patient live tracking
# ------------------------------------------
DRIVER_STATUS_TRANSITIONS = {
    "on_the_way": ("accepted",),
    "arrived": ("on_the_way",),
    "completed": ("arrived",),
}


@app.route("/driver/assignment/<int:assignment_id>/status", methods=["POST"])
def update_assignment_status(assignment_id):
    if not driver_login_required():
        return jsonify({"error": "Driver login required."}), 401
    payload = request.get_json(silent=True) or {}
    new_status = (payload.get("status") or "").strip().lower()
    if new_status not in DRIVER_STATUS_TRANSITIONS:
        return jsonify({"error": "Invalid status."}), 400

    db = get_db_connection()
    cursor = db.cursor(dictionary=True)
    try:
        # Read the parent id first, then lock request followed by assignment.
        # This is the same lock order used by patient cancellation.
        cursor.execute("""
            SELECT aa.emergency_id
            FROM ambulance_assignments aa
            JOIN ambulances a ON a.id=aa.ambulance_id
            WHERE aa.id=%s AND a.driver_id=%s
        """, (assignment_id, session["driver_id"]))
        reference = cursor.fetchone()
        if not reference:
            db.rollback()
            return jsonify({"error": "Active assignment not found."}), 404

        cursor.execute(
            "SELECT status FROM emergency_requests WHERE id=%s FOR UPDATE",
            (reference["emergency_id"],)
        )
        emergency = cursor.fetchone()

        cursor.execute("""
            SELECT aa.id, aa.emergency_id, aa.ambulance_id,
                   aa.response_status, aa.completed_at
            FROM ambulance_assignments aa
            JOIN ambulances a ON a.id=aa.ambulance_id
            WHERE aa.id=%s AND a.driver_id=%s
            FOR UPDATE
        """, (assignment_id, session["driver_id"]))
        assignment = cursor.fetchone()

        if (not assignment or assignment["completed_at"] is not None
                or not emergency or emergency["status"] == "cancelled"):
            db.rollback()
            return jsonify({"error": "Active assignment not found. It may have been cancelled."}), 404

        current = emergency["status"]
        if current not in DRIVER_STATUS_TRANSITIONS[new_status]:
            db.rollback()
            return jsonify({"error": f"Cannot move request from {current} to {new_status}."}), 409

        cursor.execute(
            "UPDATE emergency_requests SET status=%s WHERE id=%s",
            (new_status, assignment["emergency_id"])
        )
        cursor.execute(
            "SELECT patient_id FROM emergency_requests WHERE id=%s",
            (assignment["emergency_id"],)
        )
        patient = cursor.fetchone()
        create_notification(
            cursor,
            patient["patient_id"] if patient else None,
            "Ambulance status updated",
            f"Your emergency request #{assignment['emergency_id']} is now {new_status.replace('_', ' ')}."
        )
        record_emergency_event(
            cursor,
            assignment["emergency_id"],
            new_status,
            f"Request status changed to {new_status.replace('_', ' ')}.",
            session.get("user_id")
        )
        if new_status == "completed":
            cursor.execute(
                "UPDATE ambulance_assignments SET completed_at=CURRENT_TIMESTAMP WHERE id=%s",
                (assignment_id,)
            )
            cursor.execute(
                "UPDATE ambulances SET status='available' WHERE id=%s",
                (assignment["ambulance_id"],)
            )
            cursor.execute(
                "UPDATE drivers SET availability='available' WHERE id=%s",
                (session["driver_id"],)
            )
        db.commit()
        return jsonify({"ok": True, "status": new_status})
    except mysql.connector.Error:
        db.rollback()
        app.logger.exception("Could not update assignment status")
        return jsonify({"error": "Unable to update request status."}), 500
    finally:
        cursor.close()
        db.close()


@app.route("/patient/requests/<int:emergency_id>/attachment")
def patient_request_attachment(emergency_id):
    if session.get("role") != "patient" or not session.get("user_id"):
        return redirect(url_for("login"))
    db = get_db_connection()
    cursor = db.cursor(dictionary=True)
    try:
        cursor.execute("SELECT attachment_key FROM emergency_requests WHERE id=%s AND patient_id=%s", (emergency_id, session["user_id"]))
        row = cursor.fetchone()
        if not row or not row.get("attachment_key"):
            return "Attachment not found.", 404
        bucket = os.environ.get("S3_BUCKET")
        if not bucket:
            return "Attachment storage is not configured.", 503
        import boto3
        client = boto3.client("s3", region_name=os.environ.get("AWS_REGION") or None)
        signed_url = client.generate_presigned_url("get_object", Params={"Bucket": bucket, "Key": row["attachment_key"]}, ExpiresIn=300)
        return redirect(signed_url)
    except Exception:
        app.logger.exception("Could not create private attachment link")
        return "Unable to retrieve attachment.", 500
    finally:
        cursor.close()
        db.close()


@app.route("/api/patient/requests/<int:emergency_id>/tracking")
def patient_request_tracking(emergency_id):
    if session.get("role") != "patient" or not session.get("user_id"):
        return jsonify({"error": "Patient login required."}), 401
    db = get_db_connection()
    cursor = db.cursor(dictionary=True)
    try:
        cursor.execute("""SELECT er.id, er.status, er.latitude AS patient_latitude,
                    er.longitude AS patient_longitude, er.pickup_address,
                    aa.id AS assignment_id, u.name AS driver_name, u.phone AS driver_phone,
                    a.vehicle_number, l.latitude AS driver_latitude,
                    l.longitude AS driver_longitude, l.updated_at AS location_updated_at
             FROM emergency_requests er
             LEFT JOIN ambulance_assignments aa ON aa.emergency_id=er.id
                AND aa.completed_at IS NULL AND aa.response_status='accepted'
             LEFT JOIN ambulances a ON a.id=aa.ambulance_id
             LEFT JOIN drivers d ON d.id=a.driver_id
             LEFT JOIN users u ON u.id=d.user_id
             LEFT JOIN ambulance_locations l ON l.driver_id=d.id AND l.is_online=1
             WHERE er.id=%s AND er.patient_id=%s
             ORDER BY aa.assigned_at DESC LIMIT 1""", (emergency_id, session["user_id"]))
        row = cursor.fetchone()
        if not row:
            return jsonify({"error": "Request not found."}), 404
        for key in ("patient_latitude", "patient_longitude", "driver_latitude", "driver_longitude"):
            if row.get(key) is not None:
                row[key] = float(row[key])
        if row.get("location_updated_at"):
            row["location_updated_at"] = row["location_updated_at"].isoformat(sep=" ")
        # Road-network routing is not configured; this is a rough straight-line ETA.
        row["distance_km"] = None
        row["eta_minutes"] = None
        if row.get("driver_latitude") is not None and row.get("patient_latitude") is not None:
            from math import radians, sin, cos, asin, sqrt, ceil
            lat1, lon1 = radians(row["patient_latitude"]), radians(row["patient_longitude"])
            lat2, lon2 = radians(row["driver_latitude"]), radians(row["driver_longitude"])
            dlat, dlon = lat2-lat1, lon2-lon1
            h = sin(dlat/2)**2 + cos(lat1)*cos(lat2)*sin(dlon/2)**2
            distance = 6371 * 2 * asin(sqrt(h))
            row["distance_km"] = round(distance, 2)
            row["eta_minutes"] = max(1, ceil((distance / 25) * 60 + 3))
        return jsonify(row)
    except mysql.connector.Error:
        app.logger.exception("Could not load patient tracking details")
        return jsonify({"error": "Unable to load tracking details."}), 500
    finally:
        cursor.close()
        db.close()



# ------------------------------------------
# MediRoute additions: hospitals, cancellation,
# notifications and driver trip history
# ------------------------------------------
def create_notification(cursor, user_id, title, message):
    """Persist an in-app notification for a user."""
    if user_id:
        cursor.execute(
            "INSERT INTO notifications (user_id, title, message, is_read) VALUES (%s,%s,%s,0)",
            (user_id, title[:150], message)
        )


def record_emergency_event(cursor, emergency_id, event_type, description, actor_user_id=None):
    """Record an auditable event in the emergency lifecycle."""
    cursor.execute(
        """INSERT INTO emergency_events
           (emergency_id, event_type, description, actor_user_id)
           VALUES (%s, %s, %s, %s)""",
        (emergency_id, event_type[:50], description[:500], actor_user_id)
    )


@app.route("/patient/hospitals")
def patient_hospitals():
    if session.get("role") != "patient" or not session.get("user_id"):
        return redirect(url_for("login"))
    return render_template("hospitals.html", name=session.get("user_name", "Patient"))


@app.route("/api/patient/hospitals")
def patient_hospitals_api():
    """Return nearby hospitals from OpenStreetMap plus locally registered hospitals.

    Overpass results are cached briefly to avoid repeatedly querying community servers.
    OSM listings are map data only; they do not confirm emergency capability or capacity.
    """
    if session.get("role") != "patient" or not session.get("user_id"):
        return jsonify({"error": "Patient login required."}), 401

    try:
        lat = float(request.args.get("lat", ""))
        lon = float(request.args.get("lon", ""))
        radius_km = float(request.args.get("radius", "10"))
        if not (-90 <= lat <= 90 and -180 <= lon <= 180):
            raise ValueError()
        if radius_km not in (5, 10, 20):
            raise ValueError()
    except (TypeError, ValueError):
        return jsonify({"error": "Valid coordinates and a 5, 10, or 20 km radius are required."}), 400

    from math import radians, sin, cos, asin, sqrt
    from urllib.request import Request as URLRequest, urlopen
    from urllib.parse import urlencode
    import json
    import time

    def distance_km(lat1, lon1, lat2, lon2):
        dlat = radians(lat2 - lat1)
        dlon = radians(lon2 - lon1)
        a = sin(dlat / 2) ** 2 + cos(radians(lat1)) * cos(radians(lat2)) * sin(dlon / 2) ** 2
        return 6371 * 2 * asin(sqrt(min(1, a)))

    # Short-lived in-process cache. Cache key is rounded location + radius.
    cache = app.config.setdefault("OSM_HOSPITAL_CACHE", {})
    cache_key = (round(lat, 3), round(lon, 3), int(radius_km))
    now = time.time()
    cached = cache.get(cache_key)
    osm_elements = cached[1] if cached and now - cached[0] < 600 else None

    if osm_elements is None:
        radius_m = int(radius_km * 1000)
        query = (
            f'[out:json][timeout:20];('
            f'nwr(around:{radius_m},{lat},{lon})["amenity"="hospital"];'
            f'nwr(around:{radius_m},{lat},{lon})["healthcare"="hospital"];'
            f');out center tags;'
        )
        # Public Overpass instances are community-operated and can be busy or
        # temporarily offline. Try independent instances with a short retry.
        endpoints = [
            "https://overpass-api.de/api/interpreter",
            "https://overpass.kumi.systems/api/interpreter",
            "https://overpass.private.coffee/api/interpreter",
            "https://overpass.nchc.org.tw/api/interpreter",
        ]
        last_error = None
        for endpoint in endpoints:
            for attempt in range(2):
                try:
                    body = urlencode({"data": query}).encode("utf-8")
                    req = URLRequest(
                        endpoint,
                        data=body,
                        headers={
                            "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
                            "User-Agent": "MediRoute/1.1 (educational emergency coordination project)",
                            "Accept": "application/json",
                        },
                        method="POST",
                    )
                    with urlopen(req, timeout=35) as response:
                        payload = json.loads(response.read().decode("utf-8"))
                    osm_elements = payload.get("elements", [])
                    cache[cache_key] = (time.time(), osm_elements)
                    # Keep cache bounded for a long-running development server.
                    if len(cache) > 100:
                        oldest = sorted(cache, key=lambda key: cache[key][0])[:30]
                        for key in oldest:
                            cache.pop(key, None)
                    break
                except Exception as exc:
                    last_error = exc
                    app.logger.warning(
                        "OpenStreetMap Overpass attempt %s/2 failed at %s: %s",
                        attempt + 1, endpoint, exc
                    )
                    if attempt == 0:
                        time.sleep(1.2)
            if osm_elements is not None:
                break
        if osm_elements is None:
            app.logger.error("All Overpass endpoints failed: %s", last_error)
            osm_elements = []
            osm_unavailable = True
        else:
            osm_unavailable = False
    else:
        osm_unavailable = False

    hospitals = []
    seen = set()
    for element in osm_elements:
        tags = element.get("tags") or {}
        coords = element if element.get("type") == "node" else element.get("center") or {}
        if not coords or coords.get("lat") is None or coords.get("lon") is None:
            continue
        hlat, hlon = float(coords["lat"]), float(coords["lon"])
        dist = distance_km(lat, lon, hlat, hlon)
        if dist > radius_km:
            continue
        osm_key = f'{element.get("type")}:{element.get("id")}'
        if osm_key in seen:
            continue
        seen.add(osm_key)
        name = tags.get("name") or tags.get("name:en") or "Hospital (name not listed)"
        address_parts = [tags.get(k) for k in ("addr:housenumber", "addr:street", "addr:suburb", "addr:city", "addr:state") if tags.get(k)]
        address = ", ".join(address_parts) or tags.get("addr:full") or "Address not listed in OpenStreetMap"
        phone = tags.get("phone") or tags.get("contact:phone") or ""
        hospitals.append({
            "source": "OpenStreetMap", "source_id": osm_key,
            "hospital_name": name, "address": address,
            "latitude": hlat, "longitude": hlon,
            "phone": phone, "distance_km": round(dist, 2),
            "status": "Availability not verified",
        })

    # Merge locally registered facilities; local records take precedence on duplicate name/location.
    try:
        db = get_db_connection()
        cursor = db.cursor(dictionary=True)
        try:
            cursor.execute("""
                SELECT id, hospital_name, address, latitude, longitude, status
                FROM hospitals
                WHERE latitude IS NOT NULL AND longitude IS NOT NULL
                  AND status <> 'closed'
            """)
            for h in cursor.fetchall():
                hlat, hlon = float(h["latitude"]), float(h["longitude"])
                dist = distance_km(lat, lon, hlat, hlon)
                if dist <= radius_km:
                    hospitals.append({
                        "source": "MediRoute registered", "source_id": str(h["id"]),
                        "hospital_name": h["hospital_name"], "address": h["address"],
                        "latitude": hlat, "longitude": hlon, "phone": "",
                        "distance_km": round(dist, 2), "status": h["status"],
                    })
        finally:
            cursor.close()
            db.close()
    except Exception:
        app.logger.exception("Could not read locally registered hospitals; returning OSM results only")

    # De-duplicate registered and OSM results with same normalized name and near-identical coordinates.
    hospitals.sort(key=lambda item: item["distance_km"])
    unique = []
    for hospital in hospitals:
        duplicate = any(
            hospital["hospital_name"].strip().casefold() == existing["hospital_name"].strip().casefold()
            and abs(hospital["latitude"] - existing["latitude"]) < 0.001
            and abs(hospital["longitude"] - existing["longitude"]) < 0.001
            for existing in unique
        )
        if not duplicate:
            unique.append(hospital)

    return jsonify({
        "hospitals": unique[:60],
        "radius_km": int(radius_km),
        "osm_available": not osm_unavailable,
        "attribution": "© OpenStreetMap contributors",
        "notice": "Map listings do not confirm emergency services, operating hours, beds, doctors, or current capacity. Call the hospital to verify.",
    })


@app.route("/patient/hospitals/select", methods=["POST"])
def select_hospital_for_emergency():
    """Attach the patient's selected nearby hospital to their latest active request."""
    if session.get("role") != "patient" or not session.get("user_id"):
        return redirect(url_for("login"))
    name = request.form.get("hospital_name", "").strip()[:150]
    address = request.form.get("address", "").strip()[:255]
    source = request.form.get("source", "OpenStreetMap").strip()[:40]
    try:
        lat = float(request.form.get("latitude", ""))
        lon = float(request.form.get("longitude", ""))
        if not name or not (-90 <= lat <= 90 and -180 <= lon <= 180):
            raise ValueError()
    except (TypeError, ValueError):
        flash("Please choose a hospital with a valid map location.", "warning")
        return redirect(url_for("patient_hospitals"))

    db = get_db_connection()
    cursor = db.cursor(dictionary=True)
    try:
        cursor.execute("""
            SELECT er.id, d.user_id AS driver_user_id
            FROM emergency_requests er
            LEFT JOIN ambulance_assignments aa ON aa.emergency_id=er.id
                AND aa.completed_at IS NULL
            LEFT JOIN ambulances a ON a.id=aa.ambulance_id
            LEFT JOIN drivers d ON d.id=a.driver_id
            WHERE er.patient_id=%s
              AND er.status IN ('requested','assigned','accepted','on_the_way','arrived')
            ORDER BY er.created_at DESC LIMIT 1 FOR UPDATE
        """, (session["user_id"],))
        active = cursor.fetchone()
        if not active:
            flash("Submit an ambulance request before selecting a destination hospital.", "warning")
            return redirect(url_for("patient_hospitals"))
        cursor.execute("""
            UPDATE emergency_requests
            SET selected_hospital_name=%s, selected_hospital_address=%s,
                selected_hospital_latitude=%s, selected_hospital_longitude=%s,
                selected_hospital_source=%s
            WHERE id=%s AND patient_id=%s
        """, (name, address, lat, lon, source, active["id"], session["user_id"]))
        if active.get("driver_user_id"):
            create_notification(cursor, active["driver_user_id"], "Patient selected a hospital",
                                f"For emergency request #{active['id']}, the patient selected {name}. Please confirm the destination with the patient.")
        db.commit()
        flash(f"{name} saved as the preferred hospital for emergency request #{active['id']}. Confirm the destination with the driver.", "success")
        return redirect(url_for("my_requests"))
    except mysql.connector.Error:
        db.rollback()
        app.logger.exception("Could not save selected hospital")
        flash("Unable to save the selected hospital. Check that the hospital migration has been applied.", "danger")
        return redirect(url_for("patient_hospitals"))
    finally:
        cursor.close()
        db.close()


@app.route("/patient/requests/<int:emergency_id>/cancel", methods=["POST"])
def cancel_emergency_request(emergency_id):
    """Cancel a request before the driver starts travelling to the pickup."""
    if session.get("role") != "patient" or not session.get("user_id"):
        return redirect(url_for("login"))

    db = get_db_connection()
    cursor = db.cursor(dictionary=True)
    try:
        # Lock the parent request first. Driver status updates use the same lock
        # order so cancellation and driver progress cannot silently overwrite
        # one another.
        cursor.execute(
            "SELECT id, status FROM emergency_requests "
            "WHERE id=%s AND patient_id=%s FOR UPDATE",
            (emergency_id, session["user_id"])
        )
        request_row = cursor.fetchone()
        if not request_row:
            db.rollback()
            return "Request not found.", 404

        if request_row["status"] not in ("requested", "assigned", "accepted"):
            db.rollback()
            flash(
                "This request can only be cancelled before the driver starts travelling.",
                "warning"
            )
            return redirect(url_for("my_requests"))

        cursor.execute("""
            SELECT aa.id AS assignment_id, aa.ambulance_id,
                   a.driver_id, d.user_id AS driver_user_id
            FROM ambulance_assignments aa
            JOIN ambulances a ON a.id=aa.ambulance_id
            JOIN drivers d ON d.id=a.driver_id
            WHERE aa.emergency_id=%s
              AND aa.completed_at IS NULL
              AND COALESCE(aa.response_status, 'pending') IN ('pending','accepted')
            ORDER BY aa.assigned_at DESC
            LIMIT 1
            FOR UPDATE
        """, (emergency_id,))
        assignment = cursor.fetchone()

        if assignment:
            # Close the assignment so it disappears from the driver's active
            # dashboard and can no longer be used for status updates/tracking.
            cursor.execute("""
                UPDATE ambulance_assignments
                SET response_status='rejected', completed_at=CURRENT_TIMESTAMP
                WHERE id=%s AND completed_at IS NULL
            """, (assignment["assignment_id"],))

            # Release the vehicle only if it has no other active assignment.
            cursor.execute("""
                UPDATE ambulances a
                SET status='available'
                WHERE a.id=%s
                  AND a.status <> 'maintenance'
                  AND NOT EXISTS (
                    SELECT 1 FROM ambulance_assignments other_aa
                    WHERE other_aa.ambulance_id=a.id
                      AND other_aa.completed_at IS NULL
                      AND COALESCE(other_aa.response_status,'pending') IN ('pending','accepted')
                  )
            """, (assignment["ambulance_id"],))

            # Preserve busy state if this driver has another active assignment;
            # otherwise restore availability only if the driver is still online.
            cursor.execute("""
                UPDATE drivers d
                SET availability = CASE
                    WHEN EXISTS (
                        SELECT 1
                        FROM ambulance_assignments other_aa
                        JOIN ambulances other_a ON other_a.id=other_aa.ambulance_id
                        WHERE other_a.driver_id=d.id
                          AND other_aa.completed_at IS NULL
                          AND COALESCE(other_aa.response_status,'pending') IN ('pending','accepted')
                    ) THEN 'busy'
                    WHEN EXISTS (
                        SELECT 1 FROM ambulance_locations l
                        WHERE l.driver_id=d.id AND l.is_online=1
                    ) THEN 'available'
                    ELSE 'offline'
                END
                WHERE d.id=%s
            """, (assignment["driver_id"],))

            create_notification(
                cursor,
                assignment.get("driver_user_id"),
                "Request cancelled",
                f"Patient cancelled emergency request #{emergency_id}. Do not navigate to the pickup."
            )

        cursor.execute(
            "UPDATE emergency_requests SET status='cancelled' "
            "WHERE id=%s AND patient_id=%s",
            (emergency_id, session["user_id"])
        )
        record_emergency_event(
            cursor,
            emergency_id,
            "cancelled",
            "Patient cancelled the emergency request before the driver started travelling.",
            session.get("user_id")
        )
        db.commit()
        flash("Emergency request cancelled. The driver assignment has been closed.", "success")
        return redirect(url_for("my_requests"))

    except mysql.connector.Error:
        db.rollback()
        app.logger.exception("Emergency cancellation failed")
        return "Unable to cancel this request.", 500
    finally:
        cursor.close()
        db.close()


@app.route("/patient/notifications")
def patient_notifications():
    if session.get("role") != "patient" or not session.get("user_id"):
        return redirect(url_for("login"))
    db = get_db_connection()
    cursor = db.cursor(dictionary=True)
    try:
        cursor.execute("SELECT id,title,message,is_read,created_at FROM notifications WHERE user_id=%s ORDER BY created_at DESC LIMIT 100", (session["user_id"],))
        items = cursor.fetchall()
        cursor.execute("UPDATE notifications SET is_read=1 WHERE user_id=%s", (session["user_id"],))
        db.commit()
        return render_template("notifications.html", notifications=items)
    except mysql.connector.Error:
        app.logger.exception("Notification list failed")
        return "Unable to load notifications.", 500
    finally:
        cursor.close()
        db.close()


@app.route("/driver/history")
def driver_trip_history():
    if not driver_login_required():
        return redirect(url_for("driver_login"))
    db = get_db_connection()
    cursor = db.cursor(dictionary=True)
    try:
        cursor.execute("""
            SELECT aa.id AS assignment_id, aa.assigned_at, aa.accepted_at, aa.completed_at,
                   er.id AS emergency_id, er.pickup_address, er.emergency_type, er.status,
                   u.name AS patient_name
            FROM ambulance_assignments aa
            JOIN ambulances a ON a.id=aa.ambulance_id
            JOIN emergency_requests er ON er.id=aa.emergency_id
            JOIN users u ON u.id=er.patient_id
            WHERE a.driver_id=%s AND aa.completed_at IS NOT NULL
            ORDER BY aa.completed_at DESC LIMIT 100
        """, (session["driver_id"],))
        return render_template("driver_history.html", trips=cursor.fetchall())
    except mysql.connector.Error:
        app.logger.exception("Driver trip history failed")
        return "Unable to load trip history.", 500
    finally:
        cursor.close()
        db.close()


# ------------------------------------------
# Admin authentication, analytics and audit timeline
# ------------------------------------------

@app.route("/admin/login", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def admin_login():
    if request.method == "GET":
        return render_template("admin_login.html")
    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "")
    if not email or not password:
        return render_template("admin_login.html", error="Enter your email and password."), 400
    db = get_db_connection()
    cursor = db.cursor(dictionary=True)
    try:
        cursor.execute("SELECT id, name, email, password, role FROM users WHERE email=%s", (email,))
        admin = cursor.fetchone()
        if not admin or admin["role"] != "admin" or not check_password_hash(admin["password"], password):
            return render_template("admin_login.html", error="Invalid administrator credentials."), 401
        session.clear()
        session.permanent = True
        session["user_id"] = admin["id"]
        session["user_name"] = admin["name"]
        session["role"] = "admin"
        return redirect(url_for("admin_dashboard"))
    finally:
        cursor.close()
        db.close()


@app.route("/admin/dashboard")
def admin_dashboard():
    if session.get("role") != "admin" or not session.get("user_id"):
        return redirect(url_for("admin_login"))
    db = get_db_connection()
    cursor = db.cursor(dictionary=True)
    try:
        stats = {}
        queries = {
            "patients": "SELECT COUNT(*) AS n FROM users WHERE role='patient'",
            "drivers": "SELECT COUNT(*) AS n FROM drivers",
            "available_drivers": "SELECT COUNT(*) AS n FROM drivers WHERE availability='available'",
            "available_ambulances": "SELECT COUNT(*) AS n FROM ambulances WHERE status='available'",
            "requests": "SELECT COUNT(*) AS n FROM emergency_requests",
            "active_requests": "SELECT COUNT(*) AS n FROM emergency_requests WHERE status IN ('requested','assigned','accepted','on_the_way','arrived')",
            "completed_requests": "SELECT COUNT(*) AS n FROM emergency_requests WHERE status='completed'",
            "cancelled_requests": "SELECT COUNT(*) AS n FROM emergency_requests WHERE status='cancelled'"
        }
        for key, sql in queries.items():
            cursor.execute(sql)
            stats[key] = cursor.fetchone()["n"]
        cursor.execute("""
            SELECT er.id, er.pickup_address, er.emergency_type, er.status,
                   er.created_at, u.name AS patient_name,
                   COALESCE(er.priority, 'normal') AS priority
            FROM emergency_requests er JOIN users u ON u.id=er.patient_id
            ORDER BY er.created_at DESC LIMIT 25
        """)
        recent_requests = cursor.fetchall()
        return render_template("admin_dashboard.html", stats=stats, recent_requests=recent_requests,
                               name=session.get("user_name", "Administrator"))
    except mysql.connector.Error:
        app.logger.exception("Admin dashboard query failed")
        return "Unable to load admin dashboard. Check that the feature migration has been applied.", 500
    finally:
        cursor.close()
        db.close()


# ------------------------------------------
# Admin hospital management
# ------------------------------------------
def admin_session_required():
    return session.get("role") == "admin" and session.get("user_id") is not None


@app.route("/admin/hospitals", methods=["GET", "POST"])
def admin_hospitals():
    """Allow administrators to maintain the local hospital fallback directory."""
    if not admin_session_required():
        return redirect(url_for("admin_login"))

    if request.method == "POST":
        hospital_name = request.form.get("hospital_name", "").strip()
        address = request.form.get("address", "").strip()
        latitude_raw = request.form.get("latitude", "").strip()
        longitude_raw = request.form.get("longitude", "").strip()
        status = request.form.get("status", "available").strip().lower()

        if not hospital_name or not address:
            flash("Hospital name and address are required.", "danger")
            return redirect(url_for("admin_hospitals"))
        if len(hospital_name) > 150 or len(address) > 255:
            flash("Hospital name or address is too long.", "danger")
            return redirect(url_for("admin_hospitals"))
        if status not in {"available", "busy", "closed"}:
            flash("Choose a valid hospital status.", "danger")
            return redirect(url_for("admin_hospitals"))

        try:
            latitude = float(latitude_raw) if latitude_raw else None
            longitude = float(longitude_raw) if longitude_raw else None
            if (latitude is None) != (longitude is None):
                raise ValueError("Enter both latitude and longitude, or leave both blank.")
            if latitude is not None and not (-90 <= latitude <= 90):
                raise ValueError("Latitude must be between -90 and 90.")
            if longitude is not None and not (-180 <= longitude <= 180):
                raise ValueError("Longitude must be between -180 and 180.")
        except ValueError as error:
            flash(str(error), "danger")
            return redirect(url_for("admin_hospitals"))

        db = get_db_connection()
        cursor = db.cursor()
        try:
            cursor.execute(
                "INSERT INTO hospitals (user_id, hospital_name, address, latitude, longitude, status) "
                "VALUES (%s, %s, %s, %s, %s, %s)",
                (session["user_id"], hospital_name, address, latitude, longitude, status)
            )
            db.commit()
            flash("Hospital added to the local directory.", "success")
        except mysql.connector.Error:
            db.rollback()
            app.logger.exception("Admin could not add hospital")
            flash("Could not add hospital. Check the hospitals table structure.", "danger")
        finally:
            cursor.close()
            db.close()
        return redirect(url_for("admin_hospitals"))

    db = get_db_connection()
    cursor = db.cursor(dictionary=True)
    try:
        cursor.execute("SELECT id, hospital_name, address, latitude, longitude, status, created_at "
                       "FROM hospitals ORDER BY hospital_name ASC")
        hospitals = cursor.fetchall()
        return render_template("admin_hospitals.html", hospitals=hospitals,
                               name=session.get("user_name", "Administrator"))
    except mysql.connector.Error:
        app.logger.exception("Admin hospital directory could not be loaded")
        return "Unable to load hospital directory.", 500
    finally:
        cursor.close()
        db.close()


@app.route("/admin/hospitals/<int:hospital_id>/update", methods=["POST"])
def admin_update_hospital(hospital_id):
    if not admin_session_required():
        return redirect(url_for("admin_login"))
    status = request.form.get("status", "").strip().lower()
    if status not in {"available", "busy", "closed"}:
        flash("Choose a valid hospital status.", "danger")
        return redirect(url_for("admin_hospitals"))
    db = get_db_connection()
    cursor = db.cursor()
    try:
        cursor.execute("UPDATE hospitals SET status=%s WHERE id=%s", (status, hospital_id))
        if cursor.rowcount == 0:
            flash("Hospital was not found or its status was unchanged.", "warning")
        else:
            flash("Hospital status updated.", "success")
        db.commit()
    except mysql.connector.Error:
        db.rollback()
        app.logger.exception("Admin could not update hospital status")
        flash("Could not update hospital status.", "danger")
    finally:
        cursor.close()
        db.close()
    return redirect(url_for("admin_hospitals"))


@app.route("/admin/hospitals/<int:hospital_id>/delete", methods=["POST"])
def admin_delete_hospital(hospital_id):
    if not admin_session_required():
        return redirect(url_for("admin_login"))
    db = get_db_connection()
    cursor = db.cursor()
    try:
        cursor.execute("DELETE FROM hospitals WHERE id=%s", (hospital_id,))
        db.commit()
        flash("Hospital removed from the local directory." if cursor.rowcount else
              "Hospital was not found.", "success" if cursor.rowcount else "warning")
    except mysql.connector.Error:
        db.rollback()
        app.logger.exception("Admin could not delete hospital")
        flash("Could not delete hospital.", "danger")
    finally:
        cursor.close()
        db.close()
    return redirect(url_for("admin_hospitals"))


@app.route("/api/patient/requests/<int:emergency_id>/timeline")
def patient_request_timeline(emergency_id):
    if session.get("role") != "patient" or not session.get("user_id"):
        return jsonify({"error": "Patient login required."}), 401
    db = get_db_connection()
    cursor = db.cursor(dictionary=True)
    try:
        cursor.execute("SELECT id FROM emergency_requests WHERE id=%s AND patient_id=%s",
                       (emergency_id, session["user_id"]))
        if not cursor.fetchone():
            return jsonify({"error": "Request not found."}), 404
        cursor.execute("""
            SELECT event_type, description, created_at
            FROM emergency_events WHERE emergency_id=%s
            ORDER BY created_at ASC, id ASC
        """, (emergency_id,))
        events = cursor.fetchall()
        for event in events:
            if event.get("created_at"):
                event["created_at"] = event["created_at"].isoformat(sep=" ")
        return jsonify({"events": events})
    except mysql.connector.Error:
        app.logger.exception("Could not load emergency timeline")
        return jsonify({"error": "Unable to load request timeline."}), 500
    finally:
        cursor.close()
        db.close()


@app.route("/api/driver/performance")
def driver_performance_api():
    if not driver_login_required():
        return jsonify({"error": "Driver login required."}), 401
    db = get_db_connection()
    cursor = db.cursor(dictionary=True)
    try:
        cursor.execute("""
            SELECT COUNT(*) AS total_trips,
                   SUM(CASE WHEN er.status='completed' THEN 1 ELSE 0 END) AS completed_trips,
                   AVG(CASE WHEN aa.accepted_at IS NOT NULL
                       THEN TIMESTAMPDIFF(MINUTE, aa.assigned_at, aa.accepted_at) END) AS avg_acceptance_minutes
            FROM ambulance_assignments aa
            JOIN ambulances a ON a.id=aa.ambulance_id
            JOIN emergency_requests er ON er.id=aa.emergency_id
            WHERE a.driver_id=%s
        """, (session["driver_id"],))
        row = cursor.fetchone() or {}
        return jsonify({
            "total_trips": int(row.get("total_trips") or 0),
            "completed_trips": int(row.get("completed_trips") or 0),
            "avg_acceptance_minutes": round(float(row["avg_acceptance_minutes"]), 1)
                if row.get("avg_acceptance_minutes") is not None else None
        })
    except mysql.connector.Error:
        app.logger.exception("Driver performance query failed")
        return jsonify({"error": "Unable to load driver performance."}), 500
    finally:
        cursor.close()
        db.close()


# ------------------------------------------
# Logout
# ------------------------------------------

@app.route("/admin/logout", methods=["POST"])
def admin_logout():
    if session.get("role") == "admin":
        session.clear()
    return redirect(url_for("admin_login"))


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))



# ------------------------------------------
# Live ambulance map and driver location APIs
# ------------------------------------------

def table_columns(cursor, table_name):
    """Return column names for an existing table."""
    cursor.execute("SHOW COLUMNS FROM `{}`".format(table_name.replace("`", "")))
    return {row.get("Field") if isinstance(row, dict) else row[0] for row in cursor.fetchall()}


def first_existing(columns, candidates):
    """Pick the first column name present in a table."""
    return next((name for name in candidates if name in columns), None)


def get_driver_schema(cursor):
    """Discover common driver-table column names without assuming one schema."""
    cursor.execute("SHOW TABLES LIKE 'drivers'")
    if not cursor.fetchone():
        return None
    columns = table_columns(cursor, "drivers")
    return {
        "columns": columns,
        "id": first_existing(columns, ["id", "driver_id"]),
        "name": first_existing(columns, ["name", "full_name", "driver_name"]),
        "phone": first_existing(columns, ["phone", "mobile", "phone_number", "contact"]),
        "email": first_existing(columns, ["email", "email_id", "username"]),
        "password": first_existing(columns, ["password", "password_hash", "hashed_password"])
    }


def driver_login_required():
    return session.get("role") == "driver" and session.get("driver_id") is not None


@app.route("/driver/register", methods=["GET", "POST"])
def driver_register():
    """Register a driver using the supplied users + drivers schema."""
    if request.method == "GET":
        return render_template("driver_register.html")

    name = request.form.get("name", "").strip()
    email = request.form.get("email", "").strip().lower()
    phone = request.form.get("phone", "").strip()
    license_number = request.form.get("license_number", "").strip()
    vehicle_number = request.form.get("vehicle_number", "").strip().upper()
    password = request.form.get("password", "")

    if not name or not email or not license_number or not password:
        return render_template(
            "driver_register.html",
            error="Name, email, driving licence number, and password are required."
        ), 400
    if len(name) > 100 or len(email) > 150:
        return render_template("driver_register.html", error="Please check the length of your details."), 400
    if not re.fullmatch(r"[6-9]\d{9}", phone):
        return render_template("driver_register.html", error="Enter a valid 10-digit Indian mobile number starting with 6, 7, 8, or 9."), 400
    if len(license_number) > 50 or len(vehicle_number) > 30:
        return render_template("driver_register.html", error="Licence or vehicle number is too long."), 400
    if len(password) < 8 or len(password) > 128:
        return render_template("driver_register.html", error="Password must be between 8 and 128 characters."), 400

    db = get_db_connection()
    cursor = db.cursor(dictionary=True)
    try:
        # Check both unique values before inserting. The supplied schema stores
        # account credentials in users and the driver profile in drivers.
        cursor.execute("SELECT id FROM users WHERE email = %s LIMIT 1", (email,))
        if cursor.fetchone():
            return render_template("driver_register.html", error="This email is already registered. Please log in instead."), 409

        cursor.execute("SELECT id FROM drivers WHERE license_number = %s LIMIT 1", (license_number,))
        if cursor.fetchone():
            return render_template("driver_register.html", error="This driving licence is already registered."), 409

        hashed_password = generate_password_hash(password)
        cursor.execute(
            "INSERT INTO users (name, email, password, phone, role) VALUES (%s, %s, %s, %s, 'driver')",
            (name, email, hashed_password, phone or None)
        )
        user_id = cursor.lastrowid
        cursor.execute(
            "INSERT INTO drivers (user_id, license_number, availability) VALUES (%s, %s, 'offline')",
            (user_id, license_number)
        )
        driver_id = cursor.lastrowid

        # Vehicle number is optional. If supplied, create a linked ambulance record.
        if vehicle_number:
            cursor.execute(
                "SELECT id FROM ambulances WHERE vehicle_number = %s LIMIT 1",
                (vehicle_number,)
            )
            if cursor.fetchone():
                db.rollback()
                return render_template("driver_register.html", error="That vehicle number is already registered."), 409
            cursor.execute(
                "INSERT INTO ambulances (vehicle_number, driver_id, status) VALUES (%s, %s, 'available')",
                (vehicle_number, driver_id)
            )
        db.commit()
        return render_template(
            "driver_login.html",
            success="Driver registration successful. You can now log in with your email and password."
        ), 201
    except mysql.connector.IntegrityError as error:
        db.rollback()
        if error.errno == 1062:
            return render_template("driver_register.html", error="Email, licence number, or vehicle number is already registered."), 409
        app.logger.exception("Driver registration integrity error")
        return render_template("driver_register.html", error="Unable to register this driver."), 500
    except mysql.connector.Error:
        db.rollback()
        app.logger.exception("Driver registration database error")
        return render_template("driver_register.html", error="Database error during registration. Check the database schema."), 500
    finally:
        cursor.close()
        db.close()


@app.route("/driver/login", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def driver_login():
    if request.method == "GET":
        return render_template("driver_login.html")

    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "")
    if not email or not password:
        return render_template("driver_login.html", error="Enter your email and password."), 400

    db = get_db_connection()
    cursor = db.cursor(dictionary=True)
    try:
        # In this schema, credentials are in users; drivers links to users via user_id.
        cursor.execute(
            """SELECT d.id AS driver_id, u.id AS user_id, u.name, u.password, u.role
               FROM users u INNER JOIN drivers d ON d.user_id = u.id
               WHERE u.email = %s AND u.role = 'driver' LIMIT 1""",
            (email,)
        )
        driver = cursor.fetchone()
        if not driver or not check_password_hash(str(driver["password"]), password):
            return render_template(
                "driver_login.html",
                error="Invalid driver email or password. If you are new, register first."
            ), 401

        session.clear()
        session.permanent = True
        session["user_id"] = driver["user_id"]
        session["driver_id"] = driver["driver_id"]
        session["driver_name"] = driver["name"] or "Ambulance Driver"
        session["role"] = "driver"
        return redirect(url_for("driver_dashboard"))
    except mysql.connector.Error:
        app.logger.exception("Driver login database error")
        return render_template("driver_login.html", error="Unable to log in due to a database error."), 500
    finally:
        cursor.close()
        db.close()


@app.route("/driver/dashboard")
def driver_dashboard():
    if not driver_login_required():
        return redirect(url_for("driver_login"))

    # Preserve the driver's chosen online state across the POST/redirect after
    # accepting an assignment. GPS sharing resumes in the browser and immediately
    # refreshes the stored coordinates/heartbeat.
    db = get_db_connection()
    cursor = db.cursor(dictionary=True)
    try:
        cursor.execute("""
            SELECT is_online
            FROM ambulance_locations
            WHERE driver_id = %s
            LIMIT 1
        """, (session["driver_id"],))
        location_state = cursor.fetchone()
        driver_is_online = bool(
            location_state
            and location_state["is_online"]
        )
    finally:
        cursor.close()
        db.close()

    return render_template(
        "driver_dashboard.html",
        name=session.get("driver_name", "Driver"),
        driver_is_online=driver_is_online
    )


@app.route("/driver/logout", methods=["POST"])
def driver_logout():
    if driver_login_required():
        # Best effort: mark the driver's location offline before clearing session.
        try:
            set_driver_offline(session["driver_id"])
        except Exception:
            app.logger.exception("Could not mark driver offline during logout")
    session.clear()
    return redirect(url_for("driver_login"))


def set_driver_offline(driver_id):
    db = get_db_connection()
    cursor = db.cursor()
    try:
        cursor.execute(
            "UPDATE ambulance_locations SET is_online = 0 WHERE driver_id = %s",
            (driver_id,)
        )
        cursor.execute(
            "UPDATE drivers SET availability = 'offline' WHERE id = %s AND availability <> 'busy'",
            (driver_id,)
        )
        db.commit()
    finally:
        cursor.close()
        db.close()


@app.route("/api/driver/location", methods=["POST"])
def update_driver_location():
    if not driver_login_required():
        return jsonify({"error": "Driver login required."}), 401

    payload = request.get_json(silent=True) or {}
    try:
        latitude = float(payload.get("latitude"))
        longitude = float(payload.get("longitude"))
    except (TypeError, ValueError):
        return jsonify({"error": "Valid latitude and longitude are required."}), 400

    if not (-90 <= latitude <= 90 and -180 <= longitude <= 180):
        return jsonify({"error": "Coordinates are outside the valid range."}), 400

    requested_online = payload.get("is_online", True)
    if not isinstance(requested_online, bool):
        return jsonify({"error": "is_online must be a JSON boolean."}), 400
    is_online = requested_online
    db = get_db_connection()
    cursor = db.cursor()
    try:
        cursor.execute(
            """
            INSERT INTO ambulance_locations
                (driver_id, latitude, longitude, is_online, updated_at)
            VALUES (%s, %s, %s, %s, CURRENT_TIMESTAMP)
            ON DUPLICATE KEY UPDATE
                latitude = VALUES(latitude),
                longitude = VALUES(longitude),
                is_online = VALUES(is_online),
                updated_at = CURRENT_TIMESTAMP
            """,
            (session["driver_id"], latitude, longitude, 1 if is_online else 0)
        )
        if is_online:
            cursor.execute("UPDATE drivers SET availability = 'available' WHERE id = %s AND availability <> 'busy'", (session["driver_id"],))
            cursor.execute("""UPDATE ambulances SET status = 'available'
                           WHERE driver_id = %s AND status <> 'maintenance'
                             AND EXISTS (SELECT 1 FROM drivers d WHERE d.id = %s AND d.availability = 'available')""",
                           (session["driver_id"], session["driver_id"]))
        else:
            cursor.execute("UPDATE drivers SET availability = 'offline' WHERE id = %s AND availability <> 'busy'", (session["driver_id"],))
        db.commit()
        return jsonify({"ok": True, "is_online": is_online})
    except mysql.connector.Error:
        db.rollback()
        app.logger.exception("Unable to update driver location")
        return jsonify({"error": "Could not save location. Check the database migration."}), 500
    finally:
        cursor.close()
        db.close()


@app.route("/api/driver/offline", methods=["POST"])
def driver_go_offline():
    if not driver_login_required():
        return jsonify({"error": "Driver login required."}), 401
    try:
        set_driver_offline(session["driver_id"])
        return jsonify({"ok": True})
    except mysql.connector.Error:
        app.logger.exception("Unable to set driver offline")
        return jsonify({"error": "Could not update driver availability."}), 500


@app.route("/patient/nearby-ambulances")
def nearby_ambulances_page():
    if "user_id" not in session or session.get("role") != "patient":
        return redirect(url_for("login"))
    return render_template("nearby_ambulances.html", name=session.get("user_name", "Patient"))


@app.route("/api/ambulances/nearby")
def nearby_ambulances_api():
    if "user_id" not in session or session.get("role") != "patient":
        return jsonify({"error": "Patient login required."}), 401

    db = get_db_connection()
    cursor = db.cursor(dictionary=True)
    try:
        schema = get_driver_schema(cursor)
        if not schema or not schema["id"]:
            return jsonify({"error": "The drivers table was not found or has no id column."}), 500

        # The supplied schema stores name/phone in users and links drivers via user_id.
        query = """
            SELECT l.driver_id, l.latitude, l.longitude, l.updated_at,
                   u.name AS driver_name, u.phone AS phone
            FROM ambulance_locations l
            INNER JOIN drivers d ON d.id = l.driver_id
            INNER JOIN users u ON u.id = d.user_id
            WHERE l.is_online = 1
              AND l.updated_at >= (NOW() - INTERVAL 2 MINUTE)
        """
        cursor.execute(query)
        rows = cursor.fetchall()
        # Serialize Decimal/datetime values for JSON.
        ambulances = []
        for row in rows:
            phone = row.get("phone")
            ambulances.append({
                "driver_id": int(row["driver_id"]),
                "driver_name": str(row.get("driver_name") or "Ambulance Driver"),
                "phone": str(phone) if phone else None,
                "latitude": float(row["latitude"]),
                "longitude": float(row["longitude"]),
                "updated_at": row["updated_at"].isoformat(sep=" ") if row.get("updated_at") else None
            })
        return jsonify({"ambulances": ambulances})
    except mysql.connector.Error:
        app.logger.exception("Unable to fetch nearby ambulances")
        return jsonify({"error": "Unable to load ambulances. Check the database migration and drivers table."}), 500
    finally:
        cursor.close()
        db.close()


# ------------------------------------------
# Run Flask Application
# ------------------------------------------
@app.route("/patient/my-requests")
def my_requests():
    if "user_id" not in session or session.get("role") != "patient":
        return redirect(url_for("login"))

    db = get_db_connection()
    cursor = db.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT id, pickup_address, emergency_type, description,
                   status, created_at, attachment_key,
                   selected_hospital_name, selected_hospital_address,
                   selected_hospital_latitude, selected_hospital_longitude,
                   priority, emergency_contact_name, emergency_contact_phone
            FROM emergency_requests
            WHERE patient_id = %s
            ORDER BY created_at DESC
        """, (session["user_id"],))

        requests_list = cursor.fetchall()

        return render_template(
            "my_requests.html",
            requests_list=requests_list
        )

    except mysql.connector.Error:
        app.logger.exception("Failed to fetch emergency requests")
        return "Unable to load your requests right now.", 500

    finally:
        cursor.close()
        db.close()

@app.errorhandler(429)
def ratelimit_exceeded(error):
    """Render a user-friendly response when a login rate limit is exceeded."""
    return render_template("429.html"), 429



if __name__ == "__main__":
    app.run(host=os.environ.get("FLASK_HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "5000")), debug=os.environ.get("FLASK_DEBUG", "false").lower() == "true")

