from flask import Flask, request, jsonify, session, send_from_directory
import mysql.connector
from mysql.connector import Error
from werkzeug.security import generate_password_hash, check_password_hash
from urllib.parse import urlparse
from collections import Counter, defaultdict, deque
import ipaddress
import logging
import math
import os
import re
import secrets
import threading
import time
from datetime import datetime, timedelta
import joblib
import pandas as pd

app = Flask(__name__)

# Secret key: require FLASK_SECRET_KEY in production; in local dev generate an
# ephemeral random key rather than using a predictable hardcoded string.
_secret_key = os.environ.get("FLASK_SECRET_KEY")
if not _secret_key:
    _secret_key = secrets.token_hex(32)
    logging.warning(
        "FLASK_SECRET_KEY is not set; using an ephemeral random secret key "
        "for this process. Set FLASK_SECRET_KEY in production."
    )

app.secret_key = _secret_key
app.config.update(
    MAX_CONTENT_LENGTH=64 * 1024,  # 64 KB max request payload
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=(
        os.environ.get("SESSION_COOKIE_SECURE", "false").lower() == "true"
    ),
    PERMANENT_SESSION_LIFETIME=timedelta(hours=12),
)

DB_CONFIG = {
    "host": os.environ.get("MYSQL_HOST", "127.0.0.1"),
    "port": int(os.environ.get("MYSQL_PORT", "3306")),
    "user": os.environ.get("MYSQL_USER", "root"),
    "password": os.environ.get("MYSQL_PASSWORD", ""),
    "database": os.environ.get("MYSQL_DATABASE", "linkshield"),
}

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

ALLOWED_FRONTEND_FILES = {
    "index.html",
    "scanner.html",
    "result.html",
    "history.html",
    "login.html",
    "register.html",
    "style.css",
    "script.js",
}


# =========================================================
# RATE LIMITING & SECURITY HEADERS
# =========================================================

_rate_limit_lock = threading.Lock()
_rate_limit_buckets = defaultdict(deque)


def is_rate_limited(bucket_key, max_requests, window_seconds):
    """Thread-safe sliding-window rate limiter."""
    now = time.monotonic()
    cutoff = now - window_seconds
    with _rate_limit_lock:
        timestamps = _rate_limit_buckets[bucket_key]
        while timestamps and timestamps[0] <= cutoff:
            timestamps.popleft()
        if len(timestamps) >= max_requests:
            return True
        timestamps.append(now)
        return False


def get_client_ip():
    """Return client IP address for rate-limiting."""
    return request.remote_addr or "unknown"


@app.after_request
def add_security_headers(response):
    """Attach standard security headers to all responses."""
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault(
        "Referrer-Policy", "strict-origin-when-cross-origin"
    )
    if request.path.startswith("/api/"):
        response.headers.setdefault("Cache-Control", "no-store")
    return response


@app.errorhandler(413)
def request_too_large(_error):
    return jsonify({
        "success": False,
        "message": "Request payload is too large."
    }), 413


@app.errorhandler(405)
def method_not_allowed(_error):
    return jsonify({
        "success": False,
        "message": "Method not allowed."
    }), 405


@app.errorhandler(500)
def internal_server_error(_error):
    return jsonify({
        "success": False,
        "message": "An unexpected server error occurred."
    }), 500


# =========================================================
# ML MODEL CONFIGURATION
# =========================================================

MODEL_PATH = os.path.join(
    BASE_DIR,
    "ml",
    "phishing_model_new.pkl"
)

if not os.path.isfile(MODEL_PATH):
    raise FileNotFoundError(
        f"ML model file not found at expected path: {MODEL_PATH}"
    )

# Load the trained Random Forest model
model = joblib.load(MODEL_PATH)

FEATURE_COLUMNS = list(
    getattr(
        model,
        "feature_names_in_",
        [
            "url_length",
            "num_dots",
            "has_https",
            "has_ip",
            "num_subdirs",
            "num_params",
            "suspicious_words",
            "special_char_count",
            "digits_count",
            "entropy",
        ],
    )
)

_model_classes = list(getattr(model, "classes_", [0, 1]))
if 1 not in _model_classes:
    raise ValueError(
        f"Expected phishing class label 1 in model.classes_, got {_model_classes}"
    )
PHISHING_CLASS_INDEX = _model_classes.index(1)


# =========================================================
# DATABASE CONNECTION
# =========================================================

def get_db():
    """Create a new MySQL connection."""
    return mysql.connector.connect(**DB_CONFIG)


# =========================================================
# URL VALIDATION
# =========================================================

_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_INVALID_PERCENT_RE = re.compile(r"%(?![0-9a-fA-F]{2})")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def valid_url(url):
    """Validate URL format, scheme, hostname, port, encoding, and length."""
    if not isinstance(url, str):
        return False

    url = url.strip()
    if not url or len(url) > 2048:
        return False

    # Reject whitespace or ASCII control characters
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url):
        return False

    # Reject malformed percent-encoding (e.g. %ZZ or trailing %)
    if _INVALID_PERCENT_RE.search(url):
        return False

    try:
        parsed = urlparse(url)
        port = parsed.port
    except ValueError:
        return False
    except Exception:
        return False

    if parsed.scheme.lower() not in ("http", "https"):
        return False

    if port is not None and not (1 <= port <= 65535):
        return False

    hostname = parsed.hostname
    if not hostname or len(hostname) > 253:
        return False

    # Allow valid IPv4 or IPv6 addresses
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        pass

    # Reject IPv4-like strings that failed ip_address() (e.g. 999.999.999.999)
    if re.fullmatch(r"[\d.]+", hostname):
        return False

    host_lower = hostname.rstrip(".").lower()
    if host_lower == "localhost":
        return True

    if "." not in host_lower:
        return False

    labels = host_lower.split(".")
    if any(not _DOMAIN_LABEL_RE.match(label) for label in labels):
        return False

    return True


# =========================================================
# ML FEATURE EXTRACTION
# Must match the features used while training the model.
# =========================================================

SUSPICIOUS_WORDS = [
    "login",
    "signin",
    "verify",
    "verification",
    "account",
    "password",
    "passwd",
    "bank",
    "secure",
    "update",
    "confirm",
    "authenticate",
    "wallet",
    "payment",
    "billing",
    "credential"
]


def calculate_entropy(text):
    """Calculate Shannon entropy of a string."""

    if not text:
        return 0.0

    counts = Counter(text)
    length = len(text)

    entropy = 0.0

    for count in counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)

    return entropy


def extract_features(url):
    """
    Extract the same 10 features used during model training.

    Feature order:
    1. url_length
    2. num_dots
    3. has_https
    4. has_ip
    5. num_subdirs
    6. num_params
    7. suspicious_words
    8. special_char_count
    9. digits_count
    10. entropy
    """

    parsed = urlparse(url)

    # URL length
    url_length = len(url)

    # Number of dots
    num_dots = url.count(".")

    # HTTPS
    has_https = 1 if parsed.scheme == "https" else 0

    # IP address detection
    has_ip = 1 if re.search(
        r"^(?:\d{1,3}\.){3}\d{1,3}$",
        parsed.hostname or ""
    ) else 0

    # Number of subdirectories (must match ml/extract_features.py)
    num_subdirs = len(
        [part for part in parsed.path.split("/") if part]
    ) if parsed.path else 0

    # Number of parameters
    num_params = len(
        parsed.query.split("&")
    ) if parsed.query else 0

    # Suspicious words
    lower_url = url.lower()

    suspicious_word_count = sum(
        1 for word in SUSPICIOUS_WORDS
        if word in lower_url
    )

    # Special characters (must match ml/extract_features.py)
    special_char_count = len(
        re.findall(r"[@?=&%_\-:#]", url)
    )

    # Digits
    digits_count = sum(
        1 for char in url
        if char.isdigit()
    )

    # Entropy
    entropy = calculate_entropy(url)

    return {
        "url_length": url_length,
        "num_dots": num_dots,
        "has_https": has_https,
        "has_ip": has_ip,
        "num_subdirs": num_subdirs,
        "num_params": num_params,
        "suspicious_words": suspicious_word_count,
        "special_char_count": special_char_count,
        "digits_count": digits_count,
        "entropy": entropy
    }


# =========================================================
# ML URL ANALYSIS
# =========================================================

def analyze_url(url):
    """
    Analyze a URL using the trained Random Forest model.

    Returns:
        is_safe,
        prediction,
        risk_score,
        reasons
    """

    # Extract features
    features = extract_features(url)

    # Convert features into DataFrame with exact training column order
    features_df = pd.DataFrame([features])[FEATURE_COLUMNS]

    # Get prediction
    prediction_value = int(
        model.predict(features_df)[0]
    )

    # Get uncalibrated class probabilities using model.classes_ mapping
    probabilities = model.predict_proba(features_df)[0]

    # Probability of phishing (class 1)
    phishing_probability = float(
        probabilities[PHISHING_CLASS_INDEX] * 100
    )

    # -----------------------------------------------------
    # Prediction
    # -----------------------------------------------------

    if prediction_value == 1:
        prediction = "Phishing"
        is_safe = False
        risk_score = phishing_probability
    else:
        prediction = "Legitimate"
        is_safe = True
        risk_score = phishing_probability

    # -----------------------------------------------------
    # Explanation / Reasons
    # These are based on URL characteristics.
    # -----------------------------------------------------

    reasons = []

    lower_url = url.lower()

    # HTTPS
    if not url.lower().startswith("https://"):
        reasons.append(
            "Website does not use HTTPS"
        )
    else:
        reasons.append(
            "HTTPS security detected"
        )

    # IP address
    if features["has_ip"] == 1:
        reasons.append(
            "Uses an IP address instead of a domain"
        )

    # Long URL
    if features["url_length"] > 90:
        reasons.append(
            "URL is unusually long"
        )

    # Suspicious keywords
    found_words = []

    for word in SUSPICIOUS_WORDS:
        if word in lower_url:
            found_words.append(word)

    if found_words:
        for word in found_words[:3]:
            reasons.append(
                "Contains suspicious keyword: " + word
            )

    # @ symbol
    if "@" in url:
        reasons.append(
            "Contains suspicious @ symbol"
        )

    # Many dots
    if features["num_dots"] >= 3:
        reasons.append(
            "Contains an unusually high number of dots/subdomains"
        )

    # Many digits
    if features["digits_count"] >= 5:
        reasons.append(
            "Contains an unusually high number of digits"
        )

    # High entropy
    if features["entropy"] >= 4.5:
        reasons.append(
            "Contains a highly random-looking URL structure"
        )

    # -----------------------------------------------------
    # Legitimate URL explanation
    # -----------------------------------------------------

    if is_safe:

        # If no negative indicators were found
        if not any(
            phrase in " ".join(reasons)
            for phrase in [
                "does not use HTTPS",
                "IP address",
                "unusually long",
                "suspicious keyword",
                "suspicious @",
                "unusually high",
                "random-looking"
            ]
        ):
            reasons = [
                "HTTPS security detected",
                "URL structure appears normal",
                "No strong phishing indicators detected"
            ]

        else:
            reasons.append(
                "ML model classified the URL as legitimate"
            )

    # -----------------------------------------------------
    # Phishing explanation
    # -----------------------------------------------------

    else:

        reasons.append(
            "ML model detected characteristics associated with phishing URLs"
        )

    # Make sure risk score stays between 0 and 100
    risk_score = max(
        0.0,
        min(100.0, risk_score)
    )

    return (
        is_safe,
        prediction,
        float(risk_score),
        reasons
    )


# =========================================================
# REGISTER
# =========================================================

@app.route("/api/register", methods=["POST"])
def register():

    if is_rate_limited(f"register:{get_client_ip()}", max_requests=10, window_seconds=60):
        return jsonify({
            "success": False,
            "message": "Too many registration attempts. Please try again later."
        }), 429

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        data = {}

    name = str(
        data.get("name", "")
    ).strip()

    email = str(
        data.get("email", "")
    ).strip().lower()

    password = str(
        data.get("password", "")
    )

    if not name or not email or not password:

        return jsonify({
            "success": False,
            "message": "Please fill all fields."
        }), 400

    if len(name) > 255 or len(email) > 255:
        return jsonify({
            "success": False,
            "message": "Name or email exceeds maximum length."
        }), 400

    if not _EMAIL_RE.match(email):
        return jsonify({
            "success": False,
            "message": "Please enter a valid email address."
        }), 400

    if len(password) < 6 or len(password) > 128:

        return jsonify({
            "success": False,
            "message": "Password must be between 6 and 128 characters."
        }), 400

    password_hash = generate_password_hash(
        password
    )

    conn = None
    cursor = None

    try:

        conn = get_db()
        cursor = conn.cursor()

        cursor.execute(
            """
            INSERT INTO users
                (name, email, password_hash)
            VALUES
                (%s, %s, %s)
            """,
            (
                name,
                email,
                password_hash
            )
        )

        conn.commit()

        return jsonify({
            "success": True,
            "message": "Account created successfully!"
        }), 201

    except Error as e:

        if getattr(e, "errno", None) == 1062:

            return jsonify({
                "success": False,
                "message": "An account with this email already exists."
            }), 409

        return jsonify({
            "success": False,
            "message": "Database error during registration."
        }), 500

    finally:

        if cursor:
            cursor.close()

        if conn and conn.is_connected():
            conn.close()


# =========================================================
# LOGIN
# =========================================================

@app.route("/api/login", methods=["POST"])
def login():

    if is_rate_limited(f"login:{get_client_ip()}", max_requests=15, window_seconds=60):
        return jsonify({
            "success": False,
            "message": "Too many login attempts. Please try again later."
        }), 429

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        data = {}

    email = str(
        data.get("email", "")
    ).strip().lower()

    password = str(
        data.get("password", "")
    )

    if not email or not password:

        return jsonify({
            "success": False,
            "message": "Please enter email and password."
        }), 400

    if len(email) > 255 or len(password) > 128:
        return jsonify({
            "success": False,
            "message": "Invalid login details."
        }), 401

    conn = None
    cursor = None

    try:

        conn = get_db()
        cursor = conn.cursor(
            dictionary=True
        )

        cursor.execute(
            """
            SELECT
                id,
                name,
                email,
                password_hash
            FROM users
            WHERE email = %s
            LIMIT 1
            """,
            (email,)
        )

        user = cursor.fetchone()

        stored_hash = user.get("password_hash") if user else None
        valid_password = False
        if stored_hash:
            try:
                valid_password = check_password_hash(stored_hash, password)
            except ValueError:
                valid_password = False

        if not user or not valid_password:

            return jsonify({
                "success": False,
                "message": "Invalid login details."
            }), 401

        session.clear()
        session.permanent = True
        session["user_id"] = user["id"]
        session["user_name"] = user["name"]
        session["user_email"] = user["email"]

        return jsonify({
            "success": True,
            "message": "Login successful!",
            "user": {
                "id": user["id"],
                "name": user["name"],
                "email": user["email"]
            }
        })

    except Error:

        return jsonify({
            "success": False,
            "message": "Database error during login."
        }), 500

    finally:

        if cursor:
            cursor.close()

        if conn and conn.is_connected():
            conn.close()


# =========================================================
# LOGOUT
# =========================================================

@app.route("/api/logout", methods=["POST"])
def logout():

    session.clear()

    return jsonify({
        "success": True,
        "message": "You have been logged out."
    })


# =========================================================
# SESSION
# =========================================================

@app.route("/api/session", methods=["GET"])
def current_session():

    if "user_id" not in session:

        return jsonify({
            "loggedIn": False
        })

    return jsonify({
        "loggedIn": True,
        "user": {
            "id": session["user_id"],
            "name": session["user_name"],
            "email": session["user_email"]
        }
    })


# =========================================================
# SCAN URL
# =========================================================

@app.route("/api/scan", methods=["POST"])
def scan():

    if "user_id" not in session:

        return jsonify({
            "success": False,
            "message": "Please login first."
        }), 401

    if is_rate_limited(f"scan:{session['user_id']}:{get_client_ip()}", max_requests=30, window_seconds=60):
        return jsonify({
            "success": False,
            "message": "Rate limit exceeded. Please wait before scanning more URLs."
        }), 429

    data = request.get_json(
        silent=True
    )
    if not isinstance(data, dict):
        data = {}

    url = str(
        data.get("url", "")
    ).strip()

    if not url:

        return jsonify({
            "success": False,
            "message": "Please enter a URL."
        }), 400

    if len(url) > 2048:

        return jsonify({
            "success": False,
            "message": "URL is too long."
        }), 400

    if not valid_url(url):

        return jsonify({
            "success": False,
            "message": (
                "Please enter a valid URL beginning "
                "with http:// or https://."
            )
        }), 400

    # =====================================================
    # ML ANALYSIS
    # =====================================================

    is_safe, prediction, risk_score, reasons = analyze_url(url)

    conn = None
    cursor = None

    try:

        conn = get_db()
        cursor = conn.cursor()

        cursor.execute(
            """
            INSERT INTO scans
                (
                    user_id,
                    url,
                    is_safe,
                    prediction,
                    risk_score
                )
            VALUES
                (%s, %s, %s, %s, %s)
            """,
            (
                session["user_id"],
                url,
                is_safe,
                prediction,
                risk_score
            )
        )

        scan_id = cursor.lastrowid

        # Save reasons
        for reason in reasons:

            cursor.execute(
                """
                INSERT INTO scan_reasons
                    (scan_id, reason)
                VALUES
                    (%s, %s)
                """,
                (
                    scan_id,
                    reason
                )
            )

        conn.commit()

        result = {
            "id": scan_id,
            "url": url,
            "safe": is_safe,
            "is_safe": is_safe,
            "prediction": prediction,
            "risk_score": risk_score,
            "reasons": reasons,
            "date": datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S"
            )
        }

        return jsonify({
            "success": True,
            "result": result
        }), 201

    except Error:

        if conn:
            conn.rollback()

        return jsonify({
            "success": False,
            "message": "Database error while saving scan."
        }), 500

    finally:

        if cursor:
            cursor.close()

        if conn and conn.is_connected():
            conn.close()


# =========================================================
# LATEST RESULT
# =========================================================

@app.route("/api/scan/latest", methods=["GET"])
def latest_scan():

    if "user_id" not in session:

        return jsonify({
            "success": False,
            "message": "Please login first."
        }), 401

    conn = None
    cursor = None

    try:

        conn = get_db()

        cursor = conn.cursor(
            dictionary=True
        )

        cursor.execute(
            """
            SELECT
                id,
                url,
                is_safe,
                prediction,
                risk_score,
                scanned_at
            FROM scans
            WHERE user_id = %s
            ORDER BY scanned_at DESC, id DESC
            LIMIT 1
            """,
            (
                session["user_id"],
            )
        )

        scan_row = cursor.fetchone()

        if not scan_row:

            return jsonify({
                "success": True,
                "result": None
            })

        cursor.execute(
            """
            SELECT reason
            FROM scan_reasons
            WHERE scan_id = %s
            ORDER BY id
            """,
            (
                scan_row["id"],
            )
        )

        reasons = [
            row["reason"]
            for row in cursor.fetchall()
        ]

        result = {
            "id": scan_row["id"],
            "url": scan_row["url"],
            "safe": bool(
                scan_row["is_safe"]
            ),
            "is_safe": bool(
                scan_row["is_safe"]
            ),
            "prediction": scan_row["prediction"],
            "risk_score": (
                float(scan_row["risk_score"])
                if scan_row["risk_score"] is not None
                else None
            ),
            "reasons": reasons,
            "date": scan_row["scanned_at"].strftime(
                "%Y-%m-%d %H:%M:%S"
            )
        }

        return jsonify({
            "success": True,
            "result": result
        })

    except Error:

        return jsonify({
            "success": False,
            "message": "Database error while loading result."
        }), 500

    finally:

        if cursor:
            cursor.close()

        if conn and conn.is_connected():
            conn.close()


# =========================================================
# HISTORY
# =========================================================

@app.route("/api/history", methods=["GET"])
def history():

    if "user_id" not in session:

        return jsonify({
            "success": False,
            "message": "Please login first."
        }), 401

    conn = None
    cursor = None

    try:

        conn = get_db()

        cursor = conn.cursor(
            dictionary=True
        )

        cursor.execute(
            """
            SELECT
                id,
                url,
                is_safe,
                prediction,
                risk_score,
                scanned_at
            FROM scans
            WHERE user_id = %s
            ORDER BY scanned_at DESC, id DESC
            """,
            (
                session["user_id"],
            )
        )

        rows = cursor.fetchall()

        scans = []

        for row in rows:

            cursor.execute(
                """
                SELECT reason
                FROM scan_reasons
                WHERE scan_id = %s
                ORDER BY id
                """,
                (
                    row["id"],
                )
            )

            reasons = [
                r["reason"]
                for r in cursor.fetchall()
            ]

            scans.append({
                "id": row["id"],
                "url": row["url"],
                "safe": bool(
                    row["is_safe"]
                ),
                "is_safe": bool(
                    row["is_safe"]
                ),
                "prediction": row["prediction"],
                "risk_score": (
                    float(row["risk_score"])
                    if row["risk_score"] is not None
                    else None
                ),
                "reasons": reasons,
                "date": row["scanned_at"].strftime(
                    "%Y-%m-%d %H:%M:%S"
                )
            })

        return jsonify({
            "success": True,
            "history": scans
        })

    except Error:

        return jsonify({
            "success": False,
            "message": "Database error while loading history."
        }), 500

    finally:

        if cursor:
            cursor.close()

        if conn and conn.is_connected():
            conn.close()

@app.route("/api/history/<int:scan_id>", methods=["GET"])
def history_result(scan_id):

    if "user_id" not in session:

        return jsonify({
            "success": False,
            "message": "Please login first."
        }), 401

    conn = None
    cursor = None

    try:

        conn = get_db()

        cursor = conn.cursor(dictionary=True)

        # Get selected scan
        cursor.execute(
            """
            SELECT
                id,
                url,
                is_safe,
                prediction,
                risk_score,
                scanned_at
            FROM scans
            WHERE id = %s
            AND user_id = %s
            """,
            (
                scan_id,
                session["user_id"]
            )
        )

        scan = cursor.fetchone()

        if not scan:

            return jsonify({
                "success": False,
                "message": "Scan result not found."
            }), 404

        # Get risk reasons
        cursor.execute(
            """
            SELECT reason
            FROM scan_reasons
            WHERE scan_id = %s
            ORDER BY id
            """,
            (scan_id,)
        )

        reasons = [
            row["reason"]
            for row in cursor.fetchall()
        ]

        result = {
            "id": scan["id"],
            "url": scan["url"],
            "safe": bool(scan["is_safe"]),
            "is_safe": bool(scan["is_safe"]),
            "prediction": scan["prediction"],
            "risk_score": (
                float(scan["risk_score"])
                if scan["risk_score"] is not None
                else None
            ),
            "reasons": reasons,
            "date": scan["scanned_at"].strftime(
                "%Y-%m-%d %H:%M:%S"
            )
        }

        return jsonify({
            "success": True,
            "result": result
        })

    except Error:

        return jsonify({
            "success": False,
            "message": "Database error while loading result."
        }), 500

    finally:

        if cursor:
            cursor.close()

        if conn and conn.is_connected():
            conn.close()
# =========================================================
# CLEAR HISTORY
# =========================================================

@app.route("/api/history", methods=["DELETE"])
def clear_history():

    if "user_id" not in session:

        return jsonify({
            "success": False,
            "message": "Please login first."
        }), 401

    conn = None
    cursor = None

    try:

        conn = get_db()
        cursor = conn.cursor()

        cursor.execute(
            """
            DELETE FROM scans
            WHERE user_id = %s
            """,
            (
                session["user_id"],
            )
        )

        conn.commit()

        return jsonify({
            "success": True,
            "message": "Scan history cleared."
        })

    except Error:

        if conn:
            conn.rollback()

        return jsonify({
            "success": False,
            "message": "Database error while clearing history."
        }), 500

    finally:

        if cursor:
            cursor.close()

        if conn and conn.is_connected():
            conn.close()


# =========================================================
# SERVE FRONTEND
# =========================================================

@app.route("/")
def index():

    return send_from_directory(
        BASE_DIR,
        "index.html"
    )


@app.route("/<path:filename>")
def frontend_files(filename):

    # Prevent API routes and non-public files (e.g. app.py, .env, ml/*) from being served.
    if filename.startswith("api/") or filename not in ALLOWED_FRONTEND_FILES:

        return jsonify({
            "success": False,
            "message": "Not found"
        }), 404

    return send_from_directory(
        BASE_DIR,
        filename
    )


# =========================================================
# RUN FLASK SERVER
# =========================================================

if __name__ == "__main__":

    debug_mode = os.environ.get("FLASK_DEBUG", "false").lower() == "true"

    print("LinkShield Flask server starting...")
    print("Database:", DB_CONFIG["database"])
    print("ML Model:", MODEL_PATH)
    print("Open: http://127.0.0.1:5000")

    app.run(debug=debug_mode)

