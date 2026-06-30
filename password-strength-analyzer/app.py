"""
app.py — Flask Web Application Entry Point
==========================================
This is the main server file.  It:
  • Creates and configures the Flask app
  • Initialises the SQLite database on first run
  • Defines every URL route (API endpoints + page views)
  • Wires together the checker, generator, and database modules

Security decisions explained
------------------------------
1. SECRET_KEY — Required for Flask sessions.  We generate a random one
   at startup; in production you'd load this from an environment variable
   so it survives server restarts.

2. Parameterised SQL queries — We NEVER build SQL strings by concatenating
   user input (that would open SQL injection attacks).  We always use the
   `?` placeholder syntax and pass values as a tuple.

3. Input validation — Every API endpoint validates and sanitises its inputs
   before processing them.

4. No plaintext passwords stored — Passwords are hashed before INSERT and
   only compared via verify_password() which uses constant-time comparison.

5. CSRF note — For a full production deployment, add Flask-WTF to generate
   CSRF tokens on forms.  For this portfolio project the API is JSON-based
   and called from JavaScript (XHR), which browsers protect with the
   Same-Origin Policy.

6. The /api/check_breach endpoint proxies requests to the HaveIBeenPwned
   k-anonymity API.  We send only the FIRST 5 characters of the SHA-1 hash,
   so the full password hash is never transmitted to a third party.
"""

import os           # os.urandom for secret key (stdlib)
import json         # JSON serialisation (stdlib)
import sqlite3      # Built-in SQL database (stdlib)
import hashlib      # SHA-1 for HIBP k-anonymity (stdlib)
import secrets      # Token generation (stdlib)

import requests     # HTTP calls to HaveIBeenPwned API (third-party)

from flask import (
    Flask,
    render_template,   # Render Jinja2 HTML templates
    request,           # Access incoming HTTP request data
    jsonify,           # Return JSON responses
    send_file,         # Stream file downloads
)
from reportlab.lib.pagesizes import letter, A4
from reportlab.lib import colors as rl_colors
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
import io              # In-memory byte streams (stdlib)
import datetime        # Timestamps for reports (stdlib)

# Local modules
from password_checker   import analyze_password
from password_generator import generate_multiple, generate_passphrase
from utils              import hash_password, verify_password


# ---------------------------------------------------------------------------
# App Configuration
# ---------------------------------------------------------------------------
app = Flask(__name__)

# SECRET_KEY is used to sign Flask sessions.
# os.urandom(24) produces 24 cryptographically random bytes.
# In production: load from environment variable  os.environ.get('SECRET_KEY')
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', os.urandom(24).hex())

DATABASE = os.path.join(os.path.dirname(__file__), 'database.db')


# ---------------------------------------------------------------------------
# Database helpers
# ---------------------------------------------------------------------------

def get_db():
    """
    Open a connection to the SQLite database.
    Using check_same_thread=False allows the connection to be used across
    different request threads (acceptable for SQLite in single-server deployments).
    """
    conn = sqlite3.connect(DATABASE, check_same_thread=False)
    conn.row_factory = sqlite3.Row  # Rows behave like dicts (access by column name)
    return conn


def init_db():
    """
    Create the database tables if they don't exist yet.
    Called once at startup.

    Table: password_history
    ----------------------
    id          INTEGER PRIMARY KEY  — auto-incrementing row ID
    hash        TEXT NOT NULL        — salted SHA-256 hash (never plaintext)
    created_at  TEXT                 — ISO timestamp of when it was stored
    label       TEXT                 — optional user-supplied label
    score       INTEGER              — strength score at time of storage
    strength    TEXT                 — strength label at time of storage
    """
    conn = get_db()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS password_history (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            hash       TEXT    NOT NULL,
            created_at TEXT    NOT NULL DEFAULT (datetime('now')),
            label      TEXT,
            score      INTEGER,
            strength   TEXT
        )
    """)
    conn.commit()
    conn.close()


# Initialise the database when the module loads
init_db()


# ---------------------------------------------------------------------------
# Routes — Pages
# ---------------------------------------------------------------------------

@app.route('/')
def index():
    """
    Serve the main single-page application.
    render_template() reads templates/index.html and returns it as HTML.
    """
    return render_template('index.html')


@app.route('/history')
def history_page():
    """
    Serve the password history page.
    Fetches all stored hashes (NOT plaintexts) from the database
    and passes metadata to the template.
    """
    conn = get_db()
    rows = conn.execute(
        "SELECT id, created_at, label, score, strength FROM password_history ORDER BY id DESC"
    ).fetchall()
    conn.close()

    history = [dict(row) for row in rows]
    return render_template('index.html', history=history)


# ---------------------------------------------------------------------------
# Routes — API Endpoints
# ---------------------------------------------------------------------------

@app.route('/api/analyze', methods=['POST'])
def api_analyze():
    """
    POST /api/analyze
    -----------------
    Body (JSON): { "password": "..." }
    Returns:     full analysis dict from analyze_password()

    Security: the password is analysed in memory and never logged or stored.
    """
    data     = request.get_json(silent=True) or {}
    password = data.get('password', '')

    # Input validation: enforce a sane maximum length to prevent DoS
    if len(password) > 512:
        return jsonify({"error": "Password too long"}), 400

    result = analyze_password(password)
    return jsonify(result)


@app.route('/api/generate', methods=['POST'])
def api_generate():
    """
    POST /api/generate
    ------------------
    Body (JSON):
        length      int   8–64  (default 16)
        use_upper   bool        (default true)
        use_lower   bool        (default true)
        use_digits  bool        (default true)
        use_symbols bool        (default true)
        passphrase  bool        generate a passphrase instead (default false)

    Returns: { "passwords": ["...", "...", "..."] }
    """
    data = request.get_json(silent=True) or {}

    if data.get('passphrase'):
        passwords = [generate_passphrase() for _ in range(3)]
    else:
        length      = max(8, min(64, int(data.get('length', 16))))
        use_upper   = bool(data.get('use_upper',   True))
        use_lower   = bool(data.get('use_lower',   True))
        use_digits  = bool(data.get('use_digits',  True))
        use_symbols = bool(data.get('use_symbols', True))

        # Ensure at least one category is active
        if not any([use_upper, use_lower, use_digits, use_symbols]):
            use_lower = True

        passwords = generate_multiple(3, length, use_upper, use_lower, use_digits, use_symbols)

    return jsonify({"passwords": passwords})


@app.route('/api/store', methods=['POST'])
def api_store():
    """
    POST /api/store
    ---------------
    Securely hash and store a password for future reuse detection.
    Body (JSON): { "password": "...", "label": "optional label" }

    Security:
    • We hash the password BEFORE inserting it into the database.
    • We use parameterised SQL (`?` placeholders) to prevent SQL injection.
    • We never log or echo the plaintext password.
    """
    data     = request.get_json(silent=True) or {}
    password = data.get('password', '').strip()
    label    = data.get('label', '').strip()[:100]  # cap label length

    if not password:
        return jsonify({"error": "No password provided"}), 400

    if len(password) > 512:
        return jsonify({"error": "Password too long"}), 400

    # Analyse to capture score/strength metadata
    result   = analyze_password(password)
    pw_hash  = hash_password(password)   # salted SHA-256 — never plaintext
    created  = datetime.datetime.utcnow().isoformat()

    conn = get_db()
    # Parameterised query — ? placeholders prevent SQL injection
    conn.execute(
        "INSERT INTO password_history (hash, created_at, label, score, strength) VALUES (?, ?, ?, ?, ?)",
        (pw_hash, created, label or None, result['score'], result['strength'])
    )
    conn.commit()
    conn.close()

    return jsonify({"message": "Password stored securely", "score": result['score']})


@app.route('/api/check_reuse', methods=['POST'])
def api_check_reuse():
    """
    POST /api/check_reuse
    ---------------------
    Check whether the submitted password matches any previously stored hash.
    Body (JSON): { "password": "..." }
    Returns:     { "reused": bool, "count": int }

    Security:
    • We retrieve all stored hashes from the DB and call verify_password()
      which uses constant-time comparison (hmac.compare_digest).
    • The plaintext is never stored or logged.
    • This is an O(n) operation — acceptable for a personal history of
      tens to hundreds of passwords.
    """
    data     = request.get_json(silent=True) or {}
    password = data.get('password', '')

    if not password or len(password) > 512:
        return jsonify({"reused": False, "count": 0})

    conn  = get_db()
    rows  = conn.execute("SELECT hash FROM password_history").fetchall()
    conn.close()

    match_count = sum(1 for row in rows if verify_password(password, row['hash']))

    return jsonify({"reused": match_count > 0, "count": match_count})


@app.route('/api/history', methods=['GET'])
def api_history():
    """
    GET /api/history
    ----------------
    Return stored password metadata (no hashes, no plaintexts).
    The frontend uses this to display the history table.
    """
    conn = get_db()
    rows = conn.execute(
        "SELECT id, created_at, label, score, strength FROM password_history ORDER BY id DESC LIMIT 50"
    ).fetchall()
    conn.close()
    return jsonify({"history": [dict(row) for row in rows]})


@app.route('/api/delete/<int:entry_id>', methods=['DELETE'])
def api_delete(entry_id):
    """
    DELETE /api/delete/<id>
    -----------------------
    Remove a single entry from password history.
    """
    conn = get_db()
    conn.execute("DELETE FROM password_history WHERE id = ?", (entry_id,))
    conn.commit()
    conn.close()
    return jsonify({"message": "Entry deleted"})


@app.route('/api/check_breach', methods=['POST'])
def api_check_breach():
    """
    POST /api/check_breach
    ----------------------
    Check whether a password has appeared in known data breaches using
    the HaveIBeenPwned (HIBP) k-anonymity API.

    How k-anonymity protects the user's password
    ----------------------------------------------
    1. We SHA-1 hash the password locally.
    2. We send only the FIRST 5 hex characters (the "prefix") to HIBP.
    3. HIBP returns ALL hashes that start with that prefix (~500 entries).
    4. We check locally whether the FULL hash is in that list.
    5. The full hash NEVER leaves the user's machine / our server.
       HIBP only ever sees a 5-char prefix — too short to reverse.

    This is called the "k-anonymity" model — any one prefix matches
    ~500 real hashes, so HIBP can't know which specific password was queried.

    Returns: { "breached": bool, "count": int }
    """
    data     = request.get_json(silent=True) or {}
    password = data.get('password', '')

    if not password:
        return jsonify({"breached": False, "count": 0})

    try:
        # Step 1: SHA-1 hash the password
        sha1 = hashlib.sha1(password.encode('utf-8')).hexdigest().upper()
        prefix, suffix = sha1[:5], sha1[5:]

        # Step 2: Send only the prefix to HIBP
        resp = requests.get(
            f"https://api.pwnedpasswords.com/range/{prefix}",
            headers={"Add-Padding": "true"},  # HIBP recommends this for privacy
            timeout=5
        )

        if resp.status_code != 200:
            return jsonify({"breached": False, "count": 0, "error": "HIBP API unavailable"})

        # Step 3 & 4: Parse response and find our suffix
        for line in resp.text.splitlines():
            parts = line.split(':')
            if len(parts) == 2 and parts[0] == suffix:
                count = int(parts[1])
                return jsonify({"breached": True, "count": count})

        return jsonify({"breached": False, "count": 0})

    except requests.RequestException:
        return jsonify({"breached": False, "count": 0, "error": "Could not reach HIBP API"})


@app.route('/api/export_pdf', methods=['POST'])
def api_export_pdf():
    """
    POST /api/export_pdf
    --------------------
    Generate and return a PDF security report for the analyzed password.
    Body (JSON): full analysis result (from /api/analyze)

    We use ReportLab to build the PDF entirely in memory (io.BytesIO)
    and stream it to the browser — no temp files are created on disk.
    """
    data = request.get_json(silent=True) or {}

    buffer = io.BytesIO()
    doc    = SimpleDocTemplate(buffer, pagesize=A4)
    styles = getSampleStyleSheet()
    story  = []

    # --- Title ---
    title_style = ParagraphStyle(
        'Title', parent=styles['Title'],
        fontSize=20, spaceAfter=12,
        textColor=rl_colors.HexColor('#1a1a2e')
    )
    story.append(Paragraph("🔒 Password Security Report", title_style))
    story.append(Paragraph(
        f"Generated: {datetime.datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}",
        styles['Normal']
    ))
    story.append(Spacer(1, 0.3*inch))

    # --- Score / Strength ---
    story.append(Paragraph(f"Strength: <b>{data.get('strength','N/A')}</b>  |  Score: <b>{data.get('score','N/A')}/100</b>", styles['Heading2']))
    story.append(Paragraph(f"Entropy: {data.get('entropy','N/A')} bits", styles['Normal']))
    story.append(Spacer(1, 0.2*inch))

    # --- Crack Times ---
    story.append(Paragraph("Estimated Crack Times", styles['Heading3']))
    ct = data.get('crack_times', {})
    crack_data = [
        ["Attack Type",              "Estimated Time"],
        ["Online (throttled)",       ct.get('online_throttled', 'N/A')],
        ["Offline GPU crack",        ct.get('offline_fast_gpu', 'N/A')],
    ]
    t = Table(crack_data, colWidths=[3*inch, 3*inch])
    t.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), rl_colors.HexColor('#1a1a2e')),
        ('TEXTCOLOR',  (0,0), (-1,0), rl_colors.white),
        ('FONTNAME',   (0,0), (-1,0), 'Helvetica-Bold'),
        ('ROWBACKGROUNDS', (0,1), (-1,-1), [rl_colors.whitesmoke, rl_colors.white]),
        ('GRID',       (0,0), (-1,-1), 0.5, rl_colors.grey),
        ('FONTSIZE',   (0,0), (-1,-1), 10),
        ('PADDING',    (0,0), (-1,-1), 6),
    ]))
    story.append(t)
    story.append(Spacer(1, 0.2*inch))

    # --- Weaknesses ---
    story.append(Paragraph("Identified Weaknesses", styles['Heading3']))
    for w in data.get('weaknesses', []):
        story.append(Paragraph(f"• {w}", styles['Normal']))
    story.append(Spacer(1, 0.2*inch))

    # --- Suggestions ---
    story.append(Paragraph("Improvement Suggestions", styles['Heading3']))
    for s in data.get('suggestions', []):
        story.append(Paragraph(f"• {s}", styles['Normal']))
    story.append(Spacer(1, 0.3*inch))

    # --- Char Stats ---
    story.append(Paragraph("Character Breakdown", styles['Heading3']))
    cs = data.get('char_stats', {})
    stat_data = [
        ["Category",     "Count"],
        ["Total Length", str(cs.get('length',  0))],
        ["Uppercase",    str(cs.get('upper',   0))],
        ["Lowercase",    str(cs.get('lower',   0))],
        ["Digits",       str(cs.get('digits',  0))],
        ["Special",      str(cs.get('special', 0))],
    ]
    t2 = Table(stat_data, colWidths=[3*inch, 3*inch])
    t2.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), rl_colors.HexColor('#16213e')),
        ('TEXTCOLOR',  (0,0), (-1,0), rl_colors.white),
        ('FONTNAME',   (0,0), (-1,0), 'Helvetica-Bold'),
        ('ROWBACKGROUNDS', (0,1), (-1,-1), [rl_colors.whitesmoke, rl_colors.white]),
        ('GRID',       (0,0), (-1,-1), 0.5, rl_colors.grey),
        ('FONTSIZE',   (0,0), (-1,-1), 10),
        ('PADDING',    (0,0), (-1,-1), 6),
    ]))
    story.append(t2)

    doc.build(story)
    buffer.seek(0)

    return send_file(
        buffer,
        as_attachment=True,
        download_name='password_security_report.pdf',
        mimetype='application/pdf'
    )


# ---------------------------------------------------------------------------
# Entry Point
# ---------------------------------------------------------------------------

if __name__ == '__main__':
    # debug=True enables auto-reload and detailed error pages.
    # NEVER run with debug=True in production.
    app.run(debug=True, host='0.0.0.0', port=5000)
