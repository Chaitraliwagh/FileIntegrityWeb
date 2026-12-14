"""Dynamic web-based File Integrity Verification Tool using SHA-256 (Flask + SQLite)."""
import csv, hashlib, io, json, os, re, secrets, sqlite3
from datetime import datetime
from functools import wraps
from flask import Flask, Response, abort, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash
from extras import block_hashes, block_size, qr_uri, read_text, tamper_map, text_changes

BASE = os.path.dirname(os.path.abspath(__file__))
app = Flask(__name__)
app.config.update(SECRET_KEY=secrets.token_hex(32), DATABASE=os.path.join(BASE, "integrity.db"),
                  MAX_CONTENT_LENGTH=2 * 1024 ** 3, SESSION_COOKIE_SAMESITE="Lax")

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT UNIQUE, password TEXT);
CREATE TABLE IF NOT EXISTS files(id INTEGER PRIMARY KEY, user INTEGER, name TEXT, size INTEGER, hash TEXT, time TEXT);
CREATE TABLE IF NOT EXISTS logs(id INTEGER PRIMARY KEY, user INTEGER, name TEXT, expected TEXT, actual TEXT, status TEXT, time TEXT);
CREATE TABLE IF NOT EXISTS blocks(file INTEGER PRIMARY KEY, size INTEGER, hashes TEXT);
CREATE TABLE IF NOT EXISTS originals(file INTEGER PRIMARY KEY, content TEXT);
"""

def db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.executescript(SCHEMA)
    return g.db

@app.teardown_appcontext
def close(_):
    if "db" in g:
        g.db.close()

def query(sql, *args):
    return db().execute(sql, args).fetchall()

def run(sql, *args):
    cur = db().execute(sql, args)
    db().commit()
    return cur.lastrowid

def now():
    return datetime.now().strftime("%d-%m-%Y %H:%M:%S")

def digest(upload):
    """Read the upload in 64 KB chunks. The file itself is not saved by the app."""
    h, size = hashlib.sha256(), 0
    while chunk := upload.stream.read(65536):
        h.update(chunk)
        size += len(chunk)
    return h.hexdigest(), size

@app.before_request
def csrf():
    session.setdefault("token", secrets.token_hex(16))
    if request.method == "POST" and app.config.get("CSRF", True) and request.form.get("token") != session["token"]:
        abort(400)

def login_required(view):
    @wraps(view)
    def wrapped(*a, **k):
        return view(*a, **k) if "uid" in session else redirect(url_for("login"))
    return wrapped

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        name, pw = request.form["name"].strip(), request.form["password"]
        if request.form["action"] == "register":
            if not name or len(pw) < 6:
                flash("Enter a username and a password of at least 6 characters.")
                return redirect(url_for("login"))
            try:
                run("INSERT INTO users(name,password) VALUES(?,?)", name, generate_password_hash(pw))
            except sqlite3.IntegrityError:
                flash("That username is taken.")
                return redirect(url_for("login"))
        rows = query("SELECT * FROM users WHERE name=?", name)
        if rows and check_password_hash(rows[0]["password"], pw):
            session.update(uid=rows[0]["id"], name=name)
            return redirect(url_for("dashboard"))
        flash("Wrong username or password.")
    return render_template("login.html")

@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/")
def dashboard():
    if "uid" not in session:
        return render_template("home.html")
    uid = session["uid"]
    total = query("SELECT COUNT(*) c FROM files WHERE user=?", uid)[0]["c"]
    counts = dict(query("SELECT status, COUNT(*) FROM logs WHERE user=? GROUP BY status", uid))
    recent = query("SELECT * FROM logs WHERE user=? ORDER BY id DESC LIMIT 5", uid)
    return render_template("dashboard.html", total=total, ok=counts.get("Intact", 0),
                           bad=counts.get("Modified", 0), logs=recent)

@app.route("/register", methods=["GET", "POST"])
@login_required
def register():
    if request.method == "POST":
        added = 0
        for f in request.files.getlist("files"):
            if f.filename:
                h, size = digest(f)
                fid = run("INSERT INTO files(user,name,size,hash,time) VALUES(?,?,?,?,?)",
                    session["uid"], f.filename, size, h, now())
                bs = block_size(size)
                run("INSERT OR REPLACE INTO blocks VALUES(?,?,?)", fid, bs, json.dumps(block_hashes(f.stream, bs)))
                run("INSERT OR REPLACE INTO originals VALUES(?,?)", fid, read_text(f.stream, f.filename))
                added += 1
        flash(f"{added} file(s) registered." if added else "Choose at least one file.")
        return redirect(url_for("register"))
    term = request.args.get("q", "")
    rows = query("SELECT * FROM files WHERE user=? AND instr(lower(name), lower(?))>0 ORDER BY id DESC"
                 if term else "SELECT * FROM files WHERE user=? ORDER BY id DESC",
                 *((session["uid"], term) if term else (session["uid"],)))
    return render_template("register.html", files=rows, q=term)

@app.route("/delete/<int:fid>", methods=["POST"])
@login_required
def delete(fid):
    run("DELETE FROM blocks WHERE file IN (SELECT id FROM files WHERE id=? AND user=?)", fid, session["uid"])
    run("DELETE FROM originals WHERE file IN (SELECT id FROM files WHERE id=? AND user=?)", fid, session["uid"])
    run("DELETE FROM files WHERE id=? AND user=?", fid, session["uid"])
    return redirect(url_for("register"))

@app.route("/verify", methods=["GET", "POST"])
@login_required
def verify():
    uid, result = session["uid"], None
    files = query("SELECT * FROM files WHERE user=? ORDER BY id DESC", uid)
    if request.method == "POST":
        f = request.files.get("file")
        pasted = request.form.get("hash", "").strip().lower()
        record = request.form.get("record", "")
        if not f or not f.filename:
            flash("Choose a file to verify.")
        else:
            expected = pasted
            if not expected:  # chosen record, else newest record with the same name
                match = [r for r in files if (str(r["id"]) == record if record else r["name"] == f.filename)]
                expected = match[0]["hash"] if match else ""
            if not re.fullmatch(r"[0-9a-f]{64}", expected):
                flash("No valid reference found. Pick a record or paste a 64-character hash.")
            else:
                actual, _ = digest(f)
                status = "Intact" if actual == expected else "Modified"
                run("INSERT INTO logs(user,name,expected,actual,status,time) VALUES(?,?,?,?,?,?)",
                    uid, f.filename, expected, actual, status, now())
                result = dict(name=f.filename, expected=expected, actual=actual, status=status)
                saved = query("SELECT b.size, b.hashes FROM blocks b JOIN files f ON f.id=b.file WHERE f.user=? AND f.hash=?", uid, expected)
                if saved:
                    result["cells"] = tamper_map(f.stream, json.loads(saved[0]["hashes"]), saved[0]["size"])
                if status == "Modified":
                    old = query("SELECT o.content FROM originals o JOIN files f ON f.id=o.file WHERE f.user=? AND f.hash=? AND o.content IS NOT NULL", uid, expected)
                    new = read_text(f.stream, f.filename)
                    if old and new is not None:
                        result["changes"] = text_changes(old[0]["content"], new)
                    else:
                        result["note"] = "Exact changes can be shown only for text and .docx files (up to 1 MB) registered after this update."
    return render_template("verify.html", files=files, result=result)

@app.route("/compare", methods=["GET", "POST"])
@login_required
def compare():
    result = None
    if request.method == "POST":
        a, b = request.files.get("a"), request.files.get("b")
        if a and b and a.filename and b.filename:
            x, y = digest(a)[0], digest(b)[0]
            result = dict(name=f"{a.filename} and {b.filename}", expected=x, actual=y,
                          status="Intact" if x == y else "Modified")
        else:
            flash("Choose both files.")
    return render_template("compare.html", result=result)

@app.route("/certificate/<int:fid>")
@login_required
def certificate(fid):
    rows = query("SELECT * FROM files WHERE id=? AND user=?", fid, session["uid"])
    if not rows:
        abort(404)
    r = rows[0]
    qr = qr_uri(f"File: {r['name']}\nSHA-256: {r['hash']}\nRegistered: {r['time']}")
    return render_template("certificate.html", f=r, qr=qr)

@app.route("/history")
@login_required
def history():
    return render_template("history.html", logs=query("SELECT * FROM logs WHERE user=? ORDER BY id DESC", session["uid"]))

@app.route("/export")
@login_required
def export():
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["Time", "File", "Status", "Reference hash", "Computed hash"])
    for r in query("SELECT * FROM logs WHERE user=? ORDER BY id DESC", session["uid"]):
        name = r["name"]
        if name.startswith(("=", "+", "-", "@")):  # stop spreadsheet formula injection
            name = "'" + name
        w.writerow([r["time"], name, r["status"], r["expected"], r["actual"]])
    return Response(out.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=integrity_report.csv"})

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
