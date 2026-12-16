import hashlib
import json
import os
import re
import secrets
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse


ROOT = os.path.dirname(__file__)
DB = os.path.join(ROOT, "edunexa.db")
SECRET = os.getenv("SECRET_KEY", "dev-change-me")


def connect():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con


con = connect()
con.executescript("""
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'student'
);
CREATE TABLE IF NOT EXISTS students (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    name TEXT NOT NULL,
    department TEXT NOT NULL,
    semester INTEGER NOT NULL,
    prev_sem_marks REAL NOT NULL,
    attendance REAL NOT NULL,
    assignment REAL NOT NULL,
    internal REAL NOT NULL,
    study_hours REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS predictions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    student_id INTEGER,
    predicted REAL,
    risk TEXT
);
""")
con.close()


def hash_pw(password):
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100_000).hex()
    return f"pbkdf2_sha256${salt}${digest}"


def verify_pw(password, encoded):
    try:
        scheme, salt, expected = encoded.split("$", 2)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100_000).hex()
        return scheme == "pbkdf2_sha256" and secrets.compare_digest(actual, expected)
    except (ValueError, AttributeError):
        return False


def seed_admin():
    con = connect()
    if not con.execute("SELECT 1 FROM users WHERE role='admin'").fetchone():
        con.execute(
            "INSERT INTO users(email,name,password_hash,role) VALUES(?,?,?,?)",
            ("admin@edunexa.local", "Admin", hash_pw(os.getenv("ADMIN_PASSWORD", "Admin@12345")), "admin"),
        )
        con.commit()
    con.close()


seed_admin()


def seed_students():
    con = connect()
    if not con.execute("SELECT 1 FROM students").fetchone():
        samples = [
            ("Aarav Sharma", "Computer Science", 6, 72, 78, 68, 82, 4),
            ("Diya Patel", "Computer Science", 6, 88, 92, 91, 89, 5),
            ("Rohan Verma", "Information Technology", 5, 58, 64, 55, 62, 2),
            ("Meera Iyer", "Data Science", 6, 79, 86, 84, 81, 4),
        ]
        con.executemany(
            "INSERT INTO students(user_id,name,department,semester,prev_sem_marks,attendance,assignment,internal,study_hours) "
            "VALUES(?,?,?,?,?,?,?,?,?)",
            [(None,) + row for row in samples],
        )
        con.commit()
    con.close()


seed_students()


def token(email, role):
    nonce = secrets.token_hex(12)
    raw = f"{nonce}:{email}:{role}:{SECRET}"
    return hashlib.sha256(raw.encode()).hexdigest()


def load_model():
    path = os.path.join(ROOT, "ml", "model.json")
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def rowdict(row):
    return dict(row) if row else None


class Handler(BaseHTTPRequestHandler):
    def send_json(self, status, data):
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
        self.end_headers()
        self.wfile.write(body)

    def read_json(self):
        length = int(self.headers.get("Content-Length", "0"))
        return json.loads(self.rfile.read(length)) if length else {}

    def do_OPTIONS(self):
        self.send_json(204, {})

    def do_GET(self):
        path = urlparse(self.path).path
        if path in ("/", "/health"):
            return self.send_json(200, {"status": "ok", "service": "EduNexa API"})
        if path == "/ml/info":
            try:
                model = load_model()
                return self.send_json(200, {
                    "selected": model["name"], "metrics": model["metrics"],
                    "importance": model["importance"], "note": "Trained on synthetic data.",
                })
            except Exception as exc:
                return self.send_json(503, {"detail": str(exc)})
        if path == "/admin/analytics":
            con = connect()
            students = con.execute("SELECT * FROM students").fetchall()
            result = {
                "total_students": len(students),
                "avg_attendance": round(sum(r["attendance"] for r in students) / len(students), 1) if students else None,
                "avg_prev_marks": round(sum(r["prev_sem_marks"] for r in students) / len(students), 1) if students else None,
                "users": con.execute("SELECT COUNT(*) FROM users").fetchone()[0],
                "predictions_made": con.execute("SELECT COUNT(*) FROM predictions").fetchone()[0],
            }
            con.close()
            return self.send_json(200, result)
        if path == "/students":
            con = connect()
            rows = con.execute("SELECT * FROM students").fetchall()
            con.close()
            return self.send_json(200, [rowdict(r) for r in rows])
        return self.send_json(404, {"detail": "Not found"})

    def do_POST(self):
        path = urlparse(self.path).path
        body = self.read_json()
        if path == "/auth/register":
            con = connect()
            if len(body.get("password", "")) < 8:
                con.close()
                return self.send_json(400, {"detail": "Password must be at least 8 characters"})
            if con.execute("SELECT 1 FROM users WHERE email=?", (body["email"],)).fetchone():
                con.close()
                return self.send_json(409, {"detail": "Email already registered"})
            cur = con.execute(
                "INSERT INTO users(email,name,password_hash,role) VALUES(?,?,?,?)",
                (body["email"], body["name"], hash_pw(body["password"]), "student"),
            )
            con.commit()
            con.close()
            return self.send_json(201, {"token": token(body["email"], "student"), "role": "student"})
        if path == "/auth/login":
            con = connect()
            user = con.execute("SELECT * FROM users WHERE email=?", (body["email"],)).fetchone()
            con.close()
            if not user or not verify_pw(body.get("password", ""), user["password_hash"]):
                return self.send_json(401, {"detail": "Incorrect email or password"})
            return self.send_json(200, {
                "access_token": token(user["email"], user["role"]),
                "token_type": "bearer",
                "role": user["role"],
            })
        if path == "/admission/chat":
            message = str(body.get("message", "")).strip()
            catalog = body.get("catalog", {})
            courses = catalog.get("courses", []) if isinstance(catalog, dict) else []
            if not message:
                return self.send_json(400, {"detail": "Question is required"})
            normalized = re.sub(r"[^a-z0-9]+", " ", message.lower()).strip()

            if re.search(r"\b(hi|hello|hey)\b", normalized):
                reply = "Hello! I can help with available courses, course fees, duration, minimum marks, and eligibility."
            elif re.search(r"\b(help|what can you do|how can you help)\b", normalized):
                reply = "You can ask me about courses, fees, duration, minimum eligibility, or comparisons. Example: “What is the fee for MBA?”"
            elif re.search(r"\b(shortest duration|shortest course|which course.*short)\b", normalized):
                if courses:
                    def duration_days(course):
                        match = re.search(r"(\d+(?:\.\d+)?)", str(course.get("duration", "0")))
                        return float(match.group(1)) if match else 999
                    course = min(courses, key=duration_days)
                    reply = f"{course['name']} has the shortest configured duration: {course.get('duration', 'not specified')}."
                else:
                    reply = "No courses are configured."
            elif re.search(r"\b(which course|recommend|choose|best for|career)\b", normalized):
                if re.search(r"\bsoftware|computer|engineering|it\b", normalized):
                    matches = [c for c in courses if "b.tech" in c["name"].lower() or "cse" in c["name"].lower()]
                    reply = ("I recommend " + matches[0]["name"] + " for software or computer engineering studies."
                             if matches else "I could not find a software-related course in the catalog.")
                elif re.search(r"\bdata science|data analytics|machine learning|ai\b", normalized):
                    matches = [c for c in courses if "data science" in c["name"].lower()]
                    reply = ("I recommend " + matches[0]["name"] + " for data science or analytics studies."
                             if matches else "I could not find a data science course in the catalog.")
                else:
                    reply = "Tell me your interest, such as software, data science, management, or design."
            elif re.search(r"\b(compare|difference|vs|versus)\b", normalized):
                reply = "\n".join(
                    f"{c['name']} - duration: {c.get('duration', 'not specified')}; "
                    f"minimum marks: {c.get('min_percent', 'not specified')}%; fee: {c.get('fee', 'not specified')}."
                    for c in courses
                ) or "No courses are configured."
            elif re.search(r"\b(list|all|available|offer|courses)\b", normalized):
                reply = "Available courses:\n" + "\n".join(
                    f"- {c['name']} ({c.get('duration', 'duration not specified')})"
                    for c in courses
                ) if courses else "No courses are configured."
            elif re.search(r"\b(fees?|cost|price|tuition)\b", normalized) and not re.search(r"\b(btech|b tech|b sc|data science|mba)\b", normalized):
                reply = "Course fees:\n" + "\n".join(
                    f"- {c['name']}: {c.get('fee', 'not specified')}"
                    for c in courses
                ) if courses else "No courses are configured."
            else:
                percent_match = re.search(r"(?:^|[^0-9])(\d{2,3}(?:\.\d+)?)\s*(?:%|percent)?", message)
                eligibility_intent = re.search(r"\b(eligible|eligibility|qualify|marks|percentage|percent|scored|score|got|have)\b", normalized)
                if percent_match and eligibility_intent:
                    percent = float(percent_match.group(1))
                    specific = []
                    if re.search(r"\bb(?:\.?tech| tech)\b|\bcomputer science\b|\bsoftware\b|\bcse\b", normalized):
                        specific += [c for c in courses if "b.tech" in c["name"].lower() or "cse" in c["name"].lower()]
                    if re.search(r"\bdata science\b|\bb(?:\.?sc| sc)\b", normalized):
                        specific += [c for c in courses if "data science" in c["name"].lower()]
                    if re.search(r"\bmba\b", normalized):
                        specific += [c for c in courses if "mba" in c["name"].lower()]
                    specific = list({c["name"]: c for c in specific}.values())
                    eligible = [c for c in (specific or courses) if percent >= float(c.get("min_percent", 0))]
                    if specific:
                        c = specific[0]
                        if percent >= float(c.get("min_percent", 0)):
                            reply = f"Yes, with {percent:g}% you are eligible for {c['name']} (minimum {c.get('min_percent')}%)."
                        else:
                            reply = f"No, with {percent:g}% you are below the minimum {c.get('min_percent')}% required for {c['name']}."
                    elif eligible:
                        reply = f"With {percent:g}% you are eligible for:\n" + "\n".join(
                            f"- {c['name']} (minimum {c.get('min_percent')}%)" for c in eligible
                        )
                    else:
                        reply = f"With {percent:g}% you do not meet the minimum marks for any course in the catalog."
                else:
                    matches = []
                    for course in courses:
                        name = course["name"].lower()
                        name_norm = re.sub(r"[^a-z0-9]+", " ", name).strip()
                        tokens = set(name_norm.split())
                        if normalized in name_norm or name_norm in normalized:
                            matches.append(course)
                            continue
                        is_cse = re.search(r"\bb(?:tech| tech)\b|\bcse\b|\bcomputer science\b|\bsoftware\b", normalized)
                        if is_cse and ("b tech" in name_norm or "cse" in name_norm or "computer science" in name_norm):
                            matches.append(course)
                            continue
                        is_datascience = re.search(r"\bdata science\b|\bb(?:sc| sc)\b", normalized)
                        if is_datascience and "data science" in name_norm:
                            matches.append(course)
                            continue
                        if re.search(r"\bmba\b", normalized) and "mba" in name_norm:
                            matches.append(course)
                            continue
                        if not matches or course not in matches:
                            query_tokens = set(normalized.split())
                            if len(query_tokens & tokens) >= 2:
                                matches.append(course)

                    if not matches:
                        reply = "I could not find that exact information in the configured course catalog. " + (
                            "Please choose from: " + ", ".join(c["name"] for c in courses) + "."
                            if courses else "Please configure courses first."
                        )
                    elif len(matches) == 1:
                        c = matches[0]
                        if re.search(r"\bduration|how long|years|year\b", normalized):
                            reply = f"{c['name']} has a duration of {c.get('duration', 'not specified')}."
                        elif re.search(r"\bfee|fees|cost|price|tuition\b", normalized):
                            reply = f"The fee for {c['name']} is {c.get('fee', 'not specified')}."
                        elif re.search(r"\bminimum|eligib|qualify|marks|percentage|percent|score|admission\b", normalized):
                            reply = f"To apply for {c['name']}, the configured minimum is {c.get('min_percent', 'not specified')}%."
                        else:
                            reply = (
                                f"{c['name']}:\n"
                                f"- Duration: {c.get('duration', 'not specified')}\n"
                                f"- Minimum marks: {c.get('min_percent', 'not specified')}%\n"
                                f"- Fee: {c.get('fee', 'not specified')}"
                            )
                    else:
                        reply = "Here are the matching courses:\n" + "\n".join(
                            f"- {c['name']}: {c.get('duration', 'duration not specified')}, "
                            f"minimum {c.get('min_percent', 'not specified')}%, fee {c.get('fee', 'not specified')}."
                            for c in matches
                        )
            return self.send_json(200, {"reply": reply})
        if path == "/students":
            required = ("name", "department", "semester", "prev_sem_marks", "attendance", "assignment", "internal", "study_hours")
            if not all(k in body for k in required):
                return self.send_json(400, {"detail": "Missing student fields"})
            con = connect()
            cur = con.execute(
                "INSERT INTO students(user_id,name,department,semester,prev_sem_marks,attendance,assignment,internal,study_hours) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                (None, body["name"], body["department"], body["semester"], body["prev_sem_marks"],
                 body["attendance"], body["assignment"], body["internal"], body["study_hours"]),
            )
            con.commit()
            row = con.execute("SELECT * FROM students WHERE id=?", (cur.lastrowid,)).fetchone()
            con.close()
            return self.send_json(201, rowdict(row))
        if path == "/careers/recommend":
            roles = {
                "Software Engineer": ["python", "java", "git", "sql", "linux", "docker"],
                "Data Scientist": ["python", "pandas", "numpy", "statistics", "machine learning", "sql", "scikit-learn"],
                "AI/ML Engineer": ["python", "machine learning", "deep learning", "pytorch", "tensorflow", "docker", "nlp"],
                "Full Stack Developer": ["javascript", "typescript", "react", "node", "sql", "html", "css", "git"],
            }
            mine = {x.strip().lower() for x in body.get("skills", [])}
            out = []
            for role, required in roles.items():
                got = [skill for skill in required if skill in mine]
                out.append({"role": role, "score": round(100 * len(got) / len(required), 1),
                            "matched": got, "missing": [skill for skill in required if skill not in mine]})
            return self.send_json(200, sorted(out, key=lambda r: r["score"], reverse=True))
        if path.startswith("/students/") and path.endswith("/predict"):
            student_id = int(path.split("/")[2])
            con = connect()
            row = con.execute("SELECT * FROM students WHERE id=?", (student_id,)).fetchone()
            if not row:
                con.close()
                return self.send_json(404, {"detail": "Student not found"})
            model = load_model()
            predicted = model["intercept"]
            for feature in model["features"]:
                predicted += model["coefficients"][feature] * row[feature]
            predicted = max(0.0, min(100.0, predicted))
            risk = "High" if predicted < 50 else "Medium" if predicted < 65 else "Low"
            con.execute("INSERT INTO predictions(student_id,predicted,risk) VALUES(?,?,?)",
                        (student_id, predicted, risk))
            con.commit()
            con.close()
            return self.send_json(200, {"predicted_score": round(predicted, 1), "risk": risk,
                                        "recommendations": ["Maintain current habits."], "model": model["name"]})
        return self.send_json(404, {"detail": "Not found"})

    def log_message(self, format, *args):
        print(f"{self.address_string()} - {format % args}")


if __name__ == "__main__":
    server = ThreadingHTTPServer(("127.0.0.1", 8000), Handler)
    print("EduNexa API listening on http://127.0.0.1:8000")
    server.serve_forever()
