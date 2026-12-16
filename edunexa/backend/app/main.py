import io, os, re, datetime as dt
from typing import Optional
import hashlib, secrets, jwt, json
from fastapi import FastAPI, Depends, HTTPException, UploadFile, File, Form
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel, Field, EmailStr
from sqlalchemy import create_engine, Column, Integer, String, Float, DateTime, ForeignKey
from sqlalchemy.orm import sessionmaker, declarative_base, Session

SECRET = os.getenv("SECRET_KEY", "dev-change-me")
DB = os.getenv("DATABASE_URL", "sqlite:///edunexa.db")
engine = create_engine(DB, connect_args={"check_same_thread": False} if DB.startswith("sqlite") else {})
SessionLocal = sessionmaker(bind=engine)
Base = declarative_base()
MODEL_PATH = os.path.join(os.path.dirname(__file__), "..", "ml", "model.json")


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    email = Column(String, unique=True, index=True)
    name = Column(String)
    password_hash = Column(String)
    role = Column(String, default="student")


class Student(Base):
    __tablename__ = "students"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    name = Column(String, index=True)
    department = Column(String, index=True)
    semester = Column(Integer)
    prev_sem_marks = Column(Float)
    attendance = Column(Float)
    assignment = Column(Float)
    internal = Column(Float)
    study_hours = Column(Float)


class Prediction(Base):
    __tablename__ = "predictions"
    id = Column(Integer, primary_key=True)
    student_id = Column(Integer, ForeignKey("students.id"))
    predicted = Column(Float)
    risk = Column(String)
    created = Column(DateTime, default=dt.datetime.utcnow)


Base.metadata.create_all(engine)
app = FastAPI(title="EduNexa AI API")
app.add_middleware(CORSMiddleware, allow_origins=os.getenv("CORS", "http://localhost:5173").split(","),
                   allow_methods=["*"], allow_headers=["*"])
oauth = OAuth2PasswordBearer(tokenUrl="/auth/login")


def db():
    s = SessionLocal()
    try:
        yield s
    finally:
        s.close()


def hash_pw(p):
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", p.encode(), salt.encode(), 100_000).hex()
    return f"pbkdf2_sha256${salt}${digest}"


def verify_pw(p, encoded):
    try:
        scheme, salt, expected = encoded.split("$", 2)
        if scheme != "pbkdf2_sha256":
            return False
        actual = hashlib.pbkdf2_hmac("sha256", p.encode(), salt.encode(), 100_000).hex()
        return secrets.compare_digest(actual, expected)
    except (ValueError, AttributeError):
        return False


def token(u): return jwt.encode({"sub": str(u.id), "role": u.role,
                                 "exp": dt.datetime.utcnow() + dt.timedelta(hours=8)}, SECRET, "HS256")


def current(t: str = Depends(oauth), s: Session = Depends(db)) -> User:
    try:
        uid = int(jwt.decode(t, SECRET, ["HS256"])["sub"])
    except Exception:
        raise HTTPException(401, "Invalid or expired token")
    u = s.get(User, uid)
    if not u:
        raise HTTPException(401, "User not found")
    return u


def admin(u: User = Depends(current)):
    if u.role != "admin":
        raise HTTPException(403, "Admin only")
    return u


@app.on_event("startup")
def seed():
    s = SessionLocal()
    if not s.query(User).filter_by(role="admin").first():
        pw = os.getenv("ADMIN_PASSWORD", "Admin@12345")  # demo default; override via env
        s.add(User(email="admin@edunexa.local", name="Admin", password_hash=hash_pw(pw), role="admin"))
        s.commit()
    s.close()


# ---------- auth ----------
class Register(BaseModel):
    email: EmailStr
    name: str = Field(min_length=2, max_length=80)
    password: str = Field(min_length=8, max_length=128)


@app.post("/auth/register", status_code=201)
def register(b: Register, s: Session = Depends(db)):
    if s.query(User).filter_by(email=b.email).first():
        raise HTTPException(409, "Email already registered")
    u = User(email=b.email, name=b.name, password_hash=hash_pw(b.password), role="student")  # never admin
    s.add(u); s.commit()
    return {"token": token(u), "role": u.role}


@app.post("/auth/login")
def login(f: OAuth2PasswordRequestForm = Depends(), s: Session = Depends(db)):
    u = s.query(User).filter_by(email=f.username).first()
    if not u or not verify_pw(f.password, u.password_hash):
        raise HTTPException(401, "Incorrect email or password")
    return {"access_token": token(u), "token_type": "bearer", "role": u.role}


# ---------- students CRUD ----------
class StudentIn(BaseModel):
    name: str = Field(min_length=2)
    department: str
    semester: int = Field(ge=1, le=8)
    prev_sem_marks: float = Field(ge=0, le=100)
    attendance: float = Field(ge=0, le=100)
    assignment: float = Field(ge=0, le=100)
    internal: float = Field(ge=0, le=100)
    study_hours: float = Field(ge=0, le=16)


def ser(x): return {c.name: getattr(x, c.name) for c in x.__table__.columns}


@app.post("/students", status_code=201)
def create_student(b: StudentIn, s: Session = Depends(db), u: User = Depends(current)):
    st = Student(**b.dict(), user_id=u.id)
    s.add(st); s.commit(); s.refresh(st)
    return ser(st)


@app.get("/students")
def list_students(q: Optional[str] = None, department: Optional[str] = None, s: Session = Depends(db),
                  u: User = Depends(current)):
    qs = s.query(Student)
    if u.role != "admin":
        qs = qs.filter(Student.user_id == u.id)
    if q:
        qs = qs.filter(Student.name.ilike(f"%{q}%"))
    if department:
        qs = qs.filter(Student.department == department)
    return [ser(x) for x in qs.all()]


def owned(s, sid, u):
    st = s.get(Student, sid)
    if not st or (u.role != "admin" and st.user_id != u.id):
        raise HTTPException(404, "Student not found")
    return st


@app.put("/students/{sid}")
def update_student(sid: int, b: StudentIn, s: Session = Depends(db), u: User = Depends(current)):
    st = owned(s, sid, u)
    for k, v in b.dict().items():
        setattr(st, k, v)
    s.commit()
    return ser(st)


@app.delete("/students/{sid}", status_code=204)
def delete_student(sid: int, s: Session = Depends(db), u: User = Depends(current)):
    s.delete(owned(s, sid, u)); s.commit()


# ---------- ML prediction ----------
def load_model():
    if not os.path.exists(MODEL_PATH):
        raise HTTPException(503, "Model not trained. Run: python ml/train.py")
    with open(MODEL_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def risk_of(p): return "High" if p < 50 else "Medium" if p < 65 else "Low"


@app.get("/ml/info")
def ml_info(u: User = Depends(current)):
    m = load_model()
    return {"selected": m["name"], "metrics": m["metrics"], "importance": m["importance"],
            "note": "Trained on synthetic data; metrics do not reflect real student outcomes."}


@app.post("/students/{sid}/predict")
def predict(sid: int, s: Session = Depends(db), u: User = Depends(current)):
    st, m = owned(s, sid, u), load_model()
    p = float(m["intercept"])
    for f in m["features"]:
        p += float(m["coefficients"][f]) * float(getattr(st, f))
    p = max(0.0, min(100.0, p))
    tips = []
    for f in sorted(m["importance"], key=m["importance"].get, reverse=True):
        v = getattr(st, f)
        if f == "attendance" and v < 75: tips.append("Raise attendance above 75%.")
        if f == "study_hours" and v < 3: tips.append("Increase daily study time toward 3+ hours.")
        if f == "internal" and v < 60: tips.append("Revise internal-exam topics; scores are below 60.")
        if f == "assignment" and v < 60: tips.append("Submit assignments consistently and review feedback.")
        if f == "prev_sem_marks" and v < 55: tips.append("Revisit weak prior-semester subjects.")
    s.add(Prediction(student_id=sid, predicted=p, risk=risk_of(p))); s.commit()
    return {"predicted_score": round(p, 1), "risk": risk_of(p), "factors": m["importance"],
            "recommendations": tips or ["Maintain current habits."], "model": m["name"]}


# ---------- resume analyzer ----------
SKILLS = ["python", "java", "javascript", "typescript", "react", "node", "sql", "postgresql", "mongodb",
          "machine learning", "deep learning", "pandas", "numpy", "scikit-learn", "tensorflow", "pytorch",
          "nlp", "docker", "kubernetes", "aws", "azure", "git", "linux", "fastapi", "django", "flask",
          "html", "css", "figma", "networking", "security", "statistics", "c++", "data analysis"]


def extract_text(name: str, data: bytes) -> str:
    n = name.lower()
    if n.endswith(".pdf"):
        from pypdf import PdfReader
        return "\n".join(p.extract_text() or "" for p in PdfReader(io.BytesIO(data)).pages)
    if n.endswith(".docx"):
        import docx
        return "\n".join(p.text for p in docx.Document(io.BytesIO(data)).paragraphs)
    raise HTTPException(400, "Only PDF or DOCX files are supported")


def find_skills(text):
    t = text.lower()
    return sorted(k for k in SKILLS if re.search(r"(?<![a-z+#])" + re.escape(k) + r"(?![a-z])", t))


def text_similarity(a, b):
    def terms(text):
        words = re.findall(r"[a-z0-9+#.]+", text.lower())
        return {word: words.count(word) for word in set(words)}

    left, right = terms(a), terms(b)
    common = set(left) & set(right)
    dot = sum(left[w] * right[w] for w in common)
    left_len = sum(v * v for v in left.values()) ** 0.5
    right_len = sum(v * v for v in right.values()) ** 0.5
    return dot / (left_len * right_len) if left_len and right_len else 0.0


@app.post("/resume/analyze")
async def analyze(file: UploadFile = File(...), job_description: str = Form(""), u: User = Depends(current)):
    data = await file.read()
    if len(data) > 5 * 1024 * 1024:
        raise HTTPException(413, "File exceeds 5 MB")
    text = extract_text(file.filename or "", data)
    if len(text.strip()) < 30:
        raise HTTPException(422, "Could not extract text (scanned PDF?)")
    have = find_skills(text)
    out = {"skills_found": have, "has_email": bool(re.search(r"\S+@\S+\.\S+", text)),
           "sections": {k: bool(re.search(k, text, re.I)) for k in ["education", "experience", "projects", "skills"]},
           "word_count": len(text.split())}
    sugg = [f"Add a '{k}' section." for k, v in out["sections"].items() if not v]
    if job_description.strip():
        need = find_skills(job_description)
        cov = len(set(have) & set(need)) / len(need) if need else 0.0
        sim = text_similarity(text, job_description)
        out.update(missing_skills=sorted(set(need) - set(have)), keyword_coverage=round(cov, 3),
                   text_similarity=round(sim, 3), match_score=round(100 * (0.7 * cov + 0.3 * sim), 1),
                   score_method="70% required-skill coverage + 30% TF-IDF cosine similarity. "
                                "Illustrative match score only, not an official ATS score.")
        sugg += [f"Add evidence of {k} if you have it." for k in out["missing_skills"][:5]]
    out["suggestions"] = sugg
    return out


# ---------- career engine ----------
ROLES = {
    "Software Engineer": ["python", "java", "git", "sql", "linux", "docker"],
    "Data Scientist": ["python", "pandas", "numpy", "statistics", "machine learning", "sql", "scikit-learn"],
    "AI/ML Engineer": ["python", "machine learning", "deep learning", "pytorch", "tensorflow", "docker", "nlp"],
    "Full Stack Developer": ["javascript", "typescript", "react", "node", "sql", "html", "css", "git"],
    "Cloud Engineer": ["aws", "docker", "kubernetes", "linux", "networking", "git"],
    "Cybersecurity Analyst": ["security", "networking", "linux", "python", "sql"],
    "UI/UX Designer": ["figma", "html", "css", "javascript"],
}


class CareerIn(BaseModel):
    skills: list[str]


@app.post("/careers/recommend")
def recommend(b: CareerIn, u: User = Depends(current)):
    mine = {x.strip().lower() for x in b.skills}
    out = []
    for role, req in ROLES.items():
        got = [r for r in req if r in mine]
        out.append({"role": role, "score": round(100 * len(got) / len(req), 1), "matched": got,
                    "missing": [r for r in req if r not in mine],
                    "explanation": f"{len(got)} of {len(req)} required skills matched."})
    return sorted(out, key=lambda r: r["score"], reverse=True)


# ---------- admin analytics ----------
@app.get("/admin/analytics")
def analytics(s: Session = Depends(db), _: User = Depends(admin)):
    sts = s.query(Student).all()
    n = len(sts)
    return {"total_students": n,
            "avg_attendance": round(sum(x.attendance for x in sts) / n, 1) if n else None,
            "avg_prev_marks": round(sum(x.prev_sem_marks for x in sts) / n, 1) if n else None,
            "users": s.query(User).count(), "predictions_made": s.query(Prediction).count()}
