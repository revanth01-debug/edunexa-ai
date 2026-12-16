# EduNexa AI

## Status (read first)
- `backend/`  FastAPI + SQLite: auth (JWT, bcrypt), student CRUD, ML performance prediction, resume analyzer (PDF/DOCX), career engine, admin analytics.
- `frontend/index.html`  Standalone UI covering all modules. It runs fully in the browser (data in localStorage) and is NOT yet connected to the backend. Its risk bands are a simple rule, not the trained model.
- Not built: React/TypeScript frontend, backend tests, Alembic migrations, report PDF.
- Nothing here has been run by the author. Expect to fix small issues.

## Run the backend (VS Code terminal)
    cd backend
    python server.py

For the original FastAPI setup:
    cd backend
    python -m venv .venv
    .venv\Scripts\activate        (Windows)   |   source .venv/bin/activate   (Mac/Linux)
    pip install -r requirements.txt
    python ml/train.py            # trains on SYNTHETIC data, saves ml/model.joblib, prints MAE/RMSE/R2
    uvicorn app.main:app --reload
Open http://127.0.0.1:8000/docs to try every endpoint.
Demo admin: admin@edunexa.local / Admin@12345 (set ADMIN_PASSWORD to change).
Optional env vars: SECRET_KEY, DATABASE_URL (PostgreSQL URL), CORS.

## Run the frontend
Open `frontend/index.html` in a browser (or VS Code "Live Server").

## Notes
- Model metrics describe synthetic data only, not real student outcomes.
- Resume match score is illustrative, not an official ATS score.
- Admission catalog contains placeholder courses; replace with real data.
