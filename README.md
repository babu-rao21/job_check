# JobCheck – Fake Internship & Job Detection System
1. `pip install -r requirements.txt`
2. Download Kaggle "Real / Fake Job Posting Prediction" -> `data/fake_job_postings.csv`
3. `python train.py`   (creates model.joblib; app also works without it using rules only)
4. `python app.py` -> http://localhost:5000
Score = 0.55 x ML (TF-IDF + Logistic Regression) + 0.45 x rules/company checks.
Endpoints: POST /api/analyze, POST /api/report, GET /api/reports
