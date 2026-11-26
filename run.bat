@echo off
REM 1-Click Startup Script for JobCheck (Windows)

echo ------------------------------------------
echo 🛡️  Starting JobCheck Fraud Defense System
echo ------------------------------------------

cd /d "%~dp0"

if not exist "venv" (
    echo 📦 Creating Python virtual environment...
    python -m venv venv
    call venv\Scripts\activate
    echo ⬇️ Installing dependencies...
    pip install -r requirements.txt
) else (
    call venv\Scripts\activate
)

if not exist "model.joblib" (
    echo 🧠 Training ML model...
    python train.py
)

echo 🚀 Launching JobCheck on http://127.0.0.1:5000
python app.py
pause
