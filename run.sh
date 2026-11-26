#!/bin/bash
# 1-Click Startup Script for JobCheck (Mac / Linux)

echo "🛡️ Starting JobCheck Platform..."

# Navigate to script directory
cd "$(dirname "$0")"

# Check if venv exists, create if not
if [ ! -d "venv" ]; then
    echo "📦 Creating virtual environment..."
    python3 -m venv venv
    source venv/bin/activate
    echo "⬇️ Installing dependencies..."
    pip install -r requirements.txt
else
    source venv/bin/activate
fi

# Ensure model exists
if [ ! -f "model.joblib" ]; then
    echo "🧠 Training initial ML model..."
    python3 train.py
fi

echo "🚀 Launching JobCheck on http://127.0.0.1:5000"
python3 app.py
