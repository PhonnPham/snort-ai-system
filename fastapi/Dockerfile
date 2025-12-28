FROM python:3.9-slim

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Upgrade pip for better dependency resolution
RUN pip install --no-cache-dir --upgrade pip setuptools wheel

# Install Python dependencies (cached layer)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY app /app/app

# Copy ML model files
COPY model.pkl scaler.pkl label_encoder.pkl /app/

# Environment variables
ENV MODEL_PATH=/app/model.pkl \
    SCALER_PATH=/app/scaler.pkl \
    LE_PATH=/app/label_encoder.pkl \
    DB_PATH=/data/db/alerts.db \
    PYTHONUNBUFFERED=1

EXPOSE 8001

# Run FastAPI server
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8001", "--log-level", "info"]
