# Base image minimal resmi Python untuk memperkecil attack surface
FROM python:3.12-slim

# Nonaktifkan bytecode .pyc dan buffering stdout agar log container real-time
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    RUNNING_IN_DOCKER=true \
    FLASK_HOST=0.0.0.0 \
    FLASK_PORT=5000 \
    DATABASE_PATH=/app/data/parking.db

# Tentukan direktori kerja di dalam container
WORKDIR /app

# Salin dan instal dependensi terlebih dahulu (memanfaatkan Docker layer caching)
COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

# Buat non-root user & group (Prinsip Least Privilege & Container Security)
RUN addgroup --system appgroup \
    && adduser --system --ingroup appgroup --uid 10001 appuser \
    && mkdir -p /app/data \
    && chown -R appuser:appgroup /app

# Salin source code aplikasi dengan kepemilikan non-root user
COPY --chown=appuser:appgroup app.py .
COPY --chown=appuser:appgroup templates/ ./templates/
COPY --chown=appuser:appgroup static/ ./static/

# Jalankan container sebagai non-root user
USER appuser

# Dokumentasikan port aplikasi Flask di dalam container
EXPOSE 5000

# Healthcheck internal container
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/health')" || exit 1

# Jalankan aplikasi Flask
CMD ["python", "app.py"]
