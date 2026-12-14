FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY enrich.py worker.py backfill.py ./
COPY data ./data
CMD ["python", "-u", "worker.py"]
