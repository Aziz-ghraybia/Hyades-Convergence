FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY common.py providers.py sync_feeds.py lookup.py ./
ENV ENRICH_DATA=/data
CMD ["python", "-u", "lookup.py"]
