FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY alert_schema.py engine.py incidents.py process_model.py sigma_inmem.py sigmahq_job.py ueba.py kitsune_scorer.py kitsune_job.py ./
COPY kitsune ./kitsune
COPY sigmahq ./sigmahq
CMD ["python", "-u", "engine.py"]
