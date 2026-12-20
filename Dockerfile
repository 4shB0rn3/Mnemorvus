FROM python:3.12-slim
WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 CONTAINER=1 MNEMORVUS_HOME=/app/data
COPY requirements.txt ./
RUN python -m pip install --no-cache-dir -r requirements.txt && \
    useradd --create-home -u 10001 research && mkdir /app/data && chown research:research /app/data
COPY logbook.py public_reader.py discovery.py evidence.py analysis21.py catalog.py pdf_reader.py archive.py server.py config.py reader.py sources.py ranking.py extract.py changes.py watch.py triage.py hunt.py starter.json research.json attack_techniques.json ./
COPY static/ ./static/
USER research
EXPOSE 8501
HEALTHCHECK --interval=30s --timeout=8s --retries=3 CMD python -c "from urllib.request import urlopen; urlopen('http://127.0.0.1:8501/api/status', timeout=5)"
CMD ["python","server.py"]
