# Image for the backend API and the dashboard (UNTESTED in the build environment; see README).
FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY . .
RUN useradd --create-home app && mkdir /data && chown -R app /app /data
USER app
ENV AUDITOR_DB=/data/auditor.db AUDITOR_ALLOW_UNAUTHENTICATED=false
EXPOSE 8000 8501
# Default command = backend. docker-compose overrides it for the dashboard.
CMD ["python", "-m", "uvicorn", "auditor.api:app", "--host", "0.0.0.0", "--port", "8000"]
