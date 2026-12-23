FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY web/requirements.txt /app/web/requirements.txt
RUN pip install --no-cache-dir -r /app/web/requirements.txt && useradd --create-home --uid 10001 app
COPY --chown=app:app web /app/web
COPY --chown=app:app alembic.ini /app/alembic.ini
USER app
EXPOSE 8000
CMD ["sh","-c","alembic upgrade head && uvicorn app.main:app --app-dir /app/web --host 0.0.0.0 --port 8000"]
