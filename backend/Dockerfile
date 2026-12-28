FROM python:3.12-slim

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY models ./models
COPY threat_feed.csv ./

RUN useradd --create-home --uid 10001 netshield && chown -R netshield:netshield /app
USER netshield

EXPOSE 8000
# Cloud hosts choose the port with PORT; Docker Compose uses 8000
CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
