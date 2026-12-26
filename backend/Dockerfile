FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Not root. The app writes only to its local memory store: /data in Docker Compose, .qdrant otherwise.
RUN useradd --system app && mkdir -p /data .qdrant && chown app /data .qdrant
USER app

EXPOSE 8000

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000", "--ws-max-size", "65536"]
