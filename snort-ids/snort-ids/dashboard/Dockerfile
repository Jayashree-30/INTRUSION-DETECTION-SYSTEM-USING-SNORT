FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends iptables && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
ENV ALERT_FILE=/var/log/snort/alert BLOCKLIST_FILE=/data/blocklist.json PYTHONUNBUFFERED=1
EXPOSE 5000
CMD ["python", "app.py"]
