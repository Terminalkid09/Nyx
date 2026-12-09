FROM python:3.15-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc libpq-dev curl iptables iproute2 procps libpcap0.8 \
    && rm -rf /var/lib/apt/lists/*

COPY backend/requirements.txt backend/requirements-stealth.txt ./
# The base image ships pip 23.0.1, whose resolver parses these unpinned ranges
# by walking every candidate release: the backend image build sat on alembic
# for 15+ minutes without converging. A current pip resolves the same set in
# seconds.
RUN pip install --no-cache-dir --upgrade pip
# curl_cffi is MIT-licensed and ships manylinux wheels; keeping it in the
# server image makes TLS impersonation available in the workbench, not just
# in the desktop bundle.
RUN pip install --no-cache-dir -r requirements.txt -r requirements-stealth.txt

RUN playwright install chromium --with-deps 2>&1 || echo "[WARN] playwright install failed — crawler will be unavailable"

COPY backend/ .

EXPOSE 8000 8080
# Honour API_PORT: the CMD used to hardcode --port 8000, so with
# network_mode: host (the MITM compose file) the container could never start
# when the host already had 8000. The app reads API_PORT itself.
CMD ["python", "main.py"]
