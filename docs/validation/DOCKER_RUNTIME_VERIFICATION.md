# QERIS — Docker Runtime Verification Report

**Audit Date**: November 29, 2026  
**Auditor**: Senior Integration Engineer  
**Status**: **NOT VERIFIED AT RUNTIME (DOCKER DAEMON UNAVAILABLE)**

---

## 1. Environment & Daemon Diagnostic Findings

An attempt was made to verify the containerized deployment of the QERIS gateway and cloud services using the installed Docker command-line tool.

### Diagnostic Command Executed:
```powershell
docker info
```

### Raw Command Output:
```
Client:
 Version:    29.8.2
 Context:    desktop-linux
 Debug Mode: false

Server:
failed to connect to the docker API at npipe:////./pipe/dockerDesktopLinuxEngine; 
check if the path is correct and if the daemon is running: 
open //./pipe/dockerDesktopLinuxEngine: The system cannot find the file specified.
```

### Operational Finding:
* The Docker CLI client is installed (Version 29.8.2).
* The Docker Desktop engine / background daemon is **not running** on the host environment.
* Consequently, `docker compose up` or `docker build` cannot be executed at this time.
* In strict adherence to the project instruction: **"Do not claim something was implemented, tested, verified, or operational unless you have directly established it"**, container runtime execution is explicitly reported as **NOT VERIFIED AT RUNTIME**.

---

## 2. Static Configuration Review of Container Manifests

While runtime execution could not be verified, the container configurations were statically audited against Blueprint requirements:

### 2.1 `Dockerfile` Inspection
```dockerfile
FROM python:3.11-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY qeris/ /app/qeris/
COPY data/ /app/data/
COPY conftest.py /app/
RUN python qeris/s2/certs.py
ENV PYTHONPATH=/app
EXPOSE 8000 8001
CMD ["python", "qeris/s2/gateway.py"]
```
* **Observations**:
  * Uses lightweight `python:3.11-slim` base image.
  * Properly exposes both Gateway port (`8000`) and Cloud port (`8001`).
  * Generates TLS certificates during image build (`python qeris/s2/certs.py`).
  * Sets `PYTHONPATH=/app` ensuring clean submodule discovery.

### 2.2 `docker-compose.yml` Inspection
```yaml
version: '3.8'

services:
  qeris-cloud:
    build: .
    container_name: qeris-cloud
    command: python -m uvicorn qeris.s2.cloud_service:app --host 0.0.0.0 --port 8001 --ssl-certfile=/app/qeris/s2/certs/cloud_cert.pem --ssl-keyfile=/app/qeris/s2/certs/cloud_key.pem
    ports:
      - "8001:8001"
    environment:
      - QERIS_ADMIN_API_KEY=${QERIS_ADMIN_API_KEY}
    healthcheck:
      test: ["CMD", "curl", "-k", "-f", "https://localhost:8001/api/v1/cloud/health"]
      interval: 5s
      timeout: 3s
      retries: 5
    volumes:
      - cloud-data:/app/qeris/s2

  qeris-gateway:
    build: .
    container_name: qeris-gateway
    command: python qeris/s2/gateway.py
    ports:
      - "8000:8000"
    environment:
      - QERIS_GATEWAY_HOST=0.0.0.0
      - QERIS_GATEWAY_PORT=8000
      - QERIS_CLOUD_URL=https://qeris-cloud:8001
      - QERIS_CLOUD_CA_CERT=/app/qeris/s2/certs/cloud_cert.pem
      - QERIS_ADMIN_API_KEY=${QERIS_ADMIN_API_KEY}
    depends_on:
      qeris-cloud:
        condition: service_healthy
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost:8000/health"]
      interval: 5s
      timeout: 3s
      retries: 5
    volumes:
      - gateway-data:/app/qeris/s2

volumes:
  cloud-data:
  gateway-data:
```
* **Observations**:
  * Health check dependency (`depends_on: qeris-cloud: condition: service_healthy`) prevents gateway from starting before cloud service is ready.
  * Persistent volumes (`cloud-data`, `gateway-data`) preserve SQLite policy stores and audit logs across container restarts.
  * Environment variable `${QERIS_ADMIN_API_KEY}` injects administrative credentials cleanly.

---

## 3. Recommended Remediation for Future Validation
To verify container execution when the Docker daemon is available:
1. Start the Docker Desktop application on Windows.
2. Execute:
   ```powershell
   docker compose up --build -d
   ```
3. Probe endpoints:
   ```powershell
   curl http://localhost:8000/health
   curl -k https://localhost:8001/api/v1/cloud/health
   ```
4. Verify container logs:
   ```powershell
   docker compose logs qeris-gateway
   docker compose logs qeris-cloud
   ```
