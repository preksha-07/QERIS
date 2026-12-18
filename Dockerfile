
FROM python:3.11-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    git \
    cmake \
    build-essential \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
COPY qeris/s1/requirements.txt ./s1-requirements.txt

RUN pip install --no-cache-dir -r requirements.txt \
    && pip install --no-cache-dir -r s1-requirements.txt

RUN python -c "import oqs; assert 'ML-KEM-512' in oqs.get_enabled_kem_mechanisms(), 'ML-KEM-512 unavailable'; print('ML-KEM-512 available')"

COPY qeris/ /app/qeris/
COPY qeris_classical/ /app/qeris_classical/
COPY firmware/ /app/firmware/
COPY data/ /app/data/
COPY conftest.py /app/

RUN python qeris/s2/certs.py

ENV PYTHONPATH=/app
EXPOSE 8000 8001

CMD ["python", "qeris/s2/gateway.py"]
