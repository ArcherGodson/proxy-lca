FROM python:3.12-slim

# --- Squid ---
ENV SQUID_VERSION=6.8
RUN apt-get update && apt-get install -y --no-install-recommends \
    squid \
    ca-certificates \
    openssl \
    curl \
    && rm -rf /var/lib/apt/lists/*

# --- Python dependencies ---
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# --- Application ---
COPY . .

# --- Directories ---
RUN mkdir -p /app/certs /app/data /var/run/squid /var/log/squid /var/spool/squid && \
    chown -R proxy:proxy /var/run/squid /var/log/squid /var/spool/squid

# --- MITM CA certificate ---
RUN openssl genrsa -out /app/certs/ca.key 2048 2>&1 && \
    openssl req -new -x509 -days 3650 -key /app/certs/ca.key \
    -out /app/certs/ca.pem \
    -subj "/CN=Proxy-for-LowConnectivity-CA/O=Internal/C=RU" 2>&1

# --- Squid config (will be overwritten by the app) ---

# --- Initialize Squid cache directories ---
RUN chown -R proxy:proxy /var/run/squid /var/log/squid /var/spool/squid && \
    su -s /bin/bash proxy -c "squid -z" 2>/dev/null || true

# --- Expose ports ---
EXPOSE 3128 8443 1080 9000

# --- Health check ---
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD curl -f http://localhost:9000/api/health || exit 1

# --- Run ---
CMD ["python", "-m", "app.main"]
