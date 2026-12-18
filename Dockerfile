FROM node:20-slim

RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-pip && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt package.json ./
RUN pip3 install --no-cache-dir --break-system-packages -r requirements.txt && npm install --omit=dev

COPY agent/ ./agent/
COPY bridge/ ./bridge/

ENV PYTHON_BIN=python3
ENV WA_AGENT_STATE_DIR=/app/state
ENV AUDIT_LOG_PATH=/app/state/audit.jsonl

CMD ["node", "bridge/whatsapp_baileys.js"]
