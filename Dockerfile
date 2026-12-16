FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TZ=Asia/Shanghai \
    PIP_NO_CACHE_DIR=1 \
    HOST=0.0.0.0 \
    PORT=4877 \
    DATABASE_URL=sqlite:////data/agent_capture.db

WORKDIR /app

# Dependencies first, exactly as locked (every distribution hash-checked):
# this layer is rebuilt only when the lock file changes. The application is
# run from the working directory and is not installed as a package.
COPY requirements.lock ./
# Regional deployments can pass a mirror, e.g.
#   PIP_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple ./scripts/deploy.sh
# Empty keeps the default PyPI index; hashes are verified either way.
ARG PIP_INDEX_URL=""
RUN if [ -n "$PIP_INDEX_URL" ]; then \
        pip install --no-cache-dir --require-hashes --index-url "$PIP_INDEX_URL" -r requirements.lock; \
    else \
        pip install --no-cache-dir --require-hashes -r requirements.lock; \
    fi \
    && adduser --disabled-password --gecos '' appuser \
    && mkdir -p /data \
    && chown appuser:appuser /app /data

COPY app ./app
COPY docs ./docs
COPY scripts ./scripts

USER appuser

EXPOSE 4877

CMD ["sh", "-c", "uvicorn app.main:app --host ${HOST:-0.0.0.0} --port ${PORT:-4877}"]
