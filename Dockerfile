# syntax=docker/dockerfile:1.7
# Build: wheels from the locked, hash-checked requirements; run: slim, non-root.
FROM python:3.12-slim AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /src
COPY requirements.lock ./
RUN pip wheel --require-hashes --no-deps -r requirements.lock -w /wheels

FROM python:3.12-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    SQP_ENV=prod PORT=8000 WEB_CONCURRENCY=2
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/* \
 && groupadd -g 10001 app && useradd -u 10001 -g app -s /usr/sbin/nologin -M app
WORKDIR /srv
COPY --from=build /wheels /wheels
RUN pip install --no-index /wheels/* && rm -rf /wheels \
 && pip uninstall -y pip setuptools wheel 2>/dev/null || true
COPY --chown=root:root app ./app
COPY --chown=root:root rates ./rates
COPY --chown=root:root data ./data
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD ["python", "-c", "import urllib.request,os;urllib.request.urlopen(f'http://127.0.0.1:{os.environ[\"PORT\"]}/healthz',timeout=2)"]
CMD ["sh", "-c", "exec uvicorn app.asgi:app --host 0.0.0.0 --port ${PORT} --workers ${WEB_CONCURRENCY} --no-server-header --proxy-headers --forwarded-allow-ips='*'"]
