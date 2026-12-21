# syntax=docker/dockerfile:1.7
FROM python:3.12-slim AS builder
COPY --from=ghcr.io/astral-sh/uv:0.14 /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /app
# Dependencies first, for layer caching.
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-default-groups --no-install-project
COPY app ./app
COPY simulator ./simulator
COPY migrations ./migrations
COPY knowledge ./knowledge
COPY alembic.ini ./
RUN uv sync --frozen --no-default-groups

# The dashboard image: Streamlit and the dashboard code only. It holds no application code, database
# driver or secret; everything it can do goes through the REST API as the signed-in user.
FROM python:3.12-slim AS dashboard-builder
COPY --from=ghcr.io/astral-sh/uv:0.14 /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /app
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --only-group dashboard

FROM python:3.12-slim AS dashboard
ENV PATH="/app/.venv/bin:$PATH" PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
RUN groupadd --system sentinel && useradd --system --gid sentinel --home /app sentinel
WORKDIR /app
COPY --from=dashboard-builder /app/.venv ./.venv
COPY dashboard ./dashboard
COPY dashboard/.streamlit ./.streamlit
USER sentinel
EXPOSE 8501
CMD ["streamlit", "run", "dashboard/app.py", "--server.address=0.0.0.0", "--server.port=8501", "--server.headless=true", "--server.fileWatcherType=none"]

# Last stage, so it is the default target (migrate, api, worker, demo services).
FROM python:3.12-slim AS runtime
ENV PATH="/app/.venv/bin:$PATH" PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
RUN groupadd --system sentinel && useradd --system --gid sentinel --home /app sentinel \
    && mkdir -p /secrets && chown sentinel:sentinel /secrets
WORKDIR /app
COPY --from=builder --chown=sentinel:sentinel /app /app
USER sentinel
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
