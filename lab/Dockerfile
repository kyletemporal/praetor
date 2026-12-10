# PRAETOR worker image (M0). Python 3.12 + uv + docker CLI (to launch tool sandboxes).
FROM docker:cli AS dockercli

FROM python:3.12-slim
COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv
COPY --from=dockercli /usr/local/bin/docker /usr/local/bin/docker

ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PROJECT_ENVIRONMENT=/opt/venv \
    PATH=/opt/venv/bin:$PATH PYTHONUNBUFFERED=1
WORKDIR /app

COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --no-install-project
COPY praetor ./praetor
COPY alembic.ini ./
RUN uv sync --frozen --no-dev

CMD ["python", "-m", "praetor.workers.passive"]
