FROM python:3.12-slim
COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv
WORKDIR /app
COPY pyproject.toml uv.lock .python-version ./
RUN uv sync --frozen --no-dev --no-install-project
COPY src ./src
RUN uv sync --frozen --no-dev
ENV PORT=8000
EXPOSE 8000
# single process on purpose: state is in memory and shared by every MCP client
CMD ["sh", "-c", "uv run --no-sync tripwire"]
