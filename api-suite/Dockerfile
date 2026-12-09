FROM mirror.gcr.io/library/python:3.13-slim
WORKDIR /app
RUN pip install --no-cache-dir uv
COPY pyproject.toml ./
COPY src ./src
RUN uv sync --no-dev
EXPOSE 8092
CMD ["uv", "run", "--no-dev", "ghostuser-api", "serve", "--port", "8092"]
