FROM mirror.gcr.io/library/python:3.13-slim
WORKDIR /app
RUN pip install --no-cache-dir uv
COPY pyproject.toml uv.lock ./
COPY src ./src
RUN uv sync --frozen --no-dev \
  && groupadd -g 10001 ghostuser \
  && useradd -u 10001 -g 10001 -m -s /bin/sh ghostuser \
  && mkdir -p /data/artifacts \
  && chown -R 10001:10001 /data/artifacts /app \
  && chmod 750 /data/artifacts
ENV HOME=/home/ghostuser
USER 10001:10001
EXPOSE 8092
CMD [".venv/bin/ghostuser-api", "serve", "--port", "8092"]
