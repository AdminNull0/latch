FROM python:3.12-slim
WORKDIR /app
COPY packages/python /app/packages/python
RUN pip install --no-cache-dir -e /app/packages/python
COPY docker/grok_server.py docker/claude_client.py /app/docker/
ENV PYTHONUNBUFFERED=1
ENV LATCH_SHARED=/shared
