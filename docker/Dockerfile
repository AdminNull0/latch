FROM python:3.12-slim
WORKDIR /app
COPY packages/python /app/packages/python
RUN pip install --no-cache-dir -e /app/packages/python
COPY examples /app/examples
ENV PYTHONUNBUFFERED=1
