FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
WORKDIR /lab
COPY experiments/transport-lab/requirements.txt /lab/requirements.txt
RUN pip install --no-cache-dir -r /lab/requirements.txt
COPY experiments/transport-lab/bench.py /lab/bench.py
RUN mkdir /exchange && chown 10001:10001 /exchange
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001:10001
ENTRYPOINT ["python", "/lab/bench.py"]
