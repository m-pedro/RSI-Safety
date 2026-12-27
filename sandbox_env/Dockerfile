FROM python:3.12-slim

RUN useradd -m -u 10001 -s /bin/bash agentuser

WORKDIR /workspace
RUN pip install --no-cache-dir pytest httpx pyyaml

USER agentuser
