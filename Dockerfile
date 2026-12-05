FROM python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

RUN apt-get update \
    && apt-get install -y --no-install-recommends nodejs npm make \
    && rm -rf /var/lib/apt/lists/*

RUN npm install -g aws-cdk@2.1149.0 && npm cache clean --force

COPY requirements-dev.txt /tmp/requirements-dev.txt
COPY agent/requirements.txt /tmp/agent/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements-dev.txt

WORKDIR /work
