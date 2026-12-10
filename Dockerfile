FROM node:24.22.2-trixie-slim@sha256:0820eaa85e07d0490446dd01d14707e17e6108a36988cf374899cd057eb3812d AS node

FROM python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS fetch
ARG GITLEAKS_VERSION=8.30.1
ARG GITLEAKS_SHA256=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
ADD https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz /tmp/gitleaks.tgz
RUN echo "${GITLEAKS_SHA256}  /tmp/gitleaks.tgz" | sha256sum -c - \
    && tar -xzf /tmp/gitleaks.tgz -C /usr/local/bin gitleaks

FROM python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

# CDK for Python runs its constructs in Node (jsii), so the supported Node line is
# copied in instead of the end-of-life one Debian ships.
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx

RUN apt-get update \
    && apt-get install -y --no-install-recommends git make \
    && rm -rf /var/lib/apt/lists/*

RUN npm install -g aws-cdk@2.1149.0 && npm cache clean --force

COPY requirements-dev.txt /tmp/requirements-dev.txt
COPY agent/requirements.txt /tmp/agent/requirements.txt
COPY infra/requirements.txt /tmp/infra/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements-dev.txt
# checkov pins packaging<24 and pytest needs packaging>=24, so checkov gets its own venv.
RUN python -m venv /opt/checkov \
    && /opt/checkov/bin/pip install --no-cache-dir checkov==3.4.14 \
    && ln -s /opt/checkov/bin/checkov /usr/local/bin/checkov
COPY --from=fetch /usr/local/bin/gitleaks /usr/local/bin/gitleaks

WORKDIR /work
