FROM node:24.22.2-trixie-slim@sha256:0820eaa85e07d0490446dd01d14707e17e6108a36988cf374899cd057eb3812d AS node

FROM python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

# CDK for Python runs its constructs in Node (jsii), so the supported Node line is
# copied in instead of the end-of-life one Debian ships.
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx

RUN apt-get update \
    && apt-get install -y --no-install-recommends make \
    && rm -rf /var/lib/apt/lists/*

RUN npm install -g aws-cdk@2.1149.0 && npm cache clean --force

COPY requirements-dev.txt /tmp/requirements-dev.txt
COPY agent/requirements.txt /tmp/agent/requirements.txt
COPY infra/requirements.txt /tmp/infra/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements-dev.txt

WORKDIR /work
