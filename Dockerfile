FROM node:26.15.0-trixie-slim@sha256:d1bc497dd8ceb2b022365a924f667bca16d1cfe64079911ede70f426a8346818 AS node

FROM python:3.14.11-slim-trixie@sha256:03d49e06b761277805c529646a538515c22d7b1e2240fc62b704b0e027a2ae2e AS fetch
ARG GITLEAKS_VERSION=8.30.1
ARG GITLEAKS_SHA256=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
ADD https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz /tmp/gitleaks.tgz
RUN echo "${GITLEAKS_SHA256}  /tmp/gitleaks.tgz" | sha256sum -c - \
    && tar -xzf /tmp/gitleaks.tgz -C /usr/local/bin gitleaks

FROM python:3.14.11-slim-trixie@sha256:03d49e06b761277805c529646a538515c22d7b1e2240fc62b704b0e027a2ae2e

# CDK for Python runs its constructs in Node (jsii), so the supported Node line is
# copied in instead of the end-of-life one Debian ships.
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx

# libatomic1: the node binary links it, and the slim Python image does not carry it.
RUN apt-get update \
    && apt-get install -y --no-install-recommends git make libatomic1 \
    && rm -rf /var/lib/apt/lists/*

# Every dependency is installed from a lock file with the hash of each file (make lock).
COPY cdk-cli/package.json cdk-cli/package-lock.json /opt/cdk-cli/
RUN cd /opt/cdk-cli && npm ci --ignore-scripts --no-audit --no-fund && npm cache clean --force \
    && ln -s /opt/cdk-cli/node_modules/.bin/cdk /usr/local/bin/cdk

COPY requirements-dev.txt checkov.txt evals.txt /tmp/
RUN pip install --no-cache-dir --root-user-action=ignore --require-hashes -r /tmp/requirements-dev.txt
# checkov pins packaging<24 and pytest needs packaging>=24, so checkov gets its own venv.
RUN python -m venv /opt/checkov \
    && /opt/checkov/bin/pip install --no-cache-dir --require-hashes -r /tmp/checkov.txt \
    && ln -s /opt/checkov/bin/checkov /usr/local/bin/checkov
# inspect-ai needs botocore 1.43 and bedrock-agentcore needs botocore 1.44 (evals.in), so the
# evaluation tasks get their own venv too.
RUN python -m venv /opt/evals \
    && /opt/evals/bin/pip install --no-cache-dir --require-hashes -r /tmp/evals.txt
COPY --from=fetch /usr/local/bin/gitleaks /usr/local/bin/gitleaks

# Tests that need a file of the image fail here instead of being skipped.
ENV TOOLS_IMAGE=1
WORKDIR /work
