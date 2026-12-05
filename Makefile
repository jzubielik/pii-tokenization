IMAGE := pii-tokenization-tools

RUN := docker run --rm \
	--user $(shell id -u):$(shell id -g) --cap-drop ALL --security-opt no-new-privileges \
	-e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 -e RUFF_CACHE_DIR=/tmp/ruff \
	-v $(CURDIR):/work:ro $(IMAGE)

.PHONY: image lint test flow synth agent-package regex-ref

image:
	docker build -t $(IMAGE) .

lint:
	$(RUN) sh -c 'ruff check . && ruff format --check .'

# The infrastructure tests synthesize the agent stack, which needs the agent package.
test: build/agent/main.py
	$(RUN) pytest -p no:cacheprovider -q

flow:
	$(RUN) python -m scripts.flow

# cdk.out is the only writable mount; no AWS credentials are passed, synth needs none.
synth: build/agent/main.py
	mkdir -p cdk.out
	docker run --rm \
		--user $(shell id -u):$(shell id -g) --cap-drop ALL --security-opt no-new-privileges \
		-e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 -e CDK_DISABLE_CLI_TELEMETRY=true \
		-v $(CURDIR):/work:ro -v $(CURDIR)/cdk.out:/work/cdk.out $(IMAGE) \
		sh -c 'cdk synth --quiet --no-notices && cfn-lint cdk.out/*.template.json'

# The Runtime package: dependencies for arm64 Linux, the agent package and main.py
# at the root. build/ is the only writable mount. Runtime refuses Python cache files, and a
# direct code deployment may not exceed 250 MB.
agent-package: build/agent/main.py

# Rebuilt only when the agent code or its pinned dependencies change.
build/agent/main.py: agent/requirements.txt agent/__init__.py agent/app.py agent/scripted_model.py agent/entry.py
	mkdir -p build
	docker run --rm \
		--user $(shell id -u):$(shell id -g) --cap-drop ALL --security-opt no-new-privileges \
		-e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 \
		-v $(CURDIR):/work:ro -v $(CURDIR)/build:/work/build $(IMAGE) \
		sh -c 'set -e; rm -rf build/agent; \
			pip install --quiet --no-cache-dir --no-compile --target build/agent \
				--platform manylinux2014_aarch64 --implementation cp --python-version 3.13 \
				--only-binary=:all: -r agent/requirements.txt; \
			mkdir build/agent/agent; \
			cp agent/__init__.py agent/app.py agent/scripted_model.py build/agent/agent/; \
			cp agent/entry.py build/agent/main.py; \
			find build/agent \( -name __pycache__ -o -name "*.pyc" \) -prune -exec rm -rf {} +; \
			size=$$(du -sm build/agent | cut -f1); echo "agent package: $${size} MB"; \
			test $$size -lt 250'

# tests/data is mounted read-write for this target only.
regex-ref:
	docker run --rm \
		--user $(shell id -u):$(shell id -g) --cap-drop ALL --security-opt no-new-privileges \
		-e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 \
		-v $(CURDIR):/work:ro -v $(CURDIR)/tests/data:/work/tests/data $(IMAGE) \
		python -m scripts.regex_ref
