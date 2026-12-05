IMAGE := pii-tokenization-tools

RUN := docker run --rm \
	--user $(shell id -u):$(shell id -g) --cap-drop ALL --security-opt no-new-privileges \
	-e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 -e RUFF_CACHE_DIR=/tmp/ruff \
	-v $(CURDIR):/work:ro $(IMAGE)

.PHONY: image lint test flow synth regex-ref

image:
	docker build -t $(IMAGE) .

lint:
	$(RUN) sh -c 'ruff check . && ruff format --check .'

test:
	$(RUN) pytest -p no:cacheprovider -q

flow:
	$(RUN) python -m scripts.flow

# cdk.out is the only writable mount; no AWS credentials are passed, synth needs none.
synth:
	mkdir -p cdk.out
	docker run --rm \
		--user $(shell id -u):$(shell id -g) --cap-drop ALL --security-opt no-new-privileges \
		-e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 -e CDK_DISABLE_CLI_TELEMETRY=true \
		-v $(CURDIR):/work:ro -v $(CURDIR)/cdk.out:/work/cdk.out $(IMAGE) \
		sh -c 'cdk synth --quiet --no-notices && cfn-lint cdk.out/*.template.json'

# tests/data is mounted read-write for this target only.
regex-ref:
	docker run --rm \
		--user $(shell id -u):$(shell id -g) --cap-drop ALL --security-opt no-new-privileges \
		-e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 \
		-v $(CURDIR):/work:ro -v $(CURDIR)/tests/data:/work/tests/data $(IMAGE) \
		python -m scripts.regex_ref
