IMAGE := pii-tokenization-tools

RUN := docker run --rm \
	--user $(shell id -u):$(shell id -g) --cap-drop ALL --security-opt no-new-privileges \
	-e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 -e RUFF_CACHE_DIR=/tmp/ruff \
	-v $(CURDIR):/work:ro $(IMAGE)

.PHONY: image lint test flow

image:
	docker build -t $(IMAGE) .

lint:
	$(RUN) sh -c 'ruff check . && ruff format --check .'

test:
	$(RUN) pytest -p no:cacheprovider -q

flow:
	$(RUN) python -m scripts.flow
