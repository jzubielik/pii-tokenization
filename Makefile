IMAGE := pii-tokenization-tools

RUN := docker run --rm \
	--user $(shell id -u):$(shell id -g) --cap-drop ALL --security-opt no-new-privileges \
	-e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 -e RUFF_CACHE_DIR=/tmp/ruff \
	-v $(CURDIR):/work:ro $(IMAGE)

.PHONY: image lint test flow regex-ref

image:
	docker build -t $(IMAGE) .

lint:
	$(RUN) sh -c 'ruff check . && ruff format --check .'

test:
	$(RUN) pytest -p no:cacheprovider -q

flow:
	$(RUN) python -m scripts.flow

# The only target that writes to the repository: tests/data is mounted read-write.
regex-ref:
	docker run --rm \
		--user $(shell id -u):$(shell id -g) --cap-drop ALL --security-opt no-new-privileges \
		-e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 \
		-v $(CURDIR):/work:ro -v $(CURDIR)/tests/data:/work/tests/data $(IMAGE) \
		python -m scripts.regex_ref
