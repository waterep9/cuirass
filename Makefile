export PYTHONPATH := src

PY ?= python
DB ?= data/cuirass.db

.PHONY: install test lint scenarios bench seed serve verify docker-build docker-up clean

install:
	$(PY) -m pip install -e ".[dev]"

test:
	$(PY) -m pytest tests

lint:
	$(PY) -m pyflakes src tests scripts

scenarios:
	$(PY) scripts/scenarios.py

bench:
	$(PY) scripts/bench.py

seed:
	$(PY) -m cuirass seed --db $(DB)

serve:
	$(PY) -m cuirass serve --db $(DB)

verify:
	$(PY) -m cuirass verify --db $(DB)

docker-build:
	docker build -t cuirass:1.0.0 .

docker-up:
	docker compose up --build -d

clean:
	rm -rf .pytest_cache build dist src/*.egg-info
