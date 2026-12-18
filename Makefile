.PHONY: install test run evaluate simulate seed lint docker

VENV := .venv
PY := $(VENV)/bin/python

install:
	python3 -m venv $(VENV)
	$(PY) -m pip install --upgrade pip
	$(PY) -m pip install -r requirements-dev.txt

test:
	$(PY) -m pytest -q

run:
	$(PY) -m app.main

evaluate:
	$(PY) -m app.cli evaluate

simulate:
	$(PY) scripts/demo_simulator.py

seed:
	$(PY) scripts/seed_demo.py

lint:
	$(PY) -m ruff check app scripts tests
	$(PY) -m bandit -r app scripts -q

docker:
	docker compose up --build
