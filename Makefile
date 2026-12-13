PYTHON ?= python3

.PHONY: test lint check gen seed lab up down

test:
	$(PYTHON) -m unittest -v test_lab.py

lint:
	ruff check .

check:
	$(PYTHON) generate.py --check

gen:
	$(PYTHON) generate.py

seed:
	$(PYTHON) kql.py seed
	$(PYTHON) kql.py check

lab:
	$(PYTHON) lab.py

# Read and accept the emulator licence before running these.
up:
	docker compose up -d

down:
	docker compose stop
