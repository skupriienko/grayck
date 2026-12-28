PYTHON ?= python3

.PHONY: lint typecheck security test build clean verify

lint:
	$(PYTHON) scripts/manage_pkg.py lint

typecheck:
	$(PYTHON) scripts/manage_pkg.py typecheck

security:
	$(PYTHON) scripts/manage_pkg.py security

test:
	$(PYTHON) scripts/manage_pkg.py test

build:
	$(PYTHON) scripts/manage_pkg.py build

clean:
	$(PYTHON) scripts/manage_pkg.py clean

verify:
	$(PYTHON) scripts/manage_pkg.py verify
