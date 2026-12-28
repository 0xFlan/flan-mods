SHELL := /bin/sh

.PHONY: test clean

test:
	./tests/run_all.sh

clean:
	rm -rf build dist
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
	find . -type f -name '*.pyc' -delete
