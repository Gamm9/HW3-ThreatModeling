PY ?= python3

all: task1 task2 test

task1:
	$(PY) script/LOADER.py
	$(PY) script/DFD.py

task2:
	$(PY) script/STRIDE.py

variants:
	$(PY) script/LOADER.py --strict --out output/variants/strict --quiet
	$(PY) script/STRIDE.py --strict --out output/variants/strict
	$(PY) script/LOADER.py --intra-zone allow --out output/variants/flat_zones --quiet
	$(PY) script/STRIDE.py --intra-zone allow --out output/variants/flat_zones

test:
	$(PY) -m pytest -v test/

.PHONY: all task1 task2 variants test
