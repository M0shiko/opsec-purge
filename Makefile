.PHONY: test lint install uninstall
test:
	bash tests/run.sh
lint:
	bash -n skill/opsec-purge/scripts/purge.sh bin/opsec-purge install.sh tests/run.sh
	python3 -m py_compile skill/opsec-purge/scripts/audit.py
	@command -v shellcheck >/dev/null && shellcheck -S error bin/opsec-purge install.sh tests/run.sh skill/opsec-purge/scripts/purge.sh || echo "shellcheck not installed; skipped"
install:
	./install.sh
uninstall:
	./install.sh --uninstall
