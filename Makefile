# HideEyeSaw monorepo developer entrypoints.
# Every target prints the command being run and fails on first error.

SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c

ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
export PATH := $(HOME)/.local/bin:$(PATH)

.PHONY: setup format lint typecheck test build check \
	schemas-check schemas-test schemas-compatibility schemas-migrate intake-schema-check \
	firmware-check firmware-build firmware-test firmware-size \
	virtual-check virtual-boot-test virtual-update-test virtual-rollback-test virtual-test \
	security-check ci clean

setup:
	@echo "+ setup: toolchain and dependencies"
	@echo "+ rustc $$(rustc --version)"
	@echo "+ enabling git hooks at .githooks"
	git config core.hooksPath .githooks
	pnpm install --frozen-lockfile
	python3 -c "import jsonschema; print('+ jsonschema', jsonschema.__version__)"

format:
	@echo "+ format: rust + typescript"
	cargo fmt --all
	pnpm format

lint:
	@echo "+ lint: rust clippy + typescript eslint"
	cargo clippy --workspace --all-targets --all-features -- -D warnings
	pnpm lint

typecheck:
	@echo "+ typecheck: typescript"
	pnpm typecheck

test:
	@echo "+ test: rust + typescript + schemas + virtual + security"
	cargo test --workspace --all-targets
	pnpm test
	$(MAKE) schemas-test
	$(MAKE) schemas-migrate
	$(MAKE) intake-schema-check
	$(MAKE) virtual-test
	$(MAKE) security-check

build:
	@echo "+ build: rust release + typescript production + firmware metadata"
	cargo build --workspace --release
	pnpm build
	$(MAKE) firmware-build

check:
	@echo "+ check: fmt, clippy, cargo check, typecheck, schemas, firmware, virtual, security"
	cargo fmt --all -- --check
	cargo clippy --workspace --all-targets --all-features -- -D warnings
	cargo check --workspace --all-targets --all-features
	pnpm format:check
	pnpm lint
	pnpm typecheck
	$(MAKE) schemas-check
	$(MAKE) schemas-compatibility
	$(MAKE) schemas-migrate
	$(MAKE) firmware-check
	$(MAKE) virtual-check
	$(MAKE) security-check

schemas-check:
	@echo "+ schemas-check"
	python3 $(ROOT)/scripts/schemas_check.py

schemas-test:
	@echo "+ schemas-test"
	python3 $(ROOT)/scripts/schemas_test.py

schemas-compatibility:
	@echo "+ schemas-compatibility"
	python3 $(ROOT)/scripts/schemas_compatibility.py

schemas-migrate:
	@echo "+ schemas-migrate"
	python3 $(ROOT)/scripts/schemas_migrate_test.py

intake-schema-check:
	@echo "+ intake-schema-check"
	python3 $(ROOT)/scripts/intake_schema_check.py

firmware-check:
	@echo "+ firmware-check"
	$(ROOT)/scripts/firmware_check.sh

firmware-build:
	@echo "+ firmware-build"
	$(ROOT)/scripts/firmware_build.sh

firmware-test:
	@echo "+ firmware-test"
	$(ROOT)/scripts/firmware_test.sh

firmware-size:
	@echo "+ firmware-size"
	$(ROOT)/scripts/firmware_size.sh

virtual-check:
	@echo "+ virtual-check"
	python3 $(ROOT)/scripts/virtual_sim.py check

virtual-boot-test:
	@echo "+ virtual-boot-test"
	python3 $(ROOT)/scripts/virtual_sim.py boot

virtual-update-test:
	@echo "+ virtual-update-test"
	python3 $(ROOT)/scripts/virtual_sim.py update

virtual-rollback-test:
	@echo "+ virtual-rollback-test"
	python3 $(ROOT)/scripts/virtual_sim.py rollback

virtual-test:
	@echo "+ virtual-test"
	python3 $(ROOT)/scripts/virtual_sim.py all

security-check:
	@echo "+ security-check"
	$(ROOT)/scripts/security_check.sh

ci:
	@echo "+ ci: full local CI gate"
	$(MAKE) check
	$(MAKE) test
	$(MAKE) build
	$(MAKE) schemas-test
	$(MAKE) schemas-migrate
	$(MAKE) firmware-test
	$(MAKE) firmware-size
	$(MAKE) virtual-test

clean:
	@echo "+ clean: build artifacts"
	cargo clean
	rm -rf console/dist firmware/build
	rm -rf node_modules console/node_modules
