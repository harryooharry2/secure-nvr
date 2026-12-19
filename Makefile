SHELL := /bin/bash
export PATH := $(HOME)/.local/bin:/opt/homebrew/bin:/usr/local/bin:$(PATH)

UV ?= uv
NVRCTL = $(UV) run --frozen python scripts/nvrctl.py
PYTEST = $(UV) run --frozen pytest -p no:cacheprovider

.PHONY: help doctor setup dev up demo demo-start down status reset samples ui test e2e e2e-v11 perf-v11 soak e2e-capture e2e-at23 bench openapi

help: ## list the available targets
	@grep -E '^[a-z0-9-]+:.*## ' Makefile | awk 'BEGIN {FS = ":.*## "} {printf "  make %-12s %s\n", $$1, $$2}'

doctor: ## check macOS, Python, FFmpeg, Node/pnpm, Keychain and ports
	@$(NVRCTL) doctor

setup: ## install dependencies, build the UI, create the local CA/certificates, make test videos
	@$(UV) sync --frozen
	@$(NVRCTL) setup

dev: ## start everything in the background and print the four dashboard URLs
	@$(NVRCTL) up

up: dev

demo: ## v1.1 demo: core services in DEMO_MODE (from .env.example if no .env) and the NVR dashboard window
	@$(NVRCTL) demo

demo-start: ## like `make demo`, then press Start Demo (open, sign in, register and stream every instance)
	@$(NVRCTL) demo --start

down: ## stop every process (enrollments, certificates and settings are kept)
	@$(NVRCTL) down

status: ## show process and gateway state
	@$(NVRCTL) status

reset: ## delete all data and the Keychain items after listing them and asking for confirmation
	@$(NVRCTL) reset

samples: ## regenerate the 720p test videos in var/samples
	@$(NVRCTL) samples --force

ui: ## rebuild the web UI only
	@cd apps/web/ui && pnpm install --frozen-lockfile && pnpm build

test: ## unit + integration tests (real TLS 1.3/mTLS, AES-256-GCM, TESLA, FFmpeg)
	@$(PYTEST) tests/unit tests/integration -q --basetemp=/tmp/securenvr-pytest

e2e: ## browser E2E against a running system (run `make dev` first)
	@$(PYTEST) tests/e2e -q -m "e2e and not capture and not soak and not v11 and not v11perf" --basetemp=/tmp/securenvr-e2e

e2e-v11: ## v1.1 Tests 1-11 in real Chrome (restarts the system in demo mode; see DEMO_GUIDE.md)
	@caffeinate -i $(PYTEST) tests/e2e/test_v11_demo.py -q -m v11 -s --basetemp=/tmp/securenvr-e2e

perf-v11: ## v1.1 Test 12: 1/1, 2/2, 4/4, 8/4 measured runs (writes test-results/perf-v11/)
	@caffeinate -i $(PYTEST) tests/e2e/test_v11_perf.py -q -m v11perf -s --basetemp=/tmp/securenvr-e2e

soak: ## AT-12/AT-18 load run on 9 tiles (60 s warm-up + SOAK_SECONDS=600; writes test-results/soak/)
	@caffeinate -i $(PYTEST) tests/e2e/test_soak.py -q -m soak --basetemp=/tmp/securenvr-e2e

e2e-capture: ## AT-04/AT-20 YouTube tab capture: a person picks tabs in Chrome's share picker (see TEST_REPORT.md)
	@caffeinate -i $(PYTEST) tests/e2e/test_capture.py::test_at04_at20_tab_capture -q -m capture -s --basetemp=/tmp/securenvr-e2e

e2e-at23: ## AT-23 MP4 x2 + YouTube x1 for 60 s + 10 min: a person shares the tab in a plain Chrome (see TEST_REPORT.md)
	@caffeinate -i $(PYTEST) tests/e2e/test_capture.py::test_at23_youtube_in_operator_chrome -q -m capture -s --basetemp=/tmp/securenvr-e2e

bench: ## encryption/decryption/authentication/transfer measurements (writes test-results/bench/)
	@$(UV) run --frozen python scripts/bench.py

openapi: ## regenerate contracts/openapi.json from the gateway routes
	@$(UV) run --frozen python scripts/export_openapi.py
