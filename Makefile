BANDERSNATCH_DIR := ./bandersnatch
NGINX_DIR := ./nginx
# Pinned to the bandersnatch version scan.py's release selection is ported from; see docs/maintaining.md before changing it
export BANDERSNATCH_IMAGE := pypa/bandersnatch:8.3.0
# Docker Compose v2 plugin when present, else the old standalone binary
# Requirement files the scan, wheel check and mirror cover: resolved pins, base tools, mirror-only packages
REQS := dependencies.txt dependencies-base.txt mirror_only.in
REQ_PATHS := $(addprefix $(BANDERSNATCH_DIR)/,$(REQS))
COMPOSE = $(shell docker compose version >/dev/null 2>&1 && echo "docker compose" || echo docker-compose)

# Check the tools and network access README section 0 lists
.PHONY: check-env
check-env:
	@ok=1; \
	for c in make git curl docker uv; do \
		command -v $$c >/dev/null 2>&1 || { echo "MISSING: $$c (install: README section 0)"; ok=0; }; \
	done; \
	docker info >/dev/null 2>&1 || { echo "MISSING: a running Docker daemon (start Docker, or add your user to the docker group)"; ok=0; }; \
	$(COMPOSE) version >/dev/null 2>&1 || { echo "MISSING: docker compose (install: README section 0)"; ok=0; }; \
	for u in https://pypi.org https://files.pythonhosted.org https://api.osv.dev https://registry-1.docker.io/v2/ https://mirror.gcr.io/v2/ https://ghcr.io/v2/ https://github.com; do \
		curl -s -o /dev/null --max-time 15 $$u || { echo "UNREACHABLE: $$u (check firewall or HTTPS_PROXY)"; ok=0; }; \
	done; \
	if [ $$ok = 1 ]; then echo "Environment OK"; else exit 1; fi

# Wheels only: no package's build code runs while resolving; packages that ship only an sdist go in mirror_only.in.
# PYTHON_VERSION is required: the lowest Python this allowlist targets, e.g. make build-dependencies PYTHON_VERSION=3.12.
# Checked at parse time so clean-dependencies does not delete dependencies.txt first.
ifneq ($(filter build-dependencies,$(MAKECMDGOALS)),)
ifndef PYTHON_VERSION
$(error PYTHON_VERSION is required: the lowest Python version the mirror's users run, e.g. make build-dependencies PYTHON_VERSION=3.12)
endif
endif
.PHONY: build-dependencies
build-dependencies: clean-dependencies $(BANDERSNATCH_DIR)/allow_list.in
	@echo "(uv) Building dependencies.txt for Python >= $(PYTHON_VERSION)..."
	@cd $(BANDERSNATCH_DIR) \
		&& uv pip compile --universal --python-version $(PYTHON_VERSION) --only-binary :all: --no-annotate --output-file=dependencies.txt allow_list.in \
		&& bash build_bandersnatch_conf.sh

# scan.py needs `packaging` for PEP 440 ordering; override with e.g. make scan PYTHON=python3
PYTHON ?= uv run --quiet --no-project --with packaging python3
.PHONY: scan
scan: $(REQ_PATHS)
	@cd $(BANDERSNATCH_DIR) \
		&& $(PYTHON) scan.py $(REQS)

# SBOM + vulnerability report only, no download. The report is written even when a
# malicious package is found (scan.py exit 1); exits with scan.py's status afterwards.
# Use a local Trivy with: make report TRIVY=trivy
TRIVY ?= docker run --rm -v "$(CURDIR)/$(BANDERSNATCH_DIR)":/data:ro -w /data -v trivy-cache:/root/.cache/ aquasec/trivy
.PHONY: report
report: $(REQ_PATHS)
	@cd $(BANDERSNATCH_DIR); \
		$(PYTHON) scan.py $(REQS); status=$$?; \
		[ $$status -le 1 ] || exit $$status; \
		$(TRIVY) sbom --quiet --scanners vuln,license --format json sbom.cdx.json > trivy.json || exit 2; \
		$(PYTHON) report.py trivy.json >> vuln-report.md || exit 2; \
		echo "Wrote $(BANDERSNATCH_DIR)/sbom.cdx.json and $(BANDERSNATCH_DIR)/vuln-report.md"; \
		exit $$status

# mirror-requirements.txt only, no scan: what make download SKIP_SCAN=1 mirrors
.PHONY: mirror-list
mirror-list: $(REQ_PATHS)
	@cd $(BANDERSNATCH_DIR) \
		&& $(PYTHON) scan.py --list-only $(REQS)

# PYTHONS and PLATFORM are required (no defaults): the users' Python versions and uv platform,
# e.g. make check-wheels PYTHONS="3.11 3.12" PLATFORM=x86_64-manylinux_2_28. make download runs it first.
ifneq ($(filter check-wheels download,$(MAKECMDGOALS)),)
ifndef PYTHONS
$(error PYTHONS is required: the Python versions the mirror's users run, e.g. PYTHONS="3.11 3.12")
endif
ifndef PLATFORM
$(error PLATFORM is required: the users' platform as a uv --python-platform value, e.g. PLATFORM=x86_64-manylinux_2_28)
endif
endif
# Report pinned releases without a wheel for each target Python (wheel-report.md); never blocks
.PHONY: check-wheels
check-wheels: $(REQ_PATHS)
	@cd $(BANDERSNATCH_DIR) \
		&& $(PYTHON) check_wheels.py "$(PLATFORM)" "$(PYTHONS)" $(REQS)

# Skip the security scan with: make download SKIP_SCAN=1
.PHONY: download
download: $(if $(SKIP_SCAN),mirror-list,scan) check-wheels $(BANDERSNATCH_DIR)/bandersnatch.conf $(REQ_PATHS)
	@echo "Downloading packages..."
	@cd $(NGINX_DIR) \
		&& rm -f ./data/pypi/todo; rm -f ./data/pypi/.lock
	@cd $(BANDERSNATCH_DIR) \
		&& ./download.sh

# Delete mirror files the current bandersnatch.conf no longer selects (bandersnatch verify --delete).
# Dry run by default; run after a make download with json = true. Delete for real with: make prune CONFIRM=1
.PHONY: prune
prune: $(BANDERSNATCH_DIR)/bandersnatch.conf
	@[ -n "$$(ls -A $(NGINX_DIR)/data/pypi/web/json 2>/dev/null)" ] \
		|| { echo "ERROR: $(NGINX_DIR)/data/pypi/web/json is missing or empty: finish one full make download with json = true first (README section on prune)"; exit 1; }
	@cd $(BANDERSNATCH_DIR) \
		&& docker run --rm \
			-v "$$(pwd)"/bandersnatch.conf:/data/bandersnatch.conf:ro \
			-v "$$(pwd)"/mirror-requirements.txt:/data/mirror-requirements.txt:ro \
			-v "$$(dirname "$$(pwd)")"/nginx/data/pypi:/data/pypi/ \
			$(BANDERSNATCH_IMAGE) bandersnatch -c /data/bandersnatch.conf verify --delete $(if $(CONFIRM),,--dry-run)

.PHONY: nginx-start
nginx-start:
	@echo "Starting nginx..."
	@cd $(NGINX_DIR) \
		&& chmod -R o+rX ./data/ \
		&& $(COMPOSE) up -d

.PHONY: nginx-restart
nginx-restart:
	@echo "Starting nginx..."
	@cd $(NGINX_DIR) \
		&& chmod -R o+rX ./data/ \
		&& $(COMPOSE) down; $(COMPOSE) up -d

.PHONY: nginx-stop
nginx-stop:
	@echo "Starting nginx..."
	@cd $(NGINX_DIR) \
		&& $(COMPOSE) down

.PHONY: clean-dependencies
clean-dependencies:
	@echo "Cleaning up..."
	rm -rf $(BANDERSNATCH_DIR)/dependencies.txt

.PHONY: clean-packages
clean-packages:
	@echo "Cleaning up..."
	find $(NGINX_DIR)/data/ -mindepth 1 -not -name ".keep" -delete

.PHONY: clean-all
clean-all: clean-dependencies clean-packages
