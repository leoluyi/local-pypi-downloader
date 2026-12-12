BANDERSNATCH_DIR := ./bandersnatch
NGINX_DIR := ./nginx
# Pinned to the bandersnatch version scan.py's release selection is ported from; see docs/maintaining.md before changing it
export BANDERSNATCH_IMAGE := pypa/bandersnatch:8.3.0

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
		&& uv pip compile --universal --python-version $(PYTHON_VERSION) --no-annotate --output-file=dependencies.txt allow_list.in \
		&& bash build_bandersnatch_conf.sh

# scan.py needs `packaging` for PEP 440 ordering; override with e.g. make scan PYTHON=python3
PYTHON ?= uv run --quiet --no-project --with packaging python3
.PHONY: scan
scan: $(BANDERSNATCH_DIR)/dependencies.txt $(BANDERSNATCH_DIR)/dependencies-base.txt
	@cd $(BANDERSNATCH_DIR) \
		&& $(PYTHON) scan.py dependencies.txt dependencies-base.txt

# SBOM + vulnerability report only, no download. The report is written even when a
# malicious package is found (scan.py exit 1); exits with scan.py's status afterwards.
# Use a local Trivy with: make report TRIVY=trivy
TRIVY ?= docker run --rm -v "$(CURDIR)/$(BANDERSNATCH_DIR)":/data:ro -w /data -v trivy-cache:/root/.cache/ aquasec/trivy
.PHONY: report
report: $(BANDERSNATCH_DIR)/dependencies.txt $(BANDERSNATCH_DIR)/dependencies-base.txt
	@cd $(BANDERSNATCH_DIR); \
		$(PYTHON) scan.py dependencies.txt dependencies-base.txt; status=$$?; \
		[ $$status -le 1 ] || exit $$status; \
		$(TRIVY) sbom --quiet --scanners vuln,license --format json sbom.cdx.json > trivy.json || exit 2; \
		python3 report.py trivy.json >> vuln-report.md || exit 2; \
		echo "Wrote $(BANDERSNATCH_DIR)/sbom.cdx.json and $(BANDERSNATCH_DIR)/vuln-report.md"; \
		exit $$status

# mirror-requirements.txt only, no scan: what make download SKIP_SCAN=1 mirrors
.PHONY: mirror-list
mirror-list: $(BANDERSNATCH_DIR)/dependencies.txt $(BANDERSNATCH_DIR)/dependencies-base.txt
	@cd $(BANDERSNATCH_DIR) \
		&& $(PYTHON) scan.py --list-only dependencies.txt dependencies-base.txt

# Skip the security scan with: make download SKIP_SCAN=1
.PHONY: download
download: $(if $(SKIP_SCAN),mirror-list,scan) $(BANDERSNATCH_DIR)/bandersnatch.conf $(BANDERSNATCH_DIR)/dependencies.txt $(BANDERSNATCH_DIR)/dependencies-base.txt
	@echo "Downloading packages..."
	@cd $(NGINX_DIR) \
		&& rm -f ./data/pypi/todo; rm -f ./data/pypi/.lock
	@cd $(BANDERSNATCH_DIR) \
		&& ./download.sh

# Delete mirror files the current bandersnatch.conf no longer selects (bandersnatch verify --delete).
# Dry run by default; run after a make download with json = true. Delete for real with: make prune CONFIRM=1
.PHONY: prune
prune: $(BANDERSNATCH_DIR)/bandersnatch.conf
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
		&& docker-compose up -d

.PHONY: nginx-restart
nginx-restart:
	@echo "Starting nginx..."
	@cd $(NGINX_DIR) \
		&& chmod -R o+rX ./data/ \
		&& docker-compose down; docker-compose up -d

.PHONY: nginx-stop
nginx-stop:
	@echo "Starting nginx..."
	@cd $(NGINX_DIR) \
		&& docker-compose down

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
