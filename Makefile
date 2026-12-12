BANDERSNATCH_DIR := ./bandersnatch
NGINX_DIR := ./nginx

.PHONY: build-dependencies
build-dependencies: clean-dependencies $(BANDERSNATCH_DIR)/allow_list.in
	@echo "(pip-tools) Building dependencies.txt..."
	@cd $(BANDERSNATCH_DIR) \
		&& pip-compile --verbose --no-annotate --resolver backtracking --output-file=dependencies.txt allow_list.in \
		&& bash build_bandersnatch_conf.sh

.PHONY: build-dependencies-pipenv
build-dependencies-pipenv: clean-dependencies $(BANDERSNATCH_DIR)/allow_list.in
	@echo "(pipenv) Building dependencies.txt..."
	@cd $(BANDERSNATCH_DIR) \
		&& sed '/^\s*$$/d; /^\s*\#/d' allow_list.in | xargs -n1 pipenv install --skip-lock \
		&& pipenv run pip freeze > dependencies.txt \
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

# Skip the security scan with: make download SKIP_SCAN=1
.PHONY: download
download: $(if $(SKIP_SCAN),,scan) $(BANDERSNATCH_DIR)/bandersnatch.conf $(BANDERSNATCH_DIR)/dependencies.txt $(BANDERSNATCH_DIR)/dependencies-base.txt
	@echo "Downloading packages..."
	@cd $(NGINX_DIR) \
		&& rm -f ./data/pypi/todo; rm -f ./data/pypi/.lock
	@cd $(BANDERSNATCH_DIR) \
		&& ./download.sh

.PHONY: nginx-start
nginx-start:
	@echo "Starting nginx..."
	@cd $(NGINX_DIR) \
		&& chmod o+rX -R ./data/ \
		&& docker-compose up -d

.PHONY: nginx-restart
nginx-restart:
	@echo "Starting nginx..."
	@cd $(NGINX_DIR) \
		&& chmod o+rX -R ./data/ \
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
