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

.PHONY: download
download: $(BANDERSNATCH_DIR)/bandersnatch.conf $(BANDERSNATCH_DIR)/dependencies.txt $(BANDERSNATCH_DIR)/dependencies-base.txt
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
	rm -rf $(BANDERSNATCH_DIR)/dependencies.txt \
		&& rm -f ./data/pypi/todo; rm -f ./data/pypi/.lock

.PHONY: clean-packages
clean-packages:
	@echo "Cleaning up..."
	find $(NGINX_DIR)/data/ -mindepth 1 -not -name ".keep" -delete

.PHONY: clean-all
clean-all: clean-dependencies clean-packages
