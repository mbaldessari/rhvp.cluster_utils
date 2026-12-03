##@ Common Tasks

.PHONY: help
help: ## This help message
	@echo "Pattern: $(NAME)"
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n"} /^(\s|[a-zA-Z_0-9-])+:.*?##/ { printf "  \033[36m%-35s\033[0m %s\n", $$1, $$2 } /^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) } ' $(MAKEFILE_LIST)

.PHONY: super-linter
super-linter: clean ## Runs super linter locally
	rm -rf .mypy_cache
	podman run -e RUN_LOCAL=true -e USE_FIND_ALGORITHM=true	\
					-e VALIDATE_ANSIBLE=false \
					-e VALIDATE_BASH=false \
					-e VALIDATE_BIOME_FORMAT=false \
					-e VALIDATE_CHECKOV=false \
					-e VALIDATE_DOCKERFILE_HADOLINT=false \
					-e VALIDATE_JSCPD=false \
					-e VALIDATE_JSON_PRETTIER=false \
					-e VALIDATE_KUBERNETES_KUBECONFORM=false \
					-e VALIDATE_MARKDOWN_PRETTIER=false \
					-e VALIDATE_PYTHON_PYLINT=false \
					-e VALIDATE_PYTHON_PYINK=false \
					-e VALIDATE_PYTHON_RUFF_FORMAT=false \
					-e VALIDATE_SHELL_SHFMT=false \
					-e VALIDATE_TRIVY=false \
					-e VALIDATE_YAML=false \
					-e VALIDATE_YAML_PRETTIER=false \
					$(DISABLE_LINTERS) \
					-v $(PWD):/tmp/lint:rw,z \
					-w /tmp/lint \
					ghcr.io/super-linter/super-linter:slim-v8

.PHONY: ansible-lint
ansible-lint: ## run ansible lint on ansible/ folder
	podman run -it -v $(PWD):/workspace:rw,z --workdir /workspace \
		-e ANSIBLE_LIBRARY=/workspace/plugins/modules \
		--entrypoint "/usr/local/bin/ansible-lint" quay.io/ansible/creator-ee:latest  "-vvv" "roles" "plugins" "playbooks"

.PHONY: ansible-sanitytest
ansible-sanitytest: ## run ansible unit tests
	ansible-test sanity --venv --python 3.11 --python 3.12

.PHONY: ansible-unittest
ansible-unittest: ## run ansible unit tests
	rm -rf tests/output
	ansible-test units --venv --python 3.11 --python 3.12

.PHONY: test
test: ansible-sanitytest ansible-unittest integration-test-all test-converter ## Run all tests (sanity + unit + integration and converter)

.PHONY: integration-test-kubernetes
integration-test-kubernetes: ## Run Kubernetes secretstore integration tests with kind
	@echo "Deleting existing kind clusters"
	-KIND_EXPERIMENTAL_PROVIDER=podman kind delete clusters vault-secrets-test
	@echo "Running Kubernetes secretstore integration tests..."
	cd tests/integration && export ANSIBLE_COLLECTIONS_PATH=$(shell pwd)/../.. && export KIND_EXPERIMENTAL_PROVIDER=podman && python test_kubernetes_integration.py

.PHONY: integration-test-vault
integration-test-vault: ## Run full integration tests including Ansible playbook tests
	@echo "Running full integration tests..."
	cd tests/integration && export ANSIBLE_COLLECTIONS_PATH=$(shell pwd)/../.. && python test_vault_simple.py
	cd tests/integration && export ANSIBLE_COLLECTIONS_PATH=$(shell pwd)/../.. && python test_vault_error_integration.py
	cd tests/integration && export ANSIBLE_COLLECTIONS_PATH=$(shell pwd)/../.. && python test_vault_integration.py

.PHONY: build-aws-emulator
build-aws-emulator: ## Build the AWS Emulator container image for integration tests
	podman build -t aws-emulator:local -f tests/integration/Dockerfile.aws-emulator tests/integration/

.PHONY: integration-test-aws
integration-test-aws: ## Run AWS Secrets Manager integration tests with the AWS Emulator
	@echo "Running AWS Secrets Manager integration tests..."
	cd tests/integration && export ANSIBLE_COLLECTIONS_PATH=$(shell pwd)/../.. && python test_aws_secrets_integration.py

.PHONY: integration-test-all
integration-test-all: integration-test-kubernetes integration-test-vault integration-test-aws ## Run all integration tests (Vault + Kubernetes + AWS)
	@echo "Running all integration tests..."

.PHONY: check-jsonschema
check-jsonschema: ## Runs check-jsonschema against all unit test files except known broken ones
	set -e; \
	for i in values-secret-v2-base values-secret-v2-generic-onlygenerate values-secret-v2-block-yamlstring values-secret-v2-bootstrap-and-late values-secret-v2-bootstrap-only; do echo "$$i"; check-jsonschema --schemafile ./roles/vault_utils/values-secrets.v2.schema.json "tests/unit/v2/$$i.yaml"; done

##@ Utility Scripts

.PHONY: test-converter
test-converter: ## Run unit tests for the v2 to v3 converter
	python tests/unit/test_convert_v2_to_v3.py

.PHONY: clean
clean: ## Clean temporary files
	rm -rf tests/output
	find tests -iname '*.xml' -exec rm "{}" \;
	find -iname '*.pyc' -exec rm "{}" \;
	rm -f scripts/test_output.yaml
