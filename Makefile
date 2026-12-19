SHELL := /bin/bash
.DEFAULT_GOAL := help

.PHONY: help up down reset logs status setup-dvwa setup-kibana attacks setup-detections verify-detections

help: ## Show available targets
	@awk 'BEGIN {FS = ":.*## "; printf "\nUsage:\n  make \033[36m<target>\033[0m\n\nTargets:\n"} /^[a-zA-Z_-]+:.*?## / { printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

up: ## Start the stack and wait until healthy
	./scripts/up.sh

down: ## Stop the stack, keep volumes
	./scripts/down.sh

setup-dvwa: ## Re-initialize the DVWA database
	./scripts/setup-dvwa.sh

setup-kibana: ## Create the Nginx logs data view in Kibana
	./scripts/setup-kibana.sh

attacks: ## Send real web attack traffic to DVWA through Nginx
	./scripts/attacks/run-all.sh

setup-detections: ## Create/update Kibana detection rules from detections/rules
	./scripts/setup-detections.sh

verify-detections: ## Send attacks and wait for all rules to generate alerts
	./scripts/verify-detections.sh

reset: ## Stop the stack and delete volumes
	./scripts/down.sh --volumes

logs: ## Follow container logs
	docker compose logs -f --tail=100

status: ## Show container status
	docker compose ps
