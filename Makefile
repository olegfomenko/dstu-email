# Development stack over docker compose. Only docker is needed on the host: the server image carries
# the binaries, openssl and the env preparation script.
#
#   make env      prepare ./env: TLS certificate and mail-server.toml (idempotent); CA_root is
#                 not generated: put it there as ca_root.der (the server does not start without it)
#   make up       build the image if needed, prepare the env, start Postgres and the server
#   make down     stop the stack (the database volume stays; `make clean` removes everything)
#   make logs     follow the server log
#
# Variables: SERVER_ID (default localhost), LISTEN (host address:port, default 127.0.0.1:8443).

COMPOSE ?= docker compose
ENV_DIR  = env

.PHONY: build env up down logs clean

build:
	$(COMPOSE) build server

$(ENV_DIR)/mail-server.toml: | build
	$(COMPOSE) run --rm --no-deps server prepare-env

env: $(ENV_DIR)/mail-server.toml

up: env
	$(COMPOSE) up -d
	@echo "mail-server on https://$${LISTEN:-127.0.0.1:8443}"

down:
	$(COMPOSE) down

logs:
	$(COMPOSE) logs -f server

# Removes the containers, the database volume and the generated env, including ca_root.der.
clean:
	$(COMPOSE) down -v
	rm -rf $(ENV_DIR)
