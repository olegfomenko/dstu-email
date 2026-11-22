# Development stack over docker compose. Only docker is needed on the host: the server image carries
# the binaries, openssl and the env preparation script. `make ca-app` builds the macOS CA app on the
# host instead and needs the toolchain listed in the README.
#
#   make env      write ./env/mail-server.toml; ca_root.der, tls-cert.pem and tls-key.pem must be
#                 there first: the CA app exports them ("Export server files")
#   make up       build the image, prepare the env, start Postgres and the server
#   make down     stop the stack (the database volume stays; `make clean` removes everything)
#   make logs     follow the server log
#   make ca-app   build the CA app: apps/build/compose/binaries/main/{app,dmg}
#
# Variables: LISTEN (host address:port, default 127.0.0.1:8443).

COMPOSE ?= docker compose
ENV_DIR  = env

.PHONY: build env up down logs clean ca-app

build:
	$(COMPOSE) build server

env: build
	$(COMPOSE) run --rm --no-deps server prepare-env

up: env
	$(COMPOSE) up -d
	@echo "mail-server on https://$${LISTEN:-127.0.0.1:8443}"

down:
	$(COMPOSE) down

logs:
	$(COMPOSE) logs -f server

# Removes the containers, the database volume and ./env, including the files from the CA app.
clean:
	$(COMPOSE) down -v
	rm -rf $(ENV_DIR)

# The Rust library and the Kotlin bindings first, then the app bundle and its disk image.
ca-app:
	apps/scripts/build-rust.sh
	cd apps && ./gradlew packageDmg
