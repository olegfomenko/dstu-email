# Development stack over docker compose. Only docker is needed on the host: the server image
# carries the binaries, openssl and the env preparation script. `make apps` builds the macOS apps
# on the host instead and needs the toolchain listed in the README.
#
#   make env      write ./env/mail-server.toml; ca_root.der, tls-cert.pem and tls-key.pem must be
#                 there first: the CA app exports them ("Export server files")
#   make up       pull the published server image (or build it, IMAGE=build), prepare the env,
#                 start Postgres and the server
#   make down     stop the stack (the database volume stays; `make clean` removes everything)
#   make logs     follow the server log
#   make ca-app   build the CA app and open its disk image (apps/ca/build/UA Messenger CA.dmg) to
#                 install it
#   make user-app the same for the user app (apps/user/build/UA Messenger.dmg)
#   make apps     both
#   make android-app  build the Android app's release APK (arm64-v8a); needs the Android SDK and NDK
#
# Variables: LISTEN (host address:port, default 127.0.0.1:8443), SERVER_TAG (the published image's
# tag, default master), IMAGE (pull, the default, or build: from this checkout).

COMPOSE ?= docker compose
ENV_DIR  = env
IMAGE   ?= pull
# The apps build on a JDK 25 registered with macOS (for example `brew install --cask corretto@25`);
# without one, JAVA_HOME as set is used.
JDK25 := $(shell /usr/libexec/java_home -F -v 25 2>/dev/null)

.PHONY: pull build env up down logs clean apps ca-app user-app android-app rust-lib

pull:
	$(COMPOSE) pull server

build:
	$(COMPOSE) build server

env: $(IMAGE)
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

# The Rust library and the Kotlin bindings first, then the app's bundle and disk image.
ifneq ($(JDK25),)
ca-app user-app android-app apps rust-lib: export JAVA_HOME := $(JDK25)
endif

rust-lib:
	apps/scripts/build-rust.sh

# Each app is built as a bundle, then its disk image opens in Finder: drag the app into
# Applications to install it.
CA_APP   = apps/ca/build/compose/binaries/main/app/UA Messenger CA.app
USER_APP = apps/user/build/compose/binaries/main/app/UA Messenger.app

ca-app: rust-lib
	cd apps && ./gradlew :ca:createDistributable
	apps/scripts/install.sh "$(CA_APP)" "apps/ca/build/UA Messenger CA.dmg"

user-app: rust-lib
	cd apps && ./gradlew :user:createDistributable
	apps/scripts/install.sh "$(USER_APP)" "apps/user/build/UA Messenger.dmg"

apps: ca-app user-app

# The Android app: the Rust library for arm64-v8a beside the Kotlin bindings, then the release APK,
# signed with the key ANDROID_KEYSTORE names, else the debug key (apps/android/build.gradle.kts);
# `adb install` puts it on a phone or the emulator.
ANDROID_APK = apps/android/build/outputs/apk/release/android-release.apk

android-app: rust-lib
	apps/scripts/build-rust-android.sh
	cd apps && ./gradlew :android:assembleRelease
	@echo "$(ANDROID_APK)"
