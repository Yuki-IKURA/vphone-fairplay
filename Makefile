SHELL := /bin/bash
ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
SWIFTPM_SCRATCH ?= $(ROOT)/build/swiftpm
SWIFTPM_CACHE ?= $(ROOT)/build/swift-cache
SWIFTPM_CONFIG ?= $(ROOT)/build/swift-config
SWIFT_COMMON := env -u TMPDIR CLANG_MODULE_CACHE_PATH="$(ROOT)/.swiftcache" SWIFT_MODULE_CACHE_PATH="$(ROOT)/.swiftcache" swift
SWIFT_BUILD_FLAGS := --disable-sandbox --scratch-path "$(SWIFTPM_SCRATCH)" --cache-path "$(SWIFTPM_CACHE)" --config-path "$(SWIFTPM_CONFIG)"
BIN_DIR := $(SWIFTPM_SCRATCH)/release
DIST := $(ROOT)/dist
APP := $(DIST)/VPhoneFP.app

.PHONY: all build cli app engine test fixtures dmg zip clean distclean run-gui

all: build app

engine:
	./scripts/build_engine.sh

build:
	$(SWIFT_COMMON) build $(SWIFT_BUILD_FLAGS) -c release
	mkdir -p "$(DIST)"
	cp "$(BIN_DIR)/vfp" "$(DIST)/vfp"
	chmod 755 "$(DIST)/vfp"
	cp "$(ROOT)/Resources/ipatool" "$(DIST)/ipatool"
	chmod 755 "$(DIST)/ipatool"
	@echo "CLI: $(DIST)/vfp"

cli: build

app: build
	rm -rf "$(APP)"
	mkdir -p "$(APP)/Contents/MacOS" "$(APP)/Contents/Resources"
	cp "$(BIN_DIR)/VPhoneFP" "$(APP)/Contents/MacOS/VPhoneFP"
	cp "$(BIN_DIR)/vfp" "$(APP)/Contents/Resources/vfp"
	cp "$(ROOT)/Resources/ipatool" "$(APP)/Contents/Resources/ipatool"
	cp "$(ROOT)/Resources/VPhoneFairPlay.icns" "$(APP)/Contents/Resources/VPhoneFairPlay.icns"
	chmod 755 "$(APP)/Contents/MacOS/VPhoneFP" "$(APP)/Contents/Resources/vfp" "$(APP)/Contents/Resources/ipatool"
	chmod 644 "$(APP)/Contents/Resources/VPhoneFairPlay.icns"
	cp "$(ROOT)/Resources/Info.plist" "$(APP)/Contents/Info.plist"
	/usr/bin/codesign --force --deep --sign - "$(APP)" >/dev/null
	@echo "App: $(APP)"

zip: app
	cd "$(DIST)" && rm -f "VPhoneFairPlay-0.1.0.zip" && /usr/bin/zip -r -y -q "VPhoneFairPlay-0.1.0.zip" "VPhoneFP.app"
	@echo "Archive: $(DIST)/VPhoneFairPlay-0.1.0.zip"

dmg: app
	./scripts/build_dmg.sh

test:
	@if [ -d /Applications/Xcode.app/Contents/Developer ]; then \
		DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer env -u TMPDIR \
			CLANG_MODULE_CACHE_PATH="$(ROOT)/.swiftcache" SWIFT_MODULE_CACHE_PATH="$(ROOT)/.swiftcache" \
			swift test --disable-sandbox --scratch-path "$(ROOT)/build/swiftpm-xcode" \
			--cache-path "$(SWIFTPM_CACHE)" --config-path "$(SWIFTPM_CONFIG)"; \
	else \
		$(SWIFT_COMMON) test $(SWIFT_BUILD_FLAGS); \
	fi

fixtures:
	python3 Tests/fixtures/make_synthetic_ipa.py Tests/fixtures

run-gui: app
	open "$(APP)"

clean:
	rm -rf "$(ROOT)/build/swiftpm" "$(ROOT)/build/swiftpm-xcode" "$(DIST)/VPhoneFP.app" "$(DIST)/vfp" "$(DIST)/ipatool" "$(DIST)/VPhoneFairPlay-0.1.0.zip" "$(DIST)/VPhoneFairPlay-0.1.0-arm64.dmg" "$(DIST)/VPhoneFairPlay-0.1.0-arm64.dmg.sha256"

distclean: clean
	rm -rf "$(ROOT)/build" "$(ROOT)/.swiftcache" "$(ROOT)/.gocache" "$(ROOT)/.gopath" "$(ROOT)/.swiftpm"
