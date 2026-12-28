# ElNino autoloader installer fork for the RS PS5 14.42 wrapper.
# GPL-3.0; see LICENSE and NOTICE.md.
PYTHON ?= python3
# Fixed default build timestamp for reproducible offline builds. Override with
# SOURCE_DATE_EPOCH when a different timestamp is required.
SOURCE_DATE_EPOCH ?= 1798443798
export SOURCE_DATE_EPOCH
LOADER ?= third_party/ps5-webkit-remote-loader
INSTALLER_COMMON := $(LOADER)/installer/common
include $(INSTALLER_COMMON)/common.mk

# Local SDK path used by this workspace. Override on the command line or with
# PS5_PAYLOAD_SDK. MHD_PREFIX must contain lib/libmicrohttpd.a and
# include/microhttpd.h built for PS5 (tools/build_microhttpd.sh does this).
SDK ?= /tmp/ps5-sdk-nxg-build
MHD_PREFIX ?= $(SDK)/target
FRONTEND_DIR ?= $(abspath $(CURDIR)/../el_nino)
CC := $(SDK)/bin/prospero-clang
STRIP := $(SDK)/bin/prospero-strip
TARGET := $(SDK)/target
CFLAGS := -Os -Wall -ffunction-sections -fdata-sections -Iinclude -I$(INSTALLER_COMMON) \
          -I$(TARGET)/include -I$(MHD_PREFIX)/include
LDFLAGS := -Wl,--gc-sections -Wl,--build-id=none
LIBS := $(MHD_PREFIX)/lib/libmicrohttpd.a -L$(TARGET)/lib -L$(MHD_PREFIX)/lib -lpthread \
        -lSceNetCtl -lSceUserService -lSceSystemService -lSceAppInstUtil
EMBEDDED_AUTOLOAD_H := include/embedded_autoload.h
EMBEDDED_AUTOLOAD_C := include/embedded_autoload.c
SRCS := src/main.c src/http_server.c $(INSTALLER_COMMON_SRCS) $(EMBEDDED_AUTOLOAD_C)
ELF := installer.elf

# One version per make invocation, including dirty-tree builds.
# BUILD_TYPE must be passed into the helper explicitly: command-line make
# variables are not in the environment of $(shell ...).
BUILD_TYPE ?= dev
export BUILD_TYPE
ifndef BUILD_VERSION
BUILD_VERSION := $(shell BUILD_TYPE=$(BUILD_TYPE) $(PYTHON) tools/gen_version.py --print)
endif
export BUILD_VERSION

ifndef BUILD_TITLE
BUILD_TITLE := $(shell BUILD_TYPE=$(BUILD_TYPE) $(PYTHON) tools/gen_version.py --title)
endif

STAGE := frontend/dist
REGISTRY := include/file_registry.h include/file_registry.c
ICONS := assets/icon0.png assets/icon.ico
# The wrapper's local logo is embedded as the homescreen icon and installer logo.
INSTALLER_LOGO := $(FRONTEND_DIR)/project-logo.png

# Optional cache-repair hardware test builds; use make clean all when changing.
SIMULATE ?= 0
ifneq ($(SIMULATE),0)
CFLAGS += -DINSTALLER_SIMULATE_CACHE_CORRUPTION=$(SIMULATE)
endif

all: $(ELF)

version:
	$(PYTHON) tools/gen_version.py

print-version:
	@echo $(BUILD_VERSION)

page:
	@mkdir -p build/autoloader
	$(PYTHON) tools/build_elnino_page.py \
	    --frontend-dir "$(FRONTEND_DIR)" \
	    --output-dir build/autoloader \
	    --title "$(BUILD_TITLE)" \
	    --version $(BUILD_VERSION)

registry: version page $(INSTALLER_LOGO)
	rm -rf $(STAGE)
	@mkdir -p $(STAGE)/app/$(BUILD_VERSION)
	cp frontend/installer-page/index.html $(STAGE)/
	cp $(INSTALLER_LOGO) $(STAGE)/logo.png
	cp frontend/pointer/index.html $(STAGE)/app/index.html
	cp -R build/autoloader/. $(STAGE)/app/$(BUILD_VERSION)/
	@echo "$(BUILD_VERSION)" > $(STAGE)/VERSION
	$(PYTHON) tools/gen_file_registry.py $(STAGE) $(word 1,$(REGISTRY)) $(word 2,$(REGISTRY))

$(EMBEDDED_AUTOLOAD_C): payloads/autoload.elf tools/gen_embedded_autoload.py
	$(PYTHON) tools/gen_embedded_autoload.py

$(ELF): registry $(SRCS) $(wildcard include/*.h) $(INSTALLER_COMMON_HEADERS) $(EMBEDDED_AUTOLOAD_C)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(SRCS) include/file_registry.c $(LIBS)
	$(STRIP) $@

dev: page
	$(PYTHON) -m http.server 8123 --bind 127.0.0.1 --directory build/autoloader

clean:
	rm -rf $(STAGE) build/autoloader
	rm -f $(ELF) $(REGISTRY) $(EMBEDDED_AUTOLOAD_H) $(EMBEDDED_AUTOLOAD_C) \
	      include/wkali_version.h assets/param.json

.PHONY: all version print-version page registry dev clean
