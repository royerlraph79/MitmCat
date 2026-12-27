# Builds mitmcat-trust.dylib for arm64 iOS. No developer certificate and no
# theos required — just the Xcode command-line tools.
#
#   make            # build build/mitmcat-trust.dylib (ad-hoc signed)
#   make noop       # build build/mitmcat-trust-noop.dylib (does nothing at load)
#   make clean
#
# Inject it into the app you are inspecting with your own tool (e.g. cyan),
# then re-sign the app (e.g. Feather). See README.md.
#
# The noop build is byte-compatible as a load target but its constructor
# returns immediately: inject it to tell a dylib-logic crash from an
# injection/re-sign crash. See README "Diagnosing a crash".

SDK      := $(shell xcrun --sdk iphoneos --show-sdk-path)
CC       := $(shell xcrun --sdk iphoneos -f clang)
CODESIGN := $(shell xcrun -f codesign)

MIN      := 14.0
ARCH     := arm64
OUT      := build/mitmcat-trust.dylib
NOOP_OUT := build/mitmcat-trust-noop.dylib
INSTALL  := @rpath/mitmcat-trust.dylib
NOOP_INSTALL := @rpath/mitmcat-trust-noop.dylib

CFLAGS  := -arch $(ARCH) -isysroot $(SDK) -miphoneos-version-min=$(MIN) \
           -fobjc-arc -Wall -Wextra -O2 -fvisibility=hidden
LDFLAGS := -dynamiclib -install_name $(INSTALL) \
           -framework CoreFoundation -framework CFNetwork \
           -Wl,-undefined,dynamic_lookup

SRC := mitmcat_trust.c fishhook.c

$(OUT): $(SRC) fishhook.h
	@mkdir -p build
	$(CC) $(CFLAGS) $(SRC) $(LDFLAGS) -o $(OUT)
	$(CODESIGN) -f -s - $(OUT)
	@echo "Built $(OUT)"

noop: $(NOOP_OUT)

$(NOOP_OUT): $(SRC) fishhook.h
	@mkdir -p build
	$(CC) $(CFLAGS) -DMITMCAT_NOOP $(SRC) -dynamiclib \
	    -install_name $(NOOP_INSTALL) \
	    -framework CoreFoundation -framework CFNetwork \
	    -Wl,-undefined,dynamic_lookup -o $(NOOP_OUT)
	$(CODESIGN) -f -s - $(NOOP_OUT)
	@echo "Built $(NOOP_OUT)"

clean:
	rm -rf build

.PHONY: clean noop
