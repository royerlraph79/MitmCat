# Builds mitmcat-trust.dylib for arm64 iOS. No developer certificate and no
# theos required — just the Xcode command-line tools.
#
#   make            # build build/mitmcat-trust.dylib (ad-hoc signed)
#   make clean
#
# Inject it into the app you are inspecting with your own tool (e.g. cyan),
# then re-sign the app (e.g. Feather). See README.md.

SDK      := $(shell xcrun --sdk iphoneos --show-sdk-path)
CC       := $(shell xcrun --sdk iphoneos -f clang)
CODESIGN := $(shell xcrun -f codesign)

MIN      := 14.0
ARCH     := arm64
OUT      := build/mitmcat-trust.dylib
INSTALL  := @rpath/mitmcat-trust.dylib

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

clean:
	rm -rf build

.PHONY: clean
