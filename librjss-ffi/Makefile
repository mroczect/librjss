CARGO    ?= cargo
CC       ?= cc
TARGET   ?= release
PROFILE  := $(if $(filter release,$(TARGET)),--release,)
TARGETDIR := $(shell $(CARGO) metadata --no-deps --format-version 1 \
              | python3 -c 'import sys,json;print(json.load(sys.stdin)["target_directory"])')

.PHONY: all test clean run

all:
	$(CARGO) build -p librjss-ffi $(PROFILE) --locked

test:
	$(CARGO) test -p librjss-ffi --locked

# This example reads JSS_BASE_URL/JSS_EMAIL/JSS_PASSWORD and performs real
# requests against the configured server. It is intentionally not part of test.
run: all
	$(CC) -std=c11 -Wall -Wextra -Werror -O2 \
	   -I include \
	   examples/hello.c \
	   $(TARGETDIR)/$(if $(filter release,$(TARGET)),release,debug)/liblibrjss_ffi.a \
	   -lpthread -ldl -lm \
	   -o hello
	./hello

clean:
	$(CARGO) clean -p librjss-ffi
	rm -f hello
