# Ruki
#   make                 Build, as a regular user
#   sudo make install    Install the same files as the RPM

CARGO ?= cargo
BIN := target/release/ruki

.PHONY: all install

all:
	$(CARGO) build --release --locked -p ruki

install:
	packaging/install.sh install $(BIN)
