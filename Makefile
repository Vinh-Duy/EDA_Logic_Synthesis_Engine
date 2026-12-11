CXX ?= c++
PYTHON ?= python3
BUILD ?= build
WARNINGS = -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow -Werror
COMMON = -std=c++17 $(WARNINGS) $(CPPFLAGS) -Isrc
CXXFLAGS ?= -O2
SANITIZERS = -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer

CORE = src/raw_circuit.cpp src/raw_circuit.hpp
HASH = src/hashed_aig.cpp src/hashed_aig.hpp
SIMPLIFIER = src/simplifier.cpp src/simplifier.hpp

BINARIES = $(BUILD)/aigtool $(BUILD)/aig-candidate $(BUILD)/aig-trial
SAN_BINARIES = $(BUILD)/aigtool-san $(BUILD)/aig-candidate-san $(BUILD)/aig-trial-san
SAN_ENV = ASAN_OPTIONS=halt_on_error=1:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1

.PHONY: all build build-sanitizers test test-unit test-cli test-optimizer test-experiments test-sanitizers test-equivalence clean help

all: build

build: $(BINARIES)

build-sanitizers: $(SAN_BINARIES)

$(BUILD)/aigtool: $(CORE) $(HASH) src/main.cpp Makefile
	mkdir -p "$(@D)"
	$(CXX) $(COMMON) $(CXXFLAGS) src/main.cpp src/raw_circuit.cpp src/hashed_aig.cpp $(LDFLAGS) -o "$@"

$(BUILD)/aig-candidate: $(CORE) $(HASH) $(SIMPLIFIER) src/candidate.cpp Makefile
	mkdir -p "$(@D)"
	$(CXX) $(COMMON) $(CXXFLAGS) src/candidate.cpp src/simplifier.cpp src/raw_circuit.cpp src/hashed_aig.cpp $(LDFLAGS) -o "$@"

$(BUILD)/aig-trial: $(CORE) $(HASH) $(SIMPLIFIER) src/trial.cpp Makefile
	mkdir -p "$(@D)"
	$(CXX) $(COMMON) $(CXXFLAGS) src/trial.cpp src/simplifier.cpp src/hashed_aig.cpp src/raw_circuit.cpp $(LDFLAGS) -o "$@"

$(BUILD)/test-raw-circuit: $(CORE) tests/test_raw_circuit.cpp Makefile
	mkdir -p "$(@D)"
	$(CXX) $(COMMON) $(CXXFLAGS) tests/test_raw_circuit.cpp src/raw_circuit.cpp $(LDFLAGS) -o "$@"

$(BUILD)/test-hashed-aig: $(CORE) $(HASH) tests/test_hashed_aig.cpp Makefile
	mkdir -p "$(@D)"
	$(CXX) $(COMMON) $(CXXFLAGS) tests/test_hashed_aig.cpp src/raw_circuit.cpp src/hashed_aig.cpp $(LDFLAGS) -o "$@"

$(BUILD)/aigtool-san: $(CORE) $(HASH) src/main.cpp Makefile
	mkdir -p "$(@D)"
	$(CXX) $(COMMON) $(SANITIZERS) src/main.cpp src/raw_circuit.cpp src/hashed_aig.cpp $(LDFLAGS) -o "$@"

$(BUILD)/aig-candidate-san: $(CORE) $(HASH) $(SIMPLIFIER) src/candidate.cpp Makefile
	mkdir -p "$(@D)"
	$(CXX) $(COMMON) $(SANITIZERS) src/candidate.cpp src/simplifier.cpp src/raw_circuit.cpp src/hashed_aig.cpp $(LDFLAGS) -o "$@"

$(BUILD)/aig-trial-san: $(CORE) $(HASH) $(SIMPLIFIER) src/trial.cpp Makefile
	mkdir -p "$(@D)"
	$(CXX) $(COMMON) $(SANITIZERS) src/trial.cpp src/simplifier.cpp src/hashed_aig.cpp src/raw_circuit.cpp $(LDFLAGS) -o "$@"

$(BUILD)/test-raw-circuit-san: $(CORE) tests/test_raw_circuit.cpp Makefile
	mkdir -p "$(@D)"
	$(CXX) $(COMMON) $(SANITIZERS) tests/test_raw_circuit.cpp src/raw_circuit.cpp $(LDFLAGS) -o "$@"

$(BUILD)/test-hashed-aig-san: $(CORE) $(HASH) tests/test_hashed_aig.cpp Makefile
	mkdir -p "$(@D)"
	$(CXX) $(COMMON) $(SANITIZERS) tests/test_hashed_aig.cpp src/raw_circuit.cpp src/hashed_aig.cpp $(LDFLAGS) -o "$@"

test-unit: $(BUILD)/test-raw-circuit $(BUILD)/test-hashed-aig
	"$(BUILD)/test-raw-circuit"
	"$(BUILD)/test-hashed-aig" tests/fixtures/sharing.aag

test-cli: $(BUILD)/aigtool
	$(PYTHON) -B tests/test_aig_cli.py "$(BUILD)/aigtool" parser semantic roundtrip
	$(PYTHON) -B tests/test_structural_hashing.py "$(BUILD)/aigtool"

test-optimizer: $(BINARIES)
	$(PYTHON) -B -m tests.test_simplification --build "$(BUILD)"
	$(PYTHON) -B -m tests.test_search --build "$(BUILD)"
	$(PYTHON) -B -m tests.test_pipeline --build "$(BUILD)"

test-experiments:
	$(PYTHON) -B -m unittest discover -s experiments/scripts

test: test-unit test-cli test-optimizer test-experiments

test-sanitizers: $(SAN_BINARIES) $(BUILD)/test-raw-circuit-san $(BUILD)/test-hashed-aig-san
	$(SAN_ENV) "$(BUILD)/test-raw-circuit-san"
	$(SAN_ENV) "$(BUILD)/test-hashed-aig-san" tests/fixtures/sharing.aag
	$(SAN_ENV) $(PYTHON) -B tests/test_aig_cli.py "$(BUILD)/aigtool-san" parser semantic roundtrip
	$(SAN_ENV) $(PYTHON) -B tests/test_structural_hashing.py "$(BUILD)/aigtool-san"
	$(SAN_ENV) $(PYTHON) -B -m tests.test_simplification --build "$(BUILD)" --suffix=-san
	$(SAN_ENV) $(PYTHON) -B -m tests.test_search --build "$(BUILD)" --suffix=-san
	$(SAN_ENV) $(PYTHON) -B -m tests.test_pipeline --build "$(BUILD)" --suffix=-san

test-equivalence: $(BINARIES)
	$(PYTHON) -B -m tests.test_equivalence --build "$(BUILD)"

clean:
	@if [ -z "$(BUILD)" ] || [ "$(BUILD)" = "/" ] || [ "$(BUILD)" = "." ]; then \
		echo "Refusing to remove unsafe BUILD='$(BUILD)'" >&2; exit 1; \
	fi
	rm -rf "$(BUILD)"

help:
	@echo "EDA Logic Synthesis Engine build targets:"
	@echo "  make                  Build native executables (aigtool, aig-candidate, aig-trial)"
	@echo "  make test             Run native unit, CLI, optimizer, and experiment tests"
	@echo "  make test-sanitizers  Build with ASan/UBSan and run native and optimizer tests"
	@echo "  make test-equivalence Run portable SAT qualification and verified B2-B5 tests"
	@echo "  make clean            Remove the local BUILD directory ($(BUILD))"
	@echo "  make help             Show this help message"
