CXX ?= c++
PYTHON ?= python3
BUILD ?= build
WARNINGS = -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow -Werror
COMMON = -std=c++17 $(WARNINGS) $(CPPFLAGS) -Isrc
CXXFLAGS ?= -O2
SANITIZERS = -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
CORE = src/raw_circuit.cpp src/raw_circuit.hpp
HASH = src/hashed_aig.cpp src/hashed_aig.hpp

.PHONY: all build unit parser semantic roundtrip test oracle sanitize acceptance
all: build
build: $(BUILD)/aigtool

$(BUILD)/aigtool: $(CORE) $(HASH) src/main.cpp Makefile
	mkdir -p "$(@D)"
	$(CXX) $(COMMON) $(CXXFLAGS) src/main.cpp src/raw_circuit.cpp src/hashed_aig.cpp $(LDFLAGS) -o "$@"

$(BUILD)/unit: $(CORE) tests/unit.cpp Makefile
	mkdir -p "$(@D)"
	$(CXX) $(COMMON) $(CXXFLAGS) tests/unit.cpp src/raw_circuit.cpp $(LDFLAGS) -o "$@"

$(BUILD)/aigtool-san: $(CORE) $(HASH) src/main.cpp Makefile
	mkdir -p "$(@D)"
	$(CXX) $(COMMON) $(SANITIZERS) src/main.cpp src/raw_circuit.cpp src/hashed_aig.cpp $(LDFLAGS) -o "$@"

$(BUILD)/unit-san: $(CORE) tests/unit.cpp Makefile
	mkdir -p "$(@D)"
	$(CXX) $(COMMON) $(SANITIZERS) tests/unit.cpp src/raw_circuit.cpp $(LDFLAGS) -o "$@"

unit: $(BUILD)/unit
	"$(BUILD)/unit"

parser semantic roundtrip: $(BUILD)/aigtool
	$(PYTHON) -B tests/check.py "$(BUILD)/aigtool" "$@"

test: unit parser semantic roundtrip

oracle: build
	$(PYTHON) -B verification/qualify.py "$(BUILD)/aigtool"

sanitize: $(BUILD)/unit-san $(BUILD)/aigtool-san
	"$(BUILD)/unit-san"
	$(PYTHON) -B tests/check.py "$(BUILD)/aigtool-san" parser semantic roundtrip

acceptance:
	$(PYTHON) -B verification/accept.py --make "$(MAKE)" --build "$(BUILD)" --cxx "$(CXX)" --python "$(PYTHON)"

$(BUILD)/graph-unit: $(CORE) $(HASH) tests/stage2/unit.cpp Makefile
	mkdir -p "$(@D)"
	$(CXX) $(COMMON) $(CXXFLAGS) tests/stage2/unit.cpp src/raw_circuit.cpp src/hashed_aig.cpp $(LDFLAGS) -o "$@"

$(BUILD)/graph-unit-san: $(CORE) $(HASH) tests/stage2/unit.cpp Makefile
	mkdir -p "$(@D)"
	$(CXX) $(COMMON) $(SANITIZERS) tests/stage2/unit.cpp src/raw_circuit.cpp src/hashed_aig.cpp $(LDFLAGS) -o "$@"

.PHONY: test-stage2 sanitize-stage2 acceptance-stage2
test-stage2: $(BUILD)/graph-unit $(BUILD)/aigtool
	"$(BUILD)/graph-unit" tests/stage2/sharing.aag
	$(PYTHON) -B tests/stage2/check_graph.py "$(BUILD)/aigtool"

sanitize-stage2: $(BUILD)/graph-unit-san $(BUILD)/aigtool-san
	"$(BUILD)/graph-unit-san" tests/stage2/sharing.aag
	$(PYTHON) -B tests/stage2/check_graph.py "$(BUILD)/aigtool-san"

acceptance-stage2:
	$(PYTHON) -B verification/stage2/accept.py --make "$(MAKE)" --build "$(BUILD)" --cxx "$(CXX)" --python "$(PYTHON)"

.PHONY: verify-stage2
verify-stage2:
	$(PYTHON) -B verification/stage2/accept.py --audit-package
