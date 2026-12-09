# Isolated Stage 0 probe. BUILD is a fresh, existing scratch directory.
probe:
	"$(CXX)" -std=c++17 -Wall -Wextra -Werror native.cpp -o "$(BUILD)/native17"
	"$(BUILD)/native17"
.PHONY: probe
