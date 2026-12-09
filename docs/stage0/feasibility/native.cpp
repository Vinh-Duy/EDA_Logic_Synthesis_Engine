// Stage 0 toolchain probe. This file has no synthesis implementation.
#include <array>
#include <iostream>
#include <optional>
#include <utility>

int main() {
    const std::array<std::pair<int, int>, 2> pairs{{{1, 2}, {3, 4}}};
    std::optional<int> sum{0};
    for (const auto& [left, right] : pairs) {
        *sum += left + right;
    }
    std::cout << "__cplusplus=" << __cplusplus << " sum=" << *sum << '\n';
    return *sum == 10 ? 0 : 1;
}
