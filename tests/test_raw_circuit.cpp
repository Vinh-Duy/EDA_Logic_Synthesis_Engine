#include "raw_circuit.hpp"

#include <exception>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <type_traits>
#include <utility>

namespace {

void require(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

void snapshot() {
    static_assert(!std::is_default_constructible_v<eda::RawCircuit>);
    static_assert(!std::is_move_constructible_v<eda::RawCircuit>);
    static_assert(!std::is_copy_assignable_v<eda::RawCircuit>);
    std::istringstream input("aag 4 1 0 4 3\n2\n4\n7\n4\n1\n4 2 1\n6 2 1\n8 0 1\n");
    const auto circuit = eda::read_aag(input);
    require(circuit.input_count() == 1, "input count");
    require(circuit.outputs() == std::vector<eda::Literal>{4, 7, 4, 1}, "slot identity");
    require(circuit.gates() == std::vector<eda::AndGate>{{2, 1}, {2, 1}, {0, 1}}, "raw gate records");
    require(circuit.reachable_and_count() == 2, "reachability counts distinct live definitions");
    require(circuit.evaluate("0") == "0101" && circuit.evaluate("1") == "1011", "polarity and aliases");
}

void diagnostics() {
    std::istringstream input("aag 1 1 0 1 0\n2\n4\n");
    try {
        (void)eda::read_aag(input);
    } catch (const eda::Error& error) {
        require(error.kind == eda::ErrorKind::malformed && error.line == 3 && error.field == "output",
                "structured line and field");
        return;
    }
    throw std::runtime_error("invalid output accepted");
}

void stream_failure() {
    std::istringstream stream;
    stream.setstate(std::ios::badbit);
    try {
        (void)eda::read_aag(stream);
    } catch (const eda::Error& error) {
        require(error.kind == eda::ErrorKind::io, "stream failure classification");
        return;
    }
    throw std::runtime_error("bad stream accepted");
}

}  // namespace

int main() try {
    const std::pair<const char*, void (*)()> checks[] = {
        {"snapshot", snapshot}, {"diagnostics", diagnostics}, {"stream-failure", stream_failure}
    };
    std::cout << "{\"group\":\"unit\",\"checks\":[";
    const char* delimiter = "";
    for (const auto& [name, check] : checks) {
        check();
        std::cout << delimiter << "{\"name\":\"" << name << "\"}";
        delimiter = ",";
    }
    std::cout << "]}\n";
    return 0;
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
