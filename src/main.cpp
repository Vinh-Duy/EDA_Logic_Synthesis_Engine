#include "hashed_aig.hpp"

#include <iostream>
#include <string_view>

namespace {

int usage() {
    std::cerr << "usage: aigtool validate FILE | inspect FILE | eval FILE BITS | serialize FILE OUTPUT | hash FILE NEW_OUTPUT | inspect-hash FILE\n";
    return 2;
}

int exit_code(eda::ErrorKind kind) {
    switch (kind) {
        case eda::ErrorKind::assignment: return 2;
        case eda::ErrorKind::malformed: return 3;
        case eda::ErrorKind::unsupported: return 4;
        case eda::ErrorKind::resource: return 5;
        case eda::ErrorKind::io: return 6;
        case eda::ErrorKind::allocation:
        case eda::ErrorKind::internal: return 7;
    }
    return 7;
}

}  // namespace

int main(int argc, char** argv) try {
    const std::string_view command = argc >= 2 ? argv[1] : "";
    const bool read_only = command == "validate" || command == "inspect" || command == "inspect-hash";
    if (read_only ? argc != 3 : (command != "eval" && command != "serialize" && command != "hash") || argc != 4) {
        return usage();
    }
    const auto circuit = eda::load_aag(argv[2]);
    if (command == "validate") {
        std::cout << "valid\n";
    } else if (command == "inspect") {
        std::cout << "inputs=" << circuit.input_count() << '\n'
                  << "outputs=" << circuit.outputs().size() << '\n'
                  << "defined_ands=" << circuit.gates().size() << '\n'
                  << "reachable_ands=" << circuit.reachable_and_count() << '\n';
    } else if (command == "hash" || command == "inspect-hash") {
        const auto hashed = eda::HashedAig::reconstruct(circuit);
        if (command == "hash") {
            eda::save_new_aag(hashed.graph(), argv[3]);
        } else {
            hashed.check_invariants();
            const auto report = [](std::string_view arm, const eda::RawCircuit& graph) {
                const auto metrics = eda::analyze(graph);
                std::cout << arm << " inputs=" << graph.input_count() << " outputs=" << graph.outputs().size()
                          << " defined_ands=" << graph.gates().size() << " reachable_ands=" << metrics.reachable_ands
                          << " unreachable_ands=" << graph.gates().size() - metrics.reachable_ands
                          << " max_output_depth=" << metrics.max_output_depth << '\n';
            };
            report("raw", circuit);
            report("hashed", hashed.graph());
        }
    } else if (command == "eval") {
        std::cout << circuit.evaluate(argv[3]) << '\n';
    } else {
        eda::save_aag(circuit, argv[3]);
    }
    std::cout.flush();
    if (!std::cout) throw eda::Error(eda::ErrorKind::io, "stdout write failed");
    return 0;
} catch (const eda::Error& error) {
    std::cerr << eda::name(error.kind);
    if (error.line != 0) std::cerr << " line " << error.line;
    if (!error.field.empty()) std::cerr << " [" << error.field << ']';
    std::cerr << ": " << error.what() << '\n';
    return exit_code(error.kind);
} catch (const std::bad_alloc&) {
    std::cerr << "allocation: memory exhausted\n";
    return 7;
} catch (const std::exception& error) {
    std::cerr << "internal: " << error.what() << '\n';
    return 7;
}
