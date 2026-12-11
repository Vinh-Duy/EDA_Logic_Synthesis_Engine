#include "simplifier.hpp"

#include <iostream>
#include <string_view>

namespace {

void metrics(const eda::RawCircuit& graph, const eda::GraphMetrics& stats) {
    std::cout << "{\"inputs\":" << graph.input_count() << ",\"outputs\":" << graph.outputs().size()
              << ",\"defined_ands\":" << graph.gates().size() << ",\"reachable_ands\":" << stats.reachable_ands
              << ",\"max_output_depth\":" << stats.max_output_depth << ",\"output_depths\":[";
    bool comma = false;
    for (auto slot : graph.outputs()) {
        if (comma) std::cout << ',';
        std::cout << stats.nodes.at(eda::node_id(slot)).depth;
        comma = true;
    }
    std::cout << "]}";
}

}  // namespace

int main(int argc, char** argv) try {
    const bool keep_dead = argc == 4 && std::string_view(argv[3]) == "--keep-dead";
    if (argc != 3 && !keep_dead) {
        std::cerr << "usage: aig-candidate ORIGINAL NEW_CANDIDATE [--keep-dead] (UNVERIFIED)\n";
        return 2;
    }
    const auto raw = eda::load_aag(argv[1]);
    const auto b1 = eda::HashedAig::reconstruct(raw);
    b1.check_invariants();
    const auto raw_stats = eda::analyze(raw);
    const auto b1_stats = eda::analyze(b1.graph());
    const auto simplified = eda::simplification::simplify(b1.graph(), b1_stats);
    const auto pre = simplified.checked_graph();
    const auto pre_stats = eda::analyze(pre);
    const auto compacted = eda::simplification::compact(simplified, pre_stats).checked_graph();
    const auto post_stats = eda::analyze(compacted);
    eda::save_new_aag(keep_dead ? pre : compacted, argv[2]);

    std::size_t original_dead_origins = 0;
    std::size_t newly_dead = 0;
    for (std::size_t k = 0; k < pre.gates().size(); ++k) {
        const auto id = pre.input_count() + k + 1;
        if (!pre_stats.nodes[id].reachable) {
            if (simplified.has_reachable_origin[id]) ++newly_dead;
            else ++original_dead_origins;
        }
    }
    const auto b0_dead = raw.gates().size() - raw_stats.reachable_ands;
    const auto b1_dead = b1.graph().gates().size() - b1_stats.reachable_ands;

    std::cout << "{\"status\":\"UNVERIFIED\",\"emitted\":\"" << (keep_dead ? "b2_pre_cleanup" : "b2")
              << "\",\"b0\":";
    metrics(raw, raw_stats);
    std::cout << ",\"b1\":";
    metrics(b1.graph(), b1_stats);
    std::cout << ",\"b2_pre_cleanup\":";
    metrics(pre, pre_stats);
    std::cout << ",\"b2\":";
    metrics(compacted, post_stats);
    std::cout << ",\"rules\":{\"R1\":" << simplified.rules[0] << ",\"R2\":" << simplified.rules[1]
              << ",\"R3\":" << simplified.rules[2] << ",\"R4\":" << simplified.rules[3]
              << "},\"b1_dead_coalesced\":" << b0_dead - b1_dead
              << ",\"b2_keys_coalesced\":" << simplified.coalesced
              << ",\"cleanup\":{\"removed\":" << pre.gates().size() - compacted.gates().size()
              << ",\"dead_only_origins\":" << original_dead_origins << ",\"newly_dead\":" << newly_dead << "}}\n";
    std::cout.flush();
    return std::cout ? 0 : 6;
} catch (const eda::Error& error) {
    std::cerr << eda::name(error.kind) << ": " << error.what() << '\n';
    switch (error.kind) {
        case eda::ErrorKind::malformed: return 3;
        case eda::ErrorKind::unsupported: return 4;
        case eda::ErrorKind::resource: return 5;
        case eda::ErrorKind::io: return 6;
        default: return 7;
    }
} catch (const std::exception& error) {
    std::cerr << "internal: " << error.what() << '\n';
    return 7;
}
