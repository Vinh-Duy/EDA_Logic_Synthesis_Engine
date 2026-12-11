// Diagnostic kernel. Registers in a proposal are separate from destination IDs.
#include "simplifier.hpp"

#include <algorithm>
#include <fstream>
#include <iostream>
#include <map>
#include <set>

using namespace eda;

namespace {
constexpr std::size_t graph_units = 512, max_steps = 64;

void check(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

struct Arena {
    simplification::Simplification graph;
    std::map<AndGate, Literal> index;
    std::size_t identities = 0;

    explicit Arena(const RawCircuit& source)
        : graph{source.input_count(), {}, source.gates(), {}, 0, {}} {
        for (std::size_t k = 0; k < graph.gates.size(); ++k) {
            const auto& pair = graph.gates[k];
            check(pair[0] >= pair[1] && pair[1] > 1 && (pair[0] >> 1) != (pair[1] >> 1),
                  "trial requires normalized B2 graph");
            check(index.emplace(pair, positive_literal(graph.inputs + k + 1)).second, "duplicate source gate");
        }
    }

    Literal join(Literal a, Literal b) {
        if (a < b) std::swap(a, b);
        if (b == 0 || b == 1 || a == b || (a ^ b) == 1) {
            ++identities;
            return b == 0 || (a ^ b) == 1 ? 0 : a;
        }
        const AndGate pair{a, b};
        auto [where, inserted] = index.emplace(pair, positive_literal(graph.inputs + graph.gates.size() + 1));
        if (inserted) graph.gates.push_back(pair);
        return where->second;
    }
};

Literal lookup(const std::vector<Literal>& mapping, Literal ref) {
    return mapping.at(node_id(ref)) ^ (ref & 1u);
}

void evaluate(const RawCircuit& src, std::istream& plan, const char* out) {
    const auto n = src.input_count(), count = src.gates().size(), end = n + count;
    check(end + src.outputs().size() <= graph_units, "trial graph budget");
    std::size_t root, steps;
    check(bool(plan >> root >> steps) && n < root && root <= end && steps <= max_steps, "invalid trial header");
    // IDs 0..root-1 denote source nodes. IDs root,root+1,... are local instruction results.
    std::vector<Literal> regs;
    for (std::size_t id = 0; id < root; ++id) regs.push_back(positive_literal(id));
    Arena arena(src);
    std::set<std::size_t> reused;
    for (std::size_t k = 0; k < steps; ++k) {
        Literal a, b;
        check(bool(plan >> a >> b), "missing instruction");
        const auto value = arena.join(lookup(regs, a), lookup(regs, b));
        if (node_id(value) > n && node_id(value) <= end) reused.insert(node_id(value));
        regs.push_back(value);
    }
    Literal result;
    std::string extra;
    check(bool(plan >> result) && !(plan >> extra), "invalid plan result");
    const auto replacement = lookup(regs, result);
    // A hash hit can reconstruct the old root. Check the actual cone, even for
    // a descendant hit, before redirecting any consumer. An exact identity is a no-op.
    std::vector<bool> depends(n+1, false);
    for (const auto& g : arena.graph.gates)
        depends.push_back(depends.size() == root || depends.at(node_id(g[0])) || depends.at(node_id(g[1])));
    if (depends.at(node_id(replacement)) && replacement != positive_literal(root)) {
        std::cout << "{\"invalid_dependency\":true}\n";
        return;
    }

    std::vector<Literal> mapping;
    for (std::size_t id = 0; id <= n; ++id) mapping.push_back(positive_literal(id));
    for (const auto& gate : src.gates()) {
        if (mapping.size() == root) mapping.push_back(replacement);
        else mapping.push_back(arena.join(lookup(mapping, gate[0]), lookup(mapping, gate[1])));
    }
    for (auto lit : src.outputs()) arena.graph.outputs.push_back(lookup(mapping, lit));
    const auto before = analyze(src);
    check(before.reachable_ands == count, "trial requires compact input");
    const auto full = arena.graph.checked_graph();
    const auto live = analyze(full);
    std::size_t lost = 0, shared = 0, retained_reuse = 0;
    for (std::size_t id = n+1; id <= end; ++id) {
        if (!live.nodes.at(id).reachable) ++lost;
        else {
            const auto& old = before.nodes.at(id);
            if (old.live_gate_pins + old.output_slots > 1) ++shared;
            if (reused.count(id)) ++retained_reuse;
        }
    }
    const auto added = live.reachable_ands - (count-lost);
    const auto compact = simplification::compact(arena.graph, live).checked_graph();
    const auto after = analyze(compact);
    check(compact.gates().size() == after.reachable_ands && after.reachable_ands == live.reachable_ands,
          "compaction changed reachable count");
    save_new_aag(compact, out);
    std::cout << "{\"allocated\":" << full.gates().size()-count << ",\"newly_reachable\":" << added
              << ",\"newly_unreachable\":" << lost << ",\"shared_retained\":" << shared
              << ",\"reused_instruction_nodes\":" << retained_reuse << ",\"identity_hits\":" << arena.identities
              << ",\"reachable_ands\":" << after.reachable_ands << ",\"output_depths\":[";
    bool comma = false;
    for (auto lit : compact.outputs()) {
        if (comma) std::cout << ',';
        std::cout << after.nodes.at(node_id(lit)).depth;
        comma = true;
    }
    std::cout << "]}\n";
}
}

int main(int argc, char** argv) try {
    check(argc == 4, "usage: aig-trial CURRENT PLAN NEW_DIAGNOSTIC");
    const auto source = load_aag(argv[1]);
    std::ifstream plan(argv[2]);
    evaluate(source, plan, argv[3]);
    return 0;
} catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 2;
}
