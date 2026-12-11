#include "hashed_aig.hpp"

#include <algorithm>
#include <iostream>
#include <set>
#include <sstream>
#include <type_traits>
#include <utility>

namespace {

using eda::Literal;

void expect(bool value, const char* reason) {
    if (!value) throw std::runtime_error(reason);
}

// Small graphs only. Follow explicit worklists from outputs. Count uses by
// gathering each node's actual consumers into sets, independently of analysis.
void recount(const eda::RawCircuit& graph) {
    const auto inputs = graph.input_count();
    const auto& gates = graph.gates();
    auto measured = eda::analyze(graph);
    std::set<std::size_t> live;
    auto work = graph.outputs();
    while (!work.empty()) {
        auto id = eda::node_id(work.back());
        work.pop_back();
        if (!live.insert(id).second || id <= inputs) continue;
        const auto& pair = gates.at(id - inputs - 1);
        work.insert(work.end(), pair.begin(), pair.end());
    }
    std::size_t total_live = 0;
    for (std::size_t id = 0; id <= inputs + gates.size(); ++id) {
        const auto& node = measured.nodes.at(id);
        std::size_t pins = 0, live_pins = 0, slots = 0;
        std::set<std::size_t> consumers, live_consumers;
        for (auto slot : graph.outputs()) slots += eda::node_id(slot) == id;
        for (std::size_t k = 0; k < gates.size(); ++k) {
            auto parent = inputs + k + 1;
            for (auto pin : gates[k]) {
                if (eda::node_id(pin) != id) continue;
                ++pins;
                consumers.insert(parent);
                if (live.count(parent)) {
                    ++live_pins;
                    live_consumers.insert(parent);
                }
            }
        }
        expect(node.gate_pins == pins && node.live_gate_pins == live_pins, "pin recount");
        expect(node.consumers == consumers.size() && node.live_consumers == live_consumers.size(),
               "distinct consumer recount");
        expect(node.output_slots == slots && node.reachable == bool(live.count(id)), "output/live recount");
        total_live += id > inputs && live.count(id);
    }
    expect(measured.reachable_ands == total_live && graph.reachable_and_count() == total_live, "live AND count");
}

void mixed(const eda::RawCircuit& raw) {
    const auto gates_before = raw.gates();
    const auto slots_before = raw.outputs();
    const auto hashed = eda::HashedAig::reconstruct(raw);
    hashed.check_invariants();
    const auto& graph = hashed.graph();
    const std::vector<Literal> mapping{0,2,4,6,8,8,8,10,12,14,16,16,18,20,22,24,26,28,30,32};
    expect(hashed.source_map() == mapping, "nested many-to-one correspondence");
    expect(graph.outputs() == std::vector<Literal>{8,9,8,10,12,14,16,17,18,20,22,24,26,28,1,0,9},
           "ordered translated outputs");
    const std::vector<eda::AndGate> keys{{4,2},{5,2},{4,3},{5,3},{11,9},{13,9},{19,17},
                                          {8,8},{9,8},{8,0},{8,1},{14,8},{30,1}};
    expect(graph.gates() == keys, "complete phase-sensitive keys and dead suffix");
    expect(raw.gates() == gates_before && raw.outputs() == slots_before && raw.input_count() == 3,
           "baseline changed during reconstruction");
    std::cout << "source map, normalized keys and raw preservation\n";
    recount(raw);
    recount(graph);
    const auto stats = eda::analyze(graph);
    const auto raw_stats = eda::analyze(raw);
    const std::vector<std::size_t> depths{0,0,0,0,1,1,1,1,2,2,3,2,2,2,2,2,3};
    for (std::size_t id = 0; id < depths.size(); ++id) expect(stats.nodes.at(id).depth == depths[id], "depth");
    for (std::size_t id = 0; id < mapping.size(); ++id)
        expect(raw_stats.nodes.at(id).depth == stats.nodes.at(eda::node_id(mapping[id])).depth, "mapped depth");
    expect(stats.max_output_depth == 3 && !stats.nodes.at(3).reachable, "depth/unused PI");
    std::cout << "independent per-node references, reachability and depths\n";
}

template<class T, class = void> struct borrows_temporary_graph : std::false_type {};
template<class T> struct borrows_temporary_graph<T, std::void_t<decltype(std::declval<T>().graph())>>
    : std::true_type {};
template<class T, class = void> struct borrows_temporary_map : std::false_type {};
template<class T> struct borrows_temporary_map<T, std::void_t<decltype(std::declval<T>().source_map())>>
    : std::true_type {};

eda::HashedAig escaped_snapshot() {
    std::istringstream source("aag 3 1 0 1 2\n2\n6\n4 1 2\n6 2 1\n");
    return eda::HashedAig::reconstruct(eda::read_aag(source));
}

}  // namespace

int main(int argc, char** argv) try {
    static_assert(!std::is_default_constructible_v<eda::HashedAig>);
    static_assert(!std::is_copy_assignable_v<eda::HashedAig>);
    static_assert(!std::is_move_constructible_v<eda::HashedAig>);
    static_assert(std::is_same_v<decltype(std::declval<const eda::HashedAig&>().graph()), const eda::RawCircuit&>);
    static_assert(!borrows_temporary_graph<eda::HashedAig>::value);
    static_assert(!borrows_temporary_map<eda::HashedAig>::value);
    if (argc != 2) throw std::runtime_error("expected sharing fixture");
    mixed(eda::load_aag(argv[1]));
    const auto standalone = escaped_snapshot();
    standalone.check_invariants();
    expect(standalone.graph().evaluate("1") == "1" && standalone.graph().gates().size() == 1 &&
           standalone.source_map() == std::vector<Literal>{0,2,4,4}, "source lifetime and live/dead merge");
    std::cout << "independent lifetime and live/dead merge\n";
    std::istringstream input("aag 3 0 0 1 3\n1\n2 0 1\n4 2 1\n6 4 1\n");
    const auto dead = eda::HashedAig::reconstruct(eda::read_aag(input));
    dead.check_invariants();
    const auto stats = eda::analyze(dead.graph());
    expect(stats.nodes.back().depth == 3 && stats.reachable_ands == 0 &&
           stats.max_output_depth == 0 && stats.nodes[0].reachable, "dead cone affected output depth");
    recount(dead.graph());
    std::cout << "deep dead cone and constant-only output depth\n";
    return 0;
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
