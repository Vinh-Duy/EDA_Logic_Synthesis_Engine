#include "hashed_aig.hpp"

#include <algorithm>
#include <unordered_map>
#include <utility>

namespace eda {
namespace {

void invariant(bool condition, const char* reason) {
    if (!condition) throw Error(ErrorKind::internal, reason, 0, "hashed graph");
}

AndGate normalized(Literal left, Literal right) {
    if (left < right) std::swap(left, right);
    return {left, right};
}

struct PairHash {
    std::size_t operator()(const AndGate& key) const noexcept {
        // Mix both halves of the packed key before bucket reduction (MurmurHash3 fmix64).
        std::uint64_t bits = (std::uint64_t{key[0]} << 32) | key[1];
        bits ^= bits >> 33;
        bits *= UINT64_C(0xff51afd7ed558ccd);
        bits ^= bits >> 33;
        bits *= UINT64_C(0xc4ceb9fe1a85ec53);
        return static_cast<std::size_t>(bits ^ (bits >> 33));
    }
};

Literal translate(const std::vector<Literal>& mapping, Literal source) {
    invariant(node_id(source) < mapping.size(), "reference has no source mapping");
    return mapping[node_id(source)] ^ (source & 1u);
}

}  // namespace

HashedAig::HashedAig(std::size_t inputs, std::vector<Literal> outputs, std::vector<AndGate> gates,
                     std::vector<Literal> source_map)
    : graph_(inputs, std::move(outputs), std::move(gates)), source_map_(std::move(source_map)) {}

HashedAig HashedAig::reconstruct(const RawCircuit& raw) {
    const auto inputs = raw.input_count();
    std::vector<Literal> mapping;
    mapping.reserve(1 + inputs + raw.gates().size());
    for (std::size_t id = 0; id <= inputs; ++id) mapping.push_back(positive_literal(id));

    std::unordered_map<AndGate, Literal, PairHash> index;
    std::vector<AndGate> gates;
    for (const auto& operands : raw.gates()) {
        const auto key = normalized(translate(mapping, operands[0]), translate(mapping, operands[1]));
        const auto next = positive_literal(inputs + gates.size() + 1);
        const auto [entry, inserted] = index.emplace(key, next);
        if (inserted) gates.push_back(key);
        mapping.push_back(entry->second);
    }
    invariant(index.size() == gates.size(), "key/record count mismatch");
    for (std::size_t k = 0; k < gates.size(); ++k) {
        const auto found = index.find(gates[k]);
        invariant(found != index.end() && found->second == positive_literal(inputs + k + 1),
                  "key/record identity mismatch");
    }
    std::vector<Literal> outputs;
    outputs.reserve(raw.outputs().size());
    for (auto slot : raw.outputs()) outputs.push_back(translate(mapping, slot));
    return HashedAig(inputs, std::move(outputs), std::move(gates), std::move(mapping));
}

void HashedAig::check_invariants() const {
    const auto inputs = graph_.input_count();
    const auto& gates = graph_.gates();
    const auto& outputs = graph_.outputs();
    invariant(inputs <= input_limit && !outputs.empty() && outputs.size() <= output_limit &&
              gates.size() <= and_limit, "graph exceeds admitted bounds");
    const auto last = inputs + gates.size();
    invariant(source_map_.size() > last && source_map_.size() <= inputs + and_limit + 1,
              "invalid translation size");
    for (std::size_t id = 0; id <= inputs; ++id) {
        invariant(source_map_[id] == positive_literal(id), "constant or input remapped");
    }
    // First occurrence of each new key allocated the next dense gate ID.
    std::size_t highest = inputs;
    for (std::size_t id = inputs + 1; id < source_map_.size(); ++id) {
        auto literal = source_map_[id];
        auto target = node_id(literal);
        invariant(!(literal & 1u) && target > inputs && target <= last && target <= highest + 1,
                  "invalid gate translation");
        highest = std::max(highest, target);
    }
    invariant(highest == last, "destination lacks a source");
    for (std::size_t k = 0; k < gates.size(); ++k) {
        const auto& pair = gates[k];
        invariant(pair[0] >= pair[1], "non-normalized fanins");
        invariant(node_id(pair[0]) < inputs + k + 1, "non-earlier fanin");
    }
    auto keys = gates;
    std::sort(keys.begin(), keys.end());
    invariant(std::adjacent_find(keys.begin(), keys.end()) == keys.end(), "duplicate key");
    for (auto slot : outputs) invariant(node_id(slot) <= last, "undefined output");
}

GraphMetrics analyze(const RawCircuit& circuit) {
    const auto inputs = circuit.input_count();
    const auto& gates = circuit.gates();
    GraphMetrics result;
    result.nodes.resize(1 + inputs + gates.size());
    for (auto slot : circuit.outputs()) {
        auto& node = result.nodes[node_id(slot)];
        node.reachable = true;
        ++node.output_slots;
    }
    for (auto k = gates.size(); k > 0; --k) {
        const bool live = result.nodes[inputs + k].reachable;
        if (live) ++result.reachable_ands;
        const auto& pins = gates[k - 1];
        for (std::size_t pin = 0; pin < pins.size(); ++pin) {
            auto id = node_id(pins[pin]);
            auto& source = result.nodes[id];
            ++source.gate_pins;
            if (live) {
                source.reachable = true;
                ++source.live_gate_pins;
            }
            if (pin == 0 || id != node_id(pins[0])) {
                ++source.consumers;
                if (live) ++source.live_consumers;
            }
        }
    }
    for (std::size_t k = 0; k < gates.size(); ++k) {
        const auto& pins = gates[k];
        result.nodes[inputs + k + 1].depth = 1 + std::max(result.nodes[node_id(pins[0])].depth,
                                                          result.nodes[node_id(pins[1])].depth);
    }
    for (auto slot : circuit.outputs()) {
        result.max_output_depth = std::max(result.max_output_depth, result.nodes[node_id(slot)].depth);
    }
    return result;
}

}  // namespace eda
