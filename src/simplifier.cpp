#include "simplifier.hpp"

#include <algorithm>
#include <locale>
#include <map>
#include <sstream>

namespace eda::simplification {
namespace {

constexpr Literal false_literal = 0;
constexpr Literal true_literal = 1;

Literal remap(const std::vector<Literal>& mapping, Literal source) {
    return mapping.at(node_id(source)) ^ (source & 1u);
}

std::vector<Literal> input_map(std::size_t inputs, std::size_t gates) {
    std::vector<Literal> mapping;
    mapping.reserve(1 + inputs + gates);
    for (std::size_t id = 0; id <= inputs; ++id) mapping.push_back(positive_literal(id));
    return mapping;
}

}  // namespace

RawCircuit Simplification::checked_graph() const {
    // Keep RawCircuit's construction boundary intact. Reuse its checked reader
    // for the small, bounded intermediate encoding.
    std::ostringstream data;
    data.imbue(std::locale::classic());
    data << "aag " << inputs + gates.size() << ' ' << inputs << " 0 "
         << outputs.size() << ' ' << gates.size() << '\n';
    for (std::size_t id = 1; id <= inputs; ++id) data << positive_literal(id) << '\n';
    for (const auto slot : outputs) data << slot << '\n';
    for (std::size_t k = 0; k < gates.size(); ++k) {
        data << positive_literal(inputs + k + 1) << ' ' << gates[k][0] << ' ' << gates[k][1] << '\n';
    }
    if (!data) throw Error(ErrorKind::io, "cannot encode optimizer records");
    std::istringstream input(data.str());
    return read_aag(input);
}

Simplification simplify(const RawCircuit& b1, const GraphMetrics& b1_metrics) {
    const auto inputs = b1.input_count();
    Simplification result{inputs, {}, {}, {}, 0, {}};
    auto mapping = input_map(inputs, b1.gates().size());
    result.has_reachable_origin.resize(inputs + 1);
    std::map<AndGate, Literal> index;
    for (const auto& operands : b1.gates()) {
        auto high = remap(mapping, operands[0]);
        auto low = remap(mapping, operands[1]);
        if (high < low) std::swap(high, low);
        Literal replacement;
        if (low == false_literal) {
            replacement = false_literal;
            ++result.rules[0];
        } else if (low == true_literal) {
            replacement = high;
            ++result.rules[1];
        } else if (high == low) {
            replacement = high;
            ++result.rules[2];
        } else if ((high ^ low) == 1u) {
            replacement = false_literal;
            ++result.rules[3];
        } else {
            const AndGate key{high, low};
            const auto next = positive_literal(inputs + result.gates.size() + 1);
            const auto [entry, inserted] = index.emplace(key, next);
            if (inserted) {
                result.gates.push_back(key);
                result.has_reachable_origin.push_back(false);
            } else {
                ++result.coalesced;
            }
            replacement = entry->second;
        }
        if (b1_metrics.nodes.at(mapping.size()).reachable) {
            result.has_reachable_origin.at(node_id(replacement)) = true;
        }
        mapping.push_back(replacement);
    }
    for (auto slot : b1.outputs()) result.outputs.push_back(remap(mapping, slot));
    return result;
}

Simplification compact(const Simplification& source, const GraphMetrics& source_metrics) {
    const auto inputs = source.inputs;
    Simplification result{inputs, {}, {}, {}, 0, {}};
    auto mapping = input_map(inputs, source.gates.size());
    // Out of range for every admitted literal. Any attempt to remap a dead
    // node consequently produces an invalid graph and fails the checked read.
    constexpr Literal removed = UINT32_MAX;
    for (std::size_t k = 0; k < source.gates.size(); ++k) {
        if (!source_metrics.nodes.at(inputs + k + 1).reachable) {
            mapping.push_back(removed);
            continue;
        }
        const auto& gate = source.gates[k];
        const auto left = remap(mapping, gate[0]);
        const auto right = remap(mapping, gate[1]);
        mapping.push_back(positive_literal(inputs + result.gates.size() + 1));
        result.gates.push_back({left, right});
    }
    for (auto slot : source.outputs) result.outputs.push_back(remap(mapping, slot));
    return result;
}

}  // namespace eda::simplification
