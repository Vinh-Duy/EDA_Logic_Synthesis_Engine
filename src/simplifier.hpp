#pragma once

#include "hashed_aig.hpp"

namespace eda::simplification {

struct Simplification {
    std::size_t inputs;
    std::vector<Literal> outputs;
    std::vector<AndGate> gates;

    // One count per B1 declaration where the corresponding rule won.
    std::array<std::size_t, 4> rules{};
    std::size_t coalesced = 0;
    std::vector<bool> has_reachable_origin;  // Indexed by destination node ID.

    RawCircuit checked_graph() const;
};

Simplification simplify(const RawCircuit& b1, const GraphMetrics& b1_metrics);
Simplification compact(const Simplification& source, const GraphMetrics& source_metrics);

}  // namespace eda::simplification
