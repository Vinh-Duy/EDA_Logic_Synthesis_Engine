#pragma once

#include "raw_circuit.hpp"

namespace eda {

// All IDs in graph() are destination-local. Entry n maps source node n to a
// positive destination literal. Neither snapshot borrows storage from the other.
class HashedAig {
public:
    static HashedAig reconstruct(const RawCircuit& raw);
    const RawCircuit& graph() const & noexcept { return graph_; }
    const std::vector<Literal>& source_map() const & noexcept { return source_map_; }
    const RawCircuit& graph() const && = delete;
    const std::vector<Literal>& source_map() const && = delete;
    void check_invariants() const;

private:
    HashedAig(std::size_t inputs, std::vector<Literal> outputs, std::vector<AndGate> gates,
              std::vector<Literal> source_map);
    RawCircuit graph_;
    std::vector<Literal> source_map_;
};

struct NodeMetrics {
    bool reachable = false;
    std::size_t depth = 0;
    std::size_t gate_pins = 0;
    std::size_t live_gate_pins = 0;
    std::size_t consumers = 0;
    std::size_t live_consumers = 0;
    std::size_t output_slots = 0;
};

struct GraphMetrics {
    std::vector<NodeMetrics> nodes; // Includes the constant and unused PIs.
    std::size_t reachable_ands = 0;
    std::size_t max_output_depth = 0;
};

GraphMetrics analyze(const RawCircuit& circuit);

}  // namespace eda
