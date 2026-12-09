#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <iosfwd>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace eda {

inline constexpr std::size_t input_limit = 4096;
inline constexpr std::size_t output_limit = 4096;
inline constexpr std::size_t and_limit = 65536;

using Literal = std::uint32_t;
using AndGate = std::array<Literal, 2>;
constexpr std::size_t node_id(Literal literal) noexcept { return literal >> 1; }
constexpr Literal positive_literal(std::size_t id) noexcept {
    return static_cast<Literal>(id) << 1;
}

enum class ErrorKind { malformed, unsupported, resource, io, allocation, internal, assignment };
std::string_view name(ErrorKind kind) noexcept;

class Error : public std::runtime_error {
public:
    Error(ErrorKind kind, std::string message, std::size_t line = 0,
          std::string_view field = {});
    const ErrorKind kind;
    const std::size_t line;
    const std::string field;
};

class RawCircuit {
public:
    RawCircuit(const RawCircuit&) = delete;
    RawCircuit& operator=(const RawCircuit&) = delete;

    std::size_t input_count() const noexcept { return inputs_; }
    const std::vector<Literal>& outputs() const noexcept { return outputs_; }
    const std::vector<AndGate>& gates() const noexcept { return gates_; }
    std::size_t reachable_and_count() const;
    std::string evaluate(std::string_view bits) const;

private:
    friend class HashedAig;
    friend RawCircuit read_aag(std::istream&);
    RawCircuit(std::size_t inputs, std::vector<Literal> outputs, std::vector<AndGate> gates);

    std::size_t inputs_;
    std::vector<Literal> outputs_;
    std::vector<AndGate> gates_;
};

RawCircuit read_aag(std::istream& input);
RawCircuit load_aag(const std::filesystem::path& path);
void save_aag(const RawCircuit& circuit, const std::filesystem::path& path);

void save_new_aag(const RawCircuit& circuit, const std::filesystem::path& path);

}  // namespace eda
