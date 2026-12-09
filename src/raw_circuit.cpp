#include "raw_circuit.hpp"

#include <charconv>
#include <chrono>
#include <fstream>
#include <limits>
#include <locale>
#include <system_error>
#include <utility>

namespace eda {
namespace {

constexpr std::size_t byte_limit = 8 * 1024 * 1024;
constexpr std::size_t line_limit = 128;
constexpr std::size_t variable_limit = input_limit + and_limit;
static_assert(variable_limit <= (std::numeric_limits<Literal>::max() - 1) / 2);
static_assert(and_limit < std::numeric_limits<std::int32_t>::max());
// All allocation counts below are capped before use. size_t must fit their byte products.
static_assert(and_limit <= std::numeric_limits<std::size_t>::max() / sizeof(AndGate));
static_assert(variable_limit + 1 <= std::numeric_limits<std::size_t>::max() / sizeof(std::int32_t));

class Records {
public:
    explicit Records(std::istream& input) : input_(input) {}

    bool next() {
        ++line;
        length_ = 0;
        for (;;) {
            const int ch = input_.get();
            if (ch == std::char_traits<char>::eof()) {
                if (input_.bad() || !input_.eof()) fail(ErrorKind::io, "read failed");
                if (length_ != 0) fail(ErrorKind::malformed, "missing final LF");
                return false;
            }
            if (++bytes_ > byte_limit || (ch != '\n' && length_ == line_limit - 1)) {
                fail(ErrorKind::resource, "file or record exceeds byte limit");
            }
            if (ch == '\n') return true;
            if (ch < ' ' || ch > '~') fail(ErrorKind::malformed, "expected printable ASCII and LF");
            buffer_[length_++] = static_cast<char>(ch);
        }
    }

    std::string_view contents() const { return {buffer_.data(), length_}; }

    void require(std::string_view field) {
        if (!next()) fail(ErrorKind::malformed, "missing record", field);
    }

    [[noreturn]] void fail(ErrorKind kind, std::string message, std::string_view field = {}) const {
        throw Error(kind, std::move(message), line, field);
    }

    std::size_t line = 0;

private:
    std::istream& input_;
    std::array<char, line_limit> buffer_{};
    std::size_t length_ = 0;
    std::size_t bytes_ = 0;
};

class Tokens {
public:
    explicit Tokens(const Records& record) : record_(record), rest_(record.contents()) {}

    std::string_view take() {
        if (rest_.empty()) record_.fail(ErrorKind::malformed, "missing token or extra space");
        const auto space = rest_.find(' ');
        const auto token = rest_.substr(0, space);
        if (token.empty() || space == rest_.size() - 1) {
            record_.fail(ErrorKind::malformed, "expected exactly one space between tokens");
        }
        rest_.remove_prefix(space == std::string_view::npos ? token.size() : space + 1);
        return token;
    }

    std::uint64_t number(std::string_view field) {
        const auto token = take();
        if (token.size() > 1 && token.front() == '0') {
            record_.fail(ErrorKind::malformed, "leading zero", field);
        }
        for (const char digit : token) {
            if (digit < '0' || digit > '9') {
                record_.fail(ErrorKind::malformed, "expected unsigned ASCII decimal", field);
            }
        }
        std::uint64_t value = 0;
        const auto result = std::from_chars(token.data(), token.data() + token.size(), value);
        if (result.ec == std::errc::result_out_of_range) {
            record_.fail(ErrorKind::resource, "decimal exceeds uint64 range", field);
        }
        if (result.ec != std::errc{}) record_.fail(ErrorKind::internal, "decimal conversion failed", field);
        return value;
    }

    bool more() const { return !rest_.empty(); }
    void end() const {
        if (more()) record_.fail(ErrorKind::malformed, "extra token");
    }

private:
    const Records& record_;
    std::string_view rest_;
};

struct Header {
    std::size_t variables;
    std::size_t inputs;
    std::size_t outputs;
    std::size_t gates;
};

Header read_header(Records& record) {
    record.require("header");
    Tokens tokens(record);
    const auto kind = tokens.take();
    if (kind == "aig") record.fail(ErrorKind::unsupported, "binary AIGER", "identifier");
    if (kind != "aag") record.fail(ErrorKind::malformed, "expected aag identifier", "identifier");
    const auto variables = tokens.number("M");
    const auto inputs = tokens.number("I");
    const auto latches = tokens.number("L");
    const auto outputs = tokens.number("O");
    const auto gates = tokens.number("A");
    if (tokens.more()) {
        std::size_t properties = 0;
        while (tokens.more() && properties < 4) {
            tokens.number("property count");
            ++properties;
        }
        tokens.end();
        record.fail(ErrorKind::unsupported, "AIGER 1.9 property fields", "header");
    }
    if (latches != 0) record.fail(ErrorKind::unsupported, "sequential circuit", "L");
    if (variables > variable_limit) record.fail(ErrorKind::resource, "variable limit exceeded", "M");
    if (inputs > input_limit) record.fail(ErrorKind::resource, "input limit exceeded", "I");
    if (outputs > output_limit) record.fail(ErrorKind::resource, "output limit exceeded", "O");
    if (gates > and_limit) record.fail(ErrorKind::resource, "AND limit exceeded", "A");
    if (variables < inputs + gates) record.fail(ErrorKind::malformed, "too few IDs for definitions", "M");
    if (variables > inputs + gates) record.fail(ErrorKind::unsupported, "sparse IDs", "M");
    if (outputs == 0) record.fail(ErrorKind::unsupported, "zero output slots", "O");
    return {static_cast<std::size_t>(variables), static_cast<std::size_t>(inputs),
            static_cast<std::size_t>(outputs), static_cast<std::size_t>(gates)};
}

Literal read_literal(Tokens& tokens, const Records& record, const Header& header, std::string_view field) {
    const auto value = tokens.number(field);
    if (value > 2 * header.variables + 1) {
        record.fail(ErrorKind::malformed, "literal outside the defined range", field);
    }
    return static_cast<Literal>(value);
}

void define(Literal literal, std::int32_t definition, std::vector<std::int32_t>& definitions,
            const Records& record, std::string_view field) {
    const auto id = node_id(literal);
    if (id == 0 || (literal & 1u) != 0) {
        record.fail(ErrorKind::malformed, "definition must use a positive variable literal", field);
    }
    if (definitions[id] != 0) record.fail(ErrorKind::malformed, "duplicate variable definition", field);
    definitions[id] = definition;
}

void reference(Literal literal, const std::vector<std::int32_t>& definitions,
               std::size_t line, std::string_view field) {
    const auto id = node_id(literal);
    if (id != 0 && definitions[id] == 0) {
        throw Error(ErrorKind::malformed, "undefined variable reference", line, field);
    }
}

// Used only when the decreasing-ID certificate failed. Inspect every component, including dead gates.
void check_cycles(const std::vector<AndGate>& gates, const std::vector<std::int32_t>& definitions,
                  std::size_t first_gate_line) {
    enum class Mark : unsigned char { fresh, active, complete };
    struct Frame { std::size_t gate; std::size_t next_edge; };
    std::vector<Mark> marks(gates.size(), Mark::fresh);
    std::vector<Frame> stack;
    for (std::size_t root = 0; root < gates.size(); ++root) {
        if (marks[root] != Mark::fresh) continue;
        marks[root] = Mark::active;
        stack.push_back({root, 0});
        while (!stack.empty()) {
            auto& frame = stack.back();
            if (frame.next_edge == 2) {
                marks[frame.gate] = Mark::complete;
                stack.pop_back();
                continue;
            }
            const auto child = definitions[node_id(gates[frame.gate][frame.next_edge++])];
            if (child <= 0) continue;
            const auto index = static_cast<std::size_t>(child - 1);
            if (marks[index] == Mark::active) {
                throw Error(ErrorKind::malformed, "AND dependency cycle", first_gate_line + frame.gate, "fanin");
            }
            if (marks[index] == Mark::fresh) {
                marks[index] = Mark::active;
                stack.push_back({index, 0});
            }
        }
    }
}

bool resembles_symbol(std::string_view row) {
    const auto space = row.find(' ');
    if (space == std::string_view::npos || space < 2 || space + 1 == row.size() ||
        (row.front() != 'i' && row.front() != 'o' && row.front() != 'l')) return false;
    for (const char ch : row.substr(1, space - 1)) {
        if (ch < '0' || ch > '9') return false;
    }
    return true;
}

void emit(std::ostream& output, const RawCircuit& circuit) {
    output.imbue(std::locale::classic());
    const auto inputs = circuit.input_count();
    const auto& gates = circuit.gates();
    output << "aag " << inputs + gates.size() << ' ' << inputs << " 0 "
           << circuit.outputs().size() << ' ' << gates.size() << '\n';
    for (std::size_t k = 1; k <= inputs; ++k) output << positive_literal(k) << '\n';
    for (const auto literal : circuit.outputs()) output << literal << '\n';
    for (std::size_t k = 0; k < gates.size(); ++k) {
        output << positive_literal(inputs + k + 1) << ' ' << gates[k][0] << ' ' << gates[k][1] << '\n';
    }
}

class StagingDirectory {
public:
    explicit StagingDirectory(const std::filesystem::path& parent) {
        const auto nonce = std::chrono::steady_clock::now().time_since_epoch().count();
        for (unsigned attempt = 0; attempt < 100; ++attempt) {
            path = parent / (".stage1-write-" + std::to_string(nonce) + "-" + std::to_string(attempt));
            file = path / "circuit.aag";
            std::error_code error;
            if (std::filesystem::create_directory(path, error)) return;
            if (error && error != std::errc::file_exists) throw Error(ErrorKind::io, error.message(), 0, "staging");
        }
        throw Error(ErrorKind::io, "cannot reserve staging directory", 0, "staging");
    }

    ~StagingDirectory() {
        std::error_code ignored;
        std::filesystem::remove(file, ignored);
        std::filesystem::remove(path, ignored);
    }
    StagingDirectory(const StagingDirectory&) = delete;
    StagingDirectory& operator=(const StagingDirectory&) = delete;

    std::filesystem::path path;
    std::filesystem::path file;
};

}  // namespace

std::string_view name(ErrorKind kind) noexcept {
    switch (kind) {
        case ErrorKind::malformed: return "malformed";
        case ErrorKind::unsupported: return "unsupported";
        case ErrorKind::resource: return "resource";
        case ErrorKind::io: return "io";
        case ErrorKind::allocation: return "allocation";
        case ErrorKind::internal: return "internal";
        case ErrorKind::assignment: return "assignment";
    }
    return "internal";
}

Error::Error(ErrorKind kind_value, std::string message, std::size_t line_number, std::string_view field_name)
    : std::runtime_error(std::move(message)), kind(kind_value), line(line_number), field(field_name) {}

RawCircuit::RawCircuit(std::size_t inputs, std::vector<Literal> outputs, std::vector<AndGate> gates)
    : inputs_(inputs), outputs_(std::move(outputs)), gates_(std::move(gates)) {}

RawCircuit read_aag(std::istream& input) try {
    Records record(input);
    const auto header = read_header(record);
    std::vector<std::int32_t> definitions(header.variables + 1);
    std::vector<Literal> outputs;
    std::vector<AndGate> gates;
    outputs.reserve(header.outputs);
    gates.reserve(header.gates);
    std::size_t order_violation = 0;
    bool forward = false;

    for (std::size_t k = 0; k < header.inputs; ++k) {
        record.require("input");
        Tokens tokens(record);
        const auto literal = read_literal(tokens, record, header, "input");
        tokens.end();
        define(literal, -1, definitions, record, "input");
        if (node_id(literal) != k + 1 && order_violation == 0) order_violation = record.line;
    }
    for (std::size_t k = 0; k < header.outputs; ++k) {
        record.require("output");
        Tokens tokens(record);
        outputs.push_back(read_literal(tokens, record, header, "output"));
        tokens.end();
    }
    const auto first_gate_line = record.line + 1;
    for (std::size_t k = 0; k < header.gates; ++k) {
        record.require("AND");
        Tokens tokens(record);
        const auto lhs = read_literal(tokens, record, header, "lhs");
        const auto left = read_literal(tokens, record, header, "rhs0");
        const auto right = read_literal(tokens, record, header, "rhs1");
        tokens.end();
        define(lhs, static_cast<std::int32_t>(k + 1), definitions, record, "lhs");
        if (node_id(left) == node_id(lhs) || node_id(right) == node_id(lhs)) {
            record.fail(ErrorKind::malformed, "AND depends on itself", "fanin");
        }
        const bool later = node_id(left) > node_id(lhs) || node_id(right) > node_id(lhs);
        if ((later || node_id(lhs) != header.inputs + k + 1) && order_violation == 0) {
            order_violation = record.line;
        }
        forward = forward || later;
        gates.push_back({left, right});
    }
    if (record.next()) {
        if (record.contents() == "c" || resembles_symbol(record.contents())) {
            record.fail(ErrorKind::unsupported, "symbol or comment trailer", "trailer");
        }
        record.fail(ErrorKind::malformed, "unexpected trailing record", "trailer");
    }
    for (std::size_t k = 0; k < outputs.size(); ++k) {
        reference(outputs[k], definitions, 2 + header.inputs + k, "output");
    }
    for (std::size_t k = 0; k < gates.size(); ++k) {
        reference(gates[k][0], definitions, first_gate_line + k, "rhs0");
        reference(gates[k][1], definitions, first_gate_line + k, "rhs1");
    }
    if (forward) check_cycles(gates, definitions, first_gate_line);
    if (order_violation != 0) {
        throw Error(ErrorKind::unsupported, "expected dense input/gate order and strictly earlier fanins",
                    order_violation, "order");
    }
    return RawCircuit(header.inputs, std::move(outputs), std::move(gates));
} catch (const std::bad_alloc&) {
    throw Error(ErrorKind::allocation, "cannot allocate bounded parser storage");
} catch (const std::ios_base::failure&) {
    throw Error(ErrorKind::io, "input stream failed");
}

RawCircuit load_aag(const std::filesystem::path& path) {
    std::error_code error;
    const auto stat = std::filesystem::status(path, error);
    if (error || !std::filesystem::is_regular_file(stat)) {
        throw Error(ErrorKind::io, "input must be a readable regular file", 0, "path");
    }
    const auto size = std::filesystem::file_size(path, error);
    if (error) throw Error(ErrorKind::io, error.message(), 0, "path");
    if (size > byte_limit) throw Error(ErrorKind::resource, "file exceeds 8 MiB", 0, "path");
    std::ifstream input(path, std::ios::binary);
    if (!input) throw Error(ErrorKind::io, "cannot open input", 0, "path");
    return read_aag(input);
}

std::size_t RawCircuit::reachable_and_count() const {
    std::vector<unsigned char> marked(inputs_ + gates_.size() + 1);
    for (const auto literal : outputs_) marked[node_id(literal)] = 1;
    std::size_t reachable = 0;
    for (auto count = gates_.size(); count > 0; --count) {
        if (!marked[inputs_ + count]) continue;
        ++reachable;
        for (const auto literal : gates_[count - 1]) marked[node_id(literal)] = 1;
    }
    return reachable;
}

std::string RawCircuit::evaluate(std::string_view bits) const {
    if (bits.size() != inputs_ || bits.find_first_not_of("01") != std::string_view::npos) {
        throw Error(ErrorKind::assignment, "expected exactly " + std::to_string(inputs_) + " bits (0 or 1)");
    }
    std::vector<unsigned char> values(inputs_ + gates_.size() + 1);
    for (std::size_t k = 0; k < inputs_; ++k) values[k + 1] = static_cast<unsigned char>(bits[k] == '1');
    const auto value = [&values](Literal literal) { return values[node_id(literal)] ^ (literal & 1u); };
    for (std::size_t k = 0; k < gates_.size(); ++k) {
        values[inputs_ + k + 1] = static_cast<unsigned char>(value(gates_[k][0]) & value(gates_[k][1]));
    }
    std::string output;
    output.reserve(outputs_.size());
    for (const auto literal : outputs_) output.push_back(value(literal) == 0 ? '0' : '1');
    return output;
}

namespace {

void publish(const RawCircuit& circuit, const std::filesystem::path& path, bool replace) {
    StagingDirectory staging(path.has_parent_path() ? path.parent_path() : std::filesystem::path("."));
    const auto& staged = staging.file;
    std::ofstream output(staged, std::ios::binary);
    if (!output) throw Error(ErrorKind::io, "cannot open staged file", 0, "output");
    emit(output, circuit);
    output.close();
    if (!output) throw Error(ErrorKind::io, "could not complete staged file", 0, "output");
    const auto reopened = [&staged]() -> RawCircuit {
        try {
            return load_aag(staged);
        } catch (const Error& error) {
            if (error.kind == ErrorKind::io || error.kind == ErrorKind::allocation) throw;
            throw Error(ErrorKind::internal, "staged output failed validation", error.line, error.field);
        }
    }();
    if (reopened.input_count() != circuit.input_count() || reopened.outputs() != circuit.outputs() ||
        reopened.gates() != circuit.gates()) {
        throw Error(ErrorKind::internal, "staged output differs from raw circuit");
    }
    std::error_code error;
    if (replace) std::filesystem::rename(staged, path, error);
    else std::filesystem::create_hard_link(staged, path, error);
    if (error) throw Error(ErrorKind::io, error.message(), 0, "publish");
}

}  // namespace

void save_aag(const RawCircuit& circuit, const std::filesystem::path& path) {
    publish(circuit, path, true);
}

void save_new_aag(const RawCircuit& circuit, const std::filesystem::path& path) {
    publish(circuit, path, false);
}

}  // namespace eda
