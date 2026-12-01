#include "src/rules/RuleFile.hpp"
#include <algorithm>
#include <fstream>
#include <array>
#include <sstream>
#include <utility>

namespace {
bool separator(char c) { return c == ' ' || c == '\t' || c == '\r'; }
char lower(char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c + ('a' - 'A')) : c; }
char upper(char c) { return c >= 'a' && c <= 'z' ? static_cast<char>(c - ('a' - 'A')) : c; }
}

std::expected<RuleFile, RuleFileError> RuleFile::parse(std::string_view text) {
    RuleFile result;
    std::istringstream input{std::string(text)};
    std::string line;
    std::size_t number = 0;
    while (std::getline(input, line)) {
        ++number;
        std::vector<Operation> rule;
        std::size_t pos = 0;
        while (pos < line.size()) {
            if (separator(line[pos])) {
                ++pos;
                continue;
            }
            if (line[pos] == '#') {
                break;
            }
            const auto column = pos + 1;
            Operation op{line[pos++]};
            std::size_t arguments = 0;
            switch (op.code) {
                case ':': case 'c': case 'u': case 'l': case 'r': break;
                case '$': case '^': arguments = 1; break;
                case 's': arguments = 2; break;
                default:
                    return std::unexpected(RuleFileError{
                        number, column, "unknown operation '" + std::string(1, op.code) + "'"});
            }
            // Arguments are literal printable ASCII bytes, including '#' and rule codes.
            for (std::size_t i = 0; i < arguments; ++i) {
                if (pos == line.size() || line[pos] < '!' || line[pos] > '~') {
                    return std::unexpected(RuleFileError{
                        number, column, "operation requires " + std::to_string(arguments) +
                        " adjacent printable non-space argument(s)"});
                }
                (i == 0 ? op.first : op.second) = line[pos++];
            }
            rule.push_back(op);
        }
        if (!rule.empty()) {
            result.rules_.push_back(std::move(rule));
        }
    }
    if (result.rules_.empty()) {
        return std::unexpected(RuleFileError{0, 0, "no rules found"});
    }
    return result;
}

std::expected<RuleFile, RuleFileError> RuleFile::load(std::string_view path) {
    std::ifstream input{std::string(path), std::ios::binary};
    if (!input) {
        return std::unexpected(RuleFileError{0, 0, "cannot open rules file"});
    }
    std::string text;
    std::array<char, 4096> buffer{};
    while (input.read(buffer.data(), static_cast<std::streamsize>(buffer.size())) ||
           input.gcount() > 0) {
        text.append(buffer.data(), static_cast<std::size_t>(input.gcount()));
    }
    if (input.bad() || !input.eof()) {
        return std::unexpected(RuleFileError{0, 0, "cannot read rules file"});
    }
    return parse(text);
}

std::string RuleFile::apply(std::size_t index, std::string_view word) const {
    std::string result(word);
    for (const auto &op : rules_.at(index)) {
        switch (op.code) {
            case ':': break;
            case 'c':
                if (!result.empty()) result.front() = upper(result.front());
                break;
            case 'u': std::ranges::transform(result, result.begin(), upper); break;
            case 'l': std::ranges::transform(result, result.begin(), lower); break;
            case 'r': std::ranges::reverse(result); break;
            case '$': result.push_back(op.first); break;
            case '^': result.insert(result.begin(), op.first); break;
            case 's': std::ranges::replace(result, op.first, op.second); break;
        }
    }
    return result;
}
