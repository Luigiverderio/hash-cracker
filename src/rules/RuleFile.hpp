#pragma once

#include <cstddef>
#include <expected>
#include <string>
#include <string_view>
#include <vector>

struct RuleFileError {
    std::size_t line = 0; // Zero denotes a file-level error.
    std::size_t column = 0;
    std::string message;
};

// Immutable after parsing; safe to share between attack workers.
class RuleFile {
  public:
    static std::expected<RuleFile, RuleFileError> parse(std::string_view text);
    static std::expected<RuleFile, RuleFileError> load(std::string_view path);
    std::size_t size() const { return rules_.size(); }
    std::string apply(std::size_t index, std::string_view word) const;

  private:
    struct Operation {
        char code;
        char first = 0;
        char second = 0;
    };
    std::vector<std::vector<Operation>> rules_;
};
