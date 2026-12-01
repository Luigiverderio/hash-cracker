/*
©AngelaMos | 2026
RuleSet.cpp

Password mutation functions returning owned candidate collections.

RuleAttack already buffers mutations per dictionary word. Returning vectors
keeps that behavior and candidate order while supporting standard libraries
without C++23 std::generator, including AppleClang/libc++ on macOS.

Key exports:
  RuleSet::capitalize_first - Uppercase first letter
  RuleSet::uppercase_all    - Uppercase all letters
  RuleSet::leet_speak       - Common character substitutions
  RuleSet::append_digits    - Word + 0..999
  RuleSet::prepend_digits   - 0..999 + word
  RuleSet::reverse          - Reversed string
  RuleSet::toggle_case      - Swap upper/lower case
  RuleSet::apply_all        - Chains all above generators into one stream

Connects to:
  rules/RuleSet.hpp     - class declaration
  config/Config.hpp     - MAX_APPEND_DIGIT, MAX_PREPEND_DIGIT
  attack/RuleAttack.cpp - calls apply_all for each word
*/

#include "src/rules/RuleSet.hpp"
#include "src/config/Config.hpp"
#include <algorithm>
#include <array>
#include <cctype>
#include <ranges>
#include <utility>

static constexpr std::array<std::pair<char, char>, 6> LEET_MAP = {
    {{'a', '@'}, {'e', '3'}, {'i', '1'}, {'o', '0'}, {'s', '$'}, {'t', '7'}}};

std::vector<std::string> RuleSet::capitalize_first(std::string_view word) {
    if (word.empty()) {
        return {};
    }
    std::string result(word);
    result[0] = static_cast<char>(std::toupper(static_cast<unsigned char>(result[0])));
    return {std::move(result)};
}

std::vector<std::string> RuleSet::uppercase_all(std::string_view word) {
    std::string result(word);
    std::ranges::transform(result, result.begin(),
                           [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
    return {std::move(result)};
}

std::vector<std::string> RuleSet::leet_speak(std::string_view word) {
    std::string result(word);
    for (auto &c : result) {
        auto lower = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        for (auto [from, to] : LEET_MAP) {
            if (lower == from) {
                c = to;
                break;
            }
        }
    }
    return {std::move(result)};
}

std::vector<std::string> RuleSet::append_digits(std::string_view word) {
    std::string base(word);
    std::vector<std::string> results;
    results.reserve(config::MAX_APPEND_DIGIT + 1);
    for (std::size_t i = 0; i <= config::MAX_APPEND_DIGIT; ++i) {
        results.push_back(base + std::to_string(i));
    }
    return results;
}

std::vector<std::string> RuleSet::prepend_digits(std::string_view word) {
    std::string base(word);
    std::vector<std::string> results;
    results.reserve(config::MAX_PREPEND_DIGIT + 1);
    for (std::size_t i = 0; i <= config::MAX_PREPEND_DIGIT; ++i) {
        results.push_back(std::to_string(i) + base);
    }
    return results;
}

std::vector<std::string> RuleSet::reverse(std::string_view word) {
    std::string result(word.rbegin(), word.rend());
    return {std::move(result)};
}

std::vector<std::string> RuleSet::toggle_case(std::string_view word) {
    std::string result(word);
    std::ranges::transform(result, result.begin(), [](unsigned char c) {
        if (std::islower(c)) {
            return static_cast<char>(std::toupper(c));
        }
        return static_cast<char>(std::tolower(c));
    });
    return {std::move(result)};
}

std::vector<std::string> RuleSet::apply_all(std::string_view word) {
    std::vector<std::string> results;
    results.reserve(config::MAX_APPEND_DIGIT + config::MAX_PREPEND_DIGIT + 7);
    for (auto rule : {capitalize_first, uppercase_all, leet_speak, append_digits,
                      prepend_digits, reverse, toggle_case}) {
        auto candidates = rule(word);
        for (auto &candidate : candidates) {
            results.push_back(std::move(candidate));
        }
    }
    return results;
}
