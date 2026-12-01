/*
©AngelaMos | 2026
RuleSet.hpp

Password mutation rules with portable, owned candidate collections

Connects to:
  rules/RuleSet.cpp     - implementation of all mutation generators
  attack/RuleAttack.cpp - calls apply_all() for each dictionary word
  config/Config.hpp     - MAX_APPEND_DIGIT, MAX_PREPEND_DIGIT limits
*/

#pragma once

#include <vector>
#include <string>
#include <string_view>

class RuleSet {
  public:
    static std::vector<std::string> capitalize_first(std::string_view word);
    static std::vector<std::string> uppercase_all(std::string_view word);
    static std::vector<std::string> leet_speak(std::string_view word);
    static std::vector<std::string> append_digits(std::string_view word);
    static std::vector<std::string> prepend_digits(std::string_view word);
    static std::vector<std::string> reverse(std::string_view word);
    static std::vector<std::string> toggle_case(std::string_view word);
    static std::vector<std::string> apply_all(std::string_view word);
};
