/*
©AngelaMos | 2026
RuleAttack.hpp

Dictionary attack augmented with password mutation rules

Wraps a DictionaryAttack and applies RuleSet mutations to each word.
When chain_rules is enabled, mutations of mutations are also generated,
greatly expanding the candidate space. A custom RuleFile instead emits one
candidate at a time per rule, starting from the original dictionary word.

Connects to:
  attack/RuleAttack.cpp       - implementation of create(), next(), load_next_word()
  attack/DictionaryAttack.hpp - DictionaryAttack used internally for word iteration
  core/Concepts.hpp           - satisfies AttackStrategy concept
  core/Engine.hpp             - instantiated when cfg.use_rules is true
*/

#pragma once

#include "src/attack/DictionaryAttack.hpp"
#include "src/core/Concepts.hpp"
#include "src/rules/RuleFile.hpp"
#include <cstddef>
#include <memory>
#include <expected>
#include <string>
#include <string_view>
#include <vector>

class RuleAttack {
  public:
    static std::expected<RuleAttack, CrackError>
    create(std::string_view path, bool chain_rules, unsigned thread_index, unsigned total_threads,
           std::shared_ptr<const RuleFile> custom_rules = nullptr);

    std::expected<std::string, AttackComplete> next();
    std::size_t total() const;
    std::size_t progress() const;

  private:
    RuleAttack(DictionaryAttack dict, bool chain_rules);

    DictionaryAttack dict_;
    bool chain_rules_;
    std::shared_ptr<const RuleFile> custom_rules_;
    std::string current_word_;
    std::size_t rule_index_ = 0;
    std::vector<std::string> mutations_;
    std::size_t mutation_index_ = 0;
    std::size_t candidates_yielded_ = 0;

    bool load_next_word();
};
