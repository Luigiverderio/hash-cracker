/*
©AngelaMos | 2026
RuleAttack.cpp

Mutation-based attack combining dictionary words with transformation rules

For each word from the underlying DictionaryAttack, load_next_word()
generates the full mutation set via RuleSet::apply_all (capitalize,
uppercase, leet speak, append/prepend digits 0-999, reverse, toggle
case). When chain_rules is true, it takes the first-pass mutations and
runs them through apply_all again, producing double-mutated candidates.
next() iterates through the mutations_ buffer for the current word,
calling load_next_word() when the buffer is exhausted.

Key exports:
  RuleAttack::create   - Factory wrapping a DictionaryAttack with mutation config
  RuleAttack::next     - Returns next mutation or AttackComplete
  RuleAttack::total    - Custom candidate count, or dictionary size for legacy rules
  RuleAttack::progress - Total candidates yielded so far

Connects to:
  attack/RuleAttack.hpp       - class declaration
  attack/DictionaryAttack.hpp - DictionaryAttack for word iteration
  rules/RuleSet.hpp           - RuleSet::apply_all for generating mutations
*/

#include "src/attack/RuleAttack.hpp"
#include "src/rules/RuleSet.hpp"
#include <limits>

RuleAttack::RuleAttack(DictionaryAttack dict, bool chain_rules)
    : dict_(std::move(dict)), chain_rules_(chain_rules) {}

std::expected<RuleAttack, CrackError> RuleAttack::create(std::string_view path, bool chain_rules,
                                                         unsigned thread_index,
                                                         unsigned total_threads,
                                                         std::shared_ptr<const RuleFile> custom_rules) {
    if (total_threads == 0 || thread_index >= total_threads ||
        (custom_rules && (chain_rules || custom_rules->size() == 0))) {
        return std::unexpected(CrackError::InvalidConfig);
    }
    auto dict = DictionaryAttack::create(path, thread_index, total_threads);
    if (!dict.has_value()) {
        return std::unexpected(dict.error());
    }
    if (custom_rules && dict->total() >
        std::numeric_limits<std::size_t>::max() / custom_rules->size()) {
        return std::unexpected(CrackError::InvalidConfig);
    }
    RuleAttack attack(std::move(*dict), chain_rules);
    attack.custom_rules_ = std::move(custom_rules);
    attack.rule_index_ = attack.custom_rules_ ? attack.custom_rules_->size() : 0;
    return attack;
}

bool RuleAttack::load_next_word() {
    auto word = dict_.next();
    if (!word.has_value()) {
        return false;
    }

    mutations_.clear();
    mutations_.push_back(*word);

    for (auto &&m : RuleSet::apply_all(*word)) {
        mutations_.push_back(std::move(m));
    }

    if (chain_rules_) {
        std::vector<std::string> base(mutations_.begin() + 1, mutations_.end());
        for (const auto &b : base) {
            for (auto &&m : RuleSet::apply_all(b)) {
                mutations_.push_back(std::move(m));
            }
        }
    }

    mutation_index_ = 0;
    return true;
}

std::expected<std::string, AttackComplete> RuleAttack::next() {
    if (custom_rules_) {
        if (rule_index_ >= custom_rules_->size()) {
            auto word = dict_.next();
            if (!word) return std::unexpected(AttackComplete{});
            current_word_ = std::move(*word);
            rule_index_ = 0;
        }
        ++candidates_yielded_;
        return custom_rules_->apply(rule_index_++, current_word_);
    }
    while (mutation_index_ >= mutations_.size()) {
        if (!load_next_word()) {
            return std::unexpected(AttackComplete{});
        }
    }

    ++candidates_yielded_;
    return std::move(mutations_[mutation_index_++]);
}

std::size_t RuleAttack::total() const {
    return dict_.total() * (custom_rules_ ? custom_rules_->size() : 1);
}
std::size_t RuleAttack::progress() const {
    return candidates_yielded_;
}
