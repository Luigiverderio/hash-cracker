#pragma once

#include "src/core/Concepts.hpp"
#include <cstddef>
#include <expected>
#include <string>
#include <string_view>
#include <vector>

// Fixed-length masks: ?l, ?u, ?d, ?s, ?a, literals and ?? for a literal '?'.
// Each partition enumerates a disjoint half-open interval of the mixed-radix
// candidate indices. Only the per-position alphabets are stored in memory.
class MaskAttack {
  public:
    static std::expected<MaskAttack, CrackError>
    create(std::string_view mask, unsigned thread_index, unsigned total_threads);

    std::expected<std::string, AttackComplete> next();
    std::size_t total() const;
    std::size_t progress() const;

  private:
    MaskAttack(std::vector<std::string> positions, std::size_t keyspace,
               unsigned thread_index, unsigned total_threads);
    std::string index_to_candidate(std::size_t index) const;

    std::vector<std::string> positions_;
    std::size_t total_keyspace_;
    std::size_t start_index_;
    std::size_t end_index_;
    std::size_t current_index_;
};
