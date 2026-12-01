/*
©AngelaMos | 2026
HashFileLoader.hpp

Batch hash file loader with hex validation, normalization, and deduplication

Reads a text file containing one target hash per line, skips blank lines,
records invalid lines with 1-based line numbers and diagnostics, normalizes
hex digests to lowercase, and stores unique targets in both an unordered_set
for O(1) lookup and an ordered vector preserving input order.

Key exports:
  BatchLoadResult              - Loaded targets, ordered hashes, invalid lines, stats
  HashFileLoader::load         - Load and validate against an optional explicit HashType
  HashFileLoader::load_for_length - Load and validate against an explicit digest length

Connects to:
  config/Config.hpp     - InvalidHashLine
  core/Concepts.hpp     - CrackError
  hash/HashDetector.hpp - HashType, detect(), is_valid_hex(), normalize_hex()
  core/Engine.hpp       - Engine::crack_batch calls load_for_length()
  main.cpp              - CLI --hash-file calls load()
*/

#pragma once

#include "src/config/Config.hpp"
#include "src/core/Concepts.hpp"
#include "src/hash/HashDetector.hpp"
#include <cstddef>
#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

struct BatchLoadResult {
    std::unordered_set<std::string> targets;
    std::vector<std::string> ordered_hashes;
    std::vector<InvalidHashLine> invalid_lines;
    std::optional<HashType> detected_type;
    std::size_t duplicate_count = 0;
};

class HashFileLoader {
  public:
    static std::expected<BatchLoadResult, CrackError>
    load(std::string_view path, std::optional<HashType> expected_type = std::nullopt);

    static std::expected<BatchLoadResult, CrackError>
    load_for_length(std::string_view path, std::size_t expected_hex_length,
                    std::string_view algorithm_name);
};
