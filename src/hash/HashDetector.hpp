/*
©AngelaMos | 2026
HashDetector.hpp

Hash algorithm hypothesis by hex digest length (SHA2/SHA3 may overlap)

Connects to:
  hash/HashDetector.cpp - implementation of detect()
  core/Concepts.hpp     - CrackError for invalid/unsupported hash errors
  main.cpp              - called when --type=auto (the default)
*/

#pragma once

#include "src/core/Concepts.hpp"
#include <cstddef>
#include <expected>
#include <string>
#include <string_view>
#include <vector>

enum class HashType { MD5, SHA1, SHA256, SHA512, SHA3_256, SHA3_512 };

// Confidence describes only the supported algorithms matching the digest format;
// even a single candidate is a hypothesis, not proof of the original algorithm.
enum class DetectionConfidence { SingleCandidate, Ambiguous };

struct HashDetection {
    std::vector<HashType> candidates;
    DetectionConfidence confidence;
};

class HashDetector {
  public:
    static std::expected<HashDetection, CrackError> detect_candidates(std::string_view hash);
    // Compatibility default: the first hypothesis (SHA2 before SHA3).
    static std::expected<HashType, CrackError> detect(std::string_view hash);
    static std::size_t digest_length(HashType type);
    static std::string_view type_name(HashType type);
    static bool is_valid_hex(std::string_view hash);
    static std::string normalize_hex(std::string_view hash);
};
