/*
©AngelaMos | 2026
HashDetector.cpp

Hash algorithm detection via hex character validation and length matching

Validates that every character in the input is hexadecimal, then switches
on the string length to list supported hypotheses: MD5 (32), SHA1 (40),
SHA256/SHA3-256 (64), SHA512/SHA3-512 (128). The latter two lengths
are ambiguous. detect() keeps the SHA2 compatibility default. Invalid
hexadecimal input and unsupported lengths return CrackError::InvalidHash.

Key exports:
  HashDetector::detect - Returns HashType or CrackError based on hex length

Connects to:
  hash/HashDetector.hpp - class declaration and HashType enum
  config/Config.hpp     - MD5_HEX_LENGTH, SHA1_HEX_LENGTH, SHA256_HEX_LENGTH,
                           SHA512_HEX_LENGTH constants
  main.cpp              - called when --type=auto
*/

#include "src/hash/HashDetector.hpp"
#include "src/config/Config.hpp"
#include <algorithm>
#include <cctype>

bool HashDetector::is_valid_hex(std::string_view hash) {
    if (hash.empty()) {
        return false;
    }

    auto is_hex = [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    };

    return std::ranges::all_of(hash, is_hex);
}

std::string HashDetector::normalize_hex(std::string_view hash) {
    std::string normalized;
    normalized.reserve(hash.size());
    for (char c : hash) {
        normalized.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    return normalized;
}

std::size_t HashDetector::digest_length(HashType type) {
    switch (type) {
        case HashType::MD5:
            return config::MD5_HEX_LENGTH;
        case HashType::SHA1:
            return config::SHA1_HEX_LENGTH;
        case HashType::SHA256:
        case HashType::SHA3_256:
            return config::SHA256_HEX_LENGTH;
        case HashType::SHA512:
        case HashType::SHA3_512:
            return config::SHA512_HEX_LENGTH;
    }
    return 0;
}

std::string_view HashDetector::type_name(HashType type) {
    switch (type) {
        case HashType::MD5:
            return "MD5";
        case HashType::SHA1:
            return "SHA1";
        case HashType::SHA256:
            return "SHA256";
        case HashType::SHA512:
            return "SHA512";
        case HashType::SHA3_256:
            return "SHA3-256";
        case HashType::SHA3_512:
            return "SHA3-512";
    }
    return "UNKNOWN";
}

std::expected<HashDetection, CrackError> HashDetector::detect_candidates(std::string_view hash) {
    if (!is_valid_hex(hash)) {
        return std::unexpected(CrackError::InvalidHash);
    }

    switch (hash.size()) {
        case config::MD5_HEX_LENGTH:
            return HashDetection{{HashType::MD5}, DetectionConfidence::SingleCandidate};
        case config::SHA1_HEX_LENGTH:
            return HashDetection{{HashType::SHA1}, DetectionConfidence::SingleCandidate};
        case config::SHA256_HEX_LENGTH:
            return HashDetection{{HashType::SHA256, HashType::SHA3_256},
                                 DetectionConfidence::Ambiguous};
        case config::SHA512_HEX_LENGTH:
            return HashDetection{{HashType::SHA512, HashType::SHA3_512},
                                 DetectionConfidence::Ambiguous};
        default:
            return std::unexpected(CrackError::InvalidHash);
    }
}

std::expected<HashType, CrackError> HashDetector::detect(std::string_view hash) {
    auto detection = detect_candidates(hash);
    if (!detection) {
        return std::unexpected(detection.error());
    }
    return detection->candidates.front();
}
