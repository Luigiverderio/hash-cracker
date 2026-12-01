/*
©AngelaMos | 2026
HashFileLoader.cpp

Implementation of batch hash file loading, validation, and deduplication

Connects to:
  io/HashFileLoader.hpp - class declaration and BatchLoadResult
  hash/HashDetector.hpp - hex validation, normalization, and length detection
  core/Concepts.hpp     - CrackError::FileNotFound
*/

#include "src/io/HashFileLoader.hpp"
#include <format>
#include <fstream>

namespace {

std::string_view trim_ascii_whitespace(std::string_view s) {
    constexpr std::string_view whitespace = " \t\r\v\f";
    auto first = s.find_first_not_of(whitespace);
    if (first == std::string_view::npos) {
        return {};
    }
    auto last = s.find_last_not_of(whitespace);
    return s.substr(first, last - first + 1);
}

std::expected<BatchLoadResult, CrackError> load_impl(std::string_view path,
                                                     std::optional<HashType> expected_type,
                                                     std::size_t expected_len,
                                                     std::string_view expected_name,
                                                     bool has_explicit_len) {
    std::ifstream file{std::string(path), std::ios::binary};
    if (!file.is_open()) {
        return std::unexpected(CrackError::FileNotFound);
    }

    BatchLoadResult result;
    result.detected_type = expected_type;

    std::string line;
    std::size_t line_number = 0;

    while (std::getline(file, line)) {
        ++line_number;
        std::string_view trimmed = trim_ascii_whitespace(line);
        if (trimmed.empty()) {
            continue;
        }

        if (!HashDetector::is_valid_hex(trimmed)) {
            result.invalid_lines.push_back(InvalidHashLine{
                .line_number = line_number,
                .content = std::string(trimmed),
                .reason = "non-hexadecimal characters",
            });
            continue;
        }

        if (has_explicit_len) {
            if (trimmed.size() != expected_len) {
                result.invalid_lines.push_back(InvalidHashLine{
                    .line_number = line_number,
                    .content = std::string(trimmed),
                    .reason = std::format("invalid length for {} (expected {}, got {})",
                                          expected_name, expected_len, trimmed.size()),
                });
                continue;
            }
        } else if (!result.detected_type.has_value()) {
            auto detected = HashDetector::detect(trimmed);
            if (!detected.has_value()) {
                result.invalid_lines.push_back(InvalidHashLine{
                    .line_number = line_number,
                    .content = std::string(trimmed),
                    .reason = std::format("unsupported hash length ({} chars)", trimmed.size()),
                });
                continue;
            }
            result.detected_type = *detected;
            expected_len = HashDetector::digest_length(*detected);
            expected_name = HashDetector::type_name(*detected);
        } else if (trimmed.size() != expected_len) {
            result.invalid_lines.push_back(InvalidHashLine{
                .line_number = line_number,
                .content = std::string(trimmed),
                .reason = std::format("length mismatch for {} (expected {}, got {})",
                                      expected_name, expected_len, trimmed.size()),
            });
            continue;
        }

        std::string normalized = HashDetector::normalize_hex(trimmed);
        auto [it, inserted] = result.targets.insert(normalized);
        if (inserted) {
            result.ordered_hashes.push_back(std::move(normalized));
        } else {
            ++result.duplicate_count;
        }
    }

    return result;
}

} // namespace

std::expected<BatchLoadResult, CrackError>
HashFileLoader::load(std::string_view path, std::optional<HashType> expected_type) {
    if (expected_type.has_value()) {
        return load_impl(path, expected_type, HashDetector::digest_length(*expected_type),
                         HashDetector::type_name(*expected_type), true);
    }
    return load_impl(path, std::nullopt, 0, "", false);
}

std::expected<BatchLoadResult, CrackError>
HashFileLoader::load_for_length(std::string_view path, std::size_t expected_hex_length,
                                std::string_view algorithm_name) {
    return load_impl(path, std::nullopt, expected_hex_length, algorithm_name, true);
}
