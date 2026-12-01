/*
©AngelaMos | 2026
main.cpp

CLI entry point with hash type dispatch and attack mode selection

Parses command-line arguments via boost::program_options for hash target,
algorithm (md5/sha1/sha256/sha512/sha3-256/sha3-512/auto), attack mode (dictionary, brute-
force, mask, or rule-based), charset selection, salt, thread count, and JSON
output. build_charset assembles a character set from comma-separated
tokens (lower, upper, digits, special). dispatch_hasher selects the
concrete EVPHasher instantiation at runtime via a switch on HashType,
then dispatch_attack picks the attack strategy (BruteForceAttack,
RuleAttack, or DictionaryAttack) based on config flags. When auto-
detection is requested, HashDetector selects a default hypothesis from hex
digest length; SHA2/SHA3 ambiguity is reported to the user.

Key exports:
  main - Entry point, returns 0 on crack success, 1 on failure or exhaustion

Connects to:
  config/Config.hpp         - CrackConfig, CrackResult, charset constants, defaults
  core/Concepts.hpp         - CrackError enum for error propagation
  core/Engine.hpp           - Engine::crack<H, A> template drives the crack session
  hash/HashDetector.hpp     - HashDetector::detect for auto-detection
  hash/MD5Hasher.hpp et al. - Concrete hasher types for dispatch
  attack/MaskAttack.hpp       - MaskAttack for mixed-radix mask search
  attack/BruteForceAttack.hpp - BruteForceAttack for exhaustive mode
  attack/DictionaryAttack.hpp - DictionaryAttack for wordlist mode
  attack/RuleAttack.hpp       - RuleAttack for mutation mode
*/

#include "src/attack/BruteForceAttack.hpp"
#include "src/attack/DictionaryAttack.hpp"
#include "src/attack/MaskAttack.hpp"
#include "src/attack/RuleAttack.hpp"
#include "src/config/Config.hpp"
#include "src/core/Concepts.hpp"
#include "src/core/Engine.hpp"
#include "src/hash/HashDetector.hpp"
#include "src/hash/MD5Hasher.hpp"
#include "src/hash/SHA1Hasher.hpp"
#include "src/hash/SHA256Hasher.hpp"
#include "src/hash/SHA512Hasher.hpp"
#include "src/hash/SHA3Hasher.hpp"
#include "src/io/HashFileLoader.hpp"
#include <boost/program_options.hpp>
#include <cstdio>
#include <expected>
#include <iostream>
#include <optional>
#include <print>
#include <string>
#include <string_view>

namespace po = boost::program_options;

static std::string build_charset(const std::string &spec) {
    std::string result;

    auto has = [&](std::string_view token) { return spec.find(token) != std::string::npos; };

    if (has("lower")) {
        result += config::CHARSET_LOWER;
    }
    if (has("upper")) {
        result += config::CHARSET_UPPER;
    }
    if (has("digits")) {
        result += config::CHARSET_DIGITS;
    }
    if (has("special")) {
        result += config::CHARSET_SPECIAL;
    }

    if (result.empty()) {
        result += config::CHARSET_LOWER;
        result += config::CHARSET_DIGITS;
    }

    return result;
}

template <Hasher H>
static auto dispatch_attack(const CrackConfig &cfg) -> std::expected<CrackResult, CrackError> {
    if (!cfg.mask.empty()) {
        return Engine::crack<H, MaskAttack>(cfg);
    }
    if (cfg.bruteforce) {
        return Engine::crack<H, BruteForceAttack>(cfg);
    }
    if (cfg.use_rules) {
        return Engine::crack<H, RuleAttack>(cfg);
    }
    return Engine::crack<H, DictionaryAttack>(cfg);
}

static auto dispatch_hasher(HashType type, const CrackConfig &cfg)
    -> std::expected<CrackResult, CrackError> {
    switch (type) {
        case HashType::MD5:
            return dispatch_attack<MD5Hasher>(cfg);
        case HashType::SHA1:
            return dispatch_attack<SHA1Hasher>(cfg);
        case HashType::SHA256:
            return dispatch_attack<SHA256Hasher>(cfg);
        case HashType::SHA512:
            return dispatch_attack<SHA512Hasher>(cfg);
        case HashType::SHA3_256:
            return dispatch_attack<SHA3_256Hasher>(cfg);
        case HashType::SHA3_512:
            return dispatch_attack<SHA3_512Hasher>(cfg);
    }
    return std::unexpected(CrackError::UnsupportedAlgorithm);
}

template <Hasher H>
static auto dispatch_batch_attack(const CrackConfig &cfg)
    -> std::expected<BatchCrackResult, CrackError> {
    if (!cfg.mask.empty()) {
        return Engine::crack_batch<H, MaskAttack>(cfg);
    }
    if (cfg.bruteforce) {
        return Engine::crack_batch<H, BruteForceAttack>(cfg);
    }
    if (cfg.use_rules) {
        return Engine::crack_batch<H, RuleAttack>(cfg);
    }
    return Engine::crack_batch<H, DictionaryAttack>(cfg);
}

static auto dispatch_batch_hasher(HashType type, const CrackConfig &cfg)
    -> std::expected<BatchCrackResult, CrackError> {
    switch (type) {
        case HashType::MD5:
            return dispatch_batch_attack<MD5Hasher>(cfg);
        case HashType::SHA1:
            return dispatch_batch_attack<SHA1Hasher>(cfg);
        case HashType::SHA256:
            return dispatch_batch_attack<SHA256Hasher>(cfg);
        case HashType::SHA512:
            return dispatch_batch_attack<SHA512Hasher>(cfg);
        case HashType::SHA3_256:
            return dispatch_batch_attack<SHA3_256Hasher>(cfg);
        case HashType::SHA3_512:
            return dispatch_batch_attack<SHA3_512Hasher>(cfg);
    }
    return std::unexpected(CrackError::UnsupportedAlgorithm);
}

static auto parse_hash_type(std::string_view name) -> std::expected<HashType, CrackError> {
    if (name == "md5") {
        return HashType::MD5;
    }
    if (name == "sha1") {
        return HashType::SHA1;
    }
    if (name == "sha256") {
        return HashType::SHA256;
    }
    if (name == "sha512") {
        return HashType::SHA512;
    }
    if (name == "sha3-256") {
        return HashType::SHA3_256;
    }
    if (name == "sha3-512") {
        return HashType::SHA3_512;
    }
    return std::unexpected(CrackError::UnsupportedAlgorithm);
}

static std::string json_escape(std::string_view s) {
    std::string result;
    result.reserve(s.size());
    for (char c : s) {
        switch (c) {
            case '"':
                result += "\\\"";
                break;
            case '\\':
                result += "\\\\";
                break;
            case '\n':
                result += "\\n";
                break;
            case '\r':
                result += "\\r";
                break;
            case '\t':
                result += "\\t";
                break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    constexpr std::string_view hex = "0123456789abcdef";
                    const auto byte = static_cast<unsigned char>(c);
                    result += "\\u00";
                    result += hex[byte >> 4];
                    result += hex[byte & 0x0F];
                } else {
                    result += c;
                }
                break;
        }
    }
    return result;
}

static bool write_json_result(const std::string &path, const CrackResult &result) {
    auto *f = std::fopen(path.c_str(), "w");
    if (!f) {
        return false;
    }

    std::fprintf(f,
                 "{\n"
                 "  \"plaintext\": \"%s\",\n"
                 "  \"hash\": \"%s\",\n"
                 "  \"algorithm\": \"%s\",\n"
                 "  \"elapsed_seconds\": %.4f,\n"
                 "  \"candidates_tested\": %zu,\n"
                 "  \"hashes_per_second\": %.2f\n"
                 "}\n",
                 json_escape(result.plaintext).c_str(), json_escape(result.hash).c_str(),
                 json_escape(result.algorithm).c_str(), result.elapsed_seconds,
                 result.candidates_tested, result.hashes_per_second);

    const bool write_ok = std::ferror(f) == 0;
    const bool close_ok = std::fclose(f) == 0;
    return write_ok && close_ok;
}

static bool write_batch_json_result(const std::string &path, const BatchCrackResult &result) {
    auto *f = std::fopen(path.c_str(), "w");
    if (!f) {
        return false;
    }

    std::fprintf(f,
                 "{\n"
                 "  \"algorithm\": \"%s\",\n"
                 "  \"elapsed_seconds\": %.4f,\n"
                 "  \"candidates_tested\": %zu,\n"
                 "  \"hashes_per_second\": %.2f,\n"
                 "  \"total_targets\": %zu,\n"
                 "  \"duplicate_targets\": %zu,\n"
                 "  \"cracked_count\": %zu,\n"
                 "  \"uncracked_count\": %zu,\n"
                 "  \"invalid_count\": %zu,\n"
                 "  \"cracked\": [\n",
                 json_escape(result.algorithm).c_str(), result.elapsed_seconds,
                 result.candidates_tested, result.hashes_per_second, result.total_targets,
                 result.duplicate_targets, result.cracked.size(), result.uncracked.size(),
                 result.invalid_lines.size());

    for (std::size_t i = 0; i < result.cracked.size(); ++i) {
        const auto &entry = result.cracked[i];
        const char *comma = (i + 1 < result.cracked.size()) ? "," : "";
        std::fprintf(f, "    {\"hash\": \"%s\", \"plaintext\": \"%s\"}%s\n",
                     json_escape(entry.hash).c_str(), json_escape(entry.plaintext).c_str(), comma);
    }

    std::fprintf(f, "  ],\n  \"uncracked\": [\n");
    for (std::size_t i = 0; i < result.uncracked.size(); ++i) {
        const char *comma = (i + 1 < result.uncracked.size()) ? "," : "";
        std::fprintf(f, "    \"%s\"%s\n", json_escape(result.uncracked[i]).c_str(), comma);
    }

    std::fprintf(f, "  ],\n  \"invalid_lines\": [\n");
    for (std::size_t i = 0; i < result.invalid_lines.size(); ++i) {
        const auto &inv = result.invalid_lines[i];
        const char *comma = (i + 1 < result.invalid_lines.size()) ? "," : "";
        std::fprintf(f, "    {\"line\": %zu, \"content\": \"%s\", \"reason\": \"%s\"}%s\n",
                     inv.line_number, json_escape(inv.content).c_str(),
                     json_escape(inv.reason).c_str(), comma);
    }

    std::fprintf(f, "  ]\n}\n");
    const bool write_ok = std::ferror(f) == 0;
    const bool close_ok = std::fclose(f) == 0;
    return write_ok && close_ok;
}

int main(int argc, char *argv[]) {
    po::options_description desc("hashcracker - Multi-threaded hash cracking tool");
    desc.add_options()("help,h", "Show help message")("hash", po::value<std::string>(),
                                                      "Target hash to crack")(
        "hash-file,f", po::value<std::string>(),
        "Path to file containing target hashes (one per line)")(
        "type", po::value<std::string>()->default_value("auto"),
        "Hash type: md5, sha1, sha256, sha512, sha3-256, sha3-512, auto")("wordlist,w", po::value<std::string>(),
                                                      "Path to wordlist file")(
        "bruteforce,b", "Use brute-force attack mode")(
        "mask", po::value<std::string>(),
        "Fixed-length mask: ?l ?u ?d ?s ?a; ?? is a literal question mark")(
        "charset", po::value<std::string>()->default_value("lower,digits"),
        "Character sets: lower,upper,digits,special")(
        "max-length", po::value<std::size_t>()->default_value(config::DEFAULT_MAX_BRUTE_LENGTH),
        "Max password length for brute-force")("rules,r",
                                               "Apply mutation rules to dictionary words")(
        "rules-file", po::value<std::string>(), "Custom rules file (implies --rules)")(
        "chain-rules", "Chain mutation rules in combination")("salt", po::value<std::string>(),
                                                              "Salt value to prepend/append")(
        "salt-position", po::value<std::string>()->default_value("prepend"),
        "Salt position: prepend or append")(
        "threads,t", po::value<unsigned>()->default_value(config::DEFAULT_THREAD_COUNT),
        "Thread count (0 = auto)")("output,o", po::value<std::string>(),
                                   "Write JSON result to file");

    po::variables_map vm;
    try {
        po::store(po::parse_command_line(argc, argv, desc), vm);
        po::notify(vm);
    } catch (const po::error &e) {
        std::println(stderr, "Error: {}", e.what());
        return 1;
    }

    if (vm.count("help") || (!vm.count("hash") && !vm.count("hash-file"))) {
        std::cout << desc << std::endl;
        return vm.count("help") ? 0 : 1;
    }

    if (vm.count("hash") && vm.count("hash-file")) {
        std::println(stderr, "Error: --hash and --hash-file cannot be used together");
        return 1;
    }

    CrackConfig cfg;
    if (vm.count("hash")) {
        cfg.target_hash = vm["hash"].as<std::string>();
    }
    if (vm.count("hash-file")) {
        cfg.hash_file_path = vm["hash-file"].as<std::string>();
    }
    cfg.hash_type = vm["type"].as<std::string>();
    cfg.thread_count = vm["threads"].as<unsigned>();
    cfg.bruteforce = vm.count("bruteforce") > 0;
    cfg.use_rules = vm.count("rules") > 0 || vm.count("rules-file") > 0;
    cfg.chain_rules = vm.count("chain-rules") > 0;
    cfg.max_length = vm["max-length"].as<std::size_t>();

    if (vm.count("wordlist")) {
        cfg.wordlist_path = vm["wordlist"].as<std::string>();
    }
    if (vm.count("salt")) {
        cfg.salt = vm["salt"].as<std::string>();
    }
    cfg.salt_position = vm["salt-position"].as<std::string>();
    if (vm.count("output")) {
        cfg.output_path = vm["output"].as<std::string>();
    }

    if (vm.count("mask")) {
        if (cfg.bruteforce || cfg.use_rules || cfg.chain_rules || vm.count("wordlist") ||
            !vm["charset"].defaulted() || !vm["max-length"].defaulted()) {
            std::println(stderr, "Error: --mask cannot be combined with dictionary/rule "
                                 "or brute-force options");
            return 1;
        }
        cfg.mask = vm["mask"].as<std::string>();
        auto probe = MaskAttack::create(cfg.mask, 0, 1);
        if (!probe) {
            std::println(stderr, "Error: --mask: {}. Use ?l, ?u, ?d, ?s, ?a, "
                                 "literals and ?? for a literal '?'; mask must not be empty.",
                         crack_error_message(probe.error()));
            return 1;
        }
    }

    if (vm.count("rules-file")) {
        if (cfg.bruteforce || cfg.chain_rules) {
            std::println(stderr, "Error: --rules-file cannot be combined with --bruteforce or --chain-rules");
            return 1;
        }
        const auto path = vm["rules-file"].as<std::string>();
        auto rules = RuleFile::load(path);
        if (!rules) {
            const auto &error = rules.error();
            std::println(stderr, "Error: rules file '{}', line {}, column {}: {}",
                         path, error.line, error.column, error.message);
            return 1;
        }
        cfg.custom_rules = std::make_shared<const RuleFile>(std::move(*rules));
    }

    if (cfg.bruteforce) {
        cfg.charset = build_charset(vm["charset"].as<std::string>());
    } else if (cfg.mask.empty() && cfg.wordlist_path.empty()) {
        std::println(stderr, "Error: --wordlist required for dictionary/rule attacks");
        return 1;
    }

    if (!cfg.hash_file_path.empty()) {
        std::optional<HashType> explicit_type;
        if (cfg.hash_type != "auto") {
            auto parsed = parse_hash_type(cfg.hash_type);
            if (!parsed.has_value()) {
                std::println(stderr, "Error: Unknown hash type '{}'", cfg.hash_type);
                return 1;
            }
            explicit_type = *parsed;
        }

        auto loaded = HashFileLoader::load(cfg.hash_file_path, explicit_type);
        if (!loaded.has_value()) {
            std::println(stderr, "Error: {}", crack_error_message(loaded.error()));
            return 1;
        }

        if (loaded->ordered_hashes.empty() || !loaded->detected_type.has_value()) {
            for (const auto &inv : loaded->invalid_lines) {
                std::println(stderr, "Warning: line {} skipped ({}): {}", inv.line_number,
                             inv.reason, inv.content);
            }
            std::println(stderr, "Error: No valid target hashes found in '{}'",
                         cfg.hash_file_path);
            return 1;
        }

        if (cfg.hash_type == "auto") {
            auto detection = HashDetector::detect_candidates(loaded->ordered_hashes.front());
            if (!detection) {
                std::println(stderr, "Error: {}", crack_error_message(detection.error()));
                return 1;
            }
            cfg.hash_detection = *detection;
        }
        if (!Progress::is_tty() && cfg.hash_detection &&
            cfg.hash_detection->confidence == DetectionConfidence::Ambiguous) {
            std::println(stderr,
                         "Warning: digest length is ambiguous between SHA2 and SHA3; "
                         "using {} by default. Select --type explicitly to choose the algorithm.",
                         HashDetector::type_name(*loaded->detected_type));
        }

        cfg.target_hashes = std::move(loaded->ordered_hashes);
        cfg.invalid_hash_lines = std::move(loaded->invalid_lines);
        cfg.duplicate_hash_count = loaded->duplicate_count;

        auto result = dispatch_batch_hasher(*loaded->detected_type, cfg);
        if (!result.has_value()) {
            std::println(stderr, "Error: {}", crack_error_message(result.error()));
            return 1;
        }

        if (!cfg.output_path.empty() && !write_batch_json_result(cfg.output_path, *result)) {
            std::println(stderr, "Error: Failed to write JSON report to '{}'", cfg.output_path);
            return 1;
        }

        return result->cracked.empty() ? 1 : 0;
    }

    HashType hash_type;
    if (cfg.hash_type == "auto") {
        auto detected = HashDetector::detect_candidates(cfg.target_hash);
        if (!detected.has_value()) {
            std::println(stderr, "Error: {}", crack_error_message(detected.error()));
            return 1;
        }
        cfg.hash_detection = *detected;
        hash_type = detected->candidates.front();
        if (!Progress::is_tty() && detected->confidence == DetectionConfidence::Ambiguous) {
            std::println(stderr,
                         "Warning: digest length is ambiguous between SHA2 and SHA3; "
                         "using {} by default. Select --type explicitly to choose the algorithm.",
                         hash_type == HashType::SHA256 ? "SHA256" : "SHA512");
        }
    } else {
        auto parsed = parse_hash_type(cfg.hash_type);
        if (!parsed.has_value()) {
            std::println(stderr, "Error: Unknown hash type '{}'", cfg.hash_type);
            return 1;
        }
        hash_type = *parsed;
    }

    auto result = dispatch_hasher(hash_type, cfg);

    if (result.has_value() && !cfg.output_path.empty() &&
        !write_json_result(cfg.output_path, *result)) {
        std::println(stderr, "Error: Failed to write JSON report to '{}'", cfg.output_path);
        return 1;
    }

    return result.has_value() ? 0 : 1;
}
