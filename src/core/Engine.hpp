/*
©AngelaMos | 2026
Engine.hpp

Template-driven crack engine orchestrating threads, attacks, and progress

Engine::crack<H, A> runs a single-target crack session, while
Engine::crack_batch<H, A> cracks an entire batch of unique target hashes in a
single pass over the candidate space using an std::unordered_set<std::string>
for O(1) lookup per candidate. Each worker thread hashes candidates through
Hasher H, prepending or appending salt if configured, and compares against the
target(s). Candidate counts are flushed from thread-local accumulators to the
shared atomic counter every 1024 iterations to reduce contention.

Key exports:
  Engine::crack<H, A>       - Runs a full single-target crack session
  Engine::crack_batch<H, A> - Runs a multi-target batch crack session

Connects to:
  config/Config.hpp           - CrackConfig, CrackResult, BatchCrackResult
  core/Concepts.hpp           - Hasher and AttackStrategy concept constraints
  hash/HashDetector.hpp       - Hex validation and normalization for batch mode
  io/HashFileLoader.hpp       - Batch hash file loading when hash_file_path is set
  threading/ThreadPool.hpp    - ThreadPool for parallel worker dispatch
  display/Progress.hpp        - Progress for live terminal feedback
  attack/MaskAttack.hpp       - instantiated when A = MaskAttack
  attack/BruteForceAttack.hpp - instantiated when A = BruteForceAttack
  attack/DictionaryAttack.hpp - instantiated when A = DictionaryAttack
  attack/RuleAttack.hpp       - instantiated when A = RuleAttack
  main.cpp                    - called from dispatch_attack / dispatch_batch_attack
*/

#pragma once

#include "src/attack/BruteForceAttack.hpp"
#include "src/attack/DictionaryAttack.hpp"
#include "src/attack/MaskAttack.hpp"
#include "src/attack/RuleAttack.hpp"
#include "src/config/Config.hpp"
#include "src/core/Concepts.hpp"
#include "src/display/Progress.hpp"
#include "src/hash/HashDetector.hpp"
#include "src/io/HashFileLoader.hpp"
#include "src/threading/ThreadPool.hpp"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <expected>
#include <format>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

class Engine {
  public:
    template <Hasher H, AttackStrategy A>
    static auto crack(const CrackConfig &cfg) -> std::expected<CrackResult, CrackError>;

    template <Hasher H, AttackStrategy A>
    static auto crack_batch(const CrackConfig &cfg) -> std::expected<BatchCrackResult, CrackError>;

  private:
    static std::string_view resolve_attack_name(const CrackConfig &cfg) {
        if (!cfg.mask.empty()) {
            return "Mask";
        }
        if (cfg.bruteforce) {
            return "Brute Force";
        }
        if (cfg.use_rules) {
            return "Rules";
        }
        return "Dictionary";
    }

    static std::string attack_label(const CrackConfig &cfg, std::size_t total) {
        if (!cfg.mask.empty()) {
            return std::format("Mask ({} candidates)", total);
        }
        return std::string(resolve_attack_name(cfg));
    }

    static std::string apply_salt(std::string_view candidate, const CrackConfig &cfg) {
        if (cfg.salt.empty()) {
            return std::string(candidate);
        }
        if (cfg.salt_position == "prepend") {
            return cfg.salt + std::string(candidate);
        }
        return std::string(candidate) + cfg.salt;
    }

    template <AttackStrategy A>
    static auto make_worker_attack(const CrackConfig &cfg, unsigned tid, unsigned total) {
        if constexpr (std::same_as<A, MaskAttack>) {
            return MaskAttack::create(cfg.mask, tid, total);
        } else if constexpr (std::same_as<A, BruteForceAttack>) {
            return std::expected<BruteForceAttack, CrackError>(
                BruteForceAttack(cfg.charset, cfg.max_length, tid, total));
        } else if constexpr (std::same_as<A, RuleAttack>) {
            return RuleAttack::create(cfg.wordlist_path, cfg.chain_rules, tid, total, cfg.custom_rules);
        } else {
            return DictionaryAttack::create(cfg.wordlist_path, tid, total);
        }
    }

    template <AttackStrategy A>
    static auto estimate_total_candidates(const CrackConfig &cfg)
        -> std::expected<std::size_t, CrackError> {
        if constexpr (std::same_as<A, MaskAttack>) {
            auto probe = MaskAttack::create(cfg.mask, 0, 1);
            if (!probe) {
                return std::unexpected(probe.error());
            }
            return probe->total();
        } else if constexpr (std::same_as<A, BruteForceAttack>) {
            BruteForceAttack probe(cfg.charset, cfg.max_length, 0, 1);
            return probe.total();
        } else if constexpr (std::same_as<A, RuleAttack>) {
            auto probe = DictionaryAttack::create(cfg.wordlist_path, 0, 1);
            if (!probe.has_value()) {
                return std::unexpected(probe.error());
            }
            if (cfg.custom_rules) {
                auto attack = RuleAttack::create(cfg.wordlist_path, cfg.chain_rules, 0, 1,
                                               cfg.custom_rules);
                if (!attack) return std::unexpected(attack.error());
                return attack->total();
            }
            return probe->total() * 2005;
        } else {
            auto probe = DictionaryAttack::create(cfg.wordlist_path, 0, 1);
            if (!probe.has_value()) {
                return std::unexpected(probe.error());
            }
            return probe->total();
        }
    }
};

template <Hasher H, AttackStrategy A>
auto Engine::crack(const CrackConfig &cfg) -> std::expected<CrackResult, CrackError> {
    unsigned thread_count =
        cfg.thread_count > 0 ? cfg.thread_count : std::thread::hardware_concurrency();
    thread_count = std::max(1U, thread_count);

    ThreadPool pool(thread_count);

    auto estimate = estimate_total_candidates<A>(cfg);
    if (!estimate) return std::unexpected(estimate.error());
    std::size_t total_estimate = *estimate;

    auto mode_label = attack_label(cfg, total_estimate);
    Progress progress(H::name(), mode_label, thread_count, total_estimate, pool.state().found,
                      pool.state().tested_count, nullptr, 0, cfg.hash_detection);

    if (Progress::is_tty()) {
        progress.print_banner();
        std::puts("");
        std::puts("");
        std::puts("");
    }

    auto start = std::chrono::steady_clock::now();

    std::jthread display_thread;
    if (Progress::is_tty()) {
        display_thread = std::jthread([&](std::stop_token st) {
            while (!st.stop_requested() && !pool.state().found.load(std::memory_order_relaxed)) {
                progress.update();
                std::this_thread::sleep_for(std::chrono::milliseconds(config::PROGRESS_UPDATE_MS));
            }
        });
    }

    pool.run([&](unsigned tid, unsigned total, SharedState &state) {
        H hasher;

        auto attack = make_worker_attack<A>(cfg, tid, total);
        if (!attack.has_value()) {
            return;
        }

        std::size_t local_count = 0;
        while (!state.found.load(std::memory_order_relaxed)) {
            auto candidate = attack->next();
            if (!candidate.has_value()) {
                break;
            }

            std::string to_hash = apply_salt(*candidate, cfg);

            ++local_count;
            if (hasher.hash(to_hash) == cfg.target_hash) {
                state.set_result(std::move(*candidate));
                break;
            }

            if ((local_count & 0x3FF) == 0) {
                state.tested_count.fetch_add(local_count, std::memory_order_relaxed);
                local_count = 0;
            }
        }
        state.tested_count.fetch_add(local_count, std::memory_order_relaxed);
    });

    if (display_thread.joinable()) {
        display_thread.request_stop();
        display_thread.join();
    }

    auto end = std::chrono::steady_clock::now();
    double elapsed = std::chrono::duration<double>(end - start).count();
    auto tested = pool.state().tested_count.load(std::memory_order_relaxed);

    auto &state = pool.state();
    if (state.found.load(std::memory_order_relaxed) && state.result.has_value()) {
        double speed = (elapsed > 0.0) ? static_cast<double>(tested) / elapsed : 0.0;
        CrackResult result{.plaintext = *state.result,
                           .hash = cfg.target_hash,
                           .algorithm = std::string(H::name()),
                           .elapsed_seconds = elapsed,
                           .candidates_tested = tested,
                           .hashes_per_second = speed};

        progress.print_cracked(result);
        return result;
    }

    progress.print_exhausted(cfg.target_hash, H::name());
    return std::unexpected(CrackError::Exhausted);
}

template <Hasher H, AttackStrategy A>
auto Engine::crack_batch(const CrackConfig &cfg) -> std::expected<BatchCrackResult, CrackError> {
    std::unordered_set<std::string> target_set_mutable;
    std::vector<std::string> ordered_targets;
    std::vector<InvalidHashLine> invalid_lines = cfg.invalid_hash_lines;
    std::size_t duplicate_targets = cfg.duplicate_hash_count;

    if (!cfg.target_hashes.empty()) {
        for (std::size_t i = 0; i < cfg.target_hashes.size(); ++i) {
            const auto &raw = cfg.target_hashes[i];
            if (!HashDetector::is_valid_hex(raw)) {
                invalid_lines.push_back(InvalidHashLine{
                    .line_number = i + 1,
                    .content = raw,
                    .reason = "non-hexadecimal characters",
                });
                continue;
            }
            if (raw.size() != H::digest_length()) {
                invalid_lines.push_back(InvalidHashLine{
                    .line_number = i + 1,
                    .content = raw,
                    .reason = std::format("invalid length for {} (expected {}, got {})", H::name(),
                                          H::digest_length(), raw.size()),
                });
                continue;
            }
            std::string normalized = HashDetector::normalize_hex(raw);
            auto [it, inserted] = target_set_mutable.insert(normalized);
            if (inserted) {
                ordered_targets.push_back(std::move(normalized));
            } else {
                ++duplicate_targets;
            }
        }
    } else if (!cfg.hash_file_path.empty()) {
        auto loaded =
            HashFileLoader::load_for_length(cfg.hash_file_path, H::digest_length(), H::name());
        if (!loaded.has_value()) {
            return std::unexpected(loaded.error());
        }
        target_set_mutable = std::move(loaded->targets);
        ordered_targets = std::move(loaded->ordered_hashes);
        invalid_lines = std::move(loaded->invalid_lines);
        duplicate_targets = loaded->duplicate_count;
    } else {
        return std::unexpected(CrackError::InvalidConfig);
    }

    if (target_set_mutable.empty()) {
        return std::unexpected(CrackError::InvalidHash);
    }

    auto total_estimate = estimate_total_candidates<A>(cfg);
    if (!total_estimate.has_value()) {
        return std::unexpected(total_estimate.error());
    }

    unsigned thread_count =
        cfg.thread_count > 0 ? cfg.thread_count : std::thread::hardware_concurrency();
    thread_count = std::max(1U, thread_count);

    const std::unordered_set<std::string> target_set = std::move(target_set_mutable);
    const std::size_t total_targets = ordered_targets.size();

    ThreadPool pool(thread_count);
    std::mutex batch_mutex;
    std::unordered_map<std::string, std::string> cracked_map;
    alignas(64) std::atomic<std::size_t> cracked_count{0};

    auto mode_label = std::format("{} (Batch: {})", attack_label(cfg, *total_estimate), total_targets);
    Progress progress(H::name(), mode_label, thread_count, *total_estimate, pool.state().found,
                      pool.state().tested_count, &cracked_count, total_targets,
                      cfg.hash_detection);

    if (Progress::is_tty()) {
        progress.print_banner();
        std::puts("");
        std::puts("");
        std::puts("");
    }

    auto start = std::chrono::steady_clock::now();

    std::jthread display_thread;
    if (Progress::is_tty()) {
        display_thread = std::jthread([&](std::stop_token st) {
            while (!st.stop_requested() && !pool.state().found.load(std::memory_order_relaxed)) {
                progress.update();
                std::this_thread::sleep_for(std::chrono::milliseconds(config::PROGRESS_UPDATE_MS));
            }
        });
    }

    pool.run([&](unsigned tid, unsigned worker_count, SharedState &shared) {
        H hasher;

        auto attack = make_worker_attack<A>(cfg, tid, worker_count);
        if (!attack.has_value()) {
            return;
        }

        std::size_t local_count = 0;
        while (!shared.found.load(std::memory_order_relaxed)) {
            auto candidate = attack->next();
            if (!candidate.has_value()) {
                break;
            }

            std::string to_hash = apply_salt(*candidate, cfg);
            std::string digest = hasher.hash(to_hash);

            ++local_count;
            if ((local_count & 0x3FF) == 0) {
                shared.tested_count.fetch_add(local_count, std::memory_order_relaxed);
                local_count = 0;
            }

            if (target_set.contains(digest)) {
                bool all_cracked = false;
                {
                    auto lock = std::lock_guard{batch_mutex};
                    auto [it, inserted] =
                        cracked_map.try_emplace(std::move(digest), std::move(*candidate));
                    if (inserted) {
                        auto new_count =
                            cracked_count.fetch_add(1, std::memory_order_relaxed) + 1;
                        if (new_count >= total_targets) {
                            all_cracked = true;
                        }
                    }
                }
                if (all_cracked) {
                    shared.found.store(true, std::memory_order_relaxed);
                    break;
                }
            }
        }
        shared.tested_count.fetch_add(local_count, std::memory_order_relaxed);
    });

    if (display_thread.joinable()) {
        display_thread.request_stop();
        display_thread.join();
    }

    auto end = std::chrono::steady_clock::now();
    double elapsed = std::chrono::duration<double>(end - start).count();
    auto tested = pool.state().tested_count.load(std::memory_order_relaxed);
    double speed = (elapsed > 0.0) ? static_cast<double>(tested) / elapsed : 0.0;

    BatchCrackResult result;
    result.invalid_lines = std::move(invalid_lines);
    result.algorithm = std::string(H::name());
    result.elapsed_seconds = elapsed;
    result.candidates_tested = tested;
    result.hashes_per_second = speed;
    result.total_targets = total_targets;
    result.duplicate_targets = duplicate_targets;

    result.cracked.reserve(cracked_map.size());
    for (const auto &target : ordered_targets) {
        auto it = cracked_map.find(target);
        if (it != cracked_map.end()) {
            result.cracked.push_back(BatchCrackEntry{.hash = target, .plaintext = it->second});
        } else {
            result.uncracked.push_back(target);
        }
    }

    progress.print_batch_summary(result);
    return result;
}
