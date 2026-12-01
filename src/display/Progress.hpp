/*
©AngelaMos | 2026
Progress.hpp

Terminal progress display with live speed, ETA, and result rendering

Connects to:
  display/Progress.cpp  - implementation of banner, update loop, and result display
  config/Config.hpp     - color, box, symbol constants and PROGRESS_* settings
  core/Engine.hpp       - Engine::crack creates Progress and calls update in a jthread
*/

#pragma once

#include "src/hash/HashDetector.hpp"
#include <atomic>
#include <chrono>
#include <cstddef>
#include <optional>
#include <string>
#include <string_view>

struct BatchCrackResult;
struct CrackResult;

class Progress {
  public:
    Progress(std::string_view algorithm, std::string_view attack_mode, unsigned thread_count,
             std::size_t total_candidates, const std::atomic<bool> &found,
             const std::atomic<std::size_t> &tested,
             const std::atomic<std::size_t> *cracked_count = nullptr,
             std::size_t total_targets = 0,
             std::optional<HashDetection> detection = std::nullopt);

    void print_banner() const;
    void update();
    void print_cracked(const CrackResult &result) const;
    void print_exhausted(std::string_view hash, std::string_view algorithm) const;
    void print_batch_summary(const BatchCrackResult &result) const;
    static bool is_tty();

  private:
    std::string algorithm_;
    std::string attack_mode_;
    unsigned thread_count_;
    std::size_t total_;
    const std::atomic<bool> &found_;
    const std::atomic<std::size_t> &tested_;
    const std::atomic<std::size_t> *cracked_count_;
    std::size_t total_targets_;
    std::optional<HashDetection> detection_;

    std::chrono::steady_clock::time_point start_time_;

    static std::size_t terminal_width();
    std::string render_bar(double fraction, std::size_t width) const;
    static std::string format_count(std::size_t n);
    static std::string format_time(double seconds);
    static std::string format_speed(double hps);
};
