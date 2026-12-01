#include "src/attack/MaskAttack.hpp"
#include "src/config/Config.hpp"
#include <algorithm>
#include <limits>
#include <utility>

std::expected<MaskAttack, CrackError>
MaskAttack::create(std::string_view mask, unsigned thread_index, unsigned total_threads) {
    if (mask.empty() || total_threads == 0 || thread_index >= total_threads) {
        return std::unexpected(CrackError::InvalidConfig);
    }

    std::vector<std::string> positions;
    std::size_t keyspace = 1;
    for (std::size_t i = 0; i < mask.size(); ++i) {
        std::string alphabet;
        if (mask[i] != '?') {
            alphabet = mask[i];
        } else {
            if (++i == mask.size()) {
                return std::unexpected(CrackError::InvalidConfig);
            }
            switch (mask[i]) {
                case 'l': alphabet = config::CHARSET_LOWER; break;
                case 'u': alphabet = config::CHARSET_UPPER; break;
                case 'd': alphabet = config::CHARSET_DIGITS; break;
                case 's': alphabet = config::CHARSET_SPECIAL; break;
                case 'a':
                    alphabet = std::string(config::CHARSET_LOWER) +
                               std::string(config::CHARSET_UPPER) +
                               std::string(config::CHARSET_DIGITS) +
                               std::string(config::CHARSET_SPECIAL);
                    break;
                case '?': alphabet = "?"; break;
                default: return std::unexpected(CrackError::InvalidConfig);
            }
        }
        if (keyspace > std::numeric_limits<std::size_t>::max() / alphabet.size()) {
            return std::unexpected(CrackError::KeyspaceOverflow);
        }
        keyspace *= alphabet.size();
        positions.push_back(std::move(alphabet));
    }
    return MaskAttack(std::move(positions), keyspace, thread_index, total_threads);
}

MaskAttack::MaskAttack(std::vector<std::string> positions, std::size_t keyspace,
                       unsigned thread_index, unsigned total_threads)
    : positions_(std::move(positions)), total_keyspace_(keyspace) {
    const std::size_t per_thread = keyspace / total_threads;
    const std::size_t remainder = keyspace % total_threads;
    start_index_ = thread_index * per_thread +
                   std::min(static_cast<std::size_t>(thread_index), remainder);
    end_index_ = start_index_ + per_thread + (thread_index < remainder ? 1U : 0U);
    current_index_ = start_index_;
}

std::string MaskAttack::index_to_candidate(std::size_t index) const {
    std::string candidate(positions_.size(), '\0');
    for (std::size_t i = positions_.size(); i > 0; --i) {
        const auto &alphabet = positions_[i - 1];
        candidate[i - 1] = alphabet[index % alphabet.size()];
        index /= alphabet.size();
    }
    return candidate;
}

std::expected<std::string, AttackComplete> MaskAttack::next() {
    if (current_index_ == end_index_) {
        return std::unexpected(AttackComplete{});
    }
    return index_to_candidate(current_index_++);
}

std::size_t MaskAttack::total() const { return total_keyspace_; }
std::size_t MaskAttack::progress() const { return current_index_ - start_index_; }
