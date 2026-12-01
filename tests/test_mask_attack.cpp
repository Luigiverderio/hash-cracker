#include "src/attack/MaskAttack.hpp"
#include "src/config/Config.hpp"
#include "src/core/Engine.hpp"
#include "src/hash/SHA256Hasher.hpp"
#include <gtest/gtest.h>
#include <limits>
#include <set>
#include <string>
#include <utility>
#include <vector>

static_assert(AttackStrategy<MaskAttack>);

TEST(MaskAttackTest, SupportsEveryPlaceholderWithoutDuplicateCandidates) {
    const auto all = std::string(config::CHARSET_LOWER) + std::string(config::CHARSET_UPPER) +
                     std::string(config::CHARSET_DIGITS) + std::string(config::CHARSET_SPECIAL);
    const std::vector<std::pair<std::string, std::string>> cases = {
        {"?l", std::string(config::CHARSET_LOWER)}, {"?u", std::string(config::CHARSET_UPPER)},
        {"?d", std::string(config::CHARSET_DIGITS)}, {"?s", std::string(config::CHARSET_SPECIAL)},
        {"?a", all}, {"??", "?"}, {"X", "X"}};
    for (const auto &[mask, alphabet] : cases) {
        SCOPED_TRACE(mask);
        auto attack = MaskAttack::create(mask, 0, 1);
        ASSERT_TRUE(attack.has_value());
        EXPECT_EQ(attack->total(), alphabet.size());
        std::set<std::string> unique;
        for (char c : alphabet) {
            auto candidate = attack->next();
            ASSERT_TRUE(candidate.has_value());
            EXPECT_EQ(*candidate, std::string(1, c));
            EXPECT_TRUE(unique.insert(*candidate).second);
        }
        EXPECT_FALSE(attack->next().has_value());
        EXPECT_FALSE(attack->next().has_value());
        EXPECT_EQ(attack->progress(), alphabet.size());
    }
}

TEST(MaskAttackTest, CoversSecDigitsExactlyWithOneAndMultiplePartitions) {
    for (unsigned threads : {1U, 2U, 3U, 7U, 128U}) {
        SCOPED_TRACE(threads);
        std::set<std::string> candidates;
        std::size_t generated = 0;
        for (unsigned tid = 0; tid < threads; ++tid) {
            auto attack = MaskAttack::create("Sec?d?d", tid, threads);
            ASSERT_TRUE(attack.has_value());
            EXPECT_EQ(attack->total(), 100);
            EXPECT_EQ(attack->progress(), 0);
            std::size_t partition_count = 0;
            while (auto candidate = attack->next()) {
                EXPECT_TRUE(candidates.insert(*candidate).second);
                ++partition_count;
                EXPECT_EQ(attack->progress(), partition_count);
            }
            EXPECT_EQ(attack->progress(), partition_count);
            generated += partition_count;
        }
        EXPECT_EQ(generated, 100);
        for (char first = '0'; first <= '9'; ++first) {
            for (char second = '0'; second <= '9'; ++second) {
                EXPECT_TRUE(candidates.contains(std::string("Sec") + first + second));
            }
        }
    }
}

TEST(MaskAttackTest, MixedRadixEnumeratesTheEntireCartesianProductInOrder) {
    auto attack = MaskAttack::create("?d?l", 0, 1);
    ASSERT_TRUE(attack.has_value());
    EXPECT_EQ(attack->total(), 260);
    for (char digit = '0'; digit <= '9'; ++digit) {
        for (char letter = 'a'; letter <= 'z'; ++letter) {
            auto candidate = attack->next();
            ASSERT_TRUE(candidate.has_value());
            EXPECT_EQ(*candidate, std::string(1, digit) + letter);
        }
    }
    EXPECT_FALSE(attack->next().has_value());
}

TEST(MaskAttackTest, LiteralsAndEscapedQuestionMarksHaveOneCandidate) {
    auto attack = MaskAttack::create("Sec42??", 0, 1);
    ASSERT_TRUE(attack.has_value());
    EXPECT_EQ(attack->total(), 1);
    EXPECT_EQ(*attack->next(), "Sec42?");
    EXPECT_FALSE(attack->next().has_value());
}

TEST(MaskAttackTest, RejectsEmptyUnknownAndIncompleteMasks) {
    for (const auto mask : {"", "?", "?z", "Sec?", "???", "?D"}) {
        auto attack = MaskAttack::create(mask, 0, 1);
        ASSERT_FALSE(attack.has_value()) << mask;
        EXPECT_EQ(attack.error(), CrackError::InvalidConfig);
    }
}

TEST(MaskAttackTest, RejectsInvalidThreadPartitions) {
    for (const auto &[tid, total] : {std::pair{0U, 0U}, {1U, 1U}, {5U, 2U}}) {
        auto attack = MaskAttack::create("?d", tid, total);
        ASSERT_FALSE(attack.has_value());
        EXPECT_EQ(attack.error(), CrackError::InvalidConfig);
    }
}

TEST(MaskAttackTest, ChecksOverflowAndGeneratesLargeValidSpacesOnDemand) {
    std::string mask;
    std::size_t expected_total = 1;
    for (int i = 0; i < std::numeric_limits<std::size_t>::digits10; ++i) {
        mask += "?d";
        expected_total *= 10;
    }
    auto large = MaskAttack::create(mask, 0, 2);
    ASSERT_TRUE(large.has_value());
    EXPECT_EQ(large->total(), expected_total);
    EXPECT_EQ(*large->next(), std::string(mask.size() / 2, '0'));
    auto overflow = MaskAttack::create(mask + "?d", 0, 1);
    ASSERT_FALSE(overflow.has_value());
    EXPECT_EQ(overflow.error(), CrackError::KeyspaceOverflow);
}

TEST(MaskEngineTest, RecoversSec42WithTwoThreadsAndSalt) {
    for (const auto position : {"prepend", "append"}) {
        CrackConfig cfg;
        cfg.mask = "Sec?d?d";
        cfg.thread_count = 2;
        cfg.salt = "test-salt";
        cfg.salt_position = position;
        const auto input = cfg.salt_position == "prepend" ? cfg.salt + "Sec42" : "Sec42" + cfg.salt;
        cfg.target_hash = SHA256Hasher{}.hash(input);
        auto result = Engine::crack<SHA256Hasher, MaskAttack>(cfg);
        ASSERT_TRUE(result.has_value());
        EXPECT_EQ(result->plaintext, "Sec42");
        EXPECT_EQ(result->algorithm, "SHA256");
        EXPECT_GT(result->candidates_tested, 0);
        EXPECT_LE(result->candidates_tested, 100);
    }
}

TEST(MaskEngineTest, BatchCoversAllCandidatesAndReportsAbsentTargets) {
    CrackConfig cfg;
    cfg.mask = "Sec?d?d";
    cfg.thread_count = 2;
    for (const auto word : {"Sec00", "Sec42", "Sec99", "outside-the-mask"}) {
        cfg.target_hashes.push_back(SHA256Hasher{}.hash(word));
    }
    auto result = Engine::crack_batch<SHA256Hasher, MaskAttack>(cfg);
    ASSERT_TRUE(result.has_value());
    ASSERT_EQ(result->cracked.size(), 3);
    EXPECT_EQ(result->cracked[0].plaintext, "Sec00");
    EXPECT_EQ(result->cracked[1].plaintext, "Sec42");
    EXPECT_EQ(result->cracked[2].plaintext, "Sec99");
    EXPECT_EQ(result->uncracked.size(), 1);
    EXPECT_EQ(result->candidates_tested, 100);
}

TEST(MaskEngineTest, RejectsInvalidMasksBeforeSearching) {
    CrackConfig cfg;
    cfg.mask = "?z";
    cfg.thread_count = 2;
    cfg.target_hash = SHA256Hasher{}.hash("Sec42");
    auto result = Engine::crack<SHA256Hasher, MaskAttack>(cfg);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), CrackError::InvalidConfig);
}
