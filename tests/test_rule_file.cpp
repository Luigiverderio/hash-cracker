#include "src/rules/RuleFile.hpp"
#include "src/attack/RuleAttack.hpp"
#include "src/core/Engine.hpp"
#include "src/hash/SHA256Hasher.hpp"
#include <algorithm>
#include <gtest/gtest.h>
#include <memory>
#include <vector>

TEST(RuleFileTest, EveryOperation) {
    struct Case { std::string rule, input, expected; };
    const std::vector<Case> cases = {
        {":", "sEc", "sEc"}, {"c", "sEC", "SEC"}, {"u", "sEc", "SEC"},
        {"l", "sEC", "sec"}, {"r", "sec", "ces"}, {"$4", "sec", "sec4"},
        {"^4", "sec", "4sec"}, {"se3", "seec", "s33c"},
        {"sE3", "seec", "seec"}, {"$#", "sec", "sec#"},
        {"s#$", "##", "$$"}, {"^r", "sec", "rsec"},
        {"c", "", ""}, {"r", "", ""}, {"u", "", ""}, {"l", "", ""},
        {"sa@", "", ""}, {"$4", "", "4"}, {"^4", "", "4"}
    };
    for (const auto &test : cases) {
        SCOPED_TRACE(test.rule);
        auto rules = RuleFile::parse(test.rule);
        ASSERT_TRUE(rules);
        EXPECT_EQ(rules->apply(0, test.input), test.expected);
    }
}

TEST(RuleFileTest, CompositionIsLeftToRight) {
    auto rules = RuleFile::parse("c$4$2\n$4r\nr$4\nse3u^!\n");
    ASSERT_TRUE(rules);
    EXPECT_EQ(rules->apply(0, "sec"), "Sec42");
    EXPECT_EQ(rules->apply(1, "sec"), "4ces");
    EXPECT_EQ(rules->apply(2, "sec"), "ces4");
    EXPECT_EQ(rules->apply(3, "sec"), "!S3C");
}

TEST(RuleFileTest, CommentsWhitespaceCrLfAndLastLine) {
    auto rules = RuleFile::parse("# comment\r\n\r\n \t \r\n : # original\r\n c $4 $2 # suffix");
    ASSERT_TRUE(rules);
    EXPECT_EQ(rules->size(), 2);
    EXPECT_EQ(rules->apply(0, "sec"), "sec");
    EXPECT_EQ(rules->apply(1, "sec"), "Sec42");
}

TEST(RuleFileTest, InvalidRulesReportSourceLocation) {
    for (const std::string invalid : {"x", "$", "^", "s", "sa", "$ ", "s a", "c$4?"}) {
        auto rules = RuleFile::parse("# header\n\n" + invalid);
        ASSERT_FALSE(rules) << invalid;
        EXPECT_EQ(rules.error().line, 3);
        EXPECT_GT(rules.error().column, 0);
        EXPECT_FALSE(rules.error().message.empty());
    }
    EXPECT_FALSE(RuleFile::parse("# no rules\n \n"));
    EXPECT_FALSE(RuleFile::load("tests/data/nonexistent.rules"));
    // A directory may open as an ifstream on Linux, but reading it must fail safely.
    EXPECT_FALSE(RuleFile::load("tests/data"));
}

TEST(RuleFileTest, LoadsDemoFile) {
    auto rules = RuleFile::load("tests/data/sec42.rules");
    ASSERT_TRUE(rules);
    EXPECT_EQ(rules->size(), 2);
    EXPECT_EQ(rules->apply(1, "sec"), "Sec42");
}

static std::shared_ptr<const RuleFile> demo_rules() {
    return std::make_shared<const RuleFile>(*RuleFile::parse(":\nc$4$2"));
}

TEST(CustomRuleAttackTest, AppliesOnlyFileRulesAndReportsProgress) {
    auto attack = RuleAttack::create("tests/data/sec_wordlist.txt", false, 0, 1, demo_rules());
    ASSERT_TRUE(attack);
    EXPECT_EQ(attack->total(), 2);
    EXPECT_EQ(attack->progress(), 0);
    ASSERT_EQ(*attack->next(), "sec");
    ASSERT_EQ(*attack->next(), "Sec42");
    EXPECT_EQ(attack->progress(), 2);
    EXPECT_FALSE(attack->next());
    EXPECT_FALSE(attack->next());
    auto only_upper = std::make_shared<const RuleFile>(*RuleFile::parse("u"));
    auto upper = RuleAttack::create("tests/data/sec_wordlist.txt", false, 0, 1, only_upper);
    ASSERT_TRUE(upper);
    EXPECT_EQ(*upper->next(), "SEC");
    EXPECT_FALSE(upper->next());
}

TEST(CustomRuleAttackTest, ThreadPartitionsCoverAllCandidates) {
    auto rules = demo_rules();
    auto full = RuleAttack::create("tests/data/small_wordlist.txt", false, 0, 1, rules);
    ASSERT_TRUE(full);
    std::vector<std::string> expected, actual;
    while (auto candidate = full->next()) expected.push_back(*candidate);
    std::size_t total = 0;
    for (unsigned thread = 0; thread < 3; ++thread) {
        auto part = RuleAttack::create("tests/data/small_wordlist.txt", false, thread, 3, rules);
        ASSERT_TRUE(part);
        total += part->total();
        while (auto candidate = part->next()) actual.push_back(*candidate);
    }
    std::ranges::sort(expected);
    std::ranges::sort(actual);
    EXPECT_EQ(actual, expected);
    EXPECT_EQ(actual.size(), 20);
    EXPECT_EQ(total, actual.size());
}

TEST(CustomRuleAttackTest, RejectsInvalidConfigurationAndMissingDictionary) {
    EXPECT_FALSE(RuleAttack::create("tests/data/sec_wordlist.txt", true, 0, 1, demo_rules()));
    EXPECT_FALSE(RuleAttack::create("tests/data/sec_wordlist.txt", false, 0, 0, demo_rules()));
    EXPECT_FALSE(RuleAttack::create("tests/data/sec_wordlist.txt", false, 1, 1, demo_rules()));
    EXPECT_FALSE(RuleAttack::create("missing.txt", false, 0, 1, demo_rules()));
}

TEST(CustomRuleEngineTest, RecoversSec42WithOneAndTwoThreads) {
    SHA256Hasher hasher;
    for (unsigned threads : {1U, 2U}) {
        CrackConfig cfg;
        cfg.wordlist_path = "tests/data/sec_wordlist.txt";
        cfg.target_hash = hasher.hash("Sec42");
        cfg.use_rules = true;
        cfg.custom_rules = demo_rules();
        cfg.thread_count = threads;
        auto pure = Engine::crack<SHA256Hasher, DictionaryAttack>(cfg);
        ASSERT_FALSE(pure);
        EXPECT_EQ(pure.error(), CrackError::Exhausted);
        auto result = Engine::crack<SHA256Hasher, RuleAttack>(cfg);
        ASSERT_TRUE(result);
        EXPECT_EQ(result->plaintext, "Sec42");
        EXPECT_EQ(result->candidates_tested, 2);
    }
}

TEST(CustomRuleEngineTest, BatchAndSaltUseCustomCandidates) {
    SHA256Hasher hasher;
    CrackConfig cfg;
    cfg.wordlist_path = "tests/data/sec_wordlist.txt";
    cfg.target_hashes = {hasher.hash("saltsec"), hasher.hash("saltSec42"), hasher.hash("absent")};
    cfg.salt = "salt";
    cfg.use_rules = true;
    cfg.custom_rules = demo_rules();
    cfg.thread_count = 2;
    auto result = Engine::crack_batch<SHA256Hasher, RuleAttack>(cfg);
    ASSERT_TRUE(result);
    EXPECT_EQ(result->cracked.size(), 2);
    EXPECT_EQ(result->uncracked.size(), 1);
    EXPECT_EQ(result->candidates_tested, 2);
}
