/*
©AngelaMos | 2026
test_batch.cpp

Unit and integration tests for batch hash loading and cracking (Challenge 2)

Verifies HashFileLoader parsing, whitespace/CRLF handling, uppercase hex
normalization, duplicate deduplication, invalid line diagnostics, algorithm
auto-detection, and Engine::crack_batch across dictionary, brute-force, and
rule-based attacks with multi-threading and salts.

Connects to:
  io/HashFileLoader.hpp       - HashFileLoader::load and load_for_length
  core/Engine.hpp             - Engine::crack_batch
  hash/MD5Hasher.hpp et al.   - Hashers for test fixtures
  tests/data/small_wordlist.txt - Test wordlist fixture
*/

#include "src/core/Engine.hpp"
#include "src/hash/MD5Hasher.hpp"
#include "src/hash/SHA1Hasher.hpp"
#include "src/hash/SHA256Hasher.hpp"
#include "src/io/HashFileLoader.hpp"
#include <algorithm>
#include <atomic>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <string>
#include <string_view>

namespace {

class TempHashFile {
  public:
    explicit TempHashFile(std::string_view content) {
        static std::atomic<std::size_t> counter{0};
        auto id = counter.fetch_add(1, std::memory_order_relaxed);
        path_ = std::filesystem::temp_directory_path() /
                ("hashcracker_batch_test_" + std::to_string(id) + ".txt");
        std::ofstream out(path_, std::ios::binary | std::ios::trunc);
        out.write(content.data(), static_cast<std::streamsize>(content.size()));
    }

    ~TempHashFile() {
        std::error_code ec;
        std::filesystem::remove(path_, ec);
    }

    TempHashFile(const TempHashFile &) = delete;
    TempHashFile &operator=(const TempHashFile &) = delete;

    std::string path() const { return path_.string(); }

  private:
    std::filesystem::path path_;
};

std::string to_upper(std::string_view s) {
    std::string result;
    result.reserve(s.size());
    for (char c : s) {
        result.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
    }
    return result;
}

} // namespace

TEST(HashFileLoaderTest, LoadsValidSHA256AndNormalizesUppercase) {
    SHA256Hasher hasher;
    auto h1 = hasher.hash("password");
    auto h2 = to_upper(hasher.hash("dragon"));

    TempHashFile file(h1 + "\n" + h2 + "\n");
    auto loaded = HashFileLoader::load(file.path(), HashType::SHA256);

    ASSERT_TRUE(loaded.has_value());
    EXPECT_EQ(loaded->ordered_hashes.size(), 2U);
    EXPECT_EQ(loaded->ordered_hashes[0], h1);
    EXPECT_EQ(loaded->ordered_hashes[1], hasher.hash("dragon"));
    EXPECT_TRUE(loaded->targets.contains(hasher.hash("dragon")));
    EXPECT_TRUE(loaded->invalid_lines.empty());
    EXPECT_EQ(loaded->duplicate_count, 0U);
}

TEST(HashFileLoaderTest, HandlesCRLFWhitespaceBlankLinesAndDuplicates) {
    MD5Hasher hasher;
    auto h1 = hasher.hash("password");
    auto h2 = hasher.hash("monkey");

    std::string content = "\r\n  " + h1 + "  \r\n\t\r\n" + to_upper(h1) + "\r\n  " + h2 + "\t\r\n";
    TempHashFile file(content);
    auto loaded = HashFileLoader::load(file.path(), HashType::MD5);

    ASSERT_TRUE(loaded.has_value());
    ASSERT_EQ(loaded->ordered_hashes.size(), 2U);
    EXPECT_EQ(loaded->ordered_hashes[0], h1);
    EXPECT_EQ(loaded->ordered_hashes[1], h2);
    EXPECT_EQ(loaded->duplicate_count, 1U);
    EXPECT_TRUE(loaded->invalid_lines.empty());
}

TEST(HashFileLoaderTest, ReportsInvalidLinesWithExplicitAlgorithm) {
    SHA256Hasher sha256;
    MD5Hasher md5;
    auto valid = sha256.hash("shadow");
    auto wrong_len = md5.hash("shadow");

    std::string content = "not_a_hex_hash!\n" + valid + "\n" + wrong_len + "\n";
    TempHashFile file(content);
    auto loaded = HashFileLoader::load(file.path(), HashType::SHA256);

    ASSERT_TRUE(loaded.has_value());
    ASSERT_EQ(loaded->ordered_hashes.size(), 1U);
    EXPECT_EQ(loaded->ordered_hashes[0], valid);
    ASSERT_EQ(loaded->invalid_lines.size(), 2U);
    EXPECT_EQ(loaded->invalid_lines[0].line_number, 1U);
    EXPECT_EQ(loaded->invalid_lines[0].content, "not_a_hex_hash!");
    EXPECT_EQ(loaded->invalid_lines[1].line_number, 3U);
    EXPECT_EQ(loaded->invalid_lines[1].content, wrong_len);
}

TEST(HashFileLoaderTest, AutoDetectsAlgorithmAndRejectsMismatchedLengths) {
    MD5Hasher md5;
    SHA256Hasher sha256;
    auto md5_a = md5.hash("qwerty");
    auto md5_b = md5.hash("letmein");
    auto sha_other = sha256.hash("qwerty");

    std::string content = "badline$$\n"
                          "abcd1234\n" +
                          md5_a + "\n" + sha_other + "\n" + md5_b + "\n";
    TempHashFile file(content);
    auto loaded = HashFileLoader::load(file.path(), std::nullopt);

    ASSERT_TRUE(loaded.has_value());
    ASSERT_TRUE(loaded->detected_type.has_value());
    EXPECT_EQ(*loaded->detected_type, HashType::MD5);
    ASSERT_EQ(loaded->ordered_hashes.size(), 2U);
    EXPECT_EQ(loaded->ordered_hashes[0], md5_a);
    EXPECT_EQ(loaded->ordered_hashes[1], md5_b);
    ASSERT_EQ(loaded->invalid_lines.size(), 3U);
    EXPECT_EQ(loaded->invalid_lines[0].line_number, 1U);
    EXPECT_EQ(loaded->invalid_lines[1].line_number, 2U);
    EXPECT_EQ(loaded->invalid_lines[2].line_number, 4U);
}

TEST(HashFileLoaderTest, ReturnsFileNotFoundForMissingFile) {
    auto loaded = HashFileLoader::load("/tmp/nonexistent_hashcracker_batch_file_12345.txt");
    ASSERT_FALSE(loaded.has_value());
    EXPECT_EQ(loaded.error(), CrackError::FileNotFound);
}

TEST(HashFileLoaderTest, HandlesEmptyAndAllInvalidFiles) {
    TempHashFile empty_file("\n   \r\n");
    auto loaded_empty = HashFileLoader::load(empty_file.path());
    ASSERT_TRUE(loaded_empty.has_value());
    EXPECT_TRUE(loaded_empty->targets.empty());
    EXPECT_FALSE(loaded_empty->detected_type.has_value());

    TempHashFile invalid_file("zzzz\n12345\n");
    auto loaded_invalid = HashFileLoader::load(invalid_file.path(), HashType::MD5);
    ASSERT_TRUE(loaded_invalid.has_value());
    EXPECT_TRUE(loaded_invalid->targets.empty());
    EXPECT_EQ(loaded_invalid->invalid_lines.size(), 2U);
}

TEST(EngineBatchTest, CracksAllTargetsInSinglePassWithEarlyStop) {
    SHA256Hasher hasher;
    auto h_pass = hasher.hash("password");
    auto h_dragon = hasher.hash("dragon");
    auto h_trust = hasher.hash("trustno1");

    CrackConfig cfg;
    cfg.target_hashes = {h_pass, h_dragon, h_trust};
    cfg.wordlist_path = "tests/data/small_wordlist.txt";
    cfg.thread_count = 2;

    auto result = Engine::crack_batch<SHA256Hasher, DictionaryAttack>(cfg);
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->algorithm, "SHA256");
    EXPECT_EQ(result->total_targets, 3U);
    ASSERT_EQ(result->cracked.size(), 3U);
    EXPECT_TRUE(result->uncracked.empty());
    EXPECT_EQ(result->cracked[0].hash, h_pass);
    EXPECT_EQ(result->cracked[0].plaintext, "password");
    EXPECT_EQ(result->cracked[1].hash, h_dragon);
    EXPECT_EQ(result->cracked[1].plaintext, "dragon");
    EXPECT_EQ(result->cracked[2].hash, h_trust);
    EXPECT_EQ(result->cracked[2].plaintext, "trustno1");
}

TEST(EngineBatchTest, ReportsFoundAndNotFoundInInputOrder) {
    SHA256Hasher hasher;
    auto h_missing1 = std::string(64, '0');
    auto h_found1 = hasher.hash("qwerty");
    auto h_missing2 = std::string(64, 'f');
    auto h_found2 = hasher.hash("shadow");

    CrackConfig cfg;
    cfg.target_hashes = {h_missing1, h_found1, h_missing2, h_found2};
    cfg.wordlist_path = "tests/data/small_wordlist.txt";
    cfg.thread_count = 2;

    auto result = Engine::crack_batch<SHA256Hasher, DictionaryAttack>(cfg);
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->total_targets, 4U);
    ASSERT_EQ(result->cracked.size(), 2U);
    ASSERT_EQ(result->uncracked.size(), 2U);
    EXPECT_EQ(result->cracked[0].hash, h_found1);
    EXPECT_EQ(result->cracked[0].plaintext, "qwerty");
    EXPECT_EQ(result->cracked[1].hash, h_found2);
    EXPECT_EQ(result->cracked[1].plaintext, "shadow");
    EXPECT_EQ(result->uncracked[0], h_missing1);
    EXPECT_EQ(result->uncracked[1], h_missing2);
}

TEST(EngineBatchTest, ReturnsAllUncrackedWhenNoneFound) {
    auto h1 = std::string(64, 'a');
    auto h2 = std::string(64, 'b');

    CrackConfig cfg;
    cfg.target_hashes = {h1, h2};
    cfg.wordlist_path = "tests/data/small_wordlist.txt";
    cfg.thread_count = 1;

    auto result = Engine::crack_batch<SHA256Hasher, DictionaryAttack>(cfg);
    ASSERT_TRUE(result.has_value());
    EXPECT_TRUE(result->cracked.empty());
    ASSERT_EQ(result->uncracked.size(), 2U);
    EXPECT_EQ(result->uncracked[0], h1);
    EXPECT_EQ(result->uncracked[1], h2);
}

TEST(EngineBatchTest, CracksMD5AndSHA1Batches) {
    MD5Hasher md5;
    SHA1Hasher sha1;

    CrackConfig md5_cfg;
    md5_cfg.target_hashes = {md5.hash("123456"), md5.hash("sunshine"), std::string(32, 'e')};
    md5_cfg.wordlist_path = "tests/data/small_wordlist.txt";
    md5_cfg.thread_count = 2;

    auto md5_res = Engine::crack_batch<MD5Hasher, DictionaryAttack>(md5_cfg);
    ASSERT_TRUE(md5_res.has_value());
    EXPECT_EQ(md5_res->algorithm, "MD5");
    ASSERT_EQ(md5_res->cracked.size(), 2U);
    EXPECT_EQ(md5_res->cracked[0].plaintext, "123456");
    EXPECT_EQ(md5_res->cracked[1].plaintext, "sunshine");
    ASSERT_EQ(md5_res->uncracked.size(), 1U);

    CrackConfig sha1_cfg;
    sha1_cfg.target_hashes = {sha1.hash("letmein"), sha1.hash("master")};
    sha1_cfg.wordlist_path = "tests/data/small_wordlist.txt";
    sha1_cfg.thread_count = 2;

    auto sha1_res = Engine::crack_batch<SHA1Hasher, DictionaryAttack>(sha1_cfg);
    ASSERT_TRUE(sha1_res.has_value());
    EXPECT_EQ(sha1_res->algorithm, "SHA1");
    ASSERT_EQ(sha1_res->cracked.size(), 2U);
    EXPECT_EQ(sha1_res->cracked[0].plaintext, "letmein");
    EXPECT_EQ(sha1_res->cracked[1].plaintext, "master");
}

TEST(EngineBatchTest, CracksFromHashFileWithInvalidLinesUppercaseAndDuplicates) {
    SHA256Hasher hasher;
    auto h_letmein = hasher.hash("letmein");
    auto h_monkey = hasher.hash("monkey");
    auto h_unknown = std::string(64, 'c');

    std::string content = "invalid_entry\n" + to_upper(h_letmein) + "\n" + h_letmein + "\n" +
                          std::string(32, '1') + "\n" + h_monkey + "\n" + h_unknown + "\n";
    TempHashFile file(content);

    CrackConfig cfg;
    cfg.hash_file_path = file.path();
    cfg.wordlist_path = "tests/data/small_wordlist.txt";
    cfg.thread_count = 2;

    auto result = Engine::crack_batch<SHA256Hasher, DictionaryAttack>(cfg);
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->total_targets, 3U);
    EXPECT_EQ(result->duplicate_targets, 1U);
    ASSERT_EQ(result->invalid_lines.size(), 2U);
    ASSERT_EQ(result->cracked.size(), 2U);
    EXPECT_EQ(result->cracked[0].plaintext, "letmein");
    EXPECT_EQ(result->cracked[1].plaintext, "monkey");
    ASSERT_EQ(result->uncracked.size(), 1U);
    EXPECT_EQ(result->uncracked[0], h_unknown);
}

TEST(EngineBatchTest, CracksBatchWithSaltPrependAndAppend) {
    SHA256Hasher hasher;

    CrackConfig prepend_cfg;
    prepend_cfg.target_hashes = {hasher.hash("pre_password"), hasher.hash("pre_shadow")};
    prepend_cfg.wordlist_path = "tests/data/small_wordlist.txt";
    prepend_cfg.salt = "pre_";
    prepend_cfg.salt_position = "prepend";
    prepend_cfg.thread_count = 2;

    auto prepend_res = Engine::crack_batch<SHA256Hasher, DictionaryAttack>(prepend_cfg);
    ASSERT_TRUE(prepend_res.has_value());
    ASSERT_EQ(prepend_res->cracked.size(), 2U);
    EXPECT_EQ(prepend_res->cracked[0].plaintext, "password");
    EXPECT_EQ(prepend_res->cracked[1].plaintext, "shadow");

    CrackConfig append_cfg;
    append_cfg.target_hashes = {hasher.hash("dragon_suf"), hasher.hash("monkey_suf")};
    append_cfg.wordlist_path = "tests/data/small_wordlist.txt";
    append_cfg.salt = "_suf";
    append_cfg.salt_position = "append";
    append_cfg.thread_count = 2;

    auto append_res = Engine::crack_batch<SHA256Hasher, DictionaryAttack>(append_cfg);
    ASSERT_TRUE(append_res.has_value());
    ASSERT_EQ(append_res->cracked.size(), 2U);
    EXPECT_EQ(append_res->cracked[0].plaintext, "dragon");
    EXPECT_EQ(append_res->cracked[1].plaintext, "monkey");
}

TEST(EngineBatchTest, CracksBatchWithBruteForce) {
    MD5Hasher hasher;
    auto h_a = hasher.hash("a");
    auto h_ba = hasher.hash("ba");
    auto h_not_in_space = hasher.hash("zzz");

    CrackConfig cfg;
    cfg.target_hashes = {h_a, h_ba, h_not_in_space};
    cfg.bruteforce = true;
    cfg.charset = "ab";
    cfg.max_length = 2;
    cfg.thread_count = 2;

    auto result = Engine::crack_batch<MD5Hasher, BruteForceAttack>(cfg);
    ASSERT_TRUE(result.has_value());
    ASSERT_EQ(result->cracked.size(), 2U);
    EXPECT_EQ(result->cracked[0].plaintext, "a");
    EXPECT_EQ(result->cracked[1].plaintext, "ba");
    ASSERT_EQ(result->uncracked.size(), 1U);
    EXPECT_EQ(result->uncracked[0], h_not_in_space);
}

TEST(EngineBatchTest, CracksBatchWithRules) {
    SHA256Hasher hasher;
    auto h_cap = hasher.hash("Password");
    auto h_digit = hasher.hash("dragon1");

    CrackConfig cfg;
    cfg.target_hashes = {h_cap, h_digit};
    cfg.wordlist_path = "tests/data/small_wordlist.txt";
    cfg.use_rules = true;
    cfg.thread_count = 2;

    auto result = Engine::crack_batch<SHA256Hasher, RuleAttack>(cfg);
    ASSERT_TRUE(result.has_value());
    ASSERT_EQ(result->cracked.size(), 2U);
    EXPECT_EQ(result->cracked[0].plaintext, "Password");
    EXPECT_EQ(result->cracked[1].plaintext, "dragon1");
    EXPECT_TRUE(result->uncracked.empty());
}

TEST(EngineBatchTest, ReturnsErrorForMissingFilesOrNoValidHashes) {
    CrackConfig missing_hash_file;
    missing_hash_file.hash_file_path = "/tmp/nonexistent_batch_targets_98765.txt";
    missing_hash_file.wordlist_path = "tests/data/small_wordlist.txt";
    auto r1 = Engine::crack_batch<SHA256Hasher, DictionaryAttack>(missing_hash_file);
    ASSERT_FALSE(r1.has_value());
    EXPECT_EQ(r1.error(), CrackError::FileNotFound);

    CrackConfig missing_wordlist;
    missing_wordlist.target_hashes = {std::string(64, 'a')};
    missing_wordlist.wordlist_path = "/tmp/nonexistent_wordlist_98765.txt";
    auto r2 = Engine::crack_batch<SHA256Hasher, DictionaryAttack>(missing_wordlist);
    ASSERT_FALSE(r2.has_value());
    EXPECT_EQ(r2.error(), CrackError::FileNotFound);

    TempHashFile invalid_only("not_hex\n1234\n");
    CrackConfig all_invalid;
    all_invalid.hash_file_path = invalid_only.path();
    all_invalid.wordlist_path = "tests/data/small_wordlist.txt";
    auto r3 = Engine::crack_batch<SHA256Hasher, DictionaryAttack>(all_invalid);
    ASSERT_FALSE(r3.has_value());
    EXPECT_EQ(r3.error(), CrackError::InvalidHash);
}
