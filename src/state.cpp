#include <curl/curl.h>
#include <fcntl.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <sqlite3.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <limits>
#include <map>
#include <stdexcept>
#include <utility>

#include "posix.hpp"
#include "waymark/agent.hpp"

namespace waymark {
namespace {

constexpr size_t max_payload = 8 * 1024 * 1024;
constexpr size_t max_baseline = 64 * 1024 * 1024;
constexpr std::string_view report_domain("waymark/report/v1\0", 18);
constexpr std::string_view baseline_domain("waymark/baseline/v1\0", 20);

[[noreturn]] void sqlite_error(sqlite3* db, std::string_view operation) {
    throw std::runtime_error(std::string(operation) + ": " + sqlite3_errstr(sqlite3_errcode(db)));
}

void execute(sqlite3* db, const char* sql) {
    if (sqlite3_exec(db, sql, nullptr, nullptr, nullptr) != SQLITE_OK) {
        sqlite_error(db, "state transaction");
    }
}

class Statement {
   public:
    Statement(sqlite3* db, const char* sql) : db_(db) {
        if (sqlite3_prepare_v2(db, sql, -1, &statement_, nullptr) != SQLITE_OK) {
            sqlite_error(db, "prepare state query");
        }
    }
    Statement(const Statement&) = delete;
    Statement& operator=(const Statement&) = delete;
    Statement(Statement&& other) noexcept
        : db_(other.db_), statement_(std::exchange(other.statement_, nullptr)) {}
    ~Statement() { sqlite3_finalize(statement_); }

    void bind(int index, int64_t value) {
        if (sqlite3_bind_int64(statement_, index, value) != SQLITE_OK) {
            sqlite_error(db_, "bind state integer");
        }
    }

    void bind(int index, std::string_view value) {
        if (sqlite3_bind_text64(statement_, index, value.data(), value.size(), SQLITE_TRANSIENT,
                                SQLITE_UTF8) != SQLITE_OK) {
            sqlite_error(db_, "bind state text");
        }
    }

    bool row() {
        const int result = sqlite3_step(statement_);
        if (result == SQLITE_ROW) {
            return true;
        }
        if (result != SQLITE_DONE) {
            sqlite_error(db_, "execute state query");
        }
        return false;
    }

    void done() {
        if (row()) {
            throw std::runtime_error("unexpected state query row");
        }
    }

    int64_t integer(int column) const { return sqlite3_column_int64(statement_, column); }

    std::string string(int column, size_t limit) const {
        const auto* bytes = sqlite3_column_text(statement_, column);
        const size_t length = sqlite3_column_bytes(statement_, column);
        if (length > limit) {
            throw std::runtime_error("stored state exceeds size limit");
        }
        return length == 0 ? std::string{}
                           : std::string(reinterpret_cast<const char*>(bytes), length);
    }

   private:
    sqlite3* db_;
    sqlite3_stmt* statement_ = nullptr;
};

class Transaction {
   public:
    explicit Transaction(sqlite3* db) : db_(db) { execute(db_, "BEGIN IMMEDIATE"); }
    Transaction(const Transaction&) = delete;
    Transaction& operator=(const Transaction&) = delete;
    Transaction(Transaction&& other) noexcept : db_(std::exchange(other.db_, nullptr)) {}
    ~Transaction() {
        if (db_) {
            sqlite3_exec(db_, "ROLLBACK", nullptr, nullptr, nullptr);
        }
    }
    void commit() {
        execute(db_, "COMMIT");
        db_ = nullptr;
    }

   private:
    sqlite3* db_;
};

class Key {
   public:
    explicit Key(const fs::path& path) : bytes(read_private_key(path)) {}
    Key(const Key&) = delete;
    Key& operator=(const Key&) = delete;
    ~Key() { OPENSSL_cleanse(bytes.data(), bytes.size()); }
    std::string bytes;
};

std::string hex(const unsigned char* bytes, size_t count) {
    constexpr std::string_view alphabet = "0123456789abcdef";
    std::string result(count * 2, '0');
    for (size_t index = 0; index < count; ++index) {
        result[index * 2] = alphabet[bytes[index] >> 4U];
        result[index * 2 + 1] = alphabet[bytes[index] & 15U];
    }
    return result;
}

std::string sign(std::string_view key, std::string_view message) {
    std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
    size_t size = 0;
    if (EVP_Q_mac(nullptr, "HMAC", nullptr, "SHA256", nullptr, key.data(), key.size(),
                  reinterpret_cast<const unsigned char*>(message.data()), message.size(),
                  digest.data(), digest.size(), &size) == nullptr) {
        throw std::runtime_error("HMAC failed");
    }
    return hex(digest.data(), size);
}

bool same(std::string_view left, std::string_view right) {
    return left.size() == right.size() &&
           CRYPTO_memcmp(left.data(), right.data(), left.size()) == 0;
}

void field(std::string& into, std::string_view value) {
    const uint32_t size = static_cast<uint32_t>(value.size());
    for (unsigned shift : {24U, 16U, 8U, 0U}) {
        into.push_back(static_cast<char>((size >> shift) & 255U));
    }
    into.append(value);
}

std::string random_id() {
    std::array<unsigned char, 16> random{};
    if (RAND_bytes(random.data(), static_cast<int>(random.size())) != 1) {
        throw std::runtime_error("instance identity generation failed");
    }
    return hex(random.data(), random.size());
}

std::string base64(std::string_view bytes) {
    std::string output(4 * ((bytes.size() + 2) / 3) + 1, '\0');
    const int length = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(output.data()),
                                       reinterpret_cast<const unsigned char*>(bytes.data()),
                                       static_cast<int>(bytes.size()));
    if (length < 0) {
        throw std::runtime_error("report payload encoding failed");
    }
    output.resize(static_cast<size_t>(length));
    return output;
}

std::string envelope(const ReportOptions& options, std::string_view sequence,
                     std::string_view payload, const Key& key) {
    std::string signed_bytes(report_domain);
    for (auto value : {std::string_view("1"), std::string_view(options.agent_id),
                       std::string_view(options.key_id), sequence, payload}) {
        field(signed_bytes, value);
    }
    return Json{{"version", 1},
                {"agent_id", options.agent_id},
                {"key_id", options.key_id},
                {"sequence", sequence},
                {"payload_b64", base64(payload)},
                {"hmac_sha256", sign(key.bytes, signed_bytes)}}
        .dump();
}

void set_meta(sqlite3* db, std::string_view key, std::string_view value) {
    Statement state(db,
                    "INSERT INTO metadata(key, value) VALUES(?1, ?2) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value");
    state.bind(1, key);
    state.bind(2, value);
    state.done();
}

std::optional<std::string> get_meta(sqlite3* db, std::string_view key, size_t limit) {
    Statement state(db, "SELECT value FROM metadata WHERE key=?1");
    state.bind(1, key);
    if (state.row()) {
        return state.string(0, limit);
    }
    return std::nullopt;
}

std::pair<int64_t, int64_t> capacity(sqlite3* db) {
    Statement state(db, "SELECT count(*), coalesce(sum(length(envelope)), 0) FROM outbox");
    state.row();
    return {state.integer(0), state.integer(1)};
}

std::string sequence_key(const ReportOptions& options) {
    return options.mode == "https" ? "remote_sequence" : "local_sequence";
}

int64_t next_sequence(sqlite3* db, const ReportOptions& options) {
    Statement state(db, "SELECT CAST(value AS INTEGER) FROM metadata WHERE key=?1");
    state.bind(1, sequence_key(options));
    const auto previous = state.row() ? state.integer(0) : 0;
    if (previous < 0 || previous == std::numeric_limits<int64_t>::max()) {
        throw std::runtime_error("report sequence exhausted");
    }
    return previous + 1;
}

Json scope(const Config& config) {
    Json result = Json::object();
    for (const auto& root : config.roots) {
        auto exclusions = root.exclude;
        std::sort(exclusions.begin(), exclusions.end());
        result[root.id] = {{"path", root.path.string()}, {"exclude", exclusions}};
    }
    return result;
}

using FileKey = std::pair<std::string, std::string>;
using Files = std::map<FileKey, std::string>;

Files index_files(const Json& list) {
    if (!list.is_array()) {
        throw std::runtime_error("invalid baseline records");
    }
    Files result;
    for (const auto& file : list) {
        const auto root = file.at("root_id").get<std::string>();
        const auto path = file.at("path").get<std::string>();
        const auto digest = file.at("sha256").get<std::string>();
        if (digest.size() != 64 ||
            digest.find_first_not_of("0123456789abcdef") != std::string::npos ||
            !result.emplace(std::make_pair(root, path), digest).second) {
            throw std::runtime_error("invalid baseline file record");
        }
    }
    return result;
}

std::string baseline_signature(const Key& key, std::string_view record) {
    std::string message(baseline_domain);
    field(message, record);
    return sign(key.bytes, message);
}

void ensure_distinct(const Config& config, const Key& key) {
    if (!config.reporting.key_file.empty()) {
        const Key reporting(config.reporting.key_file);
        if (same(key.bytes, reporting.bytes)) {
            throw std::runtime_error("baseline and report keys must differ");
        }
    }
}

Json verified_baseline(sqlite3* db, const Key& key) {
    Statement saved(db, "SELECT document, signature FROM baseline WHERE id=1");
    if (!saved.row()) {
        return nullptr;
    }
    const auto bytes = saved.string(0, max_baseline);
    if (!same(saved.string(1, 64), baseline_signature(key, bytes))) {
        throw std::runtime_error("baseline authentication failed");
    }
    auto document = Json::parse(bytes);
    if (document.at("version") != 1 || document.at("algorithm") != "sha256" ||
        !document.at("scope").is_object() || document.at("generation").get<int64_t>() <= 0) {
        throw std::runtime_error("invalid authenticated baseline schema");
    }
    return document;
}

int64_t epoch_seconds() {
    return std::chrono::duration_cast<Seconds>(std::chrono::system_clock::now().time_since_epoch())
        .count();
}

struct HttpResponse {
    long code = 0;
    std::string body;
    int64_t retry_after = 0;
    CURLcode status = CURLE_FAILED_INIT;
};

size_t collect_response(char* data, size_t size, size_t count, void* output) noexcept {
    try {
        auto& text = *static_cast<std::string*>(output);
        if (size == 0 || count > (4096 - text.size()) / size) {
            return 0;
        }
        text.append(data, size * count);
        return size * count;
    } catch (...) {
        return 0;
    }
}

int cancel_delivery(void* context, curl_off_t, curl_off_t, curl_off_t, curl_off_t) {
    return static_cast<const std::atomic_bool*>(context)->load() ? 1 : 0;
}

HttpResponse send_https(const ReportOptions& options, const std::string& body,
                        const std::atomic_bool& stop) {
    using Easy = std::unique_ptr<CURL, decltype(&curl_easy_cleanup)>;
    using Headers = std::unique_ptr<curl_slist, decltype(&curl_slist_free_all)>;
    Easy handle(curl_easy_init(), curl_easy_cleanup);
    Headers headers(curl_slist_append(nullptr, "Content-Type: application/json"),
                    curl_slist_free_all);
    if (!handle || !headers) {
        throw std::runtime_error("HTTPS client allocation failed");
    }
    HttpResponse response;
    auto option = [&](CURLoption key, auto value) {
        if (curl_easy_setopt(handle.get(), key, value) != CURLE_OK) {
            throw std::runtime_error("HTTPS client option failed");
        }
    };
    option(CURLOPT_URL, options.url.c_str());
#if LIBCURL_VERSION_NUM >= 0x075500
    option(CURLOPT_PROTOCOLS_STR, "https");
#else
    option(CURLOPT_PROTOCOLS, static_cast<long>(CURLPROTO_HTTPS));
#endif
    option(CURLOPT_FOLLOWLOCATION, 0L);
    option(CURLOPT_PROXY, "");
    option(CURLOPT_SSL_VERIFYPEER, 1L);
    option(CURLOPT_SSL_VERIFYHOST, 2L);
    option(CURLOPT_SSLVERSION, static_cast<long>(CURL_SSLVERSION_TLSv1_2));
    if (!options.ca_file.empty()) {
        option(CURLOPT_CAINFO, options.ca_file.c_str());
    }
    option(CURLOPT_NOSIGNAL, 1L);
    option(CURLOPT_TIMEOUT_MS, static_cast<long>(options.timeout_seconds) * 1000);
    option(CURLOPT_POST, 1L);
    option(CURLOPT_POSTFIELDS, body.data());
    option(CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(body.size()));
    option(CURLOPT_HTTPHEADER, headers.get());
    option(CURLOPT_WRITEDATA, &response.body);
    option(CURLOPT_WRITEFUNCTION, collect_response);
    option(CURLOPT_NOPROGRESS, 0L);
    option(CURLOPT_XFERINFODATA, &stop);
    option(CURLOPT_XFERINFOFUNCTION, cancel_delivery);
    response.status = curl_easy_perform(handle.get());
    curl_easy_getinfo(handle.get(), CURLINFO_RESPONSE_CODE, &response.code);
#if LIBCURL_VERSION_NUM >= 0x074200
    curl_off_t header_delay = 0;
    if (curl_easy_getinfo(handle.get(), CURLINFO_RETRY_AFTER, &header_delay) == CURLE_OK) {
        response.retry_after = std::clamp<curl_off_t>(header_delay, 0, 300);
    }
#endif
    return response;
}
}  // namespace

std::string sha256(std::string_view input) {
    std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
    unsigned size = 0;
    if (EVP_Digest(input.data(), input.size(), digest.data(), &size, EVP_sha256(), nullptr) != 1) {
        throw std::runtime_error("SHA-256 failed");
    }
    return hex(digest.data(), size);
}

std::string read_private_key(const fs::path& path) {
    const posix::Fd key_fd(open(path.c_str(), posix::file_flags));
    if (!key_fd) {
        throw std::runtime_error("cannot open private key");
    }
    const int fd = key_fd.get();
    struct stat info {};
    if (fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != geteuid() ||
        (info.st_mode & 0077) != 0 || info.st_size < 32 || info.st_size > 4096) {
        throw std::runtime_error(
            "key must be an owner-only regular file with 32ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Å“4096 bytes");
    }
    std::array<char, 4097> buffer{};
    struct Clean {
        std::array<char, 4097>& buffer;
        ~Clean() { OPENSSL_cleanse(buffer.data(), buffer.size()); }
    } clean{buffer};
    size_t used = 0;
    while (used < buffer.size()) {
        const auto count = read(fd, buffer.data() + used, buffer.size() - used);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0) {
            throw std::runtime_error("private key read failed");
        }
        if (count == 0) {
            break;
        }
        used += static_cast<size_t>(count);
    }
    if (used != static_cast<size_t>(info.st_size)) {
        throw std::runtime_error("private key changed during read");
    }
    return std::string(buffer.data(), used);
}

struct State::Impl {
    explicit Impl(const fs::path& directory) {
        struct stat info {};
        if (lstat(directory.c_str(), &info) != 0 || !S_ISDIR(info.st_mode) ||
            info.st_uid != geteuid() || (info.st_mode & 0077) != 0) {
            throw std::runtime_error("state directory must be owner-only and owned by the service");
        }
        const auto filename = directory / "state.sqlite3";
        if (sqlite3_open_v2(filename.c_str(), &db,
                            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOFOLLOW,
                            nullptr) != SQLITE_OK) {
            sqlite3_close(db);
            throw std::runtime_error("cannot open state database");
        }
        try {
            sqlite3_busy_timeout(db, 1000);
            sqlite3_db_config(db, SQLITE_DBCONFIG_DEFENSIVE, 1, nullptr);
            execute(db, "PRAGMA trusted_schema=OFF");
            execute(db, "PRAGMA journal_mode=WAL");
            execute(db, "PRAGMA synchronous=FULL");
            Transaction setup(db);
            Statement schema(db, "PRAGMA user_version");
            schema.row();
            const auto version = schema.integer(0);
            schema.done();
            if (version > 1) {
                throw std::runtime_error("unsupported state database schema");
            }
            execute(
                db,
                "CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY, value TEXT NOT NULL);"
                "CREATE TABLE IF NOT EXISTS baseline(id INTEGER PRIMARY KEY CHECK(id=1),"
                "document TEXT NOT NULL, signature TEXT NOT NULL);"
                "CREATE TABLE IF NOT EXISTS outbox(sequence INTEGER PRIMARY KEY CHECK(sequence>0),"
                "digest TEXT NOT NULL, envelope TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,"
                "retry_at INTEGER NOT NULL DEFAULT 0, blocked INTEGER NOT NULL DEFAULT 0);"
                "PRAGMA user_version=1;");
            if (!get_meta(db, "instance_id", 32)) {
                set_meta(db, "instance_id", random_id());
            }
            setup.commit();
        } catch (...) {
            sqlite3_close(db);
            throw;
        }
    }
    ~Impl() { sqlite3_close(db); }
    sqlite3* db = nullptr;
    int64_t required_bytes = 1;
};

State::State(const fs::path& dir) : impl_(std::make_unique<Impl>(dir)) {}
State::~State() = default;

std::string State::instance_id() { return get_meta(impl_->db, "instance_id", 32).value(); }

bool State::has_capacity(const ReportOptions& options) {
    if (options.mode == "local") {
        return true;
    }
    const auto [rows, bytes] = capacity(impl_->db);
    Statement head(impl_->db, "SELECT 1 FROM outbox WHERE blocked<>0 LIMIT 1");
    return !head.row() && rows < options.max_rows &&
           static_cast<int64_t>(options.max_bytes) - bytes >= impl_->required_bytes;
}

Json State::commit_report(const ReportOptions& options, const Json& report) {
    auto* db = impl_->db;
    Transaction transaction(db);
    const auto sequence = next_sequence(db, options);
    const auto number = std::to_string(sequence);
    Json result = report;
    result["sequence"] = number;
    result["instance_id"] = instance_id();
    const auto payload = result.dump();
    if (payload.size() > max_payload) {
        throw std::runtime_error("report exceeds payload budget");
    }
    if (options.mode == "https") {
        if (get_meta(db, "remote_agent_id", 128).value_or(options.agent_id) != options.agent_id) {
            throw std::runtime_error("state belongs to a different enrolled agent");
        }
        if (!has_capacity(options)) {
            throw std::runtime_error("report outbox blocked or full");
        }
        const Key key(options.key_file);
        const auto packet = envelope(options, number, payload, key);
        const auto bytes = capacity(db).second;
        if (packet.size() > static_cast<size_t>(options.max_bytes - bytes)) {
            impl_->required_bytes = static_cast<int64_t>(packet.size());
            throw std::runtime_error("report exceeds remaining outbox byte budget");
        }
        Statement insert(db, "INSERT INTO outbox(sequence,digest,envelope) VALUES(?1,?2,?3)");
        insert.bind(1, sequence);
        insert.bind(2, sha256(payload));
        insert.bind(3, packet);
        insert.done();
        set_meta(db, "remote_agent_id", options.agent_id);
    }
    set_meta(db, sequence_key(options), number);
    set_meta(db, options.mode == "https" ? "remote_checkpoint" : "local_checkpoint", payload);
    transaction.commit();
    impl_->required_bytes = 1;
    return result;
}

Json State::baseline_changes(const Config& config, const IntegrityResult& current) {
    Json result = {{"status", "not_enrolled"}, {"findings", Json::array()}};
    try {
        if (config.baseline_key.empty()) {
            result["status"] = "key_unavailable";
            return result;
        }
        const Key key(config.baseline_key);
        ensure_distinct(config, key);
        auto saved = verified_baseline(impl_->db, key);
        if (saved.is_null()) {
            return result;
        }
        if (saved.at("instance_id") != instance_id()) {
            throw std::runtime_error("baseline belongs to another instance");
        }
        result["generation"] = saved.at("generation");
        if (saved.at("scope") != scope(config)) {
            result["status"] = "scope_changed";
            return result;
        }
        const auto previous = index_files(saved.at("records"));
        const auto observed = index_files(current.files);
        auto& findings = result["findings"];
        for (const auto& [file, digest] : observed) {
            const auto old = previous.find(file);
            if (old == previous.end()) {
                findings.push_back({{"kind", "created"},
                                    {"root_id", file.first},
                                    {"path", file.second},
                                    {"sha256", digest}});
            } else if (old->second != digest) {
                findings.push_back({{"kind", "modified"},
                                    {"root_id", file.first},
                                    {"path", file.second},
                                    {"sha256", digest},
                                    {"previous_sha256", old->second}});
            }
        }
        if (current.complete) {
            for (const auto& [file, digest] : previous) {
                if (!observed.contains(file)) {
                    findings.push_back({{"kind", "deleted"},
                                        {"root_id", file.first},
                                        {"path", file.second},
                                        {"previous_sha256", digest}});
                }
            }
        }
        result["status"] = current.complete ? "complete" : "incomplete";
    } catch (const std::exception&) {
        return {{"status", "bad_integrity"}, {"findings", Json::array()}};
    }
    return result;
}

void State::approve_baseline(const Config& config, const IntegrityResult& current, bool replace) {
    if (!current.complete) {
        throw std::runtime_error("baseline approval requires a complete file traversal");
    }
    const Key key(config.baseline_key);
    ensure_distinct(config, key);
    auto* db = impl_->db;
    Transaction transaction(db);
    const auto previous = verified_baseline(db, key);
    if (previous.is_null() == replace) {
        throw std::runtime_error(replace ? "no baseline exists to replace"
                                         : "baseline already enrolled");
    }
    if (!previous.is_null() && previous.at("instance_id") != instance_id()) {
        throw std::runtime_error("baseline belongs to another instance");
    }
    const auto generation = previous.is_null() ? 0 : previous.at("generation").get<int64_t>();
    if (generation == std::numeric_limits<int64_t>::max()) {
        throw std::runtime_error("baseline generation exhausted");
    }
    Json records = Json::array();
    for (const auto& [file, digest] : index_files(current.files)) {
        records.push_back({{"root_id", file.first}, {"path", file.second}, {"sha256", digest}});
    }
    const auto document = Json{{"version", 1},
                               {"algorithm", "sha256"},
                               {"instance_id", instance_id()},
                               {"scope", scope(config)},
                               {"generation", generation + 1},
                               {"records", std::move(records)}}
                              .dump();
    if (document.size() > max_baseline) {
        throw std::runtime_error("baseline exceeds storage budget");
    }
    Statement save(db,
                   "INSERT INTO baseline(id, document, signature) VALUES(1,?1,?2) "
                   "ON CONFLICT(id) DO UPDATE SET document=excluded.document,"
                   "signature=excluded.signature");
    save.bind(1, document);
    save.bind(2, baseline_signature(key, document));
    save.done();
    transaction.commit();
}

void State::deliver(const ReportOptions& options, const std::atomic_bool& stop) {
    if (options.mode == "local" || stop.load()) {
        return;
    }
    auto* db = impl_->db;
    int64_t sequence = 0, attempts = 0;
    std::string digest, packet;
    {
        Statement oldest(db,
                         "SELECT sequence,digest,envelope,attempts,retry_at,blocked "
                         "FROM outbox ORDER BY sequence LIMIT 1");
        if (!oldest.row()) {
            return;
        }
        if (oldest.integer(5) != 0) {
            throw std::runtime_error("report stream blocked by permanent receiver rejection");
        }
        if (oldest.integer(4) > epoch_seconds()) {
            return;
        }
        if (get_meta(db, "remote_agent_id", 128) != options.agent_id) {
            throw std::runtime_error("outbox identity differs from configured agent");
        }
        sequence = oldest.integer(0);
        digest = oldest.string(1, 64);
        packet = oldest.string(2, max_payload * 2);
        attempts = std::clamp<int64_t>(oldest.integer(3), 0, 12);
    }
    const auto response = send_https(options, packet, stop);
    if (stop.load()) {
        return;
    }
    if (response.status == CURLE_OK && response.code >= 200 && response.code < 300) {
        const auto ack = Json::parse(response.body, nullptr, false);
        if (ack.is_object() && ack.contains("sequence") && ack.contains("payload_sha256") &&
            ack["sequence"] == std::to_string(sequence) && ack["payload_sha256"] == digest) {
            Statement remove(db, "DELETE FROM outbox WHERE sequence=?1 AND digest=?2");
            remove.bind(1, sequence);
            remove.bind(2, digest);
            remove.done();
            return;
        }
    }
    const bool retryable = response.status != CURLE_OK || response.code == 408 ||
                           response.code == 425 || response.code == 429 || response.code >= 500;
    if (!retryable) {
        Statement block(db, "UPDATE outbox SET blocked=1 WHERE sequence=?1");
        block.bind(1, sequence);
        block.done();
        throw std::runtime_error("report blocked by permanent rejection or invalid acknowledgment");
    }
    unsigned char jitter = 0;
    RAND_bytes(&jitter, 1);
    const int64_t base = std::min<int64_t>(240, 1LL << attempts);
    const int64_t retry = std::max<int64_t>(response.retry_after, base + jitter % (base / 4 + 1));
    Statement schedule(db, "UPDATE outbox SET attempts=?1, retry_at=?2 WHERE sequence=?3");
    schedule.bind(1, attempts + 1);
    schedule.bind(2, epoch_seconds() + retry);
    schedule.bind(3, sequence);
    schedule.done();
}
}  // namespace waymark
