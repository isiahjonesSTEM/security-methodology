// Correct C++20 that looks like the defects. Nothing here may be reported. The tests also compile this file with warnings on.
#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <deque>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <numeric>
#include <optional>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <variant>
#include <vector>

namespace plant {

// ---------- ownership
struct Valve {
    int id = 0;
    void close() { id = 0; }
    [[nodiscard]] int state() const { return id; }
};
std::unique_ptr<Valve> make_valve(int id) {
    auto v = std::make_unique<Valve>();
    v->id = id;
    return v;
}
int use_after_check(const std::weak_ptr<Valve>& w) {
    if (auto v = w.lock()) return v->state();
    return -1;
}
class Handle {
public:
    explicit Handle(std::FILE* f) : file_(f) {}
    ~Handle() { if (file_ != nullptr) std::fclose(file_); }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    Handle(Handle&& o) noexcept : file_(std::exchange(o.file_, nullptr)) {}
    Handle& operator=(Handle&& o) noexcept {
        std::swap(file_, o.file_);
        return *this;
    }
    [[nodiscard]] bool open() const { return file_ != nullptr; }
private:
    std::FILE* file_;
};
std::unique_ptr<int[]> numbers(std::size_t n) {
    if (n > 4096) throw std::length_error("too many");
    std::unique_ptr<int[]> rows(new int[n]());
    return rows;
}
struct CloseFile { void operator()(std::FILE* f) const { std::fclose(f); } };
bool readable(const char* path) {
    std::unique_ptr<std::FILE, CloseFile> f(std::fopen(path, "r"));
    return f != nullptr;
}
struct Node { std::shared_ptr<Node> next; std::weak_ptr<Node> previous; int value = 0; };

// ---------- lifetime
std::string label(int id) {
    std::string text = std::to_string(id);
    return text;
}
std::string_view trimmed(std::string_view s) {
    while (!s.empty() && s.front() == ' ') s.remove_prefix(1);
    return s;
}
std::size_t length_of(int id) {
    const std::string name = std::to_string(id);
    const char* raw = name.c_str();
    return std::strlen(raw);
}
int largest(int a, int b) {
    const int top = std::max(a, b + 1);
    return top;
}

// ---------- lambdas
class Counter {
public:
    void add(int n) {
        std::lock_guard<std::mutex> hold(m_);
        total_ += n;
    }
    [[nodiscard]] int total() const {
        std::lock_guard<std::mutex> hold(m_);
        return total_;
    }
private:
    mutable std::mutex m_;
    int total_ = 0;
};
int sum_in_threads(const std::vector<int>& rows) {
    std::atomic<int> total{0};
    std::vector<std::thread> pool;
    for (int i = 0; i < 4; ++i)
        pool.emplace_back([&total, &rows, i] {
            for (std::size_t k = static_cast<std::size_t>(i); k < rows.size(); k += 4) total += rows[k];
        });
    for (auto& t : pool) t.join();
    return total;
}
int count_above(const std::vector<int>& v, int limit) {
    return static_cast<int>(std::count_if(v.begin(), v.end(), [&limit](int x) { return x > limit; }));
}
void run_if_set(const std::function<void(int)>& f) {
    if (f) f(1);
}

// ---------- containers
void drop_zeros(std::vector<int>& v) { std::erase(v, 0); }
void drop_negative(std::vector<int>& v) {
    for (auto it = v.begin(); it != v.end();) {
        if (*it < 0) it = v.erase(it);
        else ++it;
    }
}
int lookup(const std::map<int, int>& m, int key) {
    const auto it = m.find(key);
    return it == m.end() ? -1 : it->second;
}
std::vector<int> doubled(const std::vector<int>& in) {
    std::vector<int> out;
    out.reserve(in.size());
    for (int x : in) out.push_back(x * 2);
    return out;
}
std::vector<int> halves(const std::vector<int>& in) {
    std::vector<int> out(in.size());
    std::transform(in.begin(), in.end(), out.begin(), [](int x) { return x / 2; });
    return out;
}
int last_or(const std::vector<int>& v, int other) {
    if (v.empty()) return other;
    return v.back();
}
bool same(const std::vector<int>& a, const std::vector<int>& b) { return std::equal(a.begin(), a.end(), b.begin(), b.end()); }
bool contains_sorted(std::vector<int> v, int k) {
    std::sort(v.begin(), v.end());
    return std::binary_search(v.begin(), v.end(), k);
}
double mean(const std::vector<double>& v) {
    if (v.empty()) return 0.0;
    return std::accumulate(v.begin(), v.end(), 0.0) / static_cast<double>(v.size());
}
void by_length(std::vector<std::string>& v) {
    std::stable_sort(v.begin(), v.end(), [](const std::string& a, const std::string& b) { return a.size() < b.size(); });
}
std::string moved_once(std::string s) {
    std::string kept = std::move(s);
    s.clear();
    s.push_back('x');
    return kept + s;
}

// ---------- text
std::optional<int> parse_level(std::string_view s) {
    int v = 0;
    const auto [end, error] = std::from_chars(s.data(), s.data() + s.size(), v);
    if (error != std::errc{} || end != s.data() + s.size() || v < 0 || v > 100) return std::nullopt;
    return v;
}
std::string before_colon(const std::string& s) {
    const auto at = s.find(':');
    if (at == std::string::npos) return s;
    return s.substr(0, at);
}
std::string home_folder() {
    const char* home = std::getenv("PLANT_HOME");
    return home != nullptr ? std::string(home) : std::string("/srv/plant");
}

// ---------- classes
class Device {
public:
    Device() = default;
    virtual ~Device() = default;
    Device(const Device&) = delete;
    Device& operator=(const Device&) = delete;
    [[nodiscard]] virtual int read() const = 0;
};
class Meter final : public Device {
public:
    explicit Meter(int turns) : turns_(turns) {}
    [[nodiscard]] int read() const override { return turns_; }
private:
    int turns_;
};
int read_meter(const Device& d) {
    if (const auto* m = dynamic_cast<const Meter*>(&d)) return m->read();
    return d.read();
}
struct Point {
    int x = 0;
    int y = 0;
    bool operator==(const Point&) const = default;
};
class Buffer {
public:
    explicit Buffer(std::size_t n) : data_(n) {}
    [[nodiscard]] const std::vector<unsigned char>& data() const { return data_; }
    explicit operator bool() const { return !data_.empty(); }
private:
    std::vector<unsigned char> data_;
};

// ---------- variants and enums
enum class Mode : std::uint8_t { Off, Hand, Auto };
std::optional<Mode> to_mode(int raw) {
    if (raw < 0 || raw > 2) return std::nullopt;
    return static_cast<Mode>(raw);
}
const char* name_of(Mode m) {
    switch (m) {
        case Mode::Off: return "off";
        case Mode::Hand: return "hand";
        case Mode::Auto: return "auto";
    }
    return "unknown";
}
int number_in(const std::variant<int, std::string>& v) {
    if (std::holds_alternative<int>(v)) return std::get<int>(v);
    return 0;
}
int level_or(const std::optional<int>& level, int other) { return level ? *level : other; }

// ---------- numbers
std::optional<std::size_t> area(std::size_t w, std::size_t h) {
    if (h != 0 && w > 1'000'000 / h) return std::nullopt;
    return w * h;
}
double limited(double v) {
    if (!std::isfinite(v)) return 0.0;
    return std::clamp(v, 0.0, 100.0);
}
bool late(std::chrono::steady_clock::time_point begin) { return std::chrono::steady_clock::now() - begin > std::chrono::seconds(5); }
bool room_left(const std::vector<int>& v, std::size_t used) { return v.size() > used; }
std::uint32_t from_big_endian(std::span<const std::uint8_t, 4> b) {
    return std::uint32_t{b[0]} << 24 | std::uint32_t{b[1]} << 16 | std::uint32_t{b[2]} << 8 | std::uint32_t{b[3]};
}

// ---------- exceptions, threads and files
struct ConfigError : std::runtime_error {
    using std::runtime_error::runtime_error;
};
int load_number(const std::string& path) {
    std::ifstream in(path);
    if (!in) throw ConfigError("cannot open the settings");
    int v = 0;
    if (!(in >> v)) throw ConfigError("not a number");
    return v;
}
int number_or(const std::string& path, int other) {
    try {
        return load_number(path);
    } catch (const ConfigError& e) {
        std::cerr << e.what() << '\n';
        return other;
    } catch (const std::exception&) {
        throw;
    }
}
class Queue {
public:
    void put(int v) {
        {
            std::lock_guard<std::mutex> hold(m_);
            rows_.push_back(v);
        }
        ready_.notify_one();
    }
    int take() {
        std::unique_lock<std::mutex> hold(m_);
        ready_.wait(hold, [this] { return !rows_.empty(); });
        const int v = rows_.front();
        rows_.pop_front();
        return v;
    }
private:
    std::mutex m_;
    std::condition_variable ready_;
    std::deque<int> rows_;
};
std::atomic<int> tickets{5};
bool take_ticket() {
    int left = tickets.load();
    while (left > 0)
        if (tickets.compare_exchange_weak(left, left - 1)) return true;
    return false;
}
void save(const std::filesystem::path& target, const std::string& body) {
    const std::filesystem::path draft = target.string() + ".tmp";
    std::ofstream out(draft, std::ios::binary);
    out << body;
    out.flush();
    if (!out) throw ConfigError("the disk is full");
    out.close();
    std::filesystem::rename(draft, target);
}
int sum_lines(std::istream& in) {
    int total = 0;
    int v = 0;
    while (in >> v) total += v > 1000 ? 1000 : v;
    return total;
}
std::string shown(int v) {
    std::ostringstream out;
    out << std::hex << v << std::dec << ' ' << v;
    return out.str();
}
template <typename T>
constexpr T twice(T v) {
    static_assert(std::is_arithmetic_v<T>);
    return v + v;
}
template <typename T, typename... Rest>
auto build(Rest&&... rest) {
    return std::make_unique<T>(std::forward<Rest>(rest)...);
}

}  // namespace plant

// ---- sizes that fit, and paths that stay in their folder
namespace fits {
constexpr std::size_t kSlots = 10;
int copies()
{
    const int source[kSlots] = {1};
    std::vector<int> grown(kSlots);
    std::memcpy(grown.data(), source, sizeof source);
    std::array<int, kSlots> same{};
    std::memcpy(same.data(), source, sizeof source);
    return grown[0] + same[1];
}
bool report(const std::filesystem::path& folder)
{
    std::string name;
    if (!std::getline(std::cin, name) || name.find("..") != std::string::npos || name.find('/') != std::string::npos)
        return false;
    std::ifstream in(folder / name);
    return in.good();
}
struct Setpoint { int flow; double speed; };
struct Prepared { int flow = 0; double speed = 0.0; };
void fill(Setpoint& s) { s.flow = 3; s.speed = 1.0; }
double objects_with_values()
{
    Setpoint a{};
    Setpoint b;
    fill(b);
    Prepared c;
    Setpoint d;
    d.flow = 1;
    d.speed = 2.0;
    return a.speed + b.speed + c.speed + d.speed;
}
}
