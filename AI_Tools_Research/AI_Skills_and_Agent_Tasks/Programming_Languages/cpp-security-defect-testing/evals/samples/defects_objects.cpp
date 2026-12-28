// Planted defects for the tests of this skill: ownership, lifetime, lambdas, coroutines, containers, algorithms, moving.
// Each label says which check must report the line. This file is read, never built or run.
#include <algorithm>
#include <memory>
#include <string>
#include <vector>

struct Valve { int id = 0; void close(); int state() const; };
struct Hidden;
struct Table { explicit Table(const char* n); const std::vector<int>& rows() const; };
Table load_table();
struct Wide { alignas(64) float lanes[16]; };

void own01(int n) { char* p = new char(3); use(p); free(p); } // EXPECT CPP-OWN-01 CPP-OLD-11
void own02(int n) { int* p = new int[8]; use(p); delete p; } // EXPECT CPP-OWN-02
int own03(Valve* v) { delete v; return v->state(); } // EXPECT CPP-OWN-03
void own04(Valve* v) { delete v; log("closed"); delete v; } // EXPECT CPP-OWN-04
void own05(Valve* v) { std::shared_ptr<Valve> a(v); std::shared_ptr<Valve> b(v); use(a, b); } // EXPECT CPP-OWN-05
void own06() { Valve v; std::shared_ptr<Valve> p(&v); use(p); } // EXPECT CPP-OWN-06
int own07(bool bad) {
    Valve* v = new Valve;
    if (bad) return -1; // EXPECT CPP-OWN-07
    v->close();
    delete v;
    return 0;
}
void own08(std::unique_ptr<Valve> v) { v->close(); v.release(); } // EXPECT CPP-OWN-08
int own09() {
    auto owner = std::make_unique<Valve>();
    Valve* raw = owner.get();
    owner.reset();
    return raw->state(); // EXPECT CPP-OWN-09
}
struct Station; struct Line { std::shared_ptr<Station> station; int id = 0; }; // EXPECT CPP-OWN-10
struct Station { std::shared_ptr<Line> line; int id = 0; };
int own11(std::weak_ptr<Valve> w) { return w.lock()->state(); } // EXPECT CPP-OWN-11
void own12(std::weak_ptr<Valve> w) { if (!w.expired()) { auto v = w.lock(); if (v) v->close(); } } // EXPECT CPP-OWN-12
struct Session : std::enable_shared_from_this<Session> { Session() { table.add(shared_from_this()); } }; // EXPECT CPP-OWN-13
void own14() { std::shared_ptr<int> data(new int[16]); use(data); } // EXPECT CPP-OWN-14
void own14b() { std::unique_ptr<FILE> file(fopen("a.txt", "r")); use(file); } // EXPECT CPP-OWN-14
extern "C" {
__declspec(dllexport) Valve* own15(int id) { Valve* v = new Valve; v->id = id; return v; } // EXPECT CPP-OWN-15
}
void own16() { uint32_t count = 0; std::cin >> count; int* rows = new int[count]; keep(rows); } // EXPECT CPP-OWN-16
void own17() { Valve* v = new Valve; if (v == nullptr) return; keep(v); } // EXPECT CPP-OWN-17
void own18() { Valve* v = new (std::nothrow) Valve; v->close(); keep(v); } // EXPECT CPP-OWN-18
void own19() { char room[sizeof(Valve)]; Valve* v = new (room) Valve; v->close(); } // EXPECT CPP-OWN-19 CPP-OWN-20
struct Pooled { void* operator new(std::size_t n); int id = 0; }; // EXPECT CPP-OWN-21
void own22(Hidden* h) { delete h; } // EXPECT CPP-OWN-22
struct PoolAllocator { using value_type = int; int* allocate(std::size_t n); void deallocate(int* p, std::size_t n); Pool* pool = nullptr; }; // EXPECT CPP-OWN-23
std::pmr::vector<int> own24() {
    std::pmr::monotonic_buffer_resource pool;
    std::pmr::vector<int> rows(&pool); // EXPECT CPP-OWN-24
    rows.push_back(1);
    return rows;
}
void own25() { std::string password = read_line(); login(password); } // EXPECT CPP-OWN-25
void own26() { Wide* w = new Wide; keep(w); } // EXPECT CPP-OWN-26
void when_ended() { log("terminate"); } // EXPECT CPP-OWN-27
void own27() { std::set_terminate(when_ended); }

// ---------- lifetime
const std::string& lif01(int id) { std::string text = std::to_string(id); return text; } // EXPECT CPP-LIF-01
void lif02(const std::string& a) { std::string_view v = a + "-7"; use(v); } // EXPECT CPP-LIF-02
void lif03(int id) { const char* name = std::to_string(id).c_str(); puts(name); } // EXPECT CPP-LIF-03
class Label { public: explicit Label(std::string_view t) : text_(t) {} private: std::string_view text_; }; // EXPECT CPP-LIF-04
void lif05() { const int& id = Table("x").rows()[0]; use(id); } // EXPECT CPP-LIF-05
void lif06() { for (const auto& row : load_table().rows()) use(row); } // EXPECT CPP-LIF-06
void lif07(int n) { const int& limit = std::max(n, 100); use(limit); } // EXPECT CPP-LIF-07
struct Limits { std::initializer_list<int> values; }; // EXPECT CPP-LIF-08
void lif09(std::vector<bool>& flags) { auto first = flags[0]; flags.push_back(true); use(first); } // EXPECT CPP-LIF-09
struct Cursor { char room[32] = {}; char* at = nullptr; int used = 0; Cursor() { at = room; } }; // EXPECT CPP-LIF-10
void lif11() { auto* s = static_cast<Session*>(malloc(sizeof(Session))); keep(s); } // EXPECT CPP-LIF-11
class Watcher { public: Watcher() { bus.subscribe(1, [this](int v) { last_ = v; }); } ~Watcher() { log("end"); } private: int last_ = 0; }; // EXPECT CPP-LIF-12
const std::string& lif13(const std::string& a, const std::string& b) { return a.size() > b.size() ? a : b; } // EXPECT CPP-LIF-13
struct Job { int id = 0; int finish() { delete this; return id; } }; // EXPECT CPP-LIF-14
void lif15(std::vector<int> rows) {
    auto big = rows | std::views::filter(is_big);
    rows.push_back(4);
    for (int v : big) use(v); // EXPECT CPP-LIF-15
}
#pragma GCC diagnostic ignored "-Wdangling-reference" // EXPECT CPP-LIF-16

// ---------- lambdas and coroutines
std::function<int()> lam01() { int limit = 5; return [&limit] { return limit; }; } // EXPECT CPP-LAM-01
struct Panel {
    int count = 0;
    void arm(Queue& queue) { queue.post([this] { ++count; }); } // EXPECT CPP-LAM-02
    auto reader() { return [=] { return count + 1; }; } // EXPECT CPP-LAM-02 CPP-LAM-03
};
void lam04(Queue& queue, std::shared_ptr<Valve> v) { queue.post([=] { v->close(); }); } // EXPECT CPP-LAM-04
void lam05() {
    int total = 0;
    std::vector<std::thread> pool;
    for (int i = 0; i < 4; ++i) pool.emplace_back([&total] { total += 1; }); // EXPECT CPP-LAM-05
    for (auto& p : pool) p.join();
}
class Button { public: void press() { on_press_(1); } private: std::function<void(int)> on_press_; }; // EXPECT CPP-LAM-06
Task<int> cor01(const std::string& name) { co_await pause(); co_return name.size(); } // EXPECT CPP-COR-01
void cor02(int id) { auto work = [id]() -> Task<void> { co_await pause(); use(id); }; work(); } // EXPECT CPP-COR-02
void cor03(std::coroutine_handle<> h) { h.resume(); h.destroy(); h.resume(); } // EXPECT CPP-COR-03
Task<void> cor04(std::mutex& m) {
    std::lock_guard<std::mutex> hold(m);
    co_await pause(); // EXPECT CPP-COR-04
}
struct Promise { void unhandled_exception() {} int value = 0; }; // EXPECT CPP-COR-05

// ---------- containers
void itr01(std::vector<int>& v) { int& first = v[0]; v.push_back(7); first = 3; } // EXPECT CPP-ITR-01
void itr02(std::vector<int>& v) { for (auto it = v.begin(); it != v.end(); ++it) if (*it == 0) v.erase(it); } // EXPECT CPP-ITR-02
void itr03(std::vector<int>& v) { for (int x : v) if (x < 0) v.push_back(-x); } // EXPECT CPP-ITR-03
int itr04(std::map<int, int>& m, int key) { auto it = m.find(key); return it->second; } // EXPECT CPP-ITR-04
int itr05(std::vector<int>& table) { unsigned n = 0; std::cin >> n; return table[n]; } // EXPECT CPP-ITR-05
void itr06(std::vector<int>& a, std::vector<int>& b) { std::sort(a.begin(), b.end()); } // EXPECT CPP-ITR-06
void itr07(const std::vector<int>& a) { std::vector<int> b; std::copy(a.begin(), a.end(), b.begin()); use(b); } // EXPECT CPP-ITR-07
void itr08() { std::vector<int> v; v.reserve(10); v[3] = 1; use(v); } // EXPECT CPP-ITR-08
int itr09(std::queue<int>& q) { int x = q.front(); q.pop(); return x; } // EXPECT CPP-ITR-09
bool itr10(const std::vector<int>& a, const std::vector<int>& b) { return std::equal(a.begin(), a.end(), b.begin()); } // EXPECT CPP-ITR-10
bool itr11(std::map<std::string, int>& m, const std::string& k) { if (m[k] == 0) return false; return true; } // EXPECT CPP-ITR-11
void itr12(std::vector<int>& v) { std::remove(v.begin(), v.end(), 0); } // EXPECT CPP-ITR-12
void itr13(std::vector<int>& v) { v.insert(v.end(), v.begin(), v.end()); } // EXPECT CPP-ITR-13
void itr14(const std::vector<int>& v) { for (std::size_t i = 0; i < v.size() - 1; ++i) use(v[i]); } // EXPECT CPP-ITR-14
int itr15(const std::vector<int>& v, int k) { auto it = v.begin() + k; return *it; } // EXPECT CPP-ITR-15
struct Key { mutable int rank = 0; bool operator<(const Key& o) const { return rank < o.rank; } }; // EXPECT CPP-ITR-16

// ---------- algorithms and moving
void alg01(std::vector<int>& v) { std::sort(v.begin(), v.end(), [](int a, int b) { return a <= b; }); } // EXPECT CPP-ALG-01
struct Tag { std::string name; int slot = 0; bool operator==(const Tag& o) const { return name == o.name; } }; // EXPECT CPP-CLS-06
template <> struct std::hash<Tag> { std::size_t operator()(const Tag& t) const { return std::hash<int>()(t.slot); } }; // EXPECT CPP-ALG-02
bool alg03(std::vector<int>& v, int k) { v.push_back(k); return std::binary_search(v.begin(), v.end(), k); } // EXPECT CPP-ALG-03
double alg04(const std::vector<double>& v) { return std::accumulate(v.begin(), v.end(), 0); } // EXPECT CPP-ALG-04
int alg05(const std::vector<int>& v) { int n = 0; std::for_each(std::execution::par, v.begin(), v.end(), [&n](int x) { n += x; }); return n; } // EXPECT CPP-ALG-05
void alg06(std::vector<int>& v) { int n = 0; v.erase(std::remove_if(v.begin(), v.end(), [n](int) mutable { return ++n == 3; }), v.end()); } // EXPECT CPP-ALG-06
void mov01(std::string s) { keep(std::move(s)); log(s.size()); } // EXPECT CPP-MOV-01
struct Buffer { char* data = nullptr; int n = 0; Buffer(Buffer&& o) noexcept : data(o.data), n(o.n) {} Buffer& operator=(Buffer&& o) noexcept; ~Buffer() { delete[] data; } }; // EXPECT CPP-MOV-02
struct Frame { std::vector<int> rows; int id = 0; Frame(Frame&& o); Frame& operator=(Frame&&) noexcept; }; // EXPECT CPP-MOV-03
template <class T> void mov04(T&& v) { first(std::forward<T>(v)); second(std::forward<T>(v)); } // EXPECT CPP-MOV-04
std::string mov05() { std::string s = "a"; return std::move(s); } // EXPECT CPP-MOV-05
void mov06(std::unique_ptr<Valve> v) { start(std::move(v), v->state()); } // EXPECT CPP-MOV-06
