// Planted defects for the tests of this skill: exceptions, threads, files, messages, databases, cryptography, network, access.
// Each label says which check must report the line. This file is read, never built or run.
#include <filesystem>
#include <mutex>
#include <string>
#include <thread>
namespace fs = std::filesystem;

// ---------- exceptions
struct ConfigError : std::runtime_error { using std::runtime_error::runtime_error; };
class Store { public: ~Store() { if (!flush()) throw std::runtime_error("full"); } bool flush(); }; // EXPECT CPP-EXC-01
int exc01(const std::string& s) noexcept { std::size_t n = 0; return std::stoi(s, &n); } // EXPECT CPP-EXC-01
void collect() { rows.at(3) = 1; } // EXPECT CPP-EXC-02
void exc02() { std::thread t(collect); t.join(); }
int by_rank(const void* a, const void* b) { if (!a) throw ConfigError("no row"); return 0; } // EXPECT CPP-EXC-03
void exc03(int* v, int n) { qsort(v, n, sizeof(int), by_rank); }
void exc04() { try { load(); } catch (...) { } } // EXPECT CPP-EXC-04
void exc05() { try { load(); } catch (std::exception e) { log(e.what()); } } // EXPECT CPP-EXC-05
void exc06() {
    try { load(); }
    catch (const std::exception& e) { log(e.what()); }
    catch (const ConfigError& e) { repair(e); } // EXPECT CPP-EXC-06
}
void exc07() { try { load(); } catch (const std::exception& e) { log(e.what()); throw e; } } // EXPECT CPP-EXC-07
class Table {
public:
    explicit Table(int n) : cells_(new int[n]) {} // EXPECT CPP-OLD-11
    Table(const Table&) = delete;
    Table& operator=(const Table&) = delete;
    ~Table() { delete[] cells_; }
    void grow(int n) { delete[] cells_; cells_ = new int[n]; } // EXPECT CPP-EXC-08
private:
    int* cells_;
};
std::mutex gate;
void exc09(std::vector<int>& v) { gate.lock(); v.push_back(1); gate.unlock(); } // EXPECT CPP-EXC-09
[[nodiscard]] bool arm_line(int id) { return id > 0; }
void exc10() { arm_line(4); } // EXPECT CPP-EXC-10
void exc12() throw(ConfigError) { load(); } // EXPECT CPP-EXC-12
void exc13() { int count = 0; std::cin >> count; assert(count < 8); use(count); } // EXPECT CPP-EXC-13
void exc14(Socket& s) { try { load(); } catch (const std::exception& e) { s.send(e.what()); } } // EXPECT CPP-EXC-14
class Pair { public: Pair() : a_(new int(1)), b_(new int(2)) {} ~Pair() { delete a_; delete b_; } Pair(const Pair&) = delete; Pair& operator=(const Pair&) = delete; private: int* a_; int* b_; }; // EXPECT CPP-EXC-15
void exc16(bool bad) { if (bad) std::exit(3); } // EXPECT CPP-EXC-16
void exc17() { longjmp(back, 1); } // EXPECT CPP-EXC-17
int first_port = std::stoi(ports_text()); // EXPECT CPP-EXC-18
class LoadError : public std::exception { public: const char* what() const noexcept override { return why_.c_str(); } private: std::string why_; }; // EXPECT CPP-EXC-19
[[noreturn]] void exc20(int code) { log(code); } // EXPECT CPP-EXC-20

// ---------- threads
class Counter {
public:
    void add(int n) { std::lock_guard<std::mutex> hold(m_); total_ += n; }
    int total() const { return total_; } // EXPECT CPP-CON-01
private:
    mutable std::mutex m_; int total_ = 0;
};
void con02(bool bad) { std::thread t(work); if (bad) return; t.join(); } // EXPECT CPP-CON-02
void con03() { int left = 5; std::thread([&left] { --left; }).detach(); } // EXPECT CPP-CON-03 CPP-LAM-01
std::mutex a_lock, b_lock;
void con04() { std::lock_guard<std::mutex> a(a_lock); std::lock_guard<std::mutex> b(b_lock); use(1); } // EXPECT CPP-CON-04
void con04b() { std::lock_guard<std::mutex> b(b_lock); std::lock_guard<std::mutex> a(a_lock); use(2); } // EXPECT CPP-CON-04
void con05() { std::lock_guard<std::mutex>(gate); use(3); } // EXPECT CPP-CON-05
std::condition_variable ready;
void con06() { std::unique_lock<std::mutex> hold(gate); ready.wait(hold); use(4); } // EXPECT CPP-CON-06
struct Journal { int id = 0; };
Journal* journal = nullptr;
Journal* con07() { if (!journal) { std::lock_guard<std::mutex> hold(gate); if (!journal) journal = new Journal; } return journal; } // EXPECT CPP-CON-07
std::atomic<int> tickets{5};
bool con08() { if (tickets > 0) { tickets--; return true; } return false; } // EXPECT CPP-CON-08
std::atomic<bool> filled{false};
void con09() { filled.store(true, std::memory_order_relaxed); } // EXPECT CPP-CON-09
class Plan {
public:
    void renew() { plan_ = std::make_shared<Journal>(); } // EXPECT CPP-CON-11
    int id() const { return plan_->id; }
    void start() { worker_ = std::thread(&Plan::loop, this); }
    ~Plan() { worker_.join(); }
private:
    void loop() { use(plan_->id); }
    std::shared_ptr<Journal> plan_; std::thread worker_;
};
void con12(const std::function<void()>& on_done) { std::lock_guard<std::mutex> hold(gate); on_done(); } // EXPECT CPP-CON-12
void con13() { std::async(std::launch::async, work); } // EXPECT CPP-CON-13
void con14(Server& s) { while (true) { auto c = s.accept(); std::thread t(serve, std::move(c)); t.detach(); } } // EXPECT CPP-CON-14 CPP-NET-04
void on_signal(int) { std::cout << "stop"; } // EXPECT CPP-CON-15
void con15() { std::signal(SIGTERM, on_signal); }
class Queue2 {
public:
    int size() const { std::lock_guard<std::mutex> hold(m_); return n_; }
    void push() { std::lock_guard<std::mutex> hold(m_); if (size() < 9) ++n_; } // EXPECT CPP-CON-16
private:
    mutable std::mutex m_; int n_ = 0;
};
struct Cell { Cell* next = nullptr; int v = 0; };
class Stack {
public:
    Cell* pop() { Cell* top = head_.load(); while (top && !head_.compare_exchange_weak(top, top->next)) { } return top; } // EXPECT CPP-CON-17
private:
    std::atomic<Cell*> head_{nullptr};
};
void poll_line() { for (;;) { read_line(); } } // EXPECT CPP-CON-18
void con18() { std::jthread t(poll_line); }
class Feeder { public: Feeder() = default; void run(); private: std::jthread worker_; std::mutex m_; }; // EXPECT CPP-CON-19
void con20(std::vector<bool>& done) {
    std::vector<std::thread> pool;
    for (int i = 0; i < 4; ++i) pool.emplace_back([&done, i] { done[i] = true; }); // EXPECT CPP-CON-20
    for (auto& p : pool) p.join();
}
class Box {
public:
    void put() { std::unique_lock<std::mutex> l(m_); cv_.wait(l, [this] { return n_ < 4; }); ++n_; cv_.notify_one(); } // EXPECT CPP-CON-21
    void take() { std::unique_lock<std::mutex> l(m_); cv_.wait(l, [this] { return n_ > 0; }); --n_; }
private:
    std::mutex m_; std::condition_variable cv_; int n_ = 0;
};
Task<void> con22() { thread_local int depth = 0; ++depth; co_await pause(); use(depth); } // EXPECT CPP-CON-22

// ---------- files
int ios01() { std::ifstream in("a.txt"); int v = 0; in >> v; return v; } // EXPECT CPP-IOS-01
void ios02(std::ifstream& unused) { std::ifstream in("a.txt"); if (!in) return; int v = 0; while (!in.eof()) { in >> v; use(v); } } // EXPECT CPP-IOS-02
void ios03(const fs::path& p) { if (fs::exists(p)) fs::remove(p); } // EXPECT CPP-IOS-03
fs::path ios04(const fs::path& root, const std::string& name) { return root / name; } // EXPECT CPP-IOS-04
void ios05() { std::ofstream key("private_key.pem"); if (key) key << make_key(); } // EXPECT CPP-IOS-05
void ios06(const std::string& s) { std::ofstream out("/etc/plant/config.json"); if (!out) return; out << s; } // EXPECT CPP-IOS-06
std::string ios07() { return std::tmpnam(nullptr); } // EXPECT CPP-IOS-07 C-CON-04
void ios08(std::istream& in) { char frame[64]; in.read(frame, 64); use(frame); } // EXPECT CPP-IOS-08
void ios09(std::ostream& out, int v) { out << std::hex << v; } // EXPECT CPP-IOS-09
void ios10(const fs::path& folder) { fs::remove_all(folder); } // EXPECT CPP-IOS-10
void ios11() { std::fstream f("log.bin"); if (!f) return; int v = 0; f >> v; f << v; } // EXPECT CPP-IOS-11
void ios12(const std::string& s) { std::ofstream out("state.tmp"); if (!out) return; out << s; fs::rename("state.tmp", "state.json"); } // EXPECT CPP-IOS-12

// ---------- messages and stored objects
void ser01(std::istream& in) { boost::archive::text_iarchive ar(in); Shape* s = nullptr; ar >> s; keep(s); } // EXPECT CPP-SER-01
void ser02(std::vector<char>& v) { std::uint32_t n = 0; std::cin >> n; v.resize(n); } // EXPECT CPP-SER-02
struct Header { std::uint16_t kind; std::uint16_t size; };
int ser03(const std::uint8_t* bytes) { const auto* h = reinterpret_cast<const Header*>(bytes); return h->size; } // EXPECT CPP-SER-03
void ser04(Order& order, const std::string& s) { order.ParseFromString(s); use(order.id()); } // EXPECT CPP-SER-04
void ser05(const char* path) { xercesc::XercesDOMParser p; p.parse(path); } // EXPECT CPP-SER-05
Value parse_value(Reader& in) { if (in.next() == '[') return parse_value(in); return in.number(); } // EXPECT CPP-SER-06
std::map<std::string, std::string> parse_header(std::string_view s) { std::map<std::string, std::string> out; out[key_of(s)] = value_of(s); return out; } // EXPECT CPP-SER-07
struct Reply { char kind; double value; };
void ser08(int fd) { Reply r; r.kind = 1; r.value = 2; write_all(fd, r); if (write(fd, &r, sizeof(r)) < 0) log("x"); } // EXPECT CPP-SER-08
Plan load_recipe(const std::string& path) { std::ifstream in(path); if (!in) return {}; return read_plan(in); } // EXPECT CPP-SER-09

// ---------- commands, databases
void cmd01(const std::string& host) { std::system(("ping " + host).c_str()); } // EXPECT CPP-CMD-01
void* cmd02() { return dlopen("plugins/a.so", RTLD_NOW); } // EXPECT CPP-CMD-02
void sql01(QSqlQuery& q, const QString& name) { q.exec("SELECT * FROM valves WHERE name = '" + name + "'"); } // EXPECT CPP-SQL-01
void sql02(CDatabase& db) { db.BeginTrans(); change(db); db.CommitTrans(); } // EXPECT CPP-SQL-02

// ---------- cryptography and secrets
std::string make_token() { std::mt19937 gen(42); return text_of(gen()); } // EXPECT CPP-CRY-01
std::uint32_t make_session_key() { std::random_device rd; return rd(); } // EXPECT CPP-CRY-02
void cry03() { CryptoPP::Weak::MD5 hash; use(hash); } // EXPECT CPP-CRY-03
void cry04() { const std::string aes_key = "k7Gq2LrT0pZs9XyW"; use(aes_key); } // EXPECT CPP-CRY-04
bool cry05(const std::string& mac, const std::string& given) { return mac == given; } // EXPECT CPP-CRY-05
void cry06(EVP_CIPHER_CTX* c, unsigned char* out, int* n) { EVP_DecryptFinal_ex(c, out, n); use(out); } // EXPECT CPP-CRY-06
void cry07(Cipher& c, const std::string& s) { std::array<unsigned char, 12> nonce = {}; c.encrypt(nonce, s); } // EXPECT CPP-CRY-07
void tls01(asio::ssl::context& ctx) { ctx.set_verify_mode(asio::ssl::verify_none); } // EXPECT CPP-TLS-01
void tls02(asio::ssl::stream<tcp::socket>& s) { s.handshake(asio::ssl::stream_base::client); } // EXPECT CPP-TLS-02
void tls03() { asio::ssl::context ctx(asio::ssl::context::tlsv1); use(ctx); } // EXPECT CPP-TLS-03
const std::string operator_password = "Tr0ub4dor-3"; // EXPECT CPP-SEC-01
bool sec02(const std::string& password) { return password == "letmein77"; } // EXPECT CPP-SEC-02
void sec03(QSettings& s, const QString& p) { s.setValue("db/password", p); } // EXPECT CPP-SEC-03

// ---------- network and access
void net01() { connect_to("http://plant.example/api"); } // EXPECT CPP-NET-01
void net02(int s, sockaddr_in& a) { a.sin_addr.s_addr = INADDR_ANY; if (bind(s, (sockaddr*)&a, sizeof(a)) < 0) log("x"); } // EXPECT CPP-NET-02
void net03(tcp::socket& s, char* buf) { std::size_t n = s.read_some(asio::buffer(buf, 64)); use(n); } // EXPECT CPP-NET-03
void net04(tcp::acceptor& a, tcp::socket& s) { a.accept(s); } // EXPECT CPP-NET-04
void net05(tcp::socket& s) { std::array<char, 64> buf{}; s.async_read_some(asio::buffer(buf), on_read); } // EXPECT CPP-NET-05
int net06(int s) { std::uint8_t frame[64]; if (recv(s, frame, 64, 0) != 64) return 0; return gains[frame[2]]; } // EXPECT CPP-ITR-05 CPP-NET-04
void net07(tcp::socket& s) { auto frame = receive_from(s); if (!verify_hmac(frame)) return; open_line(frame); } // EXPECT CPP-NET-07
void acc02(Ui* ui, bool is_admin) { ui->startButton->setEnabled(is_admin); } // EXPECT CPP-ACC-02
void on_startButton_clicked() { go(); }
bool check_login(const std::string& pin, const std::string& pin_code) { return pin == pin_code; } // EXPECT CPP-ACC-03
class Gate {
public:
    void open(int who) { if (!check_access(who)) return; drive_ = true; }
    void debugOpenLine() { drive_ = true; } // EXPECT CPP-ACC-04
private:
    bool drive_ = false;
};
void dis02(const std::string& password) { std::cerr << "login with " << password; } // EXPECT CPP-DIS-02
