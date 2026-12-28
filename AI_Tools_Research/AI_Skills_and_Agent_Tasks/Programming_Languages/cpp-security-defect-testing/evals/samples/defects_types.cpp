// Planted defects for the tests of this skill: text, classes, inheritance, variants, templates, undefined behavior, numbers.
// Each label says which check must report the line. This file is read, never built or run.
#define SQUARE(x) ((x) * (x)) // EXPECT CPP-TMP-06
#define _Limit 5 // EXPECT CPP-UND-10
#include <string>
#include <vector>

// ---------- text
void str01(std::string_view v) { std::puts(v.data()); } // EXPECT CPP-STR-01
void str02() { std::string home = getenv("PLANT_HOME"); use(home); } // EXPECT CPP-STR-02
void str03(int fd) { std::string s; read(fd, s.data(), 100); use(s); } // EXPECT CPP-STR-03 CPP-NET-03
void str04() { std::string name; std::cin >> name; if (!name.ends_with(".txt")) return; FILE* f = fopen(name.c_str(), "r"); if (f) fclose(f); } // EXPECT CPP-STR-04 CPP-IOS-04
void str05() { char word[16]; std::cin >> word; use(word); } // EXPECT CPP-STR-05
std::string str06(const std::string& s) { auto at = s.find(':'); return s.substr(0, at + 1); } // EXPECT CPP-STR-06
int str07(const std::string& text) { return std::stoi(text); } // EXPECT CPP-STR-07
std::string str08(const std::wstring& w) { std::string s(w.begin(), w.end()); return s; } // EXPECT CPP-STR-08
std::string str09(const std::string& layout, int v) { return std::vformat(layout, std::make_format_args(v)); } // EXPECT CPP-STR-09
bool str10(const std::string& line) { static const std::regex rule("(a+)+b"); return std::regex_match(line, rule); } // EXPECT CPP-STR-10
void str11(int code) { std::string s; s += code; use(s); } // EXPECT CPP-STR-11
void str12() { std::locale::global(std::locale("")); } // EXPECT CPP-STR-12

// ---------- classes
class Owner { public: Owner() : data_(new int[8]) {} ~Owner() { delete[] data_; } private: int* data_; }; // EXPECT CPP-CLS-01
class Handle { public: Handle(const Handle& o); ~Handle() { close(fd_); } private: int fd_ = -1; char* name_ = nullptr; }; // EXPECT CPP-CLS-02
class Row {
public:
    Row(const Row& o);
    ~Row() { delete[] cells_; }
    Row& operator=(const Row& o) {
        delete[] cells_; // EXPECT CPP-CLS-03
        cells_ = copy_cells(o.cells_);
        return *this;
    }
private:
    int* cells_ = nullptr;
};
class Motor { public: explicit Motor(int id) : id_(id) {} int speed() const { return speed_; } private: int id_; int speed_; }; // EXPECT CPP-CLS-04
class Span { public: explicit Span(int n) : begin_(end_ - n), end_(n) {} private: int begin_; int end_; }; // EXPECT CPP-CLS-05
class Alarm {
public:
    Alarm() = default;
    Alarm(const Alarm& o) : id_(o.id_), text_(o.text_) {} // EXPECT CPP-CLS-06
    Alarm& operator=(const Alarm&) = default;
private:
    int id_ = 0; std::string text_; bool acknowledged_ = false;
};
struct Recipe { std::string name; int step = 0; };
void cls07(Recipe& r) { memset(&r, 0, sizeof(r)); } // EXPECT CPP-CLS-07
struct Point { char kind; double x; };
bool cls08(const Point& a, const Point& b) { return memcmp(&a, &b, sizeof(Point)) == 0; } // EXPECT CPP-CLS-08
class Pressure { public: Pressure(double bar) : bar_(bar) {} private: double bar_; }; // EXPECT CPP-CLS-09
class Link { public: operator bool() const { return up_; } private: bool up_ = false; }; // EXPECT CPP-CLS-10
class Bank { public: std::vector<int>& cells() { return cells_; } private: std::vector<int> cells_; }; // EXPECT CPP-CLS-11
struct Rule { int id = 0; Rule operator&&(const Rule& o) const; }; // EXPECT CPP-CLS-12
class Cache { public: int get(int k) const { hits_ += 1; return k; } private: mutable int hits_ = 0; }; // EXPECT CPP-CLS-13
class Ticket { public: Ticket(Ticket& o) : id_(o.id_) { o.id_ = 0; } Ticket& operator=(Ticket& o); private: int id_ = 0; }; // EXPECT CPP-CLS-14
class Pump { public: Pump() { count_ = 0; } static int count_; }; // EXPECT CPP-CLS-15
struct Guard { int id; double max_speed; };
void cls16() { Guard g{.id = 4}; use(g); } // EXPECT CPP-CLS-16
class File { public: explicit File(int fd); private: int fd_ = -1; };
File::File(int fd) try : fd_(open_again(fd)) { check(fd_); } catch (...) { close_it(fd_); throw; } // EXPECT CPP-CLS-17

// ---------- inheritance and casts
struct Device { virtual int read() = 0; virtual void show(int level = 1); int id = 0; }; // EXPECT CPP-POL-01
struct Meter : Device {
    int read(); // EXPECT CPP-POL-09
    void show(int level = 2) override; // EXPECT CPP-POL-10
    int turns = 0;
};
struct Relay : Device { int read() override; void go(); };
int pol02(Device* d) { return static_cast<Meter*>(d)->turns; } // EXPECT CPP-POL-02
int pol03(Device* d) { auto* m = dynamic_cast<Meter*>(d); return m->turns; } // EXPECT CPP-POL-03
double pol04(Recipe* p) { return *reinterpret_cast<double*>(p); } // EXPECT CPP-POL-04
void pol05(const int* limit) { *const_cast<int*>(limit) = 9; } // EXPECT CPP-POL-05
struct Screen { Screen() { draw(); } virtual ~Screen() = default; virtual void draw(); }; // EXPECT CPP-POL-06
void pol07(Device d) { use(d.id); } // EXPECT CPP-POL-07
void pol08(Device* rows, int n) { for (int i = 0; i < n; ++i) use(rows[i].id); } // EXPECT CPP-POL-08
struct Port { void send(int v); };
struct SafePort : Port { void send(const std::string& s); }; // EXPECT CPP-POL-11
struct Channel { Channel() { open(); } virtual ~Channel() = default; virtual void open() = 0; }; // EXPECT CPP-POL-12
struct Base { int state = 0; }; struct Left : Base {}; struct Right : Base {};
struct Both : Left, Right {}; // EXPECT CPP-POL-13
void pol15(int s) { uint8_t kind = 0; std::cin >> kind; handlers[kind](s); } // EXPECT CPP-POL-15
auto pol16() { return offsetof(Meter, turns); } // EXPECT CPP-POL-16

// ---------- variants
union Word { float f; std::uint32_t bits; };
std::uint32_t uni01(float v) { Word w; w.f = v; return w.bits; } // EXPECT CPP-UNI-01
int uni02(const std::variant<int, std::string>& v) { return std::get<int>(v); } // EXPECT CPP-UNI-02
int uni03(std::optional<int> level) { return *level; } // EXPECT CPP-UNI-03
void uni04(std::variant<int, std::string>& v) {
    try { v = make_text(); } catch (const std::exception& e) { log(e.what()); }
    use(v); // EXPECT CPP-UNI-04
}
enum class Mode : std::uint8_t { Off, Hand, Auto };
Mode uni05() { int raw = 0; std::cin >> raw; return static_cast<Mode>(raw); } // EXPECT CPP-UNI-05

// ---------- templates
struct Name { template <typename T> explicit Name(T&& t) : text(std::forward<T>(t)) {} std::string text; }; // EXPECT CPP-TMP-01
namespace std { void swap(Recipe& a, Recipe& b) { a.name.swap(b.name); int s = a.step; a.step = b.step; b.step = s; } } // EXPECT CPP-TMP-03
void tmp04(std::string& a) { std::string b = move(a); use(b); } // EXPECT CPP-TMP-04
void tmp05(const std::string& who) { std::printf("%s\n", who); } // EXPECT CPP-TMP-05
template <typename T> concept Drivable = true; // EXPECT CPP-TMP-07
template <int N> struct Tree { Tree<N - 1> below; }; // EXPECT CPP-TMP-08
template <typename T> void tmp09(T v) {
    if constexpr (std::is_integral_v<T>) use(v);
    else if constexpr (std::is_floating_point_v<T>) use(v); // EXPECT CPP-TMP-09
}

// ---------- undefined behavior
struct Log { ~Log() { Journal::instance().close(); } }; // EXPECT CPP-UND-02
int und04(int i) { i = i++ + 1; return i; } // EXPECT CPP-UND-04
int und05(int k) { if (k > 0) return 1; } // EXPECT CPP-UND-05
int und06() { int sum; sum += 4; return sum; } // EXPECT CPP-UND-06
bool stop_now = false;
void und07() { while (!stop_now) { } } // EXPECT CPP-UND-07
int und08(int k) { switch (k) { case 1: return 2; } std::unreachable(); } // EXPECT CPP-UND-08
struct Node { int id = 0; int number() { if (this == nullptr) return -1; return id; } }; // EXPECT CPP-UND-09
void und11() { std::string text(); use(text); } // EXPECT CPP-UND-11
std::size_t und13(int i) { return sizeof(i++); } // EXPECT CPP-UND-13
void und14(const char& format, ...) { va_list ap; va_start(ap, format); va_end(ap); } // EXPECT CPP-UND-14 CPP-TMP-05

// ---------- numbers
std::uint16_t num01(const std::vector<int>& v) { std::uint16_t n = v.size(); return n; } // EXPECT CPP-NUM-01
bool num02(const std::vector<int>& v, int used) { if (v.size() - used > 0) return true; return false; } // EXPECT CPP-NUM-02
void num03(std::vector<char>& v, int w, int h) { v.resize(w * h); } // EXPECT CPP-NUM-03
int num04() { return 1 << 31; } // EXPECT CPP-NUM-04
int num05(int total) { int n = 0; std::cin >> n; return total / n; } // EXPECT CPP-NUM-05
double num06(const std::string& s) { std::size_t used = 0; double v = std::stod(s, &used); return std::clamp(v, 0.0, 100.0); } // EXPECT CPP-NUM-06
void num07() { for (double x = 0; x < 1.0; x += 0.1) use(x); } // EXPECT CPP-NUM-07
double num08(int done, int all) { double part = done / all; return part; } // EXPECT CPP-NUM-08
bool num09(std::chrono::system_clock::time_point begin) { return std::chrono::system_clock::now() - begin > std::chrono::seconds(5); } // EXPECT CPP-NUM-09
struct Flags { unsigned run : 1; unsigned mode : 3; }; // EXPECT CPP-NUM-10
void num10(int fd, Flags flags) { write_all(fd, &flags); check_result(write(fd, &flags, sizeof(flags))); }
void num12(double inlet_psi) { set_pressure(inlet_psi); } // EXPECT CPP-NUM-12
void set_pressure(double target_bar) { store(target_bar); }
