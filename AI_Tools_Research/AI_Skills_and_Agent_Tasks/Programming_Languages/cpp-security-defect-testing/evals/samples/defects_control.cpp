// Planted defects for the tests of this skill: behavior of the plant and quality of the code. Read, never built or run.
#include <chrono>
#include <optional>

void saf01(Loop& loop) { try { loop.setValve(40); } catch (const std::exception& e) { log(e.what()); } } // EXPECT CPP-SAF-01
void saf02(Io& io) { float t = io.readTemperature(); io.setHeater(t); } // EXPECT CPP-SAF-02
void saf03(Io& io, std::optional<double> level) { io.setValve(level.value_or(0.0)); } // EXPECT CPP-SAF-03
void on_packet(const std::uint8_t* frame, std::size_t len) { if (len > 4 && frame[0] == 7) start_motor(frame[1]); } // EXPECT CPP-ACC-01 CPP-SAF-04
void saf05(Tag& tag, float v) { tag.value = v; tag.quality = 192; } // EXPECT CPP-SAF-05
void saf06(int delay_ms, int wait_s) { delay_ms = wait_s; use(delay_ms); } // EXPECT CPP-SAF-06
void saf07(Timer& timer) { timer.every(100, [] { feed_watchdog(); }); } // EXPECT CPP-SAF-07
void saf08(bool on) { bypassInterlock = on; } // EXPECT CPP-SAF-08
void saf09(Io& io) { while (true) { float p = clampPressure(io.readPressure()); io.setPump(p); std::this_thread::sleep_for(tick); } } // EXPECT CPP-SAF-09
void Line::onConnected() { drive_.setSpeed(1500); } // EXPECT CPP-SAF-10
void saf11() { memcpy(&safety_limits, defaults, 16); } // EXPECT CPP-SAF-11
class SafetyRelay { public: SafetyRelay() = default; void init(int pin); void trip(); private: int pin_ = 0; }; // EXPECT CPP-SAF-12
void saf13(int trip_level) { assert(trip_level < 90); arm(trip_level); } // EXPECT CPP-SAF-13

// ---------- quality
struct A1 {}; struct A2 : A1 {}; struct A3 : A2 {}; struct A4 : A3 {}; struct A5 : A4 {};
struct A6 : A5 {}; // EXPECT CPP-QLT-02
static int never_called(int a) { return a + 1; } // EXPECT CPP-QLT-03
// TODO: check the lower limit too EXPECT CPP-QLT-05
int copy_one(const int* rows, int n, int* out) { // EXPECT CPP-QLT-06
    int used = 0;
    int sum = 0;
    for (int i = 0; i < n; ++i) {
        sum += rows[i] * weight_of(i);
        used += rows[i] > 0 ? 1 : 0;
        store_row(out, i, rows[i]);
        note_row(i, rows[i], sum);
    }
    finish_rows(out, used, sum);
    report_rows(used, sum, n);
    return used + sum_of(out, n);
}
int copy_two(const int* rows, int n, int* out) {
    if (out == nullptr) return 0;
    int used = 0;
    int sum = 0;
    for (int i = 0; i < n; ++i) {
        sum += rows[i] * weight_of(i);
        used += rows[i] > 0 ? 1 : 0;
        store_row(out, i, rows[i]);
        note_row(i, rows[i], sum);
    }
    finish_rows(out, used, sum);
    report_rows(used, sum, n);
    return used + sum_of(out, n);
}
enum class State { Idle, Running, Failed };
int qlt08(State s) { switch (s) { case State::Idle: return 0; case State::Running: return 1; } return 2; } // EXPECT CPP-QLT-08
void qlt09(int a) { if (a = 3) use(a); } // EXPECT CPP-QLT-09
void set_range(double low, double high) { store(low, high); }
void qlt10(double low, double high) { set_range(high, low); } // EXPECT CPP-QLT-10
int qlt01(int a, int b, int c) { // EXPECT CPP-QLT-01
    if (a == 1 && b == 1) return 1;
    if (a == 2 && b == 2) return 2;
    if (a == 3 && b == 3) return 3;
    if (a == 4 && b == 4) return 4;
    if (a == 5 && b == 5) return 5;
    if (a == 6 && b == 6) return 6;
    if (a == 7 && b == 7) return 7;
    if (a == 8 && b == 8) return 8;
    if (a == 9 && b == 9) return 9;
    if (a == 10 && b == 10) return 10;
    if (a == 11 && c == 11) return 11;
    return 0;
}
void dis03() { if (skip_login) enter(); } // EXPECT CPP-DIS-03
void dis05() { MiniDumpWriteDump(process, id, file, MiniDumpWithFullMemory, nullptr, nullptr, nullptr); } // EXPECT CPP-DIS-05
