// Planted defects for the tests of this skill: old C++, old compilers and class libraries. Read, never built or run.
#include <iostream.h> // EXPECT CPP-OLD-03
#include <owl/framewin.h> // EXPECT CPP-OLD-07
#include <experimental/coroutine> // EXPECT CPP-OLD-12
#include <memory>
#if defined(__BORLANDC__) // EXPECT CPP-OLD-06 CPP-OLD-09
#define STRICT
#endif
#define _WIN32_WINNT 0x0501 // EXPECT CPP-OLD-09

void old01(std::auto_ptr<int> p) { std::auto_ptr<int> q(p); use(q); } // EXPECT CPP-OLD-01
void old02(std::vector<int>& v) { std::random_shuffle(v.begin(), v.end()); } // EXPECT CPP-OLD-02
setup_line(int id) { if (id < 0) return 0; return id; } // EXPECT CPP-OLD-03
std::result_of<decltype(&old02)()>::type* old04 = nullptr; // EXPECT CPP-OLD-04
void old05() { std::string s = u8"Grün"; use(s); } // EXPECT CPP-OLD-05
struct Id { int v = 0; bool operator==(const Id& o) { return v == o.v; } }; // EXPECT CPP-OLD-05
void old10() { std::int32_t now = std::chrono::system_clock::to_time_t(clock_now()); store(now); } // EXPECT CPP-OLD-10
void old13(int& n) { contract_assert(++n > 0); } // EXPECT CPP-OLD-12 CPP-OLD-13
