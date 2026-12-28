// Deliberate defects. Never build, run or copy this file.
// Sizes that the source fixes, with new, constants and containers, and paths from outside.
#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <vector>

constexpr int LIMIT = 10;
void show(const char *text);

void heap_too_small(const char *)
{
    char source[100] = {};
    char *made = new char[50];                                  // EXPECT CPP-OLD-11
    std::memcpy(made, source, sizeof source);                       // EXPECT C-MEM-31
    show(made);
    delete[] made;
}

void counted_by_a_constant()
{
    int source[20] = {};
    int *made = new int[LIMIT];
    std::memcpy(made, source, sizeof source);                       // EXPECT C-MEM-31
    std::printf("%d\n", made[0]);
    delete[] made;
}

void one_object_only()
{
    double source[2] = {};
    double *made = new double;
    std::memcpy(made, source, sizeof source);                       // EXPECT C-MEM-31
    std::printf("%f\n", *made);
    delete made;
}

void before_the_start()
{
    char source[8] = {};
    char *made = new char[100];
    char *at = made - 8;
    std::memcpy(at, source, sizeof source);                         // EXPECT C-MEM-31
    show(at);
    delete[] made;
}

void container_too_small()
{
    char source[40] = {};
    std::array<char, 16> small{};
    std::memcpy(small.data(), source, sizeof source);               // EXPECT C-MEM-31
    show(small.data());
    std::vector<char> grown(20);
    std::memcpy(grown.data(), source, sizeof source);               // EXPECT C-MEM-31
    show(grown.data());
}

void read_too_much()
{
    char target[64];
    const std::array<char, 16> small{};
    std::memcpy(target, small.data(), sizeof target);               // EXPECT C-MEM-35
    show(target);
}

int report_from_environment()
{
    char path[256] = "/srv/reports/";
    const char *name = std::getenv("REPORT");
    if (name == nullptr)
        return -1;
    std::strncat(path, name, sizeof path - std::strlen(path) - 1);
    std::ifstream in(path);                                         // EXPECT CPP-IOS-04
    return in.good() ? 0 : -1;
}

int report_opened_later()
{
    char name[80];
    if (std::fgets(name, sizeof name, stdin) == nullptr)
        return -1;
    std::ofstream out;
    out.open(name);                                                 // EXPECT CPP-IOS-04
    return out.is_open() ? 0 : -1;
}

// Objects that hold nothing yet.
struct Setpoint { int flow; double speed; };
struct Prepared { int flow = 0; double speed = 0.0; };
void send(int value);

void sent_before_set()
{
    Setpoint s;
    send(s.flow);                                                   // EXPECT CPP-UND-06
}

void half_of_them_set()
{
    Setpoint *all = new Setpoint[10];
    for (int i = 0; i < 10 / 2; i++) {
        all[i].flow = i;
        all[i].speed = 1.0;
    }
    for (int i = 0; i < 10; i++)
        send(all[i].flow);                                          // EXPECT CPP-UND-06
    delete[] all;
}

// The buffer is made in one place and filled in another.
class Frame {
public:
    Frame() : made_(new char[8]) {}
    ~Frame() { delete[] made_; }
    Frame(const Frame&) = delete;
    Frame& operator=(const Frame&) = delete;
    void put_heap()
    {
        const char source[20] = {};
        std::memcpy(made_, source, sizeof source);                  // EXPECT C-MEM-31
    }
    void put_inside()
    {
        const char source[20] = {};
        std::memcpy(inside_, source, sizeof source);                // EXPECT C-MEM-31
    }
private:
    char *made_;
    char inside_[16] = {};
};

void by_reference(char *&out) { out = new char[10]; }
char *by_result() { char *p = new char[10]; return p; }

void filled_elsewhere()
{
    const char source[50] = {};
    char *a = nullptr;
    by_reference(a);
    std::memcpy(a, source, sizeof source);                          // EXPECT C-MEM-31
    show(a);
    delete[] a;
    char *b = by_result();
    std::memcpy(b, source, sizeof source);                          // EXPECT C-MEM-31
    show(b);
    delete[] b;
}

struct Writer {
    virtual ~Writer() = default;
    virtual void write(char *to) = 0;
};
struct WideWriter : Writer {
    void write(char *to) override
    {
        const char source[50] = {};
        std::memcpy(to, source, sizeof source);                     // EXPECT C-MEM-31
    }
};
void write_small()
{
    char target[10];
    WideWriter w;
    Writer& any = w;
    any.write(target);
    show(target);
}
