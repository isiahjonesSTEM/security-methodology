// Planted defects for the tests of this skill: headers. Read, never built or run.
#pragma once
#include <string>
namespace { int calls = 0; } // EXPECT CPP-UND-12
static int last_error = 0; // EXPECT CPP-UND-12
int port_count = 4; // EXPECT CPP-UND-12
struct Frame {
    int size = 0;
#ifndef NDEBUG // EXPECT CPP-ABI-02
    int checks = 0;
#endif
};
