#include "plant.h"
std::string line_title = plant_name + " line";
struct Setting { int low = 0; double factor = 1; };
template <> void Printer<Line>::show(const Line& v) { print_line(v); }
