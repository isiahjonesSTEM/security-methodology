#include "plant.h"
std::string plant_name = "north";
struct Setting { int low = 0; int high = 0; };
int hours_of(Plant* p) { return static_cast<Shift*>(p)->hours; }
int first_of(const std::vector<int>& v) { static const int fallback = load_fallback(); return v.empty() ? fallback : v.at(0); }
