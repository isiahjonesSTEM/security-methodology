#pragma once
#include "line.h"
#include <string>
#include <vector>
class PLANT_API Plant { public: virtual ~Plant(); virtual int run(); int id = 0; std::string name; };
class Shift : public Plant { public: int run() override; int hours = 0; };
template <typename T> struct Printer { static void show(const T& v); };
template <typename T> void Printer<T>::show(const T& v) { print_any(v); }
extern std::string plant_name;
