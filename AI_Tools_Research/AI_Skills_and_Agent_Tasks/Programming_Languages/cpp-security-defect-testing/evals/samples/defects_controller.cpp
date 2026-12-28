// Planted defects for the tests of this skill: C++ modules in controllers, gateways and robots. Read, never built or run.
#include "Arp/System/Core/Arp.h"
#include <rclcpp/rclcpp.hpp>

void Mixer::Execute() { rows_.push_back(level_); } // EXPECT CPP-CTL-01
struct Gds { float level; bool valid; int count; }; // EXPECT CPP-CTL-03
float copy_out(Gds* gds) { float l = gds->level; if (!gds->valid) return -1; return l; } // EXPECT CPP-CTL-02
struct PlcExchange { bool run; double level; int step; }; // EXPECT CPP-CTL-03
void offer(Server& s) { s.registerMethod("plant.start", start_line); } // EXPECT CPP-CTL-05
class Driver : public rclcpp::Node { public: Driver() : Node("d") { cmd_ = create_subscription<geometry_msgs::msg::Twist>("cmd_vel", 10, on_cmd); } private: Sub cmd_; }; // EXPECT CPP-CTL-07
float OpcItem::read() { float v = 0; if (!client_.readFloat(tag_, v)) return last_; last_ = v; return v; } // EXPECT CPP-CTL-08
