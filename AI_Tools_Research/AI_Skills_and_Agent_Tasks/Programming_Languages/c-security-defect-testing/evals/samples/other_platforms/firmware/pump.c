#include "pump.h"
int pump_ready(int pressure) { return pressure > 2 && pressure < 9; }
int pump_forgotten(int a, int b) { int c = a * 2; return c > b ? c : b; }
