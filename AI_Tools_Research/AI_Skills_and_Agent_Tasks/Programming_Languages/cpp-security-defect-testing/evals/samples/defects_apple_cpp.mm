// Planted defects for the tests of this skill: macOS services and drivers in C++. Read, never built or run.
#include <xpc/xpc.h>
#include <IOKit/IOUserClient.h>

void mac01() { xpc_connection_t c = xpc_connection_create_mach_service("org.plant.helper", nullptr, XPC_CONNECTION_MACH_SERVICE_LISTENER); keep(c); } // EXPECT CPP-MAC-01
IOReturn PlantClient::setValve(IOExternalMethodArguments* args) { valves_[args->scalarInput[0]] = 1; return kIOReturnSuccess; } // EXPECT CPP-MAC-02
void mac03(NSString* name) { store_->keep((__bridge void*)name); } // EXPECT CPP-MAC-03
