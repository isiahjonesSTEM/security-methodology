# EXPECT CPP-BLD-07 CPP-BLD-09 CPP-ABI-01 CPP-ABI-02 CPP-POL-14 CPP-EXC-11 CPP-EMB-03 CPP-OLD-12 CPP-OLD-13
include(FetchContent)
FetchContent_Declare(json GIT_REPOSITORY https://github.com/nlohmann/json.git GIT_TAG develop)
set(CMAKE_CXX_STANDARD 17)
add_custom_command(OUTPUT table.cpp COMMAND /tmp/make_table.sh)
add_library(plant ../src/plant.cpp)
target_compile_options(plant PRIVATE -fno-rtti -fno-exceptions -fno-threadsafe-statics -fshort-enums -fcontracts -fcontract-semantic=observe)
add_library(line ../src/line.cpp)
target_compile_options(line PRIVATE -fcontract-semantic=enforce)
