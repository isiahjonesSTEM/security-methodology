cmake_minimum_required(VERSION 3.20)
set(CMAKE_CXX_STANDARD 17)
find_package(ArpDevice REQUIRED)
add_library(mixer SHARED mixer.cpp)
