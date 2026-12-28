# A build with planted defects. EXPECT CPP-BLD-01 CPP-BLD-02 CPP-BLD-03
CXX = g++-4.8
# EXPECT CPP-OLD-06
CXXFLAGS = -std=c++98 -w -O2 -fpermissive
# EXPECT CPP-BLD-04 CPP-BLD-05
LDFLAGS = -no-pie -Wl,-rpath,./lib
# EXPECT C-BLD-07
release: CXXFLAGS += -O0 -fsanitize=address
# EXPECT CPP-BLD-06
gateway: src/main.o
	$(CXX) $(LDFLAGS) -o $@ $^
