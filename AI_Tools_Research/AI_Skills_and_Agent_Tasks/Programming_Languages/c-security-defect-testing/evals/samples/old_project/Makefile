# A build with planted defects. EXPECT C-BLD-01 C-BLD-02 C-BLD-04
CC = gcc-4.8
# EXPECT C-OLD-05
CFLAGS = -std=c89 -w -O2
# EXPECT C-OLD-04 C-BLD-06
LDFLAGS = -no-pie -Wl,-rpath,./lib
# EXPECT C-BLD-03 C-BLD-07
EXTRA = -Wl,-z,execstack -ffast-math
# EXPECT C-BLD-05 C-BLD-10
release: CFLAGS += -O0 -DDEBUG
# EXPECT C-BLD-09
gateway: src/main.o
	$(CC) $(LDFLAGS) -o $@ $^
