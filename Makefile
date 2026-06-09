CXX=$(shell if test -x /usr/bin/g++; then echo /usr/bin/g++; else echo g++; fi)
PCAP_CFLAGS=$(shell pcap-config --cflags 2>/dev/null)
PCAP_LIBS=$(shell pcap-config --libs 2>/dev/null)
SYSTEM_LIB_DIR=$(shell test -d /usr/lib/x86_64-linux-gnu && echo -L/usr/lib/x86_64-linux-gnu)
CXXFLAGS=-std=c++17 -Wall -O2 $(PCAP_CFLAGS)
TARGET=tls-block

all: $(TARGET)

$(TARGET): src/main.cpp src/packet.h
	$(CXX) $(CXXFLAGS) -o $(TARGET) src/main.cpp $(SYSTEM_LIB_DIR) $(if $(PCAP_LIBS),$(PCAP_LIBS),-lpcap)

clean:
	rm -f $(TARGET)

.PHONY: all clean
