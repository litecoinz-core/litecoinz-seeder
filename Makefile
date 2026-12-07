CXX ?= g++
CXXFLAGS ?= -O3 -g0
CPPFLAGS += -I. -Ibitcoin_core
WARNINGS = -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers -Wno-sign-compare -Wno-reorder -Wno-comment -Wno-unused-function
CXXSTD = -std=c++20
LDLIBS += -lcrypto -pthread
PREFIX ?= /usr/local

CORE = bitcoin_core/netbase.o bitcoin_core/protocol.o bitcoin_core/util.o
LIB = dns.o bitcoin.o db.o zone.o $(CORE)
OBJ = main.o $(LIB)
HEADERS = $(wildcard *.h bitcoin_core/*.h)

.PHONY: all clean install uninstall test
all: litecoinz-seeder
litecoinz-seeder: $(OBJ)
	$(CXX) $(LDFLAGS) -o $@ $^ $(LDLIBS)

%.o: %.cpp $(HEADERS)
	$(CXX) $(CPPFLAGS) $(CXXSTD) $(CXXFLAGS) $(WARNINGS) -pthread -c -o $@ $<

clean:
	rm -f *.o bitcoin_core/*.o litecoinz-seeder tests/test_db tests/test_dns tests/test_wire tests/test_socket

install: litecoinz-seeder
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 0755 litecoinz-seeder $(DESTDIR)$(PREFIX)/bin

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/bin/litecoinz-seeder

test: litecoinz-seeder tests/test_db tests/test_dns tests/test_wire tests/test_socket
	./tests/test_db
	./tests/test_dns
	./tests/test_wire
	./tests/test_socket
	python3 tests/test_integration.py
	python3 tests/test_p2p.py
	python3 tests/test_zone_publish.py

tests/test_db: tests/test_db.cpp main.cpp $(HEADERS) $(LIB)
	$(CXX) $(CPPFLAGS) $(CXXSTD) $(CXXFLAGS) $(WARNINGS) $(LDFLAGS) -o $@ $< $(LIB) $(LDLIBS)

tests/test_dns: tests/test_dns.cpp dns.cpp $(HEADERS)
	$(CXX) $(CPPFLAGS) $(CXXSTD) $(CXXFLAGS) $(WARNINGS) $(LDFLAGS) -o $@ $< $(LDLIBS)

tests/test_wire: tests/test_wire.cpp $(HEADERS)
	$(CXX) $(CPPFLAGS) $(CXXSTD) $(CXXFLAGS) $(WARNINGS) $(LDFLAGS) -o $@ $< $(LDLIBS)


tests/test_socket: tests/test_socket.cpp $(HEADERS) $(CORE)
	$(CXX) $(CPPFLAGS) $(CXXSTD) $(CXXFLAGS) $(WARNINGS) $(LDFLAGS) -o $@ $< $(CORE) $(LDLIBS)
