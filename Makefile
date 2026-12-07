CXXFLAGS = -O3 -g0 -march=native
LDFLAGS = $(CXXFLAGS)

litecoinz-seeder: dns.o bitcoin.o netbase.o protocol.o db.o main.o util.o
	g++ -pthread $(LDFLAGS) -o litecoinz-seeder dns.o bitcoin.o netbase.o protocol.o db.o main.o util.o -lcrypto

%.o: %.cpp *.h
	g++ -std=c++11 -pthread $(CXXFLAGS) -Wall -Wno-unused -Wno-sign-compare -Wno-reorder -Wno-comment -c -o $@ $<

.PHONY: clean
clean:
	rm -f *o litecoinz-seeder tests/test_db tests/test_dns

PREFIX = /usr/local

.PHONY: install
install: litecoinz-seeder
	mkdir -p $(DESTDIR)$(PREFIX)/bin
	install -m 0755 litecoinz-seeder $(DESTDIR)$(PREFIX)/bin

.PHONY: uninstall
uninstall:
	rm -f $(DESTDIR)$(PREFIX)/bin/litecoinz-seeder

.PHONY: test
test: litecoinz-seeder tests/test_db tests/test_dns
	./tests/test_db
	./tests/test_dns
	python3 tests/test_integration.py

tests/test_db: tests/test_db.cpp main.cpp dns.o bitcoin.o netbase.o protocol.o db.o util.o
	$(CXX) -std=c++11 -pthread $(CXXFLAGS) -o $@ $< dns.o bitcoin.o netbase.o protocol.o db.o util.o -lcrypto

tests/test_dns: tests/test_dns.cpp dns.cpp dns.h
	$(CXX) -std=c++11 -pthread $(CXXFLAGS) -o $@ $<
