// Exercise the exact wire handler without opening sockets or reaching the network.
#include "../dns.cpp"
#include <cassert>
#include <iostream>
#include <random>

static unsigned int calls = 0;
static int peers(void*, char*, addr_t* addr, int max, int ipv4, int ipv6) {
  ++calls;
  if (!ipv4 && !ipv6) return 0;
  for (int i = 0; i < max; ++i) {
    addr[i] = {};
    addr[i].v = ipv6 && (!ipv4 || i >= max / 2) ? 6 : 4;
    if (addr[i].v == 4) {
      addr[i].data.v4[0] = 203;
      addr[i].data.v4[1] = 0;
      addr[i].data.v4[2] = 113;
      addr[i].data.v4[3] = i + 1;
    } else {
      addr[i].data.v6[0] = 0x20;
      addr[i].data.v6[1] = 1;
      addr[i].data.v6[2] = 0x0d;
      addr[i].data.v6[3] = 0xb8;
      addr[i].data.v6[15] = i + 1;
    }
  }
  return max;
}

static std::vector<unsigned char> query(int type, int payload, int version = 0) {
  unsigned char packet[512] = {0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0};
  unsigned char* p = packet + 12;
  assert(write_name(&p, packet + sizeof(packet), "x9.dnsseed.litecoinz.org", -1) == 0);
  *p++ = type >> 8; *p++ = type & 255; *p++ = 0; *p++ = 1;
  if (payload >= 0) {
    packet[11] = 1;
    *p++ = 0; *p++ = 0; *p++ = 41;
    *p++ = payload >> 8; *p++ = payload & 255;
    *p++ = 0; *p++ = version; *p++ = 0x80; *p++ = 0;
    *p++ = 0; *p++ = 0;
  }
  return std::vector<unsigned char>(packet, p);
}

static void check_packet(const unsigned char* packet, size_t size) {
  assert(size >= 12);
  const unsigned char* p = packet + 12;
  const unsigned char* end = packet + size;
  for (unsigned int i = 0; i < read_u16(packet + 4); ++i) {
    assert(skip_name(p, end, packet) && end - p >= 4);
    p += 4;
  }
  EdnsRequest edns;
  assert(read_sections(p, end, packet, edns));
}

int main() {
  dns_opt_t opt;
  opt.host = "dnsseed.litecoinz.org";
  opt.nameservers = {"ns1.example.com", "ns2.example.com"};
  opt.mbox = "hostmaster.example.com";
  opt.datattl = 60;
  opt.nsttl = 3600;
  opt.cb = peers;
  unsigned char out[DNS_MAX];
  for (int type : {TYPE_A, TYPE_AAAA, QTYPE_ANY}) {
    for (int size : {-1, 0, 512, 1232, 4096, 65535}) {
      auto in = query(type, size);
      for (bool tcp : {false, true}) {
        size_t cap = tcp ? DNS_MAX : UDP_EDNS;
        ssize_t n = dnshandle(&opt, in.data(), in.size(), out, cap, tcp);
        assert(n > 0);
        size_t limit = tcp ? DNS_MAX : size < 0 ? UDP_LEGACY :
                      std::min<size_t>(UDP_EDNS, std::max(512, size));
        assert(static_cast<size_t>(n) <= limit);
        check_packet(out, n);
        assert(read_u16(out + 10) == (size < 0 ? 0u : 1u));
        if (size >= 0) assert(read_u16(out + n - 8) == UDP_EDNS); // OPT class
        if (tcp || size >= 1232) {
          assert(!(out[2] & 2) && read_u16(out + 6) == 32);
        } else {
          assert(out[2] & 2);
          assert(read_u16(out + 6) == (type == QTYPE_ANY ? 16u : 0u));
        }
      }
    }
  }
  // BADVERS never calls the peer database.
  auto in = query(TYPE_A, 1232, 1);
  unsigned int before = calls;
  ssize_t n = dnshandle(&opt, in.data(), in.size(), out, UDP_EDNS, false);
  assert(n > 0 && calls == before && read_u16(out + 6) == 0 && out[n - 6] == 1);
  // A large valid NS RRset exceeds even the server's EDNS limit, regardless
  // of a client's 65535-byte advertisement; TCP must return every NS.
  opt.nameservers.clear();
  for (int i = 0; i < 8; ++i) {
    opt.nameservers.push_back("ns" + std::to_string(i) + "." + std::string(63, 'a') + "." +
                              std::string(63, 'b') + "." + std::string(63, 'c') + ".example.com");
  }
  in = query(TYPE_NS, 65535);
  // Change the question to the zone apex (NS records live only there).
  in.erase(in.begin() + 12, in.begin() + 15);
  n = dnshandle(&opt, in.data(), in.size(), out, UDP_EDNS, false);
  assert(n > 0 && n <= static_cast<ssize_t>(UDP_EDNS) && (out[2] & 2));
  assert(read_u16(out + 6) == 0 && read_u16(out + 10) == 1);
  check_packet(out, n);
  n = dnshandle(&opt, in.data(), in.size(), out, DNS_MAX, true);
  assert(n > static_cast<ssize_t>(UDP_EDNS) && !(out[2] & 2));
  assert(read_u16(out + 6) == 8 && read_u16(out + 10) == 1);
  check_packet(out, n);

  // Deterministic mutation smoke test. Run under ASan/UBSan for memory safety.
  std::mt19937 rng(0x4c545a);
  auto seed = query(TYPE_AAAA, 1232);
  for (int i = 0; i < 20000; ++i) {
    auto packet = seed;
    if (i % 3 == 0) packet.resize(rng() % 256);
    for (unsigned int j = 0, changes = 1 + rng() % 10; j < changes && !packet.empty(); ++j)
      packet[rng() % packet.size()] = rng() & 255;
    n = dnshandle(&opt, packet.data(), packet.size(), out, UDP_EDNS, false);
    if (n > 0) {
      assert(n <= static_cast<ssize_t>(UDP_EDNS));
      check_packet(out, n);
    }
  }
  std::cout << "PASS: positive A/AAAA/ANY, complete RRsets, EDNS cap, TCP fallback, 20000 DNS mutations\n";
}
