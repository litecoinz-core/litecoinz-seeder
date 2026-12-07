#define main seeder_main
#include "../main.cpp"
#undef main
#include <cassert>
#include <iostream>

int main() {
  CDnsSeedOpts opts;
  opts.host = "dnsseed.litecoinz.org";
  opts.filter_whitelist.insert(9);
  options = &opts;
  CService first("51.195.103.81", 29333), second("145.239.87.173", 29333);
  Bootstrap(opts);
  assert(db.GetAll().size() == 2);
  bool nets[NET_MAX] = {}; nets[NET_IPV4] = nets[NET_IPV6] = true;
  std::set<CNetAddr> ips;
  db.GetIPs(ips, 0, 32, nets); assert(ips.empty());
  CServiceResult res = {}; int wait = 0;
  assert(db.Get(res, wait)); assert(res.service == first);
  db.Good(res.service, 170015, "/test/", 700000, 0x409, true);
  assert(db.Get(res, wait)); assert(res.service == second);
  db.Good(res.service, 170015, "/test/", 700000, 0x9, true);
  db.GetIPs(ips, 9, 32, nets); assert(ips.size() == 2);
  char x9[] = "x9.dnsseed.litecoinz.org", xbad[] = "x99.dnsseed.litecoinz.org";
  addr_t a[32];
  assert(GetIPList(nullptr, x9, a, 32, 1, 0) == 2);
  assert(GetIPList(nullptr, x9, a, 32, 0, 1) == 0);
  assert(GetIPList(nullptr, xbad, a, 32, 1, 0) == -1);
  db.Add(CAddress(first, 1)); // gossip cannot replace observed service flags
  assert(GetIPList(nullptr, x9, a, 32, 1, 0) == 2);
  // Persist and reload: never publish old results until new handshakes complete.
  CDataStream stream(SER_DISK, PROTOCOL_VERSION);
  stream << db;
  CAddrDb restored; stream >> restored;
  ips.clear(); restored.GetIPs(ips, 9, 32, nets); assert(ips.empty());
  assert(restored.Get(res, wait)); assert(res.ourLastGetAddr > 0);
  restored.Bad(res.service);
  assert(restored.Get(res, wait));
  restored.Good(res.service, 170015, "/test/", 700000, 1);
  restored.GetIPs(ips, 9, 32, nets); assert(ips.empty());
  restored.GetIPs(ips, 0, 32, nets); assert(ips.size() == 1);
  CAddrDb excluded;
  excluded.Add(CAddress(CService("127.0.0.1", 29333), 9));
  excluded.Add(CAddress(CService("8.8.8.8", 80), 9));
  excluded.Add(CAddress(CService("kjy2eqzk4zwi5zd3.onion", 29333), 9), true);
  assert(excluded.GetAll().empty());
  excluded.Add(CAddress(first, 9)); assert(excluded.Get(res, wait));
  excluded.Bad(res.service);
  ips.clear(); excluded.GetIPs(ips, 0, 32, nets); assert(ips.empty());
  std::cout << "PASS: bootstrap, handshake flags, DNS family/filter, persistence, failed/private/Tor peer exclusion\n";
}
