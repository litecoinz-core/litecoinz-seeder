#include <algorithm>

#define __STDC_FORMAT_MACROS
#include <inttypes.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <getopt.h>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <ctime>
#include <stdexcept>
#include "fixedseeds.h"
#include "version.h"
#include "zone.h"
#include <charconv>

#include "bitcoin.h"
#include "db.h"

using namespace std;

bool fTestNet = false;

class CDnsSeedOpts {
public:
  int nThreads;
  int nPort;
  int nDnsThreads;
  int fUseTestNet;
  int fWipeBan;
  int fWipeIgnore;
  const char *mbox;
  std::vector<std::string> nameservers;
  const char *host;
  const char *tor;
  const char *bindAddress = "::";
  std::vector<std::string> seedNodes;
  const char *ipv4_proxy;
  const char *ipv6_proxy;
  std::set<uint64_t> filter_whitelist;
  std::string knownBlockHex, zonefile, hostStorage, mboxStorage;
  int noDNS = 0, zoneInterval = 120;

  CDnsSeedOpts() : nThreads(8), nDnsThreads(4), nPort(53), mbox(NULL), host(NULL), tor(NULL), fUseTestNet(false), fWipeBan(false), fWipeIgnore(false), ipv4_proxy(NULL), ipv6_proxy(NULL) {}

  // Allow a comma-separated list (including in systemd's SEED_NS), or
  // repeated --ns arguments. Normalize names and preserve the first as MNAME.
  bool AddNameservers(const std::string& list) {
    size_t start = 0;
    for (;;) {
      size_t end = list.find(',', start);
      std::string name = list.substr(start, end == std::string::npos ? end : end - start);
      if (!NormalizeDnsName(name)) return false;
      if (std::find(nameservers.begin(), nameservers.end(), name) == nameservers.end()) {
        // Bound the uncompressed RRset so it always fits the TCP reply buffer.
        if (nameservers.size() >= 8) return false;
        nameservers.push_back(name);
      }
      if (end == std::string::npos) return true;
      start = end + 1;
    }
  }

  static int ParseInt(const char* raw, int min, int max, const char* option) {
    std::string value(raw);
    int n = 0;
    auto [ptr, ec] = std::from_chars(value.data(), value.data()+value.size(), n);
    if (ec != std::errc{} || ptr != value.data()+value.size() || n < min || n > max) {
      fprintf(stderr, "Invalid %s (%d-%d).\n", option, min, max); exit(1);
    }
    return n;
  }
  void ParseCommandLine(int argc, char **argv) {
    static const char *help = SEEDER_VERSION_BANNER "\n"
                              "Usage: %s -h <host> -n <ns> [-m <mbox>] [-t <threads>] [-p <port>]\n"
                              "\n"
                              "Options:\n"
                              "-h <host>       Hostname of the DNS seed\n"
                              "-n <ns[,ns...]> Authoritative nameservers (repeatable); first is SOA MNAME\n"
                              "-m <mbox>       E-Mail address reported in SOA records\n"
                              "-t <threads>    Number of crawlers to run in parallel (default 8)\n"
                              "-d <threads>    Number of DNS server threads (default 4)\n"
                              "-p <port>       UDP/TCP port to listen on (default 53)\n"
                              "-b, --bind <ip> Numeric DNS listen address (default ::, dual stack)\n"
                              "--seednode <host[:port]>  Override built-in bootstrap peers (repeatable)\n"
                              "-o <ip:port>    Obsolete Tor v2 option (unsupported)\n"
                              "-i <ip:port>    IPV4 SOCKS5 proxy IP/Port\n"
                              "-k <ip:port>    IPV6 SOCKS5 proxy IP/Port\n"
                              "-w f1,f2,...    Allow these flag combinations as filters\n"
                              "--testnet       Use testnet\n"
                              "--knownblock <hash>  Override LitecoinZ network checkpoint (64 hex digits)\n"
                              "--nodns         Run crawler without the built-in DNS server\n"
                              "--zonefile <path>  Atomically export unsigned DNS zone (requires -h, -n, -m)\n"
                              "--zone-interval <seconds>  Export interval 10-86400 (default 120)\n"
                              "--wipeban       Wipe list of banned nodes\n"
                              "--wipeignore    Wipe list of ignored nodes\n"
                              "-V, --version   Show application version and exit\n"
                              "-?, --help      Show this text\n"
                              "\n";
    bool showHelp = false;

    while(1) {
      struct option long_options[] = {
        {"host", required_argument, 0, 'h'},
        {"ns",   required_argument, 0, 'n'},
        {"mbox", required_argument, 0, 'm'},
        {"threads", required_argument, 0, 't'},
        {"dnsthreads", required_argument, 0, 'd'},
        {"port", required_argument, 0, 'p'},
        {"bind", required_argument, 0, 'b'},
        {"seednode", required_argument, 0, 's'},
        {"onion", required_argument, 0, 'o'},
        {"proxyipv4", required_argument, 0, 'i'},
        {"proxyipv6", required_argument, 0, 'k'},
        {"filter", required_argument, 0, 'w'},
        {"testnet", no_argument, &fUseTestNet, 1},
        {"wipeban", no_argument, &fWipeBan, 1},
        {"wipeignore", no_argument, &fWipeIgnore, 1},
        {"version", no_argument, 0, 'V'},
        {"knownblock", required_argument, 0, 'K'},
        {"nodns", no_argument, &noDNS, 1},
        {"zonefile", required_argument, 0, 'Z'},
        {"zone-interval", required_argument, 0, 'I'},
        {"help", no_argument, 0, 'H'},
        {0, 0, 0, 0}
      };
      int option_index = 0;
      int c = getopt_long(argc, argv, "h:n:m:t:p:d:o:i:k:w:b:s:VK:Z:I:?", long_options, &option_index);
      if (c == -1) break;
      switch (c) {
        case 'h': {
          host = optarg;
          break;
        }

        case 'm': {
          mbox = optarg;
          break;
        }

        case 'n': {
          if (!AddNameservers(optarg)) {
            fprintf(stderr, "Invalid --ns list: expected 1-8 distinct DNS hostnames.\n");
            exit(1);
          }
          break;
        }

        case 't': {
          nThreads = ParseInt(optarg, 1, 999, "--threads");
          break;
        }

        case 'd': {
          nDnsThreads = ParseInt(optarg, 1, 999, "--dnsthreads");
          break;
        }

        case 'p': {
          nPort = ParseInt(optarg, 1, 65535, "--port");
          break;
        }

        case 'b': bindAddress = optarg; break;
        case 's': seedNodes.emplace_back(optarg); break;

        case 'o': {
          tor = optarg;
          break;
        }

        case 'i': {
          ipv4_proxy = optarg;
          break;
        }

        case 'k': {
          ipv6_proxy = optarg;
          break;
        }

        case 'w': {
          std::string filters(optarg);
          size_t start = 0;
          for (;;) {
            size_t end = filters.find(',', start);
            std::string item = filters.substr(start, end == std::string::npos ? end : end-start);
            uint64_t value = 0;
            int base = 10;
            if (item.starts_with("0x") || item.starts_with("0X")) { item.erase(0,2); base=16; }
            auto [ptr, ec] = std::from_chars(item.data(), item.data()+item.size(), value, base);
            if (item.empty() || ec != std::errc{} || ptr != item.data()+item.size() || !value) {
              fprintf(stderr, "Invalid --filter.\n"); exit(1);
            }
            filter_whitelist.insert(value);
            if (filter_whitelist.size() > 32) { fprintf(stderr, "Too many filters (maximum 32).\n"); exit(1); }
            if (end == std::string::npos) break;
            start = end+1;
          }
          break;
        }

        case 'V': {
          puts(SEEDER_VERSION_BANNER);
          exit(0);
        }

        case 'K': knownBlockHex = optarg; if (knownBlockHex.empty()) exit(1); break;
        case 'Z': zonefile = optarg; if (zonefile.empty()) exit(1); break;
        case 'I': zoneInterval = ParseInt(optarg, 10, 86400, "--zone-interval"); break;
        case 'H': showHelp = true; break;
        case '?': {
          if (optind > 0 && std::string(argv[optind-1]) == "-?") showHelp = true;
          else { fprintf(stderr, "Invalid command line.\n"); exit(1); }
          break;
        }
      }
    }
    if (filter_whitelist.empty()) {
        filter_whitelist.insert(NODE_NETWORK); // x1
        filter_whitelist.insert(NODE_NETWORK | NODE_BLOOM); // x5
        filter_whitelist.insert(NODE_NETWORK | NODE_WITNESS); // x9
        filter_whitelist.insert(NODE_NETWORK | NODE_WITNESS | NODE_COMPACT_FILTERS); // x49
        filter_whitelist.insert(NODE_NETWORK | NODE_WITNESS | NODE_BLOOM); // xd
        filter_whitelist.insert(NODE_NETWORK_LIMITED); // x400
        filter_whitelist.insert(NODE_NETWORK_LIMITED | NODE_BLOOM); // x404
        filter_whitelist.insert(NODE_NETWORK_LIMITED | NODE_WITNESS); // x408
        filter_whitelist.insert(NODE_NETWORK_LIMITED | NODE_WITNESS | NODE_COMPACT_FILTERS); // x448
        filter_whitelist.insert(NODE_NETWORK_LIMITED | NODE_WITNESS | NODE_BLOOM); // x40c
    }
    if (showHelp) { fprintf(stderr, help, argv[0]); exit(0); }
    if (optind != argc || (((host && !noDNS) || !zonefile.empty()) && nameservers.empty())) {
      fprintf(stderr, "Invalid command line (DNS requires -h, -n and -m).\n"); exit(1);
    }
    if (host) {
      hostStorage = host;
      if (!NormalizeDnsName(hostStorage) || hostStorage.size() > 236) {
        fprintf(stderr, "Invalid DNS host.\n"); exit(1);
      }
      host = hostStorage.c_str();
    }
    if (mbox) {
      mboxStorage = mbox;
      if (!NormalizeDnsName(mboxStorage)) { fprintf(stderr, "Invalid SOA mailbox.\n"); exit(1); }
      mbox = mboxStorage.c_str();
    }
    if (!zonefile.empty() && (!host || !mbox || nameservers.empty())) {
      fprintf(stderr, "--zonefile requires -h, -n and -m.\n"); exit(1);
    }

  }
};

#include "dns.h"

CAddrDb db;

static std::atomic<uint64_t> attempts(0), handshakes(0), addrResponses(0), discovered(0);

extern "C" void* ThreadCrawler(void* data) {
  int *nThreads = (int*)data;
  for (;;) {
    CServiceResult res = {};
    int wait = 5;
    if (!db.Get(res, wait)) {
      Sleep(wait * 1000 + rand() % (50 * *nThreads));
      continue;
    }
    vector<CAddress> addresses;
    bool getaddr = res.ourLastGetAddr + 86400 < time(NULL);
    res.fGood = TestNode(res.service, res.nBanTime, res.nClientV, res.strClientV,
                         res.nHeight, res.services, res.gotAddr, getaddr ? &addresses : NULL);
    ++attempts;
    if (!res.ourLastSuccess || res.gotAddr || !res.fGood) {
      printf("PEER address=%s handshake=%d version=%d height=%d services=0x%" PRIx64 " getaddr=%d addr_response=%d discovered=%zu ban=%d\n",
             res.service.ToString().c_str(), res.fGood, res.nClientV, res.nHeight, res.services, getaddr, res.gotAddr, addresses.size(), res.nBanTime);
    }
    if (res.fGood) {
      ++handshakes;
      if (res.gotAddr) ++addrResponses;
      discovered += addresses.size();
      db.Good(res.service, res.nClientV, res.strClientV, res.nHeight, res.services, res.gotAddr);
      db.Add(addresses);
    } else {
      db.Bad(res.service, res.nBanTime);
    }
  }
  return nullptr;
}

static CDnsSeedOpts* options;
static dns_opt_t dnsOptions;
static std::atomic<uint64_t> dbQueries(0);

// Query the live database rather than returning stale cached peers.
extern "C" int GetIPList(void*, char *hostname, addr_t* addr, int max, int ipv4, int ipv6) {
  uint64_t flags = 0;
  if (strcasecmp(hostname, options->host) != 0) {
    if ((hostname[0] != 'x' && hostname[0] != 'X') || hostname[1] == '0') return -1;
    const char* dot = strchr(hostname, '.');
    if (!dot || dot == hostname + 1 || dot > hostname + 17 || strcasecmp(dot + 1, options->host)) return -1;
    for (const char* p = hostname + 1; p < dot; ++p) if (!isxdigit((unsigned char)*p)) return -1;
    flags = strtoull(hostname + 1, nullptr, 16);
    if (!options->filter_whitelist.count(flags)) return -1;
  }
  if (!ipv4 && !ipv6) return 0;
  bool nets[NET_MAX] = {};
  nets[NET_IPV4] = ipv4;
  nets[NET_IPV6] = ipv6;
  set<CNetAddr> ips;
  db.GetIPs(ips, flags, max, nets);
  ++dbQueries;
  int count = 0;
  for (const auto& ip : ips) {
    struct in_addr a4;
    struct in6_addr a6;
    if (ipv4 && ip.GetInAddr(&a4)) {
      addr[count].v = 4;
      memcpy(addr[count++].data.v4, &a4, 4);
    } else if (ipv6 && ip.GetIn6Addr(&a6)) {
      addr[count].v = 6;
      memcpy(addr[count++].data.v6, &a6, 16);
    }
  }
  return count;
}

int StatCompare(const CAddrReport& a, const CAddrReport& b) {
  if (a.uptime[4] == b.uptime[4]) {
    if (a.uptime[3] == b.uptime[3]) {
      return a.clientVersion > b.clientVersion;
    } else {
      return a.uptime[3] > b.uptime[3];
    }
  } else {
    return a.uptime[4] > b.uptime[4];
  }
}

static const char* dbFile() { return fTestNet ? "dnsseed-testnet.dat" : "dnsseed.dat"; }
static const char* dumpFile() { return fTestNet ? "dnsseed-testnet.dump" : "dnsseed.dump"; }
static const char* statsFile() { return fTestNet ? "dnsstats-testnet.log" : "dnsstats.log"; }

static bool DumpDb() {
  vector<CAddrReport> v = db.GetAll();
  sort(v.begin(), v.end(), StatCompare);
  string temp = string(dbFile()) + ".new";
  try {
    FILE *f = fopen(temp.c_str(), "wb");
    if (!f) throw std::runtime_error(strerror(errno));
    {
      CAutoFile cf(f);
      cf << db;
      if (fflush(f) != 0 || fsync(fileno(f)) != 0) throw std::runtime_error(strerror(errno));
    }
    if (rename(temp.c_str(), dbFile()) != 0) throw std::runtime_error(strerror(errno));
  } catch (const std::exception& e) {
    fprintf(stderr, "Cannot save %s: %s\n", dbFile(), e.what());
    return false;
  }
  FILE *d = fopen(dumpFile(), "w");
  if (!d) { perror(dumpFile()); return false; }
  fprintf(d, "# address                                        good  lastSuccess    %%(2h)   %%(8h)   %%(1d)   %%(7d)  %%(30d)  blocks      svcs  version\n");
  double stat[5] = {};
  for (const auto& rep : v) {
    string sub = rep.clientSubVersion;
    for (char& ch : sub) if ((unsigned char)ch < 32 || (unsigned char)ch >= 127 || ch == '"') ch = '?';
    fprintf(d, "%-47s  %4d  %11" PRId64 "  %6.2f%% %6.2f%% %6.2f%% %6.2f%% %6.2f%%  %6i  %08" PRIx64 "  %5i \"%s\"\n", rep.ip.ToString().c_str(), (int)rep.fGood, rep.lastSuccess, 100.0*rep.uptime[0], 100.0*rep.uptime[1], 100.0*rep.uptime[2], 100.0*rep.uptime[3], 100.0*rep.uptime[4], rep.blocks, rep.services, rep.clientVersion, sub.c_str());
    for (int i=0; i<5; ++i) stat[i] += rep.uptime[i];
  }
  if (fclose(d) != 0) { perror(dumpFile()); return false; }
  FILE *ff = fopen(statsFile(), "a");
  if (!ff) { perror(statsFile()); return false; }
  fprintf(ff, "%llu %g %g %g %g %g\n", (unsigned long long)time(NULL), stat[0], stat[1], stat[2], stat[3], stat[4]);
  return fclose(ff) == 0;
}

static void PrintStats() {
  CAddrDbStats stats;
  db.GetStats(stats);
  bool nets[NET_MAX] = {};
  nets[NET_IPV4] = nets[NET_IPV6] = true;
  set<CNetAddr> x9;
  db.GetIPs(x9, NODE_NETWORK | NODE_WITNESS, 100000, nets);
  printf("STATS good=%d x9=%zu known=%d tracked=%d new=%d active=%d banned=%d attempts=%" PRIu64 " handshakes=%" PRIu64 " addr_responses=%" PRIu64 " discovered=%" PRIu64 " dns_requests=%" PRIu64 " db_queries=%" PRIu64 "\n",
         stats.nGood, x9.size(), stats.nAvail, stats.nTracked, stats.nNew,
         stats.nAvail - stats.nTracked - stats.nNew, stats.nBanned,
         attempts.load(), handshakes.load(), addrResponses.load(), discovered.load(),
         dnsOptions.nRequests.load(), dbQueries.load());
}

static void Bootstrap(const CDnsSeedOpts& opts) {
  unsigned int configured = 0, fixed = 0;
  for (const string& seed : opts.seedNodes) {
    vector<CService> ips;
    if (!Lookup(seed.c_str(), ips, GetDefaultPort(), true, 32)) {
      fprintf(stderr, "Cannot resolve bootstrap peer: %s\n", seed.c_str());
      continue;
    }
    for (const auto& ip : ips) {
      if (!ip.IsValid() || ip.IsTor() || ip.IsI2P() || ip.IsMulticast() || !ip.GetPort()) continue;
      // Explicit peers may be local or use a custom port, but DNS never publishes them unless public and on the default port.
      db.Add(CAddress(ip, 0), true);
      ++configured;
    }
  }
  const char* const* seeds = fTestNet ? fixed_test : fixed_main;
  for (size_t i = 0; opts.seedNodes.empty() && seeds[i]; ++i) {
    CService ip;
    if (LookupNumeric(seeds[i], ip, GetDefaultPort())) {
      db.Add(CAddress(ip, 0), true);
      ++fixed;
    }
  }
  printf("BOOTSTRAP network=%s configured_candidates=%u fixed_candidates=%u\n", fTestNet ? "testnet" : "mainnet", configured, fixed);
}

extern "C" void* ThreadSeeder(void* data) {
  const CDnsSeedOpts& opts = *static_cast<CDnsSeedOpts*>(data);
  for (;;) {
    Sleep(1800000);
    Bootstrap(opts);
  }
  return nullptr;
}

static void* ThreadZoneExport(void* data) {
  const ZoneConfig& config = *static_cast<ZoneConfig*>(data);
  for (;;) {
    Sleep(config.interval * 1000);
    try {
      uint32_t serial = ExportZone(config, db);
      printf("ZONE_EXPORT serial=%" PRIu32 " path=%s\n", serial, config.path.c_str());
    } catch (const std::exception& e) {
      fprintf(stderr, "ZONE_EXPORT_FAILED path=%s reason=%s\n", config.path.c_str(), e.what());
    }
  }
  return nullptr;
}

static void StartThread(void* (*fn)(void*), void* arg) {
  pthread_t thread;
  int ret = pthread_create(&thread, nullptr, fn, arg);
  if (ret) { fprintf(stderr, "pthread_create: %s\n", strerror(ret)); exit(1); }
  pthread_detach(thread);
}

int main(int argc, char **argv) {
  signal(SIGPIPE, SIG_IGN);
  sigset_t signals;
  sigemptyset(&signals);
  sigaddset(&signals, SIGINT);
  sigaddset(&signals, SIGTERM);
  if (pthread_sigmask(SIG_BLOCK, &signals, nullptr) != 0) return 1;
  setbuf(stdout, NULL);
  CDnsSeedOpts opts;
  opts.ParseCommandLine(argc, argv);
  options = &opts;
  puts(SEEDER_VERSION_BANNER);
  printf("Supporting whitelisted filters: ");
  for (std::set<uint64_t>::const_iterator it = opts.filter_whitelist.begin(); it != opts.filter_whitelist.end(); it++) {
      if (it != opts.filter_whitelist.begin()) {
          printf(",");
      }
      printf("0x%lx", (unsigned long)*it);
  }
  printf("\n");
  if (opts.fUseTestNet && opts.seedNodes.empty()) {
    fprintf(stderr, "Testnet requires at least one --seednode.\n");
    return 1;
  }
  if (opts.tor) {
    fprintf(stderr, "Tor v2 is obsolete and not supported by this seeder.\n");
    return 1;
  }
  for (auto [network, address] : {std::pair{NET_IPV4, opts.ipv4_proxy}, std::pair{NET_IPV6, opts.ipv6_proxy}}) {
    if (!address) continue;
    CService service;
    if (!LookupNumeric(address, service, 9050) || !service.IsValid() || !service.GetPort() || !SetProxy(network, service)) {
      fprintf(stderr, "Invalid SOCKS proxy address (numeric IP[:port] required).\n"); return 1;
    }
    printf("Using IPv%d proxy at %s\n", network == NET_IPV4 ? 4 : 6, service.ToStringIPPort().c_str());
  }
  bool fDNS = !opts.noDNS;
  if (opts.fUseTestNet) {
      printf("Using testnet.\n");
      std::copy(std::begin(pchMessageStart_testnet), std::end(pchMessageStart_testnet), std::begin(pchMessageStart));
      fTestNet = true;
  }
  try {
    knownBlock = wire::parse_hash(opts.knownBlockHex.empty() ?
        (fTestNet ? TESTNET_KNOWN_BLOCK : MAINNET_KNOWN_BLOCK) : opts.knownBlockHex);
  } catch (const std::exception& e) {
    fprintf(stderr, "Invalid --knownblock: %s\n", e.what()); return 1;
  }
  printf("CHECKPOINT network=%s hash=%s\n", fTestNet ? "testnet" : "mainnet", wire::hex_hash(knownBlock).c_str());
  if (opts.nameservers.empty()) {
    printf("No nameserver set. Not starting DNS server.\n");
    fDNS = false;
  }
  if (fDNS && !opts.host) {
    fprintf(stderr, "No hostname set. Please use -h.\n");
    exit(1);
  }
  if (fDNS && !opts.mbox) {
    fprintf(stderr, "No e-mail address set. Please use -m.\n");
    exit(1);
  }
  FILE *f = fopen(dbFile(), "rb");
  if (f) {
    try {
      printf("Loading %s...", dbFile());
      CAutoFile cf(f);
      cf >> db;
      if (opts.fWipeBan) db.banned.clear();
      if (opts.fWipeIgnore) db.ResetIgnores();
      printf("done\n");
    } catch (const std::exception& e) {
      fprintf(stderr, "Cannot load %s: %s (original preserved)\n", dbFile(), e.what());
      return 1;
    }
  } else if (errno != ENOENT) {
    perror(dbFile());
    return 1;
  }
  if (fDNS) {
    dnsOptions.host = opts.host;
    dnsOptions.nameservers = opts.nameservers;
    dnsOptions.mbox = opts.mbox;
    dnsOptions.datattl = 60;
    dnsOptions.nsttl = 3600;
    dnsOptions.port = opts.nPort;
    dnsOptions.bindAddress = opts.bindAddress;
    dnsOptions.cb = GetIPList;
    if (!dns_start(&dnsOptions, opts.nDnsThreads)) return 1;
    printf("DNS listening on %s port %d (UDP/TCP) for %s\n", opts.bindAddress, opts.nPort, opts.host);
    printf("DNS zone nameservers=");
    for (size_t i = 0; i < opts.nameservers.size(); ++i)
      printf("%s%s", i ? "," : "", opts.nameservers[i].c_str());
    printf(" soa_mname=%s\n", opts.nameservers.front().c_str());
  }
  // Start with an immediate bootstrap; no dependency on our own DNS zone.
  Bootstrap(opts);
  ZoneConfig zoneConfig;
  if (!opts.zonefile.empty()) {
    zoneConfig = {opts.zonefile, opts.host, opts.mbox, opts.nameservers, opts.filter_whitelist, opts.zoneInterval};
    // Validate the path and create an initial (possibly empty) zone before workers start.
    try {
      uint32_t serial = ExportZone(zoneConfig, db);
      printf("ZONE_EXPORT serial=%" PRIu32 " path=%s\n", serial, zoneConfig.path.c_str());
    } catch (const std::exception& e) { fprintf(stderr, "Cannot export zone: %s\n", e.what()); return 1; }
    StartThread(ThreadZoneExport, &zoneConfig);
  }
  StartThread(ThreadSeeder, &opts);
  for (int i = 0; i < opts.nThreads; ++i) StartThread(ThreadCrawler, &opts.nThreads);
  printf("Started %d crawler threads\n", opts.nThreads);
  // Signals are consumed by this thread, never by an async signal handler.
  // Dump every minute and on SIGTERM/SIGINT; the database is locked during serialization.
  for (;;) {
    struct timespec timeout = {60, 0};
    int sig = sigtimedwait(&signals, nullptr, &timeout);
    if (sig == SIGTERM || sig == SIGINT) {
      printf("Stopping; saving peer database\n");
      bool saved = DumpDb();
      fflush(nullptr);
      // Other workers are still alive: avoid running static destructors concurrently.
      _Exit(saved ? 0 : 1);
    }
    if (sig < 0 && errno == EAGAIN) {
      PrintStats();
      DumpDb();
    } else if (sig < 0 && errno != EINTR) {
      perror("sigtimedwait");
      _Exit(1);
    }
  }
}
