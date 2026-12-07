#ifndef _DNS_H_
#define _DNS_H_ 1

#include <stdint.h>
#include <atomic>
#include <string>
#include <vector>

struct addr_t {
    int v;
    union {
       unsigned char v4[4];
       unsigned char v6[16];
    } data;
};

struct dns_opt_t {
  int port;
  int datattl;
  int nsttl;
  const char *host;
  // Ordered zone-wide NS RRset; the first name is the common SOA MNAME.
  std::vector<std::string> nameservers;
  const char *mbox;
  const char *bindAddress;
  // Return -1 for an unknown name, otherwise the number of eligible addresses.
  int (*cb)(void *opt, char *requested_hostname, addr_t *addr, int max, int ipv4, int ipv6);
  std::atomic<uint64_t> nRequests{0};
};

// Bind both transports synchronously; return false on startup failure.
bool dns_start(dns_opt_t *opt, int workers);

#endif
