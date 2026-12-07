#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <stdint.h>
#include <sys/types.h>
#include <arpa/inet.h>
#include <time.h>
#include <ctype.h>
#include <unistd.h>
#include <errno.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <chrono>
#include <algorithm>
#include <fcntl.h>

#include "dns.h"

// Conservative UDP payload limit (RFC 6891; DNS Flag Day 2020).
static constexpr size_t UDP_LEGACY = 512;
static constexpr size_t UDP_EDNS = 1232;
static constexpr size_t OPT_SIZE = 11;
static constexpr size_t DNS_MAX = 65535;

typedef enum {
  CLASS_IN = 1,
  QCLASS_ANY = 255
} dns_class;

typedef enum {
  TYPE_A = 1,
  TYPE_NS = 2,
  TYPE_CNAME = 5,
  TYPE_SOA = 6,
  TYPE_MX = 15,
  TYPE_AAAA = 28,
  TYPE_SRV = 33,
  TYPE_OPT = 41,
  QTYPE_IXFR = 251,
  QTYPE_AXFR = 252,
  QTYPE_ANY = 255
} dns_type;


// A single-question QUERY cannot compress its first name against an earlier
// name. Parse it directly, with an explicit 255-octet wire length limit.
// This callback accepts textual hostnames, not arbitrary binary DNS labels.
static bool read_question_name(const unsigned char*& pos, const unsigned char* end,
                               char (&name)[256]) {
  const unsigned char* start = pos;
  size_t used = 0;
  for (;;) {
    if (pos >= end || pos - start >= 255) return false;
    unsigned int n = *pos++;
    if (!n) { name[used] = 0; return true; }
    if (n > 63 || end - pos < n || pos - start + n >= 255) return false;
    if (used) name[used++] = '.';
    for (unsigned int i = 0; i < n; ++i) {
      unsigned char c = *pos++;
      if (c == '.' || c == 0) return false;
      name[used++] = c;
    }
  }
}

//  0: k
// -1: component > 63 characters
// -2: insufficent space in output
// -3: two subsequent dots
int static write_name(unsigned char** outpos, const unsigned char *outend, const char *name, int offset) {
  while (*name != 0) {
    const char *dot = strchr(name, '.');
    const char *fin = dot;
    if (!dot) fin = name + strlen(name);
    if (fin - name > 63) return -1;
    if (fin == name) return -3;
    if (outend - *outpos < fin - name + 2) return -2;
    *((*outpos)++) = fin - name;
    memcpy(*outpos, name, fin - name);
    *outpos += fin - name;
    if (!dot) break;
    name = dot + 1;
  }
  if (offset < 0) {
    // no reference
    if (outend == *outpos) return -2;
    *((*outpos)++) = 0;
  } else {
    if (outend - *outpos < 2) return -2;
    *((*outpos)++) = (offset >> 8) | 0xC0;
    *((*outpos)++) = offset & 0xFF;
  }
  return 0;
}

int static write_record(unsigned char** outpos, const unsigned char *outend, const char *name, int offset, dns_type typ, dns_class cls, int ttl) {
  unsigned char *oldpos = *outpos;
  int error = 0;
  // name
  int ret = write_name(outpos, outend, name, offset);
  if (ret) {
    error = ret;
  } else {
    if (outend - *outpos < 8) {
      error = -4;
    } else {
      // type
      *((*outpos)++) = typ >> 8; *((*outpos)++) = typ & 0xFF;
      // class
      *((*outpos)++) = cls >> 8; *((*outpos)++) = cls & 0xFF;
      // ttl
      *((*outpos)++) = (ttl >> 24) & 0xFF; *((*outpos)++) = (ttl >> 16) & 0xFF; *((*outpos)++) = (ttl >> 8) & 0xFF; *((*outpos)++) = ttl & 0xFF;
      return 0;
    }
  }
  *outpos = oldpos;
  return error;
}


int static write_record_a(unsigned char** outpos, const unsigned char *outend, const char *name, int offset, dns_class cls, int ttl, const addr_t *ip) {
  if (ip->v != 4)
     return -6;
  unsigned char *oldpos = *outpos;
  int error = 0;
  int ret = write_record(outpos, outend, name, offset, TYPE_A, cls, ttl);
  if (ret) return ret;
  if (outend - *outpos < 6) {
    error = -5;
  } else {
    // rdlength
    *((*outpos)++) = 0; *((*outpos)++) = 4;
    // rdata
    for (int i=0; i<4; i++)
      *((*outpos)++) = ip->data.v4[i];
    return 0;
  }
  *outpos = oldpos;
  return error;
}

int static write_record_aaaa(unsigned char** outpos, const unsigned char *outend, const char *name, int offset, dns_class cls, int ttl, const addr_t *ip) {
  if (ip->v != 6)
     return -6;
  unsigned char *oldpos = *outpos;
  int error = 0;
  int ret = write_record(outpos, outend, name, offset, TYPE_AAAA, cls, ttl);
  if (ret) return ret;
  if (outend - *outpos < 18) {
    error = -5;
  } else {
    // rdlength
    *((*outpos)++) = 0; *((*outpos)++) = 16;
    // rdata
    for (int i=0; i<16; i++)
      *((*outpos)++) = ip->data.v6[i];
    return 0;
  }
  *outpos = oldpos;
  return error;
}

int static write_record_ns(unsigned char** outpos, const unsigned char *outend, const char *name, int offset, dns_class cls, int ttl, const char *ns) {
  unsigned char *oldpos = *outpos;
  int ret = write_record(outpos, outend, name, offset, TYPE_NS, cls, ttl);
  if (ret) return ret;
  int error = 0;
  if (outend - *outpos < 2) {
    error = -5;
  } else {
    (*outpos) += 2;
    unsigned char *curpos = *outpos;
    ret = write_name(outpos, outend, ns, -1);
    if (ret) {
      error = ret;
    } else {
      curpos[-2] = (*outpos - curpos) >> 8;
      curpos[-1] = (*outpos - curpos) & 0xFF;
      return 0;
    }
  }
  *outpos = oldpos;
  return error;
}

int static write_record_soa(unsigned char** outpos, const unsigned char *outend, const char *name, int offset, dns_class cls, int ttl, const char* mname, const char *rname,
                     uint32_t serial, uint32_t refresh, uint32_t retry, uint32_t expire, uint32_t minimum) {
  unsigned char *oldpos = *outpos;
  int ret = write_record(outpos, outend, name, offset, TYPE_SOA, cls, ttl);
  if (ret) return ret;
  int error = 0;
  if (outend - *outpos < 2) {
    error = -5;
  } else {
    (*outpos) += 2;
    unsigned char *curpos = *outpos;
    ret = write_name(outpos, outend, mname, -1);
    if (ret) {
      error = ret;
    } else {
      ret = write_name(outpos, outend, rname, -1);
      if (ret) {
        error = ret;
      } else {
        if (outend - *outpos < 20) {
          error = -5;
        } else {
          *((*outpos)++) = (serial  >> 24) & 0xFF; *((*outpos)++) = (serial  >> 16) & 0xFF; *((*outpos)++) = (serial  >> 8) & 0xFF; *((*outpos)++) = serial  & 0xFF;
          *((*outpos)++) = (refresh >> 24) & 0xFF; *((*outpos)++) = (refresh >> 16) & 0xFF; *((*outpos)++) = (refresh >> 8) & 0xFF; *((*outpos)++) = refresh & 0xFF;
          *((*outpos)++) = (retry   >> 24) & 0xFF; *((*outpos)++) = (retry   >> 16) & 0xFF; *((*outpos)++) = (retry   >> 8) & 0xFF; *((*outpos)++) = retry   & 0xFF;
          *((*outpos)++) = (expire  >> 24) & 0xFF; *((*outpos)++) = (expire  >> 16) & 0xFF; *((*outpos)++) = (expire  >> 8) & 0xFF; *((*outpos)++) = expire  & 0xFF;
          *((*outpos)++) = (minimum >> 24) & 0xFF; *((*outpos)++) = (minimum >> 16) & 0xFF; *((*outpos)++) = (minimum >> 8) & 0xFF; *((*outpos)++) = minimum & 0xFF;
          curpos[-2] = (*outpos - curpos) >> 8;
          curpos[-1] = (*outpos - curpos) & 0xFF;
          return 0;
        }
      }
    }
  }
  *outpos = oldpos;
  return error;
}

static unsigned int read_u16(const unsigned char* p) {
  return (static_cast<unsigned int>(p[0]) << 8) | p[1];
}

struct EdnsRequest {
  bool present = false;
  unsigned int payload = UDP_LEGACY;
  unsigned int version = 0;
  bool dnssec_ok = false;
};

// Validate RR owner names iteratively. Bound compression traversal and the
// expanded name length, and never follow a forward or header pointer.
static bool skip_name(const unsigned char*& pos, const unsigned char* end,
                      const unsigned char* base) {
  const unsigned char* p = pos;
  bool jumped = false;
  size_t expanded = 1;
  unsigned int jumps = 0;
  for (;;) {
    if (p >= end) return false;
    unsigned int n = *p++;
    if (!n) {
      if (!jumped) pos = p;
      return true;
    }
    if ((n & 0xc0) == 0xc0) {
      if (p >= end || ++jumps > 128) return false;
      const unsigned char* pointer = p - 1;
      unsigned int offset = ((n & 0x3f) << 8) | *p++;
      if (offset < 12 || offset >= static_cast<size_t>(pointer - base)) return false;
      if (!jumped) pos = p;
      jumped = true;
      end = pointer;
      p = base + offset;
      continue;
    }
    if (n > 63 || static_cast<size_t>(end - p) < n || (expanded += n + 1) > 255) return false;
    p += n;
  }
}

// Validate section counts, RR framing and EDNS option TLVs. Unknown options
// and flags are ignored, never echoed. OPT must occur once, at the root, in
// Additional. Remember recognizable malformed OPTs for EDNS FORMERR replies.
static bool read_sections(const unsigned char* p, const unsigned char* end,
                          const unsigned char* base, EdnsRequest& edns) {
  for (int section = 0; section < 3; ++section) {
    unsigned int count = read_u16(base + 6 + section * 2);
    for (unsigned int i = 0; i < count; ++i) {
      const unsigned char* owner = p;
      if (!skip_name(p, end, base) || end - p < 10) return false;
      const unsigned int type = read_u16(p);
      const unsigned int rdlen = read_u16(p + 8);
      if (type == TYPE_OPT) {
        if (edns.present) return false;
        edns.present = true;
        edns.payload = std::max<unsigned int>(UDP_LEGACY, read_u16(p + 2));
        edns.version = p[5];
        edns.dnssec_ok = (p[6] & 0x80) != 0;
        if (section != 2 || *owner != 0 || p != owner + 1) return false;
      }
      p += 10;
      if (end - p < rdlen) return false;
      const unsigned char* next = p + rdlen;
      if (type == TYPE_OPT && edns.version == 0) {
        while (p < next) {
          if (next - p < 4) return false;
          unsigned int len = read_u16(p + 2);
          p += 4;
          if (next - p < len) return false;
          p += len;
        }
      }
      p = next;
    }
  }
  return p == end;
}

// Advertise our receive policy, not the client's UDP size. Copying DO does
// not assert DNSSEC validation or the presence of signed data.
static void write_opt(unsigned char*& p, const EdnsRequest& edns, unsigned int rcode) {
  *p++ = 0; // root owner
  *p++ = 0; *p++ = TYPE_OPT;
  *p++ = UDP_EDNS >> 8; *p++ = UDP_EDNS & 255;
  *p++ = rcode >> 4;
  *p++ = 0; // highest supported EDNS version
  *p++ = edns.dnssec_ok ? 0x80 : 0;
  *p++ = 0;
  *p++ = 0; *p++ = 0; // empty option list
}

static ssize_t dnshandle(dns_opt_t *opt, const unsigned char *inbuf, size_t insize,
                         unsigned char* outbuf, size_t capacity, bool tcp) {
  if (insize < 12 || capacity < UDP_LEGACY || (inbuf[2] & 128)) return -1;
  memset(outbuf, 0, 12);
  memcpy(outbuf, inbuf, 2);
  const unsigned int opcode = inbuf[2] & 0x78;
  outbuf[2] = 128 | opcode | (inbuf[2] & 1); // QR, opcode, RD; no recursion.
  outbuf[3] = inbuf[3] & 0x10; // CD; never set AD.
  const unsigned char* inpos = inbuf + 12;
  const unsigned char* inend = inbuf + insize;
  unsigned char* outpos = outbuf + 12;
  EdnsRequest edns;
  auto finish = [&](unsigned int rcode) -> ssize_t {
    outbuf[3] = (outbuf[3] & 0xf0) | (rcode & 15);
    if (edns.present) {
      write_opt(outpos, edns, rcode);
      outbuf[11] = 1;
    }
    return outpos - outbuf;
  };
  const unsigned int qd = read_u16(inbuf + 4);
  if (qd > 1) return finish(opcode ? 4 : 1);
  char name[256] = {};
  int typ = 0, cls = 0;
  if (qd == 1) {
    if (!read_question_name(inpos, inend, name) || inend - inpos < 4)
      return finish(1);
    typ = read_u16(inpos);
    cls = read_u16(inpos + 2);
    inpos += 4;
    // Echo the exact validated, uncompressed question even in error replies.
    memcpy(outpos, inbuf + 12, inpos - (inbuf + 12));
    outpos += inpos - (inbuf + 12);
    outbuf[5] = 1;
  }
  if (!read_sections(inpos, inend, inbuf, edns)) return finish(1);
  if (edns.present && edns.version != 0) return finish(16);
  if (opcode) return finish(4); // NOTIMP, preserve original opcode.
  // RFC 9619 permits empty QUERY messages (e.g. EDNS capability probes).
  // There is no question to resolve, and this server has no cookie state.
  if (qd == 0) return finish(read_u16(inbuf + 6) || read_u16(inbuf + 8) ? 1 : 0);
  if (typ == QTYPE_AXFR || typ == QTYPE_IXFR) return finish(5); // no zone transfers
  if (read_u16(inbuf + 6) || read_u16(inbuf + 8)) return finish(1);
  int namel = strlen(name), hostl = strlen(opt->host);
  bool apex = strcasecmp(name, opt->host) == 0;
  if (!apex && (namel < hostl + 2 || name[namel-hostl-1] != '.' || strcasecmp(name+namel-hostl,opt->host)))
    return finish(5);
  if (cls != CLASS_IN && cls != QCLASS_ANY) return finish(5);
  // Reserve OPT space even for a truncated response. TCP ignores the UDP size.
  size_t limit = tcp ? capacity : std::min(capacity, edns.present ?
                   std::min<size_t>(edns.payload, UDP_EDNS) : UDP_LEGACY);
  const unsigned char* outend = outbuf + limit - (edns.present ? OPT_SIZE : 0);
  outbuf[2] |= 4; // authoritative
  addr_t addr[32];
  int naddr = opt->cb((void*)opt, name, addr, 32, typ == TYPE_A || typ == QTYPE_ANY,
                      typ == TYPE_AAAA || typ == QTYPE_ANY);
  const unsigned int rcode = naddr < 0 ? 3 : 0; // NXDOMAIN for unsupported names/filters.
  auto answer = [&](int ret) {
    if (ret) outbuf[2] |= 2; // TC: retry over TCP.
    else ++outbuf[7];
  };
  // NS and SOA belong to the delegated zone apex, not each filtered label.
  if (apex && (typ == TYPE_NS || typ == QTYPE_ANY)) {
    // Never return a partial NS RRset: roll it back if UDP space runs out.
    unsigned char* start = outpos;
    for (const auto& ns : opt->nameservers) {
      if (write_record_ns(&outpos, outend, "", 12, CLASS_IN, opt->nsttl, ns.c_str())) {
        outpos = start;
        outbuf[2] |= 2; // TC: retry over TCP for the complete RRset.
        break;
      }
    }
    if (!(outbuf[2] & 2)) outbuf[7] += opt->nameservers.size();
  }
  if (apex && (typ == TYPE_SOA || typ == QTYPE_ANY))
    answer(write_record_soa(&outpos, outend, "", 12, CLASS_IN, opt->nsttl,
                            opt->nameservers.front().c_str(), opt->mbox, 2, 3600, 600, 86400, 60));
  // Keep the address RRsets intact as well. A and AAAA are independent sets;
  // if one does not fit, omit that complete set and signal TCP fallback.
  for (int family : {4, 6}) {
    unsigned char* start = outpos;
    unsigned int count = 0;
    for (int n = 0; n < naddr && n < 32; ++n) {
      if (addr[n].v != family) continue;
      int ret = family == 4 ? write_record_a(&outpos, outend, "", 12, CLASS_IN, opt->datattl, &addr[n])
                            : write_record_aaaa(&outpos, outend, "", 12, CLASS_IN, opt->datattl, &addr[n]);
      if (ret) {
        outpos = start;
        count = 0;
        outbuf[2] |= 2;
        break;
      }
      ++count;
    }
    outbuf[7] += count;
  }
  if (!outbuf[7] && !(outbuf[2] & 2)) {
    // Short negative caching is important during cold bootstrap.
    if (write_record_soa(&outpos, outend, opt->host, -1, CLASS_IN, 60,
                         opt->nameservers.front().c_str(), opt->mbox, 2, 3600, 600, 86400, 60)) outbuf[2] |= 2;
    else ++outbuf[9];
  }
  return finish(rcode);
}

struct DnsWorker {
  dns_opt_t* opt;
  int fd;
};

static void* udp_worker(void* arg) {
  DnsWorker worker = *static_cast<DnsWorker*>(arg);
  for (;;) {
    unsigned char inbuf[DNS_MAX], outbuf[UDP_EDNS];
    sockaddr_storage peer;
    socklen_t len = sizeof(peer);
    ssize_t n = recvfrom(worker.fd, inbuf, sizeof(inbuf), MSG_TRUNC, (sockaddr*)&peer, &len);
    if (n <= 0 || n > (ssize_t)sizeof(inbuf)) continue;
    ++worker.opt->nRequests;
    ssize_t ret = dnshandle(worker.opt, inbuf, n, outbuf, sizeof(outbuf), false);
    if (ret > 0) sendto(worker.fd, outbuf, ret, 0, (sockaddr*)&peer, len);
  }
}

using Clock = std::chrono::steady_clock;
static bool transfer(int fd, unsigned char* buf, size_t len, bool writing, Clock::time_point deadline) {
  while (len) {
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count();
    if (ms <= 0) return false;
    pollfd p = {fd, static_cast<short>(writing ? POLLOUT : POLLIN), 0};
    int ready = poll(&p, 1, static_cast<int>(ms));
    if (ready < 0 && errno == EINTR) continue;
    if (ready <= 0) return false;
    ssize_t n = writing ? send(fd, buf, len, MSG_DONTWAIT | MSG_NOSIGNAL) : recv(fd, buf, len, MSG_DONTWAIT);
    if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
    if (n <= 0) return false;
    buf += n; len -= n;
  }
  return true;
}

static void* tcp_worker(void* arg) {
  DnsWorker worker = *static_cast<DnsWorker*>(arg);
  for (;;) {
    int fd = accept(worker.fd, nullptr, nullptr);
    if (fd < 0) continue;
    // Bound the lifetime of a connection and permit multiple DNS requests.
    const auto deadline = Clock::now() + std::chrono::seconds(5);
    unsigned char len[2], inbuf[DNS_MAX], outbuf[DNS_MAX + 2];
    for (int q = 0; q < 16; ++q) {
      if (!transfer(fd, len, 2, false, deadline)) break;
      size_t n = (len[0] << 8) | len[1];
      if (n < 12 || n > sizeof(inbuf) || !transfer(fd, inbuf, n, false, deadline)) break;
      ++worker.opt->nRequests;
      ssize_t ret = dnshandle(worker.opt, inbuf, n, outbuf+2, sizeof(outbuf)-2, true);
      if (ret <= 0) break;
      outbuf[0] = ret >> 8; outbuf[1] = ret & 255;
      if (!transfer(fd, outbuf, ret+2, true, deadline)) break;
    }
    close(fd);
  }
}

static int bind_socket(dns_opt_t* opt, int type) {
  addrinfo hints = {}, *result = nullptr;
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = type;
  hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
  char port[8]; snprintf(port, sizeof(port), "%d", opt->port);
  int err = getaddrinfo(opt->bindAddress, port, &hints, &result);
  if (err) { fprintf(stderr, "DNS bind address: %s\n", gai_strerror(err)); return -1; }
  int fd = socket(result->ai_family, type, 0);
  if (fd >= 0) {
    int one = 1, zero = 0;
    if (type == SOCK_STREAM) setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (result->ai_family == AF_INET6) setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero));
    if (bind(fd, result->ai_addr, result->ai_addrlen) != 0 || (type == SOCK_STREAM && listen(fd, 128) != 0)) {
      perror(type == SOCK_STREAM ? "DNS TCP bind/listen" : "DNS UDP bind"); close(fd); fd = -1;
    }
  } else perror("DNS socket");
  freeaddrinfo(result);
  return fd;
}

bool dns_start(dns_opt_t* opt, int workers) {
  if (opt->nameservers.empty()) {
    fprintf(stderr, "DNS requires at least one nameserver.\n");
    return false;
  }
  static DnsWorker udp, tcp;
  udp = {opt, bind_socket(opt, SOCK_DGRAM)};
  if (udp.fd < 0) return false;
  tcp = {opt, bind_socket(opt, SOCK_STREAM)};
  if (tcp.fd < 0) { close(udp.fd); return false; }
  for (int i = 0; i < workers; ++i) {
    pthread_t u, t;
    int err = pthread_create(&u, nullptr, udp_worker, &udp);
    if (!err) { pthread_detach(u); err = pthread_create(&t, nullptr, tcp_worker, &tcp); }
    if (err) { fprintf(stderr, "DNS worker: %s\n", strerror(err)); _exit(1); }
    pthread_detach(t);
  }
  return true;
}
