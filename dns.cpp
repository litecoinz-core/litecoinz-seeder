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

#define BUFLEN 512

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
  QTYPE_ANY = 255
} dns_type;


//  0: ok
// -1: premature end of input, forward reference, component > 63 char, invalid character
// -2: insufficient space in output
int static parse_name(const unsigned char **inpos, const unsigned char *inend, const unsigned char *inbuf, char *buf, size_t bufsize) {
  size_t bufused = 0;
  int init = 1;
  do {
    if (*inpos == inend)
      return -1;
    // read length of next component
    int octet = *((*inpos)++);
    if (octet == 0) {
      buf[bufused] = 0;
      return 0;
    }
    // add dot in output
    if (!init) {
      if (bufused == bufsize-1)
        return -2;
      buf[bufused++] = '.';
    } else
      init = 0;
    // handle references
    if ((octet & 0xC0) == 0xC0) {
      if (*inpos == inend)
        return -1;
      int ref = ((octet - 0xC0) << 8) + *((*inpos)++);
      if (ref < 0 || ref >= (*inpos)-inbuf-2) return -1;
      const unsigned char *newbuf = inbuf + ref;
      return parse_name(&newbuf, (*inpos) - 2, inbuf, buf+bufused, bufsize-bufused);
    }
    if (octet > 63) return -1;
    // copy label
    while (octet) {
      if (*inpos == inend)
        return -1;
      if (bufused == bufsize-1)
        return -2;
      int c = *((*inpos)++);
      if (c == '.' || c == 0)
        return -1;
      octet--;
      buf[bufused++] = c;
    }
  } while(1);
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

static ssize_t set_error(unsigned char* outbuf, int error) {
  outbuf[3] = error & 15;
  memset(outbuf + 4, 0, 8);
  return 12;
}

static ssize_t dnshandle(dns_opt_t *opt, const unsigned char *inbuf, size_t insize,
                         unsigned char* outbuf, size_t capacity) {
  if (insize < 12 || (inbuf[2] & 128)) return -1; // Never answer a response.
  memset(outbuf, 0, 12);
  memcpy(outbuf, inbuf, 2);
  outbuf[2] = 128 | (inbuf[2] & 1); // QR, preserve RD, never offer recursion.
  if (inbuf[2] & 120) return set_error(outbuf, 4);
  if (inbuf[4] != 0 || inbuf[5] != 1) return set_error(outbuf, 1);
  const unsigned char *inpos = inbuf + 12;
  const unsigned char *inend = inbuf + insize;
  char name[256];
  // A single question has no earlier name to compress against. Reject pointers
  // in the question rather than copying attacker-controlled compression offsets.
  for (const unsigned char* p = inpos;;) {
    if (p >= inend || *p > 63) return set_error(outbuf, 1);
    if (*p == 0) break;
    if (inend - p <= *p) return set_error(outbuf, 1);
    p += *p + 1;
  }
  if (parse_name(&inpos, inend, inbuf, name, sizeof(name)) != 0 || inend - inpos < 4)
    return set_error(outbuf, 1);
  int namel = strlen(name), hostl = strlen(opt->host);
  bool apex = strcasecmp(name, opt->host) == 0;
  if (!apex && (namel < hostl + 2 || name[namel-hostl-1] != '.' || strcasecmp(name+namel-hostl,opt->host)))
    return set_error(outbuf, 5);
  int typ = (inpos[0] << 8) | inpos[1];
  int cls = (inpos[2] << 8) | inpos[3];
  if (cls != CLASS_IN && cls != QCLASS_ANY) return set_error(outbuf, 5);
  unsigned char* outpos = outbuf + 12;
  const unsigned char* outend = outbuf + capacity;
  if (write_name(&outpos, outend, name, -1) || outend - outpos < 4)
    return set_error(outbuf, 1);
  memcpy(outpos, inpos, 4); outpos += 4;
  outbuf[5] = 1;
  outbuf[2] |= 4; // authoritative
  addr_t addr[32];
  int naddr = opt->cb((void*)opt, name, addr, 32, typ == TYPE_A || typ == QTYPE_ANY,
                      typ == TYPE_AAAA || typ == QTYPE_ANY);
  if (naddr < 0) outbuf[3] = 3; // NXDOMAIN for unsupported names/filters.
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
  for (int n = 0; n < naddr && n < 32; ++n) {
    int ret = addr[n].v == 4 ? write_record_a(&outpos, outend, "", 12, CLASS_IN, opt->datattl, &addr[n])
                              : write_record_aaaa(&outpos, outend, "", 12, CLASS_IN, opt->datattl, &addr[n]);
    answer(ret);
    if (ret) break;
  }
  if (!outbuf[7] && !(outbuf[2] & 2)) {
    // Short negative caching is important during cold bootstrap.
    if (write_record_soa(&outpos, outend, opt->host, -1, CLASS_IN, 60,
                         opt->nameservers.front().c_str(), opt->mbox, 2, 3600, 600, 86400, 60)) outbuf[2] |= 2;
    else ++outbuf[9];
  }
  return outpos - outbuf;
}

struct DnsWorker {
  dns_opt_t* opt;
  int fd;
};

static void* udp_worker(void* arg) {
  DnsWorker worker = *static_cast<DnsWorker*>(arg);
  for (;;) {
    unsigned char inbuf[4096], outbuf[512];
    sockaddr_storage peer;
    socklen_t len = sizeof(peer);
    ssize_t n = recvfrom(worker.fd, inbuf, sizeof(inbuf), MSG_TRUNC, (sockaddr*)&peer, &len);
    if (n <= 0 || n > (ssize_t)sizeof(inbuf)) continue;
    ++worker.opt->nRequests;
    ssize_t ret = dnshandle(worker.opt, inbuf, n, outbuf, sizeof(outbuf));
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
    unsigned char len[2], inbuf[4096], outbuf[4098];
    for (int q = 0; q < 16; ++q) {
      if (!transfer(fd, len, 2, false, deadline)) break;
      size_t n = (len[0] << 8) | len[1];
      if (n < 12 || n > sizeof(inbuf) || !transfer(fd, inbuf, n, false, deadline)) break;
      ++worker.opt->nRequests;
      ssize_t ret = dnshandle(worker.opt, inbuf, n, outbuf+2, sizeof(outbuf)-2);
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
