#include "db.h"
#include <stdlib.h>

using namespace std;

void CAddrInfo::Update(bool good) {
  uint32_t now = time(NULL);
  if (ourLastTry == 0)
    ourLastTry = now - MIN_RETRY;
  int64 age = std::max<int64>(0, now - ourLastTry);
  lastTry = now;
  ourLastTry = now;
  total++;
  lastGood = good;
  if (good)
  {
    success++;
    ourLastSuccess = now;
  }
  stat2H.Update(good, age, 3600*2);
  stat8H.Update(good, age, 3600*8);
  stat1D.Update(good, age, 3600*24);
  stat1W.Update(good, age, 3600*24*7);
  stat1M.Update(good, age, 3600*24*30);
  if (good) ignoreTill = 0;
  int ign = good ? 0 : std::min(GetIgnoreTime(), 1800);
  if (ign && (ignoreTill==0 || ignoreTill < ign+now)) ignoreTill = ign+now;
//  printf("%s: got %s result: success=%i/%i; 2H:%.2f%%-%.2f%%(%.2f) 8H:%.2f%%-%.2f%%(%.2f) 1D:%.2f%%-%.2f%%(%.2f) 1W:%.2f%%-%.2f%%(%.2f) \n", ToString(ip).c_str(), good ? "good" : "bad", success, total,
//  100.0 * stat2H.reliability, 100.0 * (stat2H.reliability + 1.0 - stat2H.weight), stat2H.count,
//  100.0 * stat8H.reliability, 100.0 * (stat8H.reliability + 1.0 - stat8H.weight), stat8H.count,
//  100.0 * stat1D.reliability, 100.0 * (stat1D.reliability + 1.0 - stat1D.weight), stat1D.count,
//  100.0 * stat1W.reliability, 100.0 * (stat1W.reliability + 1.0 - stat1W.weight), stat1W.count);
}

bool CAddrDb::Get_(CServiceResult &ip, int &wait) {
  int64 now = time(NULL);
  wait = 5;
  // Check new peers without starving previously discovered peers.
  int ret = -1;
  auto takeTracked = [&]() {
    size_t count = ourId.size();
    while (count--) {
      int id = ourId.front(); ourId.pop_front();
      CAddrInfo& info = idToInfo.at(id);
      if (info.ignoreTill > now || now - info.ourLastTry < MIN_RETRY) {
        ourId.push_back(id); continue;
      }
      ret = id; return;
    }
  };
  if (unkId.empty() || rand() % 2 == 0) takeTracked();
  if (ret < 0 && !unkId.empty()) {
    auto it = unkId.begin(); ret = *it; unkId.erase(it);
  }
  if (ret < 0) takeTracked();
  if (ret < 0) return false;
  CAddrInfo& info = idToInfo.at(ret);
  activeId.insert(ret);
  ip.service = info.ip;
  ip.ourLastSuccess = info.ourLastSuccess;
  ip.ourLastGetAddr = info.ourLastGetAddr;
  nDirty++;
  return true;
}

int CAddrDb::Lookup_(const CService &ip) {
  if (ipToId.count(ip))
    return ipToId[ip];
  return -1;
}

void CAddrDb::Good_(const CService &addr, int clientV, std::string clientSV, int blocks, uint64_t services, bool gotAddr) {
  int id = Lookup_(addr);
  if (id == -1 || !activeId.erase(id)) return;
  unkId.erase(id);
  banned.erase(addr);
  CAddrInfo &info = idToInfo[id];
  info.clientVersion = clientV;
  info.clientSubVersion = clientSV;
  info.blocks = blocks;
  info.services = services;
  if (gotAddr) info.ourLastGetAddr = time(NULL);
  info.Update(true);
  if (info.IsGood()) goodId.insert(id);
  else goodId.erase(id);
  nDirty++;
  ourId.push_back(id);
}

void CAddrDb::Bad_(const CService &addr, int ban)
{
  int id = Lookup_(addr);
  if (id == -1 || !activeId.erase(id)) return;
  unkId.erase(id);
  CAddrInfo &info = idToInfo[id];
  info.Update(false);
  uint32_t now = time(NULL);
  // Ordinary downtime is not protocol abuse. Retry rather than banning for days.
  if (ban > 0) {
//    printf("%s: ban for %i seconds\n", ToString(addr).c_str(), ban);
    banned[info.ip] = ban + now;
    ipToId.erase(info.ip);
    goodId.erase(id);
    idToInfo.erase(id);
  } else {
    goodId.erase(id);
    ourId.push_back(id);
  }
  nDirty++;
}

void CAddrDb::Skipped_(const CService &addr)
{
  int id = Lookup_(addr);
  if (id == -1 || !activeId.erase(id)) return;
  unkId.erase(id);
  ourId.push_back(id);
//  printf("%s: skipped\n", ToString(addr).c_str());
  nDirty++;
}


void CAddrDb::Add_(const CAddress &addr, bool force) {
  if (!addr.IsValid() || addr.IsTor() || addr.IsI2P() || addr.IsMulticast() || !addr.GetPort()) return;
  if (!force && (!addr.IsRoutable() || addr.GetPort() != GetDefaultPort())) return;
  CService ipp(addr);
  if (banned.count(ipp)) {
    time_t bantime = banned[ipp];
    if (bantime <= time(NULL))
      banned.erase(ipp);
    else
      return;
  }
  if (ipToId.count(ipp)) {
    CAddrInfo &ai = idToInfo[ipToId[ipp]];
    if (addr.nTime > ai.lastTry || ai.services != addr.nServices)
    {
      ai.lastTry = std::max<int64>(ai.lastTry, addr.nTime);
      // Gossip must not override previously verified service flags.
      if (!ai.ourLastSuccess) ai.services |= addr.nServices;
//      printf("%s: updated\n", ToString(addr).c_str());
    }

    return;
  }
  if (idToInfo.size() >= 100000) return;
  CAddrInfo ai;
  ai.ip = ipp;
  ai.services = addr.nServices;
  ai.lastTry = addr.nTime;
  ai.ourLastTry = 0;
  ai.total = 0;
  ai.success = 0;
  int id = nId++;
  idToInfo[id] = ai;
  ipToId[ipp] = id;
//  printf("%s: added\n", ToString(ipp).c_str(), ipToId[ipp]);
  unkId.insert(id);
  nDirty++;
}

void CAddrDb::GetIPs_(set<CNetAddr>& ips, uint64_t requestedFlags, int max, const bool* nets) {
  if (max <= 0) return;
  std::vector<CNetAddr> candidates;
  for (int id : goodId) {
    const CAddrInfo& info = idToInfo.at(id);
    if (info.IsGood() && nets[info.ip.GetNetwork()] &&
        (info.services & requestedFlags) == requestedFlags)
      candidates.push_back(info.ip);
  }
  // Sample only the requested address families; no unverified fallback.
  for (size_t i = 0; i < candidates.size() && ips.size() < (size_t)max; ++i) {
    size_t j = i + rand() % (candidates.size() - i);
    std::swap(candidates[i], candidates[j]);
    ips.insert(candidates[i]);
  }
}
