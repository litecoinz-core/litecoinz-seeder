#include <algorithm>
#include <poll.h>
#include <chrono>
#include "bitcoin.h"

#include "coin.h"
#include "db.h"
#include "netbase.h"
#include "protocol.h"
#include "serialize.h"
#include "uint256.h"
#include "version.h"

#define BITCOIN_SEED_NONCE  0x0539a019ca550825ULL

using namespace std;

class CNode {
  SOCKET sock;
  CDataStream vSend;
  CDataStream vRecv;
  unsigned int nHeaderStart;
  unsigned int nMessageStart;
  int nVersion;
  string strSubVer;
  int nStartingHeight;
  vector<CAddress> *vAddr;
  int ban;
  int64 doneAfter;
  CAddress you;
  bool fGotVersion;
  bool fGotVerAck;
  bool fGotAddr;

  int GetTimeout() {
      if (you.IsTor())
          return 120;
      else
          return 30;
  }

  void BeginMessage(const char *pszCommand) {
    if (nHeaderStart != -1) AbortMessage();
    nHeaderStart = vSend.size();
    vSend << CMessageHeader(pszCommand, 0);
    nMessageStart = vSend.size();
//    printf("%s: SEND %s\n", ToString(you).c_str(), pszCommand);
  }

  void AbortMessage() {
    if (nHeaderStart == -1) return;
    vSend.resize(nHeaderStart);
    nHeaderStart = -1;
    nMessageStart = -1;
  }

  void EndMessage() {
    if (nHeaderStart == -1) return;
    unsigned int nSize = vSend.size() - nMessageStart;
    memcpy((char*)&vSend[nHeaderStart] + offsetof(CMessageHeader, nMessageSize), &nSize, sizeof(nSize));
    if (vSend.GetVersion() >= 209) {
      uint256 hash = Hash(vSend.begin() + nMessageStart, vSend.end());
      unsigned int nChecksum = 0;
      memcpy(&nChecksum, &hash, sizeof(nChecksum));
      assert(nMessageStart - nHeaderStart >= offsetof(CMessageHeader, nChecksum) + sizeof(nChecksum));
      memcpy((char*)&vSend[nHeaderStart] + offsetof(CMessageHeader, nChecksum), &nChecksum, sizeof(nChecksum));
    }
    nHeaderStart = -1;
    nMessageStart = -1;
  }

  void Send() {
    if (sock == INVALID_SOCKET) return;
    if (vSend.empty()) return;
    while (!vSend.empty()) {
      int nBytes = send(sock, &vSend[0], vSend.size(), MSG_NOSIGNAL);
      if (nBytes > 0) vSend.erase(vSend.begin(), vSend.begin() + nBytes);
      else if (nBytes < 0 && errno == EINTR) continue;
      else { closesocket(sock); sock = INVALID_SOCKET; break; }
    }
  }

  void PushVersion() {
    int64 nTime = time(NULL);
    uint64 nLocalNonce = BITCOIN_SEED_NONCE;
    int64 nLocalServices = 0;
    CAddress me(CService("0.0.0.0"));
    BeginMessage("version");
    int nBestHeight = GetRequireHeight();
    string ver = SEEDER_USER_AGENT;
    uint8_t fRelayTxs = 0;
    vSend << PROTOCOL_VERSION << nLocalServices << nTime << you << me << nLocalNonce << ver << nBestHeight << fRelayTxs;
    EndMessage();
  }

  void GotVersion() {
    // printf("\n%s: version %i\n", ToString(you).c_str(), nVersion);
    if (vAddr) {
      BeginMessage("getaddr");
      EndMessage();
      doneAfter = time(NULL) + GetTimeout();
    } else {
      doneAfter = time(NULL) + 1;
    }
  }

  bool ProcessMessage(string strCommand, CDataStream& vRecv) {
//    printf("%s: RECV %s\n", ToString(you).c_str(), strCommand.c_str());
    if (strCommand == "version") {
      if (fGotVersion) {
        // printf("%s: sent duplicate version\n", ToString(you).c_str());
        return false;
      }
      int64 nTime;
      CAddress addrMe;
      CAddress addrFrom;
      uint64 nNonce = 1;
      vRecv >> nVersion >> you.nServices >> nTime >> addrMe;
      if (nVersion < REQUIRE_VERSION) { ban = 3600; return true; }
      if (nVersion >= 106 && !vRecv.empty())
        vRecv >> addrFrom >> nNonce;
      if (nVersion >= 106 && !vRecv.empty())
        vRecv >> strSubVer;
      if (nVersion >= 209 && !vRecv.empty())
        vRecv >> nStartingHeight;
      fGotVersion = true;

      if (nVersion >= 209) {
        BeginMessage("verack");
        EndMessage();
      }
      vSend.SetVersion(min(nVersion, PROTOCOL_VERSION));
      if (nVersion < 209) {
        this->vRecv.SetVersion(min(nVersion, PROTOCOL_VERSION));
        GotVersion();
      }
      return false;
    }

    if (!fGotVersion) {
      // printf("%s: sent %s before version\n", ToString(you).c_str(), strCommand.c_str());
      return false;
    }

    if (strCommand == "verack") {
      if (fGotVerAck) {
        // printf("%s: sent duplicate verack\n", ToString(you).c_str());
        return false;
      }
      fGotVerAck = true;
      this->vRecv.SetVersion(min(nVersion, PROTOCOL_VERSION));
      GotVersion();
      return false;
    }

    if (nVersion >= 209 && !fGotVerAck) {
      // printf("%s: sent %s before verack\n", ToString(you).c_str(), strCommand.c_str());
      return false;
    }

    if (strCommand == "ping") {
      uint64 nonce;
      vRecv >> nonce;
      BeginMessage("pong");
      vSend << nonce;
      EndMessage();
      return false;
    }

    if (strCommand == "addr" && vAddr) {
      uint64 count = ReadCompactSize(vRecv);
      if (count > 1000) throw std::ios_base::failure("oversized addr message");
      vector<CAddress> vAddrNew(count);
      for (auto& address : vAddrNew) vRecv >> address;
      fGotAddr = true;
      // printf("%s: got %i addresses\n", ToString(you).c_str(), (int)vAddrNew.size());
      int64 now = time(NULL);
      vector<CAddress>::iterator it = vAddrNew.begin();
      if (!vAddrNew.empty()) {
        if (doneAfter == 0 || doneAfter > now + 1) doneAfter = now + 1;
      }
      while (it != vAddrNew.end()) {
        CAddress &addr = *it;
//        printf("%s: got address %s\n", ToString(you).c_str(), addr.ToString().c_str(), (int)(vAddr->size()));
        it++;
        if (addr.nTime <= 100000000 || addr.nTime > now + 600)
          addr.nTime = now - 5 * 86400;
        if (addr.nTime > now - 604800)
          vAddr->push_back(addr);
//        printf("%s: added address %s (#%i)\n", ToString(you).c_str(), addr.ToString().c_str(), (int)(vAddr->size()));
        if (vAddr->size() >= 1000) {doneAfter = 1; return true; }
      }
      return false;
    }

    return false;
  }

  bool ProcessMessages() {
    if (vRecv.empty()) return false;
    do {
      CDataStream::iterator pstart = search(vRecv.begin(), vRecv.end(), BEGIN(pchMessageStart), END(pchMessageStart));
      int nHeaderSize = vRecv.GetSerializeSize(CMessageHeader());
      if (vRecv.end() - pstart < nHeaderSize) {
        if (vRecv.size() > nHeaderSize) {
          vRecv.erase(vRecv.begin(), vRecv.end() - nHeaderSize);
        }
        break;
      }
      vRecv.erase(vRecv.begin(), pstart);
      vector<char> vHeaderSave(vRecv.begin(), vRecv.begin() + nHeaderSize);
      CMessageHeader hdr;
      vRecv >> hdr;
      if (!hdr.IsValid()) {
        // printf("%s: BAD (invalid header)\n", ToString(you).c_str());
        ban = 100000; return true;
      }
      string strCommand = hdr.GetCommand();
      unsigned int nMessageSize = hdr.nMessageSize;
      if (nMessageSize > 4 * 1024 * 1024) {
        // printf("%s: BAD (message too large)\n", ToString(you).c_str());
        ban = 100000;
        return true;
      }
      if (nMessageSize > vRecv.size()) {
        vRecv.insert(vRecv.begin(), vHeaderSave.begin(), vHeaderSave.end());
        break;
      }
      if (vRecv.GetVersion() >= 209) {
        uint256 hash = Hash(vRecv.begin(), vRecv.begin() + nMessageSize);
        unsigned int nChecksum = 0;
        memcpy(&nChecksum, &hash, sizeof(nChecksum));
        if (nChecksum != hdr.nChecksum) { ban = 100000; return true; }
      }
      CDataStream vMsg(vRecv.begin(), vRecv.begin() + nMessageSize, vRecv.nType, vRecv.nVersion);
      vRecv.ignore(nMessageSize);
      if (ProcessMessage(strCommand, vMsg))
        return true;
//      printf("%s: done processing %s\n", ToString(you).c_str(), strCommand.c_str());
    } while(1);
    return false;
  }

public:
  CNode(const CService& ip, vector<CAddress>* vAddrIn) : sock(INVALID_SOCKET), nHeaderStart(-1), nMessageStart(-1), nVersion(0), nStartingHeight(0), vAddr(vAddrIn), ban(0), doneAfter(0), you(ip), fGotAddr(false) {
    vSend.SetType(SER_NETWORK);
    vSend.SetVersion(0);
    vRecv.SetType(SER_NETWORK);
    vRecv.SetVersion(0);
    if (time(NULL) > 1329696000) {
      vSend.SetVersion(209);
      vRecv.SetVersion(209);
    }
    fGotVersion = false;
    fGotVerAck = false;
  }
  ~CNode() { if (sock != INVALID_SOCKET) closesocket(sock); }

  bool Run() {
    if (!ConnectSocket(you, sock, 5000)) return false;
    struct timeval sendTimeout = {5, 0};
    if (setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &sendTimeout, sizeof(sendTimeout)) != 0)
      return false;
    PushVersion();
    Send();
    using Clock = std::chrono::steady_clock;
    const auto deadline = Clock::now() + std::chrono::seconds(GetTimeout() + 5);
    while (ban == 0 && sock != INVALID_SOCKET) {
      auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count();
      if (doneAfter) remaining = std::min<int64_t>(remaining, (doneAfter - time(NULL)) * 1000);
      if (remaining <= 0) break;
      struct pollfd fd = {static_cast<int>(sock), POLLIN, 0};
      int ret = poll(&fd, 1, static_cast<int>(remaining));
      if (ret < 0 && errno == EINTR) continue;
      if (ret <= 0) break;
      char buf[16384];
      int nBytes = recv(sock, buf, sizeof(buf), 0);
      if (nBytes <= 0) break;
      vRecv.write(buf, nBytes);
      if (ProcessMessages()) break;
      Send();
      if (fGotVersion && fGotVerAck && !vAddr && vSend.empty()) break;
    }
    return ban == 0 && sock != INVALID_SOCKET && fGotVersion && fGotVerAck;
  }

  uint64_t GetServices() const { return you.nServices; }
  bool GotAddr() const { return fGotAddr; }

  int GetBan() {
    return ban;
  }

  int GetClientVersion() {
    return nVersion;
  }

  std::string GetClientSubVersion() {
    return strSubVer;
  }

  int GetStartingHeight() {
    return nStartingHeight;
  }
};

bool TestNode(const CService &cip, int &ban, int &clientV, std::string &clientSV, int &blocks, uint64_t &services, bool &gotAddr, vector<CAddress>* vAddr) {
  services = 0; gotAddr = false;
  try {
    CNode node(cip, vAddr);
    bool ret = node.Run();
    if (!ret) {
      ban = node.GetBan();
    } else {
      ban = 0;
    }
    clientV = node.GetClientVersion();
    clientSV = node.GetClientSubVersion();
    blocks = node.GetStartingHeight();
    if (ret) { services = node.GetServices(); gotAddr = node.GotAddr(); }
//  printf("%s: %s!!!\n", cip.ToString().c_str(), ret ? "GOOD" : "BAD");
    return ret;
  } catch(const std::exception& e) {
    ban = 0;
    return false;
  }
}
