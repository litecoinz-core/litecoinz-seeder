// Derived from Bitcoin Seeder (MIT); LitecoinZ-specific P2P wire handling.
#include "bitcoin.h"
#include "db.h"
#include "version.h"
#include <chrono>
#include <poll.h>
#include <cstring>
#include <ctime>
#include <openssl/rand.h>

using namespace std::chrono;
using wire::Bytes;
using wire::View;
using wire::Reader;

const char* const MAINNET_KNOWN_BLOCK = "000005d20b3b77090a5b04a9ea7143a363da1da282c5eaefedb20ff0309eb314";
const char* const TESTNET_KNOWN_BLOCK = "00018e8ba19c3e8841ea67dffba6dcf4fa43d2ae951bf9cec854570acef8b456";
wire::Hash256 knownBlock = wire::parse_hash(MAINNET_KNOWN_BLOCK);

namespace {
constexpr auto HANDSHAKE_TIMEOUT = seconds(30);
constexpr auto CONNECTION_TIMEOUT = seconds(60);
constexpr auto REQUEST_TIMEOUT = seconds(30);

class CNode {
    SOCKET sock = INVALID_SOCKET;
    const CService target;
    std::vector<CAddress>* addresses;
    bool gotVersion = false, gotVerack = false, gotHeader = false, gotAddr = false;
    int version = 0, height = 0, ban = 0;
    uint64_t services = 0;
    std::string subver;
    SocketDeadline handshake, connection, request, finish;
    Bytes pending;

    SocketDeadline deadline() const {
        return gotVerack ? std::min({connection, request, finish}) : std::min(connection, handshake);
    }
    void push(const std::string& command, View payload = {}) {
        Bytes header(pchMessageStart, pchMessageStart + 4);
        header.insert(header.end(), command.begin(), command.end());
        header.resize(16, 0);
        wire::le(header, payload.size(), 4);
        auto checksum = wire::hash(payload);
        wire::append(header, View(checksum).first(4));
        wire::append(header, payload);
        if (!SocketSendAll(sock, header.data(), header.size(), deadline())) throw wire::Error("send failed");
    }
    static void netaddr(Bytes& out, const CNetAddr& ip, uint16_t port, uint64_t flags) {
        wire::le(out, flags, 8);
        for (int i = 15; i >= 0; --i) out.push_back(ip.GetByte(i));
        out.push_back(port >> 8); out.push_back(port & 0xff);
    }
    void send_version() {
        Bytes data;
        wire::le(data, PROTOCOL_VERSION, 4);
        wire::le(data, 0, 8); // crawler does not serve blocks
        wire::le(data, time(nullptr), 8);
        netaddr(data, target, target.GetPort(), 0);
        netaddr(data, CNetAddr("0.0.0.0"), 0, 0);
        std::array<uint8_t, 8> nonce{};
        if (RAND_bytes(nonce.data(), nonce.size()) != 1) throw wire::Error("nonce generation failed");
        wire::append(data, nonce);
        const std::string ua = SEEDER_USER_AGENT;
        wire::compact(data, ua.size()); data.insert(data.end(), ua.begin(), ua.end());
        wire::le(data, GetRequireHeight(), 4);
        data.push_back(0); // fRelay=false
        push("version", data);
    }
    void maybe_finish() {
        if (gotHeader && (!addresses || gotAddr)) finish = std::min(finish, steady_clock::now() + seconds(1));
    }
    void process(const std::string& command, View payload) {
        Reader in(payload);
        if (command == "version") {
            if (gotVersion) throw wire::Error("duplicate version");
            version = in.i32(); services = in.le(8);
            if (version < REQUIRE_VERSION) throw wire::Error("obsolete peer protocol");
            in.take(8 + 26 + 26 + 8); // time, recipient, sender, nonce
            subver = wire::agent(in);
            height = in.i32();
            if (height < GetRequireHeight()) throw wire::Error("peer below minimum chain height");
            // Modern versions may append the relay flag. Ignore future extension bytes.
            gotVersion = true;
            push("verack");
            return;
        }
        if (!gotVersion) return;
        if (command == "verack") {
            if (gotVerack) throw wire::Error("duplicate verack");
            in.end();
            if (steady_clock::now() >= handshake) throw wire::Error("handshake timeout");
            gotVerack = true;
            request = steady_clock::now() + REQUEST_TIMEOUT;
            Bytes locator;
            wire::le(locator, PROTOCOL_VERSION, 4); wire::compact(locator, 0);
            wire::append(locator, knownBlock);
            push("getheaders", locator);
            if (addresses) push("getaddr");
            return;
        }
        if (!gotVerack) return;
        if (command == "ping") { in.take(8); in.end(); push("pong", payload); return; }
        if (command == "headers" && !gotHeader) {
            if (!wire::check_header(payload, knownBlock)) throw wire::Error("known block mismatch");
            gotHeader = true; maybe_finish(); return;
        }
        if (command == "addr") {
            size_t count = in.compact(wire::MAX_ADDR);
            std::vector<CAddress> received;
            received.reserve(count);
            const int64_t now = time(nullptr);
            for (size_t i = 0; i < count; ++i) {
                uint32_t timestamp = in.le(4);
                uint64_t flags = in.le(8);
                auto bytes = in.take(16);
                struct in6_addr ip{}; std::memcpy(&ip, bytes.data(), 16);
                auto port = in.take(2);
                CAddress addr(CService(ip, uint16_t(port[0])*256+port[1]), flags);
                if (timestamp <= 100000000 || timestamp > now+600) timestamp = now-5*86400;
                addr.nTime = timestamp;
                if (timestamp > now-604800) received.push_back(addr);
            }
            in.end();
            if (addresses && count) {
                gotAddr = true;
                size_t room = wire::MAX_ADDR - addresses->size();
                size_t n = std::min(room, received.size());
                addresses->insert(addresses->end(), received.begin(), received.begin()+n);
                maybe_finish();
            }
            return;
        }
        if (command == "inv") {
            auto count = in.compact(wire::MAX_INV);
            for (size_t i = 0; i < count; ++i) {
                auto type = in.le(4); in.take(32);
                if (type == 1 || type == 0x40000001) throw wire::Error("unsolicited transaction inventory");
            }
            in.end();
        }
    }
    void consume() {
        size_t used = 0;
        while (pending.size() - used >= wire::HEADER_SIZE) {
            View frame = View(pending).subspan(used);
            // The first four bytes must be the configured LitecoinZ network magic.
            if (!std::equal(frame.begin(), frame.begin()+4, pchMessageStart)) { ban = 100000; throw wire::Error("wrong network magic"); }
            auto cmd = frame.subspan(4, 12);
            size_t n = 0;
            while (n < cmd.size() && cmd[n] >= 32 && cmd[n] <= 126) ++n;
            if (!n || !std::all_of(cmd.begin()+n, cmd.end(), [](auto c){return c == 0;})) { ban = 100000; throw wire::Error("invalid command"); }
            Reader head(frame.subspan(16, 8));
            auto len = head.le(4);
            auto checksum = head.take(4);
            if (len > wire::MAX_PAYLOAD) throw wire::Error("message exceeds 256 KiB");
            if (len > frame.size()-wire::HEADER_SIZE) break;
            auto payload = frame.subspan(wire::HEADER_SIZE, len);
            auto actual = wire::hash(payload);
            if (!std::equal(checksum.begin(), checksum.end(), actual.begin())) { ban = 100000; throw wire::Error("bad checksum"); }
            process(std::string(cmd.begin(), cmd.begin()+n), payload);
            used += wire::HEADER_SIZE + len;
            if (steady_clock::now() >= deadline()) break;
        }
        pending.erase(pending.begin(), pending.begin()+used);
    }
public:
    CNode(const CService& target_, std::vector<CAddress>* addresses_) : target(target_), addresses(addresses_) {}
    ~CNode() { if (sock != INVALID_SOCKET) closesocket(sock); }
    CNode(const CNode&) = delete;
    CNode& operator=(const CNode&) = delete;
    bool run() {
        const auto start = steady_clock::now();
        handshake = start + HANDSHAKE_TIMEOUT; connection = start + CONNECTION_TIMEOUT;
        request = finish = connection;
        if (!ConnectSocket(target, sock, 5000, handshake)) return false;
        send_version();
        while (steady_clock::now() < deadline()) {
            int ready = SocketWait(sock, POLLIN, deadline());
            if (ready == 0) break;
            if (ready < 0) return false;
            uint8_t buf[16384];
            // Poll and nonblocking receive are both bounded by the monotonic deadline.
            auto n = recv(sock, buf, sizeof(buf), MSG_DONTWAIT);
            if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
            if (n < 0) return false;
            if (n == 0) break;
            if (pending.size() + size_t(n) > wire::MAX_PAYLOAD + wire::HEADER_SIZE + sizeof(buf)) return false;
            pending.insert(pending.end(), buf, buf+n);
            consume();
        }
        return gotVersion && gotVerack && gotHeader && pending.empty();
    }
    int get_ban() const { return ban; }
    int get_version() const { return version; }
    int get_height() const { return height; }
    uint64_t get_services() const { return services; }
    const std::string& get_agent() const { return subver; }
    bool got_addr() const { return gotAddr; }
};
} // namespace

bool TestNode(const CService& cip, int& ban, int& clientV, std::string& clientSV, int& blocks,
              uint64_t& services, bool& gotAddr, std::vector<CAddress>* vAddr) {
    ban = 0; clientV = blocks = 0; services = 0; gotAddr = false; clientSV.clear();
    if (vAddr) vAddr->clear();
    CNode node(cip, vAddr);
    bool good = false;
    try { good = node.run(); }
    catch (const std::exception& e) {
        fprintf(stderr, "P2P_REJECT peer=%s reason=%s\n", cip.ToString().c_str(), e.what());
    }
    ban = node.get_ban();
    clientV = node.get_version(); blocks = node.get_height(); clientSV = node.get_agent();
    if (good) { services = node.get_services(); gotAddr = node.got_addr(); }
    else if (vAddr) vAddr->clear();
    return good;
}
