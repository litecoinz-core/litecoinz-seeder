// Atomic, unsigned zone export for an optional external authoritative DNS server.
#include "zone.h"
#include "db.h"
#include <filesystem>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <cerrno>
#include <system_error>
#include <charconv>
#include <limits>

bool NormalizeDnsName(std::string& name) {
    if (!name.empty() && name.back() == '.') name.pop_back();
    if (name.empty() || name.size() > 253) return false;
    size_t start = 0;
    for (size_t i = 0; i <= name.size(); ++i) {
        if (i == name.size() || name[i] == '.') {
            if (i == start || i-start > 63 || name[start]=='-' || name[i-1]=='-') return false;
            start = i+1;
        } else {
            char& c = name[i];
            if (c >= 'A' && c <= 'Z') c += 'a'-'A';
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c=='-')) return false;
        }
    }
    return true;
}

namespace {
[[noreturn]] void io_error(const char* operation) { throw std::system_error(errno, std::generic_category(), operation); }
constexpr const char* SERIAL_PREFIX = "; litecoinz-seeder serial=";
uint32_t NextSerial(const std::string& path) {
    // Only read our own bounded first-line metadata, never arbitrary zone text.
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) { if (errno == ENOENT) return 1; io_error("open previous zone"); }
    char buf[128];
    struct stat st{};
    ssize_t n = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) ? read(fd, buf, sizeof(buf)) : -1;
    close(fd);
    if (n <= 0) throw std::runtime_error("invalid previous zone file");
    std::string line(buf, static_cast<size_t>(n));
    auto newline = line.find('\n');
    if (newline == std::string::npos || !line.starts_with(SERIAL_PREFIX)) throw std::runtime_error("missing exporter serial metadata; refusing to overwrite");
    uint32_t previous = 0;
    auto begin = line.data()+std::strlen(SERIAL_PREFIX), end = line.data()+newline;
    auto [ptr, ec] = std::from_chars(begin, end, previous);
    if (ec != std::errc{} || ptr != end) throw std::runtime_error("invalid exporter serial");
    return previous + uint32_t(1); // RFC 1982 modulo 2^32
}
void AtomicWrite(const std::string& path, const std::string& content) {
    std::string tmp = path + ".new.XXXXXX";
    int fd = mkstemp(tmp.data());
    if (fd < 0) io_error("mkstemp zone");
    try {
        if (fchmod(fd, 0640) != 0) io_error("chmod zone");
        size_t pos = 0;
        while (pos < content.size()) {
            ssize_t n = write(fd, content.data()+pos, content.size()-pos);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) io_error("write zone");
            pos += n;
        }
        if (fsync(fd) != 0) io_error("fsync zone");
        int result = close(fd); fd = -1;
        if (result != 0) io_error("close zone");
        if (rename(tmp.c_str(), path.c_str()) != 0) io_error("rename zone");
        auto dir = std::filesystem::path(path).parent_path();
        int dfd = open(dir.empty() ? "." : dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dfd < 0) io_error("open zone directory");
        result = fsync(dfd); int err = errno; close(dfd); errno = err;
        if (result != 0) io_error("fsync zone directory");
    } catch (...) {
        if (fd >= 0) close(fd);
        unlink(tmp.c_str());
        throw;
    }
}
}

uint32_t ExportZone(const ZoneConfig& cfg, CAddrDb& database) {
    auto valid = [](const std::string& name) { auto s=name; return NormalizeDnsName(s) && s==name; };
    if (cfg.path.empty() || cfg.nameservers.empty() || cfg.nameservers.size() > 8 || cfg.filters.size() > 32 ||
        !valid(cfg.host) || !valid(cfg.mailbox) || cfg.host.size() > 236 ||
        !std::all_of(cfg.nameservers.begin(), cfg.nameservers.end(), valid) || cfg.interval < 10 || cfg.interval > 86400)
        throw std::invalid_argument("invalid zone configuration");
    // Never allow a zone export to overwrite the database, including a symlink.
    auto target = std::filesystem::absolute(cfg.path).lexically_normal();
    auto filename = target.filename().string();
    if (filename.starts_with("dnsseed") || filename.starts_with("dnsstats")) {
        // A zone filename such as dnsseed.zone is fine; state suffixes are not.
        if (filename.ends_with(".dat") || filename.ends_with(".dump") || filename.ends_with(".log") || filename.ends_with(".new"))
            throw std::invalid_argument("zone path collides with seeder state");
    }
    uint32_t serial = NextSerial(cfg.path);
    std::ostringstream out;
    int ttl = std::min(60, cfg.interval);
    out << SERIAL_PREFIX << serial << '\n' << "$ORIGIN " << cfg.host << ".\n$TTL " << ttl << '\n';
    out << "@ 3600 IN SOA " << cfg.nameservers.front() << ". " << cfg.mailbox << ". ( "
        << serial << " 3600 600 86400 " << ttl << " )\n";
    for (const auto& ns : cfg.nameservers) out << "@ 3600 IN NS " << ns << ".\n";
    // Take one consistent database snapshot for all flag combinations. Never
    // retain the previous peer RRset when the live database is empty.
    auto snapshot = database.GetAll();
    auto flags = cfg.filters; flags.insert(0);
    for (auto mask : flags) {
        std::string owner = "@";
        if (mask) { std::ostringstream s; s << 'x' << std::hex << mask; owner = s.str(); }
        std::set<CNetAddr> ips;
        for (const auto& peer : snapshot) {
            if (peer.fGood && (peer.services & mask) == mask && ips.size() < 1000) ips.insert(peer.ip);
        }
        for (const auto& ip : ips) out << owner << " IN " << (ip.IsIPv4() ? "A " : "AAAA ") << ip.ToStringIP() << '\n';
        // Preserve the existence of whitelisted names with no eligible peers
        // so an external authoritative server returns NODATA rather than NXDOMAIN.
        if (mask && ips.empty()) out << owner << " IN TXT \"no eligible peers\"\n";
    }
    AtomicWrite(cfg.path, out.str());
    return serial;
}
