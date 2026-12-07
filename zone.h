#pragma once
#include <cstdint>
#include <set>
#include <string>
#include <vector>
class CAddrDb;

struct ZoneConfig {
    std::string path, host, mailbox;
    std::vector<std::string> nameservers;
    std::set<uint64_t> filters;
    int interval = 120;
};
// Validate and normalize a DNS hostname to avoid malformed DNS and zone text.
bool NormalizeDnsName(std::string& name);
// Throws on invalid configuration or filesystem errors. No external command is executed.
uint32_t ExportZone(const ZoneConfig& config, CAddrDb& database);
