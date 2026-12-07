#include "wire.h"
#include <cassert>
#include <fstream>
#include <iostream>
#include <random>
#include <iterator>

static wire::Bytes read_hex(const char* path) {
    std::ifstream in(path); std::string hex; in >> hex; assert(!hex.empty() && hex.size()%2==0);
    wire::Bytes result;
    for (size_t i=0; i<hex.size(); i+=2) {
        int a=wire::digit(hex[i]), b=wire::digit(hex[i+1]); assert(a>=0 && b>=0);
        result.push_back(a*16+b);
    }
    return result;
}
static bool check(wire::View data, const wire::Hash256& expected) {
    try { return wire::check_header(data, expected); } catch(const wire::Error&) { return false; }
}
int main() {
    const char* names[] = {"tests/fixtures/mainnet-genesis-header.hex", "tests/fixtures/testnet-genesis-header.hex"};
    const char* hashes[] = {"0003f52e78c166a7f44506c152f5e1df1577f21cb7062f863dd8f9a47e125ff9", "000777e63f7c2efb3c554405a07a4f3dd1def8ea5cef4fda65b2c57247171141"};
    for (int i=0;i<2;++i) {
        auto header=read_hex(names[i]); auto expected=wire::parse_hash(hashes[i]);
        assert(wire::hash(header)==expected && wire::hex_hash(expected)==hashes[i]);
        wire::Bytes payload{1}; wire::append(payload, header); payload.push_back(0);
        assert(check(payload, expected));
        for (size_t n=0;n<payload.size();++n) assert(!check(wire::View(payload).first(n), expected));
        auto bad=payload; bad.back()=1; assert(!check(bad, expected));
        bad=payload; bad.push_back(0); assert(!check(bad, expected));
        std::mt19937 gen(1234+i);
        for (int j=0;j<10000;++j) {
            bad=payload; bad[gen()%bad.size()] ^= (1u<<(gen()%8));
            assert(!check(bad, expected));
        }
    }
    // New Equihash 144,5 format has a 100-byte solution, not Bitcoin's 80-byte header.
    wire::Bytes header(140, 0x11); wire::compact(header,100); header.resize(header.size()+100,0x55);
    wire::Bytes payload{1}; wire::append(payload,header); payload.push_back(0);
    assert(check(payload, wire::hash(header)));
    for (uint64_t value: {0ULL,252ULL,253ULL,65535ULL,65536ULL,0xffffffffULL,0x100000000ULL}) {
        wire::Bytes data; wire::compact(data,value); wire::Reader r(data); assert(r.compact(UINT64_MAX)==value); r.end();
    }
    wire::Bytes badCompact{253,1,0};
    try { wire::Reader r(badCompact); r.compact(1000); assert(false); } catch(const wire::Error&) {}
    wire::Bytes invalidAgent{253,1,1};
    try { wire::Reader r(invalidAgent); wire::agent(r); assert(false); } catch(const wire::Error&) {}
    wire::Bytes agent{5,'a','\n','"',0xff,'b'}; wire::Reader r(agent); assert(wire::agent(r)=="a???b");
    std::cout << "PASS: real LitecoinZ genesis headers, 144,5/200,9 formats, CompactSize, bounds, 20000 header mutations\n";
}
