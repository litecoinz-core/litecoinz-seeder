#ifndef _BITCOIN_H_
#define _BITCOIN_H_ 1

#include "protocol.h"
#include "wire.h"

// Selected once at startup, before crawler threads are created.
extern wire::Hash256 knownBlock;
extern const char* const MAINNET_KNOWN_BLOCK;
extern const char* const TESTNET_KNOWN_BLOCK;

bool TestNode(const CService &cip, int &ban, int &client, std::string &clientSV, int &blocks, uint64_t &services, bool &gotAddr, std::vector<CAddress>* vAddr);

#endif
