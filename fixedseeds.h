// Mainnet bootstrap peers maintained by the LitecoinZ operator.
// Candidates only; publish after a successful P2P handshake.
#pragma once
static const char* const fixed_main[] = {
    "51.195.103.81",
    "145.239.87.173",
    nullptr
};
// No confirmed testnet bootstrap peers. Supply --seednode explicitly.
static const char* const fixed_test[] = { nullptr };
