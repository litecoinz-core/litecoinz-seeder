// Copyright (c) 2018 The Bitcoin developers
// Distributed under the MIT/X11 software license, see the accompanying
// file license.txt or http://www.opensource.org/licenses/mit-license.php.

#ifndef __INCLUDED_COIN_H__
#define __INCLUDED_COIN_H__

#include <string>


static const int mainnet_port = 29333;
static const int testnet_port = 39333;

extern unsigned char pchMessageStart[4];
static const unsigned char pchMessageStart_testnet[4] = { 0xfe, 0x90, 0x86, 0x5d };

#endif // __INCLUDED_COIN_H__
