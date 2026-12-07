# Core-derived compatibility code

These files retain the MIT-licensed Bitcoin-derived networking, address and
legacy disk serialization code from LitecoinZ Seeder v0.2.0, with local fixes.
They are not a verbatim copy of current Bitcoin Core. The v0.2.0 disk format
is deliberately retained. The P2P wire codec is now in `../wire.h`, separate
from the historical disk stream. LitecoinZ network parameters are in `../coin.h`.
