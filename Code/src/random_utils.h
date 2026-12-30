#pragma once

#include <stdint.h>
#include <random>
#include <string>

namespace polymorph
{

    // Seeded RNG used by every mutation strategy. Each instance draws fresh
    // entropy from std::random_device, so two processes (or two cycles) never
    // produce the same mutation stream.
    class RandomGen
    {
    public:
        RandomGen();

        uint8_t rand8();
        uint32_t rand32();
        uint64_t rand64();
        uint8_t rand_range(uint8_t min, uint8_t max);
        bool rand_bool();

        // Underlying engine (for std::shuffle etc.)
        std::mt19937_64& engine() { return gen_; }

        char rand_hex_char();
        // Random lowercase hex string of the given length.
        static std::string random_hex(RandomGen &rng, size_t len);

    private:
        std::mt19937_64 gen_;
    };

} // namespace polymorph