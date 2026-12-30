#include "random_utils.h"

#include <limits>

namespace polymorph
{

    RandomGen::RandomGen() : gen_(std::random_device{}())
    {
    }

    uint8_t RandomGen::rand8()
    {
        std::uniform_int_distribution<unsigned> d(0, 255);
        return static_cast<uint8_t>(d(gen_));
    }

    uint32_t RandomGen::rand32()
    {
        std::uniform_int_distribution<uint32_t> d(0, std::numeric_limits<uint32_t>::max());
        return d(gen_);
    }

    uint64_t RandomGen::rand64()
    {
        std::uniform_int_distribution<uint64_t> d(0, std::numeric_limits<uint64_t>::max());
        return d(gen_);
    }

    uint8_t RandomGen::rand_range(uint8_t min, uint8_t max)
    {
        std::uniform_int_distribution<unsigned> d(min, max);
        return static_cast<uint8_t>(d(gen_));
    }

    bool RandomGen::rand_bool()
    {
        return rand8() & 1;
    }

    char RandomGen::rand_hex_char()
    {
        static const char hex_chars[] = "0123456789abcdef";
        return hex_chars[rand8() % 16];
    }

    std::string RandomGen::random_hex(RandomGen &rng, size_t len)
    {
        std::string s;
        s.reserve(len);
        for (size_t i = 0; i < len; i++)
        {
            s += rng.rand_hex_char();
        }
        return s;
    }

} // namespace polymorph