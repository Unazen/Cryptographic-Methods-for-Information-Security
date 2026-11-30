#ifndef BELT_HASH_HPP
#define BELT_HASH_HPP

#include <cstdint>
#include <cstddef>
#include <vector>

class BeltHash
{
public:
    static constexpr size_t HASH_SIZE = 32;
    static constexpr size_t BLOCK_SIZE = 32;

    static std::vector<uint8_t> hash(
        const uint8_t* data,
        size_t length
    );

    static std::vector<uint8_t> hash(
        const std::vector<uint8_t>& data
    );
};

#endif