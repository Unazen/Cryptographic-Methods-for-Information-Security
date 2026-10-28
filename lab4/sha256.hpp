
#ifndef SHA256_HPP
#define SHA256_HPP

#include <cstddef>
#include <cstdint>

class SHA256
{
public:
    static constexpr std::size_t BLOCK_SIZE = 64;
    static constexpr std::size_t HASH_SIZE = 32;

    SHA256();

    void sha256_init();
    void sha256_update(const std::uint8_t* data, std::size_t len);
    void sha256_final(std::uint8_t out[HASH_SIZE]);

    static void sha256_compute(
        const std::uint8_t* data,
        std::size_t len,
        std::uint8_t out[HASH_SIZE]
    );

    static int sha256_hmac(
        const std::uint8_t* key,
        std::size_t key_len,
        const std::uint8_t* data,
        std::size_t data_len,
        std::uint8_t out[HASH_SIZE]
    );

private:
    static constexpr std::size_t STATE_WORDS = 8;
    static constexpr std::size_t WORD_SIZE = 4;
    static constexpr std::size_t LENGTH_FIELD_SIZE = 8;
    static constexpr std::size_t PADDING_THRESHOLD = 56;
    static constexpr std::size_t ROUND_COUNT = 64;
    static constexpr std::size_t MESSAGE_WORDS = 16;
    static constexpr std::size_t SCHEDULE_WORDS = 64;
    static constexpr std::size_t HMAC_BLOCK_SIZE = 64;

    std::uint32_t state_[STATE_WORDS]{};
    std::uint64_t bitlen_{0};
    std::uint8_t buffer_[BLOCK_SIZE]{};
    std::size_t buflen_{0};

    void compress(const std::uint8_t block[BLOCK_SIZE]);

    static std::uint32_t rotateRight(
        std::uint32_t value,
        unsigned int shift
    );

    static std::uint32_t choose(
        std::uint32_t x,
        std::uint32_t y,
        std::uint32_t z
    );

    static std::uint32_t majority(
        std::uint32_t x,
        std::uint32_t y,
        std::uint32_t z
    );

    static std::uint32_t bigSigma0(std::uint32_t x);
    static std::uint32_t bigSigma1(std::uint32_t x);
    static std::uint32_t smallSigma0(std::uint32_t x);
    static std::uint32_t smallSigma1(std::uint32_t x);
};

#endif
