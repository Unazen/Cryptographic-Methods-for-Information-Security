#ifndef BELT_HASH_HPP
#define BELT_HASH_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

/**
 * Реализация криптографической хеш-функции belt-hash и функции сжатия
 * belt-compress согласно стандарту СТБ 34.101.31 (п. 7.7).
 *
 * Повторно использует блочный шифр BeltCipher из лабораторной работы №3.
 */
class BeltHash
{
public:
    static constexpr size_t HASH_SIZE = 32;   // 256 бит
    static constexpr size_t BLOCK_SIZE = 32;  // 256 бит
    static constexpr size_t STATE_SIZE = 16;  // 128 бит (переменная s)
    static constexpr size_t COMPRESS_INPUT_SIZE = 64; // 512 бит

    // DER-кодировка OID функции belt-hash: {1 2 112 0 2 0 34 101 31 81}
    static constexpr std::array<uint8_t, 11> OID_DER = {
        0x06, 0x09, 0x2A, 0x70, 0x00, 0x02, 0x00, 0x22, 0x65, 0x1F, 0x51
    };

    BeltHash();

    void reset();
    void update(const uint8_t* data, size_t length);
    void update(const std::vector<uint8_t>& data);
    std::vector<uint8_t> finalize();

    // Функция сжатия belt-compress: 64 байта -> (16-байтное s', 32-байтное h')
    static void compress(
        const uint8_t input[COMPRESS_INPUT_SIZE],
        uint8_t stateOut[STATE_SIZE],
        uint8_t hashOut[HASH_SIZE]);

    // Однопроходное вычисление belt-hash
    static std::vector<uint8_t> hash(
        const uint8_t* data,
        size_t length);

    static std::vector<uint8_t> hash(
        const std::vector<uint8_t>& data);

private:
    void absorbBlock(const uint8_t block[BLOCK_SIZE]);

    std::array<uint8_t, STATE_SIZE> s_{};
    std::array<uint8_t, HASH_SIZE> h_{};
    std::array<uint8_t, BLOCK_SIZE> buffer_{};
    size_t bufferLen_ = 0;
    uint64_t totalBytes_ = 0;
};

#endif // BELT_HASH_HPP
