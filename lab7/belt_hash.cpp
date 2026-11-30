#include "belt_hash.hpp"
#include "belt.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <stdexcept>

namespace
{
    using Byte = uint8_t;

    // Начальное значение h = BeltH(0, 32) согласно СТБ 34.101.31
    constexpr std::array<Byte, BeltHash::HASH_SIZE> INITIAL_H = {
        0xB1, 0x94, 0xBA, 0xC8, 0x0A, 0x08, 0xF5, 0x3B,
        0x36, 0x6D, 0x00, 0x8E, 0x58, 0x4A, 0x5D, 0xE4,
        0x85, 0x04, 0xFA, 0x9D, 0x1B, 0xB6, 0xC7, 0xAC,
        0x25, 0x2E, 0x72, 0xC2, 0x02, 0xFD, 0xCE, 0x0D
    };

    void xor16(Byte* out, const Byte* a, const Byte* b)
    {
        for (size_t i = 0; i < 16; ++i)
            out[i] = static_cast<Byte>(a[i] ^ b[i]);
    }
} // namespace

constexpr std::array<uint8_t, 11> BeltHash::OID_DER;

BeltHash::BeltHash()
{
    reset();
}

void BeltHash::reset()
{
    s_.fill(0);
    h_ = INITIAL_H;
    buffer_.fill(0);
    bufferLen_ = 0;
    totalBytes_ = 0;
}

void BeltHash::compress(
    const uint8_t input[COMPRESS_INPUT_SIZE],
    uint8_t stateOut[STATE_SIZE],
    uint8_t hashOut[HASH_SIZE])
{
    if (!input || !stateOut || !hashOut)
        throw std::invalid_argument("Null pointer in BeltHash::compress");

    // u = u1 || u2 || u3 || u4 (по 16 байт)
    const Byte* u1 = input;
    const Byte* u2 = input + 16;
    const Byte* u3 = input + 32;
    const Byte* u4 = input + 48;

    // Шаг 1: вычисление sigma1(u) = belt-block(u3 ^ u4, u1 || u2) ^ (u3 ^ u4)
    Byte t[16];
    Byte enc0[16];
    Byte s1[16];

    xor16(t, u3, u4);
    BeltCipher c0(input); // ключ = u1 || u2 (32 байта)
    c0.encryptBlock(t, enc0);
    xor16(s1, enc0, t);

    std::copy(s1, s1 + STATE_SIZE, stateOut);

    // Шаг 2: вычисление sigma2(u) с переиспользованием s1
    Byte theta1[32];
    Byte theta2[32];

    std::copy(s1, s1 + 16, theta1);
    std::copy(u4, u4 + 16, theta1 + 16);

    for (size_t i = 0; i < 16; ++i)
        theta2[i] = static_cast<Byte>(s1[i] ^ 0xFFU);
    std::copy(u3, u3 + 16, theta2 + 16);

    BeltCipher c1(theta1);
    BeltCipher c2(theta2);

    Byte e1[16];
    Byte e2[16];

    c1.encryptBlock(u1, e1);
    c2.encryptBlock(u2, e2);

    xor16(hashOut, e1, u1);
    xor16(hashOut + 16, e2, u2);
}

void BeltHash::absorbBlock(const uint8_t block[BLOCK_SIZE])
{
    Byte u[COMPRESS_INPUT_SIZE];
    std::copy(block, block + BLOCK_SIZE, u);
    std::copy(h_.begin(), h_.end(), u + BLOCK_SIZE);

    Byte s1[STATE_SIZE];
    Byte nextH[HASH_SIZE];
    compress(u, s1, nextH);

    for (size_t i = 0; i < STATE_SIZE; ++i)
        s_[i] = static_cast<Byte>(s_[i] ^ s1[i]);

    std::copy(nextH, nextH + HASH_SIZE, h_.begin());
}

void BeltHash::update(const uint8_t* data, size_t length)
{
    if (length == 0)
        return;

    if (!data)
        throw std::invalid_argument("Null data pointer with non-zero length");

    totalBytes_ += static_cast<uint64_t>(length);
    size_t offset = 0;

    if (bufferLen_ > 0)
    {
        const size_t toCopy = std::min(BLOCK_SIZE - bufferLen_, length);
        std::copy(data, data + toCopy, buffer_.begin() + bufferLen_);
        bufferLen_ += toCopy;
        offset += toCopy;

        if (bufferLen_ == BLOCK_SIZE)
        {
            absorbBlock(buffer_.data());
            bufferLen_ = 0;
        }
    }

    while (offset + BLOCK_SIZE <= length)
    {
        absorbBlock(data + offset);
        offset += BLOCK_SIZE;
    }

    if (offset < length)
    {
        bufferLen_ = length - offset;
        std::copy(data + offset, data + length, buffer_.begin());
    }
}

void BeltHash::update(const std::vector<uint8_t>& data)
{
    update(data.data(), data.size());
}

std::vector<uint8_t> BeltHash::finalize()
{
    // Если есть неполный последний блок, дополняем его нулевыми байтами
    if (bufferLen_ > 0)
    {
        std::fill(buffer_.begin() + bufferLen_, buffer_.end(), Byte(0));
        absorbBlock(buffer_.data());
        bufferLen_ = 0;
    }

    // Финализация: u = <|X|>_128 || s || h
    Byte u[COMPRESS_INPUT_SIZE];
    std::memset(u, 0, 16);

    const uint64_t bitLenLow = totalBytes_ << 3;
    const uint64_t bitLenHigh = totalBytes_ >> 61;

    for (size_t i = 0; i < 8; ++i)
        u[i] = static_cast<Byte>((bitLenLow >> (8 * i)) & 0xFFU);
    for (size_t i = 0; i < 8; ++i)
        u[8 + i] = static_cast<Byte>((bitLenHigh >> (8 * i)) & 0xFFU);

    std::copy(s_.begin(), s_.end(), u + 16);
    std::copy(h_.begin(), h_.end(), u + 32);

    Byte unusedS[STATE_SIZE];
    std::vector<uint8_t> digest(HASH_SIZE);
    compress(u, unusedS, digest.data());

    reset();
    return digest;
}

std::vector<uint8_t> BeltHash::hash(const uint8_t* data, size_t length)
{
    if (length > 0 && !data)
        throw std::invalid_argument("Null input");

    BeltHash ctx;
    ctx.update(data, length);
    return ctx.finalize();
}

std::vector<uint8_t> BeltHash::hash(const std::vector<uint8_t>& data)
{
    return hash(data.data(), data.size());
}
