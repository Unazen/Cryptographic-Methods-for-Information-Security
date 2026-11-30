#include "belt_hash.hpp"
#include "belt.hpp"

#include <array>
#include <algorithm>
#include <cstring>
#include <stdexcept>

namespace
{
    using Byte = uint8_t;
    using Block = std::array<Byte, 16>;

    void xor16(
        Byte* out,
        const Byte* a,
        const Byte* b)
    {
        for (size_t i = 0; i < 16; ++i)
            out[i] = a[i] ^ b[i];
    }

    void sigma1(
        const Byte u[64],
        Byte out[16])
    {
        uint8_t key[32];

        std::copy(u, u + 32, key);

        BeltCipher cipher(key);

        Byte t[16];
        Byte enc[16];

        xor16(t, u + 32, u + 48);

        cipher.encryptBlock(t, enc);

        xor16(out, enc, t);
    }

    void sigma2(
        const Byte u[64],
        Byte out[32])
    {
        Byte s1[16];

        sigma1(u, s1);

        Byte theta1[32];
        Byte theta2[32];

        std::copy(s1, s1 + 16, theta1);
        std::copy(u + 48, u + 64, theta1 + 16);

        for (size_t i = 0; i < 16; ++i)
            theta2[i] = s1[i] ^ 0xFF;

        std::copy(u + 32, u + 48, theta2 + 16);

        BeltCipher c1(theta1);
        BeltCipher c2(theta2);

        Byte e1[16];
        Byte e2[16];

        c1.encryptBlock(u, e1);
        c2.encryptBlock(u + 16, e2);

        xor16(out, e1, u);
        xor16(out + 16, e2, u + 16);
    }
}

std::vector<uint8_t> BeltHash::hash(
    const uint8_t* data,
    size_t length)
{
    if (length > 0 && data == nullptr)
        throw std::invalid_argument("Null input");

    Byte s[16]{};

    Byte h[32];

    // Начальное значение — первые 32 байта таблицы H.
    const Byte initialH[32] =
    {
        0xB1,0x94,0xBA,0xC8,0x0A,0x08,0xF5,0x3B,
        0x36,0x6D,0x00,0x8E,0x58,0x4A,0x5D,0xE4,
        0x85,0x04,0xFA,0x9D,0x1B,0xB6,0xC7,0xAC,
        0x25,0x2E,0x72,0xC2,0x02,0xFD,0xCE,0x0D
    };

    std::copy(
        initialH,
        initialH + 32,
        h
    );

    Byte u[64];

    const size_t fullBlocks = length / 32;
    const size_t rem = length % 32;

    auto absorb = [&](const Byte* block)
    {
        std::copy(block, block + 32, u);
        std::copy(h, h + 32, u + 32);

        Byte s1[16];

        sigma1(u, s1);

        for (size_t j = 0; j < 16; ++j)
            s[j] ^= s1[j];

        sigma2(u, h);
    };

    for (size_t i = 0; i < fullBlocks; ++i)
        absorb(data + i * 32);

    if (rem != 0)
    {
        Byte block[32]{};

        std::copy(
            data + fullBlocks * 32,
            data + fullBlocks * 32 + rem,
            block
        );

        absorb(block);
    }

    // Финализация.
    std::memset(u, 0, 16);

    const uint64_t bitLength =
        static_cast<uint64_t>(length) * 8;

    for (size_t i = 0; i < 8; ++i)
        u[i] = Byte(bitLength >> (8 * i));

    std::copy(s, s + 16, u + 16);
    std::copy(h, h + 32, u + 32);

    std::vector<uint8_t> result(32);

    sigma2(u, result.data());

    return result;
}

std::vector<uint8_t> BeltHash::hash(
    const std::vector<uint8_t>& data)
{
    return hash(data.data(), data.size());
}