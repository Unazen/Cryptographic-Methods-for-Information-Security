#include "bign.hpp"
#include "bign_utils.hpp"
#include "belt_hash.hpp"
#include "belt.hpp"
#include "elliptic_curve.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <fstream>
#include <random>
#include <stdexcept>
#include <string>
#include <vector>

namespace
{
    // 2^128 в шестнадцатеричной записи
    BigInt twoPow128()
    {
        return BigInt("100000000000000000000000000000000");
    }

    // Вычисление belt-hash(OID(belt-hash) || <R.x>_256 || H) согласно СТБ 34.101.45
    std::vector<uint8_t> computeBignChallengeHash(
        const ECPoint& point,
        const std::vector<uint8_t>& messageHash)
    {
        const std::vector<uint8_t> rxBytes =
            BigIntCodec::toBytesLE(point.x, BignUtils::SCALAR_BYTES);

        BeltHash hasher;
        hasher.update(BeltHash::OID_DER.data(), BeltHash::OID_DER.size());
        hasher.update(rxBytes);
        hasher.update(messageHash);
        return hasher.finalize();
    }

    bool signCore(
        const CurveParams& curve,
        const PrivateKey& sk,
        const uint8_t* message,
        size_t message_len,
        const BigInt* explicitK,
        Signature& sig,
        BignSignTrace* trace)
    {
        if (message_len > 0 && !message)
            return false;

        EllipticCurve ec(curve);
        if (!ec.isValidCurve())
            return false;

        if (BigIntCodec::isZero(sk.x) || sk.x.cmp(curve.q) >= 0)
            return false;

        // Шаг 1: H = belt-hash(m)
        const std::vector<uint8_t> msgHash = BeltHash::hash(message, message_len);

        // Шаг 2: получение одноразового ключа k из {1, ..., q - 1}
        BigInt k;
        std::vector<uint8_t> theta;

        if (explicitK != nullptr)
        {
            if (BigIntCodec::isZero(*explicitK) || explicitK->cmp(curve.q) >= 0)
                return false;
            k = *explicitK;
        }
        else
        {
            // Hedged bign-genk: свежая энтропия t (32 байта) + d + H
            const std::vector<uint8_t> entropy = BignUtils::randomBytes(BignUtils::SCALAR_BYTES);
            k = BignUtils::generateEphemeralK(curve, sk, msgHash, entropy, &theta);
        }

        // Шаг 3: R = k * G
        const ECPoint R = ec.multiply(curve.G, k);
        if (R.infinite)
            return false;

        // Шаг 4: S0 = <belt-hash(OID(h) || <R.x>_256 || H)>_128
        const std::vector<uint8_t> fullHash = computeBignChallengeHash(R, msgHash);
        const BigInt s0 = BigIntCodec::fromBytesLE(
            fullHash.data(), BignUtils::HASH_PART_BYTES);

        // Шаг 5: S1 = (k - H - (S0 + 2^128) * d) mod q
        const PrimeField& fq = ec.fieldQ();
        const BigInt hInt = BigIntCodec::fromBytesLE(msgHash);
        const BigInt s0Shifted = fq.add(s0, twoPow128());
        const BigInt prod = fq.mul(s0Shifted, sk.x);
        const BigInt s1 = fq.sub(fq.sub(k, hInt), prod);

        sig.r = s0;
        sig.s = s1;

        if (trace != nullptr)
        {
            trace->messageHash = msgHash;
            trace->theta = theta;
            trace->ephemeralK = k;
            trace->pointR = R;
            trace->challengeHash = fullHash;
            trace->signatureBytes = sig.to_bytes();
        }

        return true;
    }

    bool verifyCore(
        const CurveParams& curve,
        const PublicKey& pk,
        const uint8_t* message,
        size_t message_len,
        const Signature& sig,
        BignVerifyTrace* trace)
    {
        if (trace != nullptr)
        {
            *trace = BignVerifyTrace{};
            trace->valid = false;
        }

        if (message_len > 0 && !message)
            return false;

        EllipticCurve ec(curve);
        if (!ec.isValidCurve())
            return false;

        // Шаг 1: проверка диапазонов компонентов подписи (0 <= S0 < 2^128, 0 <= S1 < q)
        if (BigIntCodec::bitLength(sig.r) > BignUtils::SECURITY_LEVEL_BITS)
            return false;

        if (sig.s.cmp(curve.q) >= 0)
            return false;

        // Шаг 2: проверка корректности открытого ключа (Q != O, Q на кривой, q*Q == O)
        if (!ec.isValidPublicKey(pk.Y))
            return false;

        // Шаг 3: H = belt-hash(m)
        const std::vector<uint8_t> msgHash = BeltHash::hash(message, message_len);

        // Шаг 4: u1 = (S1 + H) mod q, u2 = (S0 + 2^128) mod q
        const PrimeField& fq = ec.fieldQ();
        const BigInt hInt = BigIntCodec::fromBytesLE(msgHash);
        const BigInt u1 = fq.add(sig.s, hInt);
        const BigInt u2 = fq.add(sig.r, twoPow128());

        // Шаг 5: V = u1 * G + u2 * Q
        const ECPoint V = ec.multiplyAndAdd(curve.G, u1, pk.Y, u2);
        if (V.infinite)
        {
            if (trace != nullptr)
            {
                trace->messageHash = msgHash;
                trace->u1 = u1;
                trace->u2 = u2;
                trace->pointV = V;
                trace->valid = false;
            }
            return false;
        }

        // Шаг 6: t = <belt-hash(OID(h) || <V.x>_256 || H)>_128
        const std::vector<uint8_t> fullHash = computeBignChallengeHash(V, msgHash);
        const std::vector<uint8_t> computedT(
            fullHash.begin(),
            fullHash.begin() + static_cast<std::ptrdiff_t>(BignUtils::HASH_PART_BYTES));
        const std::vector<uint8_t> expectedS0 =
            BigIntCodec::toBytesLE(sig.r, BignUtils::HASH_PART_BYTES);

        const bool isValid = (computedT == expectedS0);

        if (trace != nullptr)
        {
            trace->messageHash = msgHash;
            trace->u1 = u1;
            trace->u2 = u2;
            trace->pointV = V;
            trace->computedT = computedT;
            trace->expectedS0 = expectedS0;
            trace->valid = isValid;
        }

        return isValid;
    }
} // namespace

// ============================================================================
// Реализация интерфейса bign.hpp
// ============================================================================

ECPoint::ECPoint(const BigInt& x_, const BigInt& y_, bool inf)
    : x(x_), y(y_), infinite(inf)
{
}

void CurveParams::init()
{
    // Стандартная эллиптическая кривая bign-curve256v1 (СТБ 34.101.45, Приложение А.1)
    // Уровень стойкости l = 128 бит (256-битное простое поле F_p)
    // p = 2^256 - 189
    p = BigInt("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF43");

    // a = p - 3
    a = BigInt("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF40");

    // b = 77CE6C1515F3A8EDD2C13AABE4D8FBBE4CF55069978B9253B22E7D6BD69C03F1
    b = BigInt("77CE6C1515F3A8EDD2C13AABE4D8FBBE4CF55069978B9253B22E7D6BD69C03F1");

    // Базовая точка G = (0, y_G), где y_G = b^((p+1)/4) mod p
    G = ECPoint(
        BigInt("0"),
        BigInt("6BF7FC3CFB16D69F5CE4C9A351D6835D78913966C408F6521E29CF1804516A93"),
        false);

    // Порядок группы точек q (простое число, кофактор h = 1)
    q = BigInt("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFD95C8ED60DFB4DFC7E5ABF99263D6607");
}

std::vector<uint8_t> PrivateKey::to_bytes() const
{
    // Формат СТБ 34.101.45: Int2Bin(d, 256) — 32 байта little-endian
    return BigIntCodec::toBytesLE(x, BignUtils::SCALAR_BYTES);
}

PrivateKey PrivateKey::from_bytes(const uint8_t* in, size_t in_len)
{
    if (!in || in_len != BignUtils::SCALAR_BYTES)
        throw std::invalid_argument("Private key must be exactly 32 bytes (STB 34.101.45)");

    PrivateKey sk;
    sk.x = BigIntCodec::fromBytesLE(in, in_len);
    return sk;
}

std::vector<uint8_t> PublicKey::to_bytes() const
{
    if (Y.infinite)
        throw std::invalid_argument("Cannot serialize point at infinity as public key");

    // Формат СТБ 34.101.45: Point2Bin(Q, 512) = <Qx>_256 || <Qy>_256 (64 байта LE)
    std::vector<uint8_t> xBytes = BigIntCodec::toBytesLE(Y.x, BignUtils::SCALAR_BYTES);
    std::vector<uint8_t> yBytes = BigIntCodec::toBytesLE(Y.y, BignUtils::SCALAR_BYTES);

    std::vector<uint8_t> out;
    out.reserve(BignUtils::PUBLIC_KEY_BYTES);
    out.insert(out.end(), xBytes.begin(), xBytes.end());
    out.insert(out.end(), yBytes.begin(), yBytes.end());
    return out;
}

PublicKey PublicKey::from_bytes(const uint8_t* in, size_t in_len)
{
    if (!in || in_len != BignUtils::PUBLIC_KEY_BYTES)
        throw std::invalid_argument("Public key must be exactly 64 bytes (STB 34.101.45)");

    PublicKey pk;
    pk.Y = ECPoint(
        BigIntCodec::fromBytesLE(in, BignUtils::SCALAR_BYTES),
        BigIntCodec::fromBytesLE(in + BignUtils::SCALAR_BYTES, BignUtils::SCALAR_BYTES),
        false);
    return pk;
}

std::vector<uint8_t> Signature::to_bytes() const
{
    // Формат СТБ 34.101.45: S = <S0>_128 || <S1>_256 (48 байт LE)
    std::vector<uint8_t> rBytes = BigIntCodec::toBytesLE(r, BignUtils::HASH_PART_BYTES);
    std::vector<uint8_t> sBytes = BigIntCodec::toBytesLE(s, BignUtils::SCALAR_BYTES);

    std::vector<uint8_t> out;
    out.reserve(BignUtils::SIGNATURE_BYTES);
    out.insert(out.end(), rBytes.begin(), rBytes.end());
    out.insert(out.end(), sBytes.begin(), sBytes.end());
    return out;
}

Signature Signature::from_bytes(const uint8_t* in, size_t in_len)
{
    if (!in || in_len != BignUtils::SIGNATURE_BYTES)
        throw std::invalid_argument("Signature must be exactly 48 bytes (STB 34.101.45)");

    Signature sig;
    sig.r = BigIntCodec::fromBytesLE(in, BignUtils::HASH_PART_BYTES);
    sig.s = BigIntCodec::fromBytesLE(
        in + BignUtils::HASH_PART_BYTES, BignUtils::SCALAR_BYTES);
    return sig;
}

bool Bign::generate_keypair(
    const CurveParams& curve,
    PrivateKey& sk,
    PublicKey& pk)
{
    try
    {
        EllipticCurve ec(curve);
        if (!ec.isValidCurve())
            return false;

        const BigInt x = BignUtils::randomScalar(curve.q);
        const ECPoint Y = ec.multiply(curve.G, x);

        if (Y.infinite || !ec.isOnCurve(Y))
            return false;

        sk.x = x;
        pk.Y = Y;
        return true;
    }
    catch (...)
    {
        return false;
    }
}

bool Bign::sign(
    const CurveParams& curve,
    const PrivateKey& sk,
    const uint8_t* message,
    size_t message_len,
    Signature& sig)
{
    try
    {
        return signCore(curve, sk, message, message_len, nullptr, sig, nullptr);
    }
    catch (...)
    {
        return false;
    }
}

bool Bign::verify(
    const CurveParams& curve,
    const PublicKey& pk,
    const uint8_t* message,
    size_t message_len,
    const Signature& sig)
{
    try
    {
        return verifyCore(curve, pk, message, message_len, sig, nullptr);
    }
    catch (...)
    {
        return false;
    }
}

// ============================================================================
// Реализация вспомогательных функций BignUtils
// ============================================================================

std::vector<uint8_t> BignUtils::randomBytes(size_t count)
{
    std::vector<uint8_t> out(count, 0);
    if (count == 0)
        return out;

    bool urandomOk = false;
    std::ifstream urandom("/dev/urandom", std::ios::binary);
    if (urandom)
    {
        urandom.read(
            reinterpret_cast<char*>(out.data()),
            static_cast<std::streamsize>(count));
        urandomOk = (static_cast<size_t>(urandom.gcount()) == count);
    }

    // Примешиваем энтропию из std::random_device (и используем как резервный источник)
    std::random_device rd;
    for (size_t i = 0; i < count; i += 4)
    {
        const uint32_t word = rd();
        for (size_t b = 0; b < 4 && (i + b) < count; ++b)
        {
            const uint8_t rdByte = static_cast<uint8_t>((word >> (8 * b)) & 0xFFU);
            out[i + b] = urandomOk
                ? static_cast<uint8_t>(out[i + b] ^ rdByte)
                : rdByte;
        }
    }

    return out;
}

BigInt BignUtils::randomScalar(const BigInt& q)
{
    if (q.cmp(BigInt::fromU64(2)) <= 0)
        throw std::invalid_argument("Group order q must be greater than 2");

    const size_t bits = BigIntCodec::bitLength(q);
    const size_t byteLen = (bits + 7) / 8;
    const unsigned extraBits = static_cast<unsigned>(byteLen * 8 - bits);
    const uint8_t topMask = static_cast<uint8_t>(0xFFU >> extraBits);

    // Метод отклонения (rejection sampling) для строго равномерного распределения на [1, q - 1]
    while (true)
    {
        std::vector<uint8_t> buf = randomBytes(byteLen);
        buf.back() &= topMask;

        const BigInt candidate = BigIntCodec::fromBytesLE(buf);
        if (!BigIntCodec::isZero(candidate) && candidate.cmp(q) < 0)
            return candidate;
    }
}

BigInt BignUtils::generateEphemeralK(
    const CurveParams& curve,
    const PrivateKey& sk,
    const std::vector<uint8_t>& messageHash,
    const std::vector<uint8_t>& extraEntropy,
    std::vector<uint8_t>* thetaOut)
{
    if (messageHash.size() != BeltHash::HASH_SIZE)
        throw std::invalid_argument("Message hash must be 32 bytes for bign-genk");

    if (BigIntCodec::isZero(sk.x) || sk.x.cmp(curve.q) >= 0)
        throw std::invalid_argument("Invalid private key for bign-genk");

    // Шаг 1: theta = belt-hash(OID(belt-hash) || <d>_256 || t)
    const std::vector<uint8_t> dBytes = BigIntCodec::toBytesLE(sk.x, SCALAR_BYTES);

    BeltHash hasher;
    hasher.update(BeltHash::OID_DER.data(), BeltHash::OID_DER.size());
    hasher.update(dBytes);
    if (!extraEntropy.empty())
        hasher.update(extraEntropy);

    const std::vector<uint8_t> theta = hasher.finalize();
    if (thetaOut != nullptr)
        *thetaOut = theta;

    // Шаг 2: r = r1 || r2 = H (для l = 128 число 128-битных блоков n = 2)
    BeltCipher cipher(theta.data());
    std::array<uint8_t, 32> r{};
    std::copy(messageHash.begin(), messageHash.end(), r.begin());

    uint64_t counter = 1;
    while (true)
    {
        // Шаг 3: 2n = 4 раунда преобразования на базе belt-block
        for (int round = 0; round < 4; ++round)
        {
            std::array<uint8_t, 16> s{};
            std::copy(r.begin(), r.begin() + 16, s.begin());

            std::array<uint8_t, 16> enc{};
            cipher.encryptBlock(s.data(), enc.data());

            for (size_t j = 0; j < 16; ++j)
                r[j] = static_cast<uint8_t>(r[16 + j] ^ enc[j]);

            for (size_t j = 0; j < 8; ++j)
                r[j] = static_cast<uint8_t>(r[j] ^ static_cast<uint8_t>((counter >> (8 * j)) & 0xFFU));

            std::copy(s.begin(), s.end(), r.begin() + 16);
            ++counter;
        }

        const BigInt k = BigIntCodec::fromBytesLE(r.data(), r.size());
        if (!BigIntCodec::isZero(k) && k.cmp(curve.q) < 0)
            return k;
    }
}

bool BignUtils::signWithTrace(
    const CurveParams& curve,
    const PrivateKey& sk,
    const uint8_t* message,
    size_t message_len,
    Signature& sig,
    BignSignTrace& trace)
{
    try
    {
        return signCore(curve, sk, message, message_len, nullptr, sig, &trace);
    }
    catch (...)
    {
        return false;
    }
}

bool BignUtils::signWithNonce(
    const CurveParams& curve,
    const PrivateKey& sk,
    const uint8_t* message,
    size_t message_len,
    const BigInt& fixedK,
    Signature& sig,
    BignSignTrace* trace)
{
    try
    {
        return signCore(curve, sk, message, message_len, &fixedK, sig, trace);
    }
    catch (...)
    {
        return false;
    }
}

bool BignUtils::verifyWithTrace(
    const CurveParams& curve,
    const PublicKey& pk,
    const uint8_t* message,
    size_t message_len,
    const Signature& sig,
    BignVerifyTrace& trace)
{
    try
    {
        return verifyCore(curve, pk, message, message_len, sig, &trace);
    }
    catch (...)
    {
        return false;
    }
}

bool BignUtils::validateKeypair(
    const CurveParams& curve,
    const PrivateKey& sk,
    const PublicKey& pk)
{
    try
    {
        EllipticCurve ec(curve);
        if (!ec.isValidCurve())
            return false;

        if (BigIntCodec::isZero(sk.x) || sk.x.cmp(curve.q) >= 0)
            return false;

        if (pk.Y.infinite || !ec.isOnCurve(pk.Y))
            return false;

        const ECPoint expected = ec.multiply(curve.G, sk.x);
        return !expected.infinite &&
               expected.x == pk.Y.x &&
               expected.y == pk.Y.y;
    }
    catch (...)
    {
        return false;
    }
}
