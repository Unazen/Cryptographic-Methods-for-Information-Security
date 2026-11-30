#ifndef BIGN_UTILS_HPP
#define BIGN_UTILS_HPP

#include <cstddef>
#include <cstdint>
#include <vector>

#include "bign.hpp"

/**
 * Промежуточные математические значения этапа формирования подписи СТБ 34.101.45.
 */
struct BignSignTrace
{
    std::vector<uint8_t> messageHash;    // H = belt-hash(m), 32 байта
    std::vector<uint8_t> theta;          // Внутренний ключ theta алгоритма bign-genk (если использован)
    BigInt ephemeralK;                   // Одноразовый скаляр k из [1, q-1]
    ECPoint pointR;                      // Точка R = k * G
    std::vector<uint8_t> challengeHash;  // Полный 32-байтный belt-hash(OID || <R.x>_256 || H)
    std::vector<uint8_t> signatureBytes; // 48-байтная подпись S0 || S1 (little-endian)
};

/**
 * Промежуточные математические значения этапа проверки подписи СТБ 34.101.45.
 */
struct BignVerifyTrace
{
    std::vector<uint8_t> messageHash;    // H = belt-hash(m), 32 байта
    BigInt u1;                           // u1 = (S1 + H) mod q
    BigInt u2;                           // u2 = (S0 + 2^128) mod q
    ECPoint pointV;                      // Точка V = u1 * G + u2 * Q
    std::vector<uint8_t> computedT;      // Вычисленное t (16 байт LE)
    std::vector<uint8_t> expectedS0;     // Ожидаемое S0 (16 байт LE)
    bool valid = false;
};

/**
 * Дополнительные вспомогательные функции для стандарта СТБ 34.101.45 (Bign),
 * не изменяющие исходный интерфейс bign.hpp.
 */
class BignUtils
{
public:
    static constexpr size_t SECURITY_LEVEL_BITS = 128; // l = 128 для bign-curve256v1
    static constexpr size_t SCALAR_BYTES = 32;         // 2l / 8 = 32 байта
    static constexpr size_t HASH_PART_BYTES = 16;      // l / 8 = 16 байт (S0)
    static constexpr size_t PUBLIC_KEY_BYTES = 64;     // 4l / 8 = 64 байта (Qx || Qy)
    static constexpr size_t SIGNATURE_BYTES = 48;      // 3l / 8 = 48 байт (S0 || S1)

    // Криптографически стойкая генерация случайных байт (/dev/urandom + std::random_device)
    static std::vector<uint8_t> randomBytes(size_t count);

    // Равномерная генерация случайного скаляра из [1, q-1] методом отклонения (без смещения)
    static BigInt randomScalar(const BigInt& q);

    // Алгоритм bign-genk (СТБ 34.101.45, п. 6.3.3): детерминированная/рандомизированная
    // генерация одноразового ключа k по закрытому ключу d, хешу H и опциональной строке t
    static BigInt generateEphemeralK(
        const CurveParams& curve,
        const PrivateKey& sk,
        const std::vector<uint8_t>& messageHash,
        const std::vector<uint8_t>& extraEntropy = {},
        std::vector<uint8_t>* thetaOut = nullptr);

    // Формирование подписи с сохранением промежуточных значений (использует hedged bign-genk)
    static bool signWithTrace(
        const CurveParams& curve,
        const PrivateKey& sk,
        const uint8_t* message,
        size_t message_len,
        Signature& sig,
        BignSignTrace& trace);

    // Формирование подписи с заданным k (для проверки эталонных тест-векторов СТБ 34.101.45)
    static bool signWithNonce(
        const CurveParams& curve,
        const PrivateKey& sk,
        const uint8_t* message,
        size_t message_len,
        const BigInt& fixedK,
        Signature& sig,
        BignSignTrace* trace = nullptr);

    // Проверка подписи с сохранением промежуточных значений
    static bool verifyWithTrace(
        const CurveParams& curve,
        const PublicKey& pk,
        const uint8_t* message,
        size_t message_len,
        const Signature& sig,
        BignVerifyTrace& trace);

    // Проверка согласованности ключевой пары (1 <= x < q и Y == x * G)
    static bool validateKeypair(
        const CurveParams& curve,
        const PrivateKey& sk,
        const PublicKey& pk);
};

#endif // BIGN_UTILS_HPP
