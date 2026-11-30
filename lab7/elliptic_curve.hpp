#ifndef ELLIPTIC_CURVE_HPP
#define ELLIPTIC_CURVE_HPP

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "bign.hpp"

/**
 * Утилиты кодирования и декодирования больших целых чисел BigInt
 * (из лабораторной работы №2) в форматах СТБ 34.101.45 (little-endian)
 * и шестнадцатеричном представлении.
 */
class BigIntCodec
{
public:
    using Words = std::vector<uint32_t>;

    static Words toWords(const BigInt& value);
    static BigInt fromWords(const Words& words);

    static bool isZero(const BigInt& value);
    static size_t bitLength(const BigInt& value);
    static size_t bitLength(const Words& words);
    static bool getBit(const Words& words, size_t index);

    // Преобразования СТБ 34.101.45: <x>_{8*byteLen} и обратное (little-endian)
    static std::vector<uint8_t> toBytesLE(const BigInt& value, size_t byteLen);
    static BigInt fromBytesLE(const uint8_t* data, size_t len);
    static BigInt fromBytesLE(const std::vector<uint8_t>& data);

    // Big-endian преобразования и HEX-форматирование
    static std::string toFixedHex(const BigInt& value, size_t hexDigits);
    static std::string bytesToHex(const uint8_t* data, size_t len);
    static std::string bytesToHex(const std::vector<uint8_t>& data);
    static std::vector<uint8_t> hexToBytes(const std::string& hex);
};

/**
 * Арифметика в простом конечном поле F_m (для нечётного модуля m > 2)
 * на базе умножения Монтгомери с представлением в виде 32-битных слов.
 */
class PrimeField
{
public:
    using Words = BigIntCodec::Words;

    explicit PrimeField(const BigInt& modulus);

    const BigInt& modulus() const { return modBigInt_; }
    size_t bitLength() const { return bitLen_; }
    size_t byteLength() const { return (bitLen_ + 7) / 8; }

    bool isInRange(const BigInt& value) const;

    BigInt reduce(const BigInt& a) const;
    BigInt add(const BigInt& a, const BigInt& b) const;
    BigInt sub(const BigInt& a, const BigInt& b) const;
    BigInt neg(const BigInt& a) const;
    BigInt mul(const BigInt& a, const BigInt& b) const;
    BigInt sqr(const BigInt& a) const;
    BigInt pow(const BigInt& base, const BigInt& exp) const;
    BigInt inv(const BigInt& a) const;

    // Внутренние низкоуровневые операции в представлении Монтгомери
    Words toMont(const Words& a) const;
    Words fromMont(const Words& aMont) const;
    const Words& oneMont() const { return oneMont_; }

    Words addMod(const Words& a, const Words& b) const;
    Words subMod(const Words& a, const Words& b) const;
    Words negMod(const Words& a) const;
    Words montMul(const Words& aMont, const Words& bMont) const;
    Words montSqr(const Words& aMont) const;
    Words montPow(const Words& baseMont, const Words& exp) const;
    Words montInv(const Words& aMont) const;

private:
    Words reduceWords(const Words& a) const;

    BigInt modBigInt_;
    Words mod_;
    Words modMinusTwo_;
    Words oneMont_;
    Words r2_;
    uint32_t nprime_ = 0;
    size_t nWords_ = 0;
    size_t bitLen_ = 0;
};

/**
 * Операции на эллиптической кривой E_{a,b}(F_p): y^2 = x^3 + a*x + b (mod p)
 * в аффинных и проективных координатах Якоби.
 */
class EllipticCurve
{
public:
    explicit EllipticCurve(const CurveParams& params);

    const CurveParams& params() const { return params_; }
    const PrimeField& fieldP() const { return fieldP_; }
    const PrimeField& fieldQ() const { return fieldQ_; }

    bool isOnCurve(const ECPoint& point) const;
    bool isValidCurve() const;
    bool isValidPublicKey(const ECPoint& point) const;

    ECPoint negate(const ECPoint& point) const;
    ECPoint doublePoint(const ECPoint& point) const;
    ECPoint add(const ECPoint& p1, const ECPoint& p2) const;
    ECPoint multiply(const ECPoint& point, const BigInt& scalar) const;

    // Одновременное умножение k1*P + k2*Q (метод Шамира)
    ECPoint multiplyAndAdd(
        const ECPoint& p1,
        const BigInt& k1,
        const ECPoint& p2,
        const BigInt& k2) const;

private:
    struct JacobianPoint
    {
        PrimeField::Words X;
        PrimeField::Words Y;
        PrimeField::Words Z;
        bool infinite = true;
    };

    JacobianPoint toJacobian(const ECPoint& point) const;
    ECPoint toAffine(const JacobianPoint& point) const;
    JacobianPoint doubleJacobian(const JacobianPoint& p) const;
    JacobianPoint addJacobian(const JacobianPoint& p, const JacobianPoint& q) const;

    CurveParams params_;
    PrimeField fieldP_;
    PrimeField fieldQ_;
    PrimeField::Words aMont_;
    PrimeField::Words bMont_;
};

#endif // ELLIPTIC_CURVE_HPP
