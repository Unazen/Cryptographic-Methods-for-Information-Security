#include "elliptic_curve.hpp"

#include <algorithm>
#include <cctype>
#include <stdexcept>

namespace
{
    using Words = BigIntCodec::Words;

    void normalizeWords(Words& w)
    {
        while (!w.empty() && w.back() == 0)
            w.pop_back();
    }

    int compareWords(const Words& a, const Words& b)
    {
        if (a.size() != b.size())
            return a.size() < b.size() ? -1 : 1;

        for (size_t i = a.size(); i-- > 0;)
        {
            if (a[i] != b[i])
                return a[i] < b[i] ? -1 : 1;
        }
        return 0;
    }

    Words addRaw(const Words& a, const Words& b)
    {
        const size_t n = std::max(a.size(), b.size());
        Words res(n, 0);
        uint64_t carry = 0;

        for (size_t i = 0; i < n; ++i)
        {
            const uint64_t av = (i < a.size()) ? a[i] : 0;
            const uint64_t bv = (i < b.size()) ? b[i] : 0;
            const uint64_t sum = av + bv + carry;
            res[i] = static_cast<uint32_t>(sum);
            carry = sum >> 32;
        }

        if (carry != 0)
            res.push_back(static_cast<uint32_t>(carry));

        normalizeWords(res);
        return res;
    }

    // Вычитание без знака: требуется a >= b
    Words subRaw(const Words& a, const Words& b)
    {
        if (compareWords(a, b) < 0)
            throw std::invalid_argument("Unsigned subtraction underflow");

        Words res(a.size(), 0);
        uint64_t borrow = 0;

        for (size_t i = 0; i < a.size(); ++i)
        {
            const uint64_t av = a[i];
            const uint64_t bv = ((i < b.size()) ? b[i] : 0) + borrow;
            res[i] = static_cast<uint32_t>(av - bv);
            borrow = (av < bv) ? 1ULL : 0ULL;
        }

        normalizeWords(res);
        return res;
    }

    Words shiftLeftOne(const Words& a)
    {
        if (a.empty())
            return {};

        Words res(a.size(), 0);
        uint64_t carry = 0;
        for (size_t i = 0; i < a.size(); ++i)
        {
            const uint64_t val = (static_cast<uint64_t>(a[i]) << 1) | carry;
            res[i] = static_cast<uint32_t>(val);
            carry = val >> 32;
        }
        if (carry != 0)
            res.push_back(static_cast<uint32_t>(carry));

        return res;
    }

    uint32_t computeMontgomeryNPrime(uint32_t n0)
    {
        uint32_t inv = 1;
        for (int i = 0; i < 5; ++i)
            inv *= static_cast<uint32_t>(2U - n0 * inv);
        return static_cast<uint32_t>(0U - inv);
    }

    int hexCharValue(char c)
    {
        if (c >= '0' && c <= '9')
            return c - '0';
        if (c >= 'a' && c <= 'f')
            return c - 'a' + 10;
        if (c >= 'A' && c <= 'F')
            return c - 'A' + 10;
        return -1;
    }
} // namespace

// ============================================================================
// BigIntCodec
// ============================================================================

BigIntCodec::Words BigIntCodec::toWords(const BigInt& value)
{
    std::string hex = value.toHex();
    if (hex.empty() || hex == "0")
        return {};

    Words result;
    uint32_t word = 0;
    unsigned shift = 0;

    for (auto it = hex.rbegin(); it != hex.rend(); ++it)
    {
        const int d = hexCharValue(*it);
        if (d < 0)
            throw std::invalid_argument("Invalid hex character in BigInt");

        word |= static_cast<uint32_t>(d) << shift;
        shift += 4;
        if (shift == 32)
        {
            result.push_back(word);
            word = 0;
            shift = 0;
        }
    }

    if (shift != 0)
        result.push_back(word);

    normalizeWords(result);
    return result;
}

BigInt BigIntCodec::fromWords(const Words& words)
{
    Words norm = words;
    normalizeWords(norm);

    if (norm.empty())
        return BigInt::fromU64(0);

    static constexpr char HEX_DIGITS[] = "0123456789ABCDEF";
    std::string hex;
    hex.reserve(norm.size() * 8);

    for (size_t i = norm.size(); i-- > 0;)
    {
        const uint32_t w = norm[i];
        for (int shift = 28; shift >= 0; shift -= 4)
            hex.push_back(HEX_DIGITS[(w >> shift) & 0xFU]);
    }

    const size_t firstNonZero = hex.find_first_not_of('0');
    if (firstNonZero == std::string::npos)
        return BigInt::fromU64(0);

    return BigInt(hex.substr(firstNonZero));
}

bool BigIntCodec::isZero(const BigInt& value)
{
    return toWords(value).empty();
}

size_t BigIntCodec::bitLength(const Words& words)
{
    if (words.empty())
        return 0;

    uint32_t top = words.back();
    size_t bits = (words.size() - 1) * 32;
    while (top != 0)
    {
        ++bits;
        top >>= 1;
    }
    return bits;
}

size_t BigIntCodec::bitLength(const BigInt& value)
{
    return bitLength(toWords(value));
}

bool BigIntCodec::getBit(const Words& words, size_t index)
{
    const size_t wordIdx = index / 32;
    if (wordIdx >= words.size())
        return false;
    return ((words[wordIdx] >> (index % 32)) & 1U) != 0;
}

std::vector<uint8_t> BigIntCodec::toBytesLE(const BigInt& value, size_t byteLen)
{
    const Words words = toWords(value);
    if (bitLength(words) > byteLen * 8)
        throw std::overflow_error("BigInt exceeds target little-endian byte length");

    std::vector<uint8_t> out(byteLen, 0);
    for (size_t i = 0; i < words.size(); ++i)
    {
        const uint32_t w = words[i];
        for (size_t b = 0; b < 4; ++b)
        {
            const size_t idx = i * 4 + b;
            if (idx < byteLen)
                out[idx] = static_cast<uint8_t>((w >> (8 * b)) & 0xFFU);
        }
    }
    return out;
}

BigInt BigIntCodec::fromBytesLE(const uint8_t* data, size_t len)
{
    if (len > 0 && !data)
        throw std::invalid_argument("Null byte array in fromBytesLE");

    if (len == 0)
        return BigInt::fromU64(0);

    const size_t wordCount = (len + 3) / 4;
    Words words(wordCount, 0);
    for (size_t i = 0; i < len; ++i)
    {
        words[i / 4] |= static_cast<uint32_t>(data[i]) << (8 * (i % 4));
    }

    normalizeWords(words);
    return fromWords(words);
}

BigInt BigIntCodec::fromBytesLE(const std::vector<uint8_t>& data)
{
    return fromBytesLE(data.data(), data.size());
}

std::string BigIntCodec::toFixedHex(const BigInt& value, size_t hexDigits)
{
    std::string h = value.toHex();
    if (h.size() < hexDigits)
        h.insert(0, hexDigits - h.size(), '0');
    return h;
}

std::string BigIntCodec::bytesToHex(const uint8_t* data, size_t len)
{
    if (len > 0 && !data)
        throw std::invalid_argument("Null buffer in bytesToHex");

    static constexpr char HEX_DIGITS[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(len * 2);

    for (size_t i = 0; i < len; ++i)
    {
        out.push_back(HEX_DIGITS[(data[i] >> 4) & 0x0FU]);
        out.push_back(HEX_DIGITS[data[i] & 0x0FU]);
    }
    return out;
}

std::string BigIntCodec::bytesToHex(const std::vector<uint8_t>& data)
{
    return bytesToHex(data.data(), data.size());
}

std::vector<uint8_t> BigIntCodec::hexToBytes(const std::string& hex)
{
    std::string cleaned;
    cleaned.reserve(hex.size());

    for (char c : hex)
    {
        if (!std::isspace(static_cast<unsigned char>(c)))
            cleaned.push_back(c);
    }

    if (cleaned.size() >= 2 && cleaned[0] == '0' &&
        (cleaned[1] == 'x' || cleaned[1] == 'X'))
    {
        cleaned.erase(0, 2);
    }

    if (cleaned.empty() || (cleaned.size() % 2 != 0))
        throw std::invalid_argument("HEX string must have non-zero even length");

    std::vector<uint8_t> out;
    out.reserve(cleaned.size() / 2);

    for (size_t i = 0; i < cleaned.size(); i += 2)
    {
        const int hi = hexCharValue(cleaned[i]);
        const int lo = hexCharValue(cleaned[i + 1]);
        if (hi < 0 || lo < 0)
            throw std::invalid_argument("Invalid HEX character");

        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }

    return out;
}

// ============================================================================
// PrimeField
// ============================================================================

PrimeField::PrimeField(const BigInt& modulus)
    : modBigInt_(modulus),
      mod_(BigIntCodec::toWords(modulus))
{
    if (mod_.empty() || (mod_[0] & 1U) == 0 ||
        compareWords(mod_, Words{2}) <= 0)
    {
        throw std::invalid_argument("PrimeField requires odd modulus > 2");
    }

    nWords_ = mod_.size();
    bitLen_ = BigIntCodec::bitLength(mod_);
    nprime_ = computeMontgomeryNPrime(mod_[0]);
    modMinusTwo_ = subRaw(mod_, Words{2});

    // Вычисляем R mod m = 2^(32 * nWords_) mod m
    Words cur{1};
    const size_t totalBits = nWords_ * 32;
    for (size_t i = 0; i < totalBits; ++i)
    {
        cur = shiftLeftOne(cur);
        if (compareWords(cur, mod_) >= 0)
            cur = subRaw(cur, mod_);
    }
    oneMont_ = cur;

    // Вычисляем R^2 mod m = 2^(64 * nWords_) mod m
    for (size_t i = 0; i < totalBits; ++i)
    {
        cur = shiftLeftOne(cur);
        if (compareWords(cur, mod_) >= 0)
            cur = subRaw(cur, mod_);
    }
    r2_ = cur;
}

bool PrimeField::isInRange(const BigInt& value) const
{
    return compareWords(BigIntCodec::toWords(value), mod_) < 0;
}

PrimeField::Words PrimeField::reduceWords(const Words& a) const
{
    if (compareWords(a, mod_) < 0)
        return a;

    // Используем BigInt::modNaive из лабораторной работы №2 для общего редуцирования
    const BigInt reduced = BigInt::modNaive(BigIntCodec::fromWords(a), modBigInt_);
    return BigIntCodec::toWords(reduced);
}

PrimeField::Words PrimeField::toMont(const Words& a) const
{
    return montMul(reduceWords(a), r2_);
}

PrimeField::Words PrimeField::fromMont(const Words& aMont) const
{
    return montMul(aMont, Words{1});
}

PrimeField::Words PrimeField::addMod(const Words& a, const Words& b) const
{
    Words sum = addRaw(a, b);
    while (compareWords(sum, mod_) >= 0)
        sum = subRaw(sum, mod_);
    return sum;
}

PrimeField::Words PrimeField::subMod(const Words& a, const Words& b) const
{
    if (compareWords(a, b) >= 0)
        return subRaw(a, b);

    return subRaw(mod_, subRaw(b, a));
}

PrimeField::Words PrimeField::negMod(const Words& a) const
{
    if (a.empty())
        return {};
    return subRaw(mod_, a);
}

PrimeField::Words PrimeField::montMul(const Words& aMont, const Words& bMont) const
{
    if (aMont.empty() || bMont.empty())
        return {};

    const size_t n = nWords_;
    Words t(2 * n + 2, 0);

    // 1. Произведение t = aMont * bMont
    for (size_t i = 0; i < aMont.size(); ++i)
    {
        uint64_t carry = 0;
        const uint64_t ai = aMont[i];
        for (size_t j = 0; j < bMont.size(); ++j)
        {
            const uint64_t cur = ai * bMont[j] + t[i + j] + carry;
            t[i + j] = static_cast<uint32_t>(cur);
            carry = cur >> 32;
        }
        size_t k = i + bMont.size();
        while (carry != 0)
        {
            const uint64_t cur = static_cast<uint64_t>(t[k]) + carry;
            t[k] = static_cast<uint32_t>(cur);
            carry = cur >> 32;
            ++k;
        }
    }

    // 2. Редукция Монтгомери REDC: (t + u * m) / R
    for (size_t i = 0; i < n; ++i)
    {
        const uint32_t u = static_cast<uint32_t>(t[i] * nprime_);
        uint64_t carry = 0;
        for (size_t j = 0; j < n; ++j)
        {
            const uint64_t cur = static_cast<uint64_t>(u) * mod_[j] + t[i + j] + carry;
            t[i + j] = static_cast<uint32_t>(cur);
            carry = cur >> 32;
        }
        size_t k = i + n;
        while (carry != 0)
        {
            const uint64_t cur = static_cast<uint64_t>(t[k]) + carry;
            t[k] = static_cast<uint32_t>(cur);
            carry = cur >> 32;
            ++k;
        }
    }

    Words result(t.begin() + static_cast<std::ptrdiff_t>(n), t.end());
    normalizeWords(result);

    while (compareWords(result, mod_) >= 0)
        result = subRaw(result, mod_);

    return result;
}

PrimeField::Words PrimeField::montSqr(const Words& aMont) const
{
    return montMul(aMont, aMont);
}

PrimeField::Words PrimeField::montPow(const Words& baseMont, const Words& exp) const
{
    Words result = oneMont_;
    Words current = baseMont;
    const size_t bits = BigIntCodec::bitLength(exp);

    for (size_t i = 0; i < bits; ++i)
    {
        if (BigIntCodec::getBit(exp, i))
            result = montMul(result, current);
        if (i + 1 < bits)
            current = montSqr(current);
    }

    return result;
}

PrimeField::Words PrimeField::montInv(const Words& aMont) const
{
    if (aMont.empty())
        throw std::invalid_argument("Modular inverse of zero does not exist");

    // Малая теорема Ферма для простого модуля: a^(-1) = a^(m-2) mod m
    Words invMont = montPow(aMont, modMinusTwo_);

    // Контрольная проверка обратимости: a * a^(-1) == 1 (mod m)
    if (montMul(aMont, invMont) != oneMont_)
        throw std::invalid_argument("Element is not invertible modulo m");

    return invMont;
}

BigInt PrimeField::reduce(const BigInt& a) const
{
    return BigIntCodec::fromWords(reduceWords(BigIntCodec::toWords(a)));
}

BigInt PrimeField::add(const BigInt& a, const BigInt& b) const
{
    const Words aw = reduceWords(BigIntCodec::toWords(a));
    const Words bw = reduceWords(BigIntCodec::toWords(b));
    return BigIntCodec::fromWords(addMod(aw, bw));
}

BigInt PrimeField::sub(const BigInt& a, const BigInt& b) const
{
    const Words aw = reduceWords(BigIntCodec::toWords(a));
    const Words bw = reduceWords(BigIntCodec::toWords(b));
    return BigIntCodec::fromWords(subMod(aw, bw));
}

BigInt PrimeField::neg(const BigInt& a) const
{
    const Words aw = reduceWords(BigIntCodec::toWords(a));
    return BigIntCodec::fromWords(negMod(aw));
}

BigInt PrimeField::mul(const BigInt& a, const BigInt& b) const
{
    const Words am = toMont(BigIntCodec::toWords(a));
    const Words bm = toMont(BigIntCodec::toWords(b));
    return BigIntCodec::fromWords(fromMont(montMul(am, bm)));
}

BigInt PrimeField::sqr(const BigInt& a) const
{
    const Words am = toMont(BigIntCodec::toWords(a));
    return BigIntCodec::fromWords(fromMont(montSqr(am)));
}

BigInt PrimeField::pow(const BigInt& base, const BigInt& exp) const
{
    const Words bm = toMont(BigIntCodec::toWords(base));
    const Words ew = BigIntCodec::toWords(exp);
    return BigIntCodec::fromWords(fromMont(montPow(bm, ew)));
}

BigInt PrimeField::inv(const BigInt& a) const
{
    const Words am = toMont(BigIntCodec::toWords(a));
    return BigIntCodec::fromWords(fromMont(montInv(am)));
}

// ============================================================================
// EllipticCurve
// ============================================================================

EllipticCurve::EllipticCurve(const CurveParams& params)
    : params_(params),
      fieldP_(params.p),
      fieldQ_(params.q),
      aMont_(fieldP_.toMont(BigIntCodec::toWords(params.a))),
      bMont_(fieldP_.toMont(BigIntCodec::toWords(params.b)))
{
}

bool EllipticCurve::isOnCurve(const ECPoint& point) const
{
    if (point.infinite)
        return true;

    if (!fieldP_.isInRange(point.x) || !fieldP_.isInRange(point.y))
        return false;

    const Words xm = fieldP_.toMont(BigIntCodec::toWords(point.x));
    const Words ym = fieldP_.toMont(BigIntCodec::toWords(point.y));

    const Words lhs = fieldP_.montSqr(ym);
    const Words x2 = fieldP_.montSqr(xm);
    const Words x3 = fieldP_.montMul(x2, xm);
    const Words ax = fieldP_.montMul(aMont_, xm);
    const Words rhs = fieldP_.addMod(fieldP_.addMod(x3, ax), bMont_);

    return lhs == rhs;
}

bool EllipticCurve::isValidCurve() const
{
    try
    {
        if (params_.p.cmp(BigInt::fromU64(3)) <= 0)
            return false;

        if (!fieldP_.isInRange(params_.a) || !fieldP_.isInRange(params_.b))
            return false;

        // Проверка несингулярности: 4*a^3 + 27*b^2 != 0 (mod p)
        const Words a2 = fieldP_.montSqr(aMont_);
        const Words a3 = fieldP_.montMul(a2, aMont_);
        const Words twoA3 = fieldP_.addMod(a3, a3);
        const Words fourA3 = fieldP_.addMod(twoA3, twoA3);

        const Words b2 = fieldP_.montSqr(bMont_);
        const Words c27 = fieldP_.toMont(Words{27});
        const Words twentySevenB2 = fieldP_.montMul(c27, b2);

        const Words disc = fieldP_.addMod(fourA3, twentySevenB2);
        if (disc.empty())
            return false;

        if (params_.G.infinite || !isOnCurve(params_.G))
            return false;

        // Проверка порядка базовой точки: q * G == O
        const ECPoint qG = multiply(params_.G, params_.q);
        return qG.infinite;
    }
    catch (...)
    {
        return false;
    }
}

bool EllipticCurve::isValidPublicKey(const ECPoint& point) const
{
    if (point.infinite || !isOnCurve(point))
        return false;

    // Проверка принадлежности подгруппе порядка q: q * Q == O
    const ECPoint qQ = multiply(point, params_.q);
    return qQ.infinite;
}

ECPoint EllipticCurve::negate(const ECPoint& point) const
{
    if (point.infinite)
        return point;

    if (!fieldP_.isInRange(point.x) || !fieldP_.isInRange(point.y))
        throw std::invalid_argument("Point coordinates out of field range");

    return ECPoint(point.x, fieldP_.neg(point.y), false);
}

EllipticCurve::JacobianPoint EllipticCurve::toJacobian(const ECPoint& point) const
{
    JacobianPoint jp;
    if (point.infinite)
    {
        jp.infinite = true;
        return jp;
    }

    jp.X = fieldP_.toMont(BigIntCodec::toWords(point.x));
    jp.Y = fieldP_.toMont(BigIntCodec::toWords(point.y));
    jp.Z = fieldP_.oneMont();
    jp.infinite = false;
    return jp;
}

ECPoint EllipticCurve::toAffine(const JacobianPoint& point) const
{
    if (point.infinite || point.Z.empty())
        return ECPoint(BigInt::fromU64(0), BigInt::fromU64(0), true);

    const Words zInv = fieldP_.montInv(point.Z);
    const Words zInv2 = fieldP_.montSqr(zInv);
    const Words zInv3 = fieldP_.montMul(zInv2, zInv);

    const Words x = fieldP_.fromMont(fieldP_.montMul(point.X, zInv2));
    const Words y = fieldP_.fromMont(fieldP_.montMul(point.Y, zInv3));

    return ECPoint(BigIntCodec::fromWords(x), BigIntCodec::fromWords(y), false);
}

EllipticCurve::JacobianPoint EllipticCurve::doubleJacobian(const JacobianPoint& p) const
{
    if (p.infinite || p.Z.empty() || p.Y.empty())
        return JacobianPoint{};

    const Words A = fieldP_.montSqr(p.Y);            // Y^2
    const Words XA = fieldP_.montMul(p.X, A);        // X*Y^2
    const Words twoXA = fieldP_.addMod(XA, XA);      // 2*X*Y^2
    const Words B = fieldP_.addMod(twoXA, twoXA);    // 4*X*Y^2

    const Words A2 = fieldP_.montSqr(A);             // Y^4
    const Words twoA2 = fieldP_.addMod(A2, A2);      // 2*Y^4
    const Words fourA2 = fieldP_.addMod(twoA2, twoA2);
    const Words C = fieldP_.addMod(fourA2, fourA2);  // 8*Y^4

    const Words X2 = fieldP_.montSqr(p.X);           // X^2
    const Words threeX2 = fieldP_.addMod(fieldP_.addMod(X2, X2), X2);
    const Words Z2 = fieldP_.montSqr(p.Z);           // Z^2
    const Words Z4 = fieldP_.montSqr(Z2);            // Z^4
    const Words D = fieldP_.addMod(threeX2, fieldP_.montMul(aMont_, Z4));

    const Words D2 = fieldP_.montSqr(D);
    const Words twoB = fieldP_.addMod(B, B);
    const Words X3 = fieldP_.subMod(D2, twoB);
    const Words Y3 = fieldP_.subMod(fieldP_.montMul(D, fieldP_.subMod(B, X3)), C);
    const Words YZ = fieldP_.montMul(p.Y, p.Z);
    const Words Z3 = fieldP_.addMod(YZ, YZ);

    JacobianPoint res;
    res.X = X3;
    res.Y = Y3;
    res.Z = Z3;
    res.infinite = false;
    return res;
}

EllipticCurve::JacobianPoint EllipticCurve::addJacobian(
    const JacobianPoint& p,
    const JacobianPoint& q) const
{
    if (p.infinite || p.Z.empty())
        return q;
    if (q.infinite || q.Z.empty())
        return p;

    const Words Z1Z1 = fieldP_.montSqr(p.Z);
    const Words Z2Z2 = fieldP_.montSqr(q.Z);

    const Words U1 = fieldP_.montMul(p.X, Z2Z2);
    const Words U2 = fieldP_.montMul(q.X, Z1Z1);

    const Words S1 = fieldP_.montMul(p.Y, fieldP_.montMul(q.Z, Z2Z2));
    const Words S2 = fieldP_.montMul(q.Y, fieldP_.montMul(p.Z, Z1Z1));

    if (U1 == U2)
    {
        if (S1 == S2)
            return doubleJacobian(p);
        return JacobianPoint{};
    }

    const Words H = fieldP_.subMod(U2, U1);
    const Words R = fieldP_.subMod(S2, S1);
    const Words H2 = fieldP_.montSqr(H);
    const Words H3 = fieldP_.montMul(H2, H);
    const Words U1H2 = fieldP_.montMul(U1, H2);

    const Words R2 = fieldP_.montSqr(R);
    const Words twoU1H2 = fieldP_.addMod(U1H2, U1H2);
    const Words X3 = fieldP_.subMod(fieldP_.subMod(R2, H3), twoU1H2);
    const Words Y3 = fieldP_.subMod(
        fieldP_.montMul(R, fieldP_.subMod(U1H2, X3)),
        fieldP_.montMul(S1, H3));
    const Words Z3 = fieldP_.montMul(H, fieldP_.montMul(p.Z, q.Z));

    JacobianPoint res;
    res.X = X3;
    res.Y = Y3;
    res.Z = Z3;
    res.infinite = false;
    return res;
}

ECPoint EllipticCurve::doublePoint(const ECPoint& point) const
{
    if (point.infinite)
        return point;
    return toAffine(doubleJacobian(toJacobian(point)));
}

ECPoint EllipticCurve::add(const ECPoint& p1, const ECPoint& p2) const
{
    if (p1.infinite)
        return p2;
    if (p2.infinite)
        return p1;
    return toAffine(addJacobian(toJacobian(p1), toJacobian(p2)));
}

ECPoint EllipticCurve::multiply(const ECPoint& point, const BigInt& scalar) const
{
    if (point.infinite)
        return ECPoint(BigInt::fromU64(0), BigInt::fromU64(0), true);

    const Words kWords = BigIntCodec::toWords(scalar);
    const size_t bits = BigIntCodec::bitLength(kWords);
    if (bits == 0)
        return ECPoint(BigInt::fromU64(0), BigInt::fromU64(0), true);

    const JacobianPoint base = toJacobian(point);
    JacobianPoint acc;

    for (size_t i = bits; i-- > 0;)
    {
        if (!acc.infinite)
            acc = doubleJacobian(acc);
        if (BigIntCodec::getBit(kWords, i))
            acc = addJacobian(acc, base);
    }

    return toAffine(acc);
}

ECPoint EllipticCurve::multiplyAndAdd(
    const ECPoint& p1,
    const BigInt& k1,
    const ECPoint& p2,
    const BigInt& k2) const
{
    const Words w1 = BigIntCodec::toWords(k1);
    const Words w2 = BigIntCodec::toWords(k2);
    const size_t bits = std::max(BigIntCodec::bitLength(w1), BigIntCodec::bitLength(w2));

    if (bits == 0)
        return ECPoint(BigInt::fromU64(0), BigInt::fromU64(0), true);

    const JacobianPoint jp = toJacobian(p1);
    const JacobianPoint jq = toJacobian(p2);
    const JacobianPoint jpq = addJacobian(jp, jq);
    JacobianPoint acc;

    for (size_t i = bits; i-- > 0;)
    {
        if (!acc.infinite)
            acc = doubleJacobian(acc);

        const bool b1 = BigIntCodec::getBit(w1, i);
        const bool b2 = BigIntCodec::getBit(w2, i);

        if (b1 && b2)
            acc = addJacobian(acc, jpq);
        else if (b1)
            acc = addJacobian(acc, jp);
        else if (b2)
            acc = addJacobian(acc, jq);
    }

    return toAffine(acc);
}
