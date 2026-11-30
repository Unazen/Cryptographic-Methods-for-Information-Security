#include "bign.hpp"
#include "belt_hash.hpp"

#include <algorithm>
#include <array>
#include <random>
#include <stdexcept>
#include <string>
#include <vector>
#include <cstring>

namespace
{

// ======================================================
// 1. Работа с большими числами
// ======================================================

class Number
{
public:
    std::vector<uint32_t> v;

    Number() : v(1, 0) {}

    explicit Number(uint64_t n)
    {
        v.push_back(static_cast<uint32_t>(n));
        v.push_back(static_cast<uint32_t>(n >> 32));
        normalize();
    }

    explicit Number(const BigInt& n)
    {
        std::string h = n.toHex();

        if (h.empty())
            h = "0";

        if (h.size() > 1 && h[0] == '0')
            h.erase(0, 1);

        v.assign(1, 0);

        for (char c : h)
        {
            unsigned digit;

            if (c >= '0' && c <= '9')
                digit = c - '0';
            else if (c >= 'a' && c <= 'f')
                digit = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F')
                digit = c - 'A' + 10;
            else
                throw std::invalid_argument("Invalid BigInt");

            mulSmall(16);
            addSmall(digit);
        }

        normalize();
    }

    void normalize()
    {
        while (v.size() > 1 && v.back() == 0)
            v.pop_back();
    }

    bool zero() const
    {
        return v.size() == 1 && v[0] == 0;
    }

    int compare(const Number& b) const
    {
        if (v.size() != b.v.size())
            return v.size() < b.v.size() ? -1 : 1;

        for (size_t i = v.size(); i-- > 0;)
        {
            if (v[i] != b.v[i])
                return v[i] < b.v[i] ? -1 : 1;
        }

        return 0;
    }

    void addSmall(uint32_t x)
    {
        uint64_t carry = x;

        for (size_t i = 0; carry && i < v.size(); ++i)
        {
            uint64_t t = uint64_t(v[i]) + carry;

            v[i] = uint32_t(t);
            carry = t >> 32;
        }

        if (carry)
            v.push_back(uint32_t(carry));
    }

    void mulSmall(uint32_t x)
    {
        uint64_t carry = 0;

        for (auto& word : v)
        {
            uint64_t t = uint64_t(word) * x + carry;

            word = uint32_t(t);
            carry = t >> 32;
        }

        if (carry)
            v.push_back(uint32_t(carry));
    }

    static Number add(const Number& a, const Number& b)
    {
        Number r;

        r.v.assign(
            std::max(a.v.size(), b.v.size()) + 1,
            0
        );

        uint64_t carry = 0;

        for (size_t i = 0; i + 1 < r.v.size(); ++i)
        {
            uint64_t x = carry;

            if (i < a.v.size())
                x += a.v[i];

            if (i < b.v.size())
                x += b.v[i];

            r.v[i] = uint32_t(x);
            carry = x >> 32;
        }

        r.v.back() = uint32_t(carry);

        r.normalize();

        return r;
    }

    // Вычитание: a >= b.
    static Number sub(const Number& a, const Number& b)
    {
        if (a.compare(b) < 0)
            throw std::invalid_argument("Negative result");

        Number r;
        r.v.assign(a.v.size(), 0);

        uint64_t borrow = 0;

        for (size_t i = 0; i < a.v.size(); ++i)
        {
            uint64_t av = a.v[i];
            uint64_t bv = borrow;

            if (i < b.v.size())
                bv += b.v[i];

            r.v[i] = uint32_t(av - bv);

            borrow = av < bv ? 1 : 0;
        }

        r.normalize();

        return r;
    }

    static Number mul(const Number& a, const Number& b)
    {
        Number r;

        r.v.assign(a.v.size() + b.v.size(), 0);

        for (size_t i = 0; i < a.v.size(); ++i)
        {
            uint64_t carry = 0;

            for (size_t j = 0; j < b.v.size(); ++j)
            {
                uint64_t t =
                    uint64_t(a.v[i]) * b.v[j]
                    + r.v[i + j]
                    + carry;

                r.v[i + j] = uint32_t(t);
                carry = t >> 32;
            }

            size_t pos = i + b.v.size();

            while (carry)
            {
                if (pos == r.v.size())
                    r.v.push_back(0);

                uint64_t t =
                    uint64_t(r.v[pos]) + carry;

                r.v[pos] = uint32_t(t);
                carry = t >> 32;

                ++pos;
            }
        }

        r.normalize();

        return r;
    }

    bool bit(size_t index) const
    {
        size_t word = index / 32;

        if (word >= v.size())
            return false;

        return (v[word] >> (index % 32)) & 1;
    }

    size_t bits() const
    {
        if (zero())
            return 0;

        uint32_t x = v.back();

        size_t count = 32 * (v.size() - 1);

        while (x)
        {
            ++count;
            x >>= 1;
        }

        return count;
    }

    void shiftLeftOne()
    {
        uint64_t carry = 0;

        for (auto& word : v)
        {
            uint64_t t = (uint64_t(word) << 1) | carry;

            word = uint32_t(t);
            carry = t >> 32;
        }

        if (carry)
            v.push_back(uint32_t(carry));
    }

    void setBit(size_t index)
    {
        size_t word = index / 32;

        while (v.size() <= word)
            v.push_back(0);

        v[word] |= uint32_t(1) << (index % 32);
    }

    static Number mod(const Number& a, const Number& m)
    {
        if (m.zero())
            throw std::invalid_argument("Division by zero");

        Number r;

        for (size_t i = a.bits(); i-- > 0;)
        {
            r.shiftLeftOne();

            if (a.bit(i))
                r.addSmall(1);

            if (r.compare(m) >= 0)
                r = sub(r, m);
        }

        return r;
    }

    static Number powMod(
        Number base,
        Number exp,
        const Number& mod)
    {
        Number result(1);

        base = Number::mod(base, mod);

        while (!exp.zero())
        {
            if (exp.bit(0))
                result = Number::mod(
                    mul(result, base), mod
                );

            exp = div2(exp);

            base = Number::mod(
                mul(base, base), mod
            );
        }

        return result;
    }

    static Number div2(Number n)
    {
        uint32_t carry = 0;

        for (size_t i = n.v.size(); i-- > 0;)
        {
            uint32_t next = n.v[i] & 1;

            n.v[i] = (n.v[i] >> 1) | (carry << 31);

            carry = next;
        }

        n.normalize();

        return n;
    }

    std::string hex() const
    {
        static const char digits[] = "0123456789ABCDEF";

        Number n = *this;

        if (n.zero())
            return "0";

        std::string result;

        while (!n.zero())
        {
            uint32_t rem = 0;

            for (size_t i = n.v.size(); i-- > 0;)
            {
                uint64_t t =
                    (uint64_t(rem) << 32) | n.v[i];

                n.v[i] = uint32_t(t / 16);
                rem = uint32_t(t % 16);
            }

            result.push_back(digits[rem]);

            n.normalize();
        }

        std::reverse(result.begin(), result.end());

        return result;
    }

    BigInt toBigInt() const
    {
        return BigInt(hex());
    }

    static Number fromBytes(const uint8_t* data, size_t len)
    {
        Number r;

        for (size_t i = 0; i < len; ++i)
        {
            r.mulSmall(256);
            r.addSmall(data[i]);
        }

        return r;
    }

    std::vector<uint8_t> toBytes(size_t len) const
    {
        std::vector<uint8_t> result(len, 0);

        Number n = *this;

        for (size_t i = 0; i < len; ++i)
        {
            uint32_t rem = 0;

            for (size_t j = n.v.size(); j-- > 0;)
            {
                uint64_t t =
                    (uint64_t(rem) << 32) | n.v[j];

                n.v[j] = uint32_t(t / 256);
                rem = uint32_t(t % 256);
            }

            result[len - 1 - i] = uint8_t(rem);

            n.normalize();
        }

        if (!n.zero())
            throw std::overflow_error("Number too large");

        return result;
    }
};

// ======================================================
// 2. Модульная арифметика
// ======================================================

Number addMod(
    const Number& a,
    const Number& b,
    const Number& m)
{
    return Number::mod(Number::add(a, b), m);
}

Number subMod(
    const Number& a,
    const Number& b,
    const Number& m)
{
    Number x = Number::mod(a, m);
    Number y = Number::mod(b, m);

    if (x.compare(y) >= 0)
        return Number::sub(x, y);

    return Number::sub(m, Number::sub(y, x));
}

Number mulMod(
    const Number& a,
    const Number& b,
    const Number& m)
{
    return Number::mod(Number::mul(a, b), m);
}

// Обратный элемент для простого модуля.
// По малой теореме Ферма: a^(-1) = a^(p-2) mod p.
Number inverseMod(
    const Number& a,
    const Number& p)
{
    if (a.zero())
        throw std::invalid_argument("Inverse of zero");

    Number exponent = Number::sub(p, Number(2));

    return Number::powMod(a, exponent, p);
}

// ======================================================
// 3. Эллиптическая кривая
// ======================================================

struct Point
{
    Number x;
    Number y;
    bool infinity = true;
};

Point fromECPoint(const ECPoint& p)
{
    Point result;

    result.infinity = p.infinite;

    if (!p.infinite)
    {
        result.x = Number(p.x);
        result.y = Number(p.y);
    }

    return result;
}

ECPoint toECPoint(const Point& p)
{
    ECPoint result;

    result.infinite = p.infinity;

    if (!p.infinity)
    {
        result.x = p.x.toBigInt();
        result.y = p.y.toBigInt();
    }

    return result;
}

Point pointAdd(
    const Point& P,
    const Point& Q,
    const CurveParams& curve)
{
    if (P.infinity)
        return Q;

    if (Q.infinity)
        return P;

    Number p(curve.p);
    Number a(curve.a);

    Number lambda;

    if (P.x.compare(Q.x) == 0)
    {
        if (P.y.compare(Q.y) != 0 || P.y.zero())
            return Point();

        Number numerator = addMod(
            mulMod(Number(3), mulMod(P.x, P.x, p), p),
            a,
            p
        );

        Number denominator = mulMod(
            Number(2), P.y, p
        );

        lambda = mulMod(
            numerator,
            inverseMod(denominator, p),
            p
        );
    }
    else
    {
        Number numerator = subMod(Q.y, P.y, p);

        Number denominator = subMod(Q.x, P.x, p);

        lambda = mulMod(
            numerator,
            inverseMod(denominator, p),
            p
        );
    }

    Number x3 = subMod(
        subMod(
            mulMod(lambda, lambda, p),
            P.x,
            p
        ),
        Q.x,
        p
    );

    Number y3 = subMod(
        mulMod(
            lambda,
            subMod(P.x, x3, p),
            p
        ),
        P.y,
        p
    );

    Point result;

    result.infinity = false;
    result.x = x3;
    result.y = y3;

    return result;
}

Point pointNeg(
    const Point& P,
    const CurveParams& curve)
{
    if (P.infinity)
        return P;

    Point result = P;

    result.y = subMod(
        Number(curve.p),
        P.y,
        Number(curve.p)
    );

    return result;
}

Point pointMul(
    const Point& P,
    Number k,
    const CurveParams& curve)
{
    Point result;

    Point current = P;

    while (!k.zero())
    {
        if (k.bit(0))
            result = pointAdd(result, current, curve);

        current = pointAdd(current, current, curve);

        k = Number::div2(k);
    }

    return result;
}

bool isOnCurve(
    const Point& P,
    const CurveParams& curve)
{
    if (P.infinity)
        return true;

    Number p(curve.p);
    Number a(curve.a);
    Number b(curve.b);

    Number left = mulMod(P.y, P.y, p);

    Number right = addMod(
        addMod(
            mulMod(
                mulMod(P.x, P.x, p),
                P.x,
                p
            ),
            mulMod(a, P.x, p),
            p
        ),
        b,
        p
    );

    return left.compare(right) == 0;
}

// ======================================================
// 4. Формирование хеша подписи
// ======================================================

std::vector<uint8_t> hashMessagePoint(
    const uint8_t* message,
    size_t length,
    const Point& R,
    const CurveParams& curve)
{
    Number p(curve.p);

    size_t coordinateSize = (p.bits() + 7) / 8;

    std::vector<uint8_t> input;

    if (length > 0)
        input.insert(input.end(), message, message + length);

    auto x = R.x.toBytes(coordinateSize);
    auto y = R.y.toBytes(coordinateSize);

    input.insert(input.end(), x.begin(), x.end());
    input.insert(input.end(), y.begin(), y.end());

    return BeltHash::hash(input);
}

Number hashToNumber(
    const std::vector<uint8_t>& hash,
    const Number& q)
{
    Number value = Number::fromBytes(
        hash.data(),
        hash.size()
    );

    return Number::mod(value, q);
}

// ======================================================
// 5. Генерация случайного скаляра
// ======================================================

Number randomScalar(const Number& q)
{
    static std::random_device rd;
    static std::mt19937_64 generator(rd());

    Number max = Number::sub(q, Number(1));

    const size_t bytes = (max.bits() + 7) / 8;

    while (true)
    {
        std::vector<uint8_t> buffer(bytes);

        for (size_t i = 0; i < bytes; i += 8)
        {
            uint64_t value = generator();

            for (size_t j = 0; j < 8 && i + j < bytes; ++j)
                buffer[i + j] = uint8_t(value >> (j * 8));
        }

        Number result = Number::fromBytes(
            buffer.data(),
            buffer.size()
        );

        result = Number::mod(result, max);

        result = Number::add(result, Number(1));

        if (!result.zero() && result.compare(q) < 0)
            return result;
    }
}

// ======================================================
// 6. Сериализация
// ======================================================

void appendLength(
    std::vector<uint8_t>& out,
    uint32_t length)
{
    for (int i = 0; i < 4; ++i)
        out.push_back(uint8_t(length >> (8 * i)));
}

uint32_t readLength(
    const uint8_t* in,
    size_t len,
    size_t& offset)
{
    if (offset + 4 > len)
        throw std::invalid_argument("Invalid data");

    uint32_t result = 0;

    for (int i = 0; i < 4; ++i)
        result |= uint32_t(in[offset++]) << (8 * i);

    return result;
}

void appendNumber(
    std::vector<uint8_t>& out,
    const BigInt& value)
{
    std::string h = value.toHex();

    if (h.size() % 2)
        h = "0" + h;

    std::vector<uint8_t> bytes;

    for (size_t i = 0; i < h.size(); i += 2)
    {
        unsigned v = std::stoul(h.substr(i, 2), nullptr, 16);

        bytes.push_back(uint8_t(v));
    }

    appendLength(out, uint32_t(bytes.size()));

    out.insert(out.end(), bytes.begin(), bytes.end());
}

BigInt readNumber(
    const uint8_t* in,
    size_t len,
    size_t& offset)
{
    uint32_t n = readLength(in, len, offset);

    if (offset + n > len)
        throw std::invalid_argument("Invalid number");

    std::string hex;

    static const char digits[] = "0123456789ABCDEF";

    for (size_t i = 0; i < n; ++i)
    {
        hex.push_back(digits[in[offset + i] >> 4]);
        hex.push_back(digits[in[offset + i] & 15]);
    }

    offset += n;

    return BigInt(hex.empty() ? "0" : hex);
}

} // namespace

// ======================================================
// 7. Реализация методов интерфейса
// ======================================================

ECPoint::ECPoint(
    const BigInt& x_,
    const BigInt& y_,
    bool inf)
{
    x = x_;
    y = y_;
    infinite = inf;
}

// ======================================================
// Инициализация кривой
// ======================================================

void CurveParams::init()
{
    // ТЕСТОВАЯ кривая:
    //
    // y^2 = x^3 + 2x + 2 (mod 17)
    //
    // G = (5,1)
    // q = 19
    //
    // Она предназначена только для демонстрации
    // алгоритма, а не для реальной защиты данных.

    p = BigInt("11");
    a = BigInt("2");
    b = BigInt("2");

    G = ECPoint(
        BigInt("5"),
        BigInt("1")
    );

    q = BigInt("13");
}

// ======================================================
// PrivateKey
// ======================================================

std::vector<uint8_t> PrivateKey::to_bytes() const
{
    std::vector<uint8_t> result;

    appendNumber(result, x);

    return result;
}

PrivateKey PrivateKey::from_bytes(
    const uint8_t* in,
    size_t in_len)
{
    if (!in)
        throw std::invalid_argument("Null input");

    PrivateKey result;

    size_t offset = 0;

    result.x = readNumber(in, in_len, offset);

    if (offset != in_len)
        throw std::invalid_argument("Invalid private key");

    return result;
}

// ======================================================
// PublicKey
// ======================================================

std::vector<uint8_t> PublicKey::to_bytes() const
{
    std::vector<uint8_t> result;

    result.push_back(Y.infinite ? 1 : 0);

    appendNumber(result, Y.x);
    appendNumber(result, Y.y);

    return result;
}

PublicKey PublicKey::from_bytes(
    const uint8_t* in,
    size_t in_len)
{
    if (!in || in_len < 1)
        throw std::invalid_argument("Invalid public key");

    PublicKey result;

    result.Y.infinite = in[0] != 0;

    size_t offset = 1;

    result.Y.x = readNumber(in, in_len, offset);
    result.Y.y = readNumber(in, in_len, offset);

    if (offset != in_len)
        throw std::invalid_argument("Invalid public key");

    return result;
}

// ======================================================
// Signature
// ======================================================

std::vector<uint8_t> Signature::to_bytes() const
{
    std::vector<uint8_t> result;

    appendNumber(result, r);
    appendNumber(result, s);

    return result;
}

Signature Signature::from_bytes(
    const uint8_t* in,
    size_t in_len)
{
    if (!in)
        throw std::invalid_argument("Null input");

    Signature result;

    size_t offset = 0;

    result.r = readNumber(in, in_len, offset);
    result.s = readNumber(in, in_len, offset);

    if (offset != in_len)
        throw std::invalid_argument("Invalid signature");

    return result;
}

// ======================================================
// Генерация ключевой пары
// ======================================================

bool Bign::generate_keypair(
    const CurveParams& curve,
    PrivateKey& sk,
    PublicKey& pk)
{
    try
    {
        Number q(curve.q);

        if (q.compare(Number(2)) <= 0)
            return false;

        Point G = fromECPoint(curve.G);

        if (!isOnCurve(G, curve) || G.infinity)
            return false;

        Number x = randomScalar(q);

        Point Y = pointMul(G, x, curve);

        if (Y.infinity)
            return false;

        sk.x = x.toBigInt();
        pk.Y = toECPoint(Y);

        return true;
    }
    catch (...)
    {
        return false;
    }
}

// ======================================================
// Создание подписи
// ======================================================

bool Bign::sign(
    const CurveParams& curve,
    const PrivateKey& sk,
    const uint8_t* message,
    size_t message_len,
    Signature& sig)
{
    try
    {
        if (message_len > 0 && !message)
            return false;

        Number p(curve.p);
        Number q(curve.q);
        Number x(sk.x);

        if (x.zero() || x.compare(q) >= 0)
            return false;

        Point G = fromECPoint(curve.G);

        if (!isOnCurve(G, curve))
            return false;

        for (int attempt = 0; attempt < 100; ++attempt)
        {
            // 1. Генерируем случайное k.

            Number k = randomScalar(q);

            // 2. R = k * G.

            Point R = pointMul(G, k, curve);

            if (R.infinity)
                continue;

            // 3. r = h(m, R).

            auto hash = hashMessagePoint(
                message,
                message_len,
                R,
                curve
            );

            Number r = hashToNumber(hash, q);

            if (r.zero())
                continue;

            // 4. s = (k + x*r) mod q.

            Number xr = mulMod(x, r, q);

            Number s = addMod(k, xr, q);

            if (s.zero())
                continue;

            sig.r = r.toBigInt();
            sig.s = s.toBigInt();

            return true;
        }

        return false;
    }
    catch (...)
    {
        return false;
    }
}

// ======================================================
// Проверка подписи
// ======================================================

bool Bign::verify(
    const CurveParams& curve,
    const PublicKey& pk,
    const uint8_t* message,
    size_t message_len,
    const Signature& sig)
{
    try
    {
        if (message_len > 0 && !message)
            return false;

        Number p(curve.p);
        Number q(curve.q);

        Number r(sig.r);
        Number s(sig.s);

        // Проверяем допустимость компонентов подписи.

        if (r.zero() || r.compare(q) >= 0)
            return false;

        if (s.zero() || s.compare(q) >= 0)
            return false;

        Point G = fromECPoint(curve.G);
        Point Y = fromECPoint(pk.Y);

        if (G.infinity || Y.infinity)
            return false;

        if (!isOnCurve(G, curve) || !isOnCurve(Y, curve))
            return false;

        // 1. R' = s*G - r*Y.

        Point sG = pointMul(G, s, curve);
        Point rY = pointMul(Y, r, curve);

        Point minusRY = pointNeg(rY, curve);

        Point R = pointAdd(sG, minusRY, curve);

        if (R.infinity)
            return false;

        // 2. r' = h(m, R').

        auto hash = hashMessagePoint(
            message,
            message_len,
            R,
            curve
        );

        Number r2 = hashToNumber(hash, q);

        // 3. Проверяем r' == r.

        return r2.compare(r) == 0;
    }
    catch (...)
    {
        return false;
    }
}