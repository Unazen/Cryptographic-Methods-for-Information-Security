
#include "rsa.hpp"

#include <algorithm>
#include <random>
#include <stdexcept>
#include <string>
#include <vector>
#include <limits>

namespace
{
    using Words = std::vector<uint32_t>;

    // -------------------------------------------------
    // Работа с внутренним представлением BigInt
    // -------------------------------------------------

    void normalize(Words& a)
    {
        while (!a.empty() && a.back() == 0)
            a.pop_back();
    }

    Words fromHex(const std::string& input)
    {
        std::string s = input;

        if (s.size() >= 2 && s[0] == '0' &&
            (s[1] == 'x' || s[1] == 'X'))
            s.erase(0, 2);

        Words result;
        uint32_t word = 0;
        unsigned shift = 0;

        for (auto it = s.rbegin(); it != s.rend(); ++it)
        {
            unsigned char c = static_cast<unsigned char>(*it);

            uint32_t digit;

            if (c >= '0' && c <= '9')
                digit = c - '0';
            else if (c >= 'a' && c <= 'f')
                digit = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F')
                digit = c - 'A' + 10;
            else
                throw std::invalid_argument("Invalid hex");

            word |= digit << shift;
            shift += 4;

            if (shift == 32)
            {
                result.push_back(word);
                word = 0;
                shift = 0;
            }
        }

        if (shift)
            result.push_back(word);

        normalize(result);
        return result;
    }

    std::string toHex(const Words& input)
    {
        Words a = input;
        normalize(a);

        if (a.empty())
            return "0";

        static const char digits[] = "0123456789ABCDEF";

        std::string result;

        for (size_t i = a.size(); i-- > 0;)
        {
            for (int j = 28; j >= 0; j -= 4)
                result += digits[(a[i] >> j) & 0xF];
        }

        size_t pos = result.find_first_not_of('0');

        return pos == std::string::npos
            ? "0"
            : result.substr(pos);
    }

    Words getWords(const BigInt& a)
    {
        return fromHex(a.toHex());
    }

    BigInt makeBigInt(const Words& a)
    {
        return BigInt(toHex(a));
    }

    int compare(const Words& a, const Words& b)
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

    bool isZero(const Words& a)
    {
        return a.empty();
    }

    Words add(const Words& a, const Words& b)
    {
        Words result(std::max(a.size(), b.size()), 0);

        uint64_t carry = 0;

        for (size_t i = 0; i < result.size(); ++i)
        {
            uint64_t x = i < a.size() ? a[i] : 0;
            uint64_t y = i < b.size() ? b[i] : 0;

            uint64_t sum = x + y + carry;

            result[i] = static_cast<uint32_t>(sum);
            carry = sum >> 32;
        }

        if (carry)
            result.push_back(static_cast<uint32_t>(carry));

        normalize(result);
        return result;
    }

    Words subtract(const Words& a, const Words& b)
    {
        if (compare(a, b) < 0)
            throw std::invalid_argument("Negative subtraction");

        Words result = a;
        uint64_t borrow = 0;

        for (size_t i = 0; i < result.size(); ++i)
        {
            uint64_t x = result[i];
            uint64_t y = (i < b.size() ? b[i] : 0) + borrow;

            result[i] = static_cast<uint32_t>(x - y);
            borrow = x < y;
        }

        normalize(result);
        return result;
    }

    Words multiply(const Words& a, const Words& b)
    {
        if (a.empty() || b.empty())
            return {};

        Words result(a.size() + b.size() + 1, 0);

        for (size_t i = 0; i < a.size(); ++i)
        {
            uint64_t carry = 0;

            for (size_t j = 0; j < b.size(); ++j)
            {
                uint64_t cur =
                    static_cast<uint64_t>(a[i]) * b[j]
                    + result[i + j] + carry;

                result[i + j] = static_cast<uint32_t>(cur);
                carry = cur >> 32;
            }

            size_t k = i + b.size();

            while (carry)
            {
                uint64_t cur =
                    static_cast<uint64_t>(result[k]) + carry;

                result[k] = static_cast<uint32_t>(cur);
                carry = cur >> 32;
                ++k;
            }
        }

        normalize(result);
        return result;
    }

    Words shiftLeftOne(const Words& a)
    {
        Words result = a;
        uint64_t carry = 0;

        for (size_t i = 0; i < result.size(); ++i)
        {
            uint64_t value =
                (static_cast<uint64_t>(result[i]) << 1) | carry;

            result[i] = static_cast<uint32_t>(value);
            carry = value >> 32;
        }

        if (carry)
            result.push_back(static_cast<uint32_t>(carry));

        return result;
    }

    bool getBit(const Words& a, size_t bit)
    {
        size_t index = bit / 32;

        if (index >= a.size())
            return false;

        return ((a[index] >> (bit % 32)) & 1U) != 0;
    }

    size_t bitLength(const Words& a)
    {
        if (a.empty())
            return 0;

        uint32_t top = a.back();
        size_t bits = 0;

        while (top)
        {
            ++bits;
            top >>= 1;
        }

        return (a.size() - 1) * 32 + bits;
    }

    Words divide(
        const Words& dividend,
        const Words& divisor,
        Words* quotient = nullptr)
    {
        if (divisor.empty())
            throw std::invalid_argument("Division by zero");

        Words q;
        Words r;

        size_t bits = bitLength(dividend);

        for (size_t i = bits; i-- > 0;)
        {
            r = shiftLeftOne(r);

            if (getBit(dividend, i))
            {
                if (r.empty())
                    r.push_back(1);
                else
                    r[0] |= 1U;
            }

            if (compare(r, divisor) >= 0)
            {
                r = subtract(r, divisor);

                size_t index = i / 32;

                if (q.size() <= index)
                    q.resize(index + 1, 0);

                q[index] |= uint32_t(1) << (i % 32);
            }
        }

        normalize(q);
        normalize(r);

        if (quotient)
            *quotient = q;

        return r;
    }

    Words modulo(const Words& a, const Words& m)
    {
        return divide(a, m);
    }

    Words addSmall(Words a, uint32_t value)
    {
        uint64_t carry = value;
        size_t i = 0;

        while (carry)
        {
            if (i == a.size())
                a.push_back(0);

            uint64_t sum =
                static_cast<uint64_t>(a[i]) + carry;

            a[i] = static_cast<uint32_t>(sum);
            carry = sum >> 32;
            ++i;
        }

        return a;
    }

    Words subtractSmall(const Words& a, uint32_t value)
    {
        return subtract(a, Words{value});
    }

    Words divideSmall(Words a, uint32_t divisor)
    {
        if (!divisor)
            throw std::invalid_argument("Division by zero");

        uint64_t rem = 0;

        for (size_t i = a.size(); i-- > 0;)
        {
            uint64_t current = (rem << 32) | a[i];

            a[i] = static_cast<uint32_t>(current / divisor);
            rem = current % divisor;
        }

        normalize(a);
        return a;
    }

    Words gcd(Words a, Words b)
    {
        while (!b.empty())
        {
            Words r = modulo(a, b);
            a = b;
            b = r;
        }

        return a;
    }

    // -------------------------------------------------
    // Подписанные числа для алгоритма Евклида
    // -------------------------------------------------

    struct SignedNumber
    {
        Words value;
        bool negative = false;
    };

    void normalize(SignedNumber& a)
    {
        normalize(a.value);

        if (a.value.empty())
            a.negative = false;
    }

    SignedNumber signedAdd(
        const SignedNumber& a,
        const SignedNumber& b)
    {
        SignedNumber result;

        if (a.negative == b.negative)
        {
            result.value = add(a.value, b.value);
            result.negative = a.negative;
        }
        else if (compare(a.value, b.value) >= 0)
        {
            result.value = subtract(a.value, b.value);
            result.negative = a.negative;
        }
        else
        {
            result.value = subtract(b.value, a.value);
            result.negative = b.negative;
        }

        normalize(result);
        return result;
    }

    SignedNumber signedSubtract(
        const SignedNumber& a,
        const SignedNumber& b)
    {
        SignedNumber negativeB = b;

        if (!negativeB.value.empty())
            negativeB.negative = !negativeB.negative;

        return signedAdd(a, negativeB);
    }

    SignedNumber signedMultiply(
        const SignedNumber& a,
        const Words& b)
    {
        SignedNumber result;

        result.value = multiply(a.value, b);
        result.negative = a.negative;

        normalize(result);
        return result;
    }

    // -------------------------------------------------
    // Генератор случайных чисел
    // -------------------------------------------------

    std::mt19937_64& randomEngine()
    {
        static std::random_device rd;

        static std::mt19937_64 engine(
            (static_cast<uint64_t>(rd()) << 32) ^ rd()
        );

        return engine;
    }

    Words randomWords(size_t bits)
    {
        if (bits == 0)
            return {};

        size_t count = (bits + 31) / 32;

        Words result(count);

        for (size_t i = 0; i < count; ++i)
            result[i] = static_cast<uint32_t>(randomEngine()());

        unsigned remainder = static_cast<unsigned>(bits % 32);

        if (remainder)
            result.back() &= (uint32_t(1) << remainder) - 1;

        return result;
    }

    Words randomBelow(const Words& limit)
    {
        size_t bits = bitLength(limit);

        if (!bits)
            return {};

        Words result;

        do
        {
            result = randomWords(bits);
        }
        while (compare(result, limit) >= 0);

        return result;
    }

    Words randomInRange(const Words& minimum, const Words& maximum)
    {
        if (compare(minimum, maximum) > 0)
            throw std::invalid_argument("Invalid random range");

        Words range = subtract(maximum, minimum);
        range = addSmall(range, 1);

        return add(minimum, randomBelow(range));
    }

    // -------------------------------------------------
    // Проверка малых делителей
    // -------------------------------------------------

    bool hasSmallDivisor(const Words& n)
    {
        static const uint32_t primes[] =
        {
            2, 3, 5, 7, 11, 13, 17, 19,
            23, 29, 31, 37, 41, 43, 47
        };

        for (uint32_t p : primes)
        {
            Words divisor{p};

            if (compare(n, divisor) == 0)
                return false;

            if (modulo(n, divisor).empty())
                return true;
        }

        return false;
    }

    // -------------------------------------------------
    // Преобразование строк
    // -------------------------------------------------

    std::string bytesToHex(const uint8_t* data, size_t len)
    {
        static const char digits[] = "0123456789ABCDEF";

        std::string result;

        for (size_t i = 0; i < len; ++i)
        {
            result += digits[data[i] >> 4];
            result += digits[data[i] & 0x0F];
        }

        return result.empty() ? "0" : result;
    }

} // namespace


// =====================================================
// RSA: быстрое модульное возведение в степень
// =====================================================

std::shared_ptr<BigInt> RSA::modExp(
    const BigInt& base,
    const BigInt& exp,
    const BigInt& mod)
{
    MontgomeryCtx ctx(mod);

    return std::make_shared<BigInt>(ctx.exp(base, exp));
}


// =====================================================
// RSA: расширенный алгоритм Евклида
// =====================================================

std::shared_ptr<BigInt> RSA::modInverse(
    const BigInt& a,
    const BigInt& m)
{
    Words oldR = getWords(m);
    Words r = modulo(getWords(a), oldR);

    SignedNumber oldS;
    SignedNumber s;

    oldS.value = {};
    s.value = Words{1};

    while (!r.empty())
    {
        Words q;
        Words remainder = divide(oldR, r, &q);

        SignedNumber nextS =
            signedSubtract(oldS, signedMultiply(s, q));

        oldR = r;
        r = remainder;

        oldS = s;
        s = nextS;
    }

    if (compare(oldR, Words{1}) != 0)
        return nullptr;

    Words result = modulo(oldS.value, getWords(m));

    if (oldS.negative && !result.empty())
        result = subtract(getWords(m), result);

    return std::make_shared<BigInt>(makeBigInt(result));
}


// =====================================================
// RSA: тест Миллера - Рабина
// =====================================================

bool RSA::millerRabinTest(
    const BigInt& candidate,
    int rounds)
{
    Words n = getWords(candidate);

    if (compare(n, Words{2}) < 0)
        return false;

    if (compare(n, Words{2}) == 0 ||
        compare(n, Words{3}) == 0)
        return true;

    if ((n[0] & 1U) == 0)
        return false;

    if (hasSmallDivisor(n))
        return false;

    Words nMinusOne = subtract(n, Words{1});

    // n - 1 = d * 2^s

    Words d = nMinusOne;
    int s = 0;

    while (!d.empty() && (d[0] & 1U) == 0)
    {
        d = divideSmall(d, 2);
        ++s;
    }

    BigInt bigN = makeBigInt(n);
    BigInt bigD = makeBigInt(d);
    BigInt bigNMinusOne = makeBigInt(nMinusOne);

    Words minBase{2};
    Words maxBase = subtract(n, Words{2});

    for (int round = 0; round < rounds; ++round)
    {
        Words a = randomInRange(minBase, maxBase);

        BigInt bigA = makeBigInt(a);

        BigInt x = *modExp(bigA, bigD, bigN);

        if (x == BigInt::fromU64(1) ||
            x == bigNMinusOne)
            continue;

        bool passed = false;

        for (int j = 1; j < s; ++j)
        {
            x = BigInt::modNaive(
                BigInt::mulNaive(x, x),
                bigN
            );

            if (x == bigNMinusOne)
            {
                passed = true;
                break;
            }

            if (x == BigInt::fromU64(1))
                return false;
        }

        if (!passed)
            return false;
    }

    return true;
}


// =====================================================
// RSA: генерация простого числа
// =====================================================

std::shared_ptr<BigInt> RSA::randomPrime(size_t bits)
{
    if (bits < 3)
        return nullptr;

    while (true)
    {
        Words candidate = randomWords(bits);

        // Устанавливаем старший бит.
        size_t highestBit = bits - 1;
        candidate[highestBit / 32] |=
            uint32_t(1) << (highestBit % 32);

        // Число должно быть нечётным.
        candidate[0] |= 1U;

        BigInt number = makeBigInt(candidate);

        if (millerRabinTest(number, 40))
            return std::make_shared<BigInt>(number);
    }
}


// =====================================================
// RSA: генерация ключей
// =====================================================

bool RSA::generateKeys(
    PublicKey& pub,
    PrivateKey& priv,
    size_t bits,
    uint32_t e_value)
{
    try
    {
        if (bits < 64 || e_value < 3 || (e_value & 1U) == 0)
            return false;

        size_t pBits = bits / 2;
        size_t qBits = bits - pBits;

        BigInt e = BigInt::fromU64(e_value);

        while (true)
        {
            auto p = randomPrime(pBits);
            auto q = randomPrime(qBits);

            if (!p || !q || *p == *q)
                continue;

            Words pWords = getWords(*p);
            Words qWords = getWords(*q);

            Words pMinusOne = subtract(pWords, Words{1});
            Words qMinusOne = subtract(qWords, Words{1});

            Words nWords = multiply(pWords, qWords);

            Words phi = multiply(pMinusOne, qMinusOne);

            // Проверяем взаимную простоту e и phi.
            if (compare(gcd(getWords(e), phi), Words{1}) != 0)
                continue;

            auto d = modInverse(e, makeBigInt(phi));

            if (!d)
                continue;

            Words dp = modulo(getWords(*d), pMinusOne);
            Words dq = modulo(getWords(*d), qMinusOne);

            auto qinv = modInverse(*q, *p);

            if (!qinv)
                continue;

            auto n = std::make_shared<BigInt>(makeBigInt(nWords));

            pub.n = n;
            pub.e = std::make_shared<BigInt>(e);
            pub.bitlen = bitLength(nWords);

            priv.n = std::make_shared<BigInt>(*n);
            priv.d = d;
            priv.p = p;
            priv.q = q;
            priv.dp = std::make_shared<BigInt>(makeBigInt(dp));
            priv.dq = std::make_shared<BigInt>(makeBigInt(dq));
            priv.qinv = qinv;
            priv.bitlen = pub.bitlen;

            return true;
        }
    }
    catch (...)
    {
        return false;
    }
}


// =====================================================
// RSA: шифрование
// =====================================================

std::shared_ptr<BigInt> RSA::encrypt(
    const BigInt& m,
    const PublicKey& pub)
{
    if (!pub.n || !pub.e)
        return nullptr;

    if (m.cmp(*pub.n) >= 0)
        return nullptr;

    return modExp(m, *pub.e, *pub.n);
}


// =====================================================
// RSA: расшифрование через CRT
// =====================================================

std::shared_ptr<BigInt> RSA::decrypt(
    const BigInt& c,
    const PrivateKey& priv)
{
    if (!priv.n || !priv.d ||
        !priv.p || !priv.q ||
        !priv.dp || !priv.dq ||
        !priv.qinv)
        return nullptr;

    try
    {
        if (c.cmp(*priv.n) >= 0)
            return nullptr;

        // m1 = c^dp mod p
        BigInt m1 = *modExp(c, *priv.dp, *priv.p);

        // m2 = c^dq mod q
        BigInt m2 = *modExp(c, *priv.dq, *priv.q);

        // h = qinv * (m1 - m2) mod p

        Words p = getWords(*priv.p);
        Words m1Words = getWords(m1);
        Words m2Words = getWords(m2);

        Words difference;

        if (compare(m1Words, m2Words) >= 0)
        {
            difference = subtract(m1Words, m2Words);
        }
        else
        {
            difference = subtract(
                add(m1Words, p),
                m2Words
            );
        }

        Words h = modulo(
            multiply(getWords(*priv.qinv), difference),
            p
        );

        // m = m2 + q * h

        Words result = add(
            getWords(m2),
            multiply(getWords(*priv.q), h)
        );

        return std::make_shared<BigInt>(makeBigInt(result));
    }
    catch (...)
    {
        return nullptr;
    }
}


// =====================================================
// RSA: строка -> большое число
// =====================================================

std::shared_ptr<BigInt> RSA::strToNumber(
    const uint8_t* str,
    size_t len)
{
    if (str == nullptr && len != 0)
        return nullptr;

    try
    {
        return std::make_shared<BigInt>(
            bytesToHex(str, len)
        );
    }
    catch (...)
    {
        return nullptr;
    }
}


// =====================================================
// RSA: большое число -> строка
// =====================================================

std::vector<uint8_t> RSA::numberToStr(const BigInt& m)
{
    std::string hex = m.toHex();

    if (hex == "0")
        return {};

    if (hex.size() % 2)
        hex.insert(hex.begin(), '0');

    std::vector<uint8_t> result;

    for (size_t i = 0; i < hex.size(); i += 2)
    {
        unsigned value = std::stoul(hex.substr(i, 2), nullptr, 16);

        result.push_back(static_cast<uint8_t>(value));
    }

    return result;
}


// =====================================================
// RSA: проверка ключевой пары
// =====================================================

bool RSA::checkKeypair(
    const PublicKey& pub,
    const PrivateKey& priv)
{
    if (!pub.n || !pub.e ||
        !priv.n || !priv.d)
        return false;

    if (*pub.n != *priv.n)
        return false;

    try
    {
        BigInt test = BigInt::fromU64(12345);

        if (test.cmp(*pub.n) >= 0)
            test = BigInt::fromU64(2);

        auto encrypted = encrypt(test, pub);

        if (!encrypted)
            return false;

        auto decrypted = decrypt(*encrypted, priv);

        return decrypted && *decrypted == test;
    }
    catch (...)
    {
        return false;
    }
}
