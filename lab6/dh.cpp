#include "dh.hpp"

#include <cctype>
#include <iterator>

#include <iostream>
#include <iomanip>
#include <sstream>
#include <random>
#include <stdexcept>
#include <algorithm>
#include <array>
#include <cstring>

namespace
{
	std::mt19937_64 &rng()
	{
		static std::random_device rd;
		static std::mt19937_64 gen(rd());
		return gen;
	}

	int hexValue(char c)
	{
		if (c >= '0' && c <= '9')
			return c - '0';
		if (c >= 'a' && c <= 'f')
			return c - 'a' + 10;
		if (c >= 'A' && c <= 'F')
			return c - 'A' + 10;
		return -1;
	}

	std::string normalizeHex(std::string s)
	{
		while (s.size() > 1 && s[0] == '0')
			s.erase(s.begin());

		if (s.empty())
			return "0";

		for (char &c : s)
			c = static_cast<char>(std::toupper(
				static_cast<unsigned char>(c)));

		return s;
	}

	std::string addSmall(std::string s, unsigned int value)
	{
		s = normalizeHex(s);

		int carry = static_cast<int>(value);

		for (int i = static_cast<int>(s.size()) - 1;
			 i >= 0 && carry > 0; --i)
		{
			int v = hexValue(s[i]) + carry;
			s[i] = "0123456789ABCDEF"[v & 15];
			carry = v >> 4;
		}

		while (carry > 0)
		{
			s.insert(s.begin(), "0123456789ABCDEF"[carry & 15]);
			carry >>= 4;
		}

		return normalizeHex(s);
	}

	std::string subtractSmall(std::string s, unsigned int value)
	{
		s = normalizeHex(s);

		int borrow = static_cast<int>(value);

		for (int i = static_cast<int>(s.size()) - 1;
			 i >= 0 && borrow > 0; --i)
		{
			int v = hexValue(s[i]) - (borrow & 15);
			borrow >>= 4;

			if (v < 0)
			{
				v += 16;
				++borrow;
			}

			s[i] = "0123456789ABCDEF"[v];
		}

		if (borrow != 0)
			throw std::runtime_error("Hex subtraction underflow");

		return normalizeHex(s);
	}

	std::string shiftRight(std::string s)
	{
		s = normalizeHex(s);

		int carry = 0;

		for (char &c : s)
		{
			int v = hexValue(c) + carry * 16;
			c = "0123456789ABCDEF"[v / 2];
			carry = v % 2;
		}

		return normalizeHex(s);
	}

	std::string randomHex(size_t bits)
	{
		static constexpr char digits[] = "0123456789ABCDEF";

		size_t count = (bits + 3) / 4;

		std::string result(count, '0');

		for (char &c : result)
			c = digits[rng()() & 15];

		// Устанавливаем старший бит.
		int firstBits = static_cast<int>(bits % 4);

		if (firstBits == 0)
			firstBits = 4;

		int minDigit = 1 << (firstBits - 1);

		result[0] = digits[minDigit + (hexValue(result[0]) %
									   minDigit)];

		return result;
	}

	BigInt makeNumber(const std::string &hex)
	{
		return BigInt(normalizeHex(hex));
	}

	bool isSmallPrime(uint32_t n)
	{
		if (n < 2)
			return false;

		for (uint32_t i = 2; i * i <= n; ++i)
		{
			if (n % i == 0)
				return false;
		}

		return true;
	}

	// Тест Миллера - Рабина.
	bool millerRabin(const BigInt &n, int rounds = 40)
	{
		static const uint32_t smallPrimes[] = {
			2, 3, 5, 7, 11, 13, 17, 19,
			23, 29, 31, 37, 41, 43, 47};

		for (uint32_t p : smallPrimes)
		{
			BigInt bp = BigInt::fromU64(p);

			if (n == bp)
				return true;

			if (BigInt::modNaive(n, bp) ==
				BigInt::fromU64(0))
				return false;
		}

		std::string nh = normalizeHex(n.toHex());

		std::string dHex = subtractSmall(nh, 1);

		size_t r = 0;

		while ((hexValue(dHex.back()) & 1) == 0)
		{
			dHex = shiftRight(dHex);
			++r;
		}

		BigInt d = makeNumber(dHex);
		BigInt nMinusOne = makeNumber(subtractSmall(nh, 1));
		BigInt nMinusTwo = makeNumber(subtractSmall(nh, 2));
		MontgomeryCtx montgomery(n);

		for (int i = 0; i < rounds; ++i)
		{
			// Случайное основание a в диапазоне [2, n-2].
			BigInt a;

			do
			{
				a = makeNumber(randomHex(nh.size() * 4));
				a = BigInt::modNaive(a, nMinusTwo);
			} while (a.cmp(BigInt::fromU64(2)) < 0);

			a = makeNumber(addSmall(a.toHex(), 2));

			BigInt x = montgomery.exp(a, d);

			if (x == BigInt::fromU64(1) ||
				x == nMinusOne)
				continue;

			bool witness = true;

			for (size_t j = 1; j < r; ++j)
			{
				x = BigInt::modNaive(
					BigInt::mulNaive(x, x), n);

				if (x == nMinusOne)
				{
					witness = false;
					break;
				}

				if (x == BigInt::fromU64(1))
					return false;
			}

			if (witness)
				return false;
		}

		return true;
	}

	BigInt generatePrime(size_t bits)
	{
		if (bits < 16)
			throw std::invalid_argument(
				"Prime size must be at least 16 bits");

		while (true)
		{
			std::string candidate = randomHex(bits);

			// Последний бит должен быть равен 1.
			if ((hexValue(candidate.back()) & 1) == 0)
				candidate.back() = 'B';

			BigInt n = makeNumber(candidate);

			if (millerRabin(n))
				return n;
		}
	}

	// Безопасное простое число p = 2q + 1.
	BigInt generateSafePrime(size_t bits)
	{
		while (true)
		{
			BigInt q = generatePrime(bits - 1);

			std::string pHex = addSmall(
				addSmall(q.toHex(), 0), 0);

			// p = 2*q + 1.
			std::string doubled;

			int carry = 0;

			for (int i = static_cast<int>(pHex.size()) - 1;
				 i >= 0; --i)
			{
				int v = hexValue(pHex[i]) * 2 + carry;
				doubled.insert(doubled.begin(),
							   "0123456789ABCDEF"[v & 15]);
				carry = v >> 4;
			}

			if (carry)
				doubled.insert(doubled.begin(),
							   "0123456789ABCDEF"[carry]);

			doubled = addSmall(doubled, 1);

			BigInt p = makeNumber(doubled);

			if (p.toHex().size() * 4 < bits)
				continue;

			if (millerRabin(p))
				return p;
		}
	}

	// Вычисление генератора подгруппы порядка q.
	BigInt generateGenerator(const BigInt &p)
	{
		BigInt q = makeNumber(
			shiftRight(subtractSmall(p.toHex(), 1)));

		BigInt pMinusTwo = makeNumber(
			subtractSmall(p.toHex(), 2));
		MontgomeryCtx montgomery(p);

		while (true)
		{
			BigInt h = makeNumber(
				randomHex(p.toHex().size() * 4));

			h = BigInt::modNaive(h, pMinusTwo);

			h = makeNumber(addSmall(h.toHex(), 2));

			BigInt g = BigInt::modNaive(
				BigInt::mulNaive(h, h), p);

			if (g != BigInt::fromU64(1) &&
				montgomery.exp(g, q) ==
					BigInt::fromU64(1))
				return g;
		}
	}

	// Преобразование BigInt в байты.
	std::vector<uint8_t> toBytes(const BigInt &value)
	{
		std::string hex = normalizeHex(value.toHex());

		if (hex.size() % 2)
			hex.insert(hex.begin(), '0');

		std::vector<uint8_t> result;

		for (size_t i = 0; i < hex.size(); i += 2)
		{
			result.push_back(static_cast<uint8_t>(
				hexValue(hex[i]) * 16 +
				hexValue(hex[i + 1])));
		}

		return result;
	}

	// SHA-256 для получения ключевого материала.
	class SHA256
	{
	private:
		static constexpr uint32_t K[64] = {
			0x428a2f98, 0x71374491, 0xb5c0fbcf,
			0xe9b5dba5, 0x3956c25b, 0x59f111f1,
			0x923f82a4, 0xab1c5ed5, 0xd807aa98,
			0x12835b01, 0x243185be, 0x550c7dc3,
			0x72be5d74, 0x80deb1fe, 0x9bdc06a7,
			0xc19bf174, 0xe49b69c1, 0xefbe4786,
			0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
			0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
			0x983e5152, 0xa831c66d, 0xb00327c8,
			0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
			0x06ca6351, 0x14292967, 0x27b70a85,
			0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
			0x650a7354, 0x766a0abb, 0x81c2c92e,
			0x92722c85, 0xa2bfe8a1, 0xa81a664b,
			0xc24b8b70, 0xc76c51a3, 0xd192e819,
			0xd6990624, 0xf40e3585, 0x106aa070,
			0x19a4c116, 0x1e376c08, 0x2748774c,
			0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
			0x5b9cca4f, 0x682e6ff3, 0x748f82ee,
			0x78a5636f, 0x84c87814, 0x8cc70208,
			0x90befffa, 0xa4506ceb, 0xbef9a3f7,
			0xc67178f2};

		static uint32_t rotr(uint32_t x, int n)
		{
			return (x >> n) | (x << (32 - n));
		}

		static void transform(
			std::array<uint32_t, 8> &h,
			const uint8_t *block)
		{
			uint32_t w[64]{};

			for (int i = 0; i < 16; ++i)
			{
				w[i] =
					(uint32_t(block[i * 4]) << 24) |
					(uint32_t(block[i * 4 + 1]) << 16) |
					(uint32_t(block[i * 4 + 2]) << 8) |
					uint32_t(block[i * 4 + 3]);
			}

			for (int i = 16; i < 64; ++i)
			{
				uint32_t s0 = rotr(w[i - 15], 7) ^
							  rotr(w[i - 15], 18) ^
							  (w[i - 15] >> 3);

				uint32_t s1 = rotr(w[i - 2], 17) ^
							  rotr(w[i - 2], 19) ^
							  (w[i - 2] >> 10);

				w[i] = w[i - 16] + s0 +
					   w[i - 7] + s1;
			}

			uint32_t a = h[0], b = h[1];
			uint32_t c = h[2], d = h[3];
			uint32_t e = h[4], f = h[5];
			uint32_t g = h[6], hh = h[7];

			for (int i = 0; i < 64; ++i)
			{
				uint32_t S1 = rotr(e, 6) ^
							  rotr(e, 11) ^
							  rotr(e, 25);

				uint32_t ch = (e & f) ^ (~e & g);

				uint32_t t1 = hh + S1 + ch +
							  K[i] + w[i];

				uint32_t S0 = rotr(a, 2) ^
							  rotr(a, 13) ^
							  rotr(a, 22);

				uint32_t maj = (a & b) ^
							   (a & c) ^
							   (b & c);

				uint32_t t2 = S0 + maj;

				hh = g;
				g = f;
				f = e;
				e = d + t1;
				d = c;
				c = b;
				b = a;
				a = t1 + t2;
			}

			h[0] += a;
			h[1] += b;
			h[2] += c;
			h[3] += d;
			h[4] += e;
			h[5] += f;
			h[6] += g;
			h[7] += hh;
		}

	public:
		static std::array<uint8_t, 32> hash(
			const uint8_t *data, size_t len)
		{
			std::array<uint32_t, 8> h = {
				0x6a09e667, 0xbb67ae85,
				0x3c6ef372, 0xa54ff53a,
				0x510e527f, 0x9b05688c,
				0x1f83d9ab, 0x5be0cd19};

			std::vector<uint8_t> msg(data, data + len);

			uint64_t bitLength = uint64_t(len) * 8;

			msg.push_back(0x80);

			while (msg.size() % 64 != 56)
				msg.push_back(0);

			for (int i = 7; i >= 0; --i)
				msg.push_back(
					static_cast<uint8_t>(bitLength >> (i * 8)));

			for (size_t i = 0; i < msg.size(); i += 64)
				transform(h, msg.data() + i);

			std::array<uint8_t, 32> result{};

			for (int i = 0; i < 8; ++i)
			{
				result[i * 4] = h[i] >> 24;
				result[i * 4 + 1] = h[i] >> 16;
				result[i * 4 + 2] = h[i] >> 8;
				result[i * 4 + 3] = h[i];
			}

			return result;
		}
	};

	constexpr uint32_t SHA256::K[64];
}

// =====================================================
// PARAMS
// =====================================================

DiffieHellman::Params::Params(
	std::shared_ptr<BigInt> prime,
	std::shared_ptr<BigInt> generator)
	: p(std::move(prime)),
	  g(std::move(generator))
{
	if (!p || !g)
		throw std::invalid_argument("Invalid parameters");

	bitlen = p->toHex().size() * 4;
}

std::shared_ptr<DiffieHellman::Params>
DiffieHellman::Params::generate(size_t bits, bool safe_prime)
{
	if (bits < 16)
		throw std::invalid_argument("Minimum size: 16 bits");

	BigInt prime = safe_prime
					   ? generateSafePrime(bits)
					   : generatePrime(bits);

	BigInt generator = generateGenerator(prime);

	return std::make_shared<Params>(
		std::make_shared<BigInt>(prime),
		std::make_shared<BigInt>(generator));
}

// =====================================================
// PRIVATE KEY
// =====================================================

std::shared_ptr<DiffieHellman::PrivateKey>
DiffieHellman::PrivateKey::generate(const Params &params)
{
	if (!params.p || !params.g)
		throw std::invalid_argument("Parameters not initialized");

	// Для безопасного простого p = 2q + 1
	// секрет выбирается из диапазона [2, q-1].
	BigInt q = makeNumber(
		shiftRight(subtractSmall(params.p->toHex(), 1)));

	BigInt max = makeNumber(
		subtractSmall(q.toHex(), 1));

	auto result = std::make_shared<PrivateKey>();

	result->x = DiffieHellman::randomInRange(
		BigInt::fromU64(2), max);

	result->bitlen = result->x->toHex().size() * 4;

	return result;
}

// =====================================================
// PUBLIC KEY
// =====================================================

DiffieHellman::PublicKey::PublicKey(
	std::shared_ptr<BigInt> val)
	: Y(std::move(val))
{
}

std::shared_ptr<DiffieHellman::PublicKey>
DiffieHellman::PublicKey::compute(
	const Params &params,
	const PrivateKey &priv)
{
	if (!params.p || !params.g || !priv.x)
		throw std::invalid_argument("Invalid DH data");

	// Y = g^x mod p
	BigInt result = MontgomeryCtx(*params.p).exp(
		*params.g, *priv.x);

	return std::make_shared<PublicKey>(
		std::make_shared<BigInt>(result));
}

// =====================================================
// SHARED SECRET
// =====================================================

std::shared_ptr<BigInt>
DiffieHellman::computeSharedSecret(
	const Params &params,
	const PrivateKey &priv,
	const PublicKey &other_pub)
{
	if (!params.p || !params.g ||
		!priv.x || !other_pub.Y)
		throw std::invalid_argument("Invalid DH keys");

	BigInt one = BigInt::fromU64(1);

	BigInt pMinusOne = makeNumber(
		subtractSmall(params.p->toHex(), 1));

	// Проверяем диапазон открытого ключа.
	if (other_pub.Y->cmp(one) <= 0 ||
		other_pub.Y->cmp(pMinusOne) >= 0)
	{
		throw std::invalid_argument(
			"Invalid public key range");
	}

	// Проверяем принадлежность подгруппе порядка q.
	BigInt q = makeNumber(
		shiftRight(pMinusOne.toHex()));

	if (MontgomeryCtx(*params.p).exp(
			*other_pub.Y, q) != one)
	{
		throw std::invalid_argument(
			"Public key does not belong to subgroup");
	}

	// s = Y_other^x mod p
	BigInt secret = MontgomeryCtx(*params.p).exp(
		*other_pub.Y, *priv.x);

	return std::make_shared<BigInt>(secret);
}

// =====================================================
// CONVERT SHARED SECRET TO BYTES
// =====================================================

std::vector<uint8_t>
DiffieHellman::sharedSecretToBytes(
	const BigInt &shared_secret)
{
	return toBytes(shared_secret);
}

// =====================================================
// DERIVE 256-BIT BELT KEY
// =====================================================

bool DiffieHellman::deriveKey(
	const BigInt &shared_secret,
	uint8_t *out,
	size_t out_len)
{
	if (!out || out_len == 0)
		return false;

	std::vector<uint8_t> secret =
		sharedSecretToBytes(shared_secret);

	// Добавляем контекст протокола.
	static const uint8_t label[] = {
		'D', 'H', '-', 'B', 'E', 'L', 'T', '-', 'K', 'D', 'F'};

	std::vector<uint8_t> input(
		secret.begin(), secret.end());

	input.insert(input.end(),
				 std::begin(label), std::end(label));

	size_t offset = 0;
	uint32_t counter = 1;

	while (offset < out_len)
	{
		std::vector<uint8_t> block = input;

		block.push_back(counter >> 24);
		block.push_back(counter >> 16);
		block.push_back(counter >> 8);
		block.push_back(counter);

		auto digest = SHA256::hash(
			block.data(), block.size());

		size_t amount = std::min(
			digest.size(), out_len - offset);

		std::memcpy(out + offset,
					digest.data(), amount);

		offset += amount;
		++counter;
	}

	return true;
}

// =====================================================
// RANDOM RANGE
// =====================================================

std::shared_ptr<BigInt>
DiffieHellman::randomInRange(
	const BigInt &min,
	const BigInt &max)
{
	if (min.cmp(max) > 0)
		throw std::invalid_argument("Invalid random range");

	size_t bits = max.toHex().size() * 4;

	while (true)
	{
		BigInt candidate = makeNumber(randomHex(bits));

		candidate = BigInt::modNaive(
			candidate, max);

		if (candidate.cmp(min) >= 0 &&
			candidate.cmp(max) <= 0)
		{
			return std::make_shared<BigInt>(candidate);
		}
	}
}

// =====================================================
// CONSOLE DEMONSTRATION
// =====================================================

void DiffieHellman::demoConsole(
	size_t bits,
	bool safe_prime,
	const std::string &alice_msg,
	const std::string &bob_msg)
{
	try
	{
		auto params = Params::generate(bits, safe_prime);

		auto alicePrivate = PrivateKey::generate(*params);
		auto bobPrivate = PrivateKey::generate(*params);

		auto alicePublic = PublicKey::compute(
			*params, *alicePrivate);

		auto bobPublic = PublicKey::compute(
			*params, *bobPrivate);

		auto aliceSecret = computeSharedSecret(
			*params, *alicePrivate, *bobPublic);

		auto bobSecret = computeSharedSecret(
			*params, *bobPrivate, *alicePublic);

		std::cout << "\n========== ПАРАМЕТРЫ ==========\n";

		std::cout << "p = " << params->p->toHex() << '\n';
		std::cout << "g = " << params->g->toHex() << '\n';

		std::cout << "\n========== ОТКРЫТЫЕ КЛЮЧИ ==========\n";

		std::cout << "A = " << alicePublic->Y->toHex() << '\n';
		std::cout << "B = " << bobPublic->Y->toHex() << '\n';

		std::cout << "\n========== ОБЩИЕ СЕКРЕТЫ ==========\n";

		std::cout << "Alice: "
				  << aliceSecret->toHex() << '\n';

		std::cout << "Bob:   "
				  << bobSecret->toHex() << '\n';

		std::cout << "\nСовпадение: "
				  << (*aliceSecret == *bobSecret
						  ? "ДА"
						  : "НЕТ")
				  << '\n';

		if (*aliceSecret != *bobSecret)
			throw std::runtime_error("Shared secrets mismatch");

		std::cout << "\nСообщения передаются через "
					 "communication-модуль.\n";

		(void)alice_msg;
		(void)bob_msg;
	}
	catch (const std::exception &e)
	{
		std::cerr << "Ошибка DH: " << e.what() << '\n';
	}
}