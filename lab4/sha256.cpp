#include "sha256.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>

namespace
{
	constexpr std::uint32_t INITIAL_STATE[8] = {
		0x6a09e667U, 0xbb67ae85U,
		0x3c6ef372U, 0xa54ff53aU,
		0x510e527fU, 0x9b05688cU,
		0x1f83d9abU, 0x5be0cd19U};

	constexpr std::uint32_t ROUND_CONSTANTS[64] = {
		0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
		0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
		0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
		0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
		0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
		0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
		0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
		0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
		0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
		0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
		0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
		0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
		0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
		0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
		0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
		0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U};

	constexpr std::uint32_t WORD_MASK = 0xFFFFFFFFU;
	constexpr std::uint32_t HIGH_BYTE_MASK = 0xFFU;
	constexpr unsigned int BYTE_BITS = 8;
	constexpr unsigned int WORD_BITS = 32;
	constexpr unsigned int ROTATE_2 = 2;
	constexpr unsigned int ROTATE_3 = 3;
	constexpr unsigned int ROTATE_6 = 6;
	constexpr unsigned int ROTATE_7 = 7;
	constexpr unsigned int ROTATE_10 = 10;
	constexpr unsigned int ROTATE_11 = 11;
	constexpr unsigned int ROTATE_13 = 13;
	constexpr unsigned int ROTATE_17 = 17;
	constexpr unsigned int ROTATE_18 = 18;
	constexpr unsigned int ROTATE_19 = 19;
	constexpr unsigned int ROTATE_22 = 22;
	constexpr unsigned int ROTATE_25 = 25;
	constexpr unsigned int ROTATE_29 = 29;

	constexpr std::uint8_t PADDING_BYTE = 0x80U;
	constexpr std::uint8_t HMAC_INNER_PAD = 0x36U;
	constexpr std::uint8_t HMAC_OUTER_PAD = 0x5CU;

	constexpr std::size_t HEX_CHARS_PER_BYTE = 2;
}

SHA256::SHA256()
{
	sha256_init();
}

void SHA256::sha256_init()
{
	std::copy(
		INITIAL_STATE,
		INITIAL_STATE + STATE_WORDS,
		state_);

	bitlen_ = 0;
	buflen_ = 0;
	std::fill(buffer_, buffer_ + BLOCK_SIZE, 0);
}

std::uint32_t SHA256::rotateRight(
	std::uint32_t value,
	unsigned int shift)
{
	return (value >> shift) | (value << (WORD_BITS - shift));
}

std::uint32_t SHA256::choose(
	std::uint32_t x,
	std::uint32_t y,
	std::uint32_t z)
{
	return (x & y) ^ (~x & z);
}

std::uint32_t SHA256::majority(
	std::uint32_t x,
	std::uint32_t y,
	std::uint32_t z)
{
	return (x & y) ^ (x & z) ^ (y & z);
}

std::uint32_t SHA256::bigSigma0(std::uint32_t x)
{
	return rotateRight(x, ROTATE_2) ^ rotateRight(x, ROTATE_13) ^ rotateRight(x, ROTATE_22);
}

std::uint32_t SHA256::bigSigma1(std::uint32_t x)
{
	return rotateRight(x, ROTATE_6) ^ rotateRight(x, ROTATE_11) ^ rotateRight(x, ROTATE_25);
}

std::uint32_t SHA256::smallSigma0(std::uint32_t x)
{
	return rotateRight(x, ROTATE_7) ^ rotateRight(x, ROTATE_18) ^ (x >> ROTATE_3);
}

std::uint32_t SHA256::smallSigma1(std::uint32_t x)
{
	return rotateRight(x, ROTATE_17) ^ rotateRight(x, ROTATE_19) ^ (x >> ROTATE_10);
}

void SHA256::sha256_update(
	const std::uint8_t *data,
	std::size_t len)
{
	if (len == 0)
	{
		return;
	}

	if (data == nullptr ||
		len > (std::numeric_limits<std::uint64_t>::max() - bitlen_) / BYTE_BITS)
	{
		return;
	}

	bitlen_ += static_cast<std::uint64_t>(len) * BYTE_BITS;

	while (len > 0)
	{
		const std::size_t available = BLOCK_SIZE - buflen_;
		const std::size_t toCopy = std::min(len, available);

		std::memcpy(buffer_ + buflen_, data, toCopy);

		buflen_ += toCopy;
		data += toCopy;
		len -= toCopy;

		if (buflen_ == BLOCK_SIZE)
		{
			compress(buffer_);
			buflen_ = 0;
		}
	}
}

void SHA256::compress(const std::uint8_t block[BLOCK_SIZE])
{
	std::uint32_t words[SCHEDULE_WORDS]{};

	for (std::size_t i = 0; i < MESSAGE_WORDS; ++i)
	{
		const std::size_t offset = i * WORD_SIZE;

		words[i] =
			(static_cast<std::uint32_t>(block[offset]) << 24) | (static_cast<std::uint32_t>(block[offset + 1]) << 16) | (static_cast<std::uint32_t>(block[offset + 2]) << 8) | static_cast<std::uint32_t>(block[offset + 3]);
	}

	for (std::size_t i = MESSAGE_WORDS; i < SCHEDULE_WORDS; ++i)
	{
		words[i] = smallSigma1(words[i - 2]) + words[i - 7] + smallSigma0(words[i - 15]) + words[i - 16];
	}

	std::uint32_t a = state_[0];
	std::uint32_t b = state_[1];
	std::uint32_t c = state_[2];
	std::uint32_t d = state_[3];
	std::uint32_t e = state_[4];
	std::uint32_t f = state_[5];
	std::uint32_t g = state_[6];
	std::uint32_t h = state_[7];

	for (std::size_t i = 0; i < ROUND_COUNT; ++i)
	{
		const std::uint32_t temp1 =
			h + bigSigma1(e) + choose(e, f, g) + ROUND_CONSTANTS[i] + words[i];

		const std::uint32_t temp2 =
			bigSigma0(a) + majority(a, b, c);

		h = g;
		g = f;
		f = e;
		e = d + temp1;
		d = c;
		c = b;
		b = a;
		a = temp1 + temp2;
	}

	state_[0] += a;
	state_[1] += b;
	state_[2] += c;
	state_[3] += d;
	state_[4] += e;
	state_[5] += f;
	state_[6] += g;
	state_[7] += h;
}

void SHA256::sha256_final(std::uint8_t out[HASH_SIZE])
{
	if (out == nullptr)
	{
		return;
	}

	const std::uint64_t originalBitLength = bitlen_;

	buffer_[buflen_++] = PADDING_BYTE;

	if (buflen_ > PADDING_THRESHOLD)
	{
		std::fill(buffer_ + buflen_, buffer_ + BLOCK_SIZE, 0);
		compress(buffer_);
		buflen_ = 0;
	}

	std::fill(
		buffer_ + buflen_,
		buffer_ + PADDING_THRESHOLD,
		0);

	for (std::size_t i = 0; i < LENGTH_FIELD_SIZE; ++i)
	{
		const unsigned int shift =
			static_cast<unsigned int>(
				(LENGTH_FIELD_SIZE - 1 - i) * BYTE_BITS);

		buffer_[PADDING_THRESHOLD + i] =
			static_cast<std::uint8_t>(originalBitLength >> shift);
	}

	compress(buffer_);

	for (std::size_t i = 0; i < STATE_WORDS; ++i)
	{
		for (std::size_t j = 0; j < WORD_SIZE; ++j)
		{
			const unsigned int shift =
				static_cast<unsigned int>(
					(WORD_SIZE - 1 - j) * BYTE_BITS);

			out[i * WORD_SIZE + j] =
				static_cast<std::uint8_t>(state_[i] >> shift);
		}
	}
}

void SHA256::sha256_compute(
	const std::uint8_t *data,
	std::size_t len,
	std::uint8_t out[HASH_SIZE])
{
	SHA256 hash;
	hash.sha256_update(data, len);
	hash.sha256_final(out);
}

int SHA256::sha256_hmac(
	const std::uint8_t *key,
	std::size_t key_len,
	const std::uint8_t *data,
	std::size_t data_len,
	std::uint8_t out[HASH_SIZE])
{
	if (out == nullptr ||
		(key == nullptr && key_len != 0) ||
		(data == nullptr && data_len != 0))
	{
		return -1;
	}

	std::array<std::uint8_t, HMAC_BLOCK_SIZE> normalizedKey{};
	std::array<std::uint8_t, HASH_SIZE> keyHash{};
	std::array<std::uint8_t, HASH_SIZE> innerHash{};
	std::array<std::uint8_t, HMAC_BLOCK_SIZE> innerPad{};
	std::array<std::uint8_t, HMAC_BLOCK_SIZE> outerPad{};

	if (key_len > HMAC_BLOCK_SIZE)
	{
		sha256_compute(key, key_len, keyHash.data());

		std::copy(
			keyHash.begin(),
			keyHash.end(),
			normalizedKey.begin());
	}
	else if (key_len > 0)
	{
		std::copy(
			key,
			key + key_len,
			normalizedKey.begin());
	}

	for (std::size_t i = 0; i < HMAC_BLOCK_SIZE; ++i)
	{
		innerPad[i] = normalizedKey[i] ^ HMAC_INNER_PAD;
		outerPad[i] = normalizedKey[i] ^ HMAC_OUTER_PAD;
	}

	SHA256 inner;
	inner.sha256_update(innerPad.data(), innerPad.size());
	inner.sha256_update(data, data_len);
	inner.sha256_final(innerHash.data());

	SHA256 outer;
	outer.sha256_update(outerPad.data(), outerPad.size());
	outer.sha256_update(innerHash.data(), innerHash.size());
	outer.sha256_final(out);

	return 0;
}
