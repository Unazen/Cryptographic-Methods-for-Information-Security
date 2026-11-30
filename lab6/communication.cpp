#include "communication.hpp"

#include <iostream>
#include <random>
#include <stdexcept>
#include <algorithm>
#include <limits>

Participant::Participant(const std::string& name)
    : name_(name)
{
}

void Participant::generateKeys(
    const DiffieHellman::Params& params)
{
    privateKey_ =
        DiffieHellman::PrivateKey::generate(params);

    publicKey_ =
        DiffieHellman::PublicKey::compute(
            params, *privateKey_);
}

void Participant::receivePublicKey(
    const DiffieHellman::Params& params,
    const DiffieHellman::PublicKey& other)
{
    if (!privateKey_)
        throw std::runtime_error(
            name_ + ": private key not generated");

    sharedSecret_ =
        DiffieHellman::computeSharedSecret(
            params, *privateKey_, other);

    key_.resize(BeltCipher::KEY_SIZE);

    if (!DiffieHellman::deriveKey(
            *sharedSecret_,
            key_.data(),
            key_.size()))
    {
        throw std::runtime_error(
            "Key derivation failed");
    }

    cipher_ = std::make_unique<BeltCipher>(
        key_.data());
}

bool Participant::hasSharedSecret() const
{
    return sharedSecret_ != nullptr &&
           cipher_ != nullptr;
}

const DiffieHellman::PublicKey&
Participant::getPublicKey() const
{
    if (!publicKey_)
        throw std::runtime_error("Public key not generated");

    return *publicKey_;
}

const BigInt& Participant::getSharedSecret() const
{
    if (!sharedSecret_)
        throw std::runtime_error("Shared secret not generated");

    return *sharedSecret_;
}

const std::string& Participant::getName() const
{
    return name_;
}

std::vector<uint8_t> Participant::generateIV()
{
    std::vector<uint8_t> iv(BeltCipher::BLOCK_SIZE);

    std::random_device rd;

    for (auto& byte : iv)
        byte = static_cast<uint8_t>(rd());

    return iv;
}

std::vector<uint8_t> Participant::encryptMessage(
    const std::string& message)
{
    if (!hasSharedSecret())
        throw std::runtime_error(
            name_ + ": shared secret not established");

    const uint8_t* data =
        reinterpret_cast<const uint8_t*>(message.data());

    size_t length = message.size();

    // Вычисляем MAC исходного сообщения.
    uint8_t mac[BeltCipher::MAC_SIZE]{};

    if (cipher_->computeMAC(
            data, length, mac) != 0)
    {
        throw std::runtime_error("MAC calculation failed");
    }

    std::vector<uint8_t> payload;
    payload.reserve(sizeof(uint64_t) + length + BeltCipher::MAC_SIZE);

    const uint64_t encodedLength =
        static_cast<uint64_t>(length);

    for (int shift = 56; shift >= 0; shift -= 8)
    {
        payload.push_back(
            static_cast<uint8_t>(encodedLength >> shift));
    }

    payload.insert(payload.end(), data, data + length);

    payload.insert(
        payload.end(), mac,
        mac + BeltCipher::MAC_SIZE);

    // Создаём IV.
    std::vector<uint8_t> iv = generateIV();

    // Шифруем CBC.
    std::vector<uint8_t> ciphertext;

    if (cipher_->encryptCBC(
            payload.data(),
            payload.size(),
            iv.data(),
            ciphertext) != 0)
    {
        throw std::runtime_error("BELT encryption failed");
    }

    // Формируем передаваемый пакет:
    // IV + ciphertext.
    std::vector<uint8_t> packet;

    packet.insert(packet.end(), iv.begin(), iv.end());

    packet.insert(
        packet.end(),
        ciphertext.begin(),
        ciphertext.end());

    return packet;
}

std::string Participant::decryptMessage(
    const std::vector<uint8_t>& encrypted)
{
    if (!hasSharedSecret())
        throw std::runtime_error(
            name_ + ": shared secret not established");

    if (encrypted.size() <= BeltCipher::BLOCK_SIZE)
        throw std::runtime_error("Invalid encrypted packet");

    // Извлекаем IV.
    uint8_t iv[BeltCipher::BLOCK_SIZE];

    std::copy_n(
        encrypted.begin(),
        BeltCipher::BLOCK_SIZE,
        iv);

    // Извлекаем шифротекст.
    const uint8_t* ciphertext =
        encrypted.data() + BeltCipher::BLOCK_SIZE;

    size_t ciphertextLength =
        encrypted.size() - BeltCipher::BLOCK_SIZE;

    std::vector<uint8_t> decrypted;

    if (cipher_->decryptCBC(
            ciphertext,
            ciphertextLength,
            iv,
            decrypted) != 0)
    {
        throw std::runtime_error("BELT decryption failed");
    }

    constexpr size_t lengthHeaderSize = sizeof(uint64_t);
    constexpr size_t overhead =
        lengthHeaderSize + BeltCipher::MAC_SIZE;

    if (decrypted.size() < overhead)
        throw std::runtime_error("Invalid decrypted message");

    uint64_t encodedLength = 0;

    for (size_t i = 0; i < lengthHeaderSize; ++i)
    {
        encodedLength =
            (encodedLength << 8) | decrypted[i];
    }

    if (encodedLength > std::numeric_limits<size_t>::max())
        throw std::runtime_error("Invalid decrypted message length");

    const size_t messageLength =
        static_cast<size_t>(encodedLength);

    if (messageLength > decrypted.size() - overhead ||
        decrypted.size() != messageLength + overhead)
    {
        throw std::runtime_error("Invalid decrypted message length");
    }

    // Получаем переданный MAC.
    uint8_t receivedMAC[BeltCipher::MAC_SIZE];

    std::copy(
        decrypted.begin() + lengthHeaderSize + messageLength,
        decrypted.end(),
        receivedMAC);

    // Вычисляем MAC полученного сообщения.
    uint8_t calculatedMAC[BeltCipher::MAC_SIZE]{};

    if (cipher_->computeMAC(
            decrypted.data() + lengthHeaderSize,
            messageLength,
            calculatedMAC) != 0)
    {
        throw std::runtime_error("MAC verification failed");
    }

    // Сравниваем MAC.
    uint8_t difference = 0;

    for (size_t i = 0; i < BeltCipher::MAC_SIZE; ++i)
        difference |= receivedMAC[i] ^ calculatedMAC[i];

    if (difference != 0)
        throw std::runtime_error(
            "Message authentication failed");

    return std::string(
        decrypted.begin() + lengthHeaderSize,
        decrypted.begin() + lengthHeaderSize + messageLength);
}