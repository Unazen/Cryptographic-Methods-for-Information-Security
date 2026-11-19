#ifndef COMMUNICATION_HPP
#define COMMUNICATION_HPP

#include "dh.hpp"
#include "belt.hpp"

#include <string>
#include <vector>
#include <memory>
#include <cstdint>

class Participant
{
public:
    explicit Participant(const std::string& name);

    void generateKeys(
        const DiffieHellman::Params& params);

    void receivePublicKey(
        const DiffieHellman::Params& params,
        const DiffieHellman::PublicKey& other);

    bool hasSharedSecret() const;

    std::vector<uint8_t> encryptMessage(
        const std::string& message);

    std::string decryptMessage(
        const std::vector<uint8_t>& encrypted);

    const DiffieHellman::PublicKey& getPublicKey() const;

    const BigInt& getSharedSecret() const;

    const std::string& getName() const;

private:
    std::string name_;

    std::shared_ptr<DiffieHellman::PrivateKey> privateKey_;
    std::shared_ptr<DiffieHellman::PublicKey> publicKey_;

    std::shared_ptr<BigInt> sharedSecret_;

    std::unique_ptr<BeltCipher> cipher_;

    std::vector<uint8_t> key_;

    static std::vector<uint8_t> generateIV();
};

#endif