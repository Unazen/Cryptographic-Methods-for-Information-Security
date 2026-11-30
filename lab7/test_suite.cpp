#include "test_suite.hpp"

#include "belt_hash.hpp"
#include "bign_utils.hpp"
#include "elliptic_curve.hpp"
#include "bigmath.hpp"

#include <array>
#include <cstdint>
#include <iomanip>
#include <stdexcept>
#include <string>
#include <vector>

namespace
{
    // Первые 64 байта стандартной таблицы подстановки H из СТБ 34.101.31 (BeltH)
    constexpr std::array<uint8_t, 64> BELT_H_PREFIX = {
        0xB1, 0x94, 0xBA, 0xC8, 0x0A, 0x08, 0xF5, 0x3B,
        0x36, 0x6D, 0x00, 0x8E, 0x58, 0x4A, 0x5D, 0xE4,
        0x85, 0x04, 0xFA, 0x9D, 0x1B, 0xB6, 0xC7, 0xAC,
        0x25, 0x2E, 0x72, 0xC2, 0x02, 0xFD, 0xCE, 0x0D,
        0x5B, 0xE3, 0xD6, 0x12, 0x17, 0xB9, 0x61, 0x81,
        0xFE, 0x67, 0x86, 0xAD, 0x71, 0x6B, 0x89, 0x0B,
        0x5C, 0xB0, 0xC0, 0xFF, 0x33, 0xC3, 0x56, 0xB8,
        0x35, 0xC4, 0x05, 0xAE, 0xD8, 0xE0, 0x7F, 0x99
    };

    void printStatus(std::ostream& out, const std::string& name, bool ok)
    {
        out << "  [" << (ok ? "ПРОЙДЕН" : "ОШИБКА ") << "] " << name << '\n';
    }
} // namespace

BignTestSuite::BignTestSuite(const CurveParams& curve, std::ostream& out)
    : curve_(curve), out_(out)
{
}

bool BignTestSuite::runBeltHashTests()
{
    out_ << "\n============================================================\n";
    out_ << "ТЕСТ 1: Эталонные векторы belt-compress и belt-hash (СТБ 34.101.31)\n";
    out_ << "============================================================\n";

    bool allOk = true;

    // 1.1 belt-compress(BeltH(0, 64))
    {
        uint8_t sOut[BeltHash::STATE_SIZE]{};
        uint8_t hOut[BeltHash::HASH_SIZE]{};
        BeltHash::compress(BELT_H_PREFIX.data(), sOut, hOut);

        const std::string gotS = BigIntCodec::bytesToHex(sOut, BeltHash::STATE_SIZE);
        const std::string gotY = BigIntCodec::bytesToHex(hOut, BeltHash::HASH_SIZE);
        const std::string expS = "46FE7425C9B181EB41DFEE3E72163D5A";
        const std::string expY = "ED2F5481D593F40D87FCE37D6BC1A2E1B7D1A2CC975C82D3C0497488C90D99D8";

        const bool ok = (gotS == expS) && (gotY == expY);
        allOk = allOk && ok;

        out_ << "1.1 belt-compress(BeltH(0, 64)):\n";
        out_ << "    Ожидалось S: " << expS << '\n';
        out_ << "    Получено  S: " << gotS << '\n';
        out_ << "    Ожидалось Y: " << expY << '\n';
        out_ << "    Получено  Y: " << gotY << '\n';
        printStatus(out_, "belt-compress(BeltH(0, 64))", ok);
    }

    // 1.2–1.5 belt-hash эталонные векторы
    struct HashCase
    {
        const char* label;
        const uint8_t* data;
        size_t len;
        const char* expected;
    };

    const HashCase cases[] = {
        {"belt-hash(\"\") [0 байт]", nullptr, 0,
         "EB6BA8BDE3821909B63E14764485530FD8E875A23834D41D6C100AC446828C7E"},
        {"belt-hash(BeltH(0, 13)) [13 байт]", BELT_H_PREFIX.data(), 13,
         "ABEF9725D4C5A83597A367D14494CC2542F20F659DDFECC961A3EC550CBA8C75"},
        {"belt-hash(BeltH(0, 32)) [32 байта]", BELT_H_PREFIX.data(), 32,
         "749E4C3653AECE5E48DB4761227742EB6DBE13F4A80F7BEFF1A9CF8D10EE7786"},
        {"belt-hash(BeltH(0, 48)) [48 байт]", BELT_H_PREFIX.data(), 48,
         "9D02EE446FB6A29FE5C982D4B13AF9D3E90861BC4CEF27CF306BFB0B174A154A"}
    };

    for (const auto& tc : cases)
    {
        const auto digest = BeltHash::hash(tc.data, tc.len);
        const std::string got = BigIntCodec::bytesToHex(digest);
        const bool ok = (got == tc.expected);
        allOk = allOk && ok;

        out_ << "    Вход:      " << tc.label << '\n';
        out_ << "    Ожидалось: " << tc.expected << '\n';
        out_ << "    Получено:  " << got << '\n';
        printStatus(out_, tc.label, ok);
    }

    // 1.6 Проверка потокового режима update() на произвольных фрагментах
    {
        BeltHash stream;
        stream.update(BELT_H_PREFIX.data(), 7);
        stream.update(BELT_H_PREFIX.data() + 7, 29);
        stream.update(BELT_H_PREFIX.data() + 36, 12);
        const std::string gotStream = BigIntCodec::bytesToHex(stream.finalize());
        const std::string exp = "9D02EE446FB6A29FE5C982D4B13AF9D3E90861BC4CEF27CF306BFB0B174A154A";
        const bool ok = (gotStream == exp);
        allOk = allOk && ok;
        printStatus(out_, "Потоковое хеширование belt-hash (7 + 29 + 12 = 48 байт)", ok);
    }

    return allOk;
}

bool BignTestSuite::runCurveMathTests()
{
    out_ << "\n============================================================\n";
    out_ << "ТЕСТ 2: Параметры кривой bign-curve256v1 и операции на ЭК\n";
    out_ << "============================================================\n";

    bool allOk = true;
    EllipticCurve ec(curve_);

    // 2.1 Полная проверка корректности кривой (дискриминант != 0, G на кривой, q*G == O)
    {
        const bool validCurve = ec.isValidCurve();
        allOk = allOk && validCurve;
        out_ << "    p  = " << BigIntCodec::toFixedHex(curve_.p, 64) << '\n';
        out_ << "    a  = " << BigIntCodec::toFixedHex(curve_.a, 64) << '\n';
        out_ << "    b  = " << BigIntCodec::toFixedHex(curve_.b, 64) << '\n';
        out_ << "    q  = " << BigIntCodec::toFixedHex(curve_.q, 64) << '\n';
        out_ << "    Gx = " << BigIntCodec::toFixedHex(curve_.G.x, 64) << '\n';
        out_ << "    Gy = " << BigIntCodec::toFixedHex(curve_.G.y, 64) << '\n';
        printStatus(out_, "Несингулярность кривой, G на кривой и q * G == O", validCurve);
    }

    // 2.2 Проверка y_G = b^((p+1)/4) mod p через MontgomeryCtx из лабораторной работы №2
    {
        // (p + 1) / 4 = (2^256 - 188) / 4 = 2^254 - 47
        const BigInt expQuarter(
            "3FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFD1");
        MontgomeryCtx montP(curve_.p);
        const BigInt computedYg = montP.exp(curve_.b, expQuarter);
        const bool ok = (computedYg == curve_.G.y);
        allOk = allOk && ok;
        out_ << "    b^((p+1)/4) mod p (MontgomeryCtx из ЛР №2):\n";
        out_ << "    Вычислено: " << BigIntCodec::toFixedHex(computedYg, 64) << '\n';
        printStatus(out_, "Совпадение y_G == b^((p+1)/4) mod p", ok);
    }

    // 2.3 Аксиомы группы точек
    {
        const ECPoint O(BigInt::fromU64(0), BigInt::fromU64(0), true);
        const ECPoint gPlusO = ec.add(curve_.G, O);
        const bool idOk = (!gPlusO.infinite && gPlusO.x == curve_.G.x && gPlusO.y == curve_.G.y);

        const ECPoint negG = ec.negate(curve_.G);
        const ECPoint gPlusNegG = ec.add(curve_.G, negG);
        const bool invOk = gPlusNegG.infinite;

        const ECPoint twoG_add = ec.add(curve_.G, curve_.G);
        const ECPoint twoG_dbl = ec.doublePoint(curve_.G);
        const ECPoint twoG_mul = ec.multiply(curve_.G, BigInt::fromU64(2));
        const bool dblOk = !twoG_add.infinite && !twoG_dbl.infinite && !twoG_mul.infinite &&
                           twoG_add.x == twoG_dbl.x && twoG_add.y == twoG_dbl.y &&
                           twoG_dbl.x == twoG_mul.x && twoG_dbl.y == twoG_mul.y &&
                           ec.isOnCurve(twoG_dbl);

        // (7 + 13) * G == 7 * G + 13 * G == 20 * G
        const ECPoint p7 = ec.multiply(curve_.G, BigInt::fromU64(7));
        const ECPoint p13 = ec.multiply(curve_.G, BigInt::fromU64(13));
        const ECPoint p20_a = ec.add(p7, p13);
        const ECPoint p20_b = ec.multiply(curve_.G, BigInt::fromU64(20));
        const ECPoint p20_shamir = ec.multiplyAndAdd(
            curve_.G, BigInt::fromU64(7), curve_.G, BigInt::fromU64(13));
        const bool distOk = !p20_a.infinite && !p20_b.infinite && !p20_shamir.infinite &&
                            p20_a.x == p20_b.x && p20_a.y == p20_b.y &&
                            p20_a.x == p20_shamir.x && p20_a.y == p20_shamir.y;

        allOk = allOk && idOk && invOk && dblOk && distOk;
        printStatus(out_, "Нейтральный элемент: G + O == G", idOk);
        printStatus(out_, "Обратный элемент: G + (-G) == O", invOk);
        printStatus(out_, "Удвоение точки: G + G == 2*G == double(G)", dblOk);
        printStatus(out_, "Дистрибутивность и метод Шамира: 7*G + 13*G == 20*G", distOk);
    }

    return allOk;
}

bool BignTestSuite::runStandardVectorTests()
{
    out_ << "\n============================================================\n";
    out_ << "ТЕСТ 3: Эталонные векторы СТБ 34.101.45 (Приложение В.3.1–В.3.4)\n";
    out_ << "============================================================\n";

    bool allOk = true;
    EllipticCurve ec(curve_);

    // В.3.1: Ключевая пара (d, Q)
    const std::vector<uint8_t> dBytes = BigIntCodec::hexToBytes(
        "1F66B5B84B7339674533F0329C74F21834281FED0732429E0C79235FC273E269");
    const std::string expectedQHex =
        "BD1A5650179D79E03FCEE49D4C2BD5DDF54CE46D0CF11E4FF87BF7A890857FD0"
        "7AC6A60361E8C8173491686D461B2826190C2EDA5909054A9AB84D2AB9D99A90";

    const PrivateKey sk = PrivateKey::from_bytes(dBytes.data(), dBytes.size());
    PublicKey pk;
    pk.Y = ec.multiply(curve_.G, sk.x);

    {
        const std::string gotQHex = BigIntCodec::bytesToHex(pk.to_bytes());
        const bool ok = (gotQHex == expectedQHex) && BignUtils::validateKeypair(curve_, sk, pk);
        allOk = allOk && ok;

        out_ << "3.1 Тест В.3.1 (открытый ключ Q = d * G):\n";
        out_ << "    d (LE):         " << BigIntCodec::bytesToHex(dBytes) << '\n';
        out_ << "    Ожидалось Q:    " << expectedQHex << '\n';
        out_ << "    Вычислено Q:    " << gotQHex << '\n';
        printStatus(out_, "СТБ 34.101.45 В.3.1 (Q = d * G)", ok);
    }

    // В.3.2: Алгоритм bign-genk (случай 1: t = NIL, случай 2: непустое t)
    {
        const auto h1 = BeltHash::hash(BELT_H_PREFIX.data(), 13);
        std::vector<uint8_t> theta1;
        const BigInt k1 = BignUtils::generateEphemeralK(curve_, sk, h1, {}, &theta1);
        const std::string gotTheta1 = BigIntCodec::bytesToHex(theta1);
        const std::string gotK1 = BigIntCodec::bytesToHex(
            BigIntCodec::toBytesLE(k1, BignUtils::SCALAR_BYTES));
        const std::string expTheta1 = "D61E3A910550E3BCAD5BF4F526FB8DAADEA9C132E0BAEE03169DF4DF9BD6C20C";
        const std::string expK1 = "829614D8411DBBC4E1F2471A4004586440FD8C9553FAB6A1A45CE417AE97111E";
        const bool ok1 = (gotTheta1 == expTheta1) && (gotK1 == expK1);
        allOk = allOk && ok1;

        out_ << "3.2 Тест В.3.2 (bign-genk, случай 1, t = пусто):\n";
        out_ << "    Ожидалось theta: " << expTheta1 << '\n';
        out_ << "    Вычислено theta: " << gotTheta1 << '\n';
        out_ << "    Ожидалось k:     " << expK1 << '\n';
        out_ << "    Вычислено k:     " << gotK1 << '\n';
        printStatus(out_, "СТБ 34.101.45 В.3.2 (bign-genk, случай 1)", ok1);

        const auto h2 = BeltHash::hash(BELT_H_PREFIX.data(), 48);
        const auto t2 = BigIntCodec::hexToBytes("BE32971343FC9A48A02A885F194B09A17ECDA4D01544AF");
        std::vector<uint8_t> theta2;
        const BigInt k2 = BignUtils::generateEphemeralK(curve_, sk, h2, t2, &theta2);
        const std::string gotTheta2 = BigIntCodec::bytesToHex(theta2);
        const std::string gotK2 = BigIntCodec::bytesToHex(
            BigIntCodec::toBytesLE(k2, BignUtils::SCALAR_BYTES));
        const std::string expTheta2 = "AE44316332A85C3B9F6B31EEEADFF088D30FE507021AC86A3EC8E0874ED33648";
        const std::string expK2 = "7ADC8713283EBFA547A2AD9CDFB245AE0F7B968DF0F91CB785D1F932A3583107";
        const bool ok2 = (gotTheta2 == expTheta2) && (gotK2 == expK2);
        allOk = allOk && ok2;

        out_ << "3.3 Тест В.3.2 (bign-genk, случай 2, заданное t):\n";
        out_ << "    Ожидалось theta: " << expTheta2 << '\n';
        out_ << "    Вычислено theta: " << gotTheta2 << '\n';
        out_ << "    Ожидалось k:     " << expK2 << '\n';
        out_ << "    Вычислено k:     " << gotK2 << '\n';
        printStatus(out_, "СТБ 34.101.45 В.3.2 (bign-genk, случай 2)", ok2);
    }

    // В.3.3: Выработка подписи bign-sign с эталонным k для X = BeltH(0, 13)
    {
        const auto kBytes = BigIntCodec::hexToBytes(
            "4C0E74B2CD5811AD21F23DE7E0FA742C3ED6EC483C461CE15C33A77AA308B7D2");
        const BigInt kVec = BigIntCodec::fromBytesLE(kBytes);

        Signature sig;
        BignSignTrace trace;
        const bool signedOk = BignUtils::signWithNonce(
            curve_, sk, BELT_H_PREFIX.data(), 13, kVec, sig, &trace);

        const PublicKey rAsPub{trace.pointR};
        const std::string gotRHex = BigIntCodec::bytesToHex(rAsPub.to_bytes());
        const std::string expRHex =
            "CCEEF1A313A406649D15DA0A851D486A695B641B20611776252FFDCE39C71060"
            "7C9EA1F33C23D20DFCB8485A88BE6523A28ECC3215B47FA289D6C9BE1CE837C0";

        const std::string gotSHex = BigIntCodec::bytesToHex(sig.to_bytes());
        const std::string expSHex =
            "E36B7F0377AE4C524027C387FADF1B20"
            "CE72F1530B71F2B5FD3A8C584FE2E1AED20082E30C8AF65011F4FB54649DFD3D";

        const bool verifyBack = Bign::verify(
            curve_, pk, BELT_H_PREFIX.data(), 13, sig);

        const bool ok = signedOk && (gotRHex == expRHex) &&
                        (gotSHex == expSHex) && verifyBack;
        allOk = allOk && ok;

        out_ << "3.4 Тест В.3.3 (bign-sign, X = BeltH(0, 13)):\n";
        out_ << "    H = belt-hash(X): " << BigIntCodec::bytesToHex(trace.messageHash) << '\n';
        out_ << "    Ожидалось R:      " << expRHex << '\n';
        out_ << "    Вычислено R:      " << gotRHex << '\n';
        out_ << "    Ожидалась S:      " << expSHex << '\n';
        out_ << "    Вычислена S:      " << gotSHex << '\n';
        out_ << "    Проверка через Bign::verify: "
             << (verifyBack ? "Signature valid" : "Signature invalid") << '\n';
        printStatus(out_, "СТБ 34.101.45 В.3.3 (bign-sign + Bign::verify)", ok);
    }

    // В.3.4: Проверка эталонной подписи bign-vfy для X = BeltH(0, 48)
    {
        const auto sigBytes = BigIntCodec::hexToBytes(
            "47A63C8B9C936E94B5FAB3D9CBD78366"
            "290F3210E163EEC8DB4E921E8479D4138F112CC23E6DCE65EC5FF21DF4231C28");
        const Signature sig = Signature::from_bytes(sigBytes.data(), sigBytes.size());

        BignVerifyTrace vtrace;
        const bool traceValid = BignUtils::verifyWithTrace(
            curve_, pk, BELT_H_PREFIX.data(), 48, sig, vtrace);
        const bool apiValid = Bign::verify(
            curve_, pk, BELT_H_PREFIX.data(), 48, sig);

        const std::string expT = "47A63C8B9C936E94B5FAB3D9CBD78366";
        const std::string gotT = BigIntCodec::bytesToHex(vtrace.computedT);

        const bool ok = traceValid && apiValid && (gotT == expT);
        allOk = allOk && ok;

        out_ << "3.5 Тест В.3.4 (bign-vfy, X = BeltH(0, 48)):\n";
        out_ << "    H = belt-hash(X):  " << BigIntCodec::bytesToHex(vtrace.messageHash) << '\n';
        out_ << "    u1 = (S1+H) mod q: " << BigIntCodec::toFixedHex(vtrace.u1, 64) << '\n';
        out_ << "    u2 = (S0+2^128) q: " << BigIntCodec::toFixedHex(vtrace.u2, 64) << '\n';
        out_ << "    V.x =              " << BigIntCodec::toFixedHex(vtrace.pointV.x, 64) << '\n';
        out_ << "    V.y =              " << BigIntCodec::toFixedHex(vtrace.pointV.y, 64) << '\n';
        out_ << "    Ожидалось t = S0:  " << expT << '\n';
        out_ << "    Вычислено t:       " << gotT << '\n';
        out_ << "    Результат:         "
             << (apiValid ? "Signature valid" : "Signature invalid") << '\n';
        printStatus(out_, "СТБ 34.101.45 В.3.4 (bign-vfy)", ok);
    }

    return allOk;
}

bool BignTestSuite::runNormalFlowTest()
{
    out_ << "\n============================================================\n";
    out_ << "ТЕСТ 4: Штатный сценарий (генерация, подпись, сериализация, проверка)\n";
    out_ << "============================================================\n";

    bool allOk = true;
    PrivateKey sk;
    PublicKey pk;

    const bool genOk = Bign::generate_keypair(curve_, sk, pk);
    const bool pairOk = genOk && BignUtils::validateKeypair(curve_, sk, pk);
    allOk = allOk && pairOk;

    const std::string text = "Тестовое сообщение для проверки ЭЦП СТБ 34.101.45 (Bign)";
    const std::vector<uint8_t> msg(text.begin(), text.end());

    Signature sig;
    BignSignTrace sTrace;
    const bool signOk = BignUtils::signWithTrace(
        curve_, sk, msg.data(), msg.size(), sig, sTrace);
    allOk = allOk && signOk;

    // Проверка сериализации/десериализации ключей и подписи
    const auto skBytes = sk.to_bytes();
    const auto pkBytes = pk.to_bytes();
    const auto sigBytes = sig.to_bytes();

    const PrivateKey sk2 = PrivateKey::from_bytes(skBytes.data(), skBytes.size());
    const PublicKey pk2 = PublicKey::from_bytes(pkBytes.data(), pkBytes.size());
    const Signature sig2 = Signature::from_bytes(sigBytes.data(), sigBytes.size());

    const bool serOk = (skBytes.size() == 32) && (pkBytes.size() == 64) &&
                       (sigBytes.size() == 48) &&
                       (sk2.x == sk.x) &&
                       (pk2.Y.x == pk.Y.x) && (pk2.Y.y == pk.Y.y) &&
                       (sig2.r == sig.r) && (sig2.s == sig.s);
    allOk = allOk && serOk;

    BignVerifyTrace vTrace;
    const bool verifyOk = BignUtils::verifyWithTrace(
        curve_, pk2, msg.data(), msg.size(), sig2, vTrace);
    const bool rMatchV = !sTrace.pointR.infinite && !vTrace.pointV.infinite &&
                         (sTrace.pointR.x == vTrace.pointV.x) &&
                         (sTrace.pointR.y == vTrace.pointV.y);
    allOk = allOk && verifyOk && rMatchV;

    out_ << "    Сообщение: \"" << text << "\" (" << msg.size() << " байт)\n";
    out_ << "    H = belt-hash(m):   " << BigIntCodec::bytesToHex(sTrace.messageHash) << '\n';
    out_ << "    Закрытый ключ d:    " << BigIntCodec::toFixedHex(sk.x, 64) << '\n';
    out_ << "    Открытый Q.x:       " << BigIntCodec::toFixedHex(pk.Y.x, 64) << '\n';
    out_ << "    Открытый Q.y:       " << BigIntCodec::toFixedHex(pk.Y.y, 64) << '\n';
    out_ << "    Эфемерный k:        " << BigIntCodec::toFixedHex(sTrace.ephemeralK, 64) << '\n';
    out_ << "    Точка R.x (подп.):  " << BigIntCodec::toFixedHex(sTrace.pointR.x, 64) << '\n';
    out_ << "    Точка V.x (пров.):  " << BigIntCodec::toFixedHex(vTrace.pointV.x, 64) << '\n';
    out_ << "    Подпись r (S0):     " << BigIntCodec::toFixedHex(sig.r, 32) << '\n';
    out_ << "    Подпись s (S1):     " << BigIntCodec::toFixedHex(sig.s, 64) << '\n';
    out_ << "    Подпись (48 Б LE):  " << BigIntCodec::bytesToHex(sigBytes) << '\n';
    out_ << "    Вычислено t:        " << BigIntCodec::bytesToHex(vTrace.computedT) << '\n';
    out_ << "    Результат:          "
         << (verifyOk ? "Signature valid" : "Signature invalid") << '\n';

    printStatus(out_, "Генерация и проверка ключевой пары", pairOk);
    printStatus(out_, "Сериализация/десериализация (32 / 64 / 48 байт)", serOk);
    printStatus(out_, "Совпадение восстановленной точки V == R", rMatchV);
    printStatus(out_, "Проверка действительной подписи (Signature valid)", verifyOk);

    return allOk;
}

bool BignTestSuite::runTamperingTests()
{
    out_ << "\n============================================================\n";
    out_ << "ТЕСТ 5: Негативные тесты (обнаружение модификаций)\n";
    out_ << "============================================================\n";

    bool allOk = true;
    PrivateKey sk1;
    PublicKey pk1;
    PrivateKey sk2;
    PublicKey pk2;

    if (!Bign::generate_keypair(curve_, sk1, pk1) ||
        !Bign::generate_keypair(curve_, sk2, pk2))
    {
        out_ << "    Ошибка генерации ключей.\n";
        return false;
    }

    const std::string text = "Оригинальный документ №42";
    std::vector<uint8_t> msg(text.begin(), text.end());
    Signature sig;

    if (!Bign::sign(curve_, sk1, msg.data(), msg.size(), sig))
    {
        out_ << "    Ошибка подписания.\n";
        return false;
    }

    // 5.1 Базовая проверка (должна быть valid)
    const bool origValid = Bign::verify(curve_, pk1, msg.data(), msg.size(), sig);
    allOk = allOk && origValid;
    printStatus(out_, "Исходные данные: Signature valid", origValid);

    // 5.2 Изменение 1 бита в сообщении
    std::vector<uint8_t> modifiedMsg = msg;
    modifiedMsg[0] ^= 0x01U;
    const bool modMsgRejected = !Bign::verify(
        curve_, pk1, modifiedMsg.data(), modifiedMsg.size(), sig);
    allOk = allOk && modMsgRejected;
    out_ << "    Изменён 1 бит сообщения -> "
         << (modMsgRejected ? "Signature invalid (ожидаемо)" : "ОШИБКА: принято!") << '\n';
    printStatus(out_, "Отклонение модифицированного сообщения", modMsgRejected);

    // 5.3 Изменение компонента подписи r (S0)
    auto sigBytesR = sig.to_bytes();
    sigBytesR[0] ^= 0x01U;
    const Signature badSigR = Signature::from_bytes(sigBytesR.data(), sigBytesR.size());
    const bool badRRejected = !Bign::verify(
        curve_, pk1, msg.data(), msg.size(), badSigR);
    allOk = allOk && badRRejected;
    out_ << "    Изменён 1 бит r (S0)    -> "
         << (badRRejected ? "Signature invalid (ожидаемо)" : "ОШИБКА: принято!") << '\n';
    printStatus(out_, "Отклонение подписи с изменённым r", badRRejected);

    // 5.4 Изменение компонента подписи s (S1)
    auto sigBytesS = sig.to_bytes();
    sigBytesS[16] ^= 0x01U;
    const Signature badSigS = Signature::from_bytes(sigBytesS.data(), sigBytesS.size());
    const bool badSRejected = !Bign::verify(
        curve_, pk1, msg.data(), msg.size(), badSigS);
    allOk = allOk && badSRejected;
    out_ << "    Изменён 1 бит s (S1)    -> "
         << (badSRejected ? "Signature invalid (ожидаемо)" : "ОШИБКА: принято!") << '\n';
    printStatus(out_, "Отклонение подписи с изменённым s", badSRejected);

    // 5.5 Проверка чужим открытым ключом
    const bool wrongKeyRejected = !Bign::verify(
        curve_, pk2, msg.data(), msg.size(), sig);
    allOk = allOk && wrongKeyRejected;
    out_ << "    Проверка чужим ключом   -> "
         << (wrongKeyRejected ? "Signature invalid (ожидаемо)" : "ОШИБКА: принято!") << '\n';
    printStatus(out_, "Отклонение при проверке чужим открытым ключом", wrongKeyRejected);

    return allOk;
}

bool BignTestSuite::runBoundaryAndErrorTests()
{
    out_ << "\n============================================================\n";
    out_ << "ТЕСТ 6: Граничные случаи и некорректные входные данные\n";
    out_ << "============================================================\n";

    bool allOk = true;
    PrivateKey sk;
    PublicKey pk;
    if (!Bign::generate_keypair(curve_, sk, pk))
        return false;

    // 6.1 Пустое сообщение (0 байт)
    {
        Signature emptySig;
        const bool signEmpty = Bign::sign(curve_, sk, nullptr, 0, emptySig);
        const bool verifyEmpty = signEmpty && Bign::verify(curve_, pk, nullptr, 0, emptySig);
        allOk = allOk && verifyEmpty;
        printStatus(out_, "Подпись и проверка пустого сообщения (0 байт)", verifyEmpty);
    }

    // 6.2 Null указатель при ненулевой длине сообщения
    {
        Signature sig;
        const bool signNullRejected = !Bign::sign(curve_, sk, nullptr, 10, sig);
        const bool verifyNullRejected = !Bign::verify(curve_, pk, nullptr, 10, sig);
        const bool ok = signNullRejected && verifyNullRejected;
        allOk = allOk && ok;
        printStatus(out_, "Отклонение nullptr при ненулевой длине сообщения", ok);
    }

    // 6.3 Недопустимый закрытый ключ: x = 0 и x = q
    {
        const uint8_t data[] = {'A', 'B', 'C'};
        Signature sig;
        PrivateKey skZero;
        skZero.x = BigInt::fromU64(0);
        PrivateKey skEqQ;
        skEqQ.x = curve_.q;

        const bool ok = !Bign::sign(curve_, skZero, data, sizeof(data), sig) &&
                        !Bign::sign(curve_, skEqQ, data, sizeof(data), sig);
        allOk = allOk && ok;
        printStatus(out_, "Отклонение закрытых ключей x = 0 и x = q", ok);
    }

    // 6.4 Граничные значения подписи: r >= 2^128 и s >= q
    {
        const uint8_t data[] = {'T', 'e', 's', 't'};
        Signature sigOutR;
        sigOutR.r = BigInt("100000000000000000000000000000000"); // 2^128
        sigOutR.s = BigInt::fromU64(1);

        Signature sigOutS;
        sigOutS.r = BigInt::fromU64(1);
        sigOutS.s = curve_.q; // s == q

        const bool ok = !Bign::verify(curve_, pk, data, sizeof(data), sigOutR) &&
                        !Bign::verify(curve_, pk, data, sizeof(data), sigOutS);
        allOk = allOk && ok;
        printStatus(out_, "Отклонение подписи вне диапазона (r >= 2^128, s >= q)", ok);
    }

    // 6.5 Недопустимый открытый ключ: точка на бесконечности и точка вне кривой
    {
        const uint8_t data[] = {'T', 'e', 's', 't'};
        Signature validSig;
        Bign::sign(curve_, sk, data, sizeof(data), validSig);

        PublicKey pkInf;
        pkInf.Y = ECPoint(BigInt::fromU64(0), BigInt::fromU64(0), true);

        PublicKey pkOffCurve = pk;
        PrimeField fp(curve_.p);
        pkOffCurve.Y.y = fp.add(pk.Y.y, BigInt::fromU64(1));

        const bool ok = !Bign::verify(curve_, pkInf, data, sizeof(data), validSig) &&
                        !Bign::verify(curve_, pkOffCurve, data, sizeof(data), validSig);
        allOk = allOk && ok;
        printStatus(out_, "Отклонение открытого ключа O и точки вне кривой", ok);
    }

    // 6.6 Некорректные длины при десериализации from_bytes
    {
        const std::vector<uint8_t> shortBuf(10, 0xAA);
        bool caughtSk = false;
        bool caughtPk = false;
        bool caughtSig = false;

        try { PrivateKey::from_bytes(shortBuf.data(), shortBuf.size()); }
        catch (const std::invalid_argument&) { caughtSk = true; }

        try { PublicKey::from_bytes(shortBuf.data(), shortBuf.size()); }
        catch (const std::invalid_argument&) { caughtPk = true; }

        try { Signature::from_bytes(shortBuf.data(), shortBuf.size()); }
        catch (const std::invalid_argument&) { caughtSig = true; }

        const bool ok = caughtSk && caughtPk && caughtSig;
        allOk = allOk && ok;
        printStatus(out_, "Генерация исключений при неверной длине ключей/подписи", ok);
    }

    return allOk;
}

bool BignTestSuite::runAll()
{
    int passed = 0;
    constexpr int TOTAL = 6;

    if (runBeltHashTests()) ++passed;
    if (runCurveMathTests()) ++passed;
    if (runStandardVectorTests()) ++passed;
    if (runNormalFlowTest()) ++passed;
    if (runTamperingTests()) ++passed;
    if (runBoundaryAndErrorTests()) ++passed;

    out_ << "\n============================================================\n";
    out_ << "ИТОГ ТЕСТИРОВАНИЯ: пройдено " << passed << " из " << TOTAL << " групп тестов.\n";
    out_ << "============================================================\n";
    return passed == TOTAL;
}
