#include "bign.hpp"
#include "bign_utils.hpp"
#include "belt_hash.hpp"
#include "elliptic_curve.hpp"
#include "test_suite.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <limits>
#include <stdexcept>
#include <string>
#include <vector>

namespace fs = std::filesystem;

namespace
{
    enum class MainMenuOption
    {
        Exit = 0,
        Keys = 1,
        Sign = 2,
        Verify = 3,
        Hash = 4,
        Tests = 5,
        QuickDemo = 6
    };

    enum class KeyMenuOption
    {
        Back = 0,
        Generate = 1,
        Load = 2,
        Save = 3,
        Show = 4,
        Validate = 5,
        ShowCurve = 6
    };

    enum class SignMenuOption
    {
        Back = 0,
        SignConsole = 1,
        SignFile = 2,
        ChangeSignedDir = 3
    };

    enum class VerifyMenuOption
    {
        Back = 0,
        VerifyConsole = 1,
        VerifySaved = 2,
        VerifyCustomFiles = 3
    };

    enum class HashMenuOption
    {
        Back = 0,
        HashConsole = 1,
        HashFile = 2
    };

    enum class TestMenuOption
    {
        Back = 0,
        RunAll = 1,
        BeltHash = 2,
        CurveMath = 3,
        StandardVectors = 4,
        NormalFlow = 5,
        Tampering = 6,
        BoundaryAndErrors = 7
    };

    std::string trim(const std::string& input)
    {
        size_t start = 0;
        while (start < input.size() &&
               std::isspace(static_cast<unsigned char>(input[start])))
        {
            ++start;
        }

        size_t end = input.size();
        while (end > start &&
               std::isspace(static_cast<unsigned char>(input[end - 1])))
        {
            --end;
        }

        return input.substr(start, end - start);
    }

    bool readLine(const std::string& prompt, std::string& out)
    {
        std::cout << prompt;
        if (!std::getline(std::cin, out))
            return false;
        return true;
    }

    bool readMenuChoice(const std::string& prompt, int minVal, int maxVal, int& choice)
    {
        while (true)
        {
            std::string line;
            if (!readLine(prompt, line))
                return false;

            const std::string cleaned = trim(line);
            if (cleaned.empty())
            {
                std::cout << "Ошибка: пустой ввод. Введите число от "
                          << minVal << " до " << maxVal << ".\n";
                continue;
            }

            try
            {
                size_t pos = 0;
                const int val = std::stoi(cleaned, &pos, 10);
                if (pos != cleaned.size() || val < minVal || val > maxVal)
                {
                    std::cout << "Ошибка: введите целое число от "
                              << minVal << " до " << maxVal << ".\n";
                    continue;
                }
                choice = val;
                return true;
            }
            catch (...)
            {
                std::cout << "Ошибка: некорректное число. Введите значение от "
                          << minVal << " до " << maxVal << ".\n";
            }
        }
    }

    bool saveBinaryFile(const fs::path& path, const std::vector<uint8_t>& data)
    {
        std::ofstream file(path, std::ios::binary);
        if (!file)
            return false;

        if (!data.empty())
        {
            file.write(
                reinterpret_cast<const char*>(data.data()),
                static_cast<std::streamsize>(data.size()));
        }
        return file.good();
    }

    bool loadBinaryFile(const fs::path& path, std::vector<uint8_t>& data)
    {
        std::ifstream file(path, std::ios::binary);
        if (!file)
            return false;

        data.assign(
            std::istreambuf_iterator<char>(file),
            std::istreambuf_iterator<char>());
        return file.good() || file.eof();
    }

    bool isPrintableText(const std::vector<uint8_t>& data)
    {
        for (uint8_t b : data)
        {
            if (b < 0x20U && b != '\n' && b != '\r' && b != '\t')
                return false;
        }
        return true;
    }

    void printMessagePreview(const std::vector<uint8_t>& message)
    {
        std::cout << "Сообщение (" << message.size() << " байт):\n";
        if (message.empty())
        {
            std::cout << "  <пустое сообщение>\n";
            return;
        }

        if (isPrintableText(message) && message.size() <= 512)
        {
            std::cout << "  ";
            std::cout.write(
                reinterpret_cast<const char*>(message.data()),
                static_cast<std::streamsize>(message.size()));
            std::cout << '\n';
        }
        else
        {
            const size_t previewLen = std::min<size_t>(message.size(), 64);
            std::cout << "  HEX (первые " << previewLen << " байт): "
                      << BigIntCodec::bytesToHex(message.data(), previewLen);
            if (message.size() > previewLen)
                std::cout << "...";
            std::cout << '\n';
        }
    }

    class BignConsoleApp
    {
    public:
        BignConsoleApp(fs::path keysDir, fs::path signedDir)
            : keysDir_(std::move(keysDir)),
              signedDir_(std::move(signedDir))
        {
            curve_.init();
        }

        void run()
        {
            prepareDirectories();
            tryAutoLoadKeys();

            bool running = true;
            while (running)
            {
                printMainMenu();

                int choice = 0;
                if (!readMenuChoice("Выберите пункт меню: ", 0, 6, choice))
                {
                    std::cout << "\nВходной поток закрыт. Завершение работы.\n";
                    break;
                }

                try
                {
                    switch (static_cast<MainMenuOption>(choice))
                    {
                    case MainMenuOption::Keys:
                        runKeysMenu();
                        break;
                    case MainMenuOption::Sign:
                        runSignMenu();
                        break;
                    case MainMenuOption::Verify:
                        runVerifyMenu();
                        break;
                    case MainMenuOption::Hash:
                        runHashMenu();
                        break;
                    case MainMenuOption::Tests:
                        runTestsMenu();
                        break;
                    case MainMenuOption::QuickDemo:
                        runQuickDemo();
                        break;
                    case MainMenuOption::Exit:
                        running = false;
                        std::cout << "Завершение программы.\n";
                        break;
                    }
                }
                catch (const std::exception& e)
                {
                    std::cout << "Ошибка при выполнении операции: " << e.what() << '\n';
                }
            }
        }

    private:
        CurveParams curve_;
        PrivateKey privateKey_;
        PublicKey publicKey_;
        bool keysReady_ = false;
        fs::path keysDir_;
        fs::path signedDir_;

        void prepareDirectories() const
        {
            fs::create_directories(keysDir_);
            fs::create_directories(signedDir_);
        }

        void tryAutoLoadKeys()
        {
            if (loadKeysFromDir(keysDir_, false))
            {
                std::cout << "Ключи успешно загружены из директории \""
                          << keysDir_.string() << "\".\n";
            }
        }

        void printMainMenu() const
        {
            std::cout << "\n====================================================\n";
            std::cout << "             ЛАБОРАТОРНАЯ РАБОТА №7\n";
            std::cout << "      ЭЛЕКТРОННАЯ ПОДПИСЬ (СТБ 34.101.45 Bign)\n";
            std::cout << "====================================================\n";
            std::cout << "Кривая: bign-curve256v1 | Ключи: "
                      << (keysReady_ ? "загружены" : "не заданы")
                      << " | Каталог подписей: " << signedDir_.string() << "\n";
            std::cout << "----------------------------------------------------\n";
            std::cout << "1. Управление ключами и параметрами кривой\n";
            std::cout << "2. Формирование электронной подписи\n";
            std::cout << "3. Проверка электронной подписи\n";
            std::cout << "4. Хеширование belt-hash (СТБ 34.101.31)\n";
            std::cout << "5. Тестирование и верификация алгоритма\n";
            std::cout << "6. Быстрая демонстрация (ключи + подпись + проверка)\n";
            std::cout << "0. Выход\n";
            std::cout << "====================================================\n";
        }

        void printPublicKey(const PublicKey& pk) const
        {
            std::cout << "Открытый ключ Q = (Y.x, Y.y):\n";
            std::cout << "  Y.x = " << BigIntCodec::toFixedHex(pk.Y.x, 64) << '\n';
            std::cout << "  Y.y = " << BigIntCodec::toFixedHex(pk.Y.y, 64) << '\n';
            std::cout << "  Point2Bin(Q, 512) [64 байта LE]:\n  "
                      << BigIntCodec::bytesToHex(pk.to_bytes()) << '\n';
        }

        void printSignature(const Signature& sig) const
        {
            std::cout << "Электронная подпись (r = S0, s = S1):\n";
            std::cout << "  r (S0, 128 бит) = " << BigIntCodec::toFixedHex(sig.r, 32) << '\n';
            std::cout << "  s (S1, 256 бит) = " << BigIntCodec::toFixedHex(sig.s, 64) << '\n';
            std::cout << "  Формат СТБ 34.101.45 [48 байт LE]:\n  "
                      << BigIntCodec::bytesToHex(sig.to_bytes()) << '\n';
        }

        void printCurveParams() const
        {
            std::cout << "\n=== Параметры кривой bign-curve256v1 (СТБ 34.101.45) ===\n";
            std::cout << "Уравнение: y^2 = x^3 + a*x + b (mod p)\n";
            std::cout << "p   = " << BigIntCodec::toFixedHex(curve_.p, 64) << " (2^256 - 189)\n";
            std::cout << "a   = " << BigIntCodec::toFixedHex(curve_.a, 64) << " (p - 3)\n";
            std::cout << "b   = " << BigIntCodec::toFixedHex(curve_.b, 64) << '\n';
            std::cout << "G.x = " << BigIntCodec::toFixedHex(curve_.G.x, 64) << '\n';
            std::cout << "G.y = " << BigIntCodec::toFixedHex(curve_.G.y, 64) << '\n';
            std::cout << "q   = " << BigIntCodec::toFixedHex(curve_.q, 64) << '\n';
            std::cout << "Уровень стойкости l = 128 бит (2l = 256 бит), кофактор h = 1.\n";
        }

        void saveKeysToDir(const fs::path& dir) const
        {
            fs::create_directories(dir);
            const auto skBytes = privateKey_.to_bytes();
            const auto pkBytes = publicKey_.to_bytes();

            if (!saveBinaryFile(dir / "private.key", skBytes))
                throw std::runtime_error("Не удалось сохранить закрытый ключ.");
            if (!saveBinaryFile(dir / "public.key", pkBytes))
                throw std::runtime_error("Не удалось сохранить открытый ключ.");
        }

        bool loadKeysFromDir(const fs::path& dir, bool verbose)
        {
            std::vector<uint8_t> skBytes;
            std::vector<uint8_t> pkBytes;

            if (!loadBinaryFile(dir / "private.key", skBytes) ||
                !loadBinaryFile(dir / "public.key", pkBytes))
            {
                if (verbose)
                    std::cout << "Файлы ключей не найдены в директории \"" << dir.string() << "\".\n";
                return false;
            }

            try
            {
                PrivateKey loadedSk = PrivateKey::from_bytes(skBytes.data(), skBytes.size());
                PublicKey loadedPk = PublicKey::from_bytes(pkBytes.data(), pkBytes.size());

                if (!BignUtils::validateKeypair(curve_, loadedSk, loadedPk))
                {
                    if (verbose)
                        std::cout << "Ошибка: загруженные ключи не соответствуют кривой bign-curve256v1.\n";
                    return false;
                }

                privateKey_ = loadedSk;
                publicKey_ = loadedPk;
                keysReady_ = true;
                return true;
            }
            catch (const std::exception& e)
            {
                if (verbose)
                    std::cout << "Ошибка чтения ключей: " << e.what() << '\n';
                return false;
            }
        }

        // ---------------- Подменю 1: Управление ключами ----------------

        void runKeysMenu()
        {
            while (true)
            {
                std::cout << "\n-------- УПРАВЛЕНИЕ КЛЮЧАМИ И ПАРАМЕТРАМИ --------\n";
                std::cout << "1. Сгенерировать новую ключевую пару и сохранить\n";
                std::cout << "2. Загрузить ключи из файлов\n";
                std::cout << "3. Сохранить текущие ключи в файлы\n";
                std::cout << "4. Показать текущие ключи\n";
                std::cout << "5. Проверить согласованность ключевой пары (Y == x*G)\n";
                std::cout << "6. Показать параметры кривой bign-curve256v1\n";
                std::cout << "0. Назад в главное меню\n";

                int choice = 0;
                if (!readMenuChoice("Выберите действие: ", 0, 6, choice))
                    return;

                switch (static_cast<KeyMenuOption>(choice))
                {
                case KeyMenuOption::Generate:
                    handleGenerateKeys();
                    break;
                case KeyMenuOption::Load:
                    if (loadKeysFromDir(keysDir_, true))
                        std::cout << "Ключевая пара успешно загружена и проверена.\n";
                    break;
                case KeyMenuOption::Save:
                    if (!keysReady_)
                    {
                        std::cout << "Ключи ещё не созданы и не загружены.\n";
                    }
                    else
                    {
                        saveKeysToDir(keysDir_);
                        std::cout << "Ключи сохранены в \"" << (keysDir_ / "private.key").string()
                                  << "\" и \"" << (keysDir_ / "public.key").string() << "\".\n";
                    }
                    break;
                case KeyMenuOption::Show:
                    if (!keysReady_)
                    {
                        std::cout << "Ключи не загружены.\n";
                    }
                    else
                    {
                        std::cout << "\n=== Текущая ключевая пара ===\n";
                        std::cout << "Закрытый ключ d (x):\n  "
                                  << BigIntCodec::toFixedHex(privateKey_.x, 64) << '\n';
                        std::cout << "  Int2Bin(d, 256) [32 байта LE]:\n  "
                                  << BigIntCodec::bytesToHex(privateKey_.to_bytes()) << '\n';
                        printPublicKey(publicKey_);
                    }
                    break;
                case KeyMenuOption::Validate:
                    if (!keysReady_)
                    {
                        std::cout << "Ключи не загружены.\n";
                    }
                    else
                    {
                        const bool ok = BignUtils::validateKeypair(curve_, privateKey_, publicKey_);
                        std::cout << (ok
                            ? "Ключевая пара корректна: 1 <= x < q и Y == x * G на кривой bign-curve256v1.\n"
                            : "ОШИБКА: ключевая пара несогласована!\n");
                    }
                    break;
                case KeyMenuOption::ShowCurve:
                    printCurveParams();
                    break;
                case KeyMenuOption::Back:
                    return;
                }
            }
        }

        void handleGenerateKeys()
        {
            std::cout << "\n=== Генерация ключевой пары СТБ 34.101.45 ===\n";
            if (!Bign::generate_keypair(curve_, privateKey_, publicKey_))
            {
                std::cout << "Ошибка генерации ключевой пары.\n";
                return;
            }

            keysReady_ = true;
            saveKeysToDir(keysDir_);

            std::cout << "Закрытый ключ d (x):\n  "
                      << BigIntCodec::toFixedHex(privateKey_.x, 64) << '\n';
            printPublicKey(publicKey_);
            std::cout << "Ключи сохранены в директорию \"" << keysDir_.string() << "\".\n";
        }

        // ---------------- Подменю 2: Подписание данных ----------------

        void runSignMenu()
        {
            while (true)
            {
                std::cout << "\n-------- ФОРМИРОВАНИЕ ЭЛЕКТРОННОЙ ПОДПИСИ --------\n";
                std::cout << "Текущий каталог сохранения: " << signedDir_.string() << "\n";
                std::cout << "1. Подписать сообщение из консоли\n";
                std::cout << "2. Подписать файл\n";
                std::cout << "3. Изменить каталог сохранения подписанных файлов\n";
                std::cout << "0. Назад в главное меню\n";

                int choice = 0;
                if (!readMenuChoice("Выберите действие: ", 0, 3, choice))
                    return;

                switch (static_cast<SignMenuOption>(choice))
                {
                case SignMenuOption::SignConsole:
                    handleSignConsole();
                    break;
                case SignMenuOption::SignFile:
                    handleSignFile();
                    break;
                case SignMenuOption::ChangeSignedDir:
                    handleChangeSignedDir();
                    break;
                case SignMenuOption::Back:
                    return;
                }
            }
        }

        void signAndStore(
            const std::vector<uint8_t>& message,
            const std::string& originalFilename)
        {
            if (!keysReady_)
            {
                std::cout << "Сначала сгенерируйте или загрузите ключи (пункт 1 главного меню).\n";
                return;
            }

            Signature sig;
            BignSignTrace trace;
            if (!BignUtils::signWithTrace(
                    curve_, privateKey_, message.data(), message.size(), sig, trace))
            {
                std::cout << "Ошибка при формировании электронной подписи.\n";
                return;
            }

            std::cout << "\n=== Результат формирования подписи ===\n";
            printMessagePreview(message);
            std::cout << "Хеш H = belt-hash(message):\n  "
                      << BigIntCodec::bytesToHex(trace.messageHash) << '\n';
            printPublicKey(publicKey_);
            std::cout << "Промежуточная точка R = k * G:\n";
            std::cout << "  R.x = " << BigIntCodec::toFixedHex(trace.pointR.x, 64) << '\n';
            std::cout << "  R.y = " << BigIntCodec::toFixedHex(trace.pointR.y, 64) << '\n';
            printSignature(sig);

            fs::create_directories(signedDir_);
            const fs::path latestMsgPath = signedDir_ / "message.bin";
            const fs::path latestSigPath = signedDir_ / "signature.bin";

            if (!saveBinaryFile(latestMsgPath, message) ||
                !saveBinaryFile(latestSigPath, trace.signatureBytes))
            {
                throw std::runtime_error("Не удалось сохранить подписанные данные в директорию.");
            }

            std::cout << "\nСохранено для последующей проверки:\n";
            std::cout << "  Сообщение: " << latestMsgPath.string() << '\n';
            std::cout << "  Подпись:   " << latestSigPath.string() << '\n';

            if (!originalFilename.empty() && originalFilename != "message.bin")
            {
                const fs::path namedMsgPath = signedDir_ / originalFilename;
                const fs::path namedSigPath = signedDir_ / (originalFilename + ".sig");
                if (saveBinaryFile(namedMsgPath, message) &&
                    saveBinaryFile(namedSigPath, trace.signatureBytes))
                {
                    std::cout << "  Копия файла: " << namedMsgPath.string() << '\n';
                    std::cout << "  Файл подписи: " << namedSigPath.string() << '\n';
                }
            }
        }

        void handleSignConsole()
        {
            std::string text;
            if (!readLine("Введите сообщение для подписания: ", text))
                return;

            const std::vector<uint8_t> message(text.begin(), text.end());
            signAndStore(message, "");
        }

        void handleSignFile()
        {
            std::string pathStr;
            if (!readLine("Введите путь к файлу: ", pathStr))
                return;

            pathStr = trim(pathStr);
            if (pathStr.empty())
            {
                std::cout << "Ошибка: путь к файлу не может быть пустым.\n";
                return;
            }

            std::vector<uint8_t> message;
            if (!loadBinaryFile(pathStr, message))
            {
                std::cout << "Ошибка: не удалось открыть файл \"" << pathStr << "\".\n";
                return;
            }

            const std::string baseName = fs::path(pathStr).filename().string();
            signAndStore(message, baseName);
        }

        void handleChangeSignedDir()
        {
            std::string newDir;
            if (!readLine("Введите новый путь к каталогу подписанных файлов: ", newDir))
                return;

            newDir = trim(newDir);
            if (newDir.empty())
            {
                std::cout << "Ошибка: путь не может быть пустым.\n";
                return;
            }

            fs::path candidate(newDir);
            fs::create_directories(candidate);
            signedDir_ = candidate;
            std::cout << "Каталог сохранения изменён на \"" << signedDir_.string() << "\".\n";
        }

        // ---------------- Подменю 3: Проверка подписи ----------------

        void runVerifyMenu()
        {
            while (true)
            {
                std::cout << "\n-------- ПРОВЕРКА ЭЛЕКТРОННОЙ ПОДПИСИ --------\n";
                std::cout << "1. Проверить подпись сообщения из консоли\n";
                std::cout << "2. Проверить сохранённую подпись из каталога ("
                          << signedDir_.string() << ")\n";
                std::cout << "3. Проверить произвольные файлы (сообщение и подпись)\n";
                std::cout << "0. Назад в главное меню\n";

                int choice = 0;
                if (!readMenuChoice("Выберите действие: ", 0, 3, choice))
                    return;

                switch (static_cast<VerifyMenuOption>(choice))
                {
                case VerifyMenuOption::VerifyConsole:
                    handleVerifyConsole();
                    break;
                case VerifyMenuOption::VerifySaved:
                    handleVerifySaved();
                    break;
                case VerifyMenuOption::VerifyCustomFiles:
                    handleVerifyCustomFiles();
                    break;
                case VerifyMenuOption::Back:
                    return;
                }
            }
        }

        void verifyAndReport(
            const PublicKey& pk,
            const std::vector<uint8_t>& message,
            const Signature& sig) const
        {
            BignVerifyTrace trace;
            const bool valid = BignUtils::verifyWithTrace(
                curve_, pk, message.data(), message.size(), sig, trace);

            std::cout << "\n=== Результат проверки подписи ===\n";
            printMessagePreview(message);
            const auto msgHash = BeltHash::hash(message);
            std::cout << "Хеш H = belt-hash(message):\n  "
                      << BigIntCodec::bytesToHex(msgHash) << '\n';
            printPublicKey(pk);
            printSignature(sig);

            if (!trace.pointV.infinite)
            {
                std::cout << "Промежуточная точка V = (S1+H)*G + (S0+2^128)*Q:\n";
                std::cout << "  V.x = " << BigIntCodec::toFixedHex(trace.pointV.x, 64) << '\n';
                std::cout << "  V.y = " << BigIntCodec::toFixedHex(trace.pointV.y, 64) << '\n';
                std::cout << "  Вычислено t (LE): "
                          << BigIntCodec::bytesToHex(trace.computedT) << '\n';
                std::cout << "  Ожидалось S0(LE): "
                          << BigIntCodec::bytesToHex(trace.expectedS0) << '\n';
            }

            std::cout << "\nРезультат проверки: "
                      << (valid
                          ? "Signature valid (подпись действительна)\n"
                          : "Signature invalid (подпись недействительна)\n");
        }

        void handleVerifyConsole()
        {
            if (!keysReady_)
            {
                std::cout << "Сначала сгенерируйте или загрузите открытый ключ.\n";
                return;
            }

            std::string text;
            if (!readLine("Введите сообщение: ", text))
                return;

            std::cout << "Формат ввода подписи:\n";
            std::cout << "  1. Ввести компоненты r (HEX) и s (HEX) по отдельности\n";
            std::cout << "  2. Ввести 48-байтную подпись СТБ 34.101.45 одной HEX-строкой (96 символов)\n";

            int mode = 1;
            if (!readMenuChoice("Выберите формат: ", 1, 2, mode))
                return;

            Signature sig;
            try
            {
                if (mode == 1)
                {
                    std::string rHex;
                    std::string sHex;
                    if (!readLine("Введите r (S0, HEX): ", rHex))
                        return;
                    if (!readLine("Введите s (S1, HEX): ", sHex))
                        return;

                    rHex = trim(rHex);
                    sHex = trim(sHex);
                    if (rHex.empty() || sHex.empty())
                        throw std::invalid_argument("Пустые значения r или s.");

                    sig.r = BigInt(rHex);
                    sig.s = BigInt(sHex);
                }
                else
                {
                    std::string sigHex;
                    if (!readLine("Введите подпись (96 HEX-символов): ", sigHex))
                        return;

                    const auto sigBytes = BigIntCodec::hexToBytes(sigHex);
                    sig = Signature::from_bytes(sigBytes.data(), sigBytes.size());
                }
            }
            catch (const std::exception& e)
            {
                std::cout << "Некорректный формат подписи: " << e.what() << '\n';
                return;
            }

            const std::vector<uint8_t> message(text.begin(), text.end());
            verifyAndReport(publicKey_, message, sig);
        }

        void handleVerifySaved()
        {
            if (!keysReady_)
            {
                std::cout << "Открытый ключ не загружен. Загрузите или сгенерируйте ключи.\n";
                return;
            }

            const fs::path msgPath = signedDir_ / "message.bin";
            const fs::path sigPath = signedDir_ / "signature.bin";

            std::vector<uint8_t> message;
            std::vector<uint8_t> sigBytes;

            if (!loadBinaryFile(msgPath, message))
            {
                std::cout << "Файл сообщения не найден: " << msgPath.string() << '\n';
                return;
            }
            if (!loadBinaryFile(sigPath, sigBytes))
            {
                std::cout << "Файл подписи не найден: " << sigPath.string() << '\n';
                return;
            }

            const Signature sig = Signature::from_bytes(sigBytes.data(), sigBytes.size());
            verifyAndReport(publicKey_, message, sig);
        }

        void handleVerifyCustomFiles()
        {
            std::string msgPath;
            std::string sigPath;
            std::string pkPath;

            if (!readLine("Введите путь к файлу сообщения: ", msgPath))
                return;
            if (!readLine("Введите путь к файлу подписи (.bin / .sig): ", sigPath))
                return;
            if (!readLine("Введите путь к файлу открытого ключа (Enter — текущий ключ): ", pkPath))
                return;

            msgPath = trim(msgPath);
            sigPath = trim(sigPath);
            pkPath = trim(pkPath);

            PublicKey verifyKey;
            if (pkPath.empty())
            {
                if (!keysReady_)
                {
                    std::cout << "Текущий открытый ключ не загружен и путь к ключу не указан.\n";
                    return;
                }
                verifyKey = publicKey_;
            }
            else
            {
                std::vector<uint8_t> pkBytes;
                if (!loadBinaryFile(pkPath, pkBytes))
                {
                    std::cout << "Не удалось открыть файл открытого ключа: " << pkPath << '\n';
                    return;
                }
                verifyKey = PublicKey::from_bytes(pkBytes.data(), pkBytes.size());
            }

            std::vector<uint8_t> message;
            std::vector<uint8_t> sigBytes;
            if (!loadBinaryFile(msgPath, message))
            {
                std::cout << "Не удалось открыть файл сообщения: " << msgPath << '\n';
                return;
            }
            if (!loadBinaryFile(sigPath, sigBytes))
            {
                std::cout << "Не удалось открыть файл подписи: " << sigPath << '\n';
                return;
            }

            const Signature sig = Signature::from_bytes(sigBytes.data(), sigBytes.size());
            verifyAndReport(verifyKey, message, sig);
        }

        // ---------------- Подменю 4: Хеширование belt-hash ----------------

        void runHashMenu()
        {
            while (true)
            {
                std::cout << "\n-------- ХЕШИРОВАНИЕ BELT-HASH (СТБ 34.101.31) --------\n";
                std::cout << "1. Вычислить belt-hash для строки из консоли\n";
                std::cout << "2. Вычислить belt-hash для файла\n";
                std::cout << "0. Назад в главное меню\n";

                int choice = 0;
                if (!readMenuChoice("Выберите действие: ", 0, 2, choice))
                    return;

                switch (static_cast<HashMenuOption>(choice))
                {
                case HashMenuOption::HashConsole:
                {
                    std::string text;
                    if (!readLine("Введите текст для хеширования: ", text))
                        return;
                    const std::vector<uint8_t> bytes(text.begin(), text.end());
                    const auto digest = BeltHash::hash(bytes);
                    std::cout << "belt-hash (" << bytes.size() << " байт):\n  "
                              << BigIntCodec::bytesToHex(digest) << '\n';
                    break;
                }
                case HashMenuOption::HashFile:
                {
                    std::string pathStr;
                    if (!readLine("Введите путь к файлу: ", pathStr))
                        return;
                    pathStr = trim(pathStr);
                    std::vector<uint8_t> data;
                    if (!loadBinaryFile(pathStr, data))
                    {
                        std::cout << "Не удалось открыть файл \"" << pathStr << "\".\n";
                        break;
                    }
                    const auto digest = BeltHash::hash(data);
                    std::cout << "Файл: " << pathStr << " (" << data.size() << " байт)\n";
                    std::cout << "belt-hash:\n  " << BigIntCodec::bytesToHex(digest) << '\n';
                    break;
                }
                case HashMenuOption::Back:
                    return;
                }
            }
        }

        // ---------------- Подменю 5: Тестирование ----------------

        void runTestsMenu()
        {
            BignTestSuite suite(curve_, std::cout);

            while (true)
            {
                std::cout << "\n-------- ТЕСТИРОВАНИЕ И ВЕРИФИКАЦИЯ --------\n";
                std::cout << "1. Выполнить все тесты (6 групп)\n";
                std::cout << "2. Тест 1: Эталонные векторы belt-compress и belt-hash (СТБ 34.101.31)\n";
                std::cout << "3. Тест 2: Параметры кривой bign-curve256v1 и операции на ЭК\n";
                std::cout << "4. Тест 3: Эталонные тест-векторы СТБ 34.101.45 (Приложение В.3.1–В.3.4)\n";
                std::cout << "5. Тест 4: Штатный сценарий подписи и проверки с трассировкой\n";
                std::cout << "6. Тест 5: Негативные тесты (модификация сообщения, r, s, ключа)\n";
                std::cout << "7. Тест 6: Граничные случаи и некорректные входные данные\n";
                std::cout << "0. Назад в главное меню\n";

                int choice = 0;
                if (!readMenuChoice("Выберите тест: ", 0, 7, choice))
                    return;

                switch (static_cast<TestMenuOption>(choice))
                {
                case TestMenuOption::RunAll:
                    suite.runAll();
                    break;
                case TestMenuOption::BeltHash:
                    suite.runBeltHashTests();
                    break;
                case TestMenuOption::CurveMath:
                    suite.runCurveMathTests();
                    break;
                case TestMenuOption::StandardVectors:
                    suite.runStandardVectorTests();
                    break;
                case TestMenuOption::NormalFlow:
                    suite.runNormalFlowTest();
                    break;
                case TestMenuOption::Tampering:
                    suite.runTamperingTests();
                    break;
                case TestMenuOption::BoundaryAndErrors:
                    suite.runBoundaryAndErrorTests();
                    break;
                case TestMenuOption::Back:
                    return;
                }
            }
        }

        // ---------------- Пункт 6: Быстрая демонстрация ----------------

        void runQuickDemo()
        {
            std::cout << "\n====================================================\n";
            std::cout << "  БЫСТРАЯ ДЕМОНСТРАЦИЯ ЭЦП СТБ 34.101.45 (Bign)\n";
            std::cout << "====================================================\n";

            handleGenerateKeys();
            if (!keysReady_)
                return;

            const std::string sampleText =
                "Демонстрационное сообщение для лабораторной работы №7 (СТБ 34.101.45)";
            const std::vector<uint8_t> message(sampleText.begin(), sampleText.end());

            signAndStore(message, "");

            std::cout << "\n--- Проверка сохранённой действительной подписи ---\n";
            handleVerifySaved();

            std::cout << "\n--- Проверка при искажении 1 байта сообщения ---\n";
            std::vector<uint8_t> sigBytes;
            if (loadBinaryFile(signedDir_ / "signature.bin", sigBytes))
            {
                const Signature sig = Signature::from_bytes(sigBytes.data(), sigBytes.size());
                std::vector<uint8_t> tampered = message;
                tampered.back() ^= 0x01U;
                verifyAndReport(publicKey_, tampered, sig);
            }
        }
    };

    void printUsage(const char* prog)
    {
        std::cout << "Использование: " << prog << " [опции] [каталог_подписей]\n"
                  << "Опции:\n"
                  << "  --dir <путь>       Каталог для сохранения подписанных файлов (по умолчанию: signed)\n"
                  << "  --keys-dir <путь>  Каталог для хранения ключей (по умолчанию: keys)\n"
                  << "  --help, -h         Показать справку\n";
    }
} // namespace

int main(int argc, char* argv[])
{
    try
    {
        fs::path keysDir = "keys";
        fs::path signedDir = "signed";

        for (int i = 1; i < argc; ++i)
        {
            const std::string arg = argv[i];
            if (arg == "--help" || arg == "-h")
            {
                printUsage(argv[0]);
                return 0;
            }
            if (arg == "--dir" && i + 1 < argc)
            {
                signedDir = argv[++i];
            }
            else if (arg == "--keys-dir" && i + 1 < argc)
            {
                keysDir = argv[++i];
            }
            else if (!arg.empty() && arg[0] != '-')
            {
                signedDir = arg;
            }
            else
            {
                std::cerr << "Неизвестный аргумент: " << arg << '\n';
                printUsage(argv[0]);
                return 1;
            }
        }

        BignConsoleApp app(keysDir, signedDir);
        app.run();
        return 0;
    }
    catch (const std::exception& e)
    {
        std::cerr << "Критическая ошибка: " << e.what() << '\n';
        return 1;
    }
}
