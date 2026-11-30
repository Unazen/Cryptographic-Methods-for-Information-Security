#include "bign.hpp"
#include "belt_hash.hpp"

#include <sstream>
#include <iterator>
#include <stdexcept>

#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include <iomanip>
#include <limits>
#include <filesystem>
#include <cstdint>

namespace fs = std::filesystem;

namespace
{
	enum class Menu
	{
		GenerateKeys = 1,
		SignConsole,
		SignFile,
		VerifyConsole,
		VerifyFile,
		ShowKeys,
		Exit
	};

	const std::string KEY_DIR = "keys";
	const std::string SIGN_DIR = "signed";

	PrivateKey privateKey;
	PublicKey publicKey;

	bool keysReady = false;

	void prepareDirectories()
	{
		fs::create_directories(KEY_DIR);
		fs::create_directories(SIGN_DIR);
	}

	std::string bytesToHex(
		const std::vector<uint8_t> &data)
	{
		std::ostringstream out;

		for (uint8_t b : data)
		{
			out << std::hex
				<< std::uppercase
				<< std::setw(2)
				<< std::setfill('0')
				<< static_cast<int>(b);
		}

		return out.str();
	}

	void printBytes(
		const std::vector<uint8_t> &data)
	{
		std::cout << bytesToHex(data) << '\n';
	}

	bool saveBinary(
		const std::string &path,
		const std::vector<uint8_t> &data)
	{
		std::ofstream file(
			path,
			std::ios::binary);

		if (!file)
			return false;

		if (!data.empty())
		{
			file.write(
				reinterpret_cast<const char *>(data.data()),
				static_cast<std::streamsize>(data.size()));
		}

		return file.good();
	}

	bool loadBinary(
		const std::string &path,
		std::vector<uint8_t> &data)
	{
		std::ifstream file(
			path,
			std::ios::binary);

		if (!file)
			return false;

		data.assign(
			std::istreambuf_iterator<char>(file),
			std::istreambuf_iterator<char>());

		return file.good() || file.eof();
	}

	void saveKeys()
	{
		auto sk = privateKey.to_bytes();
		auto pk = publicKey.to_bytes();

		if (!saveBinary(KEY_DIR + "/private.key", sk))
			throw std::runtime_error("Ошибка сохранения закрытого ключа");

		if (!saveBinary(KEY_DIR + "/public.key", pk))
			throw std::runtime_error("Ошибка сохранения открытого ключа");
	}

	bool loadKeys()
	{
		std::vector<uint8_t> sk;
		std::vector<uint8_t> pk;

		if (!loadBinary(KEY_DIR + "/private.key", sk))
			return false;

		if (!loadBinary(KEY_DIR + "/public.key", pk))
			return false;

		privateKey = PrivateKey::from_bytes(
			sk.data(), sk.size());

		publicKey = PublicKey::from_bytes(
			pk.data(), pk.size());

		keysReady = true;

		return true;
	}

	void printPublicKey()
	{
		std::cout << "\nОткрытый ключ:\n";

		std::cout << "Y.x = "
				  << publicKey.Y.x.toHex()
				  << '\n';

		std::cout << "Y.y = "
				  << publicKey.Y.y.toHex()
				  << '\n';
	}

	void printSignature(const Signature &sig)
	{
		std::cout << "\nЭлектронная подпись:\n";

		std::cout << "r = "
				  << sig.r.toHex()
				  << '\n';

		std::cout << "s = "
				  << sig.s.toHex()
				  << '\n';
	}

	void printMessageHash(
		const std::vector<uint8_t> &message)
	{
		auto hash = BeltHash::hash(message);

		std::cout << "\nBELT-HASH(message):\n";

		printBytes(hash);
	}

	void generateKeys(const CurveParams &curve)
	{
		std::cout << "\n=== Генерация ключей ===\n";

		if (!Bign::generate_keypair(
				curve,
				privateKey,
				publicKey))
		{
			std::cout << "Ошибка генерации ключей.\n";
			return;
		}

		keysReady = true;

		saveKeys();

		std::cout << "\nЗакрытый ключ:\n";
		std::cout << privateKey.x.toHex() << '\n';

		printPublicKey();

		std::cout << "\nКлючи сохранены в директорию keys/.\n";
	}

	std::vector<uint8_t> readConsoleMessage()
	{
		std::string text;

		std::cout << "Введите сообщение: ";

		std::getline(std::cin, text);

		return std::vector<uint8_t>(
			text.begin(),
			text.end());
	}

	bool readMessageFile(
		const std::string &path,
		std::vector<uint8_t> &message)
	{
		return loadBinary(path, message);
	}

	void saveSignatureData(
		const std::vector<uint8_t> &message,
		const Signature &sig)
	{
		auto signature = sig.to_bytes();

		if (!saveBinary(
				SIGN_DIR + "/message.bin",
				message))
		{
			throw std::runtime_error("Ошибка сохранения сообщения");
		}

		if (!saveBinary(
				SIGN_DIR + "/signature.bin",
				signature))
		{
			throw std::runtime_error("Ошибка сохранения подписи");
		}
	}

	void signMessage(
		const CurveParams &curve,
		const std::vector<uint8_t> &message)
	{
		if (!keysReady)
		{
			std::cout << "Сначала необходимо создать или загрузить ключи.\n";
			return;
		}

		Signature sig;

		std::cout << "\n=== Формирование подписи ===\n";

		std::cout << "Сообщение:\n";

		std::cout.write(
			reinterpret_cast<const char *>(message.data()),
			static_cast<std::streamsize>(message.size()));

		std::cout << '\n';

		printMessageHash(message);

		if (!Bign::sign(
				curve,
				privateKey,
				message.data(),
				message.size(),
				sig))
		{
			std::cout << "Ошибка формирования подписи.\n";
			return;
		}

		printPublicKey();

		printSignature(sig);

		saveSignatureData(message, sig);

		std::cout << "\nСообщение сохранено: "
				  << SIGN_DIR << "/message.bin\n";

		std::cout << "Подпись сохранена: "
				  << SIGN_DIR << "/signature.bin\n";
	}

	void signConsole(const CurveParams &curve)
	{
		auto message = readConsoleMessage();

		signMessage(curve, message);
	}

	void signFile(const CurveParams &curve)
	{
		std::string path;

		std::cout << "Введите путь к файлу: ";
		std::getline(std::cin, path);

		std::vector<uint8_t> message;

		if (!readMessageFile(path, message))
		{
			std::cout << "Не удалось открыть файл.\n";
			return;
		}

		signMessage(curve, message);
	}

	bool verifyMessage(
		const CurveParams &curve,
		const PublicKey &pk,
		const std::vector<uint8_t> &message,
		const Signature &sig)
	{
		std::cout << "\n=== Проверка подписи ===\n";

		std::cout << "Сообщение:\n";

		std::cout.write(
			reinterpret_cast<const char *>(message.data()),
			static_cast<std::streamsize>(message.size()));

		std::cout << '\n';

		printMessageHash(message);

		bool valid = Bign::verify(
			curve,
			pk,
			message.data(),
			message.size(),
			sig);

		printSignature(sig);

		std::cout << "\nРезультат: ";

		if (valid)
			std::cout << "Signature valid\n";
		else
			std::cout << "Signature invalid\n";

		return valid;
	}

	void verifyConsole(const CurveParams &curve)
	{
		if (!keysReady)
		{
			std::cout << "Сначала загрузите открытый ключ.\n";
			return;
		}

		auto message = readConsoleMessage();

		std::string rText;
		std::string sText;

		std::cout << "Введите r (HEX): ";
		std::cin >> rText;

		std::cout << "Введите s (HEX): ";
		std::cin >> sText;

		std::cin.ignore(
			std::numeric_limits<std::streamsize>::max(),
			'\n');

		Signature sig;

		try
		{
			sig.r = BigInt(rText);
			sig.s = BigInt(sText);
		}
		catch (...)
		{
			std::cout << "Некорректная подпись.\n";
			return;
		}

		verifyMessage(
			curve,
			publicKey,
			message,
			sig);
	}

	void verifyFile(const CurveParams &curve)
	{
		if (!keysReady)
		{
			std::cout << "Открытый ключ не загружен.\n";
			return;
		}

		std::vector<uint8_t> message;
		std::vector<uint8_t> signatureData;

		if (!loadBinary(
				SIGN_DIR + "/message.bin",
				message))
		{
			std::cout << "Файл сообщения не найден.\n";
			return;
		}

		if (!loadBinary(
				SIGN_DIR + "/signature.bin",
				signatureData))
		{
			std::cout << "Файл подписи не найден.\n";
			return;
		}

		try
		{
			Signature sig = Signature::from_bytes(
				signatureData.data(),
				signatureData.size());

			verifyMessage(
				curve,
				publicKey,
				message,
				sig);
		}
		catch (const std::exception &e)
		{
			std::cout << "Ошибка чтения подписи: "
					  << e.what() << '\n';
		}
	}

	void showKeys()
	{
		if (!keysReady)
		{
			std::cout << "Ключи не загружены.\n";
			return;
		}

		std::cout << "\n=== Ключевая пара ===\n";

		std::cout << "Закрытый ключ x:\n"
				  << privateKey.x.toHex()
				  << '\n';

		printPublicKey();
	}

	void showMenu()
	{
		std::cout << "\n";
		std::cout << "====================================\n";
		std::cout << "       ЛАБОРАТОРНАЯ РАБОТА №7\n";
		std::cout << "        ЭЛЕКТРОННАЯ ПОДПИСЬ\n";
		std::cout << "====================================\n";

		std::cout << "1. Генерация ключевой пары\n";
		std::cout << "2. Подписать сообщение из консоли\n";
		std::cout << "3. Подписать файл\n";
		std::cout << "4. Проверить подпись из консоли\n";
		std::cout << "5. Проверить сохранённую подпись\n";
		std::cout << "6. Просмотреть ключи\n";
		std::cout << "7. Выход\n";

		std::cout << "====================================\n";
		std::cout << "Выберите пункт: ";
	}

	void run()
	{
		prepareDirectories();

		CurveParams curve;
		curve.init();

		// При запуске пытаемся загрузить ранее созданные ключи.
		try
		{
			if (loadKeys())
				std::cout << "Ключи успешно загружены.\n";
		}
		catch (...)
		{
			keysReady = false;
			std::cout << "Не удалось загрузить ключи.\n";
		}

		bool running = true;

		while (running)
		{
			showMenu();

			int choice;

			if (!(std::cin >> choice))
			{
				std::cin.clear();

				std::cin.ignore(
					std::numeric_limits<std::streamsize>::max(),
					'\n');

				std::cout << "Некорректный ввод.\n";

				continue;
			}

			std::cin.ignore(
				std::numeric_limits<std::streamsize>::max(),
				'\n');

			Menu selected = static_cast<Menu>(choice);

			try
			{
				switch (selected)
				{
				case Menu::GenerateKeys:
					generateKeys(curve);
					break;

				case Menu::SignConsole:
					signConsole(curve);
					break;

				case Menu::SignFile:
					signFile(curve);
					break;

				case Menu::VerifyConsole:
					verifyConsole(curve);
					break;

				case Menu::VerifyFile:
					verifyFile(curve);
					break;

				case Menu::ShowKeys:
					showKeys();
					break;

				case Menu::Exit:
					running = false;
					std::cout << "Завершение программы.\n";
					break;

				default:
					std::cout << "Неизвестный пункт меню.\n";
					break;
				}
			}
			catch (const std::exception &e)
			{
				std::cout << "Ошибка: "
						  << e.what() << '\n';
			}
		}
	}
}

int main()
{
	try
	{
		run();
	}
	catch (const std::exception &e)
	{
		std::cerr << "Критическая ошибка: "
				  << e.what() << '\n';

		return 1;
	}

	return 0;
}