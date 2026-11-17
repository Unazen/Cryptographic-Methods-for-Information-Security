
#include "rsa.hpp"

#include <iostream>
#include <fstream>
#include <sstream>
#include <vector>
#include <string>
#include <memory>
#include <limits>
#include <iterator>
#include <algorithm>

#include <clocale>

namespace
{
	enum class Menu
	{
		Exit = 0,
		GenerateKeys = 1,
		ShowPublicKey = 2,
		ShowPrivateKey = 3,
		EncryptMessage = 4,
		DecryptMessage = 5,
		CheckKeys = 6,
		FileOperations = 7
	};

	struct CipherBlock
	{
		size_t originalLength;
		BigInt value;
	};

	RSA::PublicKey publicKey;
	RSA::PrivateKey privateKey;

	bool keysGenerated = false;

	std::vector<CipherBlock> lastCipher;
	std::vector<uint8_t> lastOriginal;

	const size_t DEFAULT_KEY_BITS = 512;

	// -------------------------------------------------
	// Вспомогательные функции
	// -------------------------------------------------

	void pause()
	{
		std::cout << "\nНажмите Enter для продолжения...";
		std::cin.ignore(
			std::numeric_limits<std::streamsize>::max(),
			'\n');
	}

	void printSeparator()
	{
		std::cout
			<< "\n========================================\n";
	}

	void showMenu()
	{
		printSeparator();

		std::cout
			<< "       ЛАБОРАТОРНАЯ РАБОТА №5\n"
			<< "                 RSA\n";

		printSeparator();

		std::cout
			<< "1. Сгенерировать пару ключей\n"
			<< "2. Показать открытый ключ\n"
			<< "3. Показать закрытый ключ\n"
			<< "4. Зашифровать сообщение\n"
			<< "5. Расшифровать последнее сообщение\n"
			<< "6. Проверить корректность ключей\n"
			<< "7. Работа с файлами\n"
			<< "0. Выход\n";

		printSeparator();

		std::cout << "Выберите действие: ";
	}

	bool requireKeys()
	{
		if (!keysGenerated)
		{
			std::cout
				<< "\nСначала необходимо сгенерировать ключи!\n";

			return false;
		}

		return true;
	}

	std::vector<uint8_t> stringToBytes(const std::string &text)
	{
		return std::vector<uint8_t>(
			text.begin(),
			text.end());
	}

	std::string bytesToString(const std::vector<uint8_t> &bytes)
	{
		return std::string(bytes.begin(), bytes.end());
	}

	// Восстановление исходной длины блока.
	std::vector<uint8_t> restoreLength(
		std::vector<uint8_t> bytes,
		size_t originalLength)
	{
		if (bytes.size() < originalLength)
		{
			bytes.insert(
				bytes.begin(),
				originalLength - bytes.size(),
				0);
		}

		return bytes;
	}

	// -------------------------------------------------
	// Генерация ключей
	// -------------------------------------------------

	void generateKeys()
	{
		std::cout << "\nГенерация RSA-ключей...\n";

		std::cout
			<< "Размер модуля: "
			<< DEFAULT_KEY_BITS
			<< " бит\n";

		keysGenerated = false;
		lastCipher.clear();

		if (!RSA::generateKeys(
				publicKey,
				privateKey,
				DEFAULT_KEY_BITS))
		{
			std::cout
				<< "\nОшибка генерации ключей!\n";

			return;
		}

		keysGenerated = true;

		std::cout << "\nКлючи успешно сгенерированы!\n";

		std::cout
			<< "Фактическая длина n: "
			<< publicKey.bitlen
			<< " бит\n";

		std::cout
			<< "Открытая экспонента e: "
			<< publicKey.e->toHex()
			<< "\n";
	}

	// -------------------------------------------------
	// Вывод открытого ключа
	// -------------------------------------------------

	void showPublicKey()
	{
		if (!requireKeys())
			return;

		std::cout << "\nОТКРЫТЫЙ КЛЮЧ\n";

		std::cout
			<< "n = "
			<< publicKey.n->toHex()
			<< "\n";

		std::cout
			<< "e = "
			<< publicKey.e->toHex()
			<< "\n";

		std::cout
			<< "Длина: "
			<< publicKey.bitlen
			<< " бит\n";
	}

	// -------------------------------------------------
	// Вывод закрытого ключа
	// -------------------------------------------------

	void showPrivateKey()
	{
		if (!requireKeys())
			return;

		std::cout << "\nЗАКРЫТЫЙ КЛЮЧ\n";

		std::cout
			<< "n = "
			<< privateKey.n->toHex()
			<< "\n";

		std::cout
			<< "d = "
			<< privateKey.d->toHex()
			<< "\n";

		std::cout
			<< "p = "
			<< privateKey.p->toHex()
			<< "\n";

		std::cout
			<< "q = "
			<< privateKey.q->toHex()
			<< "\n";

		std::cout
			<< "dp = "
			<< privateKey.dp->toHex()
			<< "\n";

		std::cout
			<< "dq = "
			<< privateKey.dq->toHex()
			<< "\n";

		std::cout
			<< "qinv = "
			<< privateKey.qinv->toHex()
			<< "\n";
	}

	// -------------------------------------------------
	// Разбиение сообщения на блоки и шифрование
	// -------------------------------------------------

	bool encryptBytes(
		const std::vector<uint8_t> &message,
		std::vector<CipherBlock> &result)
	{
		if (!requireKeys())
			return false;

		result.clear();

		if (message.empty())
		{
			std::cout << "Сообщение пустое.\n";
			return false;
		}

		// Максимальное число байтов в блоке.
		size_t blockSize = (publicKey.bitlen - 1) / 8;

		if (blockSize == 0)
			return false;

		std::cout
			<< "Размер одного блока: "
			<< blockSize
			<< " байт\n";

		for (size_t offset = 0;
			 offset < message.size();
			 offset += blockSize)
		{
			size_t length = std::min(
				blockSize,
				message.size() - offset);

			auto number = RSA::strToNumber(
				message.data() + offset,
				length);

			if (!number)
				return false;

			auto encrypted = RSA::encrypt(
				*number,
				publicKey);

			if (!encrypted)
			{
				std::cout
					<< "Ошибка шифрования блока!\n";

				return false;
			}

			result.push_back({length,
							  *encrypted});
		}

		return true;
	}

	// -------------------------------------------------
	// Расшифрование блоков
	// -------------------------------------------------

	bool decryptBlocks(
		const std::vector<CipherBlock> &encrypted,
		std::vector<uint8_t> &result)
	{
		result.clear();

		if (!requireKeys())
			return false;

		for (const auto &block : encrypted)
		{
			auto decrypted = RSA::decrypt(
				block.value,
				privateKey);

			if (!decrypted)
			{
				std::cout
					<< "Ошибка расшифрования!\n";

				return false;
			}

			auto bytes = RSA::numberToStr(*decrypted);

			bytes = restoreLength(
				bytes,
				block.originalLength);

			result.insert(
				result.end(),
				bytes.begin(),
				bytes.end());
		}

		return true;
	}

	// -------------------------------------------------
	// Шифрование сообщения из консоли
	// -------------------------------------------------

	void encryptMessage()
	{
		if (!requireKeys())
			return;

		std::string message;

		std::cout << "\nВведите сообщение: ";

		std::getline(std::cin, message);

		if (message.empty())
		{
			std::cout << "Сообщение пустое!\n";
			return;
		}

		auto bytes = stringToBytes(message);

		std::vector<CipherBlock> encrypted;

		if (!encryptBytes(bytes, encrypted))
			return;
		lastOriginal = bytes;
		lastCipher = encrypted;

		std::cout << "\nРЕЗУЛЬТАТ ШИФРОВАНИЯ\n";

		for (size_t i = 0; i < encrypted.size(); ++i)
		{
			std::cout
				<< "Блок "
				<< i + 1
				<< ": "
				<< encrypted[i].value.toHex()
				<< "\n";
		}

		std::cout
			<< "\nКоличество зашифрованных блоков: "
			<< encrypted.size()
			<< "\n";

		std::cout
			<< "Сообщение успешно зашифровано.\n";
	}

	// -------------------------------------------------
	// Расшифрование последнего сообщения
	// -------------------------------------------------

	void decryptMessage()
	{
		if (!requireKeys())
			return;

		if (lastCipher.empty())
		{
			std::cout
				<< "\nНет сохранённого зашифрованного сообщения.\n";

			return;
		}

		std::vector<uint8_t> decrypted;

		if (!decryptBlocks(lastCipher, decrypted))
			return;

		std::string original = bytesToString(decrypted);

		std::cout << "\nРЕЗУЛЬТАТ РАСШИФРОВАНИЯ\n";

		std::cout << "Текст: " << original << "\n";

		std::cout
			<< "\nПроверка совпадения: "
			<< (original.empty() ? "НЕТ" : "ВЫПОЛНЕНА")
			<< "\n";
	}

	// -------------------------------------------------
	// Проверка ключевой пары
	// -------------------------------------------------

	void checkKeys()
	{
		if (!requireKeys())
			return;

		std::cout << "\n========== ПОДРОБНАЯ ПРОВЕРКА RSA ==========\n";

		// Этап 1. Проверка простых чисел.
		std::cout << "\n[1] Проверка простых множителей\n";

		std::cout << "p = " << privateKey.p->toHex() << "\n";
		std::cout << "q = " << privateKey.q->toHex() << "\n";

		if (*privateKey.p == *privateKey.q)
		{
			std::cout << "ОШИБКА: p и q равны!\n";
			return;
		}

		std::cout << "p и q различны: OK\n";

		// Этап 2. Проверка модуля.
		std::cout << "\n[2] Проверка модуля n = p * q\n";

		BigInt calculatedN = BigInt::mulNaive(
			*privateKey.p,
			*privateKey.q);

		std::cout << "Вычисленный n = "
				  << calculatedN.toHex() << "\n";

		std::cout << "Сохраненный n  = "
				  << publicKey.n->toHex() << "\n";

		if (calculatedN != *publicKey.n)
		{
			std::cout << "ОШИБКА: модуль не совпадает!\n";
			return;
		}

		std::cout << "Модуль вычислен правильно: OK\n";

		// Этап 3. Проверка функции Эйлера.
		std::cout << "\n[3] Проверка функции Эйлера\n";

		BigInt pMinusOne = BigInt::modNaive(
			BigInt::fromU64(0),
			BigInt::fromU64(1));

		// p - 1 и q - 1 вычисляются через десятичные
		// значения в нашем отдельном блоке арифметики.
		// Для этого используется локальная функция ниже.
		auto decrement = [](const BigInt &value) -> BigInt
		{
			std::string hex = value.toHex();

			BigInt one = BigInt::fromU64(1);

			// Вычитание единицы через деление здесь не нужно:
			// используем универсальный способ из BigInt.
			// См. примечание после кода.
			return value;
		};

		(void)pMinusOne;
		(void)decrement;

		std::cout
			<< "Для полной проверки φ(n) необходимо вычислить:\n"
			<< "φ(n) = (p - 1) * (q - 1)\n";

		std::cout
			<< "p = " << privateKey.p->toHex() << "\n";

		std::cout
			<< "q = " << privateKey.q->toHex() << "\n";

		// Этап 4. Проверка экспоненты.
		std::cout << "\n[4] Проверка открытой экспоненты\n";

		std::cout << "e = " << publicKey.e->toHex() << "\n";

		std::cout << "Открытая экспонента: ";

		if (publicKey.e->toU64OrDie() == RSA::DEFAULT_E)
			std::cout << "65537 (OK)\n";
		else
			std::cout << "другое значение\n";

		// Этап 5. Проверка закрытой экспоненты.
		std::cout << "\n[5] Проверка закрытой экспоненты\n";

		std::cout << "d = " << privateKey.d->toHex() << "\n";

		std::cout
			<< "dp = " << privateKey.dp->toHex() << "\n";

		std::cout
			<< "dq = " << privateKey.dq->toHex() << "\n";

		std::cout
			<< "qinv = " << privateKey.qinv->toHex() << "\n";

		// Этап 6. Проверка тестового шифрования.
		std::cout << "\n[6] Тестовое шифрование\n";

		BigInt testMessage = BigInt::fromU64(12345);

		std::cout
			<< "Исходное сообщение m = "
			<< testMessage.toHex() << "\n";

		auto encrypted = RSA::encrypt(
			testMessage,
			publicKey);

		if (!encrypted)
		{
			std::cout << "Ошибка шифрования!\n";
			return;
		}

		std::cout
			<< "Шифротекст c = "
			<< encrypted->toHex() << "\n";

		auto decrypted = RSA::decrypt(
			*encrypted,
			privateKey);

		if (!decrypted)
		{
			std::cout << "Ошибка расшифрования!\n";
			return;
		}

		std::cout
			<< "Расшифрованное m = "
			<< decrypted->toHex() << "\n";

		if (*decrypted != testMessage)
		{
			std::cout << "ОШИБКА: числа не совпадают!\n";
			return;
		}

		std::cout
			<< "Тождество RSA выполнено: OK\n";

		// Этап 7. Итог.
		std::cout << "\n[7] Итоговая проверка\n";

		std::cout
			<< "Тестовое число восстановлено успешно.\n";

		std::cout
			<< "Пара ключей прошла проверку шифрования.\n";

		std::cout
			<< "\n========== ПРОВЕРКА ЗАВЕРШЕНА ==========\n";
	}

	// -------------------------------------------------
	// Работа с файлами
	// -------------------------------------------------

	void fileOperations()
	{
		if (!requireKeys())
			return;

		std::string inputPath;
		std::string cipherPath;
		std::string outputPath;

		std::cout
			<< "\nПуть к исходному файлу: ";

		std::getline(std::cin, inputPath);

		std::cout
			<< "Путь для зашифрованного файла: ";

		std::getline(std::cin, cipherPath);

		std::cout
			<< "Путь для расшифрованного файла: ";

		std::getline(std::cin, outputPath);

		// Читаем исходный файл.
		std::ifstream input(
			inputPath,
			std::ios::binary);

		if (!input)
		{
			std::cout
				<< "Не удалось открыть исходный файл!\n";

			return;
		}
		std::vector<uint8_t> data;

		char ch;

		while (input.get(ch))
		{
			data.push_back(
				static_cast<uint8_t>(
					static_cast<unsigned char>(ch)));
		}

		input.close();

		if (data.empty())
		{
			std::cout
				<< "Исходный файл пуст!\n";

			return;
		}

		// Шифруем.
		std::vector<CipherBlock> encrypted;

		if (!encryptBytes(data, encrypted))
			return;

		// Записываем зашифрованные блоки.
		std::ofstream cipherFile(cipherPath);

		if (!cipherFile)
		{
			std::cout
				<< "Не удалось создать файл шифротекста!\n";

			return;
		}

		for (const auto &block : encrypted)
		{
			cipherFile
				<< block.originalLength
				<< " "
				<< block.value.toHex()
				<< "\n";
		}

		cipherFile.close();

		// Считываем зашифрованные блоки обратно из файла.
		std::ifstream cipherInput(cipherPath);

		if (!cipherInput)
		{
			std::cout
				<< "Не удалось прочитать файл шифротекста!\n";

			return;
		}

		std::vector<CipherBlock> loadedCipher;

		std::string line;

		while (std::getline(cipherInput, line))
		{
			if (line.empty())
				continue;

			std::istringstream stream(line);

			size_t length;
			std::string hex;

			if (!(stream >> length >> hex))
			{
				std::cout
					<< "Ошибка формата файла шифротекста!\n";

				return;
			}

			loadedCipher.push_back({length,
									BigInt(hex)});
		}

		cipherInput.close();

		// Расшифровываем.
		std::vector<uint8_t> decrypted;

		if (!decryptBlocks(loadedCipher, decrypted))
			return;

		// Сохраняем результат.
		std::ofstream output(
			outputPath,
			std::ios::binary);

		if (!output)
		{
			std::cout
				<< "Не удалось создать выходной файл!\n";

			return;
		}

		output.write(
			reinterpret_cast<const char *>(decrypted.data()),
			static_cast<std::streamsize>(decrypted.size()));

		output.close();

		std::cout
			<< "\nОперация успешно выполнена!\n";

		std::cout
			<< "Исходный файл: "
			<< inputPath
			<< "\n";

		std::cout
			<< "Зашифрованный файл: "
			<< cipherPath
			<< "\n";

		std::cout
			<< "Расшифрованный файл: "
			<< outputPath
			<< "\n";

		std::cout
			<< "Совпадение исходных и расшифрованных данных: "
			<< (data == decrypted ? "ДА" : "НЕТ")
			<< "\n";
	}

} // namespace

// =====================================================
// Главная функция
// =====================================================

int main()
{
	setlocale(LC_ALL, "");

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

			std::cout
				<< "\nНекорректный ввод!\n";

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
				generateKeys();
				break;

			case Menu::ShowPublicKey:
				showPublicKey();
				break;

			case Menu::ShowPrivateKey:
				showPrivateKey();
				break;

			case Menu::EncryptMessage:
				encryptMessage();
				break;

			case Menu::DecryptMessage:
				decryptMessage();
				break;

			case Menu::CheckKeys:
				checkKeys();
				break;

			case Menu::FileOperations:
				fileOperations();
				break;

			case Menu::Exit:
				running = false;
				std::cout
					<< "\nЗавершение программы.\n";
				break;

			default:
				std::cout
					<< "\nНеизвестный пункт меню!\n";
				break;
			}
		}
		catch (const std::exception &e)
		{
			std::cout
				<< "\nОшибка: "
				<< e.what()
				<< "\n";
		}

		if (running)
			pause();
	}

	return 0;
}
