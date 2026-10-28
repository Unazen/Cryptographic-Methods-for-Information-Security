
#include "sha256.hpp"

#include <array>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <string>
#include <vector>

namespace
{
	constexpr int OPTION_HASH_TEXT = 1;
	constexpr int OPTION_HASH_FILE = 2;
	constexpr int OPTION_HMAC_TEXT = 3;
	constexpr int OPTION_EXIT = 4;

	constexpr std::size_t HEX_BASE = 16;
	constexpr std::size_t HEX_WIDTH = 2;
	constexpr char HEX_FILL = '0';

	std::string toHex(
		const std::array<std::uint8_t, SHA256::HASH_SIZE> &hash)
	{
		std::string result;
		result.reserve(SHA256::HASH_SIZE * HEX_WIDTH);

		for (std::uint8_t byte : hash)
		{
			constexpr char HEX_DIGITS[] = "0123456789abcdef";

			result.push_back(HEX_DIGITS[byte >> 4]);
			result.push_back(HEX_DIGITS[byte & 0x0FU]);
		}

		return result;
	}

	bool readFile(
		const std::string &filename,
		std::vector<std::uint8_t> &data)
	{
		std::ifstream file(filename, std::ios::binary);

		if (!file)
		{
			std::cerr << "Ошибка: не удалось открыть входной файл.\n";
			return false;
		}

		data.clear();

		char byte = 0;

		while (file.get(byte))
		{
			data.push_back(static_cast<std::uint8_t>(
				static_cast<unsigned char>(byte)));
		}

		if (!file.eof())
		{
			std::cerr << "Ошибка: не удалось прочитать файл полностью.\n";
			return false;
		}

		return true;
	}

	bool saveResult(
		const std::string &filename,
		const std::string &result)
	{
		std::ofstream file(filename, std::ios::binary);

		if (!file)
		{
			std::cerr << "Ошибка: не удалось создать выходной файл.\n";
			return false;
		}

		file << result << '\n';

		if (!file)
		{
			std::cerr << "Ошибка: не удалось записать результат.\n";
			return false;
		}

		std::cout << "Результат сохранён в файл: "
				  << filename << '\n';

		return true;
	}

	void printResult(
		const std::array<std::uint8_t, SHA256::HASH_SIZE> &hash)
	{
		std::cout << "Хеш: " << toHex(hash) << '\n';
	}

	void askSaveResult(
		const std::array<std::uint8_t, SHA256::HASH_SIZE> &hash)
	{
		std::cout << "Сохранить результат в файл? (1 - да, 0 - нет): ";

		int answer = 0;

		if (!(std::cin >> answer))
		{
			std::cin.clear();
			std::cin.ignore(
				std::numeric_limits<std::streamsize>::max(), '\n');
			std::cout << "Ошибка: некорректный ввод.\n";
			return;
		}

		std::cin.ignore(
			std::numeric_limits<std::streamsize>::max(), '\n');

		if (answer != 1)
		{
			return;
		}

		std::string filename;

		std::cout << "Введите имя выходного файла: ";
		std::getline(std::cin, filename);

		if (filename.empty())
		{
			std::cout << "Ошибка: имя файла не задано.\n";
			return;
		}

		saveResult(filename, toHex(hash));
	}

	void hashText()
	{
		std::string message;

		std::cout << "Введите сообщение: ";
		std::getline(std::cin, message);

		std::array<std::uint8_t, SHA256::HASH_SIZE> hash{};

		SHA256::sha256_compute(
			reinterpret_cast<const std::uint8_t *>(message.data()),
			message.size(),
			hash.data());

		printResult(hash);
		askSaveResult(hash);
	}

	void hashFile()
	{
		std::string filename;

		std::cout << "Введите имя входного файла: ";
		std::getline(std::cin, filename);

		if (filename.empty())
		{
			std::cout << "Ошибка: имя файла не задано.\n";
			return;
		}

		std::vector<std::uint8_t> data;

		if (!readFile(filename, data))
		{
			return;
		}

		std::array<std::uint8_t, SHA256::HASH_SIZE> hash{};

		SHA256::sha256_compute(
			data.data(),
			data.size(),
			hash.data());

		printResult(hash);
		askSaveResult(hash);
	}

	void hmacText()
	{
		std::string key;
		std::string message;

		std::cout << "Введите ключ: ";
		std::getline(std::cin, key);

		std::cout << "Введите сообщение: ";
		std::getline(std::cin, message);

		std::array<std::uint8_t, SHA256::HASH_SIZE> hash{};

		const int status = SHA256::sha256_hmac(
			reinterpret_cast<const std::uint8_t *>(key.data()),
			key.size(),
			reinterpret_cast<const std::uint8_t *>(message.data()),
			message.size(),
			hash.data());

		if (status != 0)
		{
			std::cerr << "Ошибка: не удалось вычислить HMAC.\n";
			return;
		}

		std::cout << "HMAC-SHA-256: " << toHex(hash) << '\n';
		askSaveResult(hash);
	}
}

int main()
{
	int choice = 0;

	do
	{
		std::cout << "\n=== Лабораторная работа 4: SHA-256 ===\n";
		std::cout << OPTION_HASH_TEXT << ". Хешировать строку\n";
		std::cout << OPTION_HASH_FILE << ". Хешировать файл\n";
		std::cout << OPTION_HMAC_TEXT << ". Вычислить HMAC-SHA-256\n";
		std::cout << OPTION_EXIT << ". Выход\n";
		std::cout << "Выберите действие: ";

		if (!(std::cin >> choice))
		{
			std::cin.clear();
			std::cin.ignore(
				std::numeric_limits<std::streamsize>::max(), '\n');

			std::cout << "Ошибка: введите номер пункта меню.\n";
			continue;
		}

		std::cin.ignore(
			std::numeric_limits<std::streamsize>::max(), '\n');

		switch (choice)
		{
		case OPTION_HASH_TEXT:
			hashText();
			break;

		case OPTION_HASH_FILE:
			hashFile();
			break;

		case OPTION_HMAC_TEXT:
			hmacText();
			break;

		case OPTION_EXIT:
			std::cout << "Завершение программы.\n";
			break;

		default:
			std::cout << "Ошибка: такого пункта меню нет.\n";
			break;
		}
	} while (choice != OPTION_EXIT);

	return 0;
}
