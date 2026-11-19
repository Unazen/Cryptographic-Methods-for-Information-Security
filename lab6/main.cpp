#include "dh.hpp"
#include "communication.hpp"

#include <iostream>
#include <iomanip>
#include <string>
#include <limits>
#include <memory>
#include <stdexcept>

namespace
{
	enum class MenuOption
	{
		Parameters = 1,
		GenerateKeys = 2,
		Exchange = 3,
		Communication = 4,
		FullDemo = 5,
		Exit = 0
	};

	enum class ParameterOption
	{
		Generate = 1,
		Manual = 2,
		Show = 3,
		Back = 0
	};

	enum class CommunicationOption
	{
		AliceToBob = 1,
		BobToAlice = 2,
		Both = 3,
		Back = 0
	};

	std::shared_ptr<DiffieHellman::Params> params;

	Participant alice("Alice");
	Participant bob("Bob");

	bool keysGenerated = false;
	bool exchangeCompleted = false;

	size_t selectedBits = 0;

	void clearInput()
	{
		std::cin.clear();
		std::cin.ignore(
			std::numeric_limits<std::streamsize>::max(),
			'\n');
	}

	int readInt(const std::string &prompt)
	{
		int value;

		std::cout << prompt;

		while (!(std::cin >> value))
		{
			std::cout << "Ошибка. Введите число: ";
			clearInput();
		}

		clearInput();

		return value;
	}

	void printMainMenu()
	{
		std::cout << "\n";
		std::cout << "========================================\n";
		std::cout << "       ЛАБОРАТОРНАЯ РАБОТА №6\n";
		std::cout << "          ДИФФИ-ХЕЛЛМАН\n";
		std::cout << "========================================\n";

		std::cout << "1. Параметры протокола\n";
		std::cout << "2. Генерация ключей\n";
		std::cout << "3. Обмен открытыми ключами\n";
		std::cout << "4. Защищенное общение\n";
		std::cout << "5. Полная демонстрация\n";
		std::cout << "0. Выход\n";

		std::cout << "========================================\n";
	}

	void printParametersMenu()
	{
		std::cout << "\n========== ПАРАМЕТРЫ ==========\n";
		std::cout << "1. Сгенерировать p и g\n";
		std::cout << "2. Ввести p и g вручную (HEX)\n";
		std::cout << "3. Показать параметры\n";
		std::cout << "0. Назад\n";
	}

	void showParameters()
	{
		if (!params)
		{
			std::cout << "Параметры еще не созданы.\n";
			return;
		}

		std::cout << "\n========== ПАРАМЕТРЫ DH ==========\n";

		std::cout << "p = "
				  << params->p->toHex() << '\n';

		std::cout << "g = "
				  << params->g->toHex() << '\n';

		std::cout << "Размер p (приблизительно): "
				  << params->bitlen << " бит\n";
	}

	void parameterMenu()
	{
		while (true)
		{
			printParametersMenu();

			int choice = readInt("Выберите пункт: ");

			switch (static_cast<ParameterOption>(choice))
			{
			case ParameterOption::Generate:
			{
				int bits = readInt(
					"Введите размер p в битах (1024 или 2048): ");

				if (bits < 1024)
				{
					std::cout << "Для этой лабораторной используйте "
								 "не менее 1024 бит.\n";
					break;
				}

				int safe = readInt(
					"Использовать безопасное простое число? "
					"(1 - да, 0 - нет): ");

				if (safe != 0 && safe != 1)
				{
					std::cout << "Неверный выбор.\n";
					break;
				}

				try
				{
					std::cout << "\nГенерация параметров...\n";

					params = DiffieHellman::Params::generate(
						static_cast<size_t>(bits),
						safe == 1);

					selectedBits = bits;

					keysGenerated = false;
					exchangeCompleted = false;

					std::cout << "Параметры успешно созданы.\n";

					showParameters();
				}
				catch (const std::exception &e)
				{
					std::cout << "Ошибка: "
							  << e.what() << '\n';
				}

				break;
			}

			case ParameterOption::Manual:
			{
				std::string pHex;
				std::string gHex;

				std::cout << "Введите p (HEX): ";
				std::getline(std::cin, pHex);

				std::cout << "Введите g (HEX): ";
				std::getline(std::cin, gHex);

				try
				{
					auto p = std::make_shared<BigInt>(pHex);
					auto g = std::make_shared<BigInt>(gHex);

					BigInt one = BigInt::fromU64(1);

					if (p->cmp(BigInt::fromU64(5)) < 0 ||
						g->cmp(one) <= 0 ||
						g->cmp(*p) >= 0)
					{
						throw std::invalid_argument(
							"Некорректные параметры");
					}

					params =
						std::make_shared<DiffieHellman::Params>(
							p, g);

					selectedBits =
						params->bitlen;

					keysGenerated = false;
					exchangeCompleted = false;

					std::cout << "Параметры установлены.\n";

					std::cout << "ВНИМАНИЕ: корректность простоты p "
								 "и порядка g автоматически не проверена.\n";

					showParameters();
				}
				catch (const std::exception &e)
				{
					std::cout << "Ошибка: "
							  << e.what() << '\n';
				}

				break;
			}

			case ParameterOption::Show:
			{
				showParameters();
				break;
			}

			case ParameterOption::Back:
				return;

			default:
				std::cout << "Неизвестный пункт меню.\n";
			}
		}
	}

	void generateKeys()
	{
		if (!params)
		{
			std::cout << "Сначала необходимо создать параметры p и g.\n";
			return;
		}

		try
		{
			std::cout << "\nГенерация ключей Алисы...\n";

			alice.generateKeys(*params);

			std::cout << "Генерация ключей Боба...\n";

			bob.generateKeys(*params);

			keysGenerated = true;
			exchangeCompleted = false;

			std::cout << "\nКлючи успешно созданы.\n";

			std::cout << "\nОткрытый ключ Алисы: "
					  << alice.getPublicKey().Y->toHex() << '\n';

			std::cout << "Открытый ключ Боба: "
					  << bob.getPublicKey().Y->toHex() << '\n';
		}
		catch (const std::exception &e)
		{
			std::cout << "Ошибка: " << e.what() << '\n';
		}
	}

	void exchangeKeys()
	{
		if (!params || !keysGenerated)
		{
			std::cout << "Сначала необходимо создать параметры и ключи.\n";
			return;
		}

		try
		{
			std::cout << "\n========== ОБМЕН КЛЮЧАМИ ==========\n";

			std::cout << "\nАлиса отправляет открытый ключ Бобу.\n";

			std::cout << "A = "
					  << alice.getPublicKey().Y->toHex()
					  << '\n';

			std::cout << "\nБоб отправляет открытый ключ Алисе.\n";

			std::cout << "B = "
					  << bob.getPublicKey().Y->toHex()
					  << '\n';

			std::cout << "\nАлиса вычисляет общий секрет...\n";

			alice.receivePublicKey(
				*params, bob.getPublicKey());

			std::cout << "Боб вычисляет общий секрет...\n";

			bob.receivePublicKey(
				*params, alice.getPublicKey());

			std::cout << "\n========== РЕЗУЛЬТАТ ==========\n";

			std::cout << "Секрет Алисы: "
					  << alice.getSharedSecret().toHex()
					  << '\n';

			std::cout << "Секрет Боба:   "
					  << bob.getSharedSecret().toHex()
					  << '\n';

			exchangeCompleted =
				alice.getSharedSecret() ==
				bob.getSharedSecret();

			if (exchangeCompleted)
			{
				std::cout << "\nУСПЕХ: общие секреты совпадают!\n";

				std::cout << "Ключи BELT успешно получены.\n";
			}
			else
			{
				std::cout << "\nОШИБКА: секреты не совпадают!\n";
			}
		}
		catch (const std::exception &e)
		{
			exchangeCompleted = false;

			std::cout << "Ошибка обмена: "
					  << e.what() << '\n';
		}
	}

	void sendAliceToBob()
	{
		std::string message;

		std::cout << "\nВведите сообщение Алисы: ";
		std::getline(std::cin, message);

		try
		{
			std::cout << "\nАлиса шифрует сообщение...\n";

			std::vector<uint8_t> encrypted =
				alice.encryptMessage(message);

			std::cout << "Зашифрованные данные (HEX):\n";

			for (uint8_t byte : encrypted)
			{
				std::cout << std::hex
						  << std::uppercase
						  << std::setw(2)
						  << std::setfill('0')
						  << static_cast<int>(byte)
						  << ' ';
			}

			std::cout << std::dec << '\n';

			std::cout << "\nБоб получает сообщение...\n";

			std::string decrypted =
				bob.decryptMessage(encrypted);

			std::cout << "Расшифрованное сообщение Боба:\n";
			std::cout << decrypted << '\n';
		}
		catch (const std::exception &e)
		{
			std::cout << "Ошибка: " << e.what() << '\n';
		}
	}

	void sendBobToAlice()
	{
		std::string message;

		std::cout << "\nВведите сообщение Боба: ";
		std::getline(std::cin, message);

		try
		{
			std::cout << "\nБоб шифрует сообщение...\n";

			std::vector<uint8_t> encrypted =
				bob.encryptMessage(message);

			std::cout << "Зашифрованные данные (HEX):\n";

			for (uint8_t byte : encrypted)
			{
				std::cout << std::hex
						  << std::uppercase
						  << std::setw(2)
						  << std::setfill('0')
						  << static_cast<int>(byte)
						  << ' ';
			}

			std::cout << std::dec << '\n';

			std::cout << "\nАлиса получает сообщение...\n";

			std::string decrypted =
				alice.decryptMessage(encrypted);

			std::cout << "Расшифрованное сообщение Алисы:\n";
			std::cout << decrypted << '\n';
		}
		catch (const std::exception &e)
		{
			std::cout << "Ошибка: " << e.what() << '\n';
		}
	}

	void communicationMenu()
	{
		if (!exchangeCompleted)
		{
			std::cout << "Сначала необходимо выполнить обмен ключами.\n";
			return;
		}

		while (true)
		{
			std::cout << "\n========== ЗАЩИЩЕННОЕ ОБЩЕНИЕ ==========\n";

			std::cout << "1. Алиса -> Боб\n";
			std::cout << "2. Боб -> Алиса\n";
			std::cout << "3. Двусторонний обмен\n";
			std::cout << "0. Назад\n";

			int choice = readInt("Выберите пункт: ");

			switch (static_cast<CommunicationOption>(choice))
			{
			case CommunicationOption::AliceToBob:
				sendAliceToBob();
				break;

			case CommunicationOption::BobToAlice:
				sendBobToAlice();
				break;

			case CommunicationOption::Both:
				sendAliceToBob();
				sendBobToAlice();
				break;

			case CommunicationOption::Back:
				return;

			default:
				std::cout << "Неизвестный пункт меню.\n";
			}
		}
	}

	void fullDemo()
	{
		std::cout << "\n========== ПОЛНАЯ ДЕМОНСТРАЦИЯ ==========\n";

		if (!params)
		{
			std::cout << "Сначала необходимо создать параметры.\n";
			return;
		}

		generateKeys();

		if (!keysGenerated)
			return;

		exchangeKeys();

		if (!exchangeCompleted)
			return;

		std::cout << "\nТеперь можно выполнить защищенный обмен.\n";

		sendAliceToBob();
		sendBobToAlice();
	}
}

int main()
{
	std::cout << "Лабораторная работа №6\n"
				 "Протокол Диффи-Хеллмана\n";

	while (true)
	{
		printMainMenu();

		int choice = readInt("Выберите пункт: ");

		switch (static_cast<MenuOption>(choice))
		{
		case MenuOption::Parameters:
			parameterMenu();
			break;

		case MenuOption::GenerateKeys:
			generateKeys();
			break;

		case MenuOption::Exchange:
			exchangeKeys();
			break;

		case MenuOption::Communication:
			communicationMenu();
			break;

		case MenuOption::FullDemo:
			fullDemo();
			break;

		case MenuOption::Exit:
			std::cout << "Завершение программы.\n";
			return 0;

		default:
			std::cout << "Неизвестный пункт меню.\n";
		}
	}
}