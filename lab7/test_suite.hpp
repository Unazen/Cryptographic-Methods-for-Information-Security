#ifndef TEST_SUITE_HPP
#define TEST_SUITE_HPP

#include <iostream>
#include "bign.hpp"

/**
 * Набор верификационных и функциональных тестов для лабораторной работы №7:
 *  - Тест 1: эталонные векторы belt-compress и belt-hash (СТБ 34.101.31);
 *  - Тест 2: проверка параметров кривой bign-curve256v1 и групповых операций ЭК;
 *  - Тест 3: эталонные векторы СТБ 34.101.45 (Приложение В.3.1–В.3.4);
 *  - Тест 4: штатная генерация, подпись, сериализация и проверка с трассировкой;
 *  - Тест 5: негативные сценарии (подмена сообщения, r, s, открытого ключа);
 *  - Тест 6: граничные случаи и обработка некорректных входных данных.
 */
class BignTestSuite
{
public:
    explicit BignTestSuite(const CurveParams& curve, std::ostream& out = std::cout);

    bool runBeltHashTests();
    bool runCurveMathTests();
    bool runStandardVectorTests();
    bool runNormalFlowTest();
    bool runTamperingTests();
    bool runBoundaryAndErrorTests();
    bool runAll();

private:
    const CurveParams& curve_;
    std::ostream& out_;
};

#endif // TEST_SUITE_HPP
