CXX = g++

CXXFLAGS = -std=c++17 -Wall -Wextra -Wpedantic -O2

INCLUDES = -I../lab2 -I../lab3

BIGMATH_SRC = ../lab2/bigmath.cpp
BELT_SRC = ../lab3/belt.cpp

TARGET = lab7

SOURCES = main.cpp \
          bign.cpp \
          elliptic_curve.cpp \
          belt_hash.cpp \
          test_suite.cpp \
          $(BIGMATH_SRC) \
          $(BELT_SRC)

HEADERS = bign.hpp \
          bign_utils.hpp \
          elliptic_curve.hpp \
          belt_hash.hpp \
          test_suite.hpp \
          ../lab2/bigmath.hpp \
          ../lab3/belt.hpp

all: $(TARGET)

$(TARGET): $(SOURCES) $(HEADERS)
	$(CXX) $(CXXFLAGS) $(INCLUDES) $(SOURCES) -o $(TARGET)

run: $(TARGET)
	./$(TARGET)

clean:
	rm -f $(TARGET)

rebuild: clean all

.PHONY: all run clean rebuild
