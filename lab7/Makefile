CXX = g++

CXXFLAGS = -std=c++17 -Wall -Wextra -Wpedantic -O2

INCLUDES = -I../lab2 -I../lab3

BIGMATH_SRC = ../lab2/bigmath.cpp
BELT_SRC = ../lab3/belt.cpp

TARGET = lab7

SOURCES = main.cpp bign.cpp belt_hash.cpp \
          $(BIGMATH_SRC) $(BELT_SRC)

all: $(TARGET)

$(TARGET): $(SOURCES)
	$(CXX) $(CXXFLAGS) $(INCLUDES) $(SOURCES) -o $(TARGET)

run: $(TARGET)
	./$(TARGET)

clean:
	rm -f $(TARGET)

.PHONY: all run clean