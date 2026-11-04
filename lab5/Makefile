
CXX = g++

CXXFLAGS = -std=c++17 -Wall -Wextra -Wpedantic -O2

TARGET = lab5

SOURCES = main.cpp rsa.cpp ../lab2/bigmath.cpp

HEADERS = rsa.hpp ../lab2/bigmath.hpp

all: $(TARGET)

$(TARGET): $(SOURCES) $(HEADERS)
	$(CXX) $(CXXFLAGS) -I../lab2 $(SOURCES) -o $(TARGET)

run: $(TARGET)
	./$(TARGET)

clean:
	rm -f $(TARGET)

rebuild: clean all

.PHONY: all run clean rebuild
