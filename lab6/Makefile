CXX = g++

CXXFLAGS = -std=c++17 -Wall -Wextra -Wpedantic -O2

TARGET = lab6

SOURCES = main.cpp \
          dh.cpp \
          communication.cpp \
          ../lab2/bigmath.cpp \
          ../lab3/belt.cpp

HEADERS = dh.hpp \
          communication.hpp \
          ../lab2/bigmath.hpp \
          ../lab3/belt.hpp

all: $(TARGET)

$(TARGET): $(SOURCES) $(HEADERS)
	$(CXX) $(CXXFLAGS) -I../lab2 -I../lab3 \
	$(SOURCES) -o $(TARGET)

run: $(TARGET)
	./$(TARGET)

clean:
	rm -f $(TARGET)

.PHONY: all run clean