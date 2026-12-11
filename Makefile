CC := gcc
CFLAGS := -O2 -Wall -Wextra -Werror

TARGET := beacon/super_beacon
SRC := beacon/super_beacon.c

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) $(SRC) -o $(TARGET)

clean:
	rm -f $(TARGET)
