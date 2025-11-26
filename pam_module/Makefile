CC = gcc
CFLAGS = -fPIC -fstack-protector-all -D_FORTIFY_SOURCE=2 -O2 -Wall -Wextra
LDFLAGS = -shared -lpam -lcurl -largon2

TARGET = pam_secure_auth.so
SRC = src/pam_secure_auth.c

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

clean:
	rm -f $(TARGET)

test:
	$(CC) -o pam_test tests/pam_test.c -lpam -lpam_misc
