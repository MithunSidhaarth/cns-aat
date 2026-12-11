# Build the C client and server (Linux, macOS or WSL; needs OpenSSL 3).
#   Ubuntu/WSL : sudo apt install build-essential libssl-dev
#   macOS      : brew install openssl@3  then  make OPENSSL=$(brew --prefix openssl@3)
OPENSSL ?= /usr
CFLAGS  = -O2 -Wall -Wextra -I$(OPENSSL)/include
LDLIBS  = -L$(OPENSSL)/lib -lcrypto -lpthread

all: server client
server: server.c secure_channel.c secure_channel.h
	$(CC) $(CFLAGS) -o $@ server.c secure_channel.c $(LDLIBS)
client: client.c secure_channel.c secure_channel.h
	$(CC) $(CFLAGS) -o $@ client.c secure_channel.c $(LDLIBS)
clean:
	rm -f server client
