OBJS = caam-crypt.o caam-crypt-perf.o
TARGET = caam-crypt
KEY_LOCATION ?= /data/caam/

CFLAGS += -Wall -Werror
CFLAGS += -DKEY_LOCATION="\"$(KEY_LOCATION)\""
LFLAGS += -L -lcrypto

PREFIX ?= /usr

all : $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $(TARGET) $(OBJS) $(LFLAGS)

.PHONY: install
install: $(TARGET)
	mkdir -p $(DESTDIR)$(PREFIX)/bin
	cp $< $(DESTDIR)$(PREFIX)/bin/$(TARGET)

.PHONY: uninstall
uninstall:
	rm -f $(DESTDIR)$(PREFIX)/bin/$(TARGET)

.PHONY: clean
clean :
	rm -f $(OBJS) $(TARGET)
