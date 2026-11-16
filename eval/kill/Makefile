CC     = gcc
CFLAGS = -O2 -Wall

BINDIR = bin
TARGET = $(BINDIR)/killcode_inv

all: $(TARGET)

$(BINDIR):
	mkdir -p $(BINDIR)

$(TARGET): killcode_invalid.c | $(BINDIR)
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -rf $(BINDIR)