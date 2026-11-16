CC = gcc
CFLAGS = -O2 -Wall -Wextra

BINDIR = bin
TARGET = $(BINDIR)/execvecode

all: $(TARGET)

$(BINDIR):
	mkdir -p $(BINDIR)

$(TARGET): execvecode.c | $(BINDIR)
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -rf $(BINDIR)
