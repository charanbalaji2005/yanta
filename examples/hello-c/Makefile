CFLAGS ?= -O2 -Wall
hello-c: hello.c
	$(CC) $(CFLAGS) -o $@ $<
install: hello-c
	install -Dm755 hello-c "$(DESTDIR)/bin/hello-c"
