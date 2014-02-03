all: mgtdump

mgtdump: mgtdump.c
	gcc -std=gnu99 -Wall -Werror -o mgtdump mgtdump.c -lpcap 

clean:
	rm -f *.o mgtdump
