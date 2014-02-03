all: mgtdump

mgtdump: mgtdump.c
	gcc -Wall -Werror -o mgtdump mgtdump.c -lpcap 

clean:
	rm -f *.o mgtdump
