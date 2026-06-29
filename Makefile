#															    #
# Fakulta Informacnych Technologii VUT v Brne										    #
#														            #
# Autor: Oliver Golec, xgolec00@stud.fit.vutbr.cz									    #
# Datum: 15. 11. 2021													    #
# Nazov suboru: Makefile												    #
# Predmet: ISA											                            #
#														    #
#															    #									    #
#															    #
# Projekt: Posielanie suboru pomocou zasifrovaneho icmp protokolu                            							            #
#															    #
#############################################################################################################################

CC=gcc
CFLAGS=-g -Wall -Wextra -std=gnu99 -pedantic -Werror

sniffer: secret.c
		${CC} ${CFLAGS} secret.c -o secret -lpcap -lcrypto

clean:
	rm -f *.o client
