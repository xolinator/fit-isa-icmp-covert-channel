/*************************************************************************************************************************/
/*
  Fakulta Informacnych Technologii VUT v Brne

  Autor: Oliver Golec, xgolec00@stud.fit.vutbr.cz
  Datum: 15. 11. 2021
  Nazov suboru: secret.c
  Predmet: ISA
  
  Projekt: Prenos suboru pomocou zasifrovanych icmp packetov
*/
/**************************************************************************************************************************/

/*
* Some parts of this project are taken from
* my personal project for IPK course at FIT BUT
* named Packet sniffer
*/

// printf()...
#include <stdio.h>
// strtol()..
#include <stdlib.h>
// getopt()
#include <getopt.h>
// true, false
#include <stdbool.h>
// getaddrinfo()
#include <netdb.h>
// memset(), memcpy(), strcpy()
#include <string.h>
// inet_ntop()
#include <arpa/inet.h>
// icmphdr
#include <netinet/ip_icmp.h>
// packet capture
#include <pcap/pcap.h>
#include <pcap.h>
// ethernet header
#include <netinet/if_ether.h>
// AES encryption, decryption
#include <openssl/aes.h>
#include "secret.h"

// For device "any"
bool any = false;
// File pointer for writing into a file
FILE *fp;


/* This function is made as per my own project for
*  course IPK at FIT BUT
*  Author: Oliver Golec
*  Course: IPK
*  Project name: Packet Sniffer
*  This function sets up handle for packet capture
*/
pcap_t *setup_pcap_handle(char *interface)
{
	
    	pcap_t *pcap_handle;
    	
    	// To display particular pcap errors
	char errbuf[PCAP_ERRBUF_SIZE];
	
	// Creating pcap handle;
	if((pcap_handle = pcap_create(interface, errbuf)) == NULL)
	{
            fprintf(stderr, "Error creating packet capture handle: %s" , errbuf);
            return NULL;
	}
	
	// Setting promiscuise mode for the packet capture handle
	// to ensure usage of promiscuise network card mode
	if(pcap_set_promisc(pcap_handle, true) == PCAP_ERROR_ACTIVATED){
            fprintf(stderr, "Error setting promiscuous mode: %s" , errbuf);
            return NULL;
	}
	
	// Setting snapshot length
	if(pcap_set_snaplen(pcap_handle, SNAPSHOT_LENGTH) == PCAP_ERROR_ACTIVATED)
	{
            fprintf(stderr, "Error setting snapshot length: %s" , errbuf);
            return NULL;
	}
	
	// Setting timeout, we use the same value as tcpdump [1000]
        if(pcap_set_timeout(pcap_handle, BUFFER_TIMEOUT) == PCAP_ERROR_ACTIVATED)
        {
            fprintf(stderr, "Error setting pcap timeout: %s" , errbuf);
            return NULL;
	}
	
	// Activation of the packet capture handle
	if(pcap_activate(pcap_handle) != 0)
	{
	pcap_perror(pcap_handle, "Error while activating packet capture handle.\n");
	return NULL;
	}

	// Structure inevitable for the compile process
	struct bpf_program bpf;

	// Compiling the filtering string resulting in modified bpf structure accordingly.
	if(pcap_compile(pcap_handle, &bpf, "((icmp && icmp[icmptype]==icmp-echo) or icmp6)", 0, PCAP_NETMASK_UNKNOWN) == PCAP_ERROR)
	{
	pcap_perror(pcap_handle, "Error while compiling filtering expression for pcap_handle.\n");
	return NULL;
	}

	// Finally setting created filter for the packet capture handle.
	if(pcap_setfilter(pcap_handle, &bpf) == PCAP_ERROR)
	{
	pcap_perror(pcap_handle, "Error setting filter for capturing packets.\n");
	return NULL;
	}

	return pcap_handle;
}

/*
* This function handles icmp/icmpv6 data
* Skips ethernet header, then IP layer header
* After that, self defined protocol for this file transfer is checked
* Eventually data are decrypted and written to file
*/
void packet_handler(u_char *user, const struct pcap_pkthdr *packet_header, const u_char *bytes)
{
	
	char* file_checkstring = "FILE: ";
	char* number_checkstring = "NUMBER: ";
	int bytes_to_message;
	char file_name[255];
	int offset_count = 0;
	char *ptr;
	int num = 0;
	int trash_num;
	
	// Pseudo-protocol used by libpcap on Linux has additional 2 bytes
	if(any)
	{
		bytes = bytes + 2;
		offset_count += 2;
	}
	
	struct ethhdr *eth_header = (struct ethhdr*)(bytes);
	
    	switch(ntohs(eth_header->h_proto))
    	{
		case IPV4_ETHER:
		    bytes_to_message = ETHERNET_HEADER_LEN + IPV4_HEADER_LEN + ICMP_HEADER_LEN;
		    break;
		    
		case IPV6_ETHER:
		    	bytes_to_message =  ETHERNET_HEADER_LEN + IPV6_HEADER_LEN + ICMP_HEADER_LEN;
			break;
        }
        
        bytes = bytes + bytes_to_message;
	
	int cnt = 0;
	while(cnt < MAX_ENTRY_MESSAGE_LEN)
	{
		// Getting file name out of self defined protocol
		if (strncmp((char*)bytes, file_checkstring, strlen(file_checkstring)) == 0)
		{

			bytes = bytes + strlen(file_checkstring);
			int offset;
			int counter = 0;
			for(int i = 0 ; bytes[i] != '\n' ; i++)
			{
				file_name[i] = (char)bytes[i];
				offset = i;
				counter = i;
			}
			
			file_name[++counter] = '\0';
			
			// skipping filename and end of line character
			bytes = bytes + 2 + offset;
			offset_count += offset + 2 + strlen(file_checkstring);
			break;
			
		}
		
		// Captured unknown packet
		if(++cnt == 40)
		{
			return;
		}
	}
	// NOT matching self-defined protocol for this transfer
	
	// Geting packet number out of self defined protocol
	if (strncmp((char*)bytes, number_checkstring, strlen(number_checkstring)) == 0)
	{
		
		// After "NUMBER: " moving to the actual number of packet
		bytes = bytes + 8;
		
		// To count number of digits
		int offset;
		for(int i = 0 ; bytes[i] != '\n' ; i++)
		{
			offset = i;
		}
	
		// skipping filename and end of line character
		num = (int)strtol((char*)bytes, &ptr, 10);
		bytes = bytes + 2 + offset;
		offset_count += offset + 2 + strlen(number_checkstring);
		
		if(num == 1)
		{
			if ((fp = fopen(file_name, "wb")) == NULL)
			{
				fprintf(stderr, "ERROR: Unable to open or create file %s\n", file_name);
				exit(-1);
			}
		}
		
	}
	
	// NOT matching self-defined protocol for this transfer
	else
	{
		return;
	}

	trash_num = (int)strtol((char*)bytes, &ptr, 10);
	bytes = bytes + 3;

	offset_count = offset_count + 3;
	
	int message_len = packet_header->caplen - bytes_to_message - offset_count;
	
	AES_KEY key;
	AES_set_decrypt_key((const unsigned char *)"xgolec00", 128, &key);
	
	// DECRYPTION
	for(int i = 0 ; i < message_len ; i += AES_BLOCK_SIZE)
	{	
		AES_decrypt((unsigned char*)(bytes + i), (unsigned char*)(bytes + i), &key);
	}
	
	// Writing to file without trashy bits from the end of packet
	fwrite(bytes, packet_header->caplen - bytes_to_message - offset_count - trash_num, 1, fp);
	
	// If the packet is the last
	if(packet_header->caplen < MIN_CAPLEN)
	{	
		fclose(fp);
		return;
	}
	
	
	if(user && packet_header){
	true;
	}
}

/*
* Server is waiting for incomming packets
*  using pcap and is looping through capcured packets
*/
int server()
{
	
	// Specificaly for pcap errors
	char errbuf[PCAP_ERRBUF_SIZE];
	// Capture devices
	pcap_if_t *alldevs;

	// Finds all available network devices
	if(pcap_findalldevs( &alldevs , errbuf) == PCAP_ERROR)
	{
		fprintf(stderr, "Error finding network interfaces: %s" , errbuf);
		return -1;
	}

	char interface[MAX_FILENAME_LENGTH] = "any";

	pcap_if_t *dev;
	for (dev = alldevs; dev != NULL; dev = dev->next)
	{

	if(strcmp(dev->name, interface) == 0)
	{
		any = true;
	}

	}

	if(any == false)
	{
		strcpy(interface, alldevs->name);
	}

	pcap_t *pcap_handle;
	if((pcap_handle = setup_pcap_handle(interface)) == NULL)
	{
		return -1;
	}
	
	// Waiting for incoming packets
	while(true)
	{
		pcap_loop(pcap_handle, 0, packet_handler, NULL);
	}

    	return 0;
}


int client(arguments args)
{
	struct addrinfo hints, *host;
	
	// Setting up hints
	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_RAW;

    	int retval = getaddrinfo(args.host, NULL, &hints, &host);
	if(retval != 0)
	{
		fprintf(stderr, "ERROR: function getaddrinfo() could not resolve hostname/ip address");
		exit(-1);
	}
	
	// Protocol type
	int iproto = ((host->ai_addr->sa_family == AF_INET) ? IPPROTO_ICMP : IPPROTO_ICMPV6);
	int sock;
	
	// Socket descriptor creation
	for (struct addrinfo* addrinfo_ptr = host; addrinfo_ptr != NULL; addrinfo_ptr = addrinfo_ptr->ai_next)
	{
		if((sock = socket(addrinfo_ptr->ai_family, addrinfo_ptr->ai_socktype, iproto)) == -1)
		{
		    continue;
		}
		else
		{
		    break;
		}
	}
	
	// Socket descriptor creation failed
	if(sock == -1)
	{
		fprintf(stderr, "ERROR: Unable to create endpoint socket descriptor\n");
		return -1;
	}

	// Read bytes from file to be sent
	FILE *fp;
	if((fp = fopen(args.file, "rb")) == NULL)
	{
		fprintf(stderr, "Unable to open file: %s\n", args.file);
		exit(-1);
	}
	
	// entry message = message from protocol defined for this encrypted transfer
	int entry_msg_len;
	// seq for packet
	int packet_number = 0;
	// file data
	char data[ICMP_PAYLOAD + 16];
	// packet content
	char packet[ICMP_PACKET_LENGTH];
	// file name + other entry message data
	char entry_msg[MAX_FILENAME_LENGTH + 20];
	// first packet?
	bool first = true;
	// last packet?
	bool last = false;
	
	sprintf(entry_msg, "FILE: %s\nNUMBER: %d\n", args.file, ++packet_number);
	memset(data, 0, ICMP_PAYLOAD + 16);
	strcpy(data, entry_msg);
	entry_msg_len = strlen(entry_msg);
	
	// length of file content part to be sent
	size_t len = 0;
	while(((len = fread(data + entry_msg_len, 1, ICMP_PAYLOAD - entry_msg_len, fp)) == (size_t)(ICMP_PAYLOAD - entry_msg_len)) || first == true || last == false)
	{
		
		// not first packet
		first = false;
		
		// check if this is the last packet
		if(len < (size_t)(ICMP_PAYLOAD - entry_msg_len))
		{
			// last packet
			last = true;
		}
		
		// how much data is not needed
		// The file is being encrypted by 16 bytes
		// Some of which are not needed and therefore
		// are not needed, server simply cuts them off after decryption
		unsigned char data2[len + 3];
		
		// number of bytes to cut off
		int trash_num;
		char trash[3];
		memset(data2, 0, len + 3);
		memset(trash, 0, 3);

		if ((len % AES_BLOCK_SIZE) == 0) 
		{
			trash_num = 0;
		}

		else
		{
			trash_num = AES_BLOCK_SIZE - (len % AES_BLOCK_SIZE);
			sprintf(trash, "%d", trash_num);
			if(strlen(trash) == 1)
			{
				trash[1] = ' ';
				trash[2] = '\n';
			}
			else
			{
				trash[2] = '\n';
			}
		}

		AES_KEY key;
		AES_set_encrypt_key((const unsigned char *)"xgolec00", 128, &key);
		
		// Total size of data to be encrypted divisible by 16
		int encrypt_len;
		if ((len % AES_BLOCK_SIZE) == 0) 
		{
			encrypt_len = len;
		}

		else
		{
			encrypt_len = len + AES_BLOCK_SIZE - (len % AES_BLOCK_SIZE);
		}

		unsigned char output[encrypt_len];
		memset(output, 0, encrypt_len);

		
		// encrypting data by AES_BLOCK_SIZE (16B)
		for( size_t i = 0 ; i < len ; i += AES_BLOCK_SIZE)
		{	
			AES_encrypt((unsigned char*)(data + entry_msg_len + i), output + i, &key);	
		}

		int datalen = entry_msg_len + encrypt_len;
		
		// setting packet data
		memset(packet, 0, ICMP_PACKET_LENGTH);
		memcpy(packet + sizeof(struct icmphdr), entry_msg, entry_msg_len);
		memcpy(packet + sizeof(struct icmphdr) + entry_msg_len, trash, 3);
		memcpy(packet + sizeof(struct icmphdr) + entry_msg_len + 3, output, encrypt_len);
		
		// icmp header - this icmp packet will be of type echo-request
		struct icmphdr *icmp_header = (struct icmphdr *)packet;
		icmp_header->type = ICMP_ECHO;
		icmp_header->code = 0;
		icmp_header->checksum = 0;
		
		// Sending packet on the specified IP address
		if (sendto(sock, packet, sizeof(struct icmphdr) + datalen + 3, 0, (struct sockaddr *)(host->ai_addr), host->ai_addrlen) < 0)
		{
		    fprintf(stderr, "ERROR: Unable to send data packet.\n");
		    return -1;
		}
		
		// clearing memory and setting entry message with new number
		memset(data, 0, ICMP_PAYLOAD + 16);
		memset(entry_msg, 0, MAX_FILENAME_LENGTH + 20);
		sprintf(entry_msg, "FILE: %s\nNUMBER: %d\n", args.file, ++packet_number);
		entry_msg_len = strlen(entry_msg);
		strcpy(data, entry_msg);
	}

	fclose(fp);

	return 0;
}

/* PARAMETERS
* -s [hostname|IPv4|IPv6]
* -r [filename]
* -l specifies server
* -h for help
*/
arguments parse_args(int argc, char **argv)
{
    arguments args;
    args.server = false;

    int opt;

    while((opt = getopt(argc, argv, ":r:s:lh")) != -1)
    {
        switch(opt)
        {

            case 'l':

                args.server = true;

                if (argc > 2)
                {
                    fprintf(stderr, "This program can only be called with -l separately.\nPlease run this program with -h to see usage");
                    printf("%d\n", argc);
                    exit(-1);
                }
                break;

            case 'h':

                if (argc > 2)
                {
                    fprintf(stderr, "This program can only be called with -h separately");
                    exit(-1);
                }
                print_help();
                exit(0);

            case 'r':

                strcpy(args.file, optarg);

                break;

            case 's':

                strcpy(args.host, optarg);
                break;

            case ':':

                fprintf(stderr, "No value provided for this argument. Please run this program with -h to see usage.\n");
                exit(-1);
                break;

            case '?':
                fprintf(stderr, "Unknown option: %c\nPlease run this program with -h to see usage\n", optopt);
                exit(-1);
                break;
        }
    }

    return args;
}


/*
* HELP!
*/
void print_help()
{    
    printf("Program for transmitting encrypted data via ICMP\n");
    printf("If you wish to execute client program, run with -r nad -s parameters\n");
    printf("\n\t -s [hostname|IP address] where specifies [hostname|IP address] of server\n");
    printf("\n\t -r [filename] where [filename] is a name of file to transmit\n");
    printf("\nIf you wish to execute client program, run with -l parameter\n");
}

int main(int argc, char **argv)
{   

    arguments args = parse_args(argc, argv);

    if(args.server == true)
    {
        return server(); // Receive file
    }
    
    else
    {
    	return client(args); // Send file
    }
}
