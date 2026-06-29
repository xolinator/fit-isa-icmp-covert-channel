/*************************************************************************************************************************/
/*
  Fakulta Informacnych Technologii VUT v Brne

  Autor: Oliver Golec, xgolec00@stud.fit.vutbr.cz
  Datum: 15. 11. 2021
  Nazov suboru: secret.h
  Predmet: ISA
  
  Projekt: Prenos suboru pomocou zasifrovanych icmp packetov
*/
/**************************************************************************************************************************/

#define MAX_FILENAME_LENGTH 255
#define ICMP_PACKET_LENGTH 1500
// Packet length excluding protocol data
#define ICMP_PAYLOAD 1420
#define ICMP_HEADER_LEN 8
// The shortest ipv4 len
#define IPV4_HEADER_LEN 20
// The shortest ipv6 len
#define IPV6_HEADER_LEN 40
// Ethernet header len
#define ETHERNET_HEADER_LEN 14
// Max tcp packet size (just in case)
#define SNAPSHOT_LENGTH 65535
// Value 100 as per tcpdump
#define BUFFER_TIMEOUT 100
// Ipv4 in ethernet header
#define IPV4_ETHER 0x0800
// Ipv6 in ethernet header
#define IPV6_ETHER 0x86DD
// Ethernet header length
#define ETHERNET_HEADER_LEN 14
// If incomming packet is < than MIN_CAPLEN
// that means that the packet is the last
#define MIN_CAPLEN 1467
#define MAX_ENTRY_MESSAGE_LEN 60

typedef struct
{
     bool server;
     char host[INET6_ADDRSTRLEN];
     char file[MAX_FILENAME_LENGTH];

} arguments;

/* PARAMETERS
* -s [hostname|IPv4|IPv6]
* -r [filename]
* -l specifies server
* -h for help
*/
arguments parse_args(int argc, char **argv);

/*
* HELP!
*/
void print_help();


/* This function is made as per my own project for
*  course IPK at FIT BUT
*  Author: Oliver Golec
*  Course: IPK
*  Project name: Packet Sniffer
*  This function sets up handle for packet capture
*/
pcap_t *setup_pcap_handle(char *interface);


/*
* Server is waiting for incomming packets
*  using pcap and is looping through capcured packets
*/
int server();

/*
* This function handles icmp/icmpv6 data
* Skips ethernet header, then IP layer header
* After that, self defined protocol for this file transfer is checked
* Eventually data are decrypted and written to file
*/
void packet_handler(u_char *user, const struct pcap_pkthdr *packet_header, const u_char *bytes);

