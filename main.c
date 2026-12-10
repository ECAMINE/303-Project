#define _WINSOCK_DEPRECATED_NO_WARNINGS // suppresses compiler warnings about older Winsock functions such as `inet_ntoa`
#include <stdio.h> // standard
#include <stdlib.h> // standard
#include <string.h> // standard
#include <winsock2.h> // network address types and byte-order helpers
#include <pcap.h> // Npcap/libpcap functions

#define ETH_ALEN 6 // MAC address length (6 bytes)
#define ETH_P_IP 0x0800 //IPv4 EtherType

#define PROTO_ICMP 1 // IP protocol numbers ('1' for ICMP, '6' for TCP, '17' for UDP)
#define PROTO_TCP  6
#define PROTO_UDP  17

/* TCP control flag masks; bitmasks corresponding to the six standard TCP control flags inside the 1-byte `flags` field. */
#define TCP_FIN 0x01
#define TCP_SYN 0x02
#define TCP_RST 0x04
#define TCP_PSH 0x08
#define TCP_ACK 0x10
#define TCP_URG 0x20

#define PROMISCUOUS_MODE_TRUE 1 // 1 = Take every packet received, don't drop frames to other devices
#define PROMISCUOUS_MODE_FALSE 0 // 0 = Drop frames to other devices
#define MAX_PACKET_BYTES 65535
#define MS_READ_TIMEOUT 1000 // Timeout after 1000ms

#pragma pack(push, 1) // '#pragma pack(push, 1)' and '#pragma pack(pop)' wrap the protocol header structs so the compiler does not insert alignment padding bytes between fields.
/*----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------*/
typedef struct eth_hdr { // models a 14-byte Ethernet header ('dst' MAC, 'src' MAC, 'ethertype')
    u_char  dst[ETH_ALEN];
    u_char  src[ETH_ALEN];
    u_short ethertype;
} eth_hdr_t;
/*----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------*/
typedef struct ipv4_hdr { // models the 20-byte base IPv4 header ('ver_ihl' (version internet header length), 'tos' (type of service), 'total_len', 'id', 'flags_fo' (flags and fragment offset), 'ttl', 'protocol', 'checksum', 'src_addr', 'dst_addr')
    u_char  ver_ihl;       // high 4 bits = version, low 4 bits = IHL (32-bit words)
    u_char  tos;
    u_short total_len;
    u_short id;
    u_short flags_fo;
    u_char  ttl;
    u_char  protocol;      // 1 = ICMP, 6 = TCP, 17 = UDP
    u_short checksum;
    struct in_addr src_addr;
    struct in_addr dst_addr;
} ipv4_hdr_t;
/*----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------*/
typedef struct tcp_hdr { // models the 20-byte base TCP header ('src_port', 'dst_port', 'seq', 'ack', 'data_offset', 'flags', 'window', 'checksum', 'urgent_ptr').
    u_short src_port;
    u_short dst_port;
    u_int   seq;
    u_int   ack;
    u_char  data_offset;   // high 4 bits * 4 = header length in bytes
    u_char  flags;
    u_short window;
    u_short checksum;
    u_short urgent_ptr;
} tcp_hdr_t;
/*----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------*/
typedef struct udp_hdr { //models the 8-byte UDP header ('src_port', 'dst_port', 'len', 'checksum').
    u_short src_port;
    u_short dst_port;
    u_short len;
    u_short checksum;
} udp_hdr_t;
#pragma pack(pop) // '#pragma pack(push, 1)' and '#pragma pack(pop)' wrap the protocol header structs so the compiler does not insert alignment padding bytes between fields.
/*----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------*/
typedef struct port_flag_rule { // associate a port number with a service name and alert description
    u_short port;
    const char *service;
    const char *reason;
} port_flag_rule_t;
/*----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------*/
static const port_flag_rule_t FLAGGED_PORTS[] = { // Populates 'FLAGGED_PORTS[]' with sensitive or unencrypted ports ('21', '23', '80', '110', '143', '445', '3389').
    { 21,   "FTP",    "Unencrypted control channel" },
    { 23,   "Telnet", "Unencrypted remote shell" },
    { 80,   "HTTP",   "Unencrypted web traffic" },
    { 110,  "POP3",   "Unencrypted mail retrieval" },
    { 143,  "IMAP",   "Unencrypted mail access" },
    { 445,  "SMB",    "Sensitive file-sharing" },
    { 3389, "RDP",    "Exposed remote desktop service" }
};
/*----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------*/
static const size_t FLAGGED_PORT_COUNT = sizeof(FLAGGED_PORTS) / sizeof(FLAGGED_PORTS[0]); // Computes 'FLAGGED_PORT_COUNT' from the total byte size of 'FLAGGED_PORTS' divided by one element's size.
/*----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------*/
static void print_mac(const u_char *mac) { // Print a 6-byte MAC address as lowercase colon-separated hex; a static helper taking a read-only pointer 'mac' to 6 bytes.
    printf("%02x:%02x:%02x:%02x:%02x:%02x", // Formats each of the 6 bytes as two-digit zero-padded lowercase hexadecimal ('%02x') separated by colons.
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

static const char *proto_name(u_char proto) { // static helper taking an 8-bit IP protocol number 'proto' and returning a constant string pointer.
    switch (proto) {
        case PROTO_ICMP: return "ICMP";
        case PROTO_TCP:  return "TCP";
        case PROTO_UDP:  return "UDP";
        default:         return "OTHER";
    } // Returns '"ICMP"' for '1', '"TCP"' for '6', '"UDP"' for '17', and '"OTHER"' for any other protocol number.
}
/*----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------*/
/*Decodes TCP flag bits into a readable '|'-delimited string inside a caller-provided buffer*/
static void print_tcp_flags(u_char flags, char *buf, size_t buf_len) { // Takes the raw TCP 'flags' byte, destination string buffer 'buf', and buffer capacity 'buf_len'.
    buf[0] = '\0'; // Initialize 'buf' as an empty string before appending flag names.
    const struct {
        u_char mask;
        const char *label;
    } flag_map[] = {
        { TCP_SYN, "SYN" },
        { TCP_ACK, "ACK" },
        { TCP_FIN, "FIN" },
        { TCP_RST, "RST" },
        { TCP_PSH, "PSH" },
        { TCP_URG, "URG" }
    }; // inline lookup table pairing each TCP flag bitmask with its text label

    int first = 1; // Tracks whether a flag has already been written so '|' separators are placed only between flags and not in front
    for (size_t i = 0; i < sizeof(flag_map) / sizeof(flag_map[0]); i++) { // Loop through each entry in 'flag_map'.
        if ((flags & flag_map[i].mask) != 0) { // Check whether the corresponding bit is set in 'flags'.
            if (!first) {
                strncat(buf, "|", buf_len - strlen(buf) - 1); // Append "|" if at least one previous flag label was already added, leaving space for the null terminator.
            }
            strncat(buf, flag_map[i].label, buf_len - strlen(buf) - 1); // Append flag label ('"SYN"', '"ACK"', etc.) to 'buf' and marks 'first = 0'.
            first = 0;
        }
    }

    if (buf[0] == '\0') {
        strncpy(buf, "NONE", buf_len - 1);
        buf[buf_len - 1] = '\0'; // If no recognized flags were set ('flags == 0'), writes '"NONE"' into 'buf' and ensures null termination.
    }
}
/*----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------*/
/* Check whether 'src_port' or 'dst_port' matches any port in 'FLAGGED_PORTS[]'. */
static const port_flag_rule_t *find_flagged_port(u_short src_port, u_short dst_port, const char **matched_side) { // Take 'src_port' and 'dst_port' (already in host byte order) and an output pointer 'matched_side' ("SRC" or "DST").
    for (size_t i = 0; i < FLAGGED_PORT_COUNT; i++) { // Iterate over all configured rules in 'FLAGGED_PORTS[]'.
        if (dst_port == FLAGGED_PORTS[i].port) {
            *matched_side = "DST";
            return &FLAGGED_PORTS[i];
        } // If 'dst_port' matches the rule's port, records '"DST"' in '*matched_side' and returns a pointer to that rule.
        if (src_port == FLAGGED_PORTS[i].port) {
            *matched_side = "SRC";
            return &FLAGGED_PORTS[i];
        } // Otherwise, if 'src_port' matches the rule's port, records '"SRC"' in '*matched_side' and returns a pointer to that rule.
    }
    *matched_side = NULL; // If neither port matched any rule, sets '*matched_side' to 'NULL' and returns 'NULL'.
    return NULL;
}
/*----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------*/
/* Process each captured packet from Npcap, validates lengths, unpacks Ethernet/IPv4/TCP/UDP headers, and prints alerts for flagged ports. */
static void packet_handler(u_char *param, const struct pcap_pkthdr *header, const u_char *pkt_data) { // Callback called by 'pcap_loop()' for every captured packet with user parameter 'param', capture metadata 'header', and raw packet bytes 'pkt_data'.
    (void)param; // Avoids unused-parameter compiler warnings.

    if (header->caplen < sizeof(eth_hdr_t)) {
        return;
    } // Return early if fewer bytes were captured ('caplen') than an Ethernet header requires.

    const eth_hdr_t *eth = (const eth_hdr_t *)pkt_data;
    u_short ethertype = ntohs(eth->ethertype); // Casts 'pkt_data' to 'eth_hdr_t *' and converts 'ethertype' from network byte order to host byte order.

    printf("\n[Packet] wire_len=%u cap_len=%u | ETH ", header->len, header->caplen);
    print_mac(eth->src);
    printf(" -> ");
    print_mac(eth->dst);
    printf(" (0x%04x)\n", ethertype); // Print wire length, captured length, source/destination MAC addresses, and EtherType in hex.

    if (ethertype != ETH_P_IP) {
        return; // Ignores non-IPv4 frames ('ethertype != 0x0800')
    } // I never got around to figuring out how to support ARP or other packets

    if (header->caplen < sizeof(eth_hdr_t) + sizeof(ipv4_hdr_t)) {
        return; // Ensure enough captured bytes exist for both the Ethernet header and the minimum 20-byte IPv4 header.
    }

    const ipv4_hdr_t *ip = (const ipv4_hdr_t *)(pkt_data + sizeof(eth_hdr_t));
    int ip_ver = (ip->ver_ihl >> 4) & 0x0F;
    int ip_hdr_len = (ip->ver_ihl & 0x0F) * 4;
    u_short ip_total_len = ntohs(ip->total_len); //
 /* ^^ For lines above: Points 'ip' right after the Ethernet header, extracts IP version ('ip_ver') from the high 4 bits of 'ver_ihl', computes IPv4 header byte length ('ip_hdr_len')
    from the low 4 bits times '4', and converts 'total_len' to host byte order. */
    if (ip_ver != 4 || ip_hdr_len < 20 || header->caplen < sizeof(eth_hdr_t) + (u_int)ip_hdr_len) { // Validate that the header is IPv4 ('4'), at least '20' bytes long, and completely contained within 'caplen'.
        return;
    } // Validate that the header is IPv4 ('4'), at least '20' bytes long, and completely contained within 'caplen'.

    char src_ip[INET_ADDRSTRLEN];
    char dst_ip[INET_ADDRSTRLEN];
    strncpy(src_ip, inet_ntoa(ip->src_addr), sizeof(src_ip) - 1);
    src_ip[sizeof(src_ip) - 1] = '\0';
    strncpy(dst_ip, inet_ntoa(ip->dst_addr), sizeof(dst_ip) - 1);
    dst_ip[sizeof(dst_ip) - 1] = '\0'; // Convert 'src_addr' and 'dst_addr' to dotted-decimal strings and copies them into separate null-terminated buffers.

    printf("  IPv4: %s -> %s | proto=%s (%u) | TTL=%u | hdr=%dB | ip_len=%u\n",
           src_ip, dst_ip, proto_name(ip->protocol), ip->protocol,
           ip->ttl, ip_hdr_len, ip_total_len); // Print IPv4 source/destination addresses, protocol name and number, TTL, IP header length, and IP total length.

    const u_char *l4_ptr = pkt_data + sizeof(eth_hdr_t) + ip_hdr_len;
    u_int remaining = header->caplen - (sizeof(eth_hdr_t) + (u_int)ip_hdr_len); // Compute 'l4_ptr' at the start of the Layer 4 header (after Ethernet + variable-length IPv4 header) and 'remaining' as the number of captured bytes available from 'l4_ptr' onward.

    if (ip->protocol == PROTO_TCP && remaining >= sizeof(tcp_hdr_t)) {
        const tcp_hdr_t *tcp = (const tcp_hdr_t *)l4_ptr;
        u_short src_port = ntohs(tcp->src_port);
        u_short dst_port = ntohs(tcp->dst_port);
        int tcp_hdr_len = ((tcp->data_offset >> 4) & 0x0F) * 4;
        u_short window = ntohs(tcp->window);
/*  ^^ When 'ip->protocol == PROTO_TCP' ('6') and at least 20 bytes remain, casts 'l4_ptr' to 'tcp_hdr_t *' and unpacks 'src_port', 'dst_port',
    TCP header length ('tcp_hdr_len'), and 'window' in host byte order. */
        char flags_str[48];
        print_tcp_flags(tcp->flags, flags_str, sizeof(flags_str)); // Format TCP control flags into 'flags_str'.

        printf("  TCP: %s:%u -> %s:%u | flags=[%s] | seq=%lu | ack=%lu | win=%u | hdr=%dB\n",
               src_ip, src_port, dst_ip, dst_port,
               flags_str,
               (unsigned long)ntohl(tcp->seq),
               (unsigned long)ntohl(tcp->ack),
               window, tcp_hdr_len); // Print TCP endpoints, active flags, 32-bit sequence/acknowledgment numbers (converted with 'ntohl'), window size, and TCP header length.

        const char *side = NULL;
        const port_flag_rule_t *rule = find_flagged_port(src_port, dst_port, &side);
        if (rule != NULL) {
            printf("  [ALERT] %s port %u (%s) hit on TCP %s:%u -> %s:%u: %s\n",
                   side, rule->port, rule->service, src_ip, src_port, dst_ip, dst_port, rule->reason);
        } // Check 'src_port' and 'dst_port' against 'FLAGGED_PORTS[]' and print an '[ALERT]' line with the matched side ('SRC'/'DST'), port, service, connection details, and reason if a match is found.
    } else if (ip->protocol == PROTO_UDP && remaining >= sizeof(udp_hdr_t)) {
        const udp_hdr_t *udp = (const udp_hdr_t *)l4_ptr;
        u_short src_port = ntohs(udp->src_port);
        u_short dst_port = ntohs(udp->dst_port);
        u_short udp_len = ntohs(udp->len); // When 'ip->protocol == PROTO_UDP' ('17') and at least 8 bytes remain, cast 'l4_ptr' to 'udp_hdr_t *' and convert 'src_port', 'dst_port', and 'len' to host byte order.

        printf("  UDP: %s:%u -> %s:%u | len=%u\n",
               src_ip, src_port, dst_ip, dst_port, udp_len); // Print UDP source/destination IP:port pairs and UDP length.

        const char *side = NULL;
        const port_flag_rule_t *rule = find_flagged_port(src_port, dst_port, &side);
        if (rule != NULL) {
            printf("  [ALERT] %s port %u (%s) hit on UDP %s:%u -> %s:%u: %s\n",
                   side, rule->port, rule->service, src_ip, src_port, dst_ip, dst_port, rule->reason);
        } // Checks UDP source and destination ports against 'FLAGGED_PORTS[]' and prints an '[ALERT]' message if matched.
    }
}
/*----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------*/
/* Lists network adapters, lets the user pick one, opens the live Npcap capture handle, and runs 'pcap_loop()'. */
int main(void) {
    pcap_if_t *alldevs = NULL; // alldevs = all devices
    pcap_if_t *d = NULL;
    char errbuf[PCAP_ERRBUF_SIZE];
    int i = 0, choice = 0; // Initialize pointers for the Npcap device list ('alldevs') and iterator ('d'), an error buffer ('errbuf'), an interface counter ('i'), and the user's menu selection ('choice').

    if (pcap_findalldevs(&alldevs, errbuf) == -1) {
        fprintf(stderr, "Error in pcap_findalldevs: %s\n", errbuf);
        return 1;
    } // Retrieve available network interfaces via 'pcap_findalldevs()', printing an error and exiting with '1' on failure.

    for (d = alldevs; d != NULL; d = d->next) {
        printf("%d. %s", ++i, d->name);
        if (d->description) {
            printf(" (%s)", d->description);
        } else {
            printf(" (No description available)");
        }
        printf("\n");
    } // Loop through each interface in 'alldevs', numbering them starting at '1' and printing 'd->name' along with 'd->description' if available.

    if (i == 0) {
        printf("\nNo interfaces found! Make sure Npcap is installed.\n");
        pcap_freealldevs(alldevs);
        return 1;
    } // Handle the case where zero interfaces are returned by freeing 'alldevs' and exiting with '1'.

    printf("Enter the interface number (1-%d): ", i);
    if (scanf("%d", &choice) != 1 || choice < 1 || choice > i) {
        printf("Invalid interface selection.\n");
        pcap_freealldevs(alldevs);
        return 1; // Prompts for and validates an integer selection between '1' and 'i', freeing 'alldevs' and exiting with '1' if input is invalid or out of range.
    }

    d = alldevs;
    for (int idx = 1; idx < choice; idx++) {
        d = d->next;
    } // Advances 'd' from the first device to the 'choice'-th device in the linked list.

    pcap_t *adhandle = pcap_open_live(
        d->name,
        MAX_PACKET_BYTES,
        PROMISCUOUS_MODE_TRUE,
        MS_READ_TIMEOUT,
        errbuf
    ); // Opens a live capture handle on 'd->name' with the given parameters

    if (adhandle == NULL) {
        fprintf(stderr, "\nUnable to open adapter %s: %s\n", d->name, errbuf);
        pcap_freealldevs(alldevs);
        return 1;
    } // Print an error message, free 'alldevs', and exit with '1' if 'pcap_open_live()' fails.

    printf("\nListening on %s... (Press Ctrl+C to stop)\n", d->description ? d->description : d->name);
    pcap_freealldevs(alldevs); // Display which interface is being monitored and free 'alldevs' once 'd->name' has already been passed to 'pcap_open_live()'.

    pcap_loop(adhandle, 0, packet_handler, NULL); // Run the packet capture loop indefinitely ('0') until interrupted or terminated, invoking 'packet_handler' for each captured packet.

    pcap_close(adhandle);
    return 0; // Close 'adhandle' when capturing stops and returns '0' from 'main'.
}
