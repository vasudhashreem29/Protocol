#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <netinet/if_ether.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>
#include <poll.h>

int main()
{
    int sock;
    char interface[] = "eth0";
    char target_ip[] = "192.168.1.20";

    struct ifreq ifr;
    struct sockaddr_in *ip_addr;

    unsigned char buffer[ETH_FRAME_LEN];

    // 1. Create raw socket
    sock = socket(AF_PACKET, SOCK_RAW,
                  htons(ETH_P_ARP));

    if (sock < 0)
    {
        perror("Socket creation failed");
        return 1;
    }

    // 2. Get interface details
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, interface, IFNAMSIZ - 1);

    if (ioctl(sock, SIOCGIFINDEX, &ifr) < 0)
    {
        perror("Interface index");
        return 1;
    }

    int ifindex = ifr.ifr_ifindex;

    // 3. Get local MAC address
    if (ioctl(sock, SIOCGIFHWADDR, &ifr) < 0)
    {
        perror("MAC address");
        return 1;
    }

    unsigned char local_mac[6];

    memcpy(local_mac, ifr.ifr_hwaddr.sa_data, 6);

    // 4. Get local IP address
    if (ioctl(sock, SIOCGIFADDR, &ifr) < 0)
    {
        perror("IP address");
        return 1;
    }

    ip_addr = (struct sockaddr_in *)&ifr.ifr_addr;

    // 5. Prepare Ethernet + ARP packet
    struct
    {
        struct ethhdr eth;
        struct ether_arp arp;
    } packet;

    memset(&packet, 0, sizeof(packet));

    // Ethernet header
    memset(packet.eth.h_dest, 0xff, 6);
    memcpy(packet.eth.h_source, local_mac, 6);

    packet.eth.h_proto = htons(ETH_P_ARP);

    // ARP header
    packet.arp.arp_hrd = htons(ARPHRD_ETHER);
    packet.arp.arp_pro = htons(ETH_P_IP);
    packet.arp.arp_hln = 6;
    packet.arp.arp_pln = 4;
    packet.arp.arp_op = htons(ARPOP_REQUEST);

    // Sender MAC and IP
    memcpy(packet.arp.arp_sha, local_mac, 6);

    memcpy(packet.arp.arp_spa,
           &ip_addr->sin_addr, 4);

    // Target IP
    inet_pton(AF_INET, target_ip,
              packet.arp.arp_tpa);

    // Target MAC remains zero initially

    // 6. Prepare destination socket address
    struct sockaddr_ll dest;

    memset(&dest, 0, sizeof(dest));

    dest.sll_family = AF_PACKET;
    dest.sll_ifindex = ifindex;
    dest.sll_protocol = htons(ETH_P_ARP);
    dest.sll_halen = 6;

    memset(dest.sll_addr, 0xff, 6);

    // 7. Send ARP request
    if (sendto(sock, &packet, sizeof(packet), 0,
               (struct sockaddr *)&dest,
               sizeof(dest)) < 0)
    {
        perror("ARP request failed");
        close(sock);
        return 1;
    }

    printf("ARP Request sent for %s\n", target_ip);

    // 8. Wait for ARP reply (5 seconds)
    struct pollfd pfd = { .fd = sock, .events = POLLIN };

    int ready = poll(&pfd, 1, 5000);

    if (ready <= 0)
    {
        printf("No ARP reply received\n");
        close(sock);
        return 1;
    }

    // 9. Receive ARP reply
    ssize_t len = recv(sock, buffer, sizeof(buffer), 0);

    if (len >= (ssize_t)(sizeof(struct ethhdr) +
                         sizeof(struct ether_arp)))
    {
        struct ethhdr *eth = (struct ethhdr *)buffer;

        struct ether_arp *arp =
            (struct ether_arp *)(buffer + sizeof(*eth));

        if (ntohs(eth->h_proto) == ETH_P_ARP &&
            ntohs(arp->ea_hdr.ar_op) == ARPOP_REPLY &&
            memcmp(arp->arp_spa,
                   packet.arp.arp_tpa, 4) == 0)
        {
            printf("ARP Reply received!\n");

            printf("IP Address: %s\n", target_ip);

            printf("MAC Address: ");

            for (int i = 0; i < 6; i++)
            {
                printf("%02x", arp->arp_sha[i]);

                if (i != 5)
                    printf(":");
            }

            printf("\n");
        }
        else
        {
            printf("Received packet is not the expected reply\n");
        }
    }

    close(sock);

    return 0;
}
