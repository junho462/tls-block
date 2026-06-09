#include "packet.h"

#include <arpa/inet.h>
#include <csignal>
#include <cstring>
#include <iostream>
#include <map>
#include <netinet/ether.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <pcap.h>
#include <string>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

static bool running = true;

struct PseudoHeader {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint8_t zero;
    uint8_t protocol;
    uint16_t tcp_len;
};

static void handle_signal(int) {
    running = false;
}

static void print_usage() {
    std::cout << "syntax : tls-block <interface> <server name>\n";
    std::cout << "sample : tls-block wlan0 naver.com\n";
}

static std::string ip_to_string(uint32_t ip) {
    char buf[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &ip, buf, sizeof(buf));
    return std::string(buf);
}

static bool parse_tcp_packet(const uint8_t* packet, int packet_len, PacketInfo& info) {
    if (packet_len < (int)(sizeof(ether_header) + sizeof(iphdr))) {
        return false;
    }

    const ether_header* eth = (const ether_header*)packet;
    if (ntohs(eth->ether_type) != ETHERTYPE_IP) {
        return false;
    }

    const uint8_t* ip_ptr = packet + sizeof(ether_header);
    int ip_packet_len = packet_len - sizeof(ether_header);
    const iphdr* ip = (const iphdr*)ip_ptr;

    int ip_header_len = ip->ihl * 4;
    if (ip->version != 4 || ip_header_len < (int)sizeof(iphdr)) {
        return false;
    }
    if (ip_packet_len < ip_header_len + (int)sizeof(tcphdr)) {
        return false;
    }
    if (ip->protocol != IPPROTO_TCP) {
        return false;
    }

    const uint8_t* tcp_ptr = ip_ptr + ip_header_len;
    const tcphdr* tcp = (const tcphdr*)tcp_ptr;
    int tcp_header_len = tcp->doff * 4;
    if (tcp_header_len < (int)sizeof(tcphdr)) {
        return false;
    }

    int total_ip_len = ntohs(ip->tot_len);
    if (total_ip_len > ip_packet_len) {
        total_ip_len = ip_packet_len;
    }
    if (total_ip_len < ip_header_len + tcp_header_len) {
        return false;
    }

    info.src_ip = ip->saddr;
    info.dst_ip = ip->daddr;
    info.src_port = ntohs(tcp->source);
    info.dst_port = ntohs(tcp->dest);
    info.seq = ntohl(tcp->seq);
    info.ack = ntohl(tcp->ack_seq);
    info.payload = tcp_ptr + tcp_header_len;
    info.payload_len = total_ip_len - ip_header_len - tcp_header_len;

    return true;
}

static bool read_u8(const uint8_t* data, int len, int& pos, uint8_t& value) {
    if (pos + 1 > len) return false;
    value = data[pos];
    pos += 1;
    return true;
}

static bool read_u16(const uint8_t* data, int len, int& pos, uint16_t& value) {
    if (pos + 2 > len) return false;
    value = ((uint16_t)data[pos] << 8) | data[pos + 1];
    pos += 2;
    return true;
}

static bool skip_bytes(int len, int& pos, int count) {
    if (count < 0 || pos + count > len) return false;
    pos += count;
    return true;
}

static bool extract_sni(const uint8_t* data, int len, std::string& sni) {
    sni.clear();

    if (len < 5) return false;

    int pos = 0;
    uint8_t record_type = data[pos++];
    if (record_type != 0x16) return false;

    pos += 2; // TLS version
    uint16_t record_len = 0;
    if (!read_u16(data, len, pos, record_len)) return false;
    if (pos + record_len > len) return false;

    uint8_t handshake_type = 0;
    if (!read_u8(data, len, pos, handshake_type)) return false;
    if (handshake_type != 0x01) return false;

    if (pos + 3 > len) return false;
    int handshake_len = (data[pos] << 16) | (data[pos + 1] << 8) | data[pos + 2];
    pos += 3;
    if (pos + handshake_len > len) return false;

    if (!skip_bytes(len, pos, 2)) return false;  // ClientHello version
    if (!skip_bytes(len, pos, 32)) return false; // random

    uint8_t session_id_len = 0;
    if (!read_u8(data, len, pos, session_id_len)) return false;
    if (!skip_bytes(len, pos, session_id_len)) return false;

    uint16_t cipher_suites_len = 0;
    if (!read_u16(data, len, pos, cipher_suites_len)) return false;
    if (!skip_bytes(len, pos, cipher_suites_len)) return false;

    uint8_t compression_methods_len = 0;
    if (!read_u8(data, len, pos, compression_methods_len)) return false;
    if (!skip_bytes(len, pos, compression_methods_len)) return false;

    uint16_t extensions_len = 0;
    if (!read_u16(data, len, pos, extensions_len)) return false;
    if (pos + extensions_len > len) return false;

    int extensions_end = pos + extensions_len;
    while (pos + 4 <= extensions_end) {
        uint16_t ext_type = 0;
        uint16_t ext_len = 0;
        if (!read_u16(data, extensions_end, pos, ext_type)) return false;
        if (!read_u16(data, extensions_end, pos, ext_len)) return false;
        if (pos + ext_len > extensions_end) return false;

        if (ext_type == 0x0000) {
            int sni_pos = pos;
            uint16_t list_len = 0;
            if (!read_u16(data, pos + ext_len, sni_pos, list_len)) return false;
            int list_end = sni_pos + list_len;
            if (list_end > pos + ext_len) return false;

            while (sni_pos + 3 <= list_end) {
                uint8_t name_type = 0;
                uint16_t name_len = 0;
                if (!read_u8(data, list_end, sni_pos, name_type)) return false;
                if (!read_u16(data, list_end, sni_pos, name_len)) return false;
                if (sni_pos + name_len > list_end) return false;

                if (name_type == 0x00) {
                    sni.assign((const char*)data + sni_pos, name_len);
                    return true;
                }
                sni_pos += name_len;
            }
        }

        pos += ext_len;
    }

    return false;
}

static uint16_t checksum(const uint8_t* data, int len) {
    uint32_t sum = 0;

    while (len > 1) {
        sum += ((uint16_t)data[0] << 8) | data[1];
        data += 2;
        len -= 2;
    }

    if (len == 1) {
        sum += ((uint16_t)data[0] << 8);
    }

    while (sum >> 16) {
        sum = (sum & 0xffff) + (sum >> 16);
    }

    return (uint16_t)(~sum);
}

static uint16_t tcp_checksum(const iphdr* ip, const tcphdr* tcp) {
    PseudoHeader pseudo{};
    pseudo.src_ip = ip->saddr;
    pseudo.dst_ip = ip->daddr;
    pseudo.zero = 0;
    pseudo.protocol = IPPROTO_TCP;
    pseudo.tcp_len = htons(sizeof(tcphdr));

    uint8_t buf[sizeof(PseudoHeader) + sizeof(tcphdr)];
    std::memcpy(buf, &pseudo, sizeof(PseudoHeader));
    std::memcpy(buf + sizeof(PseudoHeader), tcp, sizeof(tcphdr));

    return checksum(buf, sizeof(buf));
}

static bool send_one_rst(int sock,
                         uint32_t src_ip,
                         uint32_t dst_ip,
                         uint16_t src_port,
                         uint16_t dst_port,
                         uint32_t seq,
                         uint32_t ack) {
    uint8_t packet[sizeof(iphdr) + sizeof(tcphdr)];
    std::memset(packet, 0, sizeof(packet));

    iphdr* ip = (iphdr*)packet;
    tcphdr* tcp = (tcphdr*)(packet + sizeof(iphdr));

    ip->version = 4;
    ip->ihl = 5;
    ip->tos = 0;
    ip->tot_len = htons(sizeof(packet));
    ip->id = htons(0);
    ip->frag_off = htons(0);
    ip->ttl = 64;
    ip->protocol = IPPROTO_TCP;
    ip->saddr = src_ip;
    ip->daddr = dst_ip;
    ip->check = 0;
    ip->check = htons(checksum((uint8_t*)ip, sizeof(iphdr)));

    tcp->source = htons(src_port);
    tcp->dest = htons(dst_port);
    tcp->seq = htonl(seq);
    tcp->ack_seq = htonl(ack);
    tcp->doff = 5;
    tcp->rst = 1;
    tcp->ack = 1;
    tcp->window = htons(0);
    tcp->check = 0;
    tcp->check = htons(tcp_checksum(ip, tcp));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = dst_ip;

    int sent = sendto(sock, packet, sizeof(packet), 0, (sockaddr*)&addr, sizeof(addr));
    return sent == (int)sizeof(packet);
}

static bool send_rst_packets(const PacketInfo& info) {
    int sock = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (sock < 0) {
        std::cerr << "socket() failed. Run with sudo.\n";
        return false;
    }

    int one = 1;
    if (setsockopt(sock, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one)) < 0) {
        std::cerr << "setsockopt(IP_HDRINCL) failed\n";
        close(sock);
        return false;
    }

    uint32_t next_seq = info.seq + info.payload_len;
    uint32_t seq_offsets[] = {0, 1, 32, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384};

    bool forward_ok = false;
    bool backward_ok = false;

    // Send a small burst because one out-of-path RST can miss the active TCP window.
    for (int round = 0; round < 3; round++) {
        for (uint32_t offset : seq_offsets) {
            if (send_one_rst(sock,
                             info.src_ip,
                             info.dst_ip,
                             info.src_port,
                             info.dst_port,
                             next_seq + offset,
                             info.ack)) {
                forward_ok = true;
            }

            if (send_one_rst(sock,
                             info.dst_ip,
                             info.src_ip,
                             info.dst_port,
                             info.src_port,
                             info.ack + offset,
                             next_seq)) {
                backward_ok = true;
            }
        }
    }

    close(sock);
    return forward_ok && backward_ok;
}

static bool same_server_name(const std::string& sni, const std::string& target) {
    if (sni == target) {
        return true;
    }

    if (sni.size() > target.size() && sni.compare(sni.size() - target.size(), target.size(), target) == 0) {
        int dot_pos = (int)sni.size() - (int)target.size() - 1;
        return dot_pos >= 0 && sni[dot_pos] == '.';
    }

    if (target.size() > sni.size() && target.compare(target.size() - sni.size(), sni.size(), sni) == 0) {
        int dot_pos = (int)target.size() - (int)sni.size() - 1;
        return dot_pos >= 0 && target[dot_pos] == '.';
    }

    return false;
}

int main(int argc, char* argv[]) {
    if (argc != 3) {
        print_usage();
        return 1;
    }

    std::string interface = argv[1];
    std::string target_server = argv[2];

    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t* handle = pcap_open_live(interface.c_str(), BUFSIZ, 1, 1, errbuf);
    if (handle == nullptr) {
        std::cerr << "pcap_open_live() failed: " << errbuf << "\n";
        return 1;
    }

    bpf_program fp{};
    const char filter_exp[] = "tcp port 443";
    if (pcap_compile(handle, &fp, filter_exp, 0, PCAP_NETMASK_UNKNOWN) == -1) {
        std::cerr << "pcap_compile() failed: " << pcap_geterr(handle) << "\n";
        pcap_close(handle);
        return 1;
    }
    if (pcap_setfilter(handle, &fp) == -1) {
        std::cerr << "pcap_setfilter() failed: " << pcap_geterr(handle) << "\n";
        pcap_freecode(&fp);
        pcap_close(handle);
        return 1;
    }
    pcap_freecode(&fp);

    std::signal(SIGINT, handle_signal);

    std::map<FlowKey, std::vector<uint8_t>> buffers;
    const int max_buffer_size = 8192;

    std::cout << "listening on " << interface << ", blocking SNI: " << target_server << "\n";

    while (running) {
        pcap_pkthdr* header = nullptr;
        const uint8_t* packet = nullptr;
        int res = pcap_next_ex(handle, &header, &packet);

        if (res == 0) {
            continue;
        }
        if (res == PCAP_ERROR || res == PCAP_ERROR_BREAK) {
            break;
        }

        PacketInfo info{};
        if (!parse_tcp_packet(packet, header->caplen, info)) {
            continue;
        }
        if (info.payload_len <= 0) {
            continue;
        }

        std::string sni;
        bool found = extract_sni(info.payload, info.payload_len, sni);

        FlowKey key{info.src_ip, info.dst_ip, info.src_port, info.dst_port};
        if (!found) {
            std::vector<uint8_t>& buf = buffers[key];
            buf.insert(buf.end(), info.payload, info.payload + info.payload_len);

            if ((int)buf.size() > max_buffer_size) {
                buffers.erase(key);
                continue;
            }

            found = extract_sni(buf.data(), (int)buf.size(), sni);
        }

        if (!found) {
            continue;
        }

        buffers.erase(key);
        std::cout << "SNI " << sni << " from "
                  << ip_to_string(info.src_ip) << ":" << info.src_port << " -> "
                  << ip_to_string(info.dst_ip) << ":" << info.dst_port << "\n";

        if (same_server_name(sni, target_server)) {
            std::cout << "matched. sending RST packets\n";
            if (!send_rst_packets(info)) {
                std::cerr << "failed to send RST packets\n";
            }
        }
    }

    pcap_close(handle);
    return 0;
}
