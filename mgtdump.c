#include <stdio.h>
#include <stdlib.h>
#include <err.h>
#include <pcap/pcap.h>
#include <sys/types.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <pthread.h>
#include <string.h>
#include <iwlib.h>

typedef u_int8_t byte;

int frequency_to_channel(unsigned short freq) {
    switch(freq) {
        case 2412:
            return 1;
        case 2417: 
            return 2;
        case 2422:
            return 3;
        case 2427:
            return 4;
        case 2432:
            return 5;
        case 2437:
            return 6;
        case 2442:
            return 7;
        case 2447:
            return 8;
        case 2452:
            return 9;
        case 2457:
            return 10;
        case 2462:
            return 11;
        case 2467:
            return 12;
        case 2472:
            return 13;
        case 2484:
            return 14;
        case 5180:
            return 36;
        case 5200:
            return 40;
        case 5220:
            return 44;
        case 5240:
            return 48;
        case 5260:
            return 52;
        case 5280:
            return 56;
        case 5300:
            return 60;
        case 5320:
            return 64;
        case 5500:
            return 100;
        case 5520:
            return 104;
        case 5540:
            return 108;
        case 5560:
            return 112;
        case 5580:
            return 116;
        case 5600:
            return 120;
        case 5620:
            return 124;
        case 5640:
            return 128;
        case 5660:
            return 132;
        case 5680:
            return 136;
        case 5700:
            return 140;
        case 5745:
            return 149;
        case 5765:
            return 153;
        case 5785:
            return 157;
        case 5805:
            return 161;
        default:
            return -1;
    }
}

void hexdump(FILE *fp, const unsigned char * const buf, unsigned long len) {
    for(unsigned int i = 0; i < len; i += 16) {
        unsigned int j = 0;
        fprintf(fp, "%04x  ", i);
        for(j = 0; j < 8 && (i+j) < len; j++) {
            fprintf(fp, "%02x ", buf[i+j]);
        }
        fputc(' ', fp);
        for(j = 8; j < 16 && (i+j) < len; j++) {
            fprintf(fp, "%02x ", buf[i+j]);
        }
        fputc('\n', fp);
    }
    fputc('\n', fp);
}

#define RET(msg) \
{ \
    fprintf(stderr, "%s\n", msg); \
    return; \
}

u_int16_t ltohs(const u_int8_t *buf, unsigned long offset) {
    unsigned short o = ((buf[offset+1] & 0xff) << 8);
    o |= (buf[offset] & 0xff);
    return o;
}
u_int32_t ltohl(const u_int8_t *buf, unsigned long offset) {
    u_int32_t o = 
        ((buf[offset+3] & 0xff) << 24)
        | ((buf[offset+2] & 0xff) << 16) 
        | ((buf[offset+1] & 0xff) << 8) 
        | (buf[offset] & 0xff);
    return o;
}

void print_mac(const unsigned char * const macbuf, FILE *fp) {
    fprintf(fp, "%02x:%02x:%02x:%02x:%02x:%02x", 
            (macbuf[0] & 0xff),
            (macbuf[1] & 0xff),
            (macbuf[2] & 0xff),
            (macbuf[3] & 0xff),
            (macbuf[4] & 0xff),
            (macbuf[5] & 0xff));
}

const unsigned char hexchars[] = "0123456789abcdef";
void print_ssid(const unsigned char *dest_addr, const unsigned char *src_addr, const unsigned char *bssid, const char *ssid, unsigned short chanfreq) {
    const unsigned long slen = strlen(ssid);
    char ssidbuf[slen * 4 + 1], *sptr = ssidbuf;
    memset(ssidbuf, 0, slen * 4 + 1);
    for(unsigned long i = 0; i < slen; i++) {
        const unsigned char c = ssid[i];
        if(c >= 0x20 && c < 0x7f) {
            *sptr = c;
            sptr++;
        } else {
            *sptr++ = '\\';
            *sptr++ = 'x';
            *sptr++ = hexchars[(c >> 4) & 0xf];
            *sptr++ = hexchars[c & 0xf];
        }
    }
    printf("--- dest ");
    print_mac(dest_addr, stdout);
    printf(" src ");
    print_mac(src_addr, stdout);
    if(chanfreq != 0) { 
        const int channel = frequency_to_channel(chanfreq);
        if(channel == -1) {
            printf(" chanfreq %hd", chanfreq);
        } else {
            printf(" channel %d", channel);
        }
    }
    printf(" ssid %s ", ssidbuf);
    printf("\n");
    fflush(stdout);
}

#define PRESENT_TSFT 1
#define PRESENT_FLAGS 2
#define PRESENT_RATE 4
#define PRESENT_CHANNEL 4

void pkt_callback(u_char *user, const struct pcap_pkthdr *h, const u_char * pkt) {
    //hexdump(stderr, pkt, h->caplen);
    //fprintf(stderr, "got packet: caplen %d  len %d\n", h->caplen, h->len);
    const unsigned int len = h->caplen;
    if(len < 8) {
        RET("truncated packet");
    }
    const unsigned short rtaplen = ltohs(pkt, 2);
    if(rtaplen > len) {
        hexdump(stderr, pkt, h->caplen);
        fprintf(stderr, "got packet: caplen %d  len %d\n", h->caplen, h->len);
        RET("truncated packet -- no radiotap");
    }
    const unsigned long present = ltohl(pkt, 4);
    unsigned short chanfreq = 0;
    if(present & PRESENT_CHANNEL) {
        unsigned int channeloff = 8;
        if(present & PRESENT_TSFT) {
            channeloff += 8;
        }
        if(present & PRESENT_FLAGS) {
            channeloff += 1;
        }
        if(present & PRESENT_RATE) {
            channeloff += 1;
        }
        chanfreq = ltohs(pkt, channeloff);
    }
    if(rtaplen + 24 >= len) {
        hexdump(stderr, pkt, h->caplen);
        fprintf(stderr, "got packet: caplen %d  len %d\n", h->caplen, h->len);
        RET("truncated packet - no management");
    }
    unsigned char dest_addr[6], src_addr[6], bssid[6];
    memcpy(dest_addr, &pkt[rtaplen+4], 6);
    memcpy(src_addr, &pkt[rtaplen+10], 6);
    memcpy(bssid, &pkt[rtaplen+16], 6);
    unsigned long o = rtaplen + 24;
    while((o+1) < len) {
        byte tag = pkt[o];
        byte taglen = pkt[o+1];
        if((o+taglen) > len) {
            hexdump(stderr, pkt, h->caplen);
            fprintf(stderr, "got packet: caplen %d  len %d\n", h->caplen, h->len);
            RET("truncated packet at tag");
        }
        if(tag == 0) {
            if(taglen == 0) {
                print_ssid(dest_addr, src_addr, bssid, "<broadcast>", chanfreq);
            } else {
                char buf[taglen+1];
                memcpy(buf, &pkt[o+2], taglen);
                buf[taglen] = 0;
                print_ssid(dest_addr, src_addr, bssid, buf, chanfreq);
            }
            return;
        }
        fprintf(stderr, "tag %d  taglen %d\n", tag, taglen);
        o += (2 + taglen);
    }
    
}

void set_channel(const char *name, unsigned int channel) {
    int fd = socket(PF_INET, SOCK_DGRAM, IPPROTO_IP);
    if(fd == -1) {
        errx(1, "socket");
    }
    struct iwreq req;
    memset(&req, 0, sizeof(req));
    snprintf(req.ifr_name, IFNAMSIZ, "%s", name);
    struct iw_range range;
    memset(&range, 0, sizeof(range));
    if(iw_get_range_info(fd, name, &range)) {
        errx(1, "couldn't get range info for interface");
    }
    double freq = 0.0d;
    if(iw_channel_to_freq(channel, &freq, &range) < 0) {
        warn("couldn't convert channel to %d", channel);
        close(fd);
        return;
    }
    iw_float2freq(freq, &req.u.freq);
    if(ioctl(fd, SIOCSIWFREQ, &req)) {
        warn("couldn't change channel to %d", channel);
        close(fd);
        return;
    }
    //fprintf(stderr, "channel set to %d\n", channel);
    close(fd);
}

void print_channel(const char *name, int fd) {
    struct iwreq req;
    memset(&req, 0, sizeof(req));
    snprintf(req.ifr_name, IFNAMSIZ, "%s", name);

    if(ioctl(fd, SIOCGIWFREQ, &req)) {
        perror("couldn't get channel");
        return;
    }
    struct iw_range range;
    memset(&range, 0, sizeof(range));
    if(iw_get_range_info(fd, name, &range)) {
        errx(1, "couldn't get range info for interface");
    }
    float freq = iw_freq2float(&req.u.freq);
    int channel = iw_freq_to_channel(iw_freq2float(&req.u.freq), &range);
    fprintf(stderr, "freq %e  channel %d\n", freq, channel);
    //printf("m %d  e %hd  i %d  flags %d\n", req.freq.m, req.freq.e, (req.freq.i & 0xff), (req.freq.flags & 0xff));
}

//const int channels[] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14 };
const int channels[] = { 1, 3, 6, 8, 11, 14 };
const int nchannels = sizeof(channels)/sizeof(int);

void active_weight(pcap_t *pcap, const char * const devname) {
    int i = 0;
    fprintf(stderr, "active-channel-weighted hopping strategy\n");
    while(1) {
        set_channel(devname, channels[i]);
        pcap_dispatch(pcap, -1, pkt_callback, NULL);
        i = (i + 1) % nchannels;
    }
}

struct changer_args {
    const char * const devname;
    unsigned long intervalus;
};
void *channel_changer(void *a) {
    struct changer_args *args = (struct changer_args *)a;
    int i = 0;
    fprintf(stderr, "interval: %lu usec\n", args->intervalus);
    while(1) {
        usleep(args->intervalus);
        set_channel(args->devname, channels[i]);
        i = (i + 1) % nchannels;
    }
    return NULL;
}

void constant_loop(pcap_t *pcap, const char * const devname, unsigned long intervalus) {
    pthread_t thread;
    struct changer_args args = {
        .devname = devname,
        .intervalus = intervalus
    };
    int tid = pthread_create(&thread, NULL, channel_changer, &args);
    fprintf(stderr, "constant-time channel hopping strategy; thread id: %d\n", tid);
    while(1) {
        int retval = pcap_loop(pcap, -1, pkt_callback, NULL);
        fprintf(stderr, "pcap_loop retval: %d\n", retval);
    }
}

int main(int argc, char * const argv[]) {
    if(argc < 2) {
        errx(1, "usage: %s [-a] device [loopinterval]", argv[0]);
    }
    int aflag = 0, ch;
    while((ch = getopt(argc, argv, "a")) != -1) {
        switch(ch) {
            case 'a':
                aflag = 1;
                break;
        }
    }
    argc -= optind;
    argv += optind;
    unsigned long intervalus = 250000;
    if(argc > 1) {
        intervalus = strtoul(argv[1], 0, 10);
    }
    const char * const devname = argv[0];
    fprintf(stderr, "devname: %s  interval: %lu\n", devname, intervalus);
    char errbuf[PCAP_ERRBUF_SIZE+1];

    memset(errbuf, 0, sizeof(errbuf));
    //pcap_t *pcap = pcap_open_live(devname, 1, 1, 0, errbuf);
    pcap_t *pcap = pcap_create(devname, errbuf);
    if(pcap == NULL) {
        errx(1, "couldn't open device: %s", errbuf);
    }
    if(pcap_set_rfmon(pcap, 1) != 0) {
        errx(1, "error setting monitor mode: %s", pcap_geterr(pcap));
    }
    if(pcap_set_promisc(pcap, 1) != 0) {
        errx(1, "error setting promisc mode: %s", pcap_geterr(pcap));
    }
    if(pcap_set_snaplen(pcap, 65535) != 0) {
        errx(1, "error setting snaplen: %s", pcap_geterr(pcap));
    }
    if(pcap_set_buffer_size(pcap, 2048 * 1024) != 0) {
        errx(1, "error setting snaplen: %s", pcap_geterr(pcap));
    }
    if(pcap_set_timeout(pcap, intervalus/1000) != 0) {
        errx(1, "error setting read timeout: %s", pcap_geterr(pcap));
    }
    if(pcap_activate(pcap) != 0) {
        errx(1, "error activating pcap: %s", pcap_geterr(pcap));
    }

    if(pcap_set_datalink(pcap, DLT_IEEE802_11_RADIO_AVS) != 0) {
        warn("couldn't set AVS linktype: %s", pcap_geterr(pcap));
    }
    if(pcap_set_datalink(pcap, DLT_IEEE802_11_RADIO) != 0) {
        errx(1, "couldn't set AVS linktype: %s", pcap_geterr(pcap));
    }
    struct bpf_program bpfp;
    memset(&bpfp, 0, sizeof(bpfp));
    if(pcap_compile(pcap, &bpfp, "type mgt subtype probe-req", 1, PCAP_NETMASK_UNKNOWN) != 0) {
        errx(1, "error compiling filter: %s", pcap_geterr(pcap));
    }
    if(pcap_setfilter(pcap, &bpfp) != 0) {
        errx(1, "error setting filter: %s", pcap_geterr(pcap));
    }
    pcap_freecode(&bpfp);

    if(aflag) {
        active_weight(pcap, devname);
    } else {
        constant_loop(pcap, devname, intervalus);
    }
    return 0;
}

